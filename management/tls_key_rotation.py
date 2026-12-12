#!/usr/local/lib/mailinabox/env/bin/python

# Staged rotation of the box's TLS private key (e.g. from RSA or ECDSA P-256
# to ECDSA P-384) without breaking DANE TLSA validation for senders.
#
# The DANE TLSA record for this box is a hash of the TLS key, so the key
# cannot be replaced in one step. The rotation publishes a second TLSA record
# for the new key before swapping the key, and removes it afterwards.
#
# The migration is driven by management/daily_maintenance.py, which calls
# advance_rotation(env) once per day. Each run performs at most one stage,
# so the migration spreads over several days. An admin starts it manually:
#
#   management/tls_key_rotation.py start
#   management/tls_key_rotation.py status
########################################################################

import sys, os, os.path, json, time, shutil, hashlib, logging

from utils import load_settings, write_settings
from dns_update import do_dns_update, set_custom_dns_record

STATE_FN = "key_rotation.json" # relative to STORAGE_ROOT/ssl

# Waits in seconds. OLD_TTL_WAIT is just under a day so that, when driven by
# the daily maintenance window (~24h apart), the next run happens after the
# previous 1-day TTL (write_nsd_zone: p_defttl = "1d") has expired everywhere.
# SHORT_TTL_WAIT covers the short TTL ("5m"); all waits are minimums, so the
# daily-window granularity only ever makes them longer, which is safe.
OLD_TTL_WAIT = 86300
SHORT_TTL_WAIT = 300

# If no stage has completed for this long, the rotation is considered stalled
# (daily maintenance not running, or a stage failing repeatedly).
STALL_AFTER = 2 * 86400

def state_file(env):
	return os.path.join(env['STORAGE_ROOT'], 'ssl', STATE_FN)

def load_state(env):
	try:
		with open(state_file(env), encoding="utf-8") as f:
			return json.load(f)
	except:
		return None

def save_state(env, state):
	fn = state_file(env)
	tmp = fn + ".new"
	with open(tmp, "w", encoding="utf-8") as f:
		json.dump(state, f)
	os.chmod(tmp, 0o600)
	os.replace(tmp, fn)

def clear_state(env):
	try:
		os.remove(state_file(env))
	except FileNotFoundError:
		pass

def rotation_status(env):
	# Returns None if no rotation is in progress, else the state dict.
	# Used by status_checks.py to report that a migration is happening.
	return load_state(env)

def rotation_stalled(env):
	# Returns the number of seconds since the last completed stage if the
	# rotation is stalled (longer than STALL_AFTER), else None.
	state = load_state(env)
	if not state:
		return None
	last = state.get("updated", state.get("started", 0))
	delta = time.time() - last
	return delta if delta > STALL_AFTER else None

def tlsa_record_for_key(key_pem):
	# Same computation as dns_update.build_tlsa_record: TLSA usage 3 (DANE-EE),
	# selector 1 (subject public key info), matching type 1 (SHA-256) over the
	# DER-encoded SubjectPublicKeyInfo.
	from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_private_key
	key = load_pem_private_key(key_pem, password=None)
	spki = key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
	return "3 1 1 " + hashlib.sha256(spki).hexdigest()

def current_key_is_weak(env):
	# Mirrors the weak-key criteria in status_checks.check_certificate_key_strength.
	from ssl_certificates import load_cert_chain, load_pem
	from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, ed448
	fn = os.path.join(env['STORAGE_ROOT'], 'ssl', 'ssl_certificate.pem')
	chain = [load_pem(pem) for pem in load_cert_chain(fn)]
	for cert in chain:
		pub = cert.public_key()
		if isinstance(pub, rsa.RSAPublicKey):
			if pub.key_size < 3072: return True
		elif isinstance(pub, ec.EllipticCurvePublicKey):
			if pub.curve.name not in {"secp384r1", "secp521r1"}: return True
		elif isinstance(pub, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
			pass
		else:
			return True
	return False

def start_rotation(env):
	if load_state(env):
		print("A TLS key rotation is already in progress (see 'status').")
		return 1
	if not current_key_is_weak(env):
		print("The current certificate key is not weak; nothing to do.")
		return 1

	from cryptography.hazmat.primitives.asymmetric import ec
	from cryptography.hazmat.primitives import serialization
	key = ec.generate_private_key(ec.SECP384R1())
	pem = key.private_bytes(serialization.Encoding.PEM,
				serialization.PrivateFormat.TraditionalOpenSSL,
				serialization.NoEncryption())
	new_key_fn = os.path.join(env['STORAGE_ROOT'], 'ssl', 'new_private_key.pem')
	prev_umask = os.umask(0o77) # key file must not be world-readable
	try:
		with open(new_key_fn, "wb") as f:
			f.write(pem)
	finally:
		os.umask(prev_umask)

	save_state(env, {
		"stage": 1,
		"not_before": 0, # stage 1 runs at the first maintenance window
		"new_tlsa": tlsa_record_for_key(pem),
		"started": int(time.time()),
		"updated": int(time.time()),
	})
	print("TLS key rotation started. Stage 1 runs at the next maintenance window;"
		" see 'management/tls_key_rotation.py status'.")
	return 0

def run_stage(env, state):
	stage = state["stage"]
	now = int(time.time())

	if stage == 1:
		# Lower the DNS TTL so later changes propagate quickly, then wait out
		# the previous 1-day TTL before publishing anything new.
		config = load_settings(env)
		config.setdefault("dns", {})["ttl"] = "short"
		write_settings(config, env)
		do_dns_update(env, force=True)
		state["not_before"] = now + OLD_TTL_WAIT
		state["stage"] = 2
		logging.info("TLS key rotation stage 1/4: set dns.ttl=short and updated DNS")

	elif stage == 2:
		# Publish the new key's TLSA record next to the existing one.
		qname = "_25._tcp." + env["PRIMARY_HOSTNAME"]
		set_custom_dns_record(qname, "TLSA", state["new_tlsa"], "add", env)
		do_dns_update(env, force=True)
		state["not_before"] = now + SHORT_TTL_WAIT
		state["stage"] = 3
		logging.info("TLS key rotation stage 2/4: added TLSA record for the new key")

	elif stage == 3:
		# Swap in the new key and provision certificates with it. The box's own
		# TLSA record is republished from the new certificate by dns_update.
		ssl_dir = os.path.join(env['STORAGE_ROOT'], 'ssl')
		old_key_fn = os.path.join(ssl_dir, 'ssl_private_key.pem')
		new_key_fn = os.path.join(ssl_dir, 'new_private_key.pem')
		shutil.copy2(old_key_fn, old_key_fn + ".bak")
		os.chmod(old_key_fn + ".bak", 0o600)
		shutil.move(new_key_fn, old_key_fn)
		from ssl_certificates import provision_certificates
		provision_certificates(env, limit_domains=None)
		do_dns_update(env, force=True)
		state["not_before"] = now + SHORT_TTL_WAIT
		state["stage"] = 4
		logging.info("TLS key rotation stage 3/4: swapped in the new key and provisioned certificates")

	elif stage == 4:
		# Remove the extra TLSA record and restore the default TTL.
		qname = "_25._tcp." + env["PRIMARY_HOSTNAME"]
		set_custom_dns_record(qname, "TLSA", state["new_tlsa"], "remove", env)
		config = load_settings(env)
		if "dns" in config:
			config["dns"].pop("ttl", None)
		write_settings(config, env)
		do_dns_update(env, force=True)
		clear_state(env)
		logging.info("TLS key rotation stage 4/4: removed extra TLSA record, restored default TTL. Done.")
		return

	else:
		raise ValueError(f"Unknown rotation stage {stage}")

	state["updated"] = now
	save_state(env, state)

def advance_rotation(env):
	# Called once per day by daily_maintenance.py. Performs at most one stage
	# per call, and only when its wait has elapsed.
	state = load_state(env)
	if not state:
		return
	if time.time() < state.get("not_before", 0):
		return
	stalled = rotation_stalled(env)
	if stalled:
		logging.warning(f"TLS key rotation appears stalled: no stage completed in the last"
			f" {stalled / 86400:.1f} days. Trying the next stage now; check earlier errors.")
	run_stage(env, state)

def print_status(env):
	state = load_state(env)
	if not state:
		print("No TLS key rotation in progress.")
		return
	print(f"TLS key rotation in progress: stage {state.get('stage')}/4.")
	nb = state.get("not_before", 0)
	if time.time() < nb:
		import datetime
		when = datetime.datetime.fromtimestamp(nb).strftime("%Y-%m-%d %H:%M:%S")
		print(f"Next stage at {when} (in {int(nb - time.time())}s), i.e. at the next maintenance window.")
	else:
		print("Next stage is due now and will run at the next maintenance window.")
	print(f"New TLSA record: {state.get('new_tlsa', '')}")

if __name__ == "__main__":
	from utils import load_environment
	env = load_environment()
	cmd = sys.argv[1] if len(sys.argv) > 1 else "status"
	if cmd == "start":
		sys.exit(start_rotation(env))
	elif cmd == "status":
		print_status(env)
	else:
		print("Usage: tls_key_rotation.py [start | status]")
		sys.exit(1)
