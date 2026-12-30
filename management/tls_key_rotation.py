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

import sys, os, os.path, json, time, shutil, hashlib, logging, tempfile

from utils import load_settings, write_settings
from dns_update import do_dns_update, set_custom_dns_record

ROTATION_DIRNAME = "ssl.expired"
STATE_FN = "key_rotation.json"
STATE_VERSION = 2

# Wait at least two applicable TTLs, measured after DNS publication completes.
OLD_TTL_WAIT = 2 * 86400
SHORT_TTL_WAIT = 2 * 300

# If no stage has completed for this long, the rotation is considered stalled
# (daily maintenance not running, or a stage failing repeatedly).
STALL_AFTER = 2 * 86400

def rotation_dir(env):
	return os.path.join(env['STORAGE_ROOT'], ROTATION_DIRNAME)

def ensure_rotation_dir(env):
	# This directory is shared with tools/ssl_cleanup. Protect rotation keys
	# even if that tool created the directory first with default permissions.
	os.makedirs(rotation_dir(env), mode=0o700, exist_ok=True)
	os.chmod(rotation_dir(env), 0o700)

def state_file(env):
	return os.path.join(rotation_dir(env), STATE_FN)

def legacy_state_file(env):
	return os.path.join(env['STORAGE_ROOT'], 'ssl', STATE_FN)

def load_state(env):
	try:
		with open(state_file(env), encoding="utf-8") as f:
			state = json.load(f)
	except FileNotFoundError:
		if os.path.exists(legacy_state_file(env)):
			raise RuntimeError(
				"A legacy TLS rotation state exists at %s. Refusing to overwrite "
				"key material; recover that rotation explicitly first." % legacy_state_file(env))
		return None
	if not isinstance(state, dict):
		raise ValueError("TLS rotation state must be a JSON object")
	return state

def save_state(env, state):
	ensure_rotation_dir(env)
	fn = state_file(env)
	tmp = fn + ".new"
	with open(tmp, "w", encoding="utf-8") as f:
		json.dump(state, f, sort_keys=True)
	os.chmod(tmp, 0o600)
	os.replace(tmp, fn)

def clear_state(env):
	for fn in (state_file(env), state_file(env) + ".new"):
		try:
			os.remove(fn)
		except FileNotFoundError:
			pass

def _checkpoint(env, state, **updates):
	state.update(updates)
	state["updated"] = int(time.time())
	state["last_error"] = None
	save_state(env, state)

def _live_key_path(env):
	return os.path.join(env['STORAGE_ROOT'], 'ssl', 'ssl_private_key.pem')

def _key_path(env, state, kind):
	name = state.get("new_key_name" if kind == "new" else "backup_key_name")
	if not name:
		raise RuntimeError("Rotation state has no %s key filename" % kind)
	return os.path.join(rotation_dir(env), name)

def _read_key(fn):
	with open(fn, "rb") as f:
		return f.read()

def _key_matches(fn, expected_tlsa):
	try:
		return tlsa_record_for_key(_read_key(fn)) == expected_tlsa
	except FileNotFoundError:
		return False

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

def tlsa_record_for_certificate(cert_fn):
	from ssl_certificates import load_cert_chain, load_pem
	from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
	cert = load_pem(load_cert_chain(cert_fn)[0])
	spki = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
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

	config = load_settings(env)
	previous_ttl = (config.get("dns") or {}).get("ttl", "default")
	old_tlsa = tlsa_record_for_key(_read_key(_live_key_path(env)))

	from cryptography.hazmat.primitives.asymmetric import ec
	from cryptography.hazmat.primitives import serialization
	key = ec.generate_private_key(ec.SECP384R1())
	pem = key.private_bytes(serialization.Encoding.PEM,
				serialization.PrivateFormat.TraditionalOpenSSL,
				serialization.NoEncryption())
	new_tlsa = tlsa_record_for_key(pem)
	started = int(time.time())
	new_key_name = "key_rotation-%d-%s-new.pem" % (started, new_tlsa.split()[-1][:12])
	backup_key_name = "key_rotation-%d-%s-old.pem" % (started, old_tlsa.split()[-1][:12])
	ensure_rotation_dir(env)
	new_key_fn = os.path.join(rotation_dir(env), new_key_name)
	prev_umask = os.umask(0o77) # key file must not be world-readable
	try:
		with open(new_key_fn, "xb") as f:
			f.write(pem)
	finally:
		os.umask(prev_umask)

	save_state(env, {
		"version": STATE_VERSION,
		"stage": 1,
		"not_before": 0, # stage 1 runs at the first maintenance window
		"old_tlsa": old_tlsa,
		"new_tlsa": new_tlsa,
		"previous_ttl": previous_ttl,
		"new_key_name": new_key_name,
		"backup_key_name": backup_key_name,
		"key_backed_up": False,
		"key_installed": False,
		"key_cleanup_started": False,
		"started": started,
		"updated": started,
		"last_error": None,
	})
	print("TLS key rotation started. Stage 1 runs at the next maintenance window;"
		" see 'management/tls_key_rotation.py status'.")
	return 0

def _copy_key_atomic(src, dst, expected_tlsa):
	if os.path.exists(dst):
		if not _key_matches(dst, expected_tlsa):
			raise RuntimeError("Existing rotation backup does not match the old key: " + dst)
		return
	fd, tmp = tempfile.mkstemp(prefix=".key-rotation-", dir=os.path.dirname(dst))
	try:
		with os.fdopen(fd, "wb") as out, open(src, "rb") as inp:
			shutil.copyfileobj(inp, out)
		os.chmod(tmp, 0o600)
		if tlsa_record_for_key(_read_key(tmp)) != expected_tlsa:
			raise RuntimeError("Key backup verification failed for " + src)
		try:
			os.link(tmp, dst)
		except FileExistsError:
			if not _key_matches(dst, expected_tlsa):
				raise RuntimeError("Existing rotation backup does not match the old key: " + dst)
	finally:
		try:
			os.remove(tmp)
		except FileNotFoundError:
			pass

def _backup_and_install_key(env, state):
	live_fn = _live_key_path(env)
	new_fn = _key_path(env, state, "new")
	backup_fn = _key_path(env, state, "backup")

	if not state.get("key_backed_up"):
		if not os.path.exists(backup_fn) and not _key_matches(live_fn, state["old_tlsa"]):
			raise RuntimeError("The old key is unavailable; refusing to overwrite recovery material")
		_copy_key_atomic(live_fn, backup_fn, state["old_tlsa"])
		_checkpoint(env, state, key_backed_up=True)
	if not _key_matches(backup_fn, state["old_tlsa"]):
		raise RuntimeError("The rotation backup is missing or does not match the old SPKI")

	if not state.get("key_installed"):
		if _key_matches(live_fn, state["new_tlsa"]):
			# Crash recovery: the move completed before the previous checkpoint.
			_checkpoint(env, state, key_installed=True)
		else:
			if not _key_matches(live_fn, state["old_tlsa"]):
				raise RuntimeError("The installed key matches neither the old nor new SPKI")
			if not _key_matches(new_fn, state["new_tlsa"]):
				raise RuntimeError("The staged new key is missing or does not match the new SPKI")
			os.replace(new_fn, live_fn)
			os.chmod(live_fn, 0o600)
			if not _key_matches(live_fn, state["new_tlsa"]):
				raise RuntimeError("Installed key verification failed")
			_checkpoint(env, state, key_installed=True)
	if not _key_matches(live_fn, state["new_tlsa"]):
		raise RuntimeError("The installed key does not match the new SPKI")

def _verify_new_certificates(env, state):
	from ssl_certificates import get_ssl_certificates, get_domain_ssl_files, check_certificate
	from web_update import get_web_domains
	domains = set(get_web_domains(env))
	domains.add(env["PRIMARY_HOSTNAME"])
	all_certs = get_ssl_certificates(env)
	for domain in domains:
		cert = get_domain_ssl_files(domain, all_certs, env,
			allow_missing_cert=True, use_main_cert=False)
		if not cert:
			raise RuntimeError("No selected certificate for " + domain)
		status = check_certificate(domain, cert["certificate"], cert["private-key"],
			warn_if_expiring_soon=0)
		if status[0] != "OK":
			raise RuntimeError("Certificate verification failed for %s: %s" % (domain, status[0]))
		if tlsa_record_for_certificate(cert["certificate"]) != state["new_tlsa"] \
				or not _key_matches(cert["private-key"], state["new_tlsa"]):
			raise RuntimeError("Selected certificate/key does not match the new SPKI for " + domain)

def _cleanup_key_material(env, state):
	new_fn = _key_path(env, state, "new")
	backup_fn = _key_path(env, state, "backup")
	if not state.get("key_cleanup_started"):
		if not _key_matches(_live_key_path(env), state["new_tlsa"]):
			raise RuntimeError("Refusing key cleanup before live-key verification")
		if not _key_matches(backup_fn, state["old_tlsa"]):
			raise RuntimeError("Refusing key cleanup because the old backup is unavailable")
		if os.path.exists(new_fn) and not _key_matches(new_fn, state["new_tlsa"]):
			raise RuntimeError("Refusing to remove an unrecognized staged key")
		_checkpoint(env, state, key_cleanup_started=True)
	for fn, expected in ((new_fn, state["new_tlsa"]), (backup_fn, state["old_tlsa"])):
		if os.path.exists(fn):
			if not _key_matches(fn, expected):
				raise RuntimeError("Refusing to remove unrecognized key material: " + fn)
			os.remove(fn)
	clear_state(env)

def run_stage(env, state):
	stage = state["stage"]

	if stage == 1:
		# Lower the DNS TTL so later changes propagate quickly, then wait out
		# the previous 1-day TTL before publishing anything new.
		config = load_settings(env)
		config.setdefault("dns", {})["ttl"] = "short"
		write_settings(config, env)
		do_dns_update(env, force=True)
		state["not_before"] = int(time.time()) + OLD_TTL_WAIT
		state["stage"] = 2
		logging.info("TLS key rotation stage 1/4: set dns.ttl=short and updated DNS")

	elif stage == 2:
		# Publish the new key's TLSA record next to the existing one.
		qname = "_25._tcp." + env["PRIMARY_HOSTNAME"]
		set_custom_dns_record(qname, "TLSA", state["new_tlsa"], "add", env)
		do_dns_update(env, force=True)
		state["not_before"] = int(time.time()) + SHORT_TTL_WAIT
		state["stage"] = 3
		logging.info("TLS key rotation stage 2/4: added TLSA record for the new key")

	elif stage == 3:
		# Keep recovery material outside certificate discovery and checkpoint
		# both sides of the key move so a retry cannot destroy the old backup.
		_backup_and_install_key(env, state)
		from ssl_certificates import provision_certificates
		results = provision_certificates(env, limit_domains=None)
		errors = [r for r in results if isinstance(r, dict) and r.get("result") == "error"]
		if errors:
			raise RuntimeError("Certificate provisioning failed: " + "; ".join(
				", ".join(r.get("domains", [])) for r in errors))
		_verify_new_certificates(env, state)
		do_dns_update(env, force=True)
		state["not_before"] = int(time.time()) + SHORT_TTL_WAIT
		state["stage"] = 4
		logging.info("TLS key rotation stage 3/4: swapped in the new key and provisioned certificates")

	elif stage == 4:
		# Remove the extra TLSA record and restore the administrator's TTL.
		qname = "_25._tcp." + env["PRIMARY_HOSTNAME"]
		set_custom_dns_record(qname, "TLSA", state["new_tlsa"], "remove", env)
		config = load_settings(env)
		config.setdefault("dns", {})["ttl"] = state.get("previous_ttl", "default")
		write_settings(config, env)
		do_dns_update(env, force=True)
		_verify_new_certificates(env, state)
		_cleanup_key_material(env, state)
		logging.info("TLS key rotation stage 4/4: removed extra TLSA record, restored TTL. Done.")
		return

	else:
		raise ValueError(f"Unknown rotation stage {stage}")

	state["updated"] = int(time.time())
	state["last_error"] = None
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
	try:
		run_stage(env, state)
	except Exception as e:
		state["last_error"] = f"{type(e).__name__}: {e}"
		state["last_error_at"] = int(time.time())
		save_state(env, state)
		raise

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
	if state.get("last_error"):
		print(f"Last error: {state['last_error']}")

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
