#!/bin/bash
#
# User Authentication and Destination Validation
# ----------------------------------------------
#
# This script configures user authentication for Dovecot
# and Postfix (which relies on Dovecot) and destination
# validation by querying an Sqlite3 database of mail users.

source setup/functions.sh # load our functions
source /etc/mailinabox.conf # load global vars

# ### User and Alias Database

# The database of mail users (i.e. authenticated users, who have mailboxes)
# and aliases (forwarders).

db_path=$STORAGE_ROOT/mail/users.sqlite

# $STORAGE_ROOT/mail and users.sqlite belong to root alone (B210). Up to
# v78-r2604.4 the directory was root:www-data 775 and the database root:www-data
# 664, as upstream has them, because Roundcube's password plugin wrote the
# database itself as www-data (and SQLite creates its journal next to it):
# code running as www-data could rewrite every account, its password, its
# privileges and its aliases, and every local account could read all password
# hashes. Roundcube now changes a password through the management daemon
# (setup/webmail.sh, management/self_password.py), and every other reader
# opens the database as root: Dovecot's auth-worker runs as root, Postfix's
# daemons open their sqlite tables as root before they drop their privileges
# and enter their chroot, the management daemon, the nightly backup and the
# tools run as root. In SQLite's rollback journal mode (the default, see
# below) a reader needs no write access to the directory; only the writer
# (root) creates the journal there, with the database's owner and mode.
# What else is in the directory has an owner of its own (mailboxes and sieve:
# mail, dkim: opendkim, spamassassin: spampd, roundcube: www-data),
# so the directory itself is root:root 755: www-data can no longer rename,
# replace or remove anything in it. Through descriptors (tools/write_conf.py
# --own), refusing a symbolic link (B147). Only a directory of root's is
# taken: the storage user owns $STORAGE_ROOT and can rename mail/ and put a
# directory of its own there (with a users.sqlite of its choice); --own would
# make that root's, so setup stops instead (--own-root-only). Dovecot, Postfix
# and the management daemon still open users.sqlite by path (README-fork.md,
# "Known issues").
if [ -d "$STORAGE_ROOT/mail" ]; then
	tools/write_conf.py --own-root-only "$STORAGE_ROOT/mail" root root 755
fi

# Create an empty database if it doesn't yet exist. It is made in a directory
# of root's own and written into place with tools/write_conf.py, which does not
# follow a symbolic link: up to v78-r2604.4 www-data could write in
# $STORAGE_ROOT/mail, and sqlite3 as root created the database wherever a link
# put there pointed (B147).
if [ ! -f "$db_path" ]; then
	echo "Creating new user database: $db_path";
	db_tmp=$(mktemp -d)
	echo "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL UNIQUE, password TEXT NOT NULL, extra, privileges TEXT NOT NULL DEFAULT '', quota TEXT NOT NULL DEFAULT '0');" | sqlite3 "$db_tmp/users.sqlite";
	echo "CREATE TABLE aliases (id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT NOT NULL UNIQUE, destination TEXT NOT NULL, permitted_senders TEXT);" | sqlite3 "$db_tmp/users.sqlite";
	echo "CREATE TABLE mfa (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, type TEXT NOT NULL, secret TEXT NOT NULL, mru_token TEXT, label TEXT, FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE);" | sqlite3 "$db_tmp/users.sqlite";
	echo "CREATE TABLE auto_aliases (id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT NOT NULL UNIQUE, destination TEXT NOT NULL, permitted_senders TEXT);" | sqlite3 "$db_tmp/users.sqlite";
	tools/write_conf.py "$db_path" 600 < "$db_tmp/users.sqlite"
	rm -rf "$db_tmp"
fi

# Owner and mode of the database (B210): root:root 0600, the password hashes
# are no longer readable by every local account. Changing them does not touch
# the open descriptors of Dovecot and Postfix, so no lookup fails.
tools/write_conf.py --own-root-only "$db_path" root root 600

# The rollback journal, not WAL: in WAL mode every reader must be able to
# write the -shm file next to the database, and Postfix's daemons, which read
# it after they dropped their privileges, cannot (upstream #2185; setup/
# webmail.sh keeps Roundcube from switching its own database's mode). A
# database in WAL mode (byte 18 of the header is 2) is switched back, through
# the checked directory (/proc/self/fd/N: the directory that was opened, not
# a path another account could change).
python3 -I - "$STORAGE_ROOT/mail" << 'PY'
import os, sqlite3, stat, sys
sys.path.insert(0, os.path.join(os.getcwd(), "tools"))
import write_conf
dfd = write_conf.open_dir(sys.argv[1])
st = os.fstat(dfd)
if st.st_uid != 0 or st.st_mode & 0o022:
	sys.exit("%s is not a directory of root's own" % sys.argv[1])
fd = os.open("users.sqlite", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
with os.fdopen(fd, "rb") as f:
	fst = os.fstat(f.fileno())
	if not stat.S_ISREG(fst.st_mode) or fst.st_uid != 0:
		sys.exit("users.sqlite is not a regular file of root's")
	header = f.read(20)
if len(header) == 20 and header[18] == 2:
	conn = sqlite3.connect("/proc/self/fd/%d/users.sqlite" % dfd)
	mode = conn.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
	conn.close()
	print("users.sqlite was in WAL mode, now:", mode)
PY

# ### User Authentication

# Have Dovecot query our database, and not system users, for authentication.
sed -i "s/#*\(\!include auth-system.conf.ext\)/#\1/"  /etc/dovecot/conf.d/10-auth.conf
sed -i "s/#\(\!include auth-sql.conf.ext\)/\1/"  /etc/dovecot/conf.d/10-auth.conf

# Specify how the database is to be queried for user authentication (passdb)
# and where user mailboxes are stored (userdb).
cat > /etc/dovecot/conf.d/auth-sql.conf.ext << EOF;
sql_driver = sqlite
sqlite_path = $db_path

passdb sql {
  default_password_scheme = SHA512-CRYPT
  query = SELECT email AS user, password FROM users WHERE email='%{user}';
}
userdb sql {
  query = SELECT email AS user, 'mail' AS uid, 'mail' AS gid, '$STORAGE_ROOT/mail/mailboxes/%{user|domain}/%{user|username}' AS home, quota AS quota_storage_size FROM users WHERE email='%{user}';
  iterate_query = SELECT email AS user FROM users;
}
EOF
chmod 0600 /etc/dovecot/conf.d/auth-sql.conf.ext # per Dovecot instructions

# Have Dovecot provide an authorization service that Postfix can access & use.
cat > /etc/dovecot/conf.d/99-local-auth.conf << EOF;
service auth {
  unix_listener /var/spool/postfix/private/auth {
    mode = 0666
    user = postfix
    group = postfix
  }
}
EOF

# And have Postfix use that service. We *disable* it here
# so that authentication is not permitted on port 25 (which
# does not run DKIM on relayed mail, so outbound mail isn't
# correct, see #830), but we enable it specifically for the
# submission port.
management/editconf.py /etc/postfix/main.cf \
	smtpd_sasl_type=dovecot \
	smtpd_sasl_path=private/auth \
	smtpd_sasl_auth_enable=no

# ### Sender Validation

# We use Postfix's reject_authenticated_sender_login_mismatch filter to
# prevent intra-domain spoofing by logged in but untrusted users in outbound
# email. In all outbound mail (the sender has authenticated), the MAIL FROM
# address (aka envelope or return path address) must be "owned" by the user
# who authenticated. An SQL query will find who are the owners of any given
# address.
management/editconf.py /etc/postfix/main.cf \
	smtpd_sender_login_maps=sqlite:/etc/postfix/sender-login-maps.cf

# Postfix will query the exact address first, where the priority will be alias
# records first, then user records. If there are no matches for the exact
# address, then Postfix will query just the domain part, which we call
# catch-alls and domain aliases. A NULL permitted_senders column means to
# take the value from the destination column.
cat > /etc/postfix/sender-login-maps.cf << EOF;
dbpath=$db_path
# The DMARC/TLS report viewer's service mailbox is excluded so that it has no
# sender owner and reject_authenticated_sender_login_mismatch blocks it from
# sending mail.
query = SELECT permitted_senders FROM (SELECT permitted_senders, 0 AS priority FROM aliases WHERE source='%s' AND permitted_senders IS NOT NULL UNION SELECT destination AS permitted_senders, 1 AS priority FROM aliases WHERE source='%s' AND permitted_senders IS NULL UNION SELECT email as permitted_senders, 2 AS priority FROM users WHERE email='%s' AND email NOT GLOB 'dmarc_viewer_[0-9a-f][0-9a-f][0-9a-f][0-9a-f]@*') ORDER BY priority LIMIT 1;
EOF

# ### Destination Validation

# Use a Sqlite3 database to check whether a destination email address exists,
# and to perform any email alias rewrites in Postfix. Additionally, we disable
# SMTPUTF8 because Dovecot's LMTP server that delivers mail to inboxes does
# not support it, and if a message is received with the SMTPUTF8 flag it will
# bounce.
management/editconf.py /etc/postfix/main.cf \
	smtputf8_enable=no \
	virtual_mailbox_domains=sqlite:/etc/postfix/virtual-mailbox-domains.cf \
	virtual_mailbox_maps=sqlite:/etc/postfix/virtual-mailbox-maps.cf \
	virtual_alias_maps=sqlite:/etc/postfix/virtual-alias-maps.cf \
	local_recipient_maps=\$virtual_mailbox_maps

# SQL statement to check if we handle incoming mail for a domain, either for users or aliases.
cat > /etc/postfix/virtual-mailbox-domains.cf << EOF;
dbpath=$db_path
query = SELECT 1 FROM users WHERE email LIKE '%%@%s' UNION SELECT 1 FROM aliases WHERE source LIKE '%%@%s' UNION SELECT 1 FROM auto_aliases WHERE source LIKE '%%@%s'
EOF

# SQL statement to check if we handle incoming mail for a user.
cat > /etc/postfix/virtual-mailbox-maps.cf << EOF;
dbpath=$db_path
query = SELECT 1 FROM users WHERE email='%s'
EOF

# SQL statement to rewrite an email address if an alias is present.
#
# Postfix makes multiple queries for each incoming mail. It first
# queries the whole email address, then just the user part in certain
# locally-directed cases (but we don't use this), then just `@`+the
# domain part. The first query that returns something wins. See
# http://www.postfix.org/virtual.5.html.
#
# virtual-alias-maps has precedence over virtual-mailbox-maps, but
# we don't want catch-alls and domain aliases to catch mail for users
# that have been defined on those domains. To fix this, we not only
# query the aliases table but also the users table when resolving
# aliases, i.e. we turn users into aliases from themselves to
# themselves. That means users will match in postfix's first query
# before postfix gets to the third query for catch-alls/domain alises.
#
# If there is both an alias and a user for the same address either
# might be returned by the UNION, so the whole query is wrapped in
# another select that prioritizes the alias definition to preserve
# postfix's preference for aliases for whole email addresses.
#
# Since we might have alias records with an empty destination because
# it might have just permitted_senders, skip any records with an
# empty destination here so that other lower priority rules might match.
cat > /etc/postfix/virtual-alias-maps.cf << EOF;
dbpath=$db_path
query = SELECT destination from (SELECT destination, 0 as priority FROM aliases WHERE source='%s' AND destination<>'' UNION SELECT email as destination, 1 as priority FROM users WHERE email='%s' UNION SELECT destination, 2 as priority FROM auto_aliases WHERE source='%s' AND destination<>'') ORDER BY priority LIMIT 1;
EOF

# Restart Services
##################

restart_service postfix
restart_service dovecot

# force a recalculation of all user quotas
doveadm quota recalc -A
