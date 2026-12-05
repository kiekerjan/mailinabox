#!/bin/bash
# Ensure the DMARC/TLS report viewer's service mailbox exists and its stored
# credential matches the account password, repairing and mailing the
# administrator if not. Called by setup/dmarc-viewer.sh and daily from cron.
# Must run as root.

set -u
MIAB_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
set -a; . /etc/mailinabox.conf; set +a

DMARC_VIEWER_USER=$(sed -n 's/^IMAP_USER=//p' /etc/default/dmarc_report 2>/dev/null)
if ! [[ "$DMARC_VIEWER_USER" =~ ^dmarc_viewer_[0-9a-f]{4}@$PRIMARY_HOSTNAME$ ]]; then
	ABCD=$(od -An -tx1 -N2 /dev/urandom | tr -d ' \n')
	DMARC_VIEWER_USER="dmarc_viewer_${ABCD}@$PRIMARY_HOSTNAME"
fi

DB="$STORAGE_ROOT/mail/users/users.sqlite"

if ! "$MIAB_ROOT/management/cli.py" user | grep -qE "^${DMARC_VIEWER_USER}(\*)?$"; then
	PW=$(tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 32)
	"$MIAB_ROOT/management/cli.py" user add "$DMARC_VIEWER_USER" "$PW" > /dev/null
	systemd-creds --name=dmarc_report_imap_password encrypt - /etc/default/dmarc_report_password <<< "$PW"
	"$MIAB_ROOT/management/cli.py" user quota "$DMARC_VIEWER_USER" 5G > /dev/null
	"$MIAB_ROOT/management/editconf.py" /etc/default/dmarc_report "IMAP_USER=$DMARC_VIEWER_USER"
	systemctl restart dmarc_report_viewer
	echo "The DMARC/TLS report viewer service mailbox $DMARC_VIEWER_USER was missing and has been recreated with a new password." \
		| "$MIAB_ROOT/management/email_administrator.py" "DMARC report viewer service mailbox recreated"
	exit 0
fi

# The credential is missing or must be checked against the account password.
# Verify by recomputing the SHA512-CRYPT hash with the stored salt (openssl,
# since python3.13+ removed the crypt module).
HASH=$(sqlite3 "$DB" "SELECT password FROM users WHERE email='$DMARC_VIEWER_USER'")
PW=$(systemd-creds --name=dmarc_report_imap_password decrypt /etc/default/dmarc_report_password - 2>/dev/null)
if [ -n "$HASH" ] && [ -n "$PW" ] && [[ "$HASH" == \{SHA512-CRYPT\}* ]]; then
	SALT=$(echo "${HASH#\{SHA512-CRYPT\}}" | cut -d'$' -f3)
	CALC=$(openssl passwd -6 -salt "$SALT" "$PW")
	if [ "$CALC" = "${HASH#\{SHA512-CRYPT\}}" ]; then
		exit 0 # credential matches, nothing to do
	fi
fi
PW=$(tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 32)
"$MIAB_ROOT/management/cli.py" user password "$DMARC_VIEWER_USER" "$PW" > /dev/null
systemd-creds --name=dmarc_report_imap_password encrypt - /etc/default/dmarc_report_password <<< "$PW"
systemctl restart dmarc_report_viewer
echo "The stored IMAP credential for the DMARC/TLS report viewer service mailbox $DMARC_VIEWER_USER was missing or did not match the account password. The password has been rotated and the credential updated; the viewer was restarted." \
	| "$MIAB_ROOT/management/email_administrator.py" "DMARC report viewer credential mismatch repaired"
