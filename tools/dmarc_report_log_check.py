#!/usr/bin/env python3
"""Trace DMARC/TLS-RPT report delivery through mail.log on a Mail-in-a-Box box.

Debugs the status-check warning "No DMARC reports found in the report viewer's
mailbox (folder DMARC)" / same for TLS-RPT (management/status_checks.py,
check_dmarc_report_freshness). That warning means the DMARC (or TLSRPT) folder
of the dmarc_viewer_<hex4>@<host> service mailbox is empty or stale. This
script answers: are reports arriving at all, and if so, where do they end up?

Delivery chain on MIAB (setup/mail-postfix.sh, setup/mail-dovecot.sh,
setup/spamassassin.sh, conf/sieve-spam.txt, management/mailconfig.py):

  internet -> postfix smtpd :25
           -> cleanup: virtual alias dmarc-reports@HOST / tls-reports@HOST
              expands to dmarc_viewer_<hex4>@HOST (X-Original-To is added)
           -> postfix/lmtp -> spampd :10025 (SpamAssassin, adds X-Spam-Status)
           -> spampd -> dovecot LMTP :10026
           -> dovecot sieve global before-script (/etc/dovecot/sieve-spam.sieve):
                X-Spam-Status: Yes         -> folder "Spam"   (checked FIRST)
                To header ~ "dmarc-reports" -> folder "DMARC"
                To header ~ "tls-reports"   -> folder "TLSRPT"
                otherwise                   -> folder "INBOX"
  the viewer (dmarc-report-viewer :12321) only reads folders DMARC and TLSRPT.

Typical root causes this script distinguishes:
  A. no reports arrive at all (low outgoing volume, DNS rua missing/wrong)
  B. reports are rejected at RCPT time (RBL listings, sender checks)
  C. reports arrive but SpamAssassin flags them -> sieve files them into
     "Spam" before the DMARC/TLS-RPT rules run
  D. reports arrive, not spam, but the To header doesn't contain the report
     address -> sieve files them into "INBOX"
  E. delivery errors (quota, sieve failures, spampd/dovecot down)

Usage:
  ./dmarc_report_log_check.py [--since DAYS] [--verbose]
      [--host PRIMARY_HOSTNAME] [--receiver dmarc_viewer_xxxx@HOST]
      [LOGFILE ...]        (default: /var/log/mail.log*, .gz included)

Standard library only; also runs on copies of the logs off-box.
"""

import argparse
import datetime
import glob
import gzip
import os
import re
import sys
from collections import defaultdict

NOW = datetime.datetime.now()

MONTHS = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}

RE_TS_SYSLOG = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s")
RE_TS_ISO = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})")
RE_QID_MSGID = re.compile(r"postfix/cleanup\[\d+\]: ([0-9A-Fa-f]+): message-id=<([^>]+)>")
RE_QID_FROM = re.compile(r"postfix/qmgr\[\d+\]: ([0-9A-Fa-f]+): from=<([^>]*)>")
RE_DELIVERY = re.compile(
    r"postfix/(lmtp|smtp|local|virtual|pipe)\[\d+\]: ([0-9A-Fa-f]+): "
    r"to=<([^>]*)>.*?\bstatus=(\w+)(?: \((.*)\))?")
RE_REJECT = re.compile(r"(\d{3}) ([45]\.\d\.\d) <([^>]+)>: ([^;]+)")
RE_CLIENT = re.compile(r"from ([^\s\[]+)(?:\[([^\]]+)\])?")
RE_ACTION = re.compile(r"NOQUEUE: ([a-z_-]+):")
RE_DOVECOT = re.compile(r"dovecot: (lmtp|lda)\(([^)]+)\)")
RE_MSGID_ANY = re.compile(r"msgid=<([^>]+)>")
RE_FOLDER = re.compile(r"stored mail into mailbox '([^']+)'|saved mail to ([^\s,]+)")
RE_VIEWER_ADDR = re.compile(r"^dmarc_viewer_[0-9a-f]{4}@", re.I)
RE_ERROR_WORDS = re.compile(r"error|fail|quota|denied|timed out|tempfail", re.I)


def parse_ts(line):
    m = RE_TS_SYSLOG.match(line)
    if m:
        mon, day, hh, mm, ss = m.groups()
        try:
            dt = datetime.datetime(NOW.year, MONTHS[mon], int(day),
                                   int(hh), int(mm), int(ss))
        except (KeyError, ValueError):
            return None
        if dt > NOW + datetime.timedelta(days=1):
            dt = dt.replace(year=dt.year - 1)  # log spans a new year
        return dt
    m = RE_TS_ISO.match(line)
    if m:
        try:
            return datetime.datetime(*map(int, m.groups()))
        except ValueError:
            return None
    return None


def addr_kind(addr):
    local = addr.split("@", 1)[0].lower()
    if local in ("dmarc-reports", "tls-reports"):
        return "report-alias"
    if RE_VIEWER_ADDR.match(addr):
        return "viewer"
    return None


def detect_host():
    try:
        with open("/etc/mailinabox.conf") as f:
            for line in f:
                if line.startswith("PRIMARY_HOSTNAME="):
                    return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return None


def detect_receiver():
    try:
        with open("/etc/default/dmarc_report") as f:
            for line in f:
                if line.startswith("IMAP_USER="):
                    v = line.split("=", 1)[1].strip().strip('"')
                    if v:
                        return v
    except OSError:
        pass
    return None


def detect_max_age():
    try:
        with open("/etc/default/dmarc_report") as f:
            for line in f:
                if line.startswith("DMARC_REPORT_MAX_AGE_DAYS="):
                    return int(line.split("=", 1)[1].strip())
    except (OSError, ValueError):
        pass
    return 7


def open_log(path):
    if path.endswith(".gz"):
        return gzip.open(path, "rt", errors="replace")
    return open(path, errors="replace")


def fmt_ts(dt):
    return dt.strftime("%Y-%m-%d %H:%M:%S") if dt else "?"


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("logs", nargs="*", help="log files (default: /var/log/mail.log*)")
    ap.add_argument("--host", help="primary hostname (default: auto-detect)")
    ap.add_argument("--receiver", help="report receiver mailbox, e.g. "
                                       "dmarc_viewer_ab12@box.example.com "
                                       "(default: IMAP_USER from /etc/default/dmarc_report)")
    ap.add_argument("--since", type=float, metavar="DAYS",
                    help="only consider events from the last DAYS days")
    ap.add_argument("--verbose", action="store_true", help="print full event timeline")
    args = ap.parse_args()

    host = args.host or detect_host()
    receiver = args.receiver or detect_receiver()
    max_age = detect_max_age()

    logs = args.logs or sorted(glob.glob("/var/log/mail.log*"))
    if not logs:
        sys.exit("No log files found. Pass mail.log files as arguments.")

    cutoff = NOW - datetime.timedelta(days=args.since) if args.since else None

    rejects = []      # RCPT/DATA-stage rejections mentioning a report alias
    deliveries = []   # postfix delivery attempts to a tracked address
    stores = []       # dovecot final deliveries (msgid + folder) for the viewer
    errors = []       # error lines mentioning the viewer mailbox
    mentions = []     # other lines mentioning report aliases / the receiver
    qid_msgid = {}    # postfix queue id -> message-id
    qid_from = {}     # postfix queue id -> envelope sender
    viewer_seen = defaultdict(int)
    log_min = log_max = None
    lines_scanned = 0

    for path in logs:
        try:
            f = open_log(path)
        except OSError as e:
            print("warning: cannot open %s: %s" % (path, e), file=sys.stderr)
            continue
        with f:
            for line in f:
                lines_scanned += 1
                ts = parse_ts(line)
                if ts is None:
                    continue
                if log_min is None or ts < log_min:
                    log_min = ts
                if log_max is None or ts > log_max:
                    log_max = ts
                if cutoff and ts < cutoff:
                    continue

                m = RE_QID_MSGID.search(line)
                if m:
                    qid_msgid[m.group(1)] = m.group(2)
                m = RE_QID_FROM.search(line)
                if m:
                    qid_from[m.group(1)] = m.group(2)

                m = RE_DELIVERY.search(line)
                if m:
                    to = m.group(3)
                    if addr_kind(to) or (receiver and to == receiver):
                        deliveries.append({
                            "ts": ts, "qid": m.group(2), "to": to,
                            "status": m.group(4), "detail": (m.group(5) or "").strip(),
                        })
                    continue  # don't double-count as "mention"

                m = RE_DOVECOT.search(line)
                if m and (addr_kind(m.group(2)) == "viewer"
                          or (receiver and m.group(2) == receiver)):
                    user = m.group(2)
                    viewer_seen[user] += 1
                    msgid = RE_MSGID_ANY.search(line)
                    folder = RE_FOLDER.search(line)
                    if msgid and folder:
                        stores.append({
                            "ts": ts, "user": user, "msgid": msgid.group(1),
                            "folder": folder.group(1) or folder.group(2),
                        })
                    elif RE_ERROR_WORDS.search(line):
                        errors.append({"ts": ts, "line": line.rstrip()})
                    continue

                if "dmarc-reports@" in line or "tls-reports@" in line \
                        or (receiver and receiver in line):
                    if "reject" in line:
                        code = RE_REJECT.search(line)
                        client = RE_CLIENT.search(line)
                        action = RE_ACTION.search(line)
                        rejects.append({
                            "ts": ts,
                            "action": action.group(1) if action else "reject",
                            "code": code.group(1) + " " + code.group(2) if code else "?",
                            "addr": code.group(3) if code else "?",
                            "reason": code.group(4).strip() if code else line.strip(),
                            "client": (client.group(1) + (
                                "[" + client.group(2) + "]" if client.group(2) else ""))
                                if client else "?",
                        })
                    else:
                        mentions.append({"ts": ts, "line": line.rstrip()})

    # ---- correlate deliveries with dovecot stores via message-id ----

    rows = {}  # key: msgid (or "qid:<id>") -> row dict

    def row_for(key):
        return rows.setdefault(key, {
            "key": key, "ts": None, "sender": None, "qids": set(),
            "to": None, "status": None, "detail": None,
            "folder": None, "store_ts": None, "user": None,
        })

    for d in deliveries:
        key = qid_msgid.get(d["qid"]) or "qid:" + d["qid"]
        r = row_for(key)
        r["qids"].add(d["qid"])
        r["to"] = d["to"]
        r["status"] = d["status"]
        r["detail"] = d["detail"]
        r["sender"] = qid_from.get(d["qid"])
        if r["ts"] is None or d["ts"] < r["ts"]:
            r["ts"] = d["ts"]

    for s in stores:
        r = row_for(s["msgid"])
        r["folder"] = s["folder"]  # last store wins
        r["store_ts"] = s["ts"]
        r["user"] = s["user"]
        if r["ts"] is None or s["ts"] < r["ts"]:
            r["ts"] = s["ts"]

    def report_type(r):
        f = (r["folder"] or "").upper()
        if f == "DMARC":
            return "DMARC"
        if f == "TLSRPT":
            return "TLS-RPT"
        return "?"

    # ---- output ----

    if not receiver and viewer_seen:
        # adopt the viewer address most often seen in the logs
        receiver = max(viewer_seen.items(), key=lambda kv: kv[1])[0]

    print("== Configuration ==")
    print("primary hostname : %s" % (host or "? (pass --host)"))
    print("report receiver  : %s" % (receiver or "? (pass --receiver; seen in logs: %s)"
                                     % (", ".join(sorted(viewer_seen)) or "none")))
    if host:
        print("report aliases   : dmarc-reports@%s, tls-reports@%s" % (host, host))
    print("freshness limit  : %d days (DMARC_REPORT_MAX_AGE_DAYS)" % max_age)
    print("logs scanned     : %d file(s), %d lines, %s .. %s" % (
        len(logs), lines_scanned, fmt_ts(log_min), fmt_ts(log_max)))
    for p in logs:
        print("  - %s" % p)
    print()

    print("== 1. Rejections at RCPT/DATA time (reports refused before queueing) ==")
    if not rejects:
        print("none found")
    else:
        by_reason = defaultdict(list)
        for r in rejects:
            by_reason[(r["code"], r["reason"], r["addr"])].append(r)
        print("%d rejection(s):" % len(rejects))
        for (code, reason, addr), rs in sorted(by_reason.items(),
                                               key=lambda kv: -len(kv[1])):
            last = max(rs, key=lambda r: r["ts"])
            print("  %3dx %s <%s>: %s" % (len(rs), code, addr, reason))
            print("       last: %s from %s (%s)" % (
                fmt_ts(last["ts"]), last["client"], last["action"]))
    print()

    print("== 2. Delivery of reports to the viewer mailbox ==")
    if not rows:
        print("no deliveries to %s found" % (receiver or "the viewer mailbox"))
    else:
        by_status = defaultdict(int)
        for d in deliveries:
            by_status[d["status"]] += 1
        print("postfix delivery status: %s" % (", ".join(
            "%s=%d" % kv for kv in sorted(by_status.items())) or "n/a"))
        by_folder = defaultdict(list)
        for r in rows.values():
            by_folder[r["folder"] or "(no dovecot store logged)"].append(r)
        print("final folder (dovecot/sieve):")
        for folder, rs in sorted(by_folder.items(), key=lambda kv: -len(kv[1])):
            newest = max(rs, key=lambda r: r["store_ts"] or r["ts"] or NOW)
            print("  %-28s %3d message(s), newest %s" % (
                folder, len(rs), fmt_ts(newest["store_ts"] or newest["ts"])))
        print()
        print("per-message detail (type is only known when sieve filed the message):")
        for r in sorted(rows.values(), key=lambda r: r["ts"] or NOW):
            print("  %s  type=%-7s folder=%-10s status=%-8s from=<%s> msgid=<%s>" % (
                fmt_ts(r["ts"]), report_type(r), r["folder"] or "-",
                r["status"] or "-", r["sender"] or "?", r["key"]))
            if r["status"] and r["status"] != "sent":
                print("      detail: %s" % r["detail"])
    print()

    if errors:
        print("== 3. Delivery errors mentioning the viewer mailbox ==")
        for e in errors[-20:]:
            print("  %s  %s" % (fmt_ts(e["ts"]), e["line"]))
        print()

    print("== Verdict ==")
    n_reject = len(rejects)
    n_rows = len(rows)
    filed = [r for r in rows.values() if (r["folder"] or "").upper() in ("DMARC", "TLSRPT")]
    spam = [r for r in rows.values() if (r["folder"] or "").lower() == "spam"]
    inbox = [r for r in rows.values() if (r["folder"] or "").lower() == "inbox"]
    lost = [r for r in rows.values() if not r["folder"]]

    if errors:
        print("* Delivery errors occurred (see section 3) - fix those first.")
    if n_rows == 0 and n_reject == 0:
        print("* No trace of DMARC/TLS-RPT reports in the scanned logs (%s .. %s)."
              % (fmt_ts(log_min), fmt_ts(log_max)))
        print("  Either no reports were sent in this period, or they never reached")
        print("  this host. Check the DNS records the senders use:")
        print("    dig TXT _dmarc.<your-domain>      # rua=mailto:dmarc-reports@%s" % (host or "HOST"))
        print("    dig TXT _smtp._tls.<your-domain>  # rua=mailto:tls-reports@%s" % (host or "HOST"))
        print("  Note: DMARC reports are sent by receivers of mail FROM your domains;")
        print("  low outgoing volume means few/no reports. Many senders only send")
        print("  TLS-RPT reports when TLS failures occur, so an empty TLSRPT folder")
        print("  can be normal.")
    elif n_rows == 0 and n_reject > 0:
        print("* Every report attempt found in the logs was REJECTED before queueing")
        print("  (section 1). Reports never reach the viewer mailbox. Common causes:")
        print("  the reporter's IP/domain is listed on a spamhaus RBL (MIAB rejects")
        print("  those at RCPT time), or the sender domain does not resolve.")
    else:
        if filed:
            for label in ("DMARC", "TLSRPT"):
                rs = [r for r in filed if (r["folder"] or "").upper() == label]
                if rs:
                    newest = max(r["store_ts"] for r in rs)
                    age = (NOW - newest).days
                    flag = "STALE (older than %d days)" % max_age if age > max_age else "ok"
                    print("* %d report(s) reached folder %s; newest %s (%d day(s) ago) - %s."
                          % (len(rs), label, fmt_ts(newest), age, flag))
                else:
                    print("* No report reached folder %s." % label)
        if spam:
            print("* %d report(s) were filed into 'Spam': SpamAssassin flagged them and"
                  % len(spam))
            print("  the sieve spam rule runs BEFORE the DMARC/TLS-RPT filing rules")
            print("  (conf/sieve-spam.txt), so the viewer never sees them. Check why")
            print("  SpamAssassin scores reports as spam (X-Spam-Status in the message).")
        if inbox:
            print("* %d report(s) were filed into 'INBOX': the sieve rules match on the"
                  % len(inbox))
            print("  To HEADER containing 'dmarc-reports'/'tls-reports'; if a reporter")
            print("  uses a different To header, the message is not filed and the viewer")
            print("  never sees it. Check X-Original-To / To headers of these messages.")
        if lost:
            print("* %d deliver%s no dovecot store logged (postfix status above);"
                  % (len(lost), "y has" if len(lost) == 1 else "ies have"))
            print("  check spampd (:10025) and dovecot LMTP (:10026) health and errors.")
        if not filed and not spam and not inbox and not lost:
            print("* Could not determine where reports went; run with --verbose.")

    if args.verbose:
        print()
        print("== Full timeline (verbose) ==")
        timeline = ([(r["ts"], "REJECT", "%s <%s> %s from %s" % (
                         r["code"], r["addr"], r["reason"], r["client"])) for r in rejects]
                    + [(d["ts"], "DELIVER", "qid=%s to=<%s> status=%s %s" % (
                         d["qid"], d["to"], d["status"], d["detail"])) for d in deliveries]
                    + [(s["ts"], "STORE", "user=%s msgid=<%s> folder=%s" % (
                         s["user"], s["msgid"], s["folder"])) for s in stores]
                    + [(e["ts"], "ERROR", e["line"]) for e in errors]
                    + [(m["ts"], "MENTION", m["line"]) for m in mentions])
        for ts, kind, text in sorted(timeline, key=lambda x: x[0] or NOW):
            print("  %s  %-7s %s" % (fmt_ts(ts), kind, text))


if __name__ == "__main__":
    main()
