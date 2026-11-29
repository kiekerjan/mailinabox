#!/usr/bin/python3
"""
fail2ban-block-ip-range.py

Scans the fail2ban log and, when enough IPs from the same subnet show up,
bans the whole subnet instead of only single IPs. IPv4 and IPv6 are supported.

Two passes are made over the log:
  1. "Found" events -> ban the subnet in the jail where it was detected
  2. "Ban" events   -> ban the subnet in the "recidive" jail

Suggested crontab (run before midnight, because logs are rotated then):
    45 * * * * /usr/local/bin/fail2ban-block-ip-range.py
"""

import re
import subprocess
from collections import Counter, defaultdict
from datetime import datetime
from ipaddress import ip_address, ip_network
from pathlib import Path

LOG_FILE = Path("/var/log/fail2ban.log")
OUT_LOG = Path("/var/log/subnetblocker.log")
LOG_LINES = 5000  # fail2ban.log is rotated weekly, so only scan the tail

FOUND_LIMIT = 8  # "Found" events per subnet -> ban it in its own jail
BAN_LIMIT = 4    # "Ban" events per subnet -> ban it in the recidive jail

# Subnet sizes we are willing to ban, per IP version: never ban anything
# larger than MIN_PREFIX or smaller than a single host.
MIN_PREFIX = {4: 22, 6: 64}   # IPv6: a /64 is the usual per-subnet size
MAX_PREFIX = {4: 32, 6: 128}

# e.g. "fail2ban.filter [123]: INFO [sshd] Found 192.0.2.1"
#      "fail2ban.actions [123]: NOTICE [sshd] Ban 2001:db8::1"
LINE_RE = re.compile(
    r"fail2ban\.(?:filter|actions)\s+\[\d+\]: \w+\s+\[([^\]]+)\] (Found|Ban) (\S+)"
)


def parse_log(path, max_lines):
    """Count (jail, action, ip) occurrences in the last max_lines of the log."""
    counts = Counter()
    lines = path.read_text(errors="replace").splitlines()[-max_lines:]
    for line in lines:
        m = LINE_RE.search(line)
        if not m:
            continue
        jail, action, ip = m.groups()
        try:
            addr = ip_address(ip)  # validates both IPv4 and IPv6
        except ValueError:
            continue
        counts[(jail, action, str(addr))] += 1
    return counts


def required_count(prefix, version, base_limit):
    """Events needed before banning a subnet of this size, None = never ban."""
    if version == 6:
        return base_limit  # fixed threshold for /64 and smaller
    if prefix > 29:
        return None  # never ban /30, /31 or a single IPv4 address
    # larger IPv4 subnets need proportionally more events
    return max(base_limit, 2 ** (30 - prefix))


def pick_subnets(counts, action, base_limit):
    """Choose the largest subnets whose event count justifies banning them.

    Returns a list of (jail, network, count).
    """
    # aggregate event counts into every network containing each IP
    per_jail = defaultdict(Counter)  # (jail, version) -> {network_str: count}
    for (jail, act, ip), n in counts.items():
        if act != action:
            continue
        version = ip_address(ip).version
        for prefix in range(MAX_PREFIX[version], MIN_PREFIX[version] - 1, -1):
            net = ip_network(f"{ip}/{prefix}", strict=False)
            per_jail[(jail, version)][str(net)] += n

    chosen = []
    for (jail, version), nets in per_jail.items():
        banned = []
        # try the largest subnets first, skip any subnet inside a chosen one
        for prefix in range(MIN_PREFIX[version], MAX_PREFIX[version] + 1):
            for net_str, n in nets.items():
                net = ip_network(net_str)
                if net.prefixlen != prefix:
                    continue
                need = required_count(prefix, version, base_limit)
                if need is None or n < need:
                    continue
                if any(net.subnet_of(b) for b in banned):
                    continue
                banned.append(net)
                chosen.append((jail, net, n))
    return chosen


def geo_lookup(net, out):
    """Log the country of a network, if goiplookup is installed."""
    try:
        result = subprocess.run(
            ["goiplookup", str(net.network_address), "-c"],
            capture_output=True,
        )
        if result.stdout:
            out.write("Geo ip lookup: " + result.stdout.decode(errors="replace"))
    except OSError as e:
        out.write(repr(e) + "\n")


def ban(jail, net, out):
    cmd = f"fail2ban-client set {jail} banip {net}"
    out.write(cmd + "\n")
    try:
        subprocess.run(cmd, shell=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.STDOUT)
    except OSError as e:
        out.write(repr(e) + "\n")
    geo_lookup(net, out)


def main():
    counts = parse_log(LOG_FILE, LOG_LINES)
    with OUT_LOG.open("a", encoding="utf-8") as out:
        out.write(f"logging {datetime.now():%Y %m %d - %H:%M}\n")

        # pass 1: subnets with many "Found" events, banned in their own jail
        seen = set()
        for jail, net, n in pick_subnets(counts, "Found", FOUND_LIMIT):
            if (jail, str(net)) in seen:
                continue
            seen.add((jail, str(net)))
            out.write(f"Found subnet {net}, count: {n}\n")
            ban(jail, net, out)

        # pass 2: subnets with repeated "Ban" events, banned in recidive
        seen = set()
        for jail, net, n in pick_subnets(counts, "Ban", BAN_LIMIT):
            if str(net) in seen:
                continue
            seen.add(str(net))
            out.write(f"Banned subnet {net}, count: {n}\n")
            ban("recidive", net, out)


if __name__ == "__main__":
    main()
