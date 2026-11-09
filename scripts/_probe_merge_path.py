#!/usr/bin/env python3
"""Inspect whether exfil/dns/auth timed components already mix A/B."""
from __future__ import annotations

import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from corvex.correlator import _connected_host_components, _event_ts, _dns_apex
from corvex.net_noise import is_ambient_dst, is_fleet_peer, canon_fleet_peer
from run_tetc_acceptance_battery import _rebase_b_onto_a
from run_tetc_mixture_battery import _load_unsigned

ua, _ = _load_unsigned("otrf-caldera-apt3-day1")
ub, _ = _load_unsigned("otrf-covenant-psremoting")
ubn = _rebase_b_onto_a(ua, ub, offset_seconds=0.0, entity_namespace=True)
merged = list(ua) + list(ubn)
a_hosts = {str(e["host_id"]) for e in ua}
b_hosts = {str(e["host_id"]) for e in ubn}
all_hosts = {str(e["host_id"]) for e in merged}
window = 600.0

user_timed = defaultdict(list)
user_hops = defaultdict(list)
exfil_timed = defaultdict(list)
dns_timed = defaultdict(list)
for ev in merged:
    host = str(ev["host_id"])
    ts = _event_ts(ev)
    ptype = ev.get("payload_type")
    payload = ev.get("payload") or {}
    if ptype == "auth":
        user = str(payload.get("user") or "")
        if user and ts is not None:
            user_timed[user].append((ts, host))
            src = str(payload.get("src") or "")
            if is_fleet_peer(src, host, all_hosts):
                peer = canon_fleet_peer(src, all_hosts)
                user_timed[user].append((ts, peer))
                user_hops[user].append((peer, host))
                all_hosts.add(peer)
    if ptype == "net_conn" and payload.get("egress"):
        dst = str(payload.get("dst_ip") or "")
        nbytes = int(payload.get("bytes") or 0)
        if dst and not is_ambient_dst(dst) and 0 < nbytes <= 50000 and ts is not None:
            exfil_timed[dst].append((ts, host))
    if ptype == "dns":
        apex = _dns_apex(str(payload.get("query") or ""))
        if apex and ts is not None:
            dns_timed[apex].append((ts, host))

print("fleet after hops", sorted(all_hosts))
print("extra peers", sorted(all_hosts - a_hosts - b_hosts))

def report(label, timed_map):
    n = 0
    for key, timed in timed_map.items():
        for group in _connected_host_components(timed, window):
            hosts = {h for _, h in group}
            if hosts & a_hosts and hosts & b_hosts:
                n += 1
                print(label, key, "MIX", sorted(hosts))
    if n == 0:
        print(label, "no mixed components")

report("user", user_timed)
report("exfil", exfil_timed)
report("dns", dns_timed)
# hop edges crossing A/B
cross_hops = []
for user, edges in user_hops.items():
    for a, b in edges:
        if (a in a_hosts and b in b_hosts) or (a in b_hosts and b in a_hosts):
            cross_hops.append((user, a, b))
print("cross hops", cross_hops[:20], "n", len(cross_hops))
