#!/usr/bin/env python3
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from corvex.correlator import CorrelatorConfig
from run_tetc_acceptance_battery import _arm_from_camps, _cfg, _rebase_b_onto_a
from run_tetc_mixture_battery import (
    _load_unsigned,
    _prefix_gt,
    _resolve_gt,
    _run_corr,
)

ua, _ = _load_unsigned("otrf-caldera-apt3-day1")
ub, _ = _load_unsigned("otrf-covenant-psremoting")
ubn = _rebase_b_onto_a(ua, ub, offset_seconds=0.0, entity_namespace=True)
merged = list(ua) + list(ubn)
a_hosts = {str(e["host_id"]) for e in ua}
b_hosts = {str(e["host_id"]) for e in ubn}
gt_a = _resolve_gt("otrf-caldera-apt3-day1", sorted(a_hosts))
gt_b = _prefix_gt(
    _resolve_gt("otrf-covenant-psremoting", [h[2:] for h in sorted(b_hosts)]),
    prefix="b-",
)
cfgs = [
    ("time_only", _cfg(requires_edge=False)),
    ("entity_gated", _cfg(requires_edge=True)),
    ("recon_off", _cfg(requires_edge=True, recon_enabled=False)),
    (
        "no_cross_host",
        CorrelatorConfig(
            recon_multi_enabled=False,
            recon_multi_requires_edge=True,
            cross_host_enabled=False,
        ),
    ),
]
for name, cfg in cfgs:
    camps = _run_corr(merged, name, cfg)
    arm = _arm_from_camps(camps, a_hosts, b_hosts, gt_a, gt_b)
    print(name, "cross", arm["cross_contam_any"], "C", arm["C_unique"])
    for s in arm["multi_host_sets_unique"]:
        print(" ", s)
    for c in camps:
        hs = set(c.get("host_ids") or [])
        if hs & a_hosts and hs & b_hosts:
            print(
                "  CROSS stages",
                [st.get("name") for st in (c.get("stages") or [])],
                "hosts",
                sorted(hs),
            )
