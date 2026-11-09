#!/usr/bin/env python3
"""Quick check: time-only vs entity-gated vs recon-off at offset 0."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from run_tetc_acceptance_battery import _cfg, _rebase_b_onto_a, _arm_from_camps
from run_tetc_mixture_battery import (
    _load_unsigned,
    _prefix_gt,
    _resolve_gt,
    _run_corr,
)

ua, _ = _load_unsigned("otrf-caldera-apt3-day1")
ub, _ = _load_unsigned("otrf-covenant-sharpsc-start-dcerpc-smb-svcctl")
ubn = _rebase_b_onto_a(ua, ub, offset_seconds=0.0, entity_namespace=True)
merged = list(ua) + list(ubn)
a_hosts = {str(e["host_id"]) for e in ua}
b_hosts = {str(e["host_id"]) for e in ubn}
gt_a = _resolve_gt("otrf-caldera-apt3-day1", sorted(a_hosts))
gt_b = _prefix_gt(
    _resolve_gt(
        "otrf-covenant-sharpsc-start-dcerpc-smb-svcctl",
        [h[2:] for h in sorted(b_hosts)],
    ),
    prefix="b-",
)
for name, cfg in [
    ("time_only", _cfg(requires_edge=False)),
    ("entity_gated", _cfg(requires_edge=True)),
    ("recon_off", _cfg(requires_edge=True, recon_enabled=False)),
]:
    arm = _arm_from_camps(
        _run_corr(merged, name, cfg), a_hosts, b_hosts, gt_a, gt_b
    )
    print(
        name,
        "cross",
        arm["cross_contam_any"],
        "C",
        arm["C_unique"],
        "sets",
        arm["multi_host_sets_unique"],
    )
