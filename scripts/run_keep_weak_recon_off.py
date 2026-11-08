#!/usr/bin/env python3
"""Keep-weak mid-regime: correlator vs recon_off on all 24 pairs."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from run_tetc_acceptance_battery import (  # noqa: E402
    EXTRA_PAIRS,
    SEED_PAIRS,
    _arm_from_camps,
    _cfg,
    _rebase_b_onto_a,
    _run_corr,
)
from run_tetc_mixture_battery import (  # noqa: E402
    PREFERRED,
    _prefix_gt,
    _resolve_gt,
    discover_pool,
)


def main() -> int:
    print("discovering pool…", flush=True)
    pool = discover_pool(PREFERRED, min_hosts=2, max_events=None)
    pairs = list(SEED_PAIRS)
    for a, b in EXTRA_PAIRS:
        if a in pool and b in pool and (a, b) not in pairs:
            pairs.append((a, b))
    rows = []
    n_c = n_ro = n_cleared = 0
    for i, (a, b) in enumerate(pairs, 1):
        print(f"[kw-recon_off {i}/{len(pairs)}] {a} × {b}", flush=True)
        ua = pool[a]["unsigned"]
        ub = pool[b]["unsigned"]
        ub_ov = _rebase_b_onto_a(
            ua,
            ub,
            offset_seconds=0.0,
            entity_namespace=True,
            keep_weak_shared=True,
            include_machine_accounts=True,
        )
        merged = list(ua) + list(ub_ov)
        a_h = {str(e["host_id"]) for e in ua}
        b_h = {str(e["host_id"]) for e in ub_ov}
        gt_a = _resolve_gt(a, sorted(a_h))
        gt_b = _prefix_gt(
            _resolve_gt(b, [h[2:] for h in sorted(b_h)]), prefix="b-"
        )
        c = _arm_from_camps(
            _run_corr(merged, f"kw{i}c", _cfg(requires_edge=True)),
            a_h,
            b_h,
            gt_a,
            gt_b,
        )
        ro = _arm_from_camps(
            _run_corr(
                merged,
                f"kw{i}ro",
                _cfg(requires_edge=True, recon_enabled=False),
            ),
            a_h,
            b_h,
            gt_a,
            gt_b,
        )
        c_x = bool(c["cross_contam_any"])
        ro_x = bool(ro["cross_contam_any"])
        n_c += int(c_x)
        n_ro += int(ro_x)
        cleared = c_x and not ro_x
        n_cleared += int(cleared)
        rows.append(
            {
                "a": a,
                "b": b,
                "correlator_cross": c_x,
                "recon_off_cross": ro_x,
                "cleared_by_recon_off": cleared,
            }
        )
        print(f"  C={int(c_x)} RO={int(ro_x)}", flush=True)
    out = {
        "n": len(pairs),
        "n_correlator_cross": n_c,
        "n_recon_off_cross": n_ro,
        "n_cleared_by_recon_off": n_cleared,
        "pairs": rows,
        "honesty": (
            "Same keep-weak stitch as mid-regime; recon_multi_enabled=0. "
            "If n_cleared≈0, recon mint does not explain keep-weak Corvex cross."
        ),
    }
    path = ROOT / "reports" / "tetc_keep_weak_recon_off.json"
    path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print("wrote", path, flush=True)
    print(
        f"SUMMARY correlator {n_c}/{len(pairs)} recon_off {n_ro}/{len(pairs)} "
        f"cleared {n_cleared}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
