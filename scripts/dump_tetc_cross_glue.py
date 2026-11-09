#!/usr/bin/env python3
"""Dump camp-recon-multi evidence for all four locked Corvex cross pairs."""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from corvex.correlator import CorrelatorConfig  # noqa: E402
from run_opensource_attack_eval import _correlate, _enrollment, _sign  # noqa: E402
from run_tetc_mixture_battery import _load_unsigned, _shift_b  # noqa: E402

# Locked paper cross pairs (Table sets / abstract).
CROSS_PAIRS: List[Tuple[str, str]] = [
    ("otrf-caldera-apt3-day1", "otrf-empire-psexec"),
    ("otrf-caldera-apt3-day1", "otrf-covenant-psremoting"),
    ("otrf-covenant-dcsync", "otrf-empire-psexec"),
    ("otrf-apt29-day2", "otrf-empire-psexec"),
]


def _short(name: str) -> str:
    return (
        name.replace("otrf-caldera-apt3-day1", "APT3")
        .replace("otrf-apt29-day2", "APT29d2")
        .replace("otrf-covenant-psremoting", "psremoting")
        .replace("otrf-empire-psexec", "PsExec")
        .replace("otrf-covenant-dcsync", "dcsync")
    )


def _dump_pair(a: str, b: str, shift: float = 0.0) -> Dict[str, Any]:
    ua, _ = _load_unsigned(a)
    ub, _ = _load_unsigned(b)
    ub = _shift_b(ub, shift)
    a_hosts = {str(e["host_id"]) for e in ua}
    b_hosts = {str(e["host_id"]) for e in ub}
    merged = list(ua) + list(ub)
    fleet_n = len(a_hosts | b_hosts)
    fanout_bar = max(4, fleet_n - 1)

    hosts = sorted(a_hosts | b_hosts)
    with tempfile.TemporaryDirectory(prefix="tetc-cross-") as td:
        tdir = Path(td)
        enr = _enrollment(hosts, tdir / "enrollment.json")
        events = _sign(merged, enr)
        tl = _correlate(
            events, tdir / "run", enr, mode="correlator", config=CorrelatorConfig()
        )
        camps = list(tl.get("campaigns") or [])

    cross_camps = []
    for c in camps:
        hs = sorted({str(h) for h in (c.get("host_ids") or [])})
        if len(hs) < 2:
            continue
        if not (set(hs) & a_hosts and set(hs) & b_hosts):
            continue
        stages = [str(s.get("name") or "") for s in (c.get("stages") or [])]
        stage_set = sorted({s for s in stages if s})
        cross_camps.append(
            {
                "hosts": hs,
                "n_hosts": len(hs),
                "stage_names": stage_set,
                "stages_only_recon_fanout": stage_set == ["recon_fanout"],
                "includes_b_workstation6": "b-workstation6" in hs,
                # Campaign objects do not serialize t0/t1; recon-multi is minted
                # with (None, None) in correlator.py before Campaign().
                "campaign_times_serialized": (
                    c.get("first_seen"),
                    c.get("last_seen"),
                ),
            }
        )

    return {
        "a": a,
        "b": b,
        "label": f"{_short(a)}x{_short(b)}",
        "fleet_n": fleet_n,
        "fanout_bar": fanout_bar,
        "min_hosts": 2,
        "n_camps_total": len(camps),
        "cross_camps": cross_camps,
        "all_cross_are_recon_only": bool(cross_camps)
        and all(x["stages_only_recon_fanout"] for x in cross_camps),
        "all_cross_include_b_ws6": bool(cross_camps)
        and all(x["includes_b_workstation6"] for x in cross_camps),
    }


def main() -> int:
    rows = []
    for a, b in CROSS_PAIRS:
        print(f"dumping {_short(a)} x {_short(b)} …", flush=True)
        row = _dump_pair(a, b, 0.0)
        rows.append(row)
        print(
            f"  fanout_bar={row['fanout_bar']} cross={len(row['cross_camps'])} "
            f"recon_only={row['all_cross_are_recon_only']} "
            f"b_ws6={row['all_cross_include_b_ws6']}",
            flush=True,
        )
        for c in row["cross_camps"]:
            print(f"    hosts={c['hosts']} stages={c['stage_names']}", flush=True)

    report = {
        "honesty": (
            "Diagnoses locked TETC cross pairs. camp-recon-multi is minted in "
            "correlator.py with (t0,t1)=(None,None) when "
            "min_hosts <= |recon_hosts| < fanout_bar."
        ),
        "pairs": rows,
        "summary": {
            "n_pairs": len(rows),
            "all_pairs_recon_only_cross": all(r["all_cross_are_recon_only"] for r in rows),
            "all_pairs_b_ws6": all(r["all_cross_include_b_ws6"] for r in rows),
        },
    }
    out = ROOT / "reports" / "tetc_cross_glue_diag.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("wrote", out)
    print("summary", report["summary"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
