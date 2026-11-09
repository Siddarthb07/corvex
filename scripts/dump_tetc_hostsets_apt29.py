#!/usr/bin/env python3
"""Dump per-camp host sets (Empire + APT3+sharpsc stitch) and APT29 B3 4x4 grids.

Observe-only. Writes reports/tetc_hostsets_apt29_grid.json for the TETC paper.
"""

from __future__ import annotations

import json
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Sequence

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from corvex.baselines import baseline_alert_cc, baseline_window_entity  # noqa: E402
from run_opensource_attack_eval import _convert, _correlate, _enrollment, _sign  # noqa: E402
from run_tetc_science_battery import _load_unsigned, b3_sweep  # noqa: E402


def _multi_sets(camps: Sequence[Mapping[str, Any]]) -> List[List[str]]:
    out: List[List[str]] = []
    for c in camps:
        hs = sorted({str(h) for h in (c.get("host_ids") or [])})
        if len(hs) >= 2:
            out.append(hs)
    return out


def _arm_hostsets(unsigned: Sequence[Mapping[str, Any]], tag: str) -> Dict[str, Any]:
    hosts = sorted({str(e["host_id"]) for e in unsigned})
    with tempfile.TemporaryDirectory(prefix=f"tetc-hs-{tag}-") as td:
        tdir = Path(td)
        enr = _enrollment(hosts, tdir / "enrollment.json")
        events = _sign(unsigned, enr)
        corr = _correlate(events, tdir / "corr", enr, mode="correlator")
        det = _correlate(events, tdir / "det", enr, mode="detector_only")
    b3 = [c.to_dict() for c in baseline_window_entity(unsigned, window_seconds=600.0)]
    b4 = [c.to_dict() for c in baseline_alert_cc(unsigned, window_seconds=600.0)]
    arms = {
        "correlator": list(corr.get("campaigns") or []),
        "detector_only": list(det.get("campaigns") or []),
        "b3_all_600s": b3,
        "b4_600s": b4,
    }
    return {
        "n_multi": {k: len(_multi_sets(v)) for k, v in arms.items()},
        "multi_host_sets": {k: _multi_sets(v) for k, v in arms.items()},
    }


def _adapt_block(stats: Mapping[str, Any]) -> Dict[str, Any]:
    adapted = float(stats.get("adapted") or 0)
    skipped = float(stats.get("skipped") or 0)
    return {
        "adapted": stats.get("adapted"),
        "skipped": stats.get("skipped"),
        "skip_rate": round(skipped / max(1.0, adapted + skipped), 4),
        "by_channel": stats.get("by_channel"),
    }


def _shift_b(rows: Sequence[Mapping[str, Any]], hours: float = 168.0) -> List[Dict[str, Any]]:
    shift = timedelta(hours=hours)
    out: List[Dict[str, Any]] = []
    for r in rows:
        row = dict(r)
        ts = str(row.get("ts_utc") or "")
        try:
            ts2 = ts[:-1] + "+00:00" if ts.endswith("Z") else ts
            dt = datetime.fromisoformat(ts2)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            row["ts_utc"] = (dt + shift).strftime("%Y-%m-%dT%H:%M:%SZ")
            row["event_id"] = f"mix-{row.get('event_id')}"
        except ValueError:
            pass
        hid = str(row["host_id"])
        row["host_id"] = f"b-{hid}"
        row["producer_id"] = f"prod-oss-{row['host_id']}"
        out.append(row)
    return out


def main() -> int:
    out: Dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "honesty": "Lab purple-team only. Per-camp host sets + APT29 B3 grids for TETC revision.",
    }

    for cid in ("otrf-apt29-day1", "otrf-apt29-day2"):
        print(cid, "B3 grid + arms", flush=True)
        unsigned, stats = _load_unsigned(cid)
        out[cid] = {
            "adapt": _adapt_block(stats),
            "b3_sweep": b3_sweep(unsigned),
            "arms": _arm_hostsets(unsigned, cid.replace("otrf-", "")),
        }

    print("Empire PsExec host sets", flush=True)
    emp_u, emp_st = _load_unsigned("otrf-empire-psexec")
    out["otrf-empire-psexec"] = {
        "adapt": _adapt_block(emp_st),
        "arms": _arm_hostsets(emp_u, "empire"),
    }

    for cid in (
        "otrf-caldera-apt3-day1",
        "otrf-covenant-sharpsc-start-dcerpc-smb-svcctl",
    ):
        print(cid, "channel mass", flush=True)
        _, st = _load_unsigned(cid)
        out[cid] = {"adapt": _adapt_block(st)}

    print("mixture APT3+sharpsc host sets", flush=True)
    ua, sa = _load_unsigned("otrf-caldera-apt3-day1")
    ub, sb = _load_unsigned("otrf-covenant-sharpsc-start-dcerpc-smb-svcctl")
    merged = list(ua) + _shift_b(ub)
    a_side = {str(e["host_id"]) for e in ua}
    b_side = {str(e["host_id"]) for e in _shift_b(ub)}
    arms = _arm_hostsets(merged, "mixture")
    cross = {
        arm: [bool(set(s) & a_side) and bool(set(s) & b_side) for s in sets]
        for arm, sets in arms["multi_host_sets"].items()
    }
    out["mixture_apt3_sharpsc"] = {
        "n_events": len(merged),
        "a_hosts": sorted(a_side),
        "b_hosts": sorted(b_side),
        "adapt_a": _adapt_block(sa),
        "adapt_b": _adapt_block(sb),
        "arms": arms,
        "cross_168h_membership": cross,
    }

    path = ROOT / "reports" / "tetc_hostsets_apt29_grid.json"
    path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print("wrote", path, flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
