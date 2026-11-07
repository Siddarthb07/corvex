#!/usr/bin/env python3
"""TETC science battery: B3 sweep, B4 alert-CC, mixture over-merge, store bench.

Writes reports/tetc_science_battery.json. Observe-only; no claim_allowed flip.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Sequence

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from corvex.audit import AuditLog  # noqa: E402
from corvex.baselines import (  # noqa: E402
    B3_ENTITY_MODES,
    B3_WINDOW_SWEEP_SECONDS,
    baseline_alert_cc,
    baseline_window_entity,
)
from corvex.correlator import Correlator, CorrelatorConfig  # noqa: E402
from corvex.eval.step_align import (  # noqa: E402
    load_steps,
    quarantine_proposal_quality,
    score_arms,
)
from corvex.store import Campaign, CampaignStore  # noqa: E402
from run_opensource_attack_eval import (  # noqa: E402
    _convert,
    _correlate,
    _enrollment,
    _sign,
)


def _camp_dicts(camps: Sequence[Campaign]) -> List[Dict[str, Any]]:
    return [c.to_dict() for c in camps]


def _load_unsigned(corpus_name: str) -> tuple[List[Dict[str, Any]], Dict[str, Any]]:
    corpus = ROOT / "labs" / "opensource" / corpus_name
    return _convert(corpus)


def _run_correlator(unsigned: Sequence[Mapping[str, Any]], tag: str) -> Dict[str, Any]:
    hosts = sorted({str(e["host_id"]) for e in unsigned})
    with tempfile.TemporaryDirectory(prefix=f"tetc-{tag}-") as td:
        tdir = Path(td)
        enr = _enrollment(hosts, tdir / "enrollment.json")
        events = _sign(unsigned, enr)
        return _correlate(events, tdir / "run", enr, mode="correlator")


def _run_detector(unsigned: Sequence[Mapping[str, Any]], tag: str) -> List[Dict[str, Any]]:
    hosts = sorted({str(e["host_id"]) for e in unsigned})
    with tempfile.TemporaryDirectory(prefix=f"tetc-det-{tag}-") as td:
        tdir = Path(td)
        enr = _enrollment(hosts, tdir / "enrollment.json")
        events = _sign(unsigned, enr)
        tl = _correlate(events, tdir / "run", enr, mode="detector_only")
        return list(tl.get("campaigns") or [])


def b3_sweep(unsigned: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    rows = []
    for win in B3_WINDOW_SWEEP_SECONDS:
        for mode in B3_ENTITY_MODES:
            camps = baseline_window_entity(unsigned, window_seconds=win, entity_mode=mode)
            multi = [c for c in camps if len(c.host_ids) >= 2]
            rows.append(
                {
                    "window_seconds": win,
                    "entity_mode": mode,
                    "n_multi": len(multi),
                    "n_camps": len(camps),
                    "host_union": sorted({h for c in multi for h in c.host_ids}),
                }
            )
    b4 = baseline_alert_cc(unsigned, window_seconds=600.0)
    return {
        "b3_rows": rows,
        "b4_600s": {
            "n_multi": sum(1 for c in b4 if len(c.host_ids) >= 2),
            "n_camps": len(b4),
        },
    }


def mixture_test(
    a_name: str,
    b_name: str,
    *,
    shift_hours: float = 168.0,
) -> Dict[str, Any]:
    ua, sa = _load_unsigned(a_name)
    ub, sb = _load_unsigned(b_name)
    shift = timedelta(hours=shift_hours)

    def _shift(rows: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
        out = []
        for r in rows:
            row = dict(r)
            ts = str(row.get("ts_utc") or "")
            try:
                if ts.endswith("Z"):
                    ts2 = ts[:-1] + "+00:00"
                else:
                    ts2 = ts
                dt = datetime.fromisoformat(ts2)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                row["ts_utc"] = (dt + shift).strftime("%Y-%m-%dT%H:%M:%SZ")
                row["event_id"] = f"mix-{row.get('event_id')}"
            except ValueError:
                pass
            # prefix hosts to keep disjoint
            hid = str(row["host_id"])
            row["host_id"] = f"b-{hid}"
            row["producer_id"] = f"prod-oss-{row['host_id']}"
            out.append(row)
        return out

    # keep A hosts as-is; shift+prefix B
    merged = list(ua) + _shift(ub)
    corr = _run_correlator(merged, "mix")
    camps = list(corr.get("campaigns") or [])
    multi = [c for c in camps if len(c.get("host_ids") or []) >= 2]
    # B3 on same stream
    b3 = baseline_window_entity(merged, window_seconds=600.0)
    b3_multi = [c for c in b3 if len(c.host_ids) >= 2]
    b4 = baseline_alert_cc(merged, window_seconds=600.0)
    b4_multi = [c for c in b4 if len(c.host_ids) >= 2]
    return {
        "k_gt_campaigns": 2,
        "sources": [a_name, b_name],
        "shift_hours": shift_hours,
        "n_events": len(merged),
        "adapt_stats": {"a": sa, "b": sb},
        "correlator_n_multi": len(multi),
        "b3_n_multi": len(b3_multi),
        "b4_n_multi": len(b4_multi),
        "over_merge_if_n_multi_lt_k": {
            "correlator": len(multi) < 2,
            "b3": len(b3_multi) < 2,
            "b4": len(b4_multi) < 2,
        },
    }


def store_cardinality_bench(cardinalities: Sequence[int]) -> Dict[str, Any]:
    rows = []
    for n in cardinalities:
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            jsonl = CampaignStore(tdir / "c.jsonl")
            sqlite = CampaignStore(tdir / "c.sqlite")
            t0 = time.perf_counter()
            for i in range(n):
                jsonl.upsert(
                    Campaign(
                        campaign_id=f"j-{i}",
                        host_ids=[f"h{i}", f"h{i+1}"],
                        stages=[{"name": "bench"}],
                    )
                )
            j_s = time.perf_counter() - t0
            t1 = time.perf_counter()
            for i in range(n):
                sqlite.upsert(
                    Campaign(
                        campaign_id=f"s-{i}",
                        host_ids=[f"h{i}", f"h{i+1}"],
                        stages=[{"name": "bench"}],
                    )
                )
            s_s = time.perf_counter() - t1
            sqlite.close()
            rows.append(
                {
                    "n_campaigns": n,
                    "jsonl_upsert_s": round(j_s, 4),
                    "sqlite_upsert_s": round(s_s, 4),
                    "jsonl_ups_per_s": round(n / j_s, 1) if j_s else None,
                    "sqlite_ups_per_s": round(n / s_s, 1) if s_s else None,
                }
            )
    return {"rows": rows}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--quick",
        action="store_true",
        help="Skip APT29 day1 (large); use APT3 + sharpsc + empire lateral",
    )
    ap.add_argument("--out", type=Path, default=ROOT / "reports" / "tetc_science_battery.json")
    args = ap.parse_args()

    if args.quick:
        sweep_ids = [
            "otrf-caldera-apt3-day1",
            "otrf-covenant-sharpsc-start-dcerpc-smb-svcctl",
            "otrf-empire-psexec",
        ]
        mix_pair = (
            "otrf-caldera-apt3-day1",
            "otrf-covenant-sharpsc-start-dcerpc-smb-svcctl",
        )
    else:
        sweep_ids = [
            "otrf-apt29-day1",
            "otrf-caldera-apt3-day1",
            "otrf-covenant-sharpsc-start-dcerpc-smb-svcctl",
        ]
        mix_pair = ("otrf-apt29-day1", "otrf-caldera-apt3-day1")

    report: Dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "honesty": "Lab purple-team only. Not enterprise. Step GT is author-curated public anchors.",
        "mode": "quick" if args.quick else "full",
        "b3_sweeps": {},
        "arm_compare": {},
        "mixture": None,
        "step_align": None,
        "store_bench": store_cardinality_bench([20, 200, 1000]),
    }

    step_doc = json.loads(
        (ROOT / "fixtures" / "attack_evals_step_gt.json").read_text(encoding="utf-8")
    )
    steps = load_steps(step_doc)

    for cid in sweep_ids:
        print("sweep", cid, flush=True)
        unsigned, stats = _load_unsigned(cid)
        report["b3_sweeps"][cid] = {
            "adapt": {
                "adapted": stats.get("adapted"),
                "skipped": stats.get("skipped"),
                "skip_rate": round(
                    float(stats.get("skipped") or 0)
                    / max(1, float(stats.get("adapted") or 0) + float(stats.get("skipped") or 0)),
                    4,
                ),
            },
            **b3_sweep(unsigned),
        }
        corr = _run_correlator(unsigned, cid)
        det = _run_detector(unsigned, cid)
        b3 = _camp_dicts(baseline_window_entity(unsigned, window_seconds=600.0))
        b4 = _camp_dicts(baseline_alert_cc(unsigned, window_seconds=600.0))
        arm_camps = {
            "correlator": list(corr.get("campaigns") or []),
            "detector_only": det,
            "b3": b3,
            "b4": b4,
        }
        report["arm_compare"][cid] = {
            "n_multi": {k: sum(1 for c in v if len(c.get("host_ids") or []) >= 2) for k, v in arm_camps.items()},
            "step_align": score_arms(steps, arm_camps, window_seconds=9e9),
        }
        # quarantine proposals from reconstruction if present — correlator path only
        # approximate: propose first host of each multi camp as cut point
        proposals = []
        for c in arm_camps["correlator"]:
            hs = list(c.get("host_ids") or [])
            if len(hs) >= 2:
                proposals.append({"host_id": hs[0]})
        report["arm_compare"][cid]["quarantine_quality"] = quarantine_proposal_quality(
            proposals, steps
        )

    print("mixture", mix_pair, flush=True)
    report["mixture"] = mixture_test(*mix_pair)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("wrote", args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
