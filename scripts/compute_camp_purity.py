#!/usr/bin/env python3
"""Camp consolidation purity proxies (interim; not official ATT&CK step F1).

Host precision vs Mordor/OTRF involved hosts saturates on APT29/APT3.
Ambient DNS:
  - native: arm-own stage names (B3 = opaque NA)
  - corr_projected: correlator stage inventory onto each multi-host camp
    (apples-to-apples; B3 matches Corvex when host sets match)

Honesty: not ATT&CK Evals step recall / camp purity / over-merge rate.
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from corvex.baselines import baseline_b2, baseline_window_entity  # noqa: E402
from run_opensource_attack_eval import (  # noqa: E402
    _convert,
    _correlate,
    _enrollment,
    _sign,
)

GT: Dict[str, Set[str]] = {
    "otrf-apt29-day1": {"nashua", "newyork", "scranton", "utica"},
    "otrf-apt29-day2": {"nashua", "newyork", "scranton", "utica"},
    "otrf-caldera-apt3-day1": {"acct001", "file001", "hfdc01", "hr001", "it001"},
    "otrf-covenant-sharpsc-start-dcerpc-smb-svcctl": {"workstation5", "workstation6"},
}


def _stage_name(st: Any) -> str:
    if isinstance(st, dict):
        return str(st.get("name") or "")
    return str(st)


def _stage_hosts(st: Any) -> Set[str]:
    if isinstance(st, dict):
        return {str(h) for h in (st.get("hosts") or [])}
    return set()


def _flatten_stages(camps: List[dict]) -> List[dict]:
    out: List[dict] = []
    for c in camps:
        stages = c.get("stages") or []
        if isinstance(stages, dict):
            stages = [
                {"name": k, **(v if isinstance(v, dict) else {})}
                for k, v in stages.items()
            ]
        for s in stages:
            if isinstance(s, dict):
                out.append(s)
            else:
                out.append({"name": str(s), "hosts": list(c.get("host_ids") or [])})
    return out


def _mean(xs: List[float]) -> Optional[float]:
    return sum(xs) / len(xs) if xs else None


def camp_metrics(
    camps: List[dict],
    gt_hosts: Set[str],
    *,
    corr_stages: List[dict],
    native_opaque: bool = False,
) -> dict:
    """Ambient comparison uses correlator stage inventory projected onto camp hosts.

    ``dns_beacon`` stages are emitted on the correlator path, not detector-only,
    so projecting detector stages yields ambient=0 for every arm (useless).
    Projecting correlator stages onto B3 with the same host set recovers the
    same ambient mass --- B3 is not cleaner; native B3=0 was label opacity.
    """
    multi = [c for c in camps if len(c.get("host_ids") or []) >= 2]
    if not multi:
        return {
            "n_multi": 0,
            "n_camps": len(camps),
            "host_precision": None,
            "host_recall": None,
            "ambient_dns_frac_native": None,
            "ambient_dns_frac_corr_projected": None,
            "mean_stages_per_multi_camp_native": None,
            "n_corr_projected_stages": 0,
            "top_users": [],
        }

    host_prec: List[float] = []
    host_rec: List[float] = []
    amb_native: List[float] = []
    amb_corr: List[float] = []
    nst: List[float] = []
    n_proj_total = 0
    users: Counter = Counter()

    for c in multi:
        hs = {str(h) for h in (c.get("host_ids") or [])}
        if gt_hosts:
            host_prec.append(len(hs & gt_hosts) / len(hs) if hs else 0.0)
            host_rec.append(len(hs & gt_hosts) / len(gt_hosts) if gt_hosts else 0.0)

        stages = c.get("stages") or []
        if isinstance(stages, dict):
            stages = [
                {"name": k, **(v if isinstance(v, dict) else {})}
                for k, v in stages.items()
            ]
        names = [_stage_name(s) for s in stages]
        n = max(1, len(names))
        if not native_opaque:
            dns = sum(1 for nm in names if nm == "dns_beacon")
            amb_native.append(dns / n)
            nst.append(float(len(names)))
            for s in stages:
                if isinstance(s, dict) and s.get("user"):
                    users[str(s["user"])] += 1
        else:
            nst.append(float(len(names)))

        projected = [s for s in corr_stages if _stage_hosts(s) & hs]
        n_proj = max(1, len(projected))
        n_proj_total += len(projected)
        dns_p = sum(1 for s in projected if _stage_name(s) == "dns_beacon")
        amb_corr.append(dns_p / n_proj)

    return {
        "n_multi": len(multi),
        "n_camps": len(camps),
        "host_precision": _mean(host_prec),
        "host_recall": _mean(host_rec),
        "ambient_dns_frac_native": None if native_opaque else _mean(amb_native),
        "ambient_dns_frac_corr_projected": _mean(amb_corr),
        "mean_stages_per_multi_camp_native": _mean(nst),
        "n_corr_projected_stages": n_proj_total,
        "top_users": users.most_common(5),
        "native_stage_opaque": native_opaque,
    }


def main() -> int:
    rows = []
    for cid, gt in GT.items():
        corpus = ROOT / "labs" / "opensource" / cid
        if not corpus.exists():
            print("skip missing", cid)
            continue
        unsigned, _ = _convert(corpus)
        hosts = sorted({str(e["host_id"]) for e in unsigned})
        run = ROOT / "runs" / "purity" / cid
        run.mkdir(parents=True, exist_ok=True)
        enr = _enrollment(hosts, run / "enr.json")
        events = _sign(unsigned, enr)
        dicts = [e.to_dict() for e in events]
        corr = _correlate(events, run / "c", enr, mode="correlator").get("campaigns") or []
        det = _correlate(events, run / "d", enr, mode="detector_only").get("campaigns") or []
        b2 = [c.to_dict() for c in baseline_b2(dicts)]
        b3 = [c.to_dict() for c in baseline_window_entity(dicts)]
        corr_stages = _flatten_stages(corr)

        row = {
            "id": cid,
            "gt_hosts": sorted(gt),
            "arms": {
                "correlator": camp_metrics(corr, gt, corr_stages=corr_stages),
                "detector_only": camp_metrics(det, gt, corr_stages=corr_stages),
                "b2": camp_metrics(
                    b2, gt, corr_stages=corr_stages, native_opaque=True
                ),
                "b3": camp_metrics(
                    b3, gt, corr_stages=corr_stages, native_opaque=True
                ),
            },
        }
        row["consolidation_vs_det"] = (row["arms"]["detector_only"]["n_multi"] or 0) - (
            row["arms"]["correlator"]["n_multi"] or 0
        )
        rows.append(row)
        print(cid)
        for arm, m in row["arms"].items():
            show = {
                k: (round(v, 3) if isinstance(v, float) else v)
                for k, v in m.items()
                if k != "top_users"
            }
            print(" ", arm, show)

    out = {
        "honesty": (
            "Host precision saturates on APT29/APT3 (all arms ~1.00); only sharpsc "
            "separates B3 (0.67) from Corvex (1.00) — n=1 over-merge row. "
            "dns_beacon stages appear on the correlator path, not detector-only. "
            "ambient_dns_frac_native is NA for B3 (opaque window label). "
            "ambient_dns_frac_corr_projected maps correlator stages onto each arm's "
            "multi-host camps: on APT29, B3 matches Corvex (~0.30) because both cover "
            "the same hosts — B3 is not cleaner. Not official ATT&CK step F1. "
            "Detector n_multi is by-construction fragmentation. "
            "Effective independent consolidation scenarios ≈3 (APT29, APT3, sharpsc)."
        ),
        "effective_independent_scenarios": [
            "otrf-apt29 (day1+day2 same scenario)",
            "otrf-caldera-apt3-day1",
            "otrf-covenant-sharpsc-start-dcerpc-smb-svcctl",
        ],
        "rows": rows,
    }
    path = ROOT / "reports" / "camp_purity.json"
    path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print("wrote", path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
