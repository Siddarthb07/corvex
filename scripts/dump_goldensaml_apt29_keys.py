#!/usr/bin/env python3
"""Dump Golden SAML multi-host sets (corr/det) and APT29 day1/day2 detector keys."""

from __future__ import annotations

import json
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Sequence, Set, Tuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from run_opensource_attack_eval import _convert, _correlate, _enrollment, _sign  # noqa: E402


def _multi_sets(camps: Sequence[Mapping[str, Any]]) -> List[List[str]]:
    out: List[List[str]] = []
    for c in camps:
        hs = sorted({str(h) for h in (c.get("host_ids") or [])})
        if len(hs) >= 2:
            out.append(hs)
    return out


def _unique(sets: Sequence[Sequence[str]]) -> List[List[str]]:
    return [list(s) for s in sorted({tuple(s) for s in sets})]


def _arm(unsigned: Sequence[Mapping[str, Any]], tag: str) -> Dict[str, Any]:
    hosts = sorted({str(e["host_id"]) for e in unsigned})
    with tempfile.TemporaryDirectory(prefix=f"gs-{tag}-") as td:
        tdir = Path(td)
        enr = _enrollment(hosts, tdir / "enr.json")
        events = _sign(unsigned, enr)
        corr = _correlate(events, tdir / "c", enr, mode="correlator")
        det = _correlate(events, tdir / "d", enr, mode="detector_only")
    c_sets = _multi_sets(list(corr.get("campaigns") or []))
    d_sets = _multi_sets(list(det.get("campaigns") or []))
    # detector keys if present
    det_keys: List[str] = []
    for c in list(det.get("campaigns") or []):
        k = c.get("detector_key") or c.get("key") or c.get("campaign_id")
        if k is not None:
            det_keys.append(str(k))
        hs = list(c.get("host_ids") or [])
        if len(hs) >= 2:
            # also try stages
            pass
    return {
        "hosts_observed": hosts,
        "corr": {
            "n_multi": len(c_sets),
            "n_unique": len(_unique(c_sets)),
            "sets": c_sets,
            "unique_sets": _unique(c_sets),
        },
        "det": {
            "n_multi": len(d_sets),
            "n_unique": len(_unique(d_sets)),
            "sets": d_sets,
            "unique_sets": _unique(d_sets),
            "campaign_ids": [
                str(c.get("campaign_id"))
                for c in list(det.get("campaigns") or [])
                if len(c.get("host_ids") or []) >= 2
            ],
        },
        "host_cov_corr": set(hosts).issubset(
            {h for s in c_sets for h in s}
        )
        if c_sets
        else False,
        "host_cov_det": set(hosts).issubset({h for s in d_sets for h in s})
        if d_sets
        else False,
    }


def _det_key_multiset(unsigned: Sequence[Mapping[str, Any]], tag: str) -> List[str]:
    hosts = sorted({str(e["host_id"]) for e in unsigned})
    with tempfile.TemporaryDirectory(prefix=f"dk-{tag}-") as td:
        tdir = Path(td)
        enr = _enrollment(hosts, tdir / "enr.json")
        events = _sign(unsigned, enr)
        det = _correlate(events, tdir / "d", enr, mode="detector_only")
    keys: List[str] = []
    for c in list(det.get("campaigns") or []):
        if len(c.get("host_ids") or []) < 2:
            continue
        # prefer stage/detector naming fields
        key = (
            c.get("detector")
            or c.get("detector_key")
            or c.get("alert_key")
            or c.get("campaign_id")
        )
        keys.append(str(key))
    return sorted(keys)


def main() -> int:
    out: Dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "honesty": "Lab only. Unique-set cardinality for card consistency.",
    }
    print("goldensaml", flush=True)
    gs_u, gs_st = _convert(ROOT / "labs" / "opensource" / "otrf-goldensaml-windows")
    out["otrf-goldensaml-windows"] = {
        "adapt": {
            "adapted": gs_st.get("adapted"),
            "skipped": gs_st.get("skipped"),
        },
        "arms": _arm(gs_u, "gsaml"),
    }

    print("apt29 detector keys", flush=True)
    d1_u, _ = _convert(ROOT / "labs" / "opensource" / "otrf-apt29-day1")
    d2_u, _ = _convert(ROOT / "labs" / "opensource" / "otrf-apt29-day2")
    k1 = _det_key_multiset(d1_u, "d1")
    k2 = _det_key_multiset(d2_u, "d2")
    out["otrf-apt29-detector-keys"] = {
        "day1_n_multi": len(k1),
        "day2_n_multi": len(k2),
        "day1_keys": k1,
        "day2_keys": k2,
        "same_multiset": k1 == k2,
        "intersection": sorted(set(k1) & set(k2)),
        "only_day1": sorted(set(k1) - set(k2)),
        "only_day2": sorted(set(k2) - set(k1)),
    }

    # Empire unique under same rule
    print("empire unique", flush=True)
    emp_u, _ = _convert(ROOT / "labs" / "opensource" / "otrf-empire-psexec")
    out["otrf-empire-psexec"] = _arm(emp_u, "empire")

    path = ROOT / "reports" / "tetc_unique_card_dump.json"
    path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(out["otrf-apt29-detector-keys"], indent=2)[:1500])
    print("goldensaml", json.dumps(out["otrf-goldensaml-windows"]["arms"], indent=2)[:1500])
    print("empire", json.dumps(out["otrf-empire-psexec"], indent=2)[:1200])
    print("wrote", path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
