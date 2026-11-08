#!/usr/bin/env python3
"""Sleeper on/off on the APT3+sharpsc +168h stitch. Observe-only."""

from __future__ import annotations

import json
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Sequence, Tuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from corvex.audit import AuditLog  # noqa: E402
from corvex.correlator import Correlator, CorrelatorConfig  # noqa: E402
from corvex.store import CampaignStore  # noqa: E402
from run_opensource_attack_eval import _convert, _enrollment, _sign  # noqa: E402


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


def _multi_sets(camps: Sequence[Mapping[str, Any]]) -> List[Tuple[str, ...]]:
    sets: List[Tuple[str, ...]] = []
    for c in camps:
        hs = tuple(sorted({str(h) for h in (c.get("host_ids") or [])}))
        if len(hs) >= 2:
            sets.append(hs)
    return sets


def main() -> int:
    ua, _ = _convert(ROOT / "labs" / "opensource" / "otrf-caldera-apt3-day1")
    ub, _ = _convert(
        ROOT / "labs" / "opensource" / "otrf-covenant-sharpsc-start-dcerpc-smb-svcctl"
    )
    merged = list(ua) + _shift_b(ub)
    a_side = {str(e["host_id"]) for e in ua}
    b_side = {str(e["host_id"]) for e in _shift_b(ub)}
    hosts = sorted({str(e["host_id"]) for e in merged})

    out: Dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "shift_hours": 168,
        "n_events": len(merged),
        "variants": {},
    }
    with tempfile.TemporaryDirectory(prefix="stitch-sleeper-") as td:
        tdir = Path(td)
        enr = _enrollment(hosts, tdir / "enr.json")
        events = _sign(merged, enr)
        variants = {
            "default": CorrelatorConfig(),
            "sleeper_0": CorrelatorConfig(sleeper_resume_seconds=0),
            "sleeper_14d": CorrelatorConfig(sleeper_resume_seconds=14 * 24 * 3600),
        }
        for name, cfg in variants.items():
            store = CampaignStore(tdir / f"{name}.jsonl")
            audit = AuditLog(tdir / f"{name}-a.jsonl")
            Correlator(store, audit, config=cfg, enrollment=enr).ingest(list(events))
            camps = [c.to_dict() for c in store.all()]
            ms = _multi_sets(camps)
            uniq = sorted(set(ms))
            cross = [bool(set(s) & a_side) and bool(set(s) & b_side) for s in ms]
            out["variants"][name] = {
                "n_multi": len(ms),
                "n_unique_host_sets": len(uniq),
                "sets": [list(s) for s in ms],
                "unique_sets": [list(s) for s in uniq],
                "cross_168h": cross,
                "any_cross": any(cross),
            }

    path = ROOT / "reports" / "tetc_stitch_sleeper_ablation.json"
    path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(out["variants"], indent=2))
    print("wrote", path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
