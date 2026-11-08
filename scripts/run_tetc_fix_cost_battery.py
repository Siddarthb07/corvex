#!/usr/bin/env python3
"""Fix-cost / recall regression: recon_multi_requires_edge on vs off.

OTRF single-capture host coverage + Protocol S (sealed) / Protocol B
(breaktest) F1 under both mints. Observe-only; no claim_allowed flip.

  python scripts/run_tetc_fix_cost_battery.py
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from corvex.correlator import CorrelatorConfig  # noqa: E402
from run_tetc_mixture_battery import (  # noqa: E402
    HOST_GT,
    _multi_sets_from_camps,
    _resolve_gt,
    _run_corr,
    _singleton_sets_from_camps,
    discover_pool,
)

SINGLES = [
    "otrf-apt29-day1",
    "otrf-apt29-day2",
    "otrf-caldera-apt3-day1",
    "otrf-empire-psexec",
    "otrf-covenant-sharpsc-start-dcerpc-smb-svcctl",
]


def _host_cov(multi: Sequence[Sequence[str]], inventory: Set[str]) -> Dict[str, Any]:
    covered: Set[str] = set()
    for s in multi:
        covered |= set(s)
    hit = covered & inventory
    return {
        "n_inventory": len(inventory),
        "n_covered": len(hit),
        "host_coverage": round(len(hit) / max(1, len(inventory)), 4),
        "missing": sorted(inventory - hit),
    }


def _score_single(
    unsigned: Sequence[Mapping[str, Any]],
    corpus_id: str,
    *,
    requires_edge: bool,
    tag: str,
    recon_enabled: bool = True,
) -> Dict[str, Any]:
    cfg = CorrelatorConfig(
        recon_multi_time_bound=True,
        recon_multi_requires_edge=requires_edge,
        recon_multi_enabled=recon_enabled,
    )
    camps = _run_corr(unsigned, tag, cfg)
    multi = _multi_sets_from_camps(camps)
    singles = _singleton_sets_from_camps(camps)
    inventory = {str(e["host_id"]) for e in unsigned}
    gt = _resolve_gt(corpus_id, sorted(inventory))
    uniq = [list(s) for s in {tuple(sorted(s)) for s in multi}]
    exact = sum(1 for s in uniq if set(s) == gt)
    over = sum(1 for s in uniq if gt < set(s) <= inventory)
    cov = _host_cov(multi, inventory)
    return {
        "requires_edge": requires_edge,
        "C_unique": len(uniq),
        "n_multi_raw": len(multi),
        "n_singleton": len(singles),
        "adapted_exact_count": exact,
        "adapted_exactness": round(exact / max(1, len(uniq)), 4) if uniq else 0.0,
        "gt_overmerge": over > 0,
        "camps_vs_k": len(uniq) - 1,  # single-capture k=1 inventory
        "gt": sorted(gt),
        "multi_host_sets_unique": uniq,
        **cov,
    }


def _predict_with_cfg(events, enrollment, cfg: CorrelatorConfig):
    import time
    import tempfile as tf
    from corvex.audit import AuditLog
    from corvex.correlator import Correlator
    from corvex.store import CampaignStore

    t0 = time.perf_counter()
    store = CampaignStore(Path(tf.mkdtemp()) / "c.jsonl")
    audit = AuditLog(Path(tf.mkdtemp()) / "a.jsonl")
    corr = Correlator(store, audit, cfg, enrollment=enrollment)
    corr.ingest(events)
    return [c.to_dict() for c in store.all()], time.perf_counter() - t0


def _sealed_dual() -> Dict[str, Any]:
    from corvex.auth import default_secrets_path, load_enrollment
    from corvex.eval import score_pack
    from corvex.feeder import load_pack_events, resign_events
    from corvex.seal import ensure_key, unseal_file

    enrollment = load_enrollment(default_secrets_path())
    key = ensure_key()
    tmp = Path(tempfile.mkdtemp())
    packs = []
    for sealed in sorted((ROOT / "heldout").glob("*.jsonl.sealed")):
        plain = tmp / sealed.name.replace(".sealed", "")
        plain.write_bytes(unseal_file(sealed, key))
        packs.append(plain)
    if not packs:
        return {"error": "no sealed heldout packs"}

    out_rows: List[Dict[str, Any]] = []
    for pack in packs:
        events, gt = load_pack_events(pack)
        events = resign_events(events, enrollment)
        benign = gt.get("family") == "benign"
        row: Dict[str, Any] = {"pack": pack.name, "family": gt.get("family")}
        for name, edge in (("fixed", True), ("time_only", False)):
            cfg = CorrelatorConfig(
                recon_multi_requires_edge=edge, recon_multi_time_bound=True
            )
            pred, ttu = _predict_with_cfg(events, enrollment, cfg)
            sc = score_pack(pred, gt, ttu_seconds=ttu, benign=benign)
            row[name] = {
                "campaign_f1": float(sc.campaign_f1),
                "precision": float(sc.precision),
                "recall": float(sc.recall),
            }
        row["f1_delta_fixed_minus_time"] = (
            row["fixed"]["campaign_f1"] - row["time_only"]["campaign_f1"]
        )
        out_rows.append(row)
    return {
        "packs": out_rows,
        "any_f1_delta": any(abs(r["f1_delta_fixed_minus_time"]) > 1e-9 for r in out_rows),
        "honesty": "Author-sealed synthetic; dual mint. Not enterprise.",
    }


def _breaktest_dual() -> Dict[str, Any]:
    from corvex.adapters.attack_repos import adapt_attack_manifest, load_manifest
    from corvex.envelope import sign_envelope
    from corvex.eval import score_pack
    from corvex.lab_enroll import ensure_lab_enrollment

    enrollment = ensure_lab_enrollment()
    man_dir = ROOT / "labs" / "breaktest" / "manifests"
    out_rows: List[Dict[str, Any]] = []
    for path in sorted(man_dir.glob("*.json")):
        try:
            man = load_manifest(path)
        except ValueError:
            continue
        raw_events, gt = adapt_attack_manifest(man)
        signed = []
        for rec in raw_events:
            secret = enrollment.require(rec["producer_id"], rec["host_id"])
            signed.append(
                sign_envelope(
                    producer_id=rec["producer_id"],
                    host_id=rec["host_id"],
                    payload_type=rec["payload_type"],
                    payload=rec["payload"],
                    secret=secret,
                    event_id=rec["event_id"],
                    ts_utc=rec["ts_utc"],
                    nonce=rec["nonce"],
                )
            )
        benign = gt.get("family") == "benign"
        row: Dict[str, Any] = {"pack": path.name}
        for name, edge in (("fixed", True), ("time_only", False)):
            cfg = CorrelatorConfig(
                recon_multi_requires_edge=edge, recon_multi_time_bound=True
            )
            pred, ttu = _predict_with_cfg(signed, enrollment, cfg)
            sc = score_pack(pred, gt, ttu_seconds=ttu, benign=benign)
            row[name] = {"campaign_f1": float(sc.campaign_f1)}
        row["f1_delta_fixed_minus_time"] = (
            row["fixed"]["campaign_f1"] - row["time_only"]["campaign_f1"]
        )
        out_rows.append(row)
    return {
        "packs": out_rows,
        "any_f1_delta": any(abs(r["f1_delta_fixed_minus_time"]) > 1e-9 for r in out_rows),
        "honesty": "Public-TTP breaktest; dual mint. Not enterprise.",
    }


def _useful_recon_merge_case() -> Dict[str, Any]:
    """Synthetic: two recon hosts share an egress edge; edge-gated should mint.

    Hosts h1/h2 each fan out to ≥5 dsts (recon_fanout) and share one egress
    dst so ``recon_multi_requires_edge`` still unions them. ``recon_off`` must
    not emit camp-recon-multi; time-only also unions (same pair here).
    """
    from datetime import datetime, timedelta, timezone

    from corvex.audit import AuditLog
    from corvex.correlator import Correlator
    from corvex.envelope import EventEnvelope
    from corvex.store import CampaignStore

    base = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)

    def _ts(s: float) -> str:
        return (base + timedelta(seconds=s)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _net(eid: str, host: str, dst: str, sec: float) -> EventEnvelope:
        return EventEnvelope(
            schema_ver="1",
            event_id=eid,
            producer_id="test",
            host_id=host,
            ts_utc=_ts(sec),
            nonce=eid,
            payload_type="net_conn",
            payload={
                "dst_ip": dst,
                "dst_port": 443,
                "bytes": 8000,
                "egress": True,
            },
            hmac="00",
        )

    events: List[EventEnvelope] = []
    # Per-host fanout (≥5 dsts) with small bursts — recon_fanout only.
    for i in range(5):
        events.append(_net(f"h1-{i}", "recon-h1", f"203.0.113.{i+1}", float(i)))
        events.append(_net(f"h2-{i}", "recon-h2", f"198.51.100.{i+1}", float(i + 1)))
    # Shared egress edge for recon mint, but bytes >50k so micro_exfil skips.
    def _net_big(eid: str, host: str, dst: str, sec: float) -> EventEnvelope:
        ev = _net(eid, host, dst, sec)
        return EventEnvelope(
            schema_ver=ev.schema_ver,
            event_id=ev.event_id,
            producer_id=ev.producer_id,
            host_id=ev.host_id,
            ts_utc=ev.ts_utc,
            nonce=ev.nonce,
            payload_type=ev.payload_type,
            payload={**ev.payload, "bytes": 60_000},
            hmac=ev.hmac,
        )

    events.append(_net_big("h1-shared", "recon-h1", "203.0.113.99", 10.0))
    events.append(_net_big("h2-shared", "recon-h2", "203.0.113.99", 11.0))
    want = {"recon-h1", "recon-h2"}

    def _run(cfg: CorrelatorConfig) -> List[List[str]]:
        with tempfile.TemporaryDirectory(prefix="tetc-ur-") as td:
            tdir = Path(td)
            c = Correlator(
                CampaignStore(tdir / "c.jsonl"),
                AuditLog(tdir / "a.jsonl"),
                config=cfg,
                allow_unverified=True,
            )
            c.ingest(list(events))
            raw = []
            for camp in c.store.all():
                hs = tuple(sorted(str(h) for h in camp.host_ids))
                if len(hs) >= 2:
                    raw.append(list(hs))
            return [list(s) for s in {tuple(s) for s in raw}]

    def _has(sets: Sequence[Sequence[str]]) -> bool:
        return any(want <= set(s) for s in sets)

    fixed_sets = _run(
        CorrelatorConfig(
            recon_multi_enabled=True,
            recon_multi_requires_edge=True,
            recon_multi_time_bound=True,
            min_hosts=2,
        )
    )
    time_sets = _run(
        CorrelatorConfig(
            recon_multi_enabled=True,
            recon_multi_requires_edge=False,
            recon_multi_time_bound=True,
            min_hosts=2,
        )
    )
    off_sets = _run(
        CorrelatorConfig(
            recon_multi_enabled=False,
            recon_multi_requires_edge=True,
            recon_multi_time_bound=True,
            min_hosts=2,
        )
    )
    return {
        "honesty": (
            "Synthetic recon-only union via shared egress (bytes>50k so "
            "micro_exfil does not form the camp). Edge gate forms the merge; "
            "recon_off drops it; time-only also forms."
        ),
        "fixed_forms_union": _has(fixed_sets),
        "time_only_forms_union": _has(time_sets),
        "recon_off_forms_union": _has(off_sets),
        "fixed_sets": fixed_sets,
        "time_only_sets": time_sets,
        "recon_off_sets": off_sets,
    }


def main() -> int:
    print("discovering singles…", flush=True)
    # apt29-day1 may not be in PREFERRED; force-load
    pool = discover_pool(SINGLES, min_hosts=2, max_events=None)
    rows = []
    for cid in SINGLES:
        if cid not in pool:
            print(f"MISSING {cid}", flush=True)
            continue
        ua = pool[cid]["unsigned"]
        print(f"[fix-cost] {cid} n={len(ua)}", flush=True)
        fixed = _score_single(ua, cid, requires_edge=True, tag=f"fc-{cid}-fix")
        time_only = _score_single(ua, cid, requires_edge=False, tag=f"fc-{cid}-time")
        recon_off = _score_single(
            ua,
            cid,
            requires_edge=True,
            tag=f"fc-{cid}-off",
            recon_enabled=False,
        )
        rows.append(
            {
                "corpus": cid,
                "fixed": fixed,
                "time_only": time_only,
                "recon_off": recon_off,
                "host_cov_delta": round(
                    fixed["host_coverage"] - time_only["host_coverage"], 4
                ),
                "host_cov_delta_vs_off": round(
                    fixed["host_coverage"] - recon_off["host_coverage"], 4
                ),
                "C_delta": fixed["C_unique"] - time_only["C_unique"],
                "C_delta_vs_off": fixed["C_unique"] - recon_off["C_unique"],
                "exactness_delta": round(
                    fixed["adapted_exactness"] - time_only["adapted_exactness"], 4
                ),
            }
        )
        print(
            f"  fixed cov={fixed['host_coverage']} C={fixed['C_unique']} "
            f"ex={fixed['adapted_exactness']} | time cov={time_only['host_coverage']} "
            f"C={time_only['C_unique']} | off cov={recon_off['host_coverage']} "
            f"C={recon_off['C_unique']}",
            flush=True,
        )

    print("sealed dual…", flush=True)
    try:
        sealed = _sealed_dual()
    except Exception as exc:  # noqa: BLE001
        sealed = {"error": str(exc)}
    print("breaktest dual…", flush=True)
    try:
        breaktest = _breaktest_dual()
    except Exception as exc:  # noqa: BLE001
        breaktest = {"error": str(exc)}

    print("useful recon merge case…", flush=True)
    useful = _useful_recon_merge_case()
    print(
        "  fixed/time/off union",
        useful["fixed_forms_union"],
        useful["time_only_forms_union"],
        useful["recon_off_forms_union"],
        flush=True,
    )

    out = {
        "honesty": (
            "Fix-cost of recon_multi_requires_edge on single-capture OTRF + "
            "Protocol S/B wiring + recon_off + synthetic useful recon merge. "
            "Lab only; not enterprise."
        ),
        "singles": rows,
        "useful_recon_merge": useful,
        "sealed": sealed,
        "breaktest": breaktest,
        "summary": {
            "n_singles": len(rows),
            "any_host_cov_drop": any(r["host_cov_delta"] < -1e-9 for r in rows),
            "any_host_cov_drop_vs_recon_off": any(
                r["host_cov_delta_vs_off"] < -1e-9 for r in rows
            ),
            "any_exactness_drop": any(r["exactness_delta"] < -1e-9 for r in rows),
            "max_C_increase": max((r["C_delta"] for r in rows), default=0),
            "useful_recon_edge_gated_forms": useful["fixed_forms_union"],
            "useful_recon_off_drops": not useful["recon_off_forms_union"],
        },
    }
    path = ROOT / "reports" / "tetc_fix_cost.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print("wrote", path, flush=True)
    print(json.dumps(out["summary"], indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
