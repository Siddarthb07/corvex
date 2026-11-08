#!/usr/bin/env python3
"""Offline evidence raise for the TETC Corvex draft (reviewer checklist).

Produces reports/tetc_raise_evidence.json with:
  - bootstrap CIs on sealed held-out + breaktest pack F1 / lift
  - skip_rate vs host-coverage lift curve (from opensource reports + optional rescore)
  - B2 + B3 (window+entity) baselines vs correlator / detector-only on OTRF sample
  - merge-rule ablation deltas on a small OTRF sample
  - host-level ATT&CK Evals GT scores when fixtures + raw exist
  - frozen holdout id list (never used for correlator retune in this pass)

Does not flip claim_allowed. Does not start S5 capture.
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from corvex.auth import generate_lab_enrollment, load_enrollment, save_enrollment  # noqa: E402
from corvex.baselines import baseline_b2, baseline_window_entity  # noqa: E402
from corvex.correlator import Correlator, CorrelatorConfig  # noqa: E402
from corvex.eval import aggregate_scores, score_pack  # noqa: E402
from corvex.seal import ensure_key, unseal_file  # noqa: E402
from corvex.store import CampaignStore  # noqa: E402
from corvex.audit import AuditLog  # noqa: E402

OUT = ROOT / "reports" / "tetc_raise_evidence.json"
GT_PATH = ROOT / "fixtures" / "attack_evals_host_gt.json"
HOLDOUT = ROOT / "labs" / "opensource" / "FROZEN_EXTERNAL_HOLDOUT.json"


def _utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _bridge_hosts(camps: Sequence[Mapping[str, Any]]) -> Set[str]:
    out: Set[str] = set()
    for c in camps:
        hs = [str(h) for h in (c.get("host_ids") or c.get("hosts") or [])]
        if len(hs) >= 2:
            out.update(hs)
    return out


def _host_pr(pred: Set[str], truth: Set[str]) -> Dict[str, float]:
    if not truth and not pred:
        return {"precision": 1.0, "recall": 1.0, "f1": 1.0, "tp": 0, "fp": 0, "fn": 0}
    tp = len(pred & truth)
    fp = len(pred - truth)
    fn = len(truth - pred)
    p = tp / (tp + fp) if (tp + fp) else 0.0
    r = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * p * r / (p + r)) if (p + r) else 0.0
    return {"precision": p, "recall": r, "f1": f1, "tp": tp, "fp": fp, "fn": fn}


def bootstrap_ci(
    values: Sequence[float], *, n_boot: int = 2000, seed: int = 7
) -> Dict[str, float]:
    rng = random.Random(seed)
    xs = [float(v) for v in values]
    if not xs:
        return {"n": 0, "mean": 0.0, "ci95_lo": 0.0, "ci95_hi": 0.0}
    means = []
    n = len(xs)
    for _ in range(n_boot):
        sample = [xs[rng.randrange(n)] for _ in range(n)]
        means.append(sum(sample) / n)
    means.sort()
    lo = means[int(0.025 * (n_boot - 1))]
    hi = means[int(0.975 * (n_boot - 1))]
    return {
        "n": n,
        "mean": sum(xs) / n,
        "ci95_lo": lo,
        "ci95_hi": hi,
        "n_boot": n_boot,
        "seed": seed,
    }


def sealed_pack_f1s() -> Dict[str, Any]:
    from corvex.auth import default_secrets_path
    from corvex.cli import _predict_from_events
    from corvex.feeder import load_pack_events, resign_events

    enrollment = load_enrollment(default_secrets_path())
    key = ensure_key()
    import tempfile

    tmp = Path(tempfile.mkdtemp())
    packs = []
    for sealed in sorted((ROOT / "heldout").glob("*.jsonl.sealed")):
        plain = tmp / sealed.name.replace(".sealed", "")
        plain.write_bytes(unseal_file(sealed, key))
        packs.append(plain)
    if not packs:
        return {"error": "no sealed heldout packs"}

    per_corr: List[float] = []
    per_det: List[float] = []
    per_lift: List[float] = []
    rows = []
    for pack in packs:
        events, gt = load_pack_events(pack)
        events = resign_events(events, enrollment)
        benign = gt.get("family") == "benign"
        pred_c, ttu_c = _predict_from_events(events, "raw", enrollment=enrollment)
        pred_d, ttu_d = _predict_from_events(events, "detector_only", enrollment=enrollment)
        sc = score_pack(pred_c, gt, ttu_seconds=ttu_c, benign=benign)
        sd = score_pack(pred_d, gt, ttu_seconds=ttu_d, benign=benign)
        fc = float(sc.campaign_f1)
        fd = float(sd.campaign_f1)
        per_corr.append(fc)
        per_det.append(fd)
        per_lift.append(fc - fd)
        rows.append(
            {
                "pack": pack.name,
                "family": gt.get("family"),
                "correlator_f1": fc,
                "detector_f1": fd,
                "lift": fc - fd,
            }
        )
    return {
        "packs": rows,
        "correlator_f1_bootstrap": bootstrap_ci(per_corr),
        "detector_f1_bootstrap": bootstrap_ci(per_det),
        "lift_bootstrap": bootstrap_ci(per_lift),
        "honesty": "Author-sealed synthetic packs; CI is resampling uncertainty, not external validity.",
    }


def breaktest_pack_f1s() -> Dict[str, Any]:
    from corvex.adapters.attack_repos import adapt_attack_manifest, load_manifest
    from corvex.cli import _predict_from_events
    from corvex.envelope import sign_envelope
    from corvex.lab_enroll import ensure_lab_enrollment

    enrollment = ensure_lab_enrollment()
    man_dir = ROOT / "labs" / "breaktest" / "manifests"
    per_corr: List[float] = []
    per_det: List[float] = []
    per_lift: List[float] = []
    rows = []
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
        pred_c, ttu_c = _predict_from_events(signed, "raw", enrollment=enrollment)
        pred_d, ttu_d = _predict_from_events(signed, "detector_only", enrollment=enrollment)
        sc = score_pack(pred_c, gt, ttu_seconds=ttu_c, benign=benign)
        sd = score_pack(pred_d, gt, ttu_seconds=ttu_d, benign=benign)
        fc, fd = float(sc.campaign_f1), float(sd.campaign_f1)
        per_corr.append(fc)
        per_det.append(fd)
        per_lift.append(fc - fd)
        rows.append({"pack": path.name, "correlator_f1": fc, "detector_f1": fd, "lift": fc - fd})
    return {
        "packs": rows,
        "correlator_f1_bootstrap": bootstrap_ci(per_corr),
        "detector_f1_bootstrap": bootstrap_ci(per_det),
        "lift_bootstrap": bootstrap_ci(per_lift),
        "honesty": "Public-TTP breaktest manifests; still not enterprise telemetry.",
    }


def skip_vs_lift_from_report(path: Path) -> Dict[str, Any]:
    if not path.is_file():
        return {"error": f"missing {path}"}
    data = json.loads(path.read_text(encoding="utf-8"))
    points = []
    for c in data.get("corpora") or []:
        if not c.get("ok"):
            continue
        if int(c.get("n_hosts_observed") or 0) < 2:
            continue
        skip = float((c.get("adapt") or {}).get("skip_rate") or 0.0)
        lift = int(c.get("fusion_multi_host_lift") or 0)
        label = (c.get("verdict_observational") or {}).get("label")
        points.append(
            {
                "id": c.get("id"),
                "skip_rate": skip,
                "lift": lift,
                "label": label,
                "n_hosts": c.get("n_hosts_observed"),
                "n_events": c.get("n_events_adapted"),
            }
        )
    # coarse bins
    bins = [(0.0, 0.5), (0.5, 0.85), (0.85, 1.01)]
    rollup = []
    for lo, hi in bins:
        subset = [p for p in points if lo <= p["skip_rate"] < hi]
        if not subset:
            rollup.append({"skip_lo": lo, "skip_hi": hi, "n": 0})
            continue
        lifts = [p["lift"] for p in subset]
        nolift = sum(1 for p in subset if p["lift"] <= 0)
        rollup.append(
            {
                "skip_lo": lo,
                "skip_hi": hi,
                "n": len(subset),
                "mean_lift": sum(lifts) / len(lifts),
                "frac_nonpositive_lift": nolift / len(subset),
                "bootstrap_mean_lift": bootstrap_ci(lifts),
            }
        )
    return {
        "source": str(path.relative_to(ROOT)),
        "n_multihost": len(points),
        "bins": rollup,
        "points": points,
    }


def _camp_dicts_from_campaigns(camps) -> List[Dict[str, Any]]:
    out = []
    for c in camps:
        if hasattr(c, "to_dict"):
            out.append(c.to_dict())
        else:
            out.append(dict(c))
    return out


def score_baselines_on_corpus(corpus: Path) -> Dict[str, Any]:
    """Correlator vs detector vs B2 vs B3 host-coverage lift on one OTRF corpus."""
    from run_opensource_attack_eval import (  # type: ignore
        _campaign_stats,
        _convert,
        _enrollment,
        _sign,
        _correlate,
    )

    unsigned, adapt_stats = _convert(corpus)
    hosts = sorted({str(e["host_id"]) for e in unsigned})
    if len(hosts) < 2 or not unsigned:
        return {"id": corpus.name, "ok": False, "reason": "not multi-host or empty"}
    run_root = ROOT / "runs" / "tetc-raise" / corpus.name
    run_root.mkdir(parents=True, exist_ok=True)
    enrollment = _enrollment(hosts, run_root / "enrollment.json")
    events = _sign(unsigned, enrollment)
    dicts = [e.to_dict() for e in events]

    corr_tl = _correlate(events, run_root / "correlator", enrollment, mode="correlator")
    det_tl = _correlate(events, run_root / "detector_only", enrollment, mode="detector_only")
    b2 = _camp_dicts_from_campaigns(baseline_b2(dicts))
    b3 = _camp_dicts_from_campaigns(baseline_window_entity(dicts))

    def bridges(tl_camps):
        return _bridge_hosts(tl_camps)

    corr_b = bridges(corr_tl.get("campaigns") or [])
    det_b = bridges(det_tl.get("campaigns") or [])
    b2_b = bridges(b2)
    b3_b = bridges(b3)
    adapted = int(adapt_stats.get("adapted") or 0)
    skipped = int(adapt_stats.get("skipped") or 0)
    skip_rate = skipped / max(1, adapted + skipped)
    return {
        "id": corpus.name,
        "ok": True,
        "n_hosts": len(hosts),
        "n_events": len(events),
        "skip_rate": round(skip_rate, 4),
        "bridge_hosts": {
            "correlator": sorted(corr_b),
            "detector_only": sorted(det_b),
            "b2_siem_joins": sorted(b2_b),
            "b3_window_entity": sorted(b3_b),
        },
        "n_bridge": {
            "correlator": len(corr_b),
            "detector_only": len(det_b),
            "b2_siem_joins": len(b2_b),
            "b3_window_entity": len(b3_b),
        },
        "lift_vs_detector": {
            "correlator": len(corr_b) - len(det_b),
            "b2_siem_joins": len(b2_b) - len(det_b),
            "b3_window_entity": len(b3_b) - len(det_b),
        },
        "lift_vs_b3": len(corr_b) - len(b3_b),
    }


def merge_ablation(corpus: Path) -> Dict[str, Any]:
    from run_opensource_attack_eval import _convert, _enrollment, _sign  # type: ignore

    unsigned, _ = _convert(corpus)
    hosts = sorted({str(e["host_id"]) for e in unsigned})
    if len(hosts) < 2:
        return {"id": corpus.name, "ok": False}
    run_root = ROOT / "runs" / "tetc-raise-ablate" / corpus.name
    run_root.mkdir(parents=True, exist_ok=True)
    enrollment = _enrollment(hosts, run_root / "enrollment.json")
    events = _sign(unsigned, enrollment)

    variants = {
        "default": CorrelatorConfig(),
        "no_cross_host": CorrelatorConfig(cross_host_enabled=False),
        "window_60s": CorrelatorConfig(window_seconds=60),
        "window_3600s": CorrelatorConfig(window_seconds=3600),
        "no_shape_gap_split": CorrelatorConfig(force_split_on_shape_gap=False),
        "exfil_poison_floor_8": CorrelatorConfig(exfil_poison_host_floor=8),
        "no_exfil_lateral_gate": CorrelatorConfig(exfil_merge_requires_lateral=False),
    }
    rows = {}
    for name, cfg in variants.items():
        store = CampaignStore(run_root / f"{name}.jsonl")
        audit = AuditLog(run_root / f"{name}-audit.jsonl")
        # overwrite store files
        if (run_root / f"{name}.jsonl").exists():
            (run_root / f"{name}.jsonl").unlink()
        store = CampaignStore(run_root / f"{name}.jsonl")
        corr = Correlator(store, audit, config=cfg, enrollment=enrollment)
        corr.ingest(list(events))
        camps = [c.to_dict() for c in store.all()]
        br = _bridge_hosts(camps)
        rows[name] = {
            "n_campaigns": len(camps),
            "n_multi_host": sum(1 for c in camps if len(c.get("host_ids") or []) >= 2),
            "n_bridge_hosts": len(br),
            "bridge_hosts": sorted(br),
        }
    base = rows["default"]["n_bridge_hosts"]
    deltas = {
        k: rows[k]["n_bridge_hosts"] - base for k in rows if k != "default"
    }
    return {"id": corpus.name, "ok": True, "variants": rows, "delta_bridge_vs_default": deltas}


def host_gt_scores(corpus_ids: Sequence[str]) -> Dict[str, Any]:
    gt = json.loads(GT_PATH.read_text(encoding="utf-8")) if GT_PATH.is_file() else {}
    corpora_gt = (gt.get("corpora") or {})
    from run_opensource_attack_eval import score_corpus, _load_catalog  # type: ignore

    catalog = _load_catalog()
    out = []
    for cid in corpus_ids:
        corpus = ROOT / "labs" / "opensource" / cid
        raw = corpus / "raw"
        if not raw.is_dir() or not any(raw.iterdir()):
            out.append({"id": cid, "ok": False, "error": "missing raw"})
            continue
        # skip empty gitkeep-only
        if not any(p.stat().st_size > 0 for p in raw.iterdir() if p.is_file()):
            out.append({"id": cid, "ok": False, "error": "empty raw"})
            continue
        scored = score_corpus(corpus, catalog_entry=catalog.get(cid))
        if not scored.get("ok"):
            out.append({"id": cid, "ok": False, "error": scored.get("error")})
            continue
        entry = corpora_gt.get(cid) or {}
        truth = entry.get("involved_hosts")
        provisional = False
        if not truth:
            truth = scored.get("hosts_observed") or []
            provisional = True
        truth_s = {str(h).lower() for h in truth}
        corr = {str(h).lower() for h in (scored.get("corr_bridge_hosts") or [])}
        det = {str(h).lower() for h in (scored.get("det_bridge_hosts") or [])}
        out.append(
            {
                "id": cid,
                "ok": True,
                "provisional_gt": provisional,
                "gt_source": entry.get("source"),
                "truth_hosts": sorted(truth_s),
                "correlator_host_f1": _host_pr(corr, truth_s),
                "detector_host_f1": _host_pr(det, truth_s),
                "skip_rate": (scored.get("adapt") or {}).get("skip_rate"),
                "fusion_multi_host_lift": scored.get("fusion_multi_host_lift"),
            }
        )
    return {"honesty": gt.get("honesty"), "results": out}


def freeze_holdout() -> Dict[str, Any]:
    """Reserve aggressive APT ids + a slice of empire captures never retuned against."""
    catalog = json.loads((ROOT / "labs" / "opensource" / "catalog.json").read_text(encoding="utf-8"))
    aggressive = [e["id"] for e in catalog.get("corpora") or [] if e.get("aggressive")]
    # also freeze 8 empire ids by stable sort hash
    empire = sorted(
        e["id"]
        for e in catalog.get("corpora") or []
        if str(e.get("id", "")).startswith("otrf-empire-") and not e.get("aggressive")
    )
    frozen = sorted(set(aggressive + empire[:8]))
    doc = {
        "frozen_utc": _utc(),
        "rule": "Do not change CorrelatorConfig or adapter allowlist using these captures. Score once; report regardless.",
        "ids": frozen,
        "n": len(frozen),
    }
    HOLDOUT.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return doc


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--baseline-sample",
        type=int,
        default=12,
        help="How many multi-host OTRF corpora to rescore with B2/B3 (0=skip)",
    )
    ap.add_argument(
        "--ablation-ids",
        nargs="*",
        default=["otrf-caldera-apt3-day1", "otrf-empire-psexec", "otrf-empire-wmi-exec"],
    )
    ap.add_argument(
        "--gt-ids",
        nargs="*",
        default=["otrf-apt29-day1", "otrf-apt29-day2", "otrf-caldera-apt3-day1"],
    )
    ap.add_argument("--skip-sealed", action="store_true")
    ap.add_argument("--skip-breaktest", action="store_true")
    args = ap.parse_args()

    report: Dict[str, Any] = {
        "generated_utc": _utc(),
        "claim_allowed": False,
        "s5_aws_note": (
            "Two AWS instances alone cannot PASS S5 (>=3 hosts). "
            "Use 2 EC2 + Cyborg or 3 EC2. See docs/s5-aws-three-host.md"
        ),
    }

    report["frozen_holdout"] = freeze_holdout()

    if not args.skip_sealed:
        print("sealed bootstrap…", flush=True)
        try:
            report["sealed_bootstrap"] = sealed_pack_f1s()
        except Exception as exc:
            report["sealed_bootstrap"] = {"error": str(exc)}

    if not args.skip_breaktest:
        print("breaktest bootstrap…", flush=True)
        try:
            report["breaktest_bootstrap"] = breaktest_pack_f1s()
        except Exception as exc:
            report["breaktest_bootstrap"] = {"error": str(exc)}

    print("skip vs lift…", flush=True)
    report["skip_vs_lift"] = {
        "broad": skip_vs_lift_from_report(ROOT / "reports" / "opensource_attack_eval.json"),
        "aggressive": skip_vs_lift_from_report(
            ROOT / "reports" / "opensource_aggressive_eval.json"
        ),
    }

    # baseline sample: prefer corpora with non-empty raw
    oss = ROOT / "labs" / "opensource"
    candidates = []
    for p in sorted(oss.iterdir()):
        raw = p / "raw"
        if not raw.is_dir():
            continue
        files = [f for f in raw.iterdir() if f.is_file() and f.stat().st_size > 0]
        if files:
            candidates.append(p)
    sample = candidates[: max(0, args.baseline_sample)]
    if sample:
        print(f"baselines on {len(sample)} corpora…", flush=True)
        base_rows = []
        for p in sample:
            try:
                base_rows.append(score_baselines_on_corpus(p))
                print(f"  ok {p.name}", flush=True)
            except Exception as exc:
                base_rows.append({"id": p.name, "ok": False, "error": str(exc)})
                print(f"  fail {p.name}: {exc}", flush=True)
        report["otrf_baselines"] = {
            "n": len(base_rows),
            "corpora": base_rows,
            "honesty": "Host-coverage bridges only; B3 is window+entity clustering.",
        }

    print("ablation…", flush=True)
    abl = []
    for cid in args.ablation_ids:
        path = oss / cid
        if not path.is_dir():
            abl.append({"id": cid, "ok": False, "error": "missing"})
            continue
        try:
            abl.append(merge_ablation(path))
            print(f"  ablate {cid}", flush=True)
        except Exception as exc:
            abl.append({"id": cid, "ok": False, "error": str(exc)})
    report["merge_ablation"] = abl

    print("host GT…", flush=True)
    try:
        report["attack_evals_host_gt"] = host_gt_scores(args.gt_ids)
    except Exception as exc:
        report["attack_evals_host_gt"] = {"error": str(exc)}

    OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {OUT}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
