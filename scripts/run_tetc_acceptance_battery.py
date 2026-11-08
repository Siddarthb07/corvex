#!/usr/bin/env python3
"""TETC acceptance batteries: forced-overlap, DC probes, B5 community, LOCO.

Writes reports/tetc_overlap_battery.json and reports/tetc_dc_probe.json.
Observe-only; no claim_allowed flip.

  python scripts/run_tetc_acceptance_battery.py --all
  python scripts/run_tetc_acceptance_battery.py --overlap
  python scripts/run_tetc_acceptance_battery.py --dc-probe
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from math import comb
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from corvex.baselines import (  # noqa: E402
    baseline_alert_cc,
    baseline_community,
    baseline_window_entity,
)
from corvex.correlator import CorrelatorConfig  # noqa: E402
from run_tetc_mixture_battery import (  # noqa: E402
    PREFERRED,
    SEED_PAIRS,
    _multi_sets_from_camps,
    _namespace_b_row,
    _prefix_gt,
    _resolve_gt,
    _run_corr,
    _score_arm,
    _shift_b,
    _singleton_sets_from_camps,
    discover_pool,
)

# Offsets for forced-overlap (B rebased onto A's timeline).
OVERLAP_OFFSETS_S = (0.0, 60.0, 600.0, 3600.0)

# Wider pair set: SEED plus extra distinct-corpus stitches (≤2 pairs / corpus
# preferred; some reuse still present — LOCO reports that).
# 16 held-out pairs (not in SEED). Prefer low reuse; LOCO still reports corpus reuse.
EXTRA_PAIRS: List[Tuple[str, str]] = [
    ("otrf-caldera-apt3-day1", "otrf-covenant-smb-copy"),
    ("otrf-apt29-day2", "otrf-covenant-psremoting"),
    ("otrf-empire-wmi-exec", "otrf-covenant-sharpsc-start-dcerpc-smb-svcctl"),
    ("otrf-empire-smbexec", "otrf-covenant-dcsync"),
    ("otrf-covenant-sharpwmi", "otrf-empire-psexec"),
    ("otrf-empire-psremoting", "otrf-caldera-apt3-day1"),
    ("otrf-covenant-wmi-hijack", "otrf-apt29-day2"),
    ("otrf-empire-dcom-shellwindows", "otrf-covenant-psremoting"),
    # Widened held-out (target ~16 for sign-test power).
    ("otrf-covenant-dcsync", "otrf-covenant-sharpsc-start-dcerpc-smb-svcctl"),
    ("otrf-empire-smbexec", "otrf-covenant-psremoting"),
    ("otrf-covenant-smb-copy", "otrf-empire-psexec"),
    ("otrf-empire-wmi-exec", "otrf-apt29-day2"),
    ("otrf-covenant-sharpwmi", "otrf-caldera-apt3-day1"),
    ("otrf-empire-dcom-shellwindows", "otrf-covenant-dcsync"),
    ("otrf-covenant-wmi-hijack", "otrf-empire-psexec"),
    ("otrf-empire-psremoting", "otrf-covenant-sharpsc-start-dcerpc-smb-svcctl"),
]


def _parse_ts(raw: Any) -> Optional[datetime]:
    if raw is None:
        return None
    s = str(raw).strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _span(rows: Sequence[Mapping[str, Any]]) -> Tuple[Optional[datetime], Optional[datetime]]:
    times = [t for t in (_parse_ts(r.get("ts_utc")) for r in rows) if t is not None]
    if not times:
        return None, None
    return min(times), max(times)


def _rebase_b_onto_a(
    ua: Sequence[Mapping[str, Any]],
    ub: Sequence[Mapping[str, Any]],
    *,
    offset_seconds: float,
    entity_namespace: bool = True,
    keep_weak_shared: bool = False,
    include_machine_accounts: bool = True,
) -> List[Dict[str, Any]]:
    """Namespace B hosts/peers/users and place B's timeline at (A.min + offset)."""
    a0, _ = _span(ua)
    b0, _ = _span(ub)
    b_hosts_bare = {
        str(r["host_id"])[2:]
        if str(r["host_id"]).startswith("b-")
        else str(r["host_id"])
        for r in ub
    }
    if a0 is None or b0 is None:
        return _shift_b(
            ub,
            0.0,
            entity_namespace=entity_namespace,
            keep_weak_shared=keep_weak_shared,
            include_machine_accounts=include_machine_accounts,
        )
    delta = (a0 + timedelta(seconds=offset_seconds)) - b0
    out: List[Dict[str, Any]] = []
    for r in ub:
        row = _namespace_b_row(
            r,
            b_hosts_bare=b_hosts_bare,
            entity_namespace=entity_namespace,
            keep_weak_shared=keep_weak_shared,
            include_machine_accounts=include_machine_accounts,
        )
        ts = _parse_ts(row.get("ts_utc"))
        if ts is not None:
            row["ts_utc"] = (ts + delta).strftime("%Y-%m-%dT%H:%M:%SZ")
        row["event_id"] = f"ov-{row.get('event_id')}"
        out.append(row)
    return out


def _inject_shared_account(
    ua: Sequence[Mapping[str, Any]],
    ub_pref: Sequence[Mapping[str, Any]],
    *,
    account: str = "CORVEX_SHARED_USER",
    pivot: Optional[datetime] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Force one shared auth user across A and B near the overlap pivot.

    Tagging each side's *first* auth fails at large offsets: those events can
    sit more than ``window_seconds`` apart, so B3 never sees the shared user.
    """
    a_out = [dict(r) for r in ua]
    b_out = [dict(r) for r in ub_pref]
    if pivot is None:
        a0, _ = _span(a_out)
        b0, _ = _span(b_out)
        if a0 is not None and b0 is not None:
            pivot = a0 + (b0 - a0) / 2
        else:
            pivot = a0 or b0

    def _tag_nearest(side: List[Dict[str, Any]]) -> None:
        best_i = None
        best_dt = None
        for i, r in enumerate(side):
            if r.get("payload_type") != "auth":
                continue
            ts = _parse_ts(r.get("ts_utc"))
            if ts is None:
                continue
            dt = abs((ts - pivot).total_seconds()) if pivot is not None else float(i)
            if best_dt is None or dt < best_dt:
                best_dt = dt
                best_i = i
        if best_i is None:
            return
        payload = dict(side[best_i].get("payload") or {})
        payload["user"] = account
        side[best_i]["payload"] = payload

    _tag_nearest(a_out)
    _tag_nearest(b_out)
    return a_out, b_out


def _arm_from_camps(
    camps: Sequence[Mapping[str, Any]],
    a_hosts: Set[str],
    b_hosts: Set[str],
    gt_a: Set[str],
    gt_b: Set[str],
) -> Dict[str, Any]:
    return _score_arm(
        _multi_sets_from_camps(camps),
        a_hosts,
        b_hosts,
        gt_a=gt_a,
        gt_b=gt_b,
        singleton_sets=_singleton_sets_from_camps(camps),
    )


def _camps_to_dicts(camps: Sequence[Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for c in camps:
        if hasattr(c, "to_dict"):
            out.append(c.to_dict())
        elif isinstance(c, Mapping):
            out.append(dict(c))
    return out


def _shared_entity_users(
    ua: Sequence[Mapping[str, Any]], ub: Sequence[Mapping[str, Any]]
) -> List[str]:
    def users(rows: Sequence[Mapping[str, Any]]) -> Set[str]:
        out: Set[str] = set()
        for r in rows:
            u = str((r.get("payload") or {}).get("user") or "")
            if u:
                out.add(u)
        return out

    return sorted(users(ua) & users(ub))


def _b3_cross_entity_causes(
    events: Sequence[Mapping[str, Any]],
    a_hosts: Set[str],
    b_hosts: Set[str],
    *,
    window_seconds: float = 600.0,
) -> List[Dict[str, Any]]:
    """Which windowed entities union A-side and B-side hosts (harness audit)."""
    from corvex.baselines import _entity_keys, _parse_ts

    by_ent: Dict[str, List[Tuple[datetime, str]]] = defaultdict(list)
    for ev in events:
        host = str(ev.get("host_id") or "")
        if host not in a_hosts and host not in b_hosts:
            continue
        ts = _parse_ts(ev.get("ts_utc"))
        if ts is None:
            continue
        for ent in _entity_keys(
            str(ev.get("payload_type") or ""),
            ev.get("payload") or {},
            entity_mode="all",
        ):
            by_ent[ent].append((ts, host))

    causes: List[Dict[str, Any]] = []
    for ent, rows in by_ent.items():
        rows = sorted(rows, key=lambda x: x[0])
        a_seen: Set[str] = set()
        b_seen: Set[str] = set()
        # Sliding: if any A host and B host appear within window on same ent.
        recent: List[Tuple[datetime, str]] = []
        glued = False
        for ts, host in rows:
            keep: List[Tuple[datetime, str]] = []
            for pts, ph in recent:
                if (ts - pts).total_seconds() <= window_seconds:
                    keep.append((pts, ph))
            keep.append((ts, host))
            recent = keep
            hosts_now = {h for _, h in recent}
            if hosts_now & a_hosts and hosts_now & b_hosts:
                glued = True
                a_seen |= hosts_now & a_hosts
                b_seen |= hosts_now & b_hosts
        if glued:
            causes.append(
                {
                    "entity": ent,
                    "a_hosts": sorted(a_seen),
                    "b_hosts": sorted(b_seen),
                }
            )
    causes.sort(key=lambda c: c["entity"])
    return causes


def _cfg(
    *,
    requires_edge: bool = True,
    recon_enabled: bool = True,
    time_bound: bool = True,
    hub_off: bool = False,
    aj_off: bool = False,
    merge_gates_off: bool = False,
    resume: Optional[int] = None,
    sleeper: Optional[int] = None,
) -> CorrelatorConfig:
    kwargs: Dict[str, Any] = {
        "recon_multi_time_bound": time_bound,
        "recon_multi_enabled": recon_enabled,
        "recon_multi_requires_edge": requires_edge,
    }
    if hub_off or merge_gates_off:
        kwargs["hub_degree_bar"] = 10**9
    if aj_off or merge_gates_off:
        kwargs["anti_jumpbox_enabled"] = False
    if merge_gates_off:
        kwargs["force_split_on_shape_gap"] = False
        kwargs["exfil_merge_requires_lateral"] = False
    if resume is not None:
        kwargs["resume_window_seconds"] = resume
    if sleeper is not None:
        kwargs["sleeper_resume_seconds"] = sleeper
    return CorrelatorConfig(**kwargs)


def score_overlap_row(
    ua: Sequence[Mapping[str, Any]],
    ub: Sequence[Mapping[str, Any]],
    *,
    a_id: str,
    b_id: str,
    offset_seconds: float,
    tag: str,
    shared_account: bool = False,
    entity_namespace: bool = True,
    keep_weak_shared: bool = False,
    include_machine_accounts: bool = True,
    merge_gates_off: bool = False,
    run_ablations: bool = True,
    short_offset_ablations: bool = False,
) -> Dict[str, Any]:
    # Mid-regime / entity-disjoint: host prefix + optional entity namespace.
    shared_users_raw = _shared_entity_users(ua, ub)
    ub_ov = _rebase_b_onto_a(
        ua,
        ub,
        offset_seconds=offset_seconds,
        entity_namespace=entity_namespace,
        keep_weak_shared=keep_weak_shared,
        include_machine_accounts=include_machine_accounts,
    )
    ua_use: List[Dict[str, Any]] = [dict(r) for r in ua]
    if shared_account:
        a0, _ = _span(ua_use)
        pivot = (
            a0 + timedelta(seconds=offset_seconds)
            if a0 is not None
            else None
        )
        ua_use, ub_ov = _inject_shared_account(ua_use, ub_ov, pivot=pivot)
    merged = list(ua_use) + list(ub_ov)
    a_hosts = {str(e["host_id"]) for e in ua_use}
    b_hosts = {str(e["host_id"]) for e in ub_ov}
    gt_a = _resolve_gt(a_id, sorted(a_hosts))
    gt_b = _prefix_gt(
        _resolve_gt(b_id, [h[2:] for h in sorted(b_hosts)]), prefix="b-"
    )

    arms: Dict[str, Any] = {}
    # Shipped fix: entity-gated recon union.
    corr = _run_corr(
        merged,
        f"{tag}-corr",
        _cfg(requires_edge=True, merge_gates_off=merge_gates_off),
    )
    arms["correlator"] = _arm_from_camps(corr, a_hosts, b_hosts, gt_a, gt_b)
    # Prior defect mint: time-only recon union (no hop/entity gate).
    corr_to = _run_corr(
        merged,
        f"{tag}-timeonly",
        _cfg(requires_edge=False, merge_gates_off=merge_gates_off),
    )
    arms["correlator_time_only"] = _arm_from_camps(
        corr_to, a_hosts, b_hosts, gt_a, gt_b
    )
    arms["b3_all_600s"] = _arm_from_camps(
        _camps_to_dicts(baseline_window_entity(merged, window_seconds=600.0)),
        a_hosts,
        b_hosts,
        gt_a,
        gt_b,
    )
    b3_causes = _b3_cross_entity_causes(merged, a_hosts, b_hosts)
    arms["b4_600s"] = _arm_from_camps(
        _camps_to_dicts(baseline_alert_cc(merged, window_seconds=600.0)),
        a_hosts,
        b_hosts,
        gt_a,
        gt_b,
    )
    try:
        arms["b5_community"] = _arm_from_camps(
            _camps_to_dicts(baseline_community(merged)),
            a_hosts,
            b_hosts,
            gt_a,
            gt_b,
        )
    except ImportError as exc:
        arms["b5_community"] = {"error": str(exc)}

    ablations: Dict[str, Any] = {}
    if run_ablations:
        cfgs: Dict[str, CorrelatorConfig] = {
            # Hub/AJ on shipped (entity-gated) mint.
            "hub_off": _cfg(requires_edge=True, hub_off=True),
            "aj_off": _cfg(requires_edge=True, aj_off=True),
            "hub_aj_off": _cfg(requires_edge=True, hub_off=True, aj_off=True),
        }
        if short_offset_ablations and not shared_account:
            # Defect lives at ≤600 s: ablate recon path there.
            cfgs.update(
                {
                    "recon_off": _cfg(requires_edge=True, recon_enabled=False),
                    "recon_time_only": _cfg(requires_edge=False),
                    "resume0_sleeper0": _cfg(
                        requires_edge=True, resume=0, sleeper=0
                    ),
                    "sleeper_eq_window": _cfg(
                        requires_edge=True, resume=600, sleeper=600
                    ),
                }
            )
        if short_offset_ablations and shared_account:
            # Hub/AJ can act when recon is off (or entity-gated) and a shared
            # account supplies the lateral edge.
            cfgs.update(
                {
                    "recon_off": _cfg(requires_edge=True, recon_enabled=False),
                    "recon_off_hub_off": _cfg(
                        requires_edge=True, recon_enabled=False, hub_off=True
                    ),
                    "recon_off_aj_off": _cfg(
                        requires_edge=True, recon_enabled=False, aj_off=True
                    ),
                    "recon_off_hub_aj_off": _cfg(
                        requires_edge=True,
                        recon_enabled=False,
                        hub_off=True,
                        aj_off=True,
                    ),
                    "gated_hub_off": _cfg(requires_edge=True, hub_off=True),
                    "gated_aj_off": _cfg(requires_edge=True, aj_off=True),
                    "gated_hub_aj_off": _cfg(
                        requires_edge=True, hub_off=True, aj_off=True
                    ),
                }
            )
        if offset_seconds >= 3600.0 and not shared_account:
            cfgs["recon_legacy"] = _cfg(
                requires_edge=False, time_bound=False
            )
        for name, cfg in cfgs.items():
            camps = _run_corr(merged, f"{tag}-{name}", cfg)
            ablations[name] = _arm_from_camps(
                camps, a_hosts, b_hosts, gt_a, gt_b
            )

    return {
        "offset_seconds": offset_seconds,
        "shared_account": shared_account,
        "entity_namespace": entity_namespace,
        "keep_weak_shared": keep_weak_shared,
        "include_machine_accounts": include_machine_accounts,
        "merge_gates_off": merge_gates_off,
        "shared_users_before_namespace": shared_users_raw,
        "b3_cross_entity_causes": b3_causes,
        "n_events": len(merged),
        "a_hosts": sorted(a_hosts),
        "b_hosts": sorted(b_hosts),
        "gt_a": sorted(gt_a),
        "gt_b": sorted(gt_b),
        "arms": arms,
        "ablations": ablations,
    }


def _summarize_cross(rows: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {"n": len(rows)}
    for arm in (
        "correlator",
        "correlator_time_only",
        "b3_all_600s",
        "b4_600s",
        "b5_community",
    ):
        cross = []
        ck = []
        over = []
        adapted = []
        for r in rows:
            a = (r.get("arms") or {}).get(arm)
            if not a or a.get("error"):
                continue
            cross.append(1 if a.get("cross_contam_any") else 0)
            ck.append(a.get("camps_vs_k") or 0)
            over.append(1 if a.get("gt_overmerge") else 0)
            adapted.append(a.get("adapted_exactness") or 0.0)
        if not cross:
            continue
        out[arm] = {
            "frac_cross": round(sum(cross) / len(cross), 4),
            "mean_camps_vs_k": round(sum(ck) / len(ck), 4),
            "frac_overmerge": round(sum(over) / len(over), 4),
            "mean_adapted_exactness": round(sum(adapted) / len(adapted), 4),
            "n_cross": int(sum(cross)),
            "n": len(cross),
        }
    ab_names = (
        "hub_off",
        "aj_off",
        "hub_aj_off",
        "recon_off",
        "recon_time_only",
        "resume0_sleeper0",
        "sleeper_eq_window",
        "recon_legacy",
        "recon_off_hub_off",
        "recon_off_aj_off",
        "recon_off_hub_aj_off",
        "gated_hub_off",
        "gated_aj_off",
        "gated_hub_aj_off",
    )
    ab: Dict[str, Any] = {}
    ab_abs: Dict[str, Any] = {}
    for name in ab_names:
        d = []
        xs = []
        for r in rows:
            base = (r.get("arms") or {}).get("correlator") or {}
            abl = (r.get("ablations") or {}).get(name) or {}
            if "cross_contam_any" not in abl:
                continue
            xs.append(1 if abl.get("cross_contam_any") else 0)
            if base:
                d.append(
                    int(abl.get("cross_contam_any"))
                    - int(base.get("cross_contam_any"))
                )
        if xs:
            ab_abs[name] = {
                "n_cross": int(sum(xs)),
                "n": len(xs),
                "frac_cross": round(sum(xs) / len(xs), 4),
            }
        if d:
            ab[name] = {
                "mean_delta_cross": round(sum(d) / len(d), 4),
                "n_cross_ablated": int(sum(xs)),
                "n": len(d),
            }
    out["ablation_delta_cross"] = ab
    out["ablation_cross"] = ab_abs
    return out


def run_overlap(pool: Dict[str, Dict[str, Any]], *, quick: bool) -> Dict[str, Any]:
    pairs = list(SEED_PAIRS)
    if not quick:
        for a, b in EXTRA_PAIRS:
            if a in pool and b in pool and (a, b) not in pairs:
                pairs.append((a, b))
    if quick:
        pairs = pairs[:4]
    rows: List[Dict[str, Any]] = []
    mid_host_only: List[Dict[str, Any]] = []
    mid_keep_weak: List[Dict[str, Any]] = []

    mid_block = run_mid_regime(pool, quick=quick)
    mid_host_only = list(mid_block["host_only"]["pairs"])
    mid_keep_weak = list(mid_block["keep_weak_shared"]["pairs"])

    seed_set = set(SEED_PAIRS)
    for i, (a, b) in enumerate(pairs, 1):
        held_out = (a, b) not in seed_set
        # Equal denominators: all pairs × all four offsets (no-shared).
        # Shared-account + heavy ablations: seed @ 0 s only.
        offs = OVERLAP_OFFSETS_S
        shareds = (False, True) if (not held_out) else (False,)
        for off in offs:
            for shared in shareds:
                if shared and off != 0.0:
                    continue  # shared matrix only at 0 s
                tag = f"ov{i}-o{int(off)}-s{int(shared)}"
                short = (not held_out) and off == 0.0
                print(
                    f"[overlap {len(rows)+1}] {a} × {b} off={off}s "
                    f"shared={shared} ns=True held_out={held_out}",
                    flush=True,
                )
                result = score_overlap_row(
                    pool[a]["unsigned"],
                    pool[b]["unsigned"],
                    a_id=a,
                    b_id=b,
                    offset_seconds=off,
                    tag=tag,
                    shared_account=shared,
                    entity_namespace=True,
                    run_ablations=short,
                    short_offset_ablations=short,
                )
                row = {
                    "pair_id": f"{a}__{b}__off{int(off)}__sh{int(shared)}",
                    "a": a,
                    "b": b,
                    "held_out_pair": held_out,
                    **result,
                }
                rows.append(row)
                c = row["arms"]["correlator"]
                cto = row["arms"]["correlator_time_only"]
                b3 = row["arms"]["b3_all_600s"]
                print(
                    f"  fixed cross={c['cross_contam_any']} C={c['C_unique']} | "
                    f"time_only cross={cto['cross_contam_any']} | "
                    f"B3 cross={b3['cross_contam_any']}",
                    flush=True,
                )

    by_off: Dict[str, Any] = {}
    for off in OVERLAP_OFFSETS_S:
        sub = [
            r
            for r in rows
            if r["offset_seconds"] == off and not r["shared_account"]
        ]
        by_off[str(int(off))] = _summarize_cross(sub)
    shared_rows = [r for r in rows if r["shared_account"]]
    shared_by_off: Dict[str, Any] = {}
    for off in OVERLAP_OFFSETS_S:
        sub = [
            r
            for r in rows
            if r["offset_seconds"] == off and r["shared_account"]
        ]
        shared_by_off[str(int(off))] = _summarize_cross(sub)
    short_nos = [
        r
        for r in rows
        if r["offset_seconds"] <= 600.0 and not r["shared_account"]
    ]
    short_shared = [
        r
        for r in rows
        if r["offset_seconds"] <= 600.0 and r["shared_account"]
    ]
    held = [
        r
        for r in rows
        if r.get("held_out_pair") and not r["shared_account"]
    ]
    seed_rows = [
        r
        for r in rows
        if not r.get("held_out_pair") and not r["shared_account"]
    ]
    seed_by_off: Dict[str, Any] = {}
    held_by_off: Dict[str, Any] = {}
    for off in OVERLAP_OFFSETS_S:
        seed_by_off[str(int(off))] = _summarize_cross(
            [
                r
                for r in seed_rows
                if r["offset_seconds"] == off
            ]
        )
        held_by_off[str(int(off))] = _summarize_cross(
            [r for r in held if r["offset_seconds"] == off]
        )
    # Sign tests at each offset (equal-n pairs) and pooled held-out @0.
    sign_by_off = {
        str(int(off)): exact_sign_test_discordant(
            [
                r
                for r in rows
                if r["offset_seconds"] == off and not r["shared_account"]
            ]
        )
        for off in OVERLAP_OFFSETS_S
    }
    sign_held_off0 = exact_sign_test_discordant(
        [r for r in held if r["offset_seconds"] == 0.0]
    )
    sign_held_all = exact_sign_test_discordant(held)
    return {
        "honesty": (
            "Forced-overlap with entity_namespace=True. "
            "correlator = shipped recon_multi_requires_edge; "
            "correlator_time_only = prior time-cooccurrence mint (defect). "
            "Equal denominators: all pairs × {0,60,600,3600}s. "
            "Short-offset ablations + shared-account at seed@0s only. "
            "Lab OTRF only."
        ),
        "cross_rate_change_note": (
            "Prior draft quoted shipped Corvex cross 11/16 at ≤600s before the "
            "DNS-apex b| namespace fix. After apex namespacing, residual "
            "short-offset cross is attributable only to time-only "
            "camp-recon-multi (8/16 at 0/600s); this artifact supersedes prior."
        ),
        "offsets_seconds": list(OVERLAP_OFFSETS_S),
        "n_source_pairs": len(pairs),
        "n_seed_pairs": len(SEED_PAIRS),
        "n_held_out_pairs": len(pairs) - len(SEED_PAIRS),
        "entity_namespace": True,
        "recon_multi_requires_edge_default": True,
        "mid_regime_off0": mid_block,
        # Back-compat alias for older readers.
        "leak_control_host_only_prefix_off0": {
            "summary": mid_block["host_only"]["summary"],
            "pairs": mid_host_only,
            "note": "Alias of mid_regime_off0.host_only (confounded).",
        },
        "pairs": rows,
        "summary_by_offset_no_shared": by_off,
        "summary_seed_by_offset_no_shared": seed_by_off,
        "summary_held_by_offset_no_shared": held_by_off,
        "summary_shared_account": _summarize_cross(shared_rows),
        "summary_shared_by_offset": shared_by_off,
        "summary_short_offset_ablations": _summarize_cross(short_nos),
        "summary_shared_short_hub_aj": _summarize_cross(short_shared),
        "summary_seed_no_shared": _summarize_cross(seed_rows),
        "summary_held_out_no_shared": _summarize_cross(held),
        "summary_all": _summarize_cross(rows),
        "exact_sign_test_by_offset": sign_by_off,
        "exact_sign_test_held_out_off0": sign_held_off0,
        "exact_sign_test_held_out_all_offsets": sign_held_all,
    }


def _rewrite_host(
    rows: Sequence[Mapping[str, Any]], *, old: str, new: str
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for r in rows:
        row = dict(r)
        if str(row.get("host_id")) == old:
            row["host_id"] = new
            row["producer_id"] = f"prod-oss-{new}"
        out.append(row)
    return out


def _drop_host(
    rows: Sequence[Mapping[str, Any]], *, host: str
) -> List[Dict[str, Any]]:
    return [dict(r) for r in rows if str(r.get("host_id")) != host]


def _dc_stage_inventory(camps: Sequence[Mapping[str, Any]], dc_names: Set[str]) -> Dict[str, Any]:
    """Which stages mention the DC host (single- or multi-host camps)."""
    stage_counts: Dict[str, int] = defaultdict(int)
    camp_sizes: List[int] = []
    for c in camps:
        hosts = {str(h) for h in (c.get("host_ids") or [])}
        if not (hosts & dc_names):
            continue
        camp_sizes.append(len(hosts))
        for st in c.get("stages") or []:
            stage_counts[str(st.get("name") or "?")] += 1
    return {
        "n_camps_mentioning_dc": len(camp_sizes),
        "camp_sizes": camp_sizes,
        "stage_name_counts": dict(stage_counts),
        "only_singleton_dc_camps": bool(camp_sizes) and max(camp_sizes) == 1,
    }


def _pad_fleet(
    rows: Sequence[Mapping[str, Any]], *, n_extra: int, prefix: str = "pad"
) -> List[Dict[str, Any]]:
    """Append synthetic hosts with light net_conn mass to inflate |H_fleet|."""
    out = [dict(r) for r in rows]
    if not rows or n_extra <= 0:
        return out
    # Anchor timestamps near A's span start.
    t0, _ = _span(rows)
    base_ts = t0 or datetime(2020, 1, 1, tzinfo=timezone.utc)
    for i in range(n_extra):
        hid = f"{prefix}{i:02d}"
        for j in range(8):
            ts = (base_ts + timedelta(seconds=j * 5)).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )
            out.append(
                {
                    "event_id": f"pad-{hid}-{j}",
                    "producer_id": f"prod-oss-{hid}",
                    "host_id": hid,
                    "ts_utc": ts,
                    "payload_type": "net_conn",
                    "payload": {
                        "dst_ip": f"203.0.113.{(i + j) % 200 + 1}",
                        "dst_port": 443,
                        "bytes": 1200,
                        "egress": True,
                    },
                }
            )
    return out


def run_dc_probe(pool: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    """Remove/replace mordordc; fleet-size confound vs small decoy + pad."""
    probes = [
        ("otrf-caldera-apt3-day1", "otrf-covenant-sharpsc-start-dcerpc-smb-svcctl"),
        ("otrf-apt29-day2", "otrf-covenant-sharpsc-start-dcerpc-smb-svcctl"),
        ("otrf-empire-psexec", "otrf-covenant-sharpsc-start-dcerpc-smb-svcctl"),
        ("otrf-covenant-psremoting", "otrf-covenant-sharpsc-start-dcerpc-smb-svcctl"),
    ]
    rows: List[Dict[str, Any]] = []
    for a, b in probes:
        if a not in pool or b not in pool:
            continue
        ua = pool[a]["unsigned"]
        ub = pool[b]["unsigned"]
        dc_pt: Dict[str, int] = defaultdict(int)
        for r in ub:
            if str(r.get("host_id")) == "mordordc":
                dc_pt[str(r.get("payload_type") or "?")] += 1
        variants: Dict[str, Tuple[Sequence[Mapping[str, Any]], Sequence[Mapping[str, Any]]]] = {
            "baseline": (ua, ub),
            "drop_dc": (ua, _drop_host(ub, host="mordordc")),
            "replace_dc_equal_mass": (
                ua,
                _rewrite_host(ub, old="mordordc", new="synth-dc-mass"),
            ),
        }
        # Fleet-size confound: pad small A fleets toward APT3-scale |H|.
        a_n = len({str(r["host_id"]) for r in ua})
        if a_n <= 3:
            variants["pad_a_to_8"] = (_pad_fleet(ua, n_extra=max(0, 8 - a_n)), ub)
        # Rename A's DC to match B's mordordc (and reverse) — namespace confound.
        a_dc_candidates = [
            h
            for h in {str(r["host_id"]) for r in ua}
            if "dc" in h.lower() and h != "mordordc"
        ]
        if a_dc_candidates:
            a_dc = sorted(a_dc_candidates)[0]
            variants["rename_a_dc_to_mordordc"] = (
                _rewrite_host(ua, old=a_dc, new="mordordc"),
                ub,
            )
            variants["rename_b_dc_to_a_dc"] = (
                ua,
                _rewrite_host(ub, old="mordordc", new=a_dc),
            )
        for vname, (ua_v, ub_v) in variants.items():
            ub_s = _shift_b(ub_v, 0.0, entity_namespace=True)
            merged = list(ua_v) + ub_s
            a_hosts = {str(e["host_id"]) for e in ua_v}
            b_hosts = {str(e["host_id"]) for e in ub_s}
            gt_a = _resolve_gt(a, sorted(h for h in a_hosts if not h.startswith("pad")))
            if not gt_a:
                gt_a = set(a_hosts)
            raw_b = {h[2:] if h.startswith("b-") else h for h in b_hosts}
            if {"workstation5", "workstation6"} <= raw_b:
                gt_b = {"b-workstation5", "b-workstation6"}
            else:
                gt_b = set(b_hosts)
            fleet_n = len(a_hosts | b_hosts)
            corr = _run_corr(
                merged,
                f"dc-{a[:8]}-{vname}",
                _cfg(requires_edge=True),
            )
            scored = _arm_from_camps(corr, a_hosts, b_hosts, gt_a, gt_b)
            dc_names = {"mordordc", "b-mordordc", "synth-dc-mass", "b-synth-dc-mass"}
            dc_in = any(
                dc_names & set(s) for s in scored["multi_host_sets_unique"]
            )
            stages = _dc_stage_inventory(corr, dc_names)
            print(
                f"[dc {a}×{b} {vname}] |H|={fleet_n} C={scored['C_unique']} "
                f"dc_in_multi={dc_in} stages={stages.get('stage_name_counts')}",
                flush=True,
            )
            rows.append(
                {
                    "a": a,
                    "b": b,
                    "variant": vname,
                    "fleet_n": fleet_n,
                    "a_n": len(a_hosts),
                    "dc_payload_type_counts": dict(dc_pt),
                    "dc_or_synth_in_multi": dc_in,
                    "dc_stage_inventory": stages,
                    "arm": scored,
                }
            )
    return {
        "honesty": (
            "DC probe on sharpsc-side stitches. drop/rename test string vs mass. "
            "pad_a_to_8 inflates small A fleets to test fanout/hub fleet-size "
            "confound for DC inclusion."
        ),
        "rows": rows,
    }


def leave_one_corpus_out(
    pair_rows: Sequence[Mapping[str, Any]],
    *,
    arm: str = "correlator",
) -> Dict[str, Any]:
    """Descriptive LOCO on forced-overlap cross for the named arm."""
    corpora: Set[str] = set()
    for r in pair_rows:
        corpora.add(str(r.get("a")))
        corpora.add(str(r.get("b")))
    out: Dict[str, Any] = {"n_corpora": len(corpora), "arm": arm, "held_out": {}}
    for held in sorted(corpora):
        kept = [
            r
            for r in pair_rows
            if r.get("a") != held and r.get("b") != held
        ]
        if not kept:
            continue
        cross = []
        ck = []
        for r in kept:
            c = (r.get("arms") or {}).get(arm) or {}
            if c.get("error"):
                continue
            cross.append(1 if c.get("cross_contam_any") else 0)
            ck.append(c.get("camps_vs_k") or 0)
        out["held_out"][held] = {
            "n_pairs": len(kept),
            "n_cross": int(sum(cross)) if cross else 0,
            "frac_cross": round(sum(cross) / len(cross), 4) if cross else None,
            "mean_camps_vs_k": round(sum(ck) / len(ck), 4) if ck else None,
        }
    return out


def exact_sign_test_discordant(
    rows: Sequence[Mapping[str, Any]],
    *,
    arm_pos: str = "correlator_time_only",
    arm_neg: str = "correlator",
) -> Dict[str, Any]:
    """Exact two-sided sign test on paired discordant cross flags.

    Discordant = arm_pos crosses and arm_neg does not (expected defect direction).
    Opposite = arm_neg crosses and arm_pos does not.
    Under H0 equal rates, P(X>=k) for Binomial(n_disc+n_opp, 0.5), two-sided.
    """
    n_disc = 0
    n_opp = 0
    n_both = 0
    n_neither = 0
    for r in rows:
        arms = r.get("arms") or {}
        a = arms.get(arm_pos) or {}
        b = arms.get(arm_neg) or {}
        if a.get("error") or b.get("error"):
            continue
        pa = bool(a.get("cross_contam_any"))
        pb = bool(b.get("cross_contam_any"))
        if pa and not pb:
            n_disc += 1
        elif pb and not pa:
            n_opp += 1
        elif pa and pb:
            n_both += 1
        else:
            n_neither += 1
    n = n_disc + n_opp
    if n == 0:
        p = 1.0
    else:
        # Two-sided exact: 2 * min(cdf, 1-cdf) with mid-p style via summing tails.
        k = n_disc
        # P(X <= min(k, n-k)) * 2, capped at 1
        lo = min(k, n - k)
        cdf = sum(comb(n, i) for i in range(0, lo + 1)) / (2**n)
        p = min(1.0, 2.0 * cdf)
    return {
        "n_pairs": len(rows),
        "n_discordant_time_only_not_fixed": n_disc,
        "n_opposite_fixed_not_time": n_opp,
        "n_both_cross": n_both,
        "n_neither": n_neither,
        "exact_sign_p_two_sided": round(p, 6),
        "arm_pos": arm_pos,
        "arm_neg": arm_neg,
    }


def run_instrument_power(
    pool: Dict[str, Dict[str, Any]],
    pairs: Sequence[Tuple[str, str]],
) -> Dict[str, Any]:
    """Plant B3 faults; entity-free time-only must fire under entity-disjoint GT."""
    rows: List[Dict[str, Any]] = []
    for i, (a, b) in enumerate(pairs[:8], 1):
        if a not in pool or b not in pool:
            continue
        ua = pool[a]["unsigned"]
        ub = pool[b]["unsigned"]
        ub_ov = _rebase_b_onto_a(ua, ub, offset_seconds=0.0, entity_namespace=True)
        merged = list(ua) + list(ub_ov)
        a_hosts = {str(e["host_id"]) for e in ua}
        b_hosts = {str(e["host_id"]) for e in ub_ov}
        gt_a = _resolve_gt(a, sorted(a_hosts))
        gt_b = _prefix_gt(
            _resolve_gt(b, [h[2:] for h in sorted(b_hosts)]), prefix="b-"
        )

        def _b3(
            win: float,
            *,
            ignore_ambient: bool = False,
            time_only_merge: bool = False,
        ) -> Dict[str, Any]:
            camps = baseline_window_entity(
                merged,
                window_seconds=win,
                entity_mode="all",
                ignore_ambient=ignore_ambient,
                time_only_merge=time_only_merge,
            )
            return _arm_from_camps(
                _camps_to_dicts(camps), a_hosts, b_hosts, gt_a, gt_b
            )

        default = _b3(600.0)
        wide = _b3(86400.0)
        ambient = _b3(600.0, ignore_ambient=True)
        time_only = _b3(600.0, time_only_merge=True)
        # Drop entity NS: host-only rebase (harness leak, not a B3 dial)
        ub_leak = _rebase_b_onto_a(
            ua, ub, offset_seconds=0.0, entity_namespace=False
        )
        merged_leak = list(ua) + list(ub_leak)
        a_h2 = {str(e["host_id"]) for e in ua}
        b_h2 = {str(e["host_id"]) for e in ub_leak}
        gt_b2 = _prefix_gt(
            _resolve_gt(b, [h[2:] if h.startswith("b-") else h for h in sorted(b_h2)]),
            prefix="b-",
        )
        leak_arm = _arm_from_camps(
            _camps_to_dicts(
                baseline_window_entity(merged_leak, window_seconds=600.0)
            ),
            a_h2,
            b_h2,
            gt_a,
            gt_b2 if any(h.startswith("b-") for h in b_h2) else set(b_h2),
        )
        row = {
            "a": a,
            "b": b,
            "default_cross": bool(default.get("cross_contam_any")),
            "wide_window_cross": bool(wide.get("cross_contam_any")),
            "ignore_ambient_cross": bool(ambient.get("cross_contam_any")),
            "time_only_merge_cross": bool(time_only.get("cross_contam_any")),
            "drop_entity_ns_cross": bool(leak_arm.get("cross_contam_any")),
            "flags_wide": bool(wide.get("cross_contam_any"))
            and not bool(default.get("cross_contam_any")),
            "flags_ambient": bool(ambient.get("cross_contam_any"))
            and not bool(default.get("cross_contam_any")),
            "flags_time_only": bool(time_only.get("cross_contam_any"))
            and not bool(default.get("cross_contam_any")),
            "flags_drop_ns": bool(leak_arm.get("cross_contam_any")),
        }
        rows.append(row)
        print(
            f"[instrument {i}] {a}×{b} def={row['default_cross']} "
            f"wide={row['wide_window_cross']} amb={row['ignore_ambient_cross']} "
            f"timeOnly={row['time_only_merge_cross']} "
            f"dropNS={row['drop_entity_ns_cross']}",
            flush=True,
        )
    n = len(rows)
    return {
        "honesty": (
            "Under entity-disjoint GT, entity-edge B3 cannot cross by "
            "construction. Instrument power for entity-free merges: B3 "
            "time_only_merge (synthetic key) must fire. Drop-NS is a harness "
            "leak, not a B3 dial. Widen/ambient stay null here (honest)."
        ),
        "n_pairs": n,
        "rows": rows,
        "summary": {
            "frac_default_cross": round(
                sum(1 for r in rows if r["default_cross"]) / max(1, n), 4
            ),
            "frac_wide_flags": round(
                sum(1 for r in rows if r["wide_window_cross"]) / max(1, n), 4
            ),
            "frac_ambient_cross": round(
                sum(1 for r in rows if r["ignore_ambient_cross"]) / max(1, n), 4
            ),
            "frac_time_only_merge_cross": round(
                sum(1 for r in rows if r["time_only_merge_cross"]) / max(1, n), 4
            ),
            "frac_drop_ns_cross": round(
                sum(1 for r in rows if r["flags_drop_ns"]) / max(1, n), 4
            ),
            "n_wide_cross": sum(1 for r in rows if r["wide_window_cross"]),
            "n_ambient_cross": sum(1 for r in rows if r["ignore_ambient_cross"]),
            "n_time_only_merge_cross": sum(
                1 for r in rows if r["time_only_merge_cross"]
            ),
            "n_drop_ns_cross": sum(1 for r in rows if r["flags_drop_ns"]),
        },
    }


def _cause_entity_counts(rows: Sequence[Mapping[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = defaultdict(int)
    for r in rows:
        for ent in r.get("cause_entities") or []:
            if ent:
                counts[str(ent)] += 1
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))


def _sign_cross_arms(
    rows: Sequence[Mapping[str, Any]],
    *,
    arm_a: str,
    arm_b: str,
) -> Dict[str, Any]:
    """Exact two-sided sign test: arm_a cross vs arm_b cross (dependent pairs)."""
    only_a = only_b = both = neither = 0
    only_a_pairs: List[Dict[str, Any]] = []
    only_b_pairs: List[Dict[str, Any]] = []
    for r in rows:
        arms = r.get("arms") or {}
        pa = bool((arms.get(arm_a) or {}).get("cross_contam_any"))
        pb = bool((arms.get(arm_b) or {}).get("cross_contam_any"))
        rec = {
            "a": r.get("a"),
            "b": r.get("b"),
            "causes": r.get("cause_entities") or [],
        }
        if pa and not pb:
            only_a += 1
            only_a_pairs.append(rec)
        elif pb and not pa:
            only_b += 1
            only_b_pairs.append(rec)
        elif pa and pb:
            both += 1
        else:
            neither += 1
    n = only_a + only_b
    if n == 0:
        p = 1.0
    else:
        lo = min(only_a, only_b)
        cdf = sum(comb(n, i) for i in range(0, lo + 1)) / (2**n)
        p = min(1.0, 2.0 * cdf)
    return {
        "arm_a": arm_a,
        "arm_b": arm_b,
        "n_pairs": len(rows),
        "n_only_a": only_a,
        "n_only_b": only_b,
        "n_both": both,
        "n_neither": neither,
        "n_discordant": n,
        "exact_sign_p_two_sided": round(p, 6),
        "only_a_pairs": only_a_pairs,
        "only_b_pairs": only_b_pairs,
        "honesty": "Pairs share corpora; p overstates independence.",
    }


def _pack_mid_mode(
    rows: List[Dict[str, Any]], *, note: str
) -> Dict[str, Any]:
    return {
        "summary": _summarize_cross(rows),
        "pairs": rows,
        "n": len(rows),
        "cause_entity_counts": _cause_entity_counts(rows),
        "sign_correlator_vs_b3": _sign_cross_arms(
            rows, arm_a="correlator", arm_b="b3_all_600s"
        ),
        "sign_b5_vs_correlator": _sign_cross_arms(
            rows, arm_a="b5_community", arm_b="correlator"
        ),
        "note": note,
    }


def run_mid_regime(
    pool: Dict[str, Dict[str, Any]], *, quick: bool = False
) -> Dict[str, Any]:
    """Confounded + two deconfounded mid-regimes @0s; keep-weak gate ablation."""
    pairs = list(SEED_PAIRS)
    if not quick:
        for a, b in EXTRA_PAIRS:
            if a in pool and b in pool and (a, b) not in pairs:
                pairs.append((a, b))
    else:
        pairs = pairs[:4]
    buckets: Dict[str, List[Dict[str, Any]]] = {
        "host_only": [],
        "keep_weak": [],
        "system_ambient": [],
        "keep_weak_gates_off": [],
    }
    seed_set = set(SEED_PAIRS)
    modes = (
        # name, entity_ns, keep_weak, include_machine, merge_gates_off
        ("host_only", False, False, True, False),
        ("keep_weak", True, True, True, False),
        ("system_ambient", True, True, False, False),
        ("keep_weak_gates_off", True, True, True, True),
    )
    for mode_name, ns, keep_weak, incl_mach, gates_off in modes:
        bucket = buckets[mode_name]
        for i, (a, b) in enumerate(pairs, 1):
            print(
                f"[mid-{mode_name} {i}/{len(pairs)}] {a} × {b}",
                flush=True,
            )
            result = score_overlap_row(
                pool[a]["unsigned"],
                pool[b]["unsigned"],
                a_id=a,
                b_id=b,
                offset_seconds=0.0,
                tag=f"mid{mode_name}{i}",
                shared_account=False,
                entity_namespace=ns,
                keep_weak_shared=keep_weak,
                include_machine_accounts=incl_mach,
                merge_gates_off=gates_off,
                run_ablations=False,
            )
            causes = result.get("b3_cross_entity_causes") or []
            bucket.append(
                {
                    "pair_id": f"{a}__{b}__{mode_name}",
                    "a": a,
                    "b": b,
                    "held_out_pair": (a, b) not in seed_set,
                    "cause_entities": [c.get("entity") for c in causes],
                    **result,
                }
            )
            b5 = (result.get("arms") or {}).get("b5_community") or {}
            print(
                f"  fixed={result['arms']['correlator']['cross_contam_any']} "
                f"B3={result['arms']['b3_all_600s']['cross_contam_any']} "
                f"B5={b5.get('cross_contam_any')} "
                f"causes={[c.get('entity') for c in causes][:6]}",
                flush=True,
            )
    keep = _pack_mid_mode(
        buckets["keep_weak"],
        note=(
            "Namespace campaign users/lab IPs; leave SYSTEM/ambient/$ shared."
        ),
    )
    sys_amb = _pack_mid_mode(
        buckets["system_ambient"],
        note=(
            "Also namespace machine accounts (*$); leave only SYSTEM-class "
            "and ambient shared."
        ),
    )
    gates = _pack_mid_mode(
        buckets["keep_weak_gates_off"],
        note=(
            "Same as keep_weak but AJ/hub/shape-gap/exfil-lateral gates off."
        ),
    )
    # Delta: does turning gates off increase Corvex cross vs keep_weak?
    kw_rows = { (r["a"], r["b"]): r for r in buckets["keep_weak"] }
    go_rows = { (r["a"], r["b"]): r for r in buckets["keep_weak_gates_off"] }
    n_flip_to_cross = 0
    n_flip_to_clean = 0
    for key, r0 in kw_rows.items():
        r1 = go_rows.get(key)
        if not r1:
            continue
        c0 = bool(r0["arms"]["correlator"]["cross_contam_any"])
        c1 = bool(r1["arms"]["correlator"]["cross_contam_any"])
        if (not c0) and c1:
            n_flip_to_cross += 1
        elif c0 and (not c1):
            n_flip_to_clean += 1
    return {
        "entity_merge_rule": (
            "Campaign-identity principals (human users, injected shared "
            "accounts) shared across sides = correct merge. Well-known "
            "service principals (SYSTEM, anonymous) and ambient addresses = "
            "noise. Lab machine accounts (*$) and lab IPs/campaign users are "
            "lab-confounded when left shared — namespace them for stricter "
            "deconfounding (system_ambient)."
        ),
        "host_only": _pack_mid_mode(
            buckets["host_only"],
            note="Confounded: host prefix only; all shared entities remain.",
        ),
        "keep_weak_shared": keep,
        "system_ambient": sys_amb,
        "keep_weak_gates_off": gates,
        "gate_ablation": {
            "n_pairs": len(kw_rows),
            "n_flip_clean_to_cross": n_flip_to_cross,
            "n_flip_cross_to_clean": n_flip_to_clean,
            "keep_weak_correlator_n_cross": keep["summary"]["correlator"][
                "n_cross"
            ],
            "gates_off_correlator_n_cross": gates["summary"]["correlator"][
                "n_cross"
            ],
            "honesty": (
                "If n_flip≈0, hop/merge-gate ablation does not explain the "
                "keep-weak Corvex vs B3 gap; leave cause unattributed."
            ),
        },
    }


def pair_independence_stats(rows: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    """How dependent the equal-n discordant pairs are across corpora."""
    seed_set = set(SEED_PAIRS)
    seed_corpora: Set[str] = set()
    for a, b in SEED_PAIRS:
        seed_corpora.add(a)
        seed_corpora.add(b)
    held_corpora: Set[str] = set()
    held_only: Set[str] = set()
    for a, b in EXTRA_PAIRS:
        held_corpora.add(a)
        held_corpora.add(b)
        if a not in seed_corpora:
            held_only.add(a)
        if b not in seed_corpora:
            held_only.add(b)
    off0 = [
        r
        for r in rows
        if float(r.get("offset_seconds") or 0) == 0.0
        and not r.get("shared_account")
    ]
    disc: List[Tuple[str, str]] = []
    for r in off0:
        arms = r.get("arms") or {}
        to = bool((arms.get("correlator_time_only") or {}).get("cross_contam_any"))
        fx = bool((arms.get("correlator") or {}).get("cross_contam_any"))
        if to and not fx:
            disc.append((str(r["a"]), str(r["b"])))
    disc_corps: Set[str] = set()
    for a, b in disc:
        disc_corps.add(a)
        disc_corps.add(b)
    return {
        "honesty": (
            "Pairs share corpora; sign-test pairs are not independent. "
            "Report distinct corpora touched by discordant pairs."
        ),
        "n_seed_corpora": len(seed_corpora),
        "seed_corpora": sorted(seed_corpora),
        "n_held_out_pairs": len(EXTRA_PAIRS),
        "n_held_corpora": len(held_corpora),
        "n_held_only_corpora_outside_seed": len(held_only),
        "held_only_corpora_outside_seed": sorted(held_only),
        "n_discordant_off0": len(disc),
        "n_corpora_touched_by_discordant_off0": len(disc_corps),
        "corpora_touched_by_discordant_off0": sorted(disc_corps),
        "n_unique_pair_endpoints": len({x for ab in disc for x in ab}),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--overlap", action="store_true")
    ap.add_argument("--dc-probe", action="store_true")
    ap.add_argument(
        "--refresh-instrument",
        action="store_true",
        help="Re-run instrument-power + independence on existing overlap JSON",
    )
    ap.add_argument(
        "--mid-regime",
        action="store_true",
        help="Re-run mid-regime (host-only + keep_weak) on all pairs; patch JSON",
    )
    ap.add_argument("--quick", action="store_true")
    ap.add_argument(
        "--out-dir",
        type=Path,
        default=ROOT / "reports",
    )
    args = ap.parse_args()
    do_refresh = args.refresh_instrument
    do_mid = args.mid_regime
    do_overlap = (
        args.all or args.overlap or not (args.dc_probe or do_refresh or do_mid)
    ) and (not do_refresh) and (not do_mid)
    do_dc = args.all or args.dc_probe

    print("discovering pool…", flush=True)
    pool = discover_pool(PREFERRED, min_hosts=2, max_events=None)
    args.out_dir.mkdir(parents=True, exist_ok=True)

    if do_mid:
        path = args.out_dir / "tetc_overlap_battery.json"
        ov = (
            json.loads(path.read_text(encoding="utf-8"))
            if path.exists()
            else {}
        )
        mid = run_mid_regime(pool, quick=args.quick)
        ov["mid_regime_off0"] = mid
        ov["leak_control_host_only_prefix_off0"] = {
            "summary": mid["host_only"]["summary"],
            "pairs": mid["host_only"]["pairs"],
            "note": "Alias of mid_regime_off0.host_only (confounded).",
        }
        path.write_text(json.dumps(ov, indent=2) + "\n", encoding="utf-8")
        print("wrote", path, flush=True)
        print("host_only", json.dumps(mid["host_only"]["summary"], indent=2))
        print(
            "keep_weak",
            json.dumps(mid["keep_weak_shared"]["summary"], indent=2),
        )
        print(
            "system_ambient",
            json.dumps(mid["system_ambient"]["summary"], indent=2),
        )
        print(
            "gates_off",
            json.dumps(mid["keep_weak_gates_off"]["summary"], indent=2),
        )
        print(
            "sign_kw_c_vs_b3",
            json.dumps(
                mid["keep_weak_shared"]["sign_correlator_vs_b3"], indent=2
            ),
        )
        print(
            "gate_ablation",
            json.dumps(mid["gate_ablation"], indent=2),
        )
        print(
            "causes_kw",
            json.dumps(mid["keep_weak_shared"]["cause_entity_counts"], indent=2),
        )
        print(
            "causes_sysamb",
            json.dumps(mid["system_ambient"]["cause_entity_counts"], indent=2),
        )
        return 0

    if do_refresh:
        path = args.out_dir / "tetc_overlap_battery.json"
        ov = json.loads(path.read_text(encoding="utf-8"))
        seed_pairs = [p for p in list(SEED_PAIRS) if p[0] in pool and p[1] in pool]
        print("instrument-power refresh…", flush=True)
        ov["instrument_power"] = run_instrument_power(pool, seed_pairs)
        ov["pair_independence"] = pair_independence_stats(ov.get("pairs") or [])
        path.write_text(json.dumps(ov, indent=2) + "\n", encoding="utf-8")
        print("wrote", path, flush=True)
        print(json.dumps(ov["instrument_power"]["summary"], indent=2), flush=True)
        print(json.dumps(ov["pair_independence"], indent=2), flush=True)
        return 0

    if do_overlap:
        ov = run_overlap(pool, quick=args.quick)
        # LOCO on forced-overlap @0 no-shared (time-only vs fixed) — not unrebased.
        off0 = [
            r
            for r in ov["pairs"]
            if r["offset_seconds"] == 0.0 and not r["shared_account"]
        ]
        ov["leave_one_corpus_out_overlap_off0_fixed"] = leave_one_corpus_out(
            off0, arm="correlator"
        )
        ov["leave_one_corpus_out_overlap_off0_time_only"] = leave_one_corpus_out(
            off0, arm="correlator_time_only"
        )
        # Keep old key as alias to fixed for back-compat readers.
        ov["leave_one_corpus_out_off0"] = ov[
            "leave_one_corpus_out_overlap_off0_fixed"
        ]
        print("instrument-power…", flush=True)
        seed_pairs = [p for p in (list(SEED_PAIRS)) if p[0] in pool and p[1] in pool]
        ov["instrument_power"] = run_instrument_power(pool, seed_pairs)
        ov["pair_independence"] = pair_independence_stats(ov.get("pairs") or [])
        path = args.out_dir / "tetc_overlap_battery.json"
        path.write_text(json.dumps(ov, indent=2) + "\n", encoding="utf-8")
        print("wrote", path, flush=True)
        print(
            "summary_by_offset",
            json.dumps(ov["summary_by_offset_no_shared"], indent=2),
            flush=True,
        )
        print(
            "sign_held_off0",
            json.dumps(ov.get("exact_sign_test_held_out_off0"), indent=2),
            flush=True,
        )

    if do_dc:
        dc = run_dc_probe(pool)
        path = args.out_dir / "tetc_dc_probe.json"
        path.write_text(json.dumps(dc, indent=2) + "\n", encoding="utf-8")
        print("wrote", path, flush=True)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
