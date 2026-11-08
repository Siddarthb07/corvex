#!/usr/bin/env python3
"""TETC mixture battery: known-k=2 OTRF stitches with Corr/B3/B4 + hub/AJ ablations.

Writes reports/tetc_mixture_battery.json. Observe-only; no claim_allowed flip.

  python scripts/run_tetc_mixture_battery.py
  python scripts/run_tetc_mixture_battery.py --quick   # fewer pairs, smaller pool
"""

from __future__ import annotations

import argparse
import itertools
import json
import sys
import tempfile
from datetime import datetime, timedelta, timezone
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
from run_opensource_attack_eval import (  # noqa: E402
    _convert,
    _correlate,
    _enrollment,
    _sign,
)

# Curated multi-host partners only (no full labs/opensource walk — keeps runtime sane).
PREFERRED = [
    "otrf-caldera-apt3-day1",
    "otrf-apt29-day2",
    "otrf-covenant-sharpsc-start-dcerpc-smb-svcctl",
    "otrf-empire-psexec",
    "otrf-covenant-psremoting",
    "otrf-covenant-dcsync",
    "otrf-covenant-psremoting-grunt",
    "otrf-covenant-smb-copy",
    "otrf-covenant-sharpwmi",
    "otrf-empire-psremoting",
    "otrf-empire-wmi-exec",
    "otrf-empire-smbexec",
    "otrf-empire-dcom-shellwindows",
    "otrf-covenant-dcom-wsman",
    "otrf-covenant-wmi-hijack",
]

# Locked core eight unique pairs (paper Tables 4–7) plus widened stitches
# (EXTRA) for LOCO / distinct-corpus reporting. Core eight stay first.
SEED_PAIRS: List[Tuple[str, str]] = [
    ("otrf-caldera-apt3-day1", "otrf-covenant-sharpsc-start-dcerpc-smb-svcctl"),
    ("otrf-caldera-apt3-day1", "otrf-empire-psexec"),
    ("otrf-caldera-apt3-day1", "otrf-covenant-psremoting"),
    ("otrf-empire-psexec", "otrf-covenant-sharpsc-start-dcerpc-smb-svcctl"),
    ("otrf-covenant-psremoting", "otrf-covenant-sharpsc-start-dcerpc-smb-svcctl"),
    ("otrf-covenant-dcsync", "otrf-empire-psexec"),
    ("otrf-apt29-day2", "otrf-covenant-sharpsc-start-dcerpc-smb-svcctl"),
    ("otrf-apt29-day2", "otrf-empire-psexec"),
]
EXTRA_PAIRS: List[Tuple[str, str]] = [
    ("otrf-caldera-apt3-day1", "otrf-covenant-smb-copy"),
    ("otrf-apt29-day2", "otrf-covenant-psremoting"),
    ("otrf-empire-wmi-exec", "otrf-covenant-sharpsc-start-dcerpc-smb-svcctl"),
    ("otrf-empire-smbexec", "otrf-covenant-dcsync"),
    ("otrf-covenant-sharpwmi", "otrf-empire-psexec"),
    ("otrf-empire-psremoting", "otrf-caldera-apt3-day1"),
    ("otrf-covenant-wmi-hijack", "otrf-apt29-day2"),
    ("otrf-empire-dcom-shellwindows", "otrf-covenant-psremoting"),
]
CORE_N = 8

# Mordor/OTRF involved-host GT (same sources as compute_camp_purity / host_gt fixture).
# When absent, Mordor 3-host labs fall back to {workstation5, workstation6}.
HOST_GT: Dict[str, Set[str]] = {
    "otrf-apt29-day1": {"nashua", "newyork", "scranton", "utica"},
    "otrf-apt29-day2": {"nashua", "newyork", "scranton", "utica"},
    "otrf-caldera-apt3-day1": {
        "acct001",
        "file001",
        "hfdc01",
        "hr001",
        "it001",
    },
    "otrf-covenant-sharpsc-start-dcerpc-smb-svcctl": {
        "workstation5",
        "workstation6",
    },
}


def _adapt_block(stats: Mapping[str, Any]) -> Dict[str, Any]:
    adapted = float(stats.get("adapted") or 0)
    skipped = float(stats.get("skipped") or 0)
    return {
        "adapted": stats.get("adapted"),
        "skipped": stats.get("skipped"),
        "skip_rate": round(skipped / max(1.0, adapted + skipped), 4),
    }


def _load_unsigned(corpus_name: str) -> tuple[List[Dict[str, Any]], Dict[str, Any]]:
    corpus = ROOT / "labs" / "opensource" / corpus_name
    return _convert(corpus)


_HOST_PAYLOAD_KEYS = ("src", "dst", "dest", "hostname", "computer", "workstation")
_NET_PAYLOAD_KEYS = ("src", "dst", "dest", "dst_ip", "src_ip")

# Principals a correlator should treat as ambient noise, not campaign identity.
# Mid-regime keep_weak_shared leaves these un-namespaced so residual cross is
# attributable only to glue the system ought to resist.
_WEAK_USERS = frozenset(
    {
        "SYSTEM",
        "LOCAL SERVICE",
        "NETWORK SERVICE",
        "ANONYMOUS LOGON",
    }
)


def _is_weak_shared_user(
    user: str, *, include_machine_accounts: bool = True
) -> bool:
    """True if this user should stay bare under keep_weak / system_ambient.

    Well-known service principals always qualify. Machine accounts (``*$``)
    qualify only when ``include_machine_accounts`` is True (keep_weak);
    system_ambient namespaces them as lab entities.
    """
    u = (user or "").strip()
    if u.startswith("b|"):
        u = u[2:]
    if not u:
        return False
    if u.upper() in _WEAK_USERS:
        return True
    if include_machine_accounts and u.endswith("$"):
        return True
    return False


def _looks_like_ip(s: str) -> bool:
    if not s or s in {".", "-", "0.0.0.0", "::", "::1"}:
        return True
    low = s.lower()
    # IPv4-mapped IPv6 (e.g. ::ffff:172.18.39.5) must namespace like an IP.
    if low.startswith("::ffff:") or low.startswith("0:0:0:0:0:ffff:"):
        return True
    if s.count(".") == 3 and all(p.isdigit() for p in s.split(".")):
        return True
    if ":" in s and all(c in "0123456789abcdefABCDEF:" for c in s):
        return True
    return False


def _namespace_b_row(
    row: Mapping[str, Any],
    *,
    b_hosts_bare: Set[str],
    entity_namespace: bool = True,
    keep_weak_shared: bool = False,
    include_machine_accounts: bool = True,
) -> Dict[str, Any]:
    """Prefix host_id and host-bearing payload peers; optionally namespace entities.

    ``keep_weak_shared`` (with ``entity_namespace``): leave SYSTEM / anonymous /
    ambient IPs bare. Machine accounts (``*$``) stay bare only when
    ``include_machine_accounts`` is True; set False for system_ambient mode
    (lab machine accounts namespaced like campaign users).
    """
    from corvex.net_noise import is_ambient_dst

    out = dict(row)
    hid = str(out["host_id"])
    bare = hid[2:] if hid.startswith("b-") else hid
    out["host_id"] = f"b-{bare}"
    out["producer_id"] = f"prod-oss-{out['host_id']}"
    payload = dict(out.get("payload") or {})
    for key in _HOST_PAYLOAD_KEYS:
        val = str(payload.get(key) or "")
        if not val or _looks_like_ip(val):
            continue
        # Prefix if this name is a B fleet host (case-insensitive).
        low = val.lower()
        match = next((h for h in b_hosts_bare if h.lower() == low), None)
        if match is not None and not val.startswith("b-"):
            payload[key] = f"b-{match}"
    if entity_namespace:
        user = str(payload.get("user") or "")
        if user and not user.startswith("b|"):
            keep = keep_weak_shared and _is_weak_shared_user(
                user, include_machine_accounts=include_machine_accounts
            )
            if not keep:
                payload["user"] = f"b|{user}"
        # Namespace B-side network identifiers so lab IP / DNS collisions across
        # OTRF corpora do not invent a shared entity under known-k=2.
        for key in _NET_PAYLOAD_KEYS:
            val = str(payload.get(key) or "")
            if not val or val.startswith("b|") or val.startswith("b-"):
                continue
            if _looks_like_ip(val):
                if keep_weak_shared and is_ambient_dst(val):
                    continue
                payload[key] = f"b|{val}"
        for key in ("query", "qname"):
            val = str(payload.get(key) or "")
            if val and not val.startswith("b|"):
                low = val.lower().rstrip(".")
                if keep_weak_shared and low in {"localhost", "localhost."}:
                    continue
                payload[key] = f"b|{val}"
    out["payload"] = payload
    return out


def _shift_b(
    rows: Sequence[Mapping[str, Any]],
    hours: float,
    *,
    entity_namespace: bool = True,
    keep_weak_shared: bool = False,
    include_machine_accounts: bool = True,
) -> List[Dict[str, Any]]:
    shift = timedelta(hours=hours)
    b_hosts_bare = {
        str(r["host_id"])[2:]
        if str(r["host_id"]).startswith("b-")
        else str(r["host_id"])
        for r in rows
    }
    out: List[Dict[str, Any]] = []
    for r in rows:
        row = _namespace_b_row(
            r,
            b_hosts_bare=b_hosts_bare,
            entity_namespace=entity_namespace,
            keep_weak_shared=keep_weak_shared,
            include_machine_accounts=include_machine_accounts,
        )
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
        out.append(row)
    return out


def _unique_sets(sets: Sequence[Sequence[str]]) -> List[List[str]]:
    seen: Set[Tuple[str, ...]] = set()
    out: List[List[str]] = []
    for s in sets:
        key = tuple(sorted({str(h) for h in s}))
        if len(key) < 2 or key in seen:
            continue
        seen.add(key)
        out.append(list(key))
    return out


def _multi_sets_from_camps(camps: Sequence[Mapping[str, Any]]) -> List[List[str]]:
    raw = []
    for c in camps:
        hs = sorted({str(h) for h in (c.get("host_ids") or [])})
        if len(hs) >= 2:
            raw.append(hs)
    return raw


def _singleton_sets_from_camps(
    camps: Sequence[Mapping[str, Any]],
) -> List[List[str]]:
    """Unique one-host camps (outside scored C; min_hosts=2 filter residue)."""
    seen: Set[Tuple[str, ...]] = set()
    out: List[List[str]] = []
    for c in camps:
        hs = sorted({str(h) for h in (c.get("host_ids") or [])})
        if len(hs) != 1:
            continue
        key = tuple(hs)
        if key in seen:
            continue
        seen.add(key)
        out.append(list(key))
    return out


def _resolve_gt(corpus_id: str, adapted_hosts: Sequence[str]) -> Set[str]:
    if corpus_id in HOST_GT:
        return set(HOST_GT[corpus_id])
    hs = {str(h) for h in adapted_hosts}
    # Mordor atomic lab pattern: DC + two workstations → involved = WS pair.
    if {"workstation5", "workstation6", "mordordc"} <= hs:
        return {"workstation5", "workstation6"}
    if {"workstation5", "workstation6"} <= hs:
        return {"workstation5", "workstation6"}
    return set(hs)


def _prefix_gt(gt: Set[str], *, prefix: str) -> Set[str]:
    if not prefix:
        return set(gt)
    return {f"{prefix}{h}" for h in gt}


def _score_arm(
    multi_raw: Sequence[Sequence[str]],
    a_hosts: Set[str],
    b_hosts: Set[str],
    *,
    gt_a: Set[str],
    gt_b: Set[str],
    k: int = 2,
    singleton_sets: Optional[Sequence[Sequence[str]]] = None,
) -> Dict[str, Any]:
    raw = [list(s) for s in multi_raw]
    uniq = _unique_sets(raw)
    singles = [list(s) for s in (singleton_sets or [])]
    adapted_a = sorted(a_hosts)
    adapted_b = sorted(b_hosts)
    adapted_hits = 0
    gt_hits = 0
    overmerge = 0
    for s in uniq:
        ss = set(s)
        if s == adapted_a or s == adapted_b:
            adapted_hits += 1
        if ss == gt_a or ss == gt_b:
            gt_hits += 1
        # Same-side over-merge: camp properly contains a GT set (extra hosts).
        if (gt_a < ss and ss <= a_hosts) or (gt_b < ss and ss <= b_hosts):
            overmerge += 1

    def _is_cross(hosts: Sequence[str]) -> bool:
        ss = {str(h) for h in hosts}
        # Classic: mixes adapted A inventory with adapted B (b-) inventory.
        if (ss & a_hosts) and (ss & b_hosts):
            return True
        # Namespace leak: any camp with both b-prefixed and unprefixed hosts
        # (e.g. {b-ws5, workstation5}) — miss under ⊆-adapted-side checks.
        pref = {h for h in ss if h.startswith("b-")}
        bare = {h for h in ss if not h.startswith("b-")}
        if pref and bare:
            return True
        return False

    cross = [_is_cross(s) for s in raw]
    cross_u = [_is_cross(s) for s in uniq]
    dc_hosts = {"mordordc", "b-mordordc"}
    dc_in_multi = any(dc_hosts & set(s) for s in uniq)
    dc_in_singleton = any(dc_hosts & set(s) for s in singles)
    return {
        "n_multi_raw": len(raw),
        "C_unique": len(uniq),
        "camps_vs_k": len(uniq) - k,
        "adapted_exact_count": adapted_hits,
        "adapted_exactness": (
            round(adapted_hits / max(1, len(uniq)), 4) if uniq else 0.0
        ),
        "gt_hit_count": gt_hits,
        "gt_hit": gt_hits > 0,
        "gt_exactness": (
            round(gt_hits / max(1, len(uniq)), 4) if uniq else 0.0
        ),
        "gt_overmerge_count": overmerge,
        "gt_overmerge": overmerge > 0,
        "cross_contam_any": any(cross),
        "cross_contam_raw_count": sum(1 for x in cross if x),
        "cross_contam_unique_count": sum(1 for x in cross_u if x),
        "multi_host_sets_unique": uniq,
        "singleton_sets_unique": singles,
        "dc_in_multi_host": dc_in_multi,
        "dc_in_singleton": dc_in_singleton,
        "dc_absent_all_camps": (not dc_in_multi) and (not dc_in_singleton),
    }


def _run_corr(
    unsigned: Sequence[Mapping[str, Any]],
    tag: str,
    config: Optional[CorrelatorConfig] = None,
) -> List[Dict[str, Any]]:
    hosts = sorted({str(e["host_id"]) for e in unsigned})
    with tempfile.TemporaryDirectory(prefix=f"tetc-mix-{tag}-") as td:
        tdir = Path(td)
        enr = _enrollment(hosts, tdir / "enrollment.json")
        events = _sign(unsigned, enr)
        tl = _correlate(
            events, tdir / "run", enr, mode="correlator", config=config
        )
        return list(tl.get("campaigns") or [])


def _run_det(
    unsigned: Sequence[Mapping[str, Any]], tag: str
) -> List[Dict[str, Any]]:
    hosts = sorted({str(e["host_id"]) for e in unsigned})
    with tempfile.TemporaryDirectory(prefix=f"tetc-mixd-{tag}-") as td:
        tdir = Path(td)
        enr = _enrollment(hosts, tdir / "enrollment.json")
        events = _sign(unsigned, enr)
        tl = _correlate(events, tdir / "run", enr, mode="detector_only")
        return list(tl.get("campaigns") or [])


def _ablation_configs(
    *,
    recon_multi_time_bound: bool = True,
    recon_multi_requires_edge: bool = True,
) -> Dict[str, CorrelatorConfig]:
    kw = dict(
        recon_multi_time_bound=recon_multi_time_bound,
        recon_multi_requires_edge=recon_multi_requires_edge,
    )
    return {
        "default": CorrelatorConfig(**kw),
        "hub_off": CorrelatorConfig(hub_degree_bar=10**9, **kw),
        "aj_off": CorrelatorConfig(anti_jumpbox_enabled=False, **kw),
        "hub_aj_off": CorrelatorConfig(
            hub_degree_bar=10**9, anti_jumpbox_enabled=False, **kw
        ),
        "shape_gap_off": CorrelatorConfig(
            force_split_on_shape_gap=False, **kw
        ),
    }


def discover_pool(
    candidates: Sequence[str],
    *,
    min_hosts: int = 2,
    max_events: Optional[int] = None,
) -> Dict[str, Dict[str, Any]]:
    pool: Dict[str, Dict[str, Any]] = {}
    for name in candidates:
        corpus = ROOT / "labs" / "opensource" / name
        if not corpus.is_dir():
            continue
        try:
            unsigned, stats = _load_unsigned(name)
        except Exception as exc:  # noqa: BLE001
            print(f"skip {name}: load fail {exc}", flush=True)
            continue
        hosts = sorted({str(e["host_id"]) for e in unsigned})
        if len(hosts) < min_hosts:
            print(f"skip {name}: |H|={len(hosts)}", flush=True)
            continue
        if max_events is not None and len(unsigned) > max_events:
            print(
                f"skip {name}: n_events={len(unsigned)} > {max_events}",
                flush=True,
            )
            continue
        print(
            f"pool {name}: |H|={len(hosts)} n={len(unsigned)} "
            f"skip={_adapt_block(stats)['skip_rate']}",
            flush=True,
        )
        pool[name] = {
            "hosts": hosts,
            "n_events": len(unsigned),
            "adapt": _adapt_block(stats),
            "unsigned": unsigned,
        }
    return pool


def choose_pairs(
    pool_names: Sequence[str],
    *,
    target: int,
    shifts: Sequence[float],
) -> List[Tuple[str, str, float]]:
    names = [n for n in pool_names if n in set(pool_names)]
    pairs: List[Tuple[str, str, float]] = []
    seen: Set[Tuple[str, str, float]] = set()

    def _add(a: str, b: str, h: float) -> None:
        if a not in names or b not in names or a == b:
            return
        key = (a, b, h)
        if key in seen:
            return
        seen.add(key)
        pairs.append((a, b, h))

    for a, b in list(SEED_PAIRS) + list(EXTRA_PAIRS):
        for h in shifts:
            _add(a, b, h)

    # Prefer non-APT29-day1 first (speed), then fill.
    ranked = sorted(
        names,
        key=lambda n: (
            0 if n != "otrf-apt29-day1" else 1,
            PREFERRED.index(n) if n in PREFERRED else 99,
            n,
        ),
    )
    for a, b in itertools.combinations(ranked, 2):
        for h in shifts:
            if len(pairs) >= target:
                return pairs
            _add(a, b, h)
    return pairs


def score_mixture(
    ua: Sequence[Mapping[str, Any]],
    ub: Sequence[Mapping[str, Any]],
    *,
    a_id: str,
    b_id: str,
    shift_hours: float,
    tag: str,
    run_det: bool = True,
    run_ablations: bool = True,
    recon_multi_time_bound: bool = True,
) -> Dict[str, Any]:
    ub_shift = _shift_b(ub, shift_hours)
    merged = list(ua) + ub_shift
    a_hosts = {str(e["host_id"]) for e in ua}
    b_hosts = {str(e["host_id"]) for e in ub_shift}
    gt_a = _resolve_gt(a_id, sorted(a_hosts))
    gt_b = _prefix_gt(_resolve_gt(b_id, [h[2:] for h in sorted(b_hosts)]), prefix="b-")
    base_cfg = CorrelatorConfig(
        recon_multi_time_bound=recon_multi_time_bound,
        recon_multi_requires_edge=True,
    )

    def _arm(camps: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
        return _score_arm(
            _multi_sets_from_camps(camps),
            a_hosts,
            b_hosts,
            gt_a=gt_a,
            gt_b=gt_b,
            singleton_sets=_singleton_sets_from_camps(camps),
        )

    arms: Dict[str, Any] = {}
    corr_camps = _run_corr(merged, f"{tag}-corr", base_cfg)
    arms["correlator"] = _arm(corr_camps)

    b3 = [c.to_dict() for c in baseline_window_entity(merged, window_seconds=600.0)]
    arms["b3_all_600s"] = _arm(b3)

    b4 = [c.to_dict() for c in baseline_alert_cc(merged, window_seconds=600.0)]
    arms["b4_600s"] = _arm(b4)

    try:
        b5 = [c.to_dict() for c in baseline_community(merged)]
        arms["b5_community"] = _arm(b5)
    except ImportError as exc:
        arms["b5_community"] = {"error": str(exc)}

    if run_det:
        det = _run_det(merged, f"{tag}-det")
        arms["detector_only"] = _arm(det)

    ablations: Dict[str, Any] = {}
    if run_ablations:
        for name, cfg in _ablation_configs(
            recon_multi_time_bound=recon_multi_time_bound
        ).items():
            if name == "default":
                ablations[name] = arms["correlator"]
                continue
            camps = _run_corr(merged, f"{tag}-{name}", cfg)
            ablations[name] = _arm(camps)

    return {
        "k_gt": 2,
        "shift_hours": shift_hours,
        "n_events": len(merged),
        "a_hosts": sorted(a_hosts),
        "b_hosts": sorted(b_hosts),
        "gt_a": sorted(gt_a),
        "gt_b": sorted(gt_b),
        "recon_multi_time_bound": recon_multi_time_bound,
        "arms": arms,
        "ablations": ablations,
    }


def _summarize(rows: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    arms = ("correlator", "b3_all_600s", "b4_600s", "b5_community", "detector_only")
    out: Dict[str, Any] = {"n_pairs": len(rows)}
    for arm in arms:
        gt_hit = []
        over = []
        cross = []
        camps_vs_k = []
        adapted = []
        for r in rows:
            a = (r.get("arms") or {}).get(arm)
            if not a or a.get("error"):
                continue
            gt_hit.append(1 if a.get("gt_hit") else 0)
            over.append(1 if a.get("gt_overmerge") else 0)
            cross.append(1 if a["cross_contam_any"] else 0)
            camps_vs_k.append(a["camps_vs_k"])
            adapted.append(a.get("adapted_exactness") or 0.0)
        if not gt_hit:
            continue
        out[arm] = {
            "frac_gt_hit": round(sum(gt_hit) / len(gt_hit), 4),
            "frac_gt_overmerge": round(sum(over) / len(over), 4),
            "frac_cross_contam": round(sum(cross) / len(cross), 4),
            "mean_camps_vs_k": round(sum(camps_vs_k) / len(camps_vs_k), 4),
            "mean_adapted_exactness": round(sum(adapted) / len(adapted), 4),
            "n": len(gt_hit),
        }
    # Head-to-head: Corr GT-hit without overmerge vs B3 overmerge (stitch-style win)
    stitch_style = 0
    for r in rows:
        c = (r.get("arms") or {}).get("correlator") or {}
        b3 = (r.get("arms") or {}).get("b3_all_600s") or {}
        if (
            c.get("gt_hit")
            and not c.get("gt_overmerge")
            and b3.get("gt_overmerge")
            and not b3.get("cross_contam_any")
        ):
            stitch_style += 1
        # Also count: Corr has tight GT camp, B3 only has adapted-full (overmerge)
        elif (
            c.get("gt_hit")
            and b3.get("gt_overmerge")
            and not c.get("cross_contam_any")
        ):
            stitch_style += 1
    out["stitch_style_corr_vs_b3"] = {
        "n": stitch_style,
        "frac": round(stitch_style / max(1, len(rows)), 4),
    }
    ab_names = ("hub_off", "aj_off", "hub_aj_off", "shape_gap_off")
    ab_sum: Dict[str, Any] = {}
    for name in ab_names:
        d_gt = []
        d_over = []
        d_cross = []
        for r in rows:
            base = (r.get("ablations") or {}).get("default") or (
                r.get("arms") or {}
            ).get("correlator")
            ab = (r.get("ablations") or {}).get(name)
            if not base or not ab:
                continue
            d_gt.append(int(ab.get("gt_hit")) - int(base.get("gt_hit")))
            d_over.append(
                int(ab.get("gt_overmerge")) - int(base.get("gt_overmerge"))
            )
            d_cross.append(
                int(ab["cross_contam_any"]) - int(base["cross_contam_any"])
            )
        if d_gt:
            ab_sum[name] = {
                "mean_delta_gt_hit": round(sum(d_gt) / len(d_gt), 4),
                "mean_delta_overmerge": round(sum(d_over) / len(d_over), 4),
                "mean_delta_cross": round(sum(d_cross) / len(d_cross), 4),
                "n": len(d_gt),
            }
    out["ablation_deltas"] = ab_sum
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--quick",
        action="store_true",
        help="Smaller pool (skip APT29 day1, max 8k events) and fewer pairs",
    )
    ap.add_argument("--target", type=int, default=0, help="Override pair count")
    ap.add_argument(
        "--shifts",
        default="0,168",
        help="Comma-separated shift hours (default 0,168)",
    )
    ap.add_argument(
        "--out",
        type=Path,
        default=ROOT / "reports" / "tetc_mixture_battery.json",
    )
    ap.add_argument("--no-det", action="store_true")
    ap.add_argument("--no-ablations", action="store_true")
    ap.add_argument(
        "--ablate-n",
        type=int,
        default=6,
        help="Run hub/AJ ablations only on the first N pairs (0=all)",
    )
    ap.add_argument(
        "--recon-multi",
        choices=("legacy", "fixed", "both"),
        default="both",
        help=(
            "legacy=(None,None) mint; fixed=time-bounded mint (default correlator); "
            "both=write recon_multi_modes.{legacy,fixed}"
        ),
    )
    args = ap.parse_args()

    shifts = [float(x) for x in args.shifts.split(",") if x.strip()]
    target = args.target or (12 if args.quick else 20)
    # Quick still needs APT3 (~14k) for the lead stitch; skip only huge APT29 day1.
    max_events = 20000 if args.quick else None

    candidates = list(PREFERRED)
    print("discovering curated multi-host pool…", flush=True)
    pool = discover_pool(candidates, min_hosts=2, max_events=max_events)
    if len(pool) < 2:
        print("ERROR: need ≥2 multi-host corpora", flush=True)
        return 1

    pairs = choose_pairs(list(pool.keys()), target=target, shifts=shifts)
    modes: List[Tuple[str, bool]] = []
    if args.recon_multi in ("legacy", "both"):
        modes.append(("legacy", False))
    if args.recon_multi in ("fixed", "both"):
        modes.append(("fixed", True))

    mode_blocks: Dict[str, Any] = {}
    for mode_name, time_bound in modes:
        print(
            f"scoring {len(pairs)} mixtures "
            f"[recon_multi={mode_name} time_bound={time_bound}]…",
            flush=True,
        )
        rows: List[Dict[str, Any]] = []
        for i, (a, b, h) in enumerate(pairs, 1):
            tag = f"{mode_name}-{i:02d}"
            print(
                f"[{mode_name} {i}/{len(pairs)}] {a} × {b} shift={h}h",
                flush=True,
            )
            do_ablate = (not args.no_ablations) and (
                args.ablate_n == 0 or i <= args.ablate_n
            )
            result = score_mixture(
                pool[a]["unsigned"],
                pool[b]["unsigned"],
                a_id=a,
                b_id=b,
                shift_hours=h,
                tag=tag,
                run_det=not args.no_det,
                run_ablations=do_ablate,
                recon_multi_time_bound=time_bound,
            )
            row = {
                "pair_id": f"{a}__{b}__s{int(h)}",
                "a": a,
                "b": b,
                "adapt_a": pool[a]["adapt"],
                "adapt_b": pool[b]["adapt"],
                **result,
            }
            rows.append(row)
            c = row["arms"]["correlator"]
            b3 = row["arms"]["b3_all_600s"]
            print(
                f"  Corr C={c['C_unique']} gt_hit={c['gt_hit']} "
                f"over={c['gt_overmerge']} cross={c['cross_contam_any']} | "
                f"B3 C={b3['C_unique']} gt_hit={b3['gt_hit']} "
                f"over={b3['gt_overmerge']} cross={b3['cross_contam_any']}",
                flush=True,
            )
        mode_blocks[mode_name] = {
            "recon_multi_time_bound": time_bound,
            "pairs": rows,
            "summary": _summarize(rows),
        }

    # Primary card = fixed when present, else legacy (backward-compatible keys).
    primary = mode_blocks.get("fixed") or mode_blocks["legacy"]

    def _loco(rows: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
        corpora: Set[str] = set()
        for r in rows:
            corpora.add(str(r["a"]))
            corpora.add(str(r["b"]))
        held: Dict[str, Any] = {}
        for cname in sorted(corpora):
            kept = [r for r in rows if r["a"] != cname and r["b"] != cname]
            if not kept:
                continue
            cross = [
                1
                if ((r.get("arms") or {}).get("correlator") or {}).get(
                    "cross_contam_any"
                )
                else 0
                for r in kept
            ]
            ck = [
                ((r.get("arms") or {}).get("correlator") or {}).get("camps_vs_k")
                or 0
                for r in kept
            ]
            held[cname] = {
                "n_pairs": len(kept),
                "frac_cross": round(sum(cross) / len(cross), 4),
                "mean_camps_vs_k": round(sum(ck) / len(ck), 4),
            }
        return {"n_corpora": len(corpora), "held_out": held}

    # LOCO on unique pairs at shift 0 for the primary mint.
    primary_s0 = [r for r in primary["pairs"] if r.get("shift_hours") == 0]
    report: Dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ),
        "honesty": (
            "Lab purple-team OTRF mixtures only. Known k=2 via host-prefix + "
            "optional time shift. Not enterprise. Observe-only. "
            "recon_multi_time_bound=True is the shipped correlator default; "
            "legacy=False reproduces the pre-fix (None,None) mint defect."
        ),
        "mode": "quick" if args.quick else "full",
        "recon_multi_arg": args.recon_multi,
        "shifts_hours": shifts,
        "pool": {
            k: {
                "hosts": v["hosts"],
                "n_events": v["n_events"],
                "adapt": v["adapt"],
            }
            for k, v in pool.items()
        },
        "recon_multi_modes": mode_blocks,
        "pairs": primary["pairs"],
        "summary": primary["summary"],
        "primary_recon_multi": (
            "fixed" if "fixed" in mode_blocks else "legacy"
        ),
        "core_n": CORE_N,
        "leave_one_corpus_out_s0": _loco(primary_s0),
        "n_unique_corpora_s0": len(
            {r["a"] for r in primary_s0} | {r["b"] for r in primary_s0}
        ),
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("wrote", args.out, flush=True)
    for mn, blk in mode_blocks.items():
        print(
            f"summary[{mn}]",
            json.dumps(blk["summary"], indent=2),
            flush=True,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
