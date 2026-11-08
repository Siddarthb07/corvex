#!/usr/bin/env python3
"""Stitcher leak audit for Corvex-only mid-regime pairs.

Rebuilds keep-weak / system-ambient stitches and scans peer fields for
un-prefixed host names or colliding bare IPs that could invent hop edges.
Also scores correlator with recon_off under keep-weak.
"""
from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Mapping, Sequence, Set, Tuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from corvex.net_noise import is_ambient_dst  # noqa: E402
from run_tetc_acceptance_battery import (  # noqa: E402
    _arm_from_camps,
    _cfg,
    _rebase_b_onto_a,
    _run_corr,
)
from run_tetc_mixture_battery import (  # noqa: E402
    PREFERRED,
    _HOST_PAYLOAD_KEYS,
    _NET_PAYLOAD_KEYS,
    _looks_like_ip,
    _prefix_gt,
    _resolve_gt,
    discover_pool,
)

PAIRS = [
    ("otrf-empire-psremoting", "otrf-caldera-apt3-day1"),
    ("otrf-covenant-wmi-hijack", "otrf-apt29-day2"),
    ("otrf-empire-wmi-exec", "otrf-apt29-day2"),
]

PEER_KEYS = tuple(
    dict.fromkeys(
        list(_HOST_PAYLOAD_KEYS)
        + list(_NET_PAYLOAD_KEYS)
        + ["user", "query", "qname", "peer", "workstationname", "WorkstationName"]
    )
)


def _bare_hosts(rows: Sequence[Mapping[str, Any]]) -> Set[str]:
    out: Set[str] = set()
    for r in rows:
        h = str(r.get("host_id") or "")
        if h.startswith("b-"):
            h = h[2:]
        if h:
            out.add(h.lower())
    return out


def _scan_side(
    rows: Sequence[Mapping[str, Any]],
    *,
    side: str,
    a_hosts: Set[str],
    b_hosts: Set[str],
    mode: str,
) -> List[Dict[str, Any]]:
    """Return leak findings on one side of the stitch."""
    findings: List[Dict[str, Any]] = []
    for r in rows:
        hid = str(r.get("host_id") or "")
        payload = r.get("payload") or {}
        # B host_id must be prefixed.
        if side == "B" and hid and not hid.startswith("b-"):
            findings.append(
                {
                    "kind": "b_host_id_unprefixed",
                    "host_id": hid,
                    "event_id": r.get("event_id"),
                }
            )
        for key in PEER_KEYS:
            if key not in payload and key.lower() not in {
                k.lower() for k in payload
            }:
                # case-insensitive lookup
                match = next(
                    (k for k in payload if k.lower() == key.lower()), None
                )
                if match is None:
                    continue
                key = match
            val = str(payload.get(key) or "").strip()
            if not val:
                continue
            low = val.lower()
            # Host-name peer leak: bare A host name on B side, or bare B
            # host name that should have been b-prefixed.
            if not _looks_like_ip(val) and not low.startswith("b|"):
                if side == "B":
                    if low in a_hosts and not val.startswith("b-"):
                        findings.append(
                            {
                                "kind": "b_peer_bare_a_host",
                                "key": key,
                                "value": val,
                                "host_id": hid,
                                "event_id": r.get("event_id"),
                            }
                        )
                    if low in b_hosts and not val.startswith("b-"):
                        findings.append(
                            {
                                "kind": "b_peer_bare_b_host",
                                "key": key,
                                "value": val,
                                "host_id": hid,
                                "event_id": r.get("event_id"),
                            }
                        )
                elif side == "A":
                    if low in b_hosts and not val.startswith("b-"):
                        # A-side peer naming a B fleet host (rare); still a
                        # cross-corpus name collision risk if B also has it bare.
                        findings.append(
                            {
                                "kind": "a_peer_bare_b_host",
                                "key": key,
                                "value": val,
                                "host_id": hid,
                                "event_id": r.get("event_id"),
                            }
                        )
            # IP peer: under entity_namespace, B IPs should be b| unless ambient
            # kept under keep_weak / system_ambient.
            if _looks_like_ip(val):
                if side == "B" and not val.startswith("b|"):
                    if mode in {"keep_weak", "system_ambient"} and is_ambient_dst(
                        val
                    ):
                        continue
                    findings.append(
                        {
                            "kind": "b_peer_bare_ip",
                            "key": key,
                            "value": val,
                            "host_id": hid,
                            "event_id": r.get("event_id"),
                        }
                    )
    return findings


def _shared_bare_ips(
    ua: Sequence[Mapping[str, Any]],
    ub: Sequence[Mapping[str, Any]],
) -> Counter:
    """Bare IP values that appear in peer fields on both sides."""

    def ips(rows: Sequence[Mapping[str, Any]]) -> Set[str]:
        out: Set[str] = set()
        for r in rows:
            payload = r.get("payload") or {}
            for key in PEER_KEYS:
                match = next(
                    (k for k in payload if k.lower() == key.lower()), None
                )
                if match is None:
                    continue
                val = str(payload.get(match) or "").strip()
                if not val or val.startswith("b|") or val.startswith("b-"):
                    continue
                if _looks_like_ip(val) and not is_ambient_dst(val):
                    out.add(val.lower())
        return out

    both = ips(ua) & ips(ub)
    return Counter({ip: 1 for ip in sorted(both)})


def audit_pair(
    pool: Mapping[str, Mapping[str, Any]],
    a_id: str,
    b_id: str,
    *,
    mode: str,
) -> Dict[str, Any]:
    ua = pool[a_id]["unsigned"]
    ub = pool[b_id]["unsigned"]
    keep_weak = mode in {"keep_weak", "system_ambient"}
    incl_mach = mode != "system_ambient"
    ub_ov = _rebase_b_onto_a(
        ua,
        ub,
        offset_seconds=0.0,
        entity_namespace=True,
        keep_weak_shared=keep_weak,
        include_machine_accounts=incl_mach,
    )
    a_hosts = _bare_hosts(ua)
    b_hosts = _bare_hosts(ub)
    findings = _scan_side(
        ua, side="A", a_hosts=a_hosts, b_hosts=b_hosts, mode=mode
    ) + _scan_side(
        ub_ov, side="B", a_hosts=a_hosts, b_hosts=b_hosts, mode=mode
    )
    by_kind = Counter(f["kind"] for f in findings)
    shared_ips = _shared_bare_ips(ua, ub_ov)
    # Score shipped correlator + recon_off
    merged = list(ua) + list(ub_ov)
    a_h = {str(e["host_id"]) for e in ua}
    b_h = {str(e["host_id"]) for e in ub_ov}
    gt_a = _resolve_gt(a_id, sorted(a_h))
    gt_b = _prefix_gt(
        _resolve_gt(b_id, [h[2:] for h in sorted(b_h)]), prefix="b-"
    )
    corr = _arm_from_camps(
        _run_corr(merged, f"aud-{mode}-corr", _cfg(requires_edge=True)),
        a_h,
        b_h,
        gt_a,
        gt_b,
    )
    recon_off = _arm_from_camps(
        _run_corr(
            merged,
            f"aud-{mode}-reconoff",
            _cfg(requires_edge=True, recon_enabled=False),
        ),
        a_h,
        b_h,
        gt_a,
        gt_b,
    )
    return {
        "a": a_id,
        "b": b_id,
        "mode": mode,
        "n_findings": len(findings),
        "by_kind": dict(by_kind),
        "shared_bare_nonambient_ips": dict(shared_ips),
        "n_shared_bare_ips": len(shared_ips),
        "sample_findings": findings[:20],
        "correlator_cross": bool(corr.get("cross_contam_any")),
        "recon_off_cross": bool(recon_off.get("cross_contam_any")),
        "correlator_sets": corr.get("multi_host_sets_unique"),
        "recon_off_sets": recon_off.get("multi_host_sets_unique"),
    }


def main() -> int:
    print("discovering pool…", flush=True)
    pool = discover_pool(PREFERRED, min_hosts=2, max_events=None)
    rows: List[Dict[str, Any]] = []
    for mode in ("keep_weak", "system_ambient"):
        for a, b in PAIRS:
            print(f"[{mode}] {a} × {b}", flush=True)
            rec = audit_pair(pool, a, b, mode=mode)
            rows.append(rec)
            print(
                f"  findings={rec['n_findings']} {rec['by_kind']} "
                f"shared_ips={rec['n_shared_bare_ips']} "
                f"C={rec['correlator_cross']} recon_off={rec['recon_off_cross']}",
                flush=True,
            )
    out = {
        "honesty": (
            "Leak = bare A host name / bare B fleet host / bare non-ambient "
            "IP in B peer fields after namespacing. recon_off under keep-weak "
            "tests whether camp-recon-multi explains Corvex-only crosses."
        ),
        "pairs": rows,
        "summary": {
            "n_pair_modes": len(rows),
            "n_with_findings": sum(1 for r in rows if r["n_findings"]),
            "n_keep_weak_recon_off_clears": sum(
                1
                for r in rows
                if r["mode"] == "keep_weak"
                and r["correlator_cross"]
                and not r["recon_off_cross"]
            ),
            "n_keep_weak_recon_off_still_cross": sum(
                1
                for r in rows
                if r["mode"] == "keep_weak"
                and r["correlator_cross"]
                and r["recon_off_cross"]
            ),
        },
    }
    path = ROOT / "reports" / "tetc_mid_stitcher_leak_audit.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print("wrote", path, flush=True)
    print(json.dumps(out["summary"], indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
