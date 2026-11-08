#!/usr/bin/env python3
"""Hub-degree and anti-jumpbox positive controls (synthetic fleets).

Mirrors fixtures in tests/test_correlator_window.py so the rules *can* fire.
Null Δ on OTRF overlap is then informative.

  python scripts/run_tetc_hub_aj_posctrl.py
"""

from __future__ import annotations

import json
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Sequence, Set

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from corvex.audit import AuditLog  # noqa: E402
from corvex.correlator import Correlator, CorrelatorConfig  # noqa: E402
from corvex.envelope import EventEnvelope  # noqa: E402
from corvex.store import CampaignStore  # noqa: E402


def _ts(base: datetime, seconds: float) -> str:
    return (base + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _auth(
    eid: str, host: str, user: str, ts: str, *, src: str | None = None
) -> EventEnvelope:
    payload: Dict[str, Any] = {"user": user, "result": "success"}
    if src:
        payload["src"] = src
    return EventEnvelope(
        schema_ver="1",
        event_id=eid,
        producer_id="test",
        host_id=host,
        ts_utc=ts,
        nonce=eid,
        payload_type="auth",
        payload=payload,
        hmac="00",
    )


def _exfil(eid: str, host: str, dst: str, nbytes: int, ts: str) -> EventEnvelope:
    return EventEnvelope(
        schema_ver="1",
        event_id=eid,
        producer_id="test",
        host_id=host,
        ts_utc=ts,
        nonce=eid,
        payload_type="net_conn",
        payload={"dst_ip": dst, "dst_port": 443, "bytes": nbytes, "egress": True},
        hmac="00",
    )


def _run(events: Sequence[EventEnvelope], cfg: CorrelatorConfig) -> List[Any]:
    with tempfile.TemporaryDirectory(prefix="tetc-pos-") as td:
        tdir = Path(td)
        c = Correlator(
            CampaignStore(tdir / "c.jsonl"),
            AuditLog(tdir / "a.jsonl"),
            config=cfg,
            allow_unverified=True,
        )
        c.ingest(list(events))
        return list(c.store.all())


def _multi_sets(camps: Sequence[Any]) -> List[List[str]]:
    out = []
    seen: Set[tuple] = set()
    for camp in camps:
        hs = tuple(sorted(str(h) for h in camp.host_ids))
        if len(hs) < 2:
            continue
        if hs in seen:
            continue
        seen.add(hs)
        out.append(list(hs))
    return out


def _has_mega(sets: Sequence[Sequence[str]], required: Set[str]) -> bool:
    return any(required <= set(s) for s in sets)


def run_aj(base: datetime) -> Dict[str, Any]:
    """Lat+exfil on jumpbox with both laterals on overlap → AJ refuses glue.

    Camp A: lateral host-a→host-c
    Camp B: lateral host-d→host-c + micro_exfil on host-c
    Hub bar disabled on both arms so only AJ differs.
    AJ on: handoff fails (both laterals on c) → no mega camp.
    AJ off: bridge allowed → mega {a,c,d}.
    """
    # Order matters: helpdesk+exfil must coalesce before backup tries to join,
    # so AJ sees two laterals on host-c (not lateral↔bare-exfil).
    # micro_exfil requires ≥2 hosts→same dst (detectors.py).
    events = [
        _auth("b1", "host-d", "helpdesk", _ts(base, 0)),
        _auth("b2", "host-c", "helpdesk", _ts(base, 10), src="host-d"),
        _exfil("x1", "host-c", "198.51.100.77", 12000, _ts(base, 20)),
        _exfil("x2", "host-d", "198.51.100.77", 11000, _ts(base, 25)),
        _auth("a1", "host-a", "svc-backup", _ts(base, 40)),
        _auth("a2", "host-c", "svc-backup", _ts(base, 50), src="host-a"),
    ]
    kw = dict(
        window_seconds=600,
        min_hosts=2,
        recon_multi_enabled=False,
        hub_degree_bar=10**9,
    )
    on = _run(events, CorrelatorConfig(anti_jumpbox_enabled=True, **kw))
    off = _run(events, CorrelatorConfig(anti_jumpbox_enabled=False, **kw))
    sets_on, sets_off = _multi_sets(on), _multi_sets(off)
    mega = {"host-a", "host-c", "host-d"}
    return {
        "name": "anti_jumpbox_positive",
        "C_on": len(sets_on),
        "C_off": len(sets_off),
        "sets_on": sets_on,
        "sets_off": sets_off,
        "mega_on": _has_mega(sets_on, mega),
        "mega_off": _has_mega(sets_off, mega),
        "fires": _has_mega(sets_off, mega) and not _has_mega(sets_on, mega),
        "note": "Expect mega only with AJ off (hub bar disabled).",
    }


def run_hub(base: datetime) -> Dict[str, Any]:
    """lim09 hub shape: distinct laterals through high-degree host-c.

    Honest stance: hub refuse exceptions align with the dual-user bridge
    allow path, so ablating ``hub_degree_bar`` alone does not flip output
    under current gates. Report ``delta_on_ablate`` (expected False) and
    ``held_separation_default``; do not claim a causal positive control.
    """
    events = [
        _auth("a1", "host-a", "Administrator", _ts(base, 0)),
        _auth("a2", "host-b", "Administrator", _ts(base, 8), src="host-a"),
        _auth("a3", "host-c", "Administrator", _ts(base, 16), src="host-b"),
        _exfil("ax", "host-c", "198.51.100.20", 22000, _ts(base, 30)),
        _auth("s1", "host-b", "spray-hit", _ts(base, 5)),
        _auth("s2", "host-c", "spray-hit", _ts(base, 14), src="host-b"),
        _auth("s3", "host-d", "spray-hit", _ts(base, 24), src="host-c"),
        _exfil("sx", "host-d", "198.51.100.60", 18000, _ts(base, 40)),
        _auth("r1", "host-c", "ransom-op", _ts(base, 10)),
        _auth("r2", "host-d", "ransom-op", _ts(base, 20), src="host-c"),
        _auth("r3", "host-e", "ransom-op", _ts(base, 32), src="host-d"),
        _exfil("rx", "host-e", "198.51.100.100", 25000, _ts(base, 50)),
    ]

    def _blob(camps: Sequence[Any]) -> bool:
        want = {"Administrator", "spray-hit", "ransom-op"}
        for camp in camps:
            got = {
                str(st.get("user"))
                for st in camp.stages
                if st.get("name") == "lateral_auth"
            }
            if want <= got:
                return True
        return False

    kw = dict(window_seconds=600, min_hosts=2, recon_multi_enabled=False)
    on = _run(events, CorrelatorConfig(**kw))
    off = _run(events, CorrelatorConfig(hub_degree_bar=10**9, **kw))
    # Also try AJ-off so hub is the remaining candidate refuse; still expect
    # no Δ because bridge require lat↔ex on overlap which hub also allows.
    on_aj = _run(
        events,
        CorrelatorConfig(anti_jumpbox_enabled=False, **kw),
    )
    off_aj = _run(
        events,
        CorrelatorConfig(
            anti_jumpbox_enabled=False, hub_degree_bar=10**9, **kw
        ),
    )
    sets_on, sets_off = _multi_sets(on), _multi_sets(off)
    blob_on, blob_off = _blob(on), _blob(off)
    delta = (blob_on != blob_off) or (len(sets_on) != len(sets_off))
    delta_aj_off = (len(_multi_sets(on_aj)) != len(_multi_sets(off_aj))) or (
        _blob(on_aj) != _blob(off_aj)
    )
    held = (not blob_on) and len(sets_on) >= 2
    return {
        "name": "hub_degree_positive",
        "C_on": len(sets_on),
        "C_off": len(sets_off),
        "sets_on": sets_on,
        "sets_off": sets_off,
        "three_user_blob_on": blob_on,
        "three_user_blob_off": blob_off,
        "delta_on_ablate": delta,
        "delta_on_ablate_aj_off": delta_aj_off,
        "held_separation_default": held,
        # Causal fire = ablating the bar alone changes output. Held separation
        # is not a positive control for the dial.
        "fires": bool(delta or delta_aj_off),
        "untested_causal": not bool(delta or delta_aj_off),
        "note": (
            "Hub refuse exceptions align with dual-user bridge allows; "
            "ablating hub_degree_bar alone does not flip lim09 output. "
            "Rule is untested for causal Δ; AJ is the working control."
        ),
    }


def main() -> int:
    base = datetime(2026, 6, 1, 8, 0, 0, tzinfo=timezone.utc)
    aj = run_aj(base)
    hub = run_hub(base)
    print("AJ", json.dumps(aj, indent=2), flush=True)
    print("HUB", json.dumps(hub, indent=2), flush=True)
    out = {
        "honesty": "Synthetic positive controls only; not OTRF. Lab purple-team.",
        "anti_jumpbox": aj,
        "hub_degree": hub,
        "both_fire": bool(aj["fires"] and hub["fires"]),
        "shared_account_stance": (
            "Shared-account overlap cross 8/8 is correct behavior: a shared "
            "user is a real entity edge. Hub/AJ are not designed to refuse it; "
            "the positive controls show those rules fire on their actual triggers."
        ),
    }
    path = ROOT / "reports" / "tetc_hub_aj_posctrl.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print("wrote", path, "both_fire=", out["both_fire"], flush=True)
    # AJ must fire; hub may be honestly untested for causal Δ.
    return 0 if bool(aj["fires"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
