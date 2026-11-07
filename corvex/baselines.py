"""Baselines B1 (per-host), B2 (legacy SIEM joins), B3 (window+entity), B4 (alert-CC).

B2 is retained for regression tests but is not a paper headline arm (often worse
than detector-only). Paper arms: detector-only, B3 window sweep, B4.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from corvex.store import Campaign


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


def baseline_b1(events: Sequence[Mapping[str, Any]]) -> List[Campaign]:
    """Per-host thresholds only — no cross-host join."""
    net_by_host: Dict[str, int] = defaultdict(int)
    auth_by_host: Dict[str, int] = defaultdict(int)
    for ev in events:
        host = str(ev["host_id"])
        if ev.get("payload_type") == "net_conn":
            net_by_host[host] += 1
        if ev.get("payload_type") == "auth":
            auth_by_host[host] += 1
    out: List[Campaign] = []
    for host, n in net_by_host.items():
        if n >= 8:
            out.append(
                Campaign(
                    campaign_id=f"b1-{host}",
                    host_ids=[host],
                    stages=[{"name": "per_host_net_threshold", "hosts": [host]}],
                    evidence=[{"host_id": host, "net_conn": n}],
                    score=0.5,
                )
            )
    for host, n in auth_by_host.items():
        if n >= 3:
            out.append(
                Campaign(
                    campaign_id=f"b1-auth-{host}",
                    host_ids=[host],
                    stages=[{"name": "per_host_auth_threshold", "hosts": [host]}],
                    evidence=[{"host_id": host, "auth": n}],
                    score=0.4,
                )
            )
    return out


def baseline_b2(events: Sequence[Mapping[str, Any]]) -> List[Campaign]:
    """
    Competitive SIEM-style joins (documented parity):
    - same user across >=2 hosts (lateral)
    - dst fan-out >=5 on a host plus peer host with same user
    - shared egress dst across >=2 hosts with small bytes (micro-exfil)
    """
    user_hosts: Dict[str, set] = defaultdict(set)
    host_dsts: Dict[str, set] = defaultdict(set)
    egress_dst_hosts: Dict[str, set] = defaultdict(set)

    for ev in events:
        host = str(ev["host_id"])
        payload = ev.get("payload", {})
        ptype = ev.get("payload_type")
        if ptype == "auth":
            user = str(payload.get("user", ""))
            if user:
                user_hosts[user].add(host)
        if ptype == "net_conn":
            dst = str(payload.get("dst_ip", ""))
            if dst:
                host_dsts[host].add(dst)
            if payload.get("egress"):
                nbytes = int(payload.get("bytes", 0))
                if dst and 0 < nbytes <= 50_000:
                    egress_dst_hosts[dst].add(host)

    out: List[Campaign] = []

    for user, hosts in user_hosts.items():
        if len(hosts) >= 2:
            stages = [{"name": "lateral_auth", "user": user, "hosts": sorted(hosts)}]
            recon = [h for h in hosts if len(host_dsts.get(h, ())) >= 5]
            if recon:
                stages.insert(0, {"name": "recon_fanout", "hosts": recon})
            out.append(
                Campaign(
                    campaign_id=f"b2-user-{user}",
                    host_ids=sorted(hosts),
                    stages=stages,
                    evidence=[{"rule": "same_user_multi_host", "user": user}],
                    score=0.7,
                )
            )

    for dst, hosts in egress_dst_hosts.items():
        if len(hosts) >= 2:
            out.append(
                Campaign(
                    campaign_id=f"b2-exfil-{dst.replace('.', '-')}",
                    host_ids=sorted(hosts),
                    stages=[{"name": "micro_exfil", "dst_ip": dst, "hosts": sorted(hosts)}],
                    evidence=[{"rule": "shared_egress_dst", "dst_ip": dst}],
                    score=0.65,
                )
            )

    return out


class _UF:
    def __init__(self) -> None:
        self.p: Dict[str, str] = {}

    def find(self, x: str) -> str:
        self.p.setdefault(x, x)
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.p[rb] = ra


def _entity_keys(
    ptype: str,
    payload: Mapping[str, Any],
    *,
    entity_mode: str,
    ignore_ambient: bool = False,
) -> Set[str]:
    """entity_mode: user | user_src | user_src_egress | all (default B3).

    Ambient loopback / metadata / localhost must not glue campaigns: those
    collide across every OTRF lab and are not identity.
    Set ignore_ambient=True to plant a B3 fault (instrument-power test).
    """
    from corvex.net_noise import is_ambient_dst

    entities: Set[str] = set()
    if ptype == "auth":
        user = str(payload.get("user") or "")
        if user and entity_mode in {"user", "user_src", "user_src_egress", "all"}:
            entities.add(f"user:{user}")
        src = str(payload.get("src") or "")
        if src and entity_mode in {"user_src", "user_src_egress", "all"}:
            if ignore_ambient or (
                not is_ambient_dst(src)
                and src.lower() not in {"0:0:0:0:0:0:0:1", "localhost"}
            ):
                entities.add(f"src:{src}")
    if ptype == "net_conn" and payload.get("egress"):
        dst = str(payload.get("dst_ip") or payload.get("dst") or "")
        if dst and entity_mode in {"user_src_egress", "all"}:
            if ignore_ambient or (
                not is_ambient_dst(dst) and dst.lower() not in {"0:0:0:0:0:0:0:1"}
            ):
                entities.add(f"egress:{dst}")
    if ptype == "dns" and entity_mode == "all":
        q = str(payload.get("query") or payload.get("qname") or "").lower().rstrip(".")
        if q and q not in {"localhost", "localhost."} and not q.endswith(".localhost"):
            entities.add(f"dns:{q}")
    return entities


def baseline_window_entity(
    events: Sequence[Mapping[str, Any]],
    *,
    window_seconds: float = 600.0,
    entity_mode: str = "all",
    ignore_ambient: bool = False,
    time_only_merge: bool = False,
) -> List[Campaign]:
    """Time-window + shared-entity clustering (non-Corvex correlator baseline).

    Union hosts that share entities inside a sliding ``window_seconds`` gap.
    No hop-graph anti-jumpbox / ambient-poison logic.

    ``time_only_merge=True`` plants an entity-free defect: all hosts in the
    window share a synthetic key (parallel to Corvex time-only recon mint).
    """
    rows: List[Tuple[datetime, str, str]] = []
    for ev in events:
        host = str(ev.get("host_id") or "")
        if not host:
            continue
        ts = _parse_ts(ev.get("ts_utc"))
        if ts is None:
            continue
        if time_only_merge:
            rows.append((ts, host, "time:all"))
            continue
        payload = ev.get("payload") or {}
        ptype = str(ev.get("payload_type") or "")
        for ent in _entity_keys(
            ptype,
            payload,
            entity_mode=entity_mode,
            ignore_ambient=ignore_ambient,
        ):
            rows.append((ts, host, ent))

    rows.sort(key=lambda r: r[0])
    uf = _UF()
    recent: Dict[str, List[Tuple[datetime, str]]] = defaultdict(list)
    for ts, host, ent in rows:
        bucket = recent[ent]
        keep: List[Tuple[datetime, str]] = []
        for pts, ph in bucket:
            if (ts - pts).total_seconds() <= window_seconds:
                keep.append((pts, ph))
                if ph != host:
                    uf.union(host, ph)
        keep.append((ts, host))
        recent[ent] = keep
        uf.find(host)

    comps: Dict[str, Set[str]] = defaultdict(set)
    for host in list(uf.p.keys()):
        comps[uf.find(host)].add(host)

    out: List[Campaign] = []
    for i, hosts in enumerate(sorted(comps.values(), key=lambda s: (-len(s), sorted(s)))):
        if len(hosts) < 2:
            continue
        hs = sorted(hosts)
        out.append(
            Campaign(
                campaign_id=f"b3-window-{i}",
                host_ids=hs,
                stages=[{"name": "window_entity_cluster", "hosts": hs}],
                evidence=[
                    {
                        "rule": "time_window_shared_entity",
                        "window_seconds": window_seconds,
                        "entity_mode": entity_mode,
                    }
                ],
                score=0.55,
            )
        )
    return out


def baseline_alert_cc(
    events: Sequence[Mapping[str, Any]],
    *,
    window_seconds: float = 600.0,
) -> List[Campaign]:
    """Simplified Valeur-style alert correlation via connected components.

    Simplifications vs classic alert-correlation graphs (state plainly in paper):
    - Nodes are detector alerts (or payload_type events), not full IDS signatures.
    - Edges only when same user / src / egress dst within ``window_seconds``.
    - No priority queues, no consequence severity, no multi-step automata.
    """
    # Reuse window-entity UF but label as B4
    camps = baseline_window_entity(
        events, window_seconds=window_seconds, entity_mode="user_src_egress"
    )
    out: List[Campaign] = []
    for i, c in enumerate(camps):
        out.append(
            Campaign(
                campaign_id=f"b4-alert-cc-{i}",
                host_ids=list(c.host_ids),
                stages=[{"name": "alert_connected_component", "hosts": list(c.host_ids)}],
                evidence=[
                    {
                        "rule": "valeur_style_cc_simplified",
                        "window_seconds": window_seconds,
                        "simplifications": [
                            "no_signature_priority",
                            "no_consequence_severity",
                            "entity_edges_only",
                        ],
                    }
                ],
                score=0.5,
            )
        )
    return out


def baseline_community(
    events: Sequence[Mapping[str, Any]],
    *,
    entity_mode: str = "all",
    min_edge_weight: int = 1,
) -> List[Campaign]:
    """B5: modularity communities on the host–host co-entity graph (no time window).

    Different mechanism from B3 (windowed UF) and B4 (alert CC): edges are
    untimed co-occurrence counts of shared entities; communities via
    greedy modularity. Requires networkx at runtime (eval scripts).
    """
    try:
        import networkx as nx
        from networkx.algorithms.community import greedy_modularity_communities
    except ImportError as exc:  # pragma: no cover
        raise ImportError(
            "baseline_community requires networkx (install in the eval env)"
        ) from exc

    # entity -> hosts that touched it
    ent_hosts: Dict[str, Set[str]] = defaultdict(set)
    all_hosts: Set[str] = set()
    for ev in events:
        host = str(ev.get("host_id") or "")
        if not host:
            continue
        all_hosts.add(host)
        payload = ev.get("payload") or {}
        ptype = str(ev.get("payload_type") or "")
        for ent in _entity_keys(ptype, payload, entity_mode=entity_mode):
            ent_hosts[ent].add(host)

    g = nx.Graph()
    g.add_nodes_from(all_hosts)
    for hosts in ent_hosts.values():
        hs = sorted(hosts)
        for i, a in enumerate(hs):
            for b in hs[i + 1 :]:
                if g.has_edge(a, b):
                    g[a][b]["weight"] += 1
                else:
                    g.add_edge(a, b, weight=1)

    # Drop weak edges
    weak = [
        (u, v)
        for u, v, d in g.edges(data=True)
        if int(d.get("weight") or 0) < min_edge_weight
    ]
    g.remove_edges_from(weak)

    out: List[Campaign] = []
    if g.number_of_edges() == 0:
        return out
    communities = greedy_modularity_communities(g, weight="weight")
    for i, comm in enumerate(sorted(communities, key=lambda c: (-len(c), sorted(c)))):
        hs = sorted(comm)
        if len(hs) < 2:
            continue
        out.append(
            Campaign(
                campaign_id=f"b5-community-{i}",
                host_ids=hs,
                stages=[{"name": "modularity_community", "hosts": hs}],
                evidence=[
                    {
                        "rule": "greedy_modularity_coentity",
                        "entity_mode": entity_mode,
                        "min_edge_weight": min_edge_weight,
                        "timed": False,
                    }
                ],
                score=0.52,
            )
        )
    return out


B3_WINDOW_SWEEP_SECONDS = (60.0, 300.0, 600.0, 3600.0)
B3_ENTITY_MODES = ("user", "user_src", "user_src_egress", "all")

# Alias used in CLI / raise harness
baseline_b3 = baseline_window_entity
baseline_b4 = baseline_alert_cc
baseline_b5 = baseline_community
