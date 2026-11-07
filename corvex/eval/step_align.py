"""Step-level alert ↔ ATT&CK-procedure alignment.

Alignment rule (two strictness levels):
  strict: host match AND |Δt| ≤ window AND technique/procedure id match
  loose:  host match AND |Δt| ≤ window AND (technique match OR stage-name family)

Unaligned fraction is always reported. This module does not invent official
MITRE step F1; it scores against author-curated public-procedure fixtures.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple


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


@dataclass(frozen=True)
class GtStep:
    step_id: str
    campaign_id: str
    host_id: str
    technique_id: str
    procedure: str
    ts_utc: str
    is_pivot: bool = False


@dataclass(frozen=True)
class AlertHit:
    host_id: str
    ts_utc: str
    technique_id: str
    stage_name: str
    camp_id: str


def load_steps(doc: Mapping[str, Any]) -> List[GtStep]:
    out: List[GtStep] = []
    for camp in doc.get("campaigns") or []:
        cid = str(camp["campaign_id"])
        for st in camp.get("steps") or []:
            out.append(
                GtStep(
                    step_id=str(st["step_id"]),
                    campaign_id=cid,
                    host_id=str(st["host_id"]).lower(),
                    technique_id=str(st.get("technique_id") or "").upper(),
                    procedure=str(st.get("procedure") or ""),
                    ts_utc=str(st["ts_utc"]),
                    is_pivot=bool(st.get("is_pivot", False)),
                )
            )
    return out


def alerts_from_campaigns(
    camps: Sequence[Mapping[str, Any]],
) -> List[AlertHit]:
    """Flatten multi-host campaign stages into alert-like hits."""
    hits: List[AlertHit] = []
    for c in camps:
        cid = str(c.get("campaign_id") or "")
        hosts = [str(h).lower() for h in (c.get("host_ids") or [])]
        for st in c.get("stages") or []:
            name = str(st.get("name") or "")
            tech = str(st.get("technique_id") or st.get("attack_technique") or "").upper()
            ts = str(st.get("ts_utc") or st.get("ts") or "")
            stage_hosts = [str(h).lower() for h in (st.get("hosts") or hosts)]
            for h in stage_hosts:
                hits.append(
                    AlertHit(
                        host_id=h,
                        ts_utc=ts,
                        technique_id=tech,
                        stage_name=name,
                        camp_id=cid,
                    )
                )
    return hits


def _family(name: str) -> str:
    n = name.lower()
    for key in (
        "lateral",
        "exfil",
        "recon",
        "credential",
        "execution",
        "persist",
        "dns",
        "auth",
    ):
        if key in n:
            return key
    return n.split("_")[0] if n else ""


def align_step(
    step: GtStep,
    hits: Sequence[AlertHit],
    *,
    window_seconds: float,
    strict: bool,
) -> Optional[AlertHit]:
    st = _parse_ts(step.ts_utc)
    for hit in hits:
        if hit.host_id != step.host_id:
            continue
        ht = _parse_ts(hit.ts_utc)
        if st is not None and ht is not None:
            if abs((ht - st).total_seconds()) > window_seconds:
                continue
        if strict:
            if hit.technique_id and step.technique_id and hit.technique_id == step.technique_id:
                return hit
            continue
        # loose: technique OR family OR host-only when GT has no timestamp
        if hit.technique_id and step.technique_id and hit.technique_id == step.technique_id:
            return hit
        if _family(hit.stage_name) and _family(hit.stage_name) in (
            _family(step.procedure),
            _family(step.step_id),
        ):
            return hit
        if st is None:
            return hit
    return None


def score_arms(
    steps: Sequence[GtStep],
    arm_camps: Mapping[str, Sequence[Mapping[str, Any]]],
    *,
    window_seconds: float = 900.0,
) -> Dict[str, Any]:
    """Return step recall, camp purity proxies, fragmentation, over-merge."""
    gt_camps = {s.campaign_id for s in steps}
    report: Dict[str, Any] = {"window_seconds": window_seconds, "arms": {}}
    for arm, camps in arm_camps.items():
        hits = alerts_from_campaigns(camps)
        multi = [c for c in camps if len(c.get("host_ids") or []) >= 2]
        for strict in (True, False):
            aligned = 0
            aligned_hits: List[AlertHit] = []
            for step in steps:
                hit = align_step(step, hits, window_seconds=window_seconds, strict=strict)
                if hit is not None:
                    aligned += 1
                    aligned_hits.append(hit)
            key = "strict" if strict else "loose"
            step_recall = aligned / len(steps) if steps else 0.0
            # purity: fraction of multi-host camp alerts that aligned to some GT step
            multi_hits = [h for h in hits if any(h.camp_id == str(c.get("campaign_id")) for c in multi)]
            if not multi_hits:
                purity = 0.0
            else:
                aligned_ids = {(h.camp_id, h.host_id, h.stage_name) for h in aligned_hits}
                pur_n = sum(
                    1
                    for h in multi_hits
                    if (h.camp_id, h.host_id, h.stage_name) in aligned_ids
                )
                purity = pur_n / len(multi_hits)
            frag = len(multi) / max(1, len(gt_camps))
            # over-merge: multi camp whose hosts touch >1 GT campaign
            host_to_gt: Dict[str, Set[str]] = {}
            for s in steps:
                host_to_gt.setdefault(s.host_id, set()).add(s.campaign_id)
            over = 0
            for c in multi:
                touched: Set[str] = set()
                for h in c.get("host_ids") or []:
                    touched |= host_to_gt.get(str(h).lower(), set())
                if len(touched) > 1:
                    over += 1
            report["arms"].setdefault(arm, {})[key] = {
                "step_recall": step_recall,
                "aligned_steps": aligned,
                "n_steps": len(steps),
                "unaligned_fraction": 1.0 - step_recall,
                "camp_purity": purity,
                "fragmentation_camps_per_gt": frag,
                "over_merge_camps": over,
                "n_multi_camps": len(multi),
            }
    return report


def quarantine_proposal_quality(
    proposals: Sequence[Mapping[str, Any]],
    steps: Sequence[GtStep],
) -> Dict[str, Any]:
    """proposed cut-point hosts vs GT pivot hosts; blast radius on non-involved."""
    pivots = {s.host_id for s in steps if s.is_pivot}
    involved = {s.host_id for s in steps}
    proposed = {str(p.get("host_id") or "").lower() for p in proposals if p.get("host_id")}
    proposed.discard("")
    tp = proposed & pivots
    fp = proposed - involved
    fn = pivots - proposed
    return {
        "n_proposed": len(proposed),
        "n_gt_pivots": len(pivots),
        "pivot_precision": len(tp) / len(proposed) if proposed else 0.0,
        "pivot_recall": len(tp) / len(pivots) if pivots else 0.0,
        "blast_radius_non_involved": len(fp),
        "missed_pivots": len(fn),
    }
