"""CampaignStore — single-writer campaign persistence.

Backends:
  - ``.sqlite`` / ``.db`` → SQLite WAL (O(1) upsert; no full-file rewrite)
  - otherwise → legacy JSONL rewrite (compatibility)

Schema version is stored in both backends.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional


SCHEMA_VERSION = 1


@dataclass
class Campaign:
    campaign_id: str
    host_ids: List[str]
    stages: List[Dict[str, Any]]
    evidence: List[Dict[str, Any]] = field(default_factory=list)
    score: float = 1.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Campaign":
        return cls(
            campaign_id=str(data["campaign_id"]),
            host_ids=list(data["host_ids"]),
            stages=list(data.get("stages", [])),
            evidence=list(data.get("evidence", [])),
            score=float(data.get("score", 1.0)),
        )


def _is_sqlite_path(path: Path) -> bool:
    return path.suffix.lower() in {".sqlite", ".db", ".sqlite3"}


class CampaignStore:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._campaigns: Dict[str, Campaign] = {}
        self._backend = "sqlite" if _is_sqlite_path(self.path) else "jsonl"
        self._conn: Optional[sqlite3.Connection] = None
        if self._backend == "sqlite":
            self._init_sqlite()
            self._load_sqlite()
        elif self.path.exists():
            self._load_jsonl()

    def _init_sqlite(self) -> None:
        self._conn = sqlite3.connect(self.path, timeout=30.0)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS meta (
              k TEXT PRIMARY KEY,
              v TEXT NOT NULL
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS campaigns (
              campaign_id TEXT PRIMARY KEY,
              payload TEXT NOT NULL
            )
            """
        )
        self._conn.execute(
            "INSERT OR REPLACE INTO meta(k, v) VALUES ('schema_version', ?)",
            (str(SCHEMA_VERSION),),
        )
        self._conn.commit()

    def _load_sqlite(self) -> None:
        assert self._conn is not None
        for (payload,) in self._conn.execute("SELECT payload FROM campaigns"):
            c = Campaign.from_dict(json.loads(payload))
            self._campaigns[c.campaign_id] = c

    def _load_jsonl(self) -> None:
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            rec = json.loads(line)
            if rec.get("type") == "meta":
                continue
            c = Campaign.from_dict(rec["campaign"])
            self._campaigns[c.campaign_id] = c

    def upsert(self, campaign: Campaign) -> None:
        self._campaigns[campaign.campaign_id] = campaign
        if self._backend == "sqlite":
            assert self._conn is not None
            self._conn.execute(
                "INSERT OR REPLACE INTO campaigns(campaign_id, payload) VALUES (?, ?)",
                (campaign.campaign_id, json.dumps(campaign.to_dict(), separators=(",", ":"))),
            )
            self._conn.commit()
        else:
            self._rewrite_jsonl()

    def _rewrite_jsonl(self) -> None:
        lines = [
            json.dumps({"type": "meta", "schema_version": SCHEMA_VERSION}, separators=(",", ":"))
        ]
        for c in self._campaigns.values():
            lines.append(
                json.dumps({"type": "campaign", "campaign": c.to_dict()}, separators=(",", ":"))
            )
        self.path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def all(self) -> List[Campaign]:
        return list(self._campaigns.values())

    def get(self, campaign_id: str) -> Optional[Campaign]:
        return self._campaigns.get(campaign_id)

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def __del__(self) -> None:  # pragma: no cover
        try:
            self.close()
        except Exception:
            pass
