from pathlib import Path

from corvex.store import Campaign, CampaignStore


def test_sqlite_upsert_no_full_rewrite(tmp_path: Path):
    store = CampaignStore(tmp_path / "c.sqlite")
    store.upsert(Campaign("a", ["h1", "h2"], [{"name": "x"}]))
    store.upsert(Campaign("b", ["h2", "h3"], [{"name": "y"}]))
    assert {c.campaign_id for c in store.all()} == {"a", "b"}
    store.upsert(Campaign("a", ["h1", "h2", "h9"], [{"name": "x2"}]))
    again = CampaignStore(tmp_path / "c.sqlite")
    got = again.get("a")
    assert got is not None
    assert got.host_ids == ["h1", "h2", "h9"]
    again.close()
    store.close()


def test_jsonl_still_works(tmp_path: Path):
    store = CampaignStore(tmp_path / "c.jsonl")
    store.upsert(Campaign("a", ["h1", "h2"], []))
    assert CampaignStore(tmp_path / "c.jsonl").get("a") is not None
