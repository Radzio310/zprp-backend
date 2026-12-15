"""Piaskownica: rozstawienie EHF w katalogu jest kompletne i trafia do widoku wydarzenia."""
from app.zprp_public import event_catalog as CAT


def test_sandbox_seeding_complete():
    ev = CAT.EVENTS["euro2026k"] if isinstance(CAT.EVENTS, dict) else next(e for e in CAT.EVENTS if e["slug"] == "euro2026k")
    sb = ev["sandbox"]
    assert len(sb["seeding"]) == 24 and len(set(sb["seeding"])) == 24
    assert all(CAT.nation(c)[0] for c in sb["seeding"])
    assert {k for k in sb["venue_host"]} == {v["key"] for v in ev["venues"]}
    assert len(sb["semis"]) == 2 and len(sb["fifth"]) == 2
