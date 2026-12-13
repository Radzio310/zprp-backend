"""Wydarzenia portalu: sklady meczu i statystyki turnieju na prawdziwych danych EHF (09.12.2026)."""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from app.zprp_public import event_catalog as CAT
from app.zprp_public import event_rules as R
from app.zprp_public import event_stats as ES

FIX = Path(__file__).parent / "fixtures" / "events"
EV = CAT.get("euro2026k")
NOW = datetime(2026, 12, 9, 21, 15, tzinfo=ZoneInfo("Europe/Warsaw"))
MID = "ev-euro2026k-202612010101030"


def _raw():
    return json.loads((FIX / "ehf_match_details_030.json").read_text(encoding="utf-8"))


def _setup():
    raw = json.loads((FIX / "ehf_standing_matches.json").read_text(encoding="utf-8"))
    matches = R.tournament_matches(raw, EV["source"]["round_id"])
    details = {"202612010101030": R.trim_details(_raw(), "2026-12-09T19:40:00+00:00")}
    full = R.build_event(EV, {"matches": matches, "details": details}, {}, NOW, {"synced_at": "t", "ok": True})
    return full, details


def test_lineups_have_players_with_numbers_and_numbers_sorted():
    det = R.trim_details(_raw(), "t")
    assert det["version"] == ES.DETAILS_VERSION
    pol = det["lineups"]["away"]
    assert pol["nation"] == "POL" and len(pol["players"]) == 16
    nums = [int(p["number"]) for p in pol["players"]]
    assert nums == sorted(nums)
    balsam = next(p for p in pol["players"] if p["last_name"] == "Balsam")
    assert (balsam["goals"], balsam["shots"], balsam["position"]) == (7, 10, "Right Wing")
    assert balsam["id"] and "/" not in balsam["id"]
    keeper = next(p for p in pol["players"] if p["last_name"] == "Wdowiak")
    assert keeper["goalkeeper"] and keeper["saves"] == 6
    assert sum(p["goals"] for p in pol["players"]) == 35
    assert any(o["name"] == "Arne Senstad" for o in pol["officials"])


def test_match_detail_has_lineups_and_leaders():
    full, details = _setup()
    det = R.match_detail(EV, full, details, {}, MID)
    assert det["lineups"]["away"]["players"]
    assert det["leaders"]["away"]["scorer"]["last_name"] == "Balsam"


def test_tournament_stats_from_lineups():
    full, details = _setup()
    st = ES.build_stats(EV, full["matches"], details)
    assert st["matches_played"] >= 30 and st["matches_with_lineups"] == 1
    top = st["players"]["scorers"][0]
    assert top["goals"] >= 7 and top["nation"] in ("POL", "FAR")
    assert st["focus"]["nation"] == "POL" and st["focus"]["players"][0]["last_name"] == "Balsam"
    pol = next(t for t in st["teams"] if t["nation"] == "POL")
    assert pol["matches"] == 3 and pol["wins"] == 2 and pol["stats_matches"] == 1
    rec = st["records"]
    assert rec["total_goals"] > 1000 and rec["biggest_win"]["score_home"] is not None
    assert rec["attendance"]["total"] > 0
    assert st["leaders"]["attack"]["value"] > 0


def test_stats_with_no_played_matches():
    st = ES.build_stats(EV, [], {})
    assert st["players"]["scorers"] == [] and st["records"]["avg_goals"] is None


def test_player_totals_for_scorekeeper_squad():
    # Pelny sklad w ProElu (Scorekeeper): dorobek zawodniczek jednej druzyny po id EHF, ze zdjeciem.
    full, details = _setup()
    tot = ES.player_totals(full["matches"], details, "POL")
    balsam = next(v for k, v in tot.items() if "balsam" in k.lower() or v["goals"] == 7)
    assert balsam["goals"] >= 7 and balsam["matches"] >= 1
    assert sum(v["goals"] for v in tot.values()) == 35
    assert ES.player_totals(full["matches"], details, None) == {}
    assert ES.player_totals(full["matches"], details, "XXX") == {}
