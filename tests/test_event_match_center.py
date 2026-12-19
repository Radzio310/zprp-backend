"""Centrum meczu i obsada stolikowa (10.12.2026): protokół PDF, relacja EHF, numer meczu, historia zmian, arkusz.

Dane: prawdziwe odpowiedzi EHF (terminarz z 09.12, tekst protokołów 030 i 049, relacja meczu 030).
Arkusz obsady w testach jest zmyślony (fikcyjne nazwiska), bo prawdziwy jest prywatny.
"""
from __future__ import annotations

import copy
import gzip
import json
from datetime import datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

from app.zprp_public import event_catalog as CAT
from app.zprp_public import event_duties as DU
from app.zprp_public import event_report as REP
from app.zprp_public import event_rules as R
from app.zprp_public import event_ticker as TK

FIX = Path(__file__).parent / "fixtures" / "events"
EV = CAT.get("euro2026k")
NOW = datetime(2026, 12, 9, 21, 15, tzinfo=ZoneInfo("Europe/Warsaw"))
GER_POL = {"home": {"nation": "GER", "name": "Germany"}, "away": {"nation": "POL", "name": "Poland"}}
CRO_SWE = {"home": {"nation": "CRO", "name": "Croatia"}, "away": {"nation": "SWE", "name": "Sweden"}}


def _matches():
    raw = json.loads((FIX / "ehf_standing_matches.json").read_text(encoding="utf-8"))
    return R.tournament_matches(raw, EV["source"]["round_id"])


def _text(n: str) -> str:
    return (FIX / f"ehf_report_{n}.txt").read_text(encoding="utf-8")


def _reports():
    return {
        "202612010101030": REP.parse(_text("030"), 30, {"home": {"nation": "FAR", "name": "Faroe Islands"},
                                                         "away": {"nation": "POL", "name": "Poland"}}, "u30", "t"),
        "202612010101049": REP.parse(_text("049"), 49, GER_POL, "u49", "t"),
    }


def _full(payload_extra=None):
    payload = {"matches": _matches(), "details": {}, "reports": _reports(), **(payload_extra or {})}
    return payload, R.build_event(EV, payload, {}, NOW, {"synced_at": "t", "ok": True})


def _card(full, ehf_tail):
    return next(c for c in full["matches"] if c["ehf_id"].endswith(ehf_tail))


# ---------------------------------------------------------------- protokół PDF

def test_final_report_reads_number_table_and_officials():
    r = _reports()["202612010101030"]
    assert (r["number"], r["confirmed"], r["final"]) == ("030", True, True)
    assert (r["start_time"], r["finish_time"], r["spectators"]) == ("18:00", "19:29", 3345)
    assert r["timeouts"] == {"home": ["28:18", "35:19", "55:29"], "away": ["21:25", "40:40"]}
    assert r["seven_m"] == {"home": {"given": 7, "goals": 6}, "away": {"given": 4, "goals": 4}}
    assert r["player_of_match"] == {"team": "POL", "number": 49, "name": "Karolina Kochaniak"}
    assert r["table"]["secretary"]["name"] == "Wojciech Kasznia"
    assert r["table"]["timekeeper"]["name"] == "Radoslaw Witkowicz"
    assert r["observer"]["nation"] == "LTU" and r["supervisor"]["nation"] == "MLT"


def test_empty_prematch_report_is_not_a_result():
    r = _reports()["202612010101049"]
    assert (r["number"], r["confirmed"], r["final"]) == ("049", True, False)
    assert r["start_time"] == "18:00"
    # Pusty protokół przed meczem: żadnych zer udających wynik.
    assert r["seven_m"] is None and r["spectators"] is None and r["finish_time"] is None
    assert r["timeouts"] == {"home": [], "away": []}


def test_report_number_and_teams_are_checked_not_guessed():
    r = REP.parse(_text("049"), 50, CRO_SWE)
    assert r["number"] == "049" and r["confirmed"] is False
    assert "050" in r["mismatch"] and "gospodarzy" in r["mismatch"]


# ---------------------------------------------------------------- numer meczu i karta

def test_049_and_050_keep_numbers_despite_reversed_times():
    _payload, full = _full({"reports": {**_reports(), "202612010101050": {
        "version": REP.VERSION, "number": "050", "confirmed": True, "final": False}}})
    c49, c50 = _card(full, "049"), _card(full, "050")
    assert (c49["number_label"], c49["number_confirmed"], c49["match_number"]) == ("049", True, 49)
    assert (c50["number_label"], c50["number_confirmed"]) == ("050", True)
    # 050 gra wcześniej niż 049 - numer nie wynika z kolejności ani godziny.
    assert c50["scheduled_at"] < c49["scheduled_at"]
    assert c49["ehf_id"] == "202612010101049"


def test_number_without_report_is_marked_unconfirmed():
    _payload, full = _full()
    c51 = _card(full, "051")
    assert (c51["number_label"], c51["number_confirmed"]) == ("051", False)


def test_prematch_detail_has_no_stats_and_no_score():
    payload, full = _full()
    mid = R.match_id("euro2026k", "202612010101049")
    det = {"202612010101049": {"stats": {"home": {"goals": 0}, "away": {"goals": 0}}, "report_pdf": "u49"}}
    out = R.match_detail(EV, full, det, {}, mid, payload, {"synced_at": "t", "ok": True})
    assert out["state"] == "scheduled" and out["stats"] is None and out["ticker_available"] is False
    assert out["match"]["score_home"] is None and out["match"]["score_away"] is None
    assert out["report"]["number"] == "049"
    assert {s["key"] for s in out["sources"]} == {"schedule", "details", "report", "ticker"}


def test_trim_details_drops_prematch_zero_statistics():
    raw = {"matchDetails": {"details": {"isFinished": False}, "statistics": {
        "isLive": False, "isAfterMatch": False, "homeStatistics": {"totalGoals": 0, "totalShots": 0},
        "guestStatistics": {"totalGoals": 0, "totalShots": 0}}}}
    assert R.trim_details(raw)["stats"] is None
    raw["matchDetails"]["statistics"]["isLive"] = True
    assert R.trim_details(raw)["stats"]["home"]["goals"] == 0


def test_report_due_rules():
    m = next(x for x in _matches() if x["id"] == "202612010101049")
    det = {"report_pdf": "u49"}
    assert R.report_due(m, None, None, NOW) is False  # bez linku nic nie pobieramy
    assert R.report_due(m, det, None, NOW) is True
    fresh = {"version": REP.VERSION, "url": "u49", "confirmed": True, "final": False, "fetched_at": NOW.isoformat()}
    assert R.report_due(m, det, fresh, NOW) is False
    assert R.report_due(m, {"report_pdf": "u49-new"}, fresh, NOW) is True  # nowy link = nowa wersja protokołu
    over = {**det, "finished": True}
    old = {**fresh, "fetched_at": (NOW - timedelta(hours=1)).isoformat()}
    assert R.report_due(m, over, old, NOW) is True  # po meczu czekamy na protokół końcowy


# ---------------------------------------------------------------- historia zmian

def test_time_change_and_slot_resolution_update_the_same_match():
    old = _matches()
    new = copy.deepcopy(old)
    m49 = next(m for m in new if m["id"].endswith("049"))
    m49["utc"] = "2026-12-11T19:30:00Z"
    m61 = next(m for m in new if m["id"].endswith("061"))
    m61["home"] = {"name": "Poland", "nation": "POL", "goals": None, "half": 0}
    ch = R.track_changes(old, new, {}, NOW)
    assert [c["field"] for c in ch["202612010101049"]] == ["scheduled_at"]
    assert ch["202612010101061"][0] == {"at": NOW.isoformat(), "field": "home", "from": "MR 1. I", "to": "POL"}
    # Kolejna synchronizacja bez zmian nie dopisuje niczego, a terminarz nadal ma 65 meczów (bez duplikatów).
    assert R.track_changes(new, new, ch, NOW) == ch
    payload = {"matches": new, "details": {}, "reports": {}, "changes": ch}
    full = R.build_event(EV, payload, {}, NOW, {})
    assert len(full["matches"]) == 65
    assert sum(1 for c in full["matches"] if c["ehf_id"].endswith("049")) == 1


def test_tbc_kickoff_is_a_date_not_midnight():
    old = _matches()
    new = copy.deepcopy(old)
    semi = next(m for m in new if m["id"].endswith("061"))
    assert semi["has_time"] is False
    semi["utc"], semi["has_time"] = "2026-12-18T16:45:00Z", True
    ch = R.track_changes(old, new, {}, NOW)["202612010101061"][0]
    assert ch["from"] == "2026-12-18" and ch["to"].startswith("2026-12-18T17:45")


# ---------------------------------------------------------------- relacja EHF

def _ticker():
    data = json.loads(gzip.open(FIX / "ehf_ticker_030.json.gz", "rt", encoding="utf-8").read())
    return TK.parse(data, "202612010101030", "2026-12-09T20:00:00+00:00")


def test_ticker_reads_the_whole_match():
    t = _ticker()
    assert t["state"] == "finished" and t["live"] is False
    assert t["score"] == {"home": 29, "away": 35} and t["halftime"] == {"home": 14, "away": 16}
    goals = [e for e in t["events"] if e["type"] == "goal"]
    assert len(goals) == 64 and goals[-1]["score"] == [29, 35]
    assert t["timeouts"] == {"home": ["28:18", "35:19", "55:29"], "away": ["21:25", "40:40"]}  # = protokół
    assert t["events"][-1]["type"] == "match_end"
    assert all(e["side"] in ("home", "away") for e in goals)
    assert t["speed"]["fastest"][0]["kmh"] > 90
    assert t["source_url"] == "https://ticker.ehf.eu/v3/202612010101030"


def test_ticker_before_match_is_empty_not_zero():
    t = TK.empty("202612010101049", "x")
    assert t["state"] == "scheduled" and t["events"] == [] and t["score"] is None


# ---------------------------------------------------------------- obsada stolikowa

SHEET = """Timekeepers & Scorekeepers;;;;;;;
Date;Time;Match Day;Group;Match Nr.;Match;Function:;Name (last Name, first name):
9 Dec;18:00;7;Group E;30;FAR:POL;Timekeeper;Kowalska Anna
;;;;;;Scorekeeper;Nowak Jan
11 Dec;15:30;9;MR II;49;1F:2E;Timekeeper;Zielińska Ewa
;;;;;;Scorekeeper;Wiśniewski Piotr
;18:00;;;50;2D:2F;Timekeeper;Lis Marta
;;;;;;Scorekeeper;Mróz Tomasz
"""


def _board(sheet=SHEET, decisions=None):
    rows = DU.parse_rows(DU.read_table(sheet.encode("utf-8"), "obsada.csv"), 2026)
    payload, full = _full()
    raw = {R.match_id("euro2026k", m["id"]): m for m in payload["matches"]}
    reps = {R.match_id("euro2026k", k): v for k, v in payload["reports"].items()}
    return rows, DU.board(rows, full["matches"], raw, decisions or {}, reps)


def test_sheet_is_forward_filled_and_keeps_original_values():
    rows, _ = _board()
    assert [r["sheet_no"] for r in rows] == [30, 49, 50]
    r50 = rows[2]
    assert (r50["sheet_date"], r50["sheet_time"], r50["sheet_stage"], r50["sheet_pairing"]) == ("2026-12-11", "18:00", "MR II", "2D:2F")
    assert [p["function"] for p in r50["people"]] == ["timekeeper", "scorekeeper"]


def test_number_vs_time_conflict_moves_nobody():
    _rows, items = _board()
    i49, i50 = items[1], items[2]
    for it in (i49, i50):
        assert it["status"] == "conflict" and it["match_id"] is None
        assert {"time", "number_time"} <= {x["code"] for x in it["issues"]}
    assert i50["by_number"]["number_label"] == "050" and i50["by_time"]["number_label"] == "049"
    assert i49["people"][0]["name"] == "Zielińska Ewa"  # osoby zostają przy numerze z arkusza


def test_coordinator_decision_wins():
    mid = R.match_id("euro2026k", "202612010101049")
    _rows, items = _board(decisions={49: {"match_id": mid, "by": "koordynator", "at": "t"}})
    assert items[1]["status"] == "decided" and items[1]["match_id"] == mid


def test_report_check_flags_swapped_functions():
    _rows, items = _board()
    i30 = items[0]
    assert i30["status"] == "ok"
    assert i30["report_check"]["differs"] is True  # w protokole podpisali się inni (dane fikcyjne)
    sheet = SHEET.replace("Kowalska Anna", "Kasznia Wojciech").replace("Nowak Jan", "Witkowicz Radosław")
    _rows, items = _board(sheet)
    assert items[0]["report_check"]["note"] == "W protokole funkcje są zamienione."


def test_reimport_of_the_same_sheet_gives_the_same_rows():
    a, _ = _board()
    b, _ = _board()
    assert a == b


def test_mine_matches_name_regardless_of_order_and_accents():
    _rows, items = _board()
    mine = DU.mine(items, "Ewa ZIELINSKA | Śląski Związek")
    assert [(m["sheet_no"], m["my_function"]) for m in mine] == [(49, "timekeeper")]
    assert DU.mine(items, "") == []


# ---------------------------------------------------------------- tabela grupy w karcie meczu

def test_match_table_before_after_and_stake():
    payload, full = _full()
    c30 = _card(full, "030")  # FAR - POL 29:35, ostatnia kolejka grupy E
    t = R.match_table(full["matches"], c30)
    assert t["group_label"] == "Grupa E" and t["highlight"] == ["FAR", "POL"]
    pol_before = next(r for r in t["before"] if r["nation"] == "POL")
    pol_after = next(r for r in t["after"] if r["nation"] == "POL")
    assert pol_after["points"] == pol_before["points"] + 2 and pol_after["played"] == pol_before["played"] + 1
    assert t["stake"] is None
    c49 = _card(full, "049")
    t49 = R.match_table(full["matches"], c49)
    assert t49["after"] is None and set(t49["stake"]["home"]) == {"home_win", "draw", "away_win"}
    assert t49["stake"]["away"]["away_win"] <= t49["stake"]["away"]["home_win"]
    assert R.match_table(full["matches"], _card(full, "065")) is None  # finał: bez tabeli


def test_yellow_card_for_team_official_keeps_person():
    """EHF podaje kare osoby towarzyszacej w `coaches` (bez zawodniczki) - os ma ja podpisac."""
    action = {"id": "y1", "period": "H1", "order": 101, "action": "YC", "when": "29:58", "scoreH": 15, "scoreA": 17,
              "competitor": [{"code": "POL", "coaches": [{"code": 1, "bib": "B",
                                                         "description": {"givenName": "Arne", "familyName": "Senstad"}}]}]}
    data = {"lineup": {"guestTeam": {"team": {"id": "POL"}}}, "events": [{"actions": {"action": [action]}}]}
    ev = [e for e in TK.parse(data, "x", "now")["events"] if e["type"] == "yellow"][0]
    assert ev["side"] == "away"
    assert ev["player"] == {"name": "Arne Senstad", "number": None, "letter": "B"}


def test_team_total_km_from_motion_averages():
    from app.zprp_public import event_ticker as TK

    events = [
        {"sec": 0, "side": None, "type": "period_start", "player": None},
        {"sec": 1200, "side": "home", "type": "two_min", "player": {"name": "A", "number": 5}},
        {"sec": 1300, "side": "home", "type": "yellow", "player": {"name": "Coach", "number": None, "letter": "A"}},
        {"sec": 3600, "side": None, "type": "match_end", "player": None},
    ]
    court = TK.court_seconds(events)
    assert court == {"home": 7 * 3600 - 120, "away": 7 * 3600}
    # 2 km srednio przy 30 min sredniego czasu gry: 25 080 s / 1800 s = 13,9 zawodniczki -> 27,9 km
    assert TK.team_total_km(2000, 1800, court["home"]) == 27.9
    # liczba grajacych nie przekracza 16
    assert TK.team_total_km(2000, 1000, court["away"]) == 32.0
    assert TK.team_total_km(None, 1800, 25000) is None
