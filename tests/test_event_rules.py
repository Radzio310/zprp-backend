"""Wydarzenia portalu (EHF EURO 2026): czyste reguły na prawdziwych danych EHF z 09.12.2026."""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest

from app.zprp_public import event_catalog as CAT
from app.zprp_public import event_rules as R

FIX = Path(__file__).parent / "fixtures" / "events"
EV = CAT.get("euro2026k")
NOW = datetime(2026, 12, 9, 21, 15, tzinfo=ZoneInfo("Europe/Warsaw"))


def _matches():
    raw = json.loads((FIX / "ehf_standing_matches.json").read_text(encoding="utf-8"))
    return R.tournament_matches(raw, EV["source"]["round_id"])


def _details():
    raw = json.loads((FIX / "ehf_match_details_030.json").read_text(encoding="utf-8"))
    return {"202612010101030": R.trim_details(raw, "2026-12-09T19:40:00+00:00")}


def _full(overrides=None):
    return R.build_event(EV, {"matches": _matches(), "details": _details()}, overrides or {}, NOW, {"synced_at": "t", "ok": True})


def _card(full, number):
    return next(c for c in full["matches"] if c["match_number"] == number)


def test_only_final_tournament_matches_are_taken():
    ms = _matches()
    assert len(ms) == 65
    assert all(m["round_id"] == EV["source"]["round_id"] for m in ms)


def test_card_shape_matches_portal_contract():
    c = _card(_full(), 30)
    assert c["match_id"] == "ev-euro2026k-202612010101030"
    assert c["competition_id"] == "ev-euro2026k"
    assert (c["home_team_name"], c["away_team_name"]) == ("Wyspy Owcze", "Polska")
    assert (c["home_iso2"], c["away_iso2"], c["home_nation"]) == ("fo", "pl", "FAR")
    assert c["scheduled_at"] == "2026-12-09T18:00:00+01:00"
    # Szczegóły (po meczu) wygrywają z listą, w której mecz nie jest jeszcze „zakończony”.
    assert c["status"] == "finished" and (c["score_home"], c["score_away"]) == (29, 35)
    assert (c["halftime_home"], c["halftime_away"]) == (14, 16)
    assert c["winner"] == "away"
    assert (c["hall_name"], c["city"], c["venue_name"], c["venue_city"]) == ("Spodek", "Katowice", "Spodek", "Katowice")
    assert c["match_code"] is None and c["kickoff_time_known"] is True and c["home_team_id"] is None
    assert c["referees"] == ["Daniel Martins", "Roberto Martins"]
    assert c["event"] == {"slug": "euro2026k", "short_name": "EHF EURO 2026", "accent": EV["accent"], "accent2": EV["accent2"],
                          "phase": "preliminary", "phase_label": "Runda wstępna", "group": "E"}
    for key in ("home_logo_url", "away_logo_url", "time_tbd", "spectators", "official_url", "competition_name"):
        assert key in c


def test_running_match_is_live_and_future_has_no_score():
    full = _full()
    assert _card(full, 29)["status"] == "live"  # UKR-FRA 20:30, wynik w trakcie
    future = _card(full, 49)
    assert future["status"] == "scheduled" and future["score_home"] is None and future["halftime_home"] is None


def test_live_first_half_has_no_halftime_zero_zero():
    ev = {"slug": "euro2026k", "short_name": "EHF EURO 2026", "accent": "#000", "accent2": "#111", "venues": [], "city_venue": {}}
    m = {"id": "202612010101051", "home": {"nation": "NED"}, "away": {"nation": "FRA"}, "group": "II", "has_time": True}
    ov = {"status": "live", "score_home": 8, "score_away": 13, "halftime_home": 0, "halftime_away": 0}
    c = R.build_card(ev, m, None, ov, datetime(2026, 12, 11, 20, 50, tzinfo=ZoneInfo("UTC")))
    assert c["score_home"] == 8 and c["halftime_home"] is None and c["halftime_away"] is None


@pytest.mark.parametrize("raw,expected", [
    ("W.M61", "Zwycięzca meczu 61"),
    ("L.M62", "Przegrany meczu 62"),
    ("MR 1. I", "1. miejsce gr. I"),
    ("MR 3. II", "3. miejsce gr. II"),
    ("1A", "1. miejsce gr. A"),
    ("B2", "2. miejsce gr. B"),
    ("", "Do ustalenia"),
])
def test_placeholders_in_polish(raw, expected):
    assert R.placeholder_pl(raw) == expected


def test_knockout_slots_and_time_to_be_confirmed():
    full = _full()
    semi = _card(full, 61)
    assert (semi["home_team_name"], semi["away_team_name"]) == ("1. miejsce gr. I", "2. miejsce gr. II")
    assert semi["time_tbd"] is True and semi["kickoff_time_known"] is False
    assert semi["scheduled_at"].startswith("2026-12-18T00:00")
    assert _card(full, 65)["home_team_name"] == "Zwycięzca meczu 61"
    assert full["bracket"] == {
        "semis": ["ev-euro2026k-202612010101061", "ev-euro2026k-202612010101062"],
        "final": "ev-euro2026k-202612010101065",
        "bronze": "ev-euro2026k-202612010101064",
        "fifth": "ev-euro2026k-202612010101063",
    }


def test_group_e_standings_and_qualification():
    full = _full()
    e = next(g for g in full["groups"] if g["key"] == "E")
    names = [r["name"] for r in e["standings"]]
    assert names == ["Francja", "Polska", "Wyspy Owcze", "Ukraina"]
    pol = e["standings"][1]
    assert (pol["played"], pol["won"], pol["lost"], pol["points"], pol["goals_for"], pol["goals_against"]) == (3, 2, 1, 4, 84, 83)
    assert pol["form"] == ["L", "W", "W"] and pol["qualified"] == "main"
    assert e["complete"] is False and e["venue_key"] == "katowice"


def test_main_round_carries_over_only_matches_between_qualified_teams():
    full = _full()
    ii = next(g for g in full["groups"] if g["key"] == "II")
    rows = {r["nation"]: r for r in ii["standings"]}
    assert set(rows) == {"NED", "CRO", "FRA", "POL", "GER", "SWE"}
    assert rows["POL"]["played"] == 1 and rows["POL"]["goals_against"] == 30  # FRA-POL 30:17 przeniesiony
    assert rows["FRA"]["points"] == 2 and rows["NED"]["points"] == 2
    assert "Polska: 5. miejsce w grupie II" in full["focus"]["scenario"]


def _fake(h, a, sh, sa, group="X"):
    return {"home_nation": h, "away_nation": a, "score_home": sh, "score_away": sa, "status": "finished",
            "scheduled_at": "2026-12-01T18:00:00+01:00", "match_number": 1, "event": {"phase": "preliminary", "group": group}}


def test_three_way_tie_uses_mini_table():
    games = [_fake("AUT", "CRO", 25, 24), _fake("AUT", "NED", 20, 30), _fake("CRO", "NED", 30, 20),
             _fake("AUT", "CZE", 21, 20), _fake("CRO", "CZE", 35, 20), _fake("NED", "CZE", 30, 20)]
    table = R.standings(["AUT", "CRO", "NED", "CZE"], games)
    order = [r["nation"] for r in table]
    pts = {r["nation"]: r["points"] for r in table}
    assert pts == {"AUT": 4, "CRO": 4, "NED": 4, "CZE": 0}
    # Trzy drużyny po 4 pkt: w meczach między nimi każda ma 2 pkt; różnica: AUT -9, CRO +9, NED 0.
    assert order == ["CRO", "NED", "AUT", "CZE"]


def test_two_way_tie_uses_direct_match():
    games = [_fake("AUT", "CRO", 25, 24), _fake("AUT", "CZE", 20, 30), _fake("CRO", "CZE", 40, 20)]
    table = R.standings(["AUT", "CRO", "CZE"], games)
    # Wszyscy po 2 pkt (trójka): mini-tabela = cały turniej, decyduje różnica: CRO +19, CZE -10+...
    assert [r["nation"] for r in table][0] == "CRO"
    games2 = [_fake("AUT", "CRO", 25, 24), _fake("CRO", "CZE", 40, 20)]
    t2 = R.standings(["AUT", "CRO", "CZE"], games2)
    # AUT i CRO po 2 pkt, CRO ma lepszą różnicę (+19 wobec +1), ale AUT wygrała mecz bezpośredni.
    assert [r["nation"] for r in t2] == ["AUT", "CRO", "CZE"]


def test_override_changes_score_hall_referees_and_hides():
    mid = "ev-euro2026k-202612010101061"
    ov = R.validate_override({"scheduled_at": "2026-12-18T17:45:00+01:00", "referees": [{"name": "Urszula Lesiak", "nation": "POL"}, "Małgorzata Lidacka"]})
    full = _full({mid: ov})
    semi = _card(full, 61)
    assert semi["scheduled_at"] == "2026-12-18T17:45:00+01:00" and semi["time_tbd"] is False
    pair = full["referees"]["pairs"][0]
    assert pair["highlight"] is True and pair["names"] == ["Urszula Lesiak", "Małgorzata Lidacka"]
    hidden = _full({mid: {"hidden": True}})
    assert all(c["match_id"] != mid for c in hidden["matches"])
    with pytest.raises(ValueError):
        R.validate_override({"score_home": "abc"})
    with pytest.raises(ValueError):
        R.validate_override({"password": "x"})


def test_summary_and_headline():
    full = _full()
    assert full["status"] == "live" and full["matches_total"] == 65
    assert full["live_count"] == 1 and full["today_count"] == 2
    assert full["headline"] == "Dziś w Spodku: Wyspy Owcze - Polska 29:35"
    assert full["next_match"]["match_number"] == 29


def test_match_detail_links_and_people():
    full = _full()
    det = R.match_detail(EV, full, _details(), {}, "ev-euro2026k-202612010101030")
    assert det["links"]["report_pdf"].startswith("https://res.ehf.eu/")
    assert det["links"]["play_by_play"] == "https://ticker.ehf.eu/v3/202612010101030"
    assert det["delegates"][0]["nation"] == "MLT" and det["delegates"][0]["iso2"] == "mt"
    assert det["stats"]["home"]["goals"] == 29 and det["venue"]["key"] == "katowice"
    assert R.match_detail(EV, full, {}, {}, "ev-euro2026k-999") is None


def test_ics_for_one_team():
    full = _full()
    ics = R.build_ics(EV, full["matches"], NOW, "POL")
    assert ics.startswith("BEGIN:VCALENDAR\r\n") and ics.endswith("END:VCALENDAR\r\n")
    assert ics.count("BEGIN:VEVENT") == 7  # 3 mecze grupy E + 4 rundy głównej
    assert "SUMMARY:Francja - Polska 30:17 · EHF EURO 2026" in ics
    assert "LOCATION:Spodek\\, Katowice" in ics
    assert all(len(line.encode("utf-8")) <= 75 for line in ics.split("\r\n"))
    every = R.build_ics(EV, full["matches"], NOW)
    assert every.count("BEGIN:VEVENT") == 65
    assert "DTSTART;VALUE=DATE:20261218" in every  # półfinał bez godziny


def test_details_due_windows():
    m = next(x for x in _matches() if x["id"] == "202612010101049")  # 11.12 18:00
    assert R.details_due(m, None, NOW) is True  # w ciągu 48 h, obsady
    assert R.details_due(m, {"fetched_at": "2026-12-09T20:00:00+00:00"}, NOW) is False
    far = next(x for x in _matches() if x["id"] == "202612010101060")  # 16.12
    assert R.details_due(far, None, NOW) is True  # raz: link do protokołu (numer meczu)
    assert R.details_due(far, {"fetched_at": "2026-12-09T20:00:00+00:00", "version": 2}, NOW) is False
    done = next(x for x in _matches() if x["id"] == "202612010101001")
    assert R.details_due(done, None, NOW) is True
    assert R.details_due(done, {"fetched_at": "2026-12-09T10:00:00+00:00", "version": 2}, NOW) is False
    # Zapis sprzed składów (bez wersji albo starsza) jest pobierany ponownie.
    assert R.details_due(done, {"fetched_at": "2026-12-09T10:00:00+00:00"}, NOW) is True
    assert R.details_due(done, {"fetched_at": "2026-12-09T10:00:00+00:00", "version": 1}, NOW) is True


def test_match_id_roundtrip():
    assert R.parse_match_id("ev-euro2026k-202612010101030") == ("euro2026k", "202612010101030")
    assert not R.is_event_id("tow-abc") and not R.is_event_id("212530")


# ---------------------------------------------------------------- rozgalezienia "o co graja"

def _bcard(no, h, a, sh=None, sa=None, phase="main", group="II", day=11):
    done = sh is not None
    return {"match_id": f"ev-x-{no}", "match_number": no, "home_nation": h, "away_nation": a,
            "status": "finished" if done else "scheduled", "score_home": sh, "score_away": sa,
            "scheduled_at": f"2026-12-{day:02d}T18:{no % 60:02d}:00+01:00", "time_tbd": False,
            "round_name": "Runda glowna", "event": {"phase": phase, "group": group}}


def test_branches_last_match_split_semi_fifth_and_out():
    from app.zprp_public import event_rules as R
    R._BRANCH_MEMO.clear()
    # Cztery druzyny, POL gra ostatni mecz z GER; NED pewna 1. miejsca.
    cards = [
        _bcard(1, "NED", "POL", 30, 20), _bcard(2, "GER", "FRA", 25, 25),
        _bcard(3, "NED", "GER", 30, 20), _bcard(4, "POL", "FRA", 28, 22),
        _bcard(5, "NED", "FRA", 30, 20), _bcard(6, "GER", "POL", day=13),
    ]
    groups = [{"key": "II", "phase": "main", "complete": False,
               "standings": R.standings(["NED", "POL", "GER", "FRA"], [c for c in cards if c["status"] == "finished"])}]
    b = R.branches("POL", cards, groups)
    assert b["kind"] == "group" and b["rival"] == "GER" and b["left"] == 1
    by = {x["result"]: x for x in b["branches"]}
    semi = lambda x: next(z for z in x["zones"] if z["key"] == "semi")
    # Wygrana: POL 4 pkt, GER 1 -> 2. miejsce pewne.
    assert semi(by["win"])["state"] == "sure" and semi(by["win"])["share"] == 1.0
    # Remis: POL 3, GER 2 -> nadal 2. miejsce.
    assert semi(by["draw"])["state"] == "sure"
    # Porazka: POL 2, GER 3 -> 3. miejsce, mecz o 5. miejsce.
    assert semi(by["loss"])["state"] == "none"
    assert next(z for z in by["loss"]["zones"] if z["key"] == "fifth")["state"] == "sure"
    assert by["win"]["if_win_rest"] is None


def test_branches_knockout_win_and_loss():
    from app.zprp_public import event_rules as R
    semi = _bcard(61, "POL", "NOR", phase="semi", group=None, day=18)
    b = R.branches("POL", [semi], [])
    assert b["kind"] == "knockout"
    assert [x["zones"][0]["label"] for x in b["branches"]] == ["Finał - gra o złoto", "Mecz o 3. miejsce"]


def test_verb_agrees_with_plural_country_names():
    from app.zprp_public import event_rules as R
    assert R._verb("Niemcy", "gra", "grają") == "grają"
    assert R._verb("Wyspy Owcze", "gra", "grają") == "grają"
    assert R._verb("Polska", "gra", "grają") == "gra"


def test_podium_and_finished_headline():
    from app.zprp_public import event_rules as RR

    def card(mid, phase, rnd, h, a, sh, sa, status="finished"):
        return {"match_id": mid, "event": {"phase": phase}, "round_name": rnd, "status": status,
                "home_nation": h, "away_nation": a, "home_iso2": h.lower()[:2], "away_iso2": a.lower()[:2],
                "home_team_name": h, "away_team_name": a, "score_home": sh, "score_away": sa,
                "winner": "home" if sh > sa else "away", "scheduled_at": None}

    cards = [card("1", "final", "Finał", "FRA", "GER", 28, 18), card("2", "placement", "Mecz o 3. miejsce", "NOR", "HUN", 38, 41)]
    top = RR.podium(cards)
    assert [t["nation"] for t in top] == ["FRA", "GER", "HUN"]
    assert RR.final_match(cards)["match_id"] == "1"
    import datetime as _d
    h = RR.headline({"focus_team": "POL", "home_city": "Katowice"}, cards, _d.date.today())
    assert h.startswith("Złoto: FRA") and "brąz: HUN" in h
    assert RR.podium([card("1", "final", "Finał", "FRA", "GER", 0, 0, status="scheduled")]) is None
