"""Wyścig po wiedzę - czysta logika (etapy, serie, rekordy, odznaki, miejsca, głos sali, przypomnienia)."""

import datetime as dt

import pytest

from app import mentor_race_rules as RR

D = dt.date
UTC = dt.timezone.utc


def test_etapy_trasy_i_pozycja():
    route = RR.stages(120)
    assert [s["at"] for s in route] == [0, 10, 25, 50, 100, 120]
    assert route[0]["label"] == "Start" and route[-1] == {"index": 5, "at": 120, "label": "Cała Wideoteka", "final": True}
    assert RR.stages(0) == [{"index": 0, "at": 0, "label": "Start", "final": False}]
    assert [s["at"] for s in RR.stages(10)] == [0, 10] and RR.stages(10)[-1]["final"] is True
    assert RR.stage_for(0, route)["at"] == 0 and RR.stage_for(24, route)["at"] == 10 and RR.stage_for(500, route)["at"] == 120
    nxt = RR.next_stage(24, route)
    assert nxt["at"] == 25 and nxt["missing"] == 1
    assert RR.next_stage(120, route) is None


def test_serie_dni_i_bez_bledu():
    today = D(2026, 12, 10)
    days = [D(2026, 12, 6), D(2026, 12, 7), D(2026, 12, 8), D(2026, 12, 9), D(2026, 12, 1), D(2026, 12, 2)]
    assert RR.day_streaks(days, today) == {"best": 4, "current": 4}  # dziś jeszcze nic: liczy do wczoraj
    assert RR.day_streaks(days + [today], today)["current"] == 5
    assert RR.day_streaks([D(2026, 12, 7)], today) == {"best": 1, "current": 0}
    assert RR.day_streaks([], today) == {"best": 0, "current": 0}
    assert RR.flawless_runs([True, True, False, True, True, True]) == {"best": 3, "current": 3}
    assert RR.flawless_runs([True, False]) == {"best": 1, "current": 0}


def _row(day, full, hour=10):
    return {"day": day, "full": full, "at": dt.datetime(day.year, day.month, day.day, hour, tzinfo=UTC)}


def test_rekordy_osoby_i_tydzien():
    today = D(2026, 12, 10)  # czwartek, tydzień od 7.12
    rows = [_row(D(2026, 12, 3), True), _row(D(2026, 12, 3), True, 11), _row(D(2026, 12, 3), False, 12),
            _row(D(2026, 12, 8), True), _row(D(2026, 12, 9), True), _row(D(2026, 12, 10), False)]
    rec = RR.person_records(rows, today)
    assert rec["day_record"] == {"value": 3, "day": "2026-12-03"}
    assert rec["week"] == 3 and rec["today"] == 1 and rec["answered"] == 6 and rec["last_day"] == "2026-12-10"
    assert rec["flawless"] == {"best": 2, "current": 0}
    assert (rec["day_streak"]["best"], rec["day_streak"]["current"]) == (3, 3) and rec["day_streak"]["freeze_available"] is True
    assert RR.week_bounds(today) == (D(2026, 12, 7), D(2026, 12, 13))
    empty = RR.person_records([], today)
    assert empty["day_record"] == {"value": 0, "day": None} and empty["week"] == 0


def test_tydzien_zeruje_sie_w_poniedzialek():
    rows = [_row(D(2026, 12, 6), True)]  # niedziela
    assert RR.person_records(rows, D(2026, 12, 6))["week"] == 1
    assert RR.person_records(rows, D(2026, 12, 7))["week"] == 0


def test_odznaki():
    rec = {"day_streak": {"best": 7}, "flawless": {"best": 10}, "day_record": {"value": 5}}
    earned = {b["key"] for b in RR.badges(60, rec, 200, 0.95) if b["earned"]}
    assert earned == {"clips_25", "clips_50", "streak_3", "streak_7", "flawless_5", "flawless_10", "day_5", "sharp"}
    assert {"all"} <= {b["key"] for b in RR.badges(200, rec, 200, None) if b["earned"]}
    assert not [b for b in RR.badges(0, {}, 0, None) if b["earned"]]


def test_miejsca_ex_aequo_i_sasiedzi():
    rows = RR.order_rows([{"judge_id": "a", "name": "Ania", "value": 10, "accuracy": 0.5},
                          {"judge_id": "b", "name": "Basia", "value": 10, "accuracy": 0.9},
                          {"judge_id": "c", "name": "Celina", "value": 7, "accuracy": None},
                          {"judge_id": "d", "name": "Dorota", "value": 7, "accuracy": None},
                          {"judge_id": "e", "name": "Ewa", "value": 1, "accuracy": 1.0}])
    assert [(r["judge_id"], r["place"]) for r in rows] == [("b", 1), ("a", 1), ("c", 3), ("d", 3), ("e", 5)]
    assert RR.place_of(rows, "e")["place"] == 5 and RR.place_of(rows, "zz") is None
    n = RR.neighbors(rows, "c")
    assert n["above"]["judge_id"] == "a" and n["below"]["judge_id"] == "d"
    assert RR.neighbors(rows, "b")["above"] is None


def test_tabela_okregow():
    today = D(2026, 12, 10)
    entries = [{"province": "ŚLĄSKIE", "solved": 40, "last_day": "2026-12-09"}, {"province": "ŚLĄSKIE", "solved": 20, "last_day": "2026-11-01"},
               {"province": "OPOLSKIE", "solved": 60, "last_day": None}, {"province": None, "solved": 99}]
    rows = RR.province_table(entries, 100, today)
    assert [(r["province"], r["value"], r["participants"], r["active"], r["place"]) for r in rows] == [
        ("OPOLSKIE", 60.0, 1, 0, 1), ("ŚLĄSKIE", 30.0, 2, 1, 2)]
    assert rows[0]["avg_progress"] == 0.6


def test_glos_sali_ukrywa_procenty_przy_malej_grupie():
    opts = [{"id": 1, "text": "A", "correct": False}, {"id": 2, "text": "B", "correct": True}]
    small = RR.crowd([{"selected": [2], "full": True}, {"selected": [1], "full": False}], opts, [2])
    assert small["n"] == 2 and small["enough"] is False and small["options"][0]["percent"] is None and small["hit"]["percent"] is None
    assert small["options"][1]["chosen"] is True
    rows = [{"selected": [2], "full": True}, {"selected": [1, 2], "full": False}, {"selected": [1], "full": False}, {"selected": [2], "full": True}]
    big = RR.crowd(rows, opts, [1])
    assert big["enough"] and big["options"][0]["percent"] == 0.5 and big["options"][1]["count"] == 3 and big["hit"] == {"count": 2, "percent": 0.5}


def test_paczka_zdarzen():
    now = dt.datetime(2026, 12, 10, 12, tzinfo=UTC)
    rows, dropped = RR.clean_events([
        {"kind": "tap", "clip_id": 5, "data": {"el": "play"}}, {"kind": "clip_answer"}, {"kind": "xx"}, "zle",
        {"kind": "screen_view", "at": "2026-12-10T11:00:00Z"}, {"kind": "screen_view", "at": "2020-01-01T00:00:00Z"},
        {"kind": "tap", "clip_id": True, "data": {"x": "y" * 700}}], now)
    assert dropped == 3 and [r["kind"] for r in rows] == ["tap", "screen_view", "screen_view", "tap"]
    assert rows[0]["clip_id"] == 5 and rows[0]["payload"] == '{"el":"play"}'
    assert rows[1]["ts"] == dt.datetime(2026, 12, 10, 11, tzinfo=UTC) and rows[2]["ts"] == now
    assert rows[3]["clip_id"] is None and rows[3]["payload"] == '{"truncated": true}'
    for bad in ("x", [{}] * 51):
        with pytest.raises(RR.RaceRuleError):
            RR.clean_events(bad, now)


def _ctx(**kw):
    day = dt.date(2026, 12, 10)
    hour = max(RR.pick_hour("101", day), 17)
    base = {"now": dt.datetime(2026, 12, 10, hour, 5, tzinfo=RR.WARSAW), "judge_id": "101", "solved": 30, "todo": 12, "prev_todo": None,
            "active_today": False, "streak_current": 0, "next_missing": 20, "next_label": "50 klipów", "week_gap": None,
            "sent_this_week": 0, "last_sent_day": None, "sent_today": False}
    base.update(kw)
    return base


def test_przypomnienie_tresc_wedlug_sytuacji():
    assert RR.pick_reminder(_ctx(streak_current=4))["kind"] == "streak"
    assert "4 dni" in RR.pick_reminder(_ctx(streak_current=4))["title"]
    p = RR.pick_reminder(_ctx(next_missing=2, week_gap=1))
    assert p["kind"] == "stage" and "2 klipów do etapu" in p["title"] and p["target"] == "race"
    assert RR.pick_reminder(_ctx(week_gap=3))["kind"] == "podium"
    new = RR.pick_reminder(_ctx(prev_todo=9))
    assert new["kind"] == "new" and new["target"] == "wideoteka" and "3 klipy" in new["body"]
    assert RR.pick_reminder(_ctx())["kind"] == "nudge"
    assert RR.push_data(new) == {"type": "handball_bastion", "kind": "handball_bastion", "target": "wideoteka", "reason": "new",
                                 "tag": "handball-bastion-race", "notificationTag": "handball-bastion-race"}


def test_przypomnienie_w_dniu_zamrozonym_milczy():
    # wszystko rozwiązane: ani „seria w zagrożeniu”, ani zachęta - nawet przy nieświeżym liczniku todo
    assert RR.pick_reminder(_ctx(today_frozen=True, streak_current=5)) is None
    assert RR.pick_reminder(_ctx(today_frozen=True)) is None
    # poniedziałkowe podsumowanie tygodnia zostaje
    mon = dt.datetime(2026, 12, 14, 19, 55, tzinfo=RR.WARSAW)
    wk = RR.pick_reminder(_ctx(now=mon, today_frozen=True, week_summary={"solved": 4, "accuracy": 0.8, "place": 2}))
    assert wk and wk["kind"] == "week"


@pytest.mark.parametrize("patch", [
    {"active_today": True}, {"sent_today": True}, {"sent_this_week": 3}, {"todo": 0},
    {"last_sent_day": dt.date(2026, 12, 9)},
    {"now": dt.datetime(2026, 12, 10, 9, 0, tzinfo=RR.WARSAW)}, {"now": dt.datetime(2026, 12, 10, 21, 0, tzinfo=RR.WARSAW)},
    {"now": dt.datetime(2026, 12, 10, 16, 0, tzinfo=RR.WARSAW), "judge_id": "x"} if RR.pick_hour("x", dt.date(2026, 12, 10)) > 16 else {"todo": 0}])
def test_przypomnienie_blokady(patch):
    assert RR.pick_reminder(_ctx(**patch)) is None


def test_przerwa_dwoch_dni_i_godzina_osoby_jest_stala():
    assert RR.pick_reminder(_ctx(last_sent_day=dt.date(2026, 12, 8))) is not None
    day = dt.date(2026, 12, 10)
    assert RR.pick_hour("101", day) == RR.pick_hour("101", day) and 16 <= RR.pick_hour("101", day) < 20
    assert len({RR.pick_hour(str(i), day) for i in range(60)}) == 4


def _day(n):
    return D(2026, 12, 7) + dt.timedelta(days=n)  # poniedziałek 7.12


def test_zamrozenie_jeden_dzien_na_tydzien():
    today = D(2026, 12, 10)  # czwartek
    cal = RR.streak_calendar([_day(0), _day(1), _day(3)], today)  # pon, wt, czw (środa pusta = zamrożona)
    assert (cal["best"], cal["current"]) == (3, 3)  # zamrożony dzień nie zwiększa serii
    assert cal["freeze_available"] is False and cal["freeze_used_on"] == "2026-12-09"
    assert [h["state"] for h in cal["history"][-4:]] == ["active", "active", "frozen", "active"] and len(cal["history"]) == 14


def test_dwa_puste_dni_w_tygodniu_przerywaja_serie_na_drugim():
    today = D(2026, 12, 11)  # piątek
    cal = RR.streak_calendar([_day(0)], today)  # pon aktywny, wt zamrożony, śr pusty = pęka
    assert (cal["best"], cal["current"]) == (1, 0)
    hist = {h["d"]: h["state"] for h in cal["history"]}
    assert hist[_day(1).isoformat()] == "frozen" and hist[_day(2).isoformat()] == "empty"
    # dziś pusty to jeszcze nie pudło: seria żyje przez wczoraj
    alive = RR.streak_calendar([_day(0), _day(1)], _day(2))
    assert alive["current"] == 2 and alive["freeze_available"] is True


def test_zamrozenie_odnawia_sie_w_poniedzialek():
    # czw, pt aktywne; sob zamrożona; niedz pusta = pęka; nowy tydzień zaczyna od 1
    thu = D(2026, 12, 3)
    cal = RR.streak_calendar([thu, thu + dt.timedelta(days=1), _day(0)], _day(0))
    assert (cal["best"], cal["current"]) == (2, 1) and cal["freeze_available"] is True
    # bez trwającej serii pusty dzień nic nie zamraża
    assert RR.streak_calendar([thu], _day(0))["best"] == 1


def test_podsumowanie_tygodnia_odznaki_rekordy_porownanie():
    def row(d, hits, marks, clip, h=10):
        return {"day": d, "full": hits == marks, "hits": hits, "marks": marks, "clip_id": clip,
                "at": dt.datetime(d.year, d.month, d.day, h, tzinfo=UTC)}
    prev_week = [row(D(2026, 11, 30), 1, 2, 1)]
    this_week = [row(_day(0), 2, 2, 2), row(_day(0), 2, 2, 3, 11), row(_day(1), 0, 1, 4), row(_day(2), 1, 1, 5)]
    today = _day(9)  # tydzień 7-13.12 jest miniony wobec 16.12
    v = RR.week_view(prev_week + this_week, D(2026, 12, 7), solved_now=27, lib_total=100, accuracy_now=0.8, today=today)
    assert v["solved"] == 4 and v["active_days"] == 3 and v["accuracy"] == round(5 / 6, 4)
    assert v["previous"] == {"solved": 1, "accuracy": 0.5, "active_days": 1} and v["delta"]["solved"] == 3
    assert {r["key"] for r in v["records"]} == {"day_record", "flawless", "day_streak"} or v["records"]
    keys = {b["key"] for b in v["badges"]}
    assert "clips_25" in keys and "clips_50" not in keys
    assert v["current"] is False
    assert RR.week_view([], D(2026, 12, 7), 0, 100, None, D(2026, 12, 10))["current"] is True


def test_najslabszy_temat_wymaga_kilku_klipow():
    rows = [{"clip_id": i, "hits": h, "marks": 2} for i, h in ((1, 0), (2, 1), (3, 0), (4, 2), (5, 2), (6, 2))]
    topics = {1: ["Kroki"], 2: ["Kroki"], 3: ["Kroki"], 4: ["Rzuty karne"], 5: ["Rzuty karne"], 6: ["Rzuty karne"]}
    got = RR.weakest_topic(rows, lambda c: topics.get(c, []))
    assert got == {"id": "Kroki", "label": "Kroki", "accuracy": round(1 / 6, 4), "answers": 3}
    assert RR.weakest_topic(rows[:2], lambda c: topics.get(c, [])) is None


def test_podsumowanie_poniedzialkowe_zamiast_zwyklego():
    monday = dt.datetime(2026, 12, 14, 19, 30, tzinfo=RR.WARSAW)
    wk = {"solved": 7, "accuracy": 0.82, "place": 2}
    p = RR.pick_reminder(_ctx(now=monday, week_summary=wk, streak_current=5, todo=0))
    assert p["kind"] == "week" and p["title"] == "Twój tydzień w Wideotece"
    assert p["body"] == "Rozwiązano 7 klipów, trafność 82%, miejsce 2 w sprincie. Zobacz podsumowanie."
    # zwykły dzień: podsumowanie nie wchodzi
    assert RR.pick_reminder(_ctx(week_summary=wk))["kind"] != "week"
    # limit 3 na tydzień obowiązuje też podsumowanie
    assert RR.pick_reminder(_ctx(now=monday, week_summary=wk, sent_this_week=3)) is None


def test_polszczyzna_tekstow():
    assert RR.arrived(1) == "Doszedł 1 klip" and RR.arrived(3) == "Doszły 3 klipy" and RR.arrived(5) == "Doszło 5 klipów"
    assert RR.arrived(22) == "Doszły 22 klipy" and RR.arrived(12) == "Doszło 12 klipów"
    assert RR.clips_gen(1) == "klipu" and RR.clips_gen(2) == "klipów"
    assert RR.pick_reminder(_ctx(next_missing=1))["title"] == "Brakuje 1 klipu do etapu"
    assert RR.pick_reminder(_ctx(streak_current=21))["title"] == "Seria 21 dni w zagrożeniu"
    text = " ".join(str(RR.pick_reminder(_ctx(**kw))) for kw in ({}, {"streak_current": 3}, {"week_gap": 2}, {"prev_todo": 3}))
    assert "—" not in text and "–" not in text


def test_zestawienie_z_uczestnikami_miejsce_procent_i_progi():
    assert RR.field_compare([5, 3], 5) is None and RR.field_compare([5], 5) is None and RR.field_compare([], 0) is None
    assert RR.field_compare([4, 2, 1], 4) == {"place": 1, "of": 3, "better_than_pct": 100, "solved_avg": 2.3}
    last = RR.field_compare([4, 2, 1], 1)
    assert last["place"] == 3 and last["better_than_pct"] == 0
    tie = RR.field_compare([5, 5, 2, 0], 5)  # remis ex aequo: wspólne 1. miejsce
    assert tie["place"] == 1 and tie["better_than_pct"] == 67
    assert RR.field_compare([5, 5, 2, 0], 2)["place"] == 3  # po remisie na 1. następne jest 3.
    big = [10] * 3 + [6] * 33 + [0] * 1  # 37 osób
    assert RR.field_compare(big, 6) == {"place": 4, "of": 37, "better_than_pct": 3, "solved_avg": 6.2}
    assert isinstance(RR.field_compare([3, 2, 1], 2)["better_than_pct"], int)


def test_blok_start_solved_since_i_etap_startowy():
    route = RR.stages(120)
    joined = dt.datetime(2026, 12, 10, 9, tzinfo=UTC)
    member = {"joined_at": joined, "solved_at_join": 30, "stage_at_join": 25}
    block = RR.start_block(member, 47, route, lambda v: v.isoformat())
    assert block["solved_at_join"] == 30 and block["solved_since"] == 17 and block["stage_at_join"]["at"] == 25
    assert block["joined_at"] == joined.isoformat()
    assert RR.start_block(member, 20, route)["solved_since"] == 0  # nigdy ujemne
    assert RR.start_block({**member, "stage_at_join": None}, 30, route)["stage_at_join"]["at"] == 25  # wyliczony z liczby
    assert RR.start_block({"joined_at": joined, "solved_at_join": 0, "stage_at_join": 0}, 5, route)["stage_at_join"]["label"] == "Start"
    assert RR.start_block(None, 5, route) is None
    assert RR.start_block({"joined_at": None, "solved_at_join": None, "stage_at_join": None}, 5, route) is None


def test_admin_summary_liczy_populacje_aktywnosc_i_okregi():
    today = D(2026, 12, 10)
    people = [
        {"province": "SLASK", "asked": True, "opted_in": True, "joined": True, "days": {today, D(2026, 12, 1)},
         "answers": 4, "correct": 3, "events_30d": 5, "answer_days": {today: 2, D(2026, 12, 1): 2}, "solved_since": 7},
        {"province": "SLASK", "asked": True, "opted_in": False, "joined": True, "days": {D(2026, 12, 5)},
         "answers": 1, "correct": 0, "events_30d": 1, "answer_days": {D(2026, 12, 5): 1}, "solved_since": 0},
        {"province": None, "asked": False, "opted_in": False, "joined": False, "days": {D(2026, 10, 1)},
         "answers": 0, "correct": 0, "events_30d": 0, "answer_days": {}},
    ]
    s = RR.admin_summary(people, today)
    assert (s["connected"], s["asked"], s["opted_in"], s["left"]) == (3, 2, 1, 1)
    assert (s["active_today"], s["active_7d"], s["active_30d"]) == (1, 2, 2)
    assert (s["answers"], s["correct"], s["accuracy"], s["events_30d"]) == (5, 3, 0.6, 6)
    assert len(s["days_30"]) == 30 and s["days_30"][-1] == {"d": "2026-12-10", "active": 1, "answers": 2}
    assert s["days_30"][0]["d"] == "2026-11-11"
    assert s["provinces"][0] == {"province": "SLASK", "connected": 2, "opted_in": 1, "active_7d": 2, "solved_since": 7}
    assert s["provinces"][1]["province"] == RR.NO_PROVINCE_LABEL
    assert RR.admin_summary([], today)["accuracy"] is None


def test_bylbys_na_miejscu_ex_aequo():
    assert RR.would_place([], 0) == 1
    assert RR.would_place([30, 20, 20, 5], 20) == 2
    assert RR.would_place([30, 20, 20, 5], 21) == 2
    assert RR.would_place([30, 20, 20, 5], 4) == 5


def test_kratki_aktywnosci_czterech_tygodni():
    today = dt.date(2026, 12, 16)  # środa
    rows = [{"day": today}, {"day": today}, {"day": dt.date(2026, 12, 14)}, {"day": dt.date(2026, 11, 30)}, {"day": dt.date(2026, 11, 1)}]
    hist = [{"d": "2026-12-15", "state": "frozen"}]
    grid = RR.day_grid(rows, today, hist)
    assert len(grid) == 28 and grid[0]["d"] == "2026-11-23" and grid[-1]["d"] == "2026-12-20"
    by = {g["d"]: g for g in grid}
    assert by["2026-12-16"] == {"d": "2026-12-16", "n": 2, "state": "active"}
    assert by["2026-12-15"]["state"] == "frozen" and by["2026-12-14"]["n"] == 1 and by["2026-11-30"]["n"] == 1
    assert by["2026-12-17"]["state"] == "future" and by["2026-11-24"]["state"] == "empty"


# ─── Zamrożenie „wszystko rozwiązane” i moje dni ze wszystkich źródeł (27.12.2026) ─────────────────


def test_dzien_wszystko_rozwiazane_nie_przerywa_serii_i_jej_nie_wydluza():
    # pon, wt aktywne; śr i czw wszystko rozwiązane (bez klipu); pt aktywny; dziś (sob) nic
    cal = RR.streak_calendar([_day(0), _day(1), _day(4)], _day(5), done=[_day(2), _day(3)])
    assert (cal["best"], cal["current"]) == (3, 3)  # dni pod lodem nie dokładają
    assert cal["freeze_available"] is True  # wolny dzień tygodnia nietknięty
    hist = {h["d"]: h for h in cal["history"]}
    assert hist[_day(2).isoformat()] == {"d": _day(2).isoformat(), "state": "frozen", "all_done": True}
    assert hist[_day(3).isoformat()]["all_done"] is True and hist[_day(4).isoformat()]["state"] == "active"
    # bez zamrożenia te same dni: śr zużywa wolny dzień, czw przerywa serię
    plain = RR.streak_calendar([_day(0), _day(1), _day(4)], _day(5))
    assert (plain["best"], plain["current"]) == (2, 1)


def test_pusty_dzien_bez_zamrozenia_dalej_przerywa_a_zamrozenie_dnia_z_klipem_nic_nie_zmienia():
    # wt pusty bez „wszystko rozwiązane” = wolny dzień tygodnia, śr pusty = pęka, mimo że czw był pod lodem
    cal = RR.streak_calendar([_day(0), _day(4)], _day(5), done=[_day(3)])
    assert (cal["best"], cal["current"]) == (1, 1)
    # dzień z klipem i „wszystko rozwiązane” to zwykły dzień aktywny
    both = RR.streak_calendar([_day(0), _day(1)], _day(2), done=[_day(1)])
    assert both["current"] == 2 and [h["state"] for h in both["history"][-2:]] == ["active", "empty"]


def test_dzis_wszystko_rozwiazane_jest_pod_lodem_w_historii_i_kratce():
    cal = RR.streak_calendar([_day(0), _day(1)], _day(2), done=[_day(2)])
    assert cal["current"] == 2 and cal["history"][-1] == {"d": _day(2).isoformat(), "state": "frozen", "all_done": True}
    grid = RR.day_grid([{"day": _day(0)}, {"day": _day(1)}], _day(2), cal["history"], weeks=1)
    assert grid[2] == {"d": _day(2).isoformat(), "n": 0, "state": "frozen", "frozen": True, "all_done": True}
    assert grid[1]["state"] == "active" and "frozen" not in grid[1] and grid[3]["state"] == "future"
    # wolny dzień tygodnia: kratka zamrożona, ale bez `all_done`
    week = RR.streak_calendar([_day(0), _day(2)], _day(3))
    cell = RR.day_grid([{"day": _day(0)}, {"day": _day(2)}], _day(3), week["history"], weeks=1)[1]
    assert cell == {"d": _day(1).isoformat(), "n": 0, "state": "frozen", "frozen": True}


def test_moje_dni_z_bazy_i_dziennika_klip_liczy_sie_raz():
    answers = [{"clip_id": 1, "day": _day(1)}, {"clip_id": 2, "day": _day(2)}, {"clip_id": 9, "day": None}]
    journal = [{"clip_id": 1, "day": _day(1)}, {"clip_id": 2, "day": _day(3)},  # 2: dzień odpowiedzi z BAZY wygrywa
               {"clip_id": 3, "day": _day(4)}, {"clip_id": 4, "day": _day(4)}, {"clip_id": 5, "day": None}]  # portal / linia bazowa
    rows = RR.merge_days(answers, journal)
    assert rows == [{"clip_id": 1, "day": _day(1)}, {"clip_id": 2, "day": _day(2)}, {"clip_id": 3, "day": _day(4)},
                    {"clip_id": 4, "day": _day(4)}]
    assert RR.merge_days([], []) == []
