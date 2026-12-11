"""Szturchnij wyścigu - czyste reguły: grupy, ton, tekst dla każdej osoby."""

import datetime as dt

import pytest

from app import mentor_race_nudge_rules as NR


def person(j, **kw):
    base = {"judge_id": j, "known": True, "solved": 5, "todo": 20, "week": 0, "streak": 0, "active_today": False,
            "next_missing": 5, "next_label": "10 klipów", "week_place": None, "week_gap": None}
    return {**base, **kw}


def test_grupy_i_reczny_wybor_bez_nadawcy():
    people = [person("1"), person("2", todo=0, solved=40, week=3), person("3", week=2), person("9")]
    assert NR.counts(people, "9") == {"all": 3, "not_full": 2, "inactive": 1}
    assert NR.recipients(people, "not_full", None, "9") == ["1", "3"]
    assert NR.recipients(people, "manual", ["3", "x", "3", "9"], "9") == ["3"]
    with pytest.raises(NR.NudgeRuleError):
        NR.recipients(people, "manual", [], "9")
    with pytest.raises(NR.NudgeRuleError):
        NR.recipients(people, "bad", None, "9")


def test_tekst_wg_tonu_z_powrotem_do_auto():
    p = person("1", streak=4, week=2, week_place=2)
    assert NR.text_for(p, "auto", 3)["title"] == "Seria 4 dni czeka na dziś"
    assert NR.text_for(p, "stage", 3)["title"] == "Brakuje Ci 5 klipów do etapu „10 klipów”"
    assert NR.text_for(p, "sprint", 3)["title"] == "Jesteś na 2. miejscu sprintu tygodnia"
    assert NR.text_for(p, "sprint", 0)["body"].endswith("Sprint kończy się dziś.")
    assert NR.text_for(person("2", next_missing=None, streak=0), "stage", 2)["kind"] == "comeback"
    assert NR.text_for(person("3", todo=0, solved=40), "streak", 2)["kind"] == "full"
    assert NR.text_for(person("4", streak=0), "streak", 2)["title"] == "Zacznij serię dziś"
    assert NR.text_for(person("5", next_missing=12, week_gap=2, week=1), "auto", 2)["kind"] == "sprint"


def test_dni_do_konca_sprintu():
    assert NR.days_left(dt.date(2026, 12, 7)) == 6
    assert NR.days_left(dt.date(2026, 12, 13)) == 0
