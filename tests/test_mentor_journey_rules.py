"""Mój przebieg - czyste reguły (app/mentor_journey_rules.py) + kształt endpointu (AST, bez bazy)."""

import ast
import datetime as dt
from pathlib import Path

from app import mentor_journey_rules as JR

UTC = dt.timezone.utc
TODAY = dt.date(2026, 12, 23)


def row(cid, day, hour, full, hits=None, marks=None):
    return {"clip_id": cid, "day": day, "at": dt.datetime(day.year, day.month, day.day, hour, tzinfo=UTC), "full": full,
            "hits": hits, "marks": marks}


def test_runs_current_and_best_with_ranges():
    r = JR.runs([True, True, False, True, True, True, False, True])
    assert r == {"current": 1, "current_from": 8, "best": 3, "best_from": 4, "best_to": 6}


def test_runs_tie_prefers_latest_and_empty():
    assert JR.runs([True, True, False, True, True])["best_from"] == 4
    assert JR.runs([]) == {"current": 0, "current_from": None, "best": 0, "best_from": None, "best_to": None}
    assert JR.runs([False, False])["best_from"] is None


def test_trend_rolling_window():
    t = JR.trend([True, False, True, True], window=2)
    assert [x["pct"] for x in t] == [100.0, 50.0, 50.0, 100.0]
    assert [x["n"] for x in t] == [1, 2, 3, 4]


def test_days_split_and_zero_fill():
    d1 = TODAY - dt.timedelta(days=1)
    out = JR.days([row(1, d1, 10, True), row(2, d1, 11, False), row(3, TODAY, 9, True)], TODAY, back=3)
    assert out == [{"d": (TODAY - dt.timedelta(days=2)).isoformat(), "flawless": 0, "error": 0},
                   {"d": d1.isoformat(), "flawless": 1, "error": 1},
                   {"d": TODAY.isoformat(), "flawless": 1, "error": 0}]


def test_journey_orders_by_time_and_counts():
    d1, d2 = TODAY - dt.timedelta(days=1), TODAY
    rows = [row(5, d2, 9, True), row(3, d1, 12, False, 1, 2), row(4, d1, 8, True)]
    j = JR.journey(rows, TODAY, {3: "E3", 4: "E4"})
    assert [a["clip_id"] for a in j["answers"]] == [4, 3, 5]
    assert [a["clip_code"] for a in j["answers"]] == ["E4", "E3", None]
    assert j["answers"][1]["hits"] == 1 and j["answers"][1]["marks"] == 2
    assert (j["answered"], j["flawless_total"], j["error_total"]) == (3, 2, 1)
    assert j["accuracy"] == round(2 / 3, 4)
    assert j["flawless"]["current"] == 1 and j["flawless"]["best"] == 1
    assert j["day_streak"]["current"] == 2
    assert j["best_day"] == {"d": d1.isoformat(), "value": 2}
    assert j["today"] == 1 and j["first_day"] == d1.isoformat()
    assert len(j["days"]) == JR.DAYS_BACK and len(j["calendar"]) == JR.CALENDAR_WEEKS * 7
    assert len(j["trend"]) == 3 and j["trend_window"] == JR.TREND_WINDOW


def test_journey_empty():
    j = JR.journey([], TODAY, {})
    assert j["answered"] == 0 and j["accuracy"] is None and j["answers"] == [] and j["flawless"]["best"] == 0
    assert j["best_day"] == {"d": None, "value": 0}


def test_endpoint_registered_without_opt_in():
    src = Path("app/mentor_race.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    fn = next(n for n in tree.body if isinstance(n, ast.AsyncFunctionDef) and n.name == "race_journey")
    deco = ast.unparse(fn.decorator_list[0])
    assert "/bastion/race/journey" in deco and "router.get" in deco
    body = ast.unparse(fn)
    assert "_need_opt_in" not in body, "przebieg jest zawsze dostępny, bez zgody na wyścig"
    assert "real.judge_id" in body and "source == 'answer'" in body


def test_options_view_marks_chosen_and_correct():
    out = JR.options_view('[{"id": 1, "text": "A", "correct": true}, {"id": 2, "text": "B", "correct": false}, {"x": 1}]', "[2]")
    assert out == [{"id": 1, "text": "A", "correct": True, "chosen": False}, {"id": 2, "text": "B", "correct": False, "chosen": True}]
    assert JR.options_view(None, None) == [] and JR.options_view("zle", "[") == []


def test_journey_merges_extra_per_clip():
    r = row(7, TODAY, 9, True)
    r["options"], r["selected"] = [{"id": 1, "text": "A", "correct": True}], [1]
    j = JR.journey([r], TODAY, {7: "E7"}, {7: {"thumb": "/t/7.jpg", "discussion": {"count": 3, "unread": True, "pair_id": "p", "last_at": None}}})
    a = j["answers"][0]
    assert a["thumb"] == "/t/7.jpg" and a["discussion"]["count"] == 3 and a["flagged"] is False and a["question"] is None
    assert a["options"][0]["chosen"] is True


def test_person_metrics_rate_needs_minimum():
    rows = [row(i, TODAY, 8 + i, i != 2) for i in range(1, 5)]
    m = JR.person_metrics(rows, 0.85)
    assert m["accuracy"] == 85.0 and m["flawless_rate"] is None and m["flawless_total"] == 3.0 and m["answered"] == 4.0
    rows.append(row(9, TODAY, 20, True))
    assert JR.person_metrics(rows, None)["flawless_rate"] == 80.0
    assert JR.person_metrics(rows, 72)["accuracy"] == 72.0


def test_metric_compare_place_buckets_and_min_field():
    assert JR.metric_compare([50, 60], 50, True) is None
    c = JR.metric_compare([50, 60, 95, None], 60, True)
    assert c["of"] == 3 and c["place"] == 2 and c["better_than_pct"] == 50 and c["top"] == 95.0
    assert sum(c["buckets"]) == 3 and c["bucket"] == 6 and c["median"] == 60.0
    assert JR.metric_compare([1, 2, 3], None, False)["mine"] is None


def test_compare_covers_all_metrics():
    f = {"a": JR.person_metrics([row(1, TODAY, 9, True)], 0.5), "b": JR.person_metrics([], 0.7), "me": JR.person_metrics([], 0.9)}
    out = JR.compare(f, "me")
    assert set(JR.METRICS) <= set(out) and out["field_size"] == 3 and out["accuracy"]["place"] == 1
    assert out["flawless_rate"] is None


def test_metric_compare_values_sorted_anonymous():
    out = JR.metric_compare([3, None, 1, 2.26], 2.26, False)
    assert out["values"] == [1.0, 2.3, 3.0]
    assert out["place"] == 2


def test_metric_compare_median_avg_skip_zeros():
    out = JR.metric_compare([0, 0, 0, 4, 6, 10], 10, False)
    assert out["median"] == 6.0 and out["avg"] == 6.7
    assert out["of"] == 6 and out["place"] == 1
    zeros = JR.metric_compare([0, 0, 0], 0, False)
    assert zeros["median"] == 0.0 and zeros["avg"] == 0.0


# ─── Podium: inni z miejsc 1-3 (27.12.2026) ──────────────────────────────────


def faces(*ids):
    return {j: {"name": f"Jan {j.upper()}", "initials": f"J{j.upper()}", "photo_url": f"https://x/{j}.jpg"} for j in ids}


def test_podium_top3_without_me():
    vals = {"a": 90, "b": 80, "c": 70, "d": 60, "me": 50}
    out = JR.podium(vals, "me", faces("a", "b", "c", "d"))
    assert [(p["place"], p["value"], p["name"]) for p in out] == [(1, 90.0, "Jan A"), (2, 80.0, "Jan B"), (3, 70.0, "Jan C")]
    assert out[0] == {"place": 1, "value": 90.0, "name": "Jan A", "initials": "JA", "photo_url": "https://x/a.jpg"}


def test_podium_me_on_podium_frees_one_step():
    vals = {"a": 90, "me": 80, "b": 70, "c": 60}
    out = JR.podium(vals, "me", faces("a", "b", "c"))
    assert [(p["place"], p["value"]) for p in out] == [(1, 90.0), (3, 70.0)]
    first = JR.podium({"me": 99, "a": 90, "b": 80, "c": 70}, "me")
    assert [p["place"] for p in first] == [2, 3]


def test_podium_ties_share_place_and_skip():
    # ex aequo jak `place`: 1, 1, 3; czwarty (3. miejsce ex aequo) nie mieści się na trzech stopniach
    out = JR.podium({"a": 9, "b": 9, "c": 5, "d": 5, "me": 1}, "me")
    assert [(p["place"], p["value"]) for p in out] == [(1, 9.0), (1, 9.0), (3, 5.0)]
    # remis ze mną na 1. miejscu: drugi z 1. miejsca zajmuje wolny stopień, dalej 3. miejsce
    tied = JR.podium({"a": 9, "me": 9, "b": 5, "c": 4}, "me")
    assert [(p["place"], p["value"]) for p in tied] == [(1, 9.0), (3, 5.0)]
    # czterech na 1. miejscu przede mną: trzy stopnie, wszyscy z miejscem 1
    assert [p["place"] for p in JR.podium({"a": 9, "b": 9, "c": 9, "d": 9, "me": 1}, "me")] == [1, 1, 1]
    # miejsca 4+ nigdy na podium
    assert [p["place"] for p in JR.podium({"a": 9, "b": 9, "c": 9, "me": 1, "d": 0}, "me")] == [1, 1, 1]


def test_podium_skips_people_without_value_and_me_without_value():
    out = JR.podium({"a": 3, "b": None, "c": 2, "d": 1, "me": None}, "me")
    assert [(p["place"], p["value"]) for p in out] == [(1, 3.0), (2, 2.0), (3, 1.0)]


def test_podium_privacy_masks_people_not_visible():
    out = JR.podium({"a": 9, "b": 8, "c": 7, "me": 1}, "me", faces("b"))
    assert out[0] == {"place": 1, "value": 9.0, "name": None, "initials": None, "photo_url": None}
    assert out[1]["name"] == "Jan B" and out[1]["photo_url"] == "https://x/b.jpg"
    assert out[2]["name"] is None and out[2]["initials"] is None
    # remis: osoba z twarzą stoi przed anonimową, ale miejsce to samo
    tie = JR.podium({"a": 9, "b": 9, "me": 1, "c": 2}, "me", faces("b"))
    assert [(p["place"], p["name"]) for p in tie] == [(1, "Jan B"), (1, None), (3, None)]


def test_visible_people_only_race_participants_for_participant_viewer():
    people = {"a": {"name": "Anna Nowak", "photo_url": "https://x/a.jpg"}, "b": {"name": "Bartosz Wiśniewski-Kos", "photo_url": None},
              "x": {"name": "Ukryty Sędzia", "photo_url": "https://x/x.jpg"}, "me": {"name": "Ja Sam", "photo_url": None}}
    vis = JR.visible_people(people, "me", ["a", "b", "me"], True)
    assert set(vis) == {"a", "b"}  # spoza wyścigu (x) i ja - nigdy
    assert vis["a"] == {"name": "Anna Nowak", "initials": "AN", "photo_url": "https://x/a.jpg"}
    assert vis["b"]["initials"] == "BW" and vis["b"]["photo_url"] is None
    # widz bez zgody na wyścig nie widzi nikogo z nazwiska
    assert JR.visible_people(people, "me", ["a", "b"], False) == {}


def test_initials():
    assert JR.initials("Jan Kowalski") == "JK"
    assert JR.initials("anna maria nowak") == "AM"
    assert JR.initials("Sędzia 123") == "S"
    assert JR.initials("") is None and JR.initials(None) is None


def test_compare_podium_per_metric_and_masked_without_visible():
    f = {j: {"accuracy": v, "flawless_rate": None, "flawless_total": v, "flawless_best": 1.0, "answered": 9.0}
         for j, v in {"a": 90.0, "b": 80.0, "c": 70.0, "me": 60.0}.items()}
    out = JR.compare(f, "me", JR.visible_people({j: {"name": f"Osoba {j}"} for j in f}, "me", f, True))
    assert [p["name"] for p in out["accuracy"]["podium"]] == ["Osoba a", "Osoba b", "Osoba c"]
    assert out["accuracy"]["values"] == [60.0, 70.0, 80.0, 90.0]  # values dalej anonimowe
    assert out["flawless_rate"] is None
    anon = JR.compare(f, "me")
    assert all(p["name"] is None and p["photo_url"] is None for p in anon["flawless_total"]["podium"])
    assert [p["place"] for p in anon["flawless_best"]["podium"]] == [1, 1]  # wszyscy po 1 (ex aequo), mój stopień odpada
