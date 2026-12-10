"""Badania po ID zawodnika w bazie ZPRP (`exam.<strona>.@<id>`), 08.12.2026.

Numer koszulki bywa pusty albo zdublowany; ID nie. Zapis po ID nie blokuje
zawodnika bez numeru, a stare zapisy po numerze nadal działają.
"""
from app.proel_exam_snapshot_rules import exam_confirmations, merge_exam_confirmations
from app.proel_fields import (
    adopt_blob_exams,
    blob_exam_cards,
    live_exam_entries,
    manual_exam_candidates,
    parse_path,
    project,
    promotions_for,
    roster_marks,
)
from app.proel_journal import exam_events_from_ops


def _entry(mark, name, at="2026-12-08T10:00:00Z", number=None, src="patch", install="a"):
    v = {"mark": mark, "name": name}
    if number is not None:
        v["number"] = number
    return {"v": v, "rev": 1, "at": at, "by": {"install": install}, "src": src, "superseded_at": None}


def _blob(cards):
    return {"matchConfig": {"hostPlayerCards": cards}}


def test_parse_path_accepts_id_and_number():
    spec, params = parse_path("exam.host.@107443")
    assert spec.name == "exam" and params["pid"] == "107443" and params["num"] is None
    spec, params = parse_path("exam.guest.#7")
    assert params["num"] == "7" and params["pid"] is None


def test_projection_by_id_hits_right_player_with_duplicate_number():
    blob = _blob([
        {"fullName": "NOWAK Jan", "number": 5, "zprpId": 1},
        {"fullName": "KOWAL Piotr", "number": 5, "zprpId": 2},
    ])
    project({"exam.host.@2": _entry("manual", "")}, blob)
    cards = blob["matchConfig"]["hostPlayerCards"]
    assert "exam" not in cards[0] and cards[1]["exam"] == "manual"


def test_projection_player_without_number():
    blob = _blob([{"fullName": "SIEPIELSKI Oliwier", "number": 0, "zprpId": 9}])
    project({"exam.host.@9": _entry("manual", "SIEPIELSKI Oliwier")}, blob)
    assert blob["matchConfig"]["hostPlayerCards"][0]["exam"] == "manual"


def test_newer_decision_wins_between_number_and_id_paths():
    blob = _blob([{"fullName": "NOWAK Jan", "number": 5, "zprpId": 1}])
    overlay = {
        "exam.host.@1": _entry("none", "NOWAK Jan", at="2026-12-08T11:00:00Z"),
        "exam.host.#5": _entry("manual", "NOWAK Jan", at="2026-12-08T10:00:00Z"),
    }
    project(overlay, blob)
    assert "exam" not in blob["matchConfig"]["hostPlayerCards"][0]


def test_blob_cards_without_number_but_with_id_get_a_path():
    cards = blob_exam_cards(_blob([
        {"fullName": "A B", "number": 0, "zprpId": 9, "exam": "manual"},
        {"fullName": "C D", "number": 0},
    ]))
    assert [c["path"] for c in cards] == ["exam.host.@9"]


def test_live_entries_take_number_from_value_for_id_path():
    live = live_exam_entries({"exam.host.@9": _entry("manual", "A B", number=12)})
    assert live["exam.host.@9"]["number"] == 12 and live["exam.host.@9"]["pid"] == 9


def test_adopt_does_not_duplicate_old_number_entry():
    overlay = {"exam.host.#5": _entry("manual", "NOWAK Jan")}
    blob = _blob([{"fullName": "NOWAK Jan", "number": 5, "zprpId": 1, "exam": "manual"}])
    out, confirmed, _ = adopt_blob_exams(overlay, blob, rev=2, at="x", by={}, install="a")
    assert confirmed == [] and set(out) == {"exam.host.#5"}


def test_candidates_and_promotion_by_id():
    overlay = {"exam.host.@107443": _entry("manual", "")}
    cands = manual_exam_candidates(overlay, {})
    marks = roster_marks({"gosp": {"107443": {"NrKoszulki": "", "nazwisko": "GAKIDOVA",
                                               "imie": "Ivana", "badania_ZPRP": "OK"}}})
    promo = promotions_for(cands, marks)
    assert promo and promo[0]["path"] == "exam.host.@107443" and promo[0]["mark"] == "zprp"


def test_snapshot_merge_by_id():
    conf = exam_confirmations({"exam.host.@2": _entry("manual", "KOWAL Piotr")}, {})
    players = [
        {"fullName": "NOWAK Jan", "number": 5, "zprpId": 1, "exam": "none"},
        {"fullName": "KOWAL Piotr", "number": 5, "zprpId": 2, "exam": "none"},
    ]
    merged = merge_exam_confirmations(players, "host", conf)
    assert merged[0]["exam"] == "none" and merged[1]["exam"] == "manual"


def test_journal_event_for_id_path_uses_number_from_value():
    events = exam_events_from_ops([("exam.host.@9", {"mark": "manual", "name": "A B", "number": 12})])
    assert events[0][1]["players"][0]["number"] == "12"
