"""Czuwanie nad meczem bez terminu: rozstrzygnięcia, paczki, tytuł maila (czyste reguły, bez bazy)."""

from datetime import date, datetime, timezone

from app.zprp_unavailability_rules import codes_label, mail_subject, reporter_label
from app.zprp_unavailability_watch_rules import (
    CLEAR,
    DROP,
    EXPIRED,
    OVERLAP,
    UNKNOWN,
    WAIT,
    decide,
    group_decisions,
    lookup_key,
    mail_match,
    plan_decisions,
    push_data,
    push_text,
    snapshot_verdict,
)

FROM, TO = date(2026, 12, 10), date(2026, 12, 12)


def _decide(match_day=None, present=None, today=date(2026, 11, 1), d_from=FROM, d_to=TO):
    return decide(date_from=d_from, date_to=d_to, match_day=match_day, judge_present=present, today=today)


def test_date_known_overlap_or_clear():
    assert _decide(match_day=date(2026, 12, 11)) == OVERLAP
    assert _decide(match_day=FROM) == OVERLAP
    assert _decide(match_day=TO) == OVERLAP
    assert _decide(match_day=date(2026, 12, 13)) == CLEAR
    assert _decide(match_day=date(2026, 12, 9)) == CLEAR


def test_unknown_date_waits_until_three_days_before_start():
    assert _decide(today=date(2026, 12, 6)) == WAIT
    assert _decide(today=date(2026, 12, 7)) == UNKNOWN  # dokładnie 3 dni przed 10.12
    assert _decide(today=date(2026, 12, 9)) == UNKNOWN


def test_late_report_fires_immediately():
    # zgłoszenie złożone na 2 dni przed początkiem
    assert _decide(today=date(2026, 12, 8)) == UNKNOWN


def test_judge_gone_drops_quietly_even_with_a_date():
    assert _decide(present=False, match_day=date(2026, 12, 11)) == DROP
    assert _decide(present=False) == DROP
    assert _decide(present=None, match_day=date(2026, 12, 11)) == OVERLAP


def test_expired_when_offtime_is_over_without_a_date():
    assert _decide(today=date(2026, 12, 13)) == EXPIRED


def _row(i, match_id, **extra):
    return {
        "id": i,
        "judge_id": "5124",
        "match_id": match_id,
        "match_code": f"IIM4/{i}",
        "date_from": FROM,
        "date_to": TO,
        **extra,
    }


def test_plan_and_grouping_one_mail_per_offtime_and_outcome():
    rows = [_row(1, "100"), _row(2, "101"), _row(3, "102"), _row(4, "103")]
    day = datetime(2026, 12, 11, 15, 0, tzinfo=timezone.utc)
    lookups = {
        lookup_key("5124", "100"): {"match_at": day, "present": True},
        lookup_key("5124", "101"): {"match_at": day, "present": None},
        lookup_key("5124", "102"): {"match_at": None, "present": None},
        lookup_key("5124", "103"): {"match_at": day, "present": False},
    }
    decided, dropped = plan_decisions(rows, lookups, date(2026, 11, 1))
    assert [(i, o) for i, o, _ in decided] == [(1, OVERLAP), (2, OVERLAP)]
    assert dropped == [(4, DROP)]  # 102 czeka, 103 zniknął z obsady
    groups = group_decisions({r["id"]: r for r in rows}, decided)
    assert list(groups.values()) == [[1, 2]]
    key = next(iter(groups))
    assert key.startswith("watch:5124:2026-12-10:2026-12-12:overlap:")
    # ten sam zestaw daje ten sam klucz (idempotencja outboxu po restarcie)
    assert next(iter(group_decisions({r["id"]: r for r in rows}, decided))) == key


def test_different_outcomes_do_not_share_a_message():
    rows = [_row(1, "100"), _row(2, "101")]
    inside = datetime(2026, 12, 11, 15, 0, tzinfo=timezone.utc)
    outside = datetime(2026, 12, 20, 15, 0, tzinfo=timezone.utc)
    lookups = {
        lookup_key("5124", "100"): {"match_at": inside, "present": True},
        lookup_key("5124", "101"): {"match_at": outside, "present": True},
    }
    decided, _ = plan_decisions(rows, lookups, date(2026, 11, 1))
    assert sorted(o for _, o, _ in decided) == [CLEAR, OVERLAP]
    assert len(group_decisions({r["id"]: r for r in rows}, decided)) == 2


def test_match_day_uses_warsaw_time():
    # 23:30 UTC 9.12 to już 10.12 w Polsce: początek niedyspozycji
    late = datetime(2026, 12, 9, 23, 30, tzinfo=timezone.utc)
    decided, _ = plan_decisions([_row(1, "100")], {lookup_key("5124", "100"): {"match_at": late, "present": None}}, date(2026, 11, 1))
    assert decided[0][1] == OVERLAP


def test_snapshot_verdict_removed_edited_and_bind():
    created = datetime(2026, 11, 1, 10, 0, tzinfo=timezone.utc)
    newer = datetime(2026, 11, 1, 10, 5, tzinfo=timezone.utc)
    older = datetime(2026, 11, 1, 9, 0, tzinfo=timezone.utc)
    entry = {"source_id": "77", "from": "2026-12-09T23:00:00+00:00", "to": "2026-12-12T22:59:59+00:00"}
    base = {"date_from": FROM, "date_to": TO, "created_at": created, "offtime_id": None}
    # wiersz z numerem wpisu: jest -> zostaje, brak w świeżej migawce -> usunięta
    assert snapshot_verdict({**base, "offtime_id": "77"}, [entry], newer) == ("keep", None)
    assert snapshot_verdict({**base, "offtime_id": "78"}, [entry], newer) == ("gone", None)
    # starsza migawka nic nie dowodzi
    assert snapshot_verdict({**base, "offtime_id": "78"}, [], older) == ("keep", None)
    # bez numeru: ten sam zakres dowiązuje numer, brak zakresu w świeżej migawce = usunięta
    assert snapshot_verdict(base, [entry], newer) == ("bind", "77")
    assert snapshot_verdict(base, [], newer) == ("gone", None)
    assert snapshot_verdict(base, [], older) == ("keep", None)


def test_mail_match_overlap_gets_real_day_unknown_keeps_window():
    snap = {"id": "100", "code": "IIM4/10", "category": "IIM", "startAt": "2026-12-09T00:00:00", "tentative": True, "windowStart": "2026-12-08", "windowEnd": "2026-12-14"}
    when = datetime(2026, 12, 11, 15, 0, tzinfo=timezone.utc)
    row = {"match_json": snap, "resolved_match_at": when, "window_start": date(2026, 12, 8), "window_end": date(2026, 12, 14)}
    sure = mail_match({**row, "outcome": OVERLAP})
    assert sure["startAt"] == "2026-12-11T16:00:00" and "tentative" not in sure
    maybe = mail_match({**row, "outcome": UNKNOWN})
    assert maybe["tentative"] is True and maybe["windowStart"] == "2026-12-08"


def test_push_texts_and_deeplink_payload():
    rows = [_row(1, "100", resolved_match_at=datetime(2026, 12, 20, 15, 0, tzinfo=timezone.utc))]
    title, body = push_text(CLEAR, rows)
    assert "poza Twoją niedyspozycyjnością" in body and "20.12.2026" in body
    assert "poza" in push_text(CLEAR, rows)[1]
    assert "Referent" in push_text(OVERLAP, rows)[1]
    assert "nie ma jeszcze terminu" in push_text(UNKNOWN, rows)[1]
    for outcome in (CLEAR, OVERLAP, UNKNOWN):
        text = " ".join(push_text(outcome, rows))
        assert "–" not in text and "—" not in text
    data = push_data(OVERLAP, rows)
    assert data["type"] == "match_change" and data["matchId"] == "100" and data["matchNumber"] == "IIM4/1"
    assert all(isinstance(v, str) for v in data.values())


def test_subject_starts_with_codes_then_surname_first():
    sure = {"code": "IIM4/10", "startAt": "2026-12-11T16:00:00"}
    maybe = {"code": "IIM4/12", "tentative": True, "windowStart": "2026-12-08", "windowEnd": "2026-12-14"}
    assert mail_subject([sure], "Kowalski Jan") == "IIM4/10 · Kowalski Jan · Niedyspozycyjność nachodzi na obsadę ZPRP"
    assert mail_subject([sure, {"code": "IIM4/11"}], "Kowalski Jan").startswith("IIM4/10, IIM4/11 · Kowalski Jan · ")
    assert "termin meczu nieustalony" in mail_subject([maybe], "Kowalski Jan")
    assert codes_label([{"code": f"M{i}"} for i in range(6)]) == "M0, M1, M2, M3 +2"
    assert mail_subject([sure], "") == "IIM4/10 · Niedyspozycyjność nachodzi na obsadę ZPRP"


def test_reporter_label_new_and_old_clients():
    assert reporter_label("Jan", "Kowalski") == "Kowalski Jan"
    # stara aplikacja: tylko judgeName
    assert reporter_label(fallback="Jan Kowalski") == "Jan Kowalski"
    assert reporter_label(fallback="Jan Kowalski", registry_name="KOWALSKI Jan") == "Kowalski Jan"
    assert reporter_label(fallback="Jan Kowalski", registry_name="Jan Kowalski") == "Jan Kowalski"
    assert reporter_label() == ""
    assert reporter_label(None, None, None, None) == ""
