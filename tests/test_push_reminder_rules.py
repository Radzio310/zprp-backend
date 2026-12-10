from app.push.reminder_rules import (
    holder_rows_say_dropped,
    is_match_reminder,
    reminder_is_for_match,
    reminder_match_keys,
)

APP_NEW = {"kind": "match_countdown", "match_code": "IIM4/1", "matchId": "555", "match_start_utc": "2026-12-12T10:00:00Z"}
HEADLESS = {"type": "match_reminder", "matchNumber": "IIM4/1", "matchId": "555"}


def test_rozpoznaje_oba_ksztalty_przypomnienia():
    assert is_match_reminder(APP_NEW)
    assert is_match_reminder(HEADLESS)
    assert not is_match_reminder({"type": "market_offer", "matchId": "555"})


def test_klucze_meczu():
    assert reminder_match_keys(APP_NEW) == ("555", "IIM4/1")
    assert reminder_match_keys(HEADLESS) == ("555", "IIM4/1")


def test_przypomnienie_dotyczy_meczu_po_id_i_po_numerze():
    assert reminder_is_for_match(APP_NEW, "555", "IIM4/1")
    assert not reminder_is_for_match(APP_NEW, "556", "IIM4/1")  # ID rozstrzyga
    assert reminder_is_for_match({"type": "match_reminder", "matchNumber": "IIM4/1"}, "555", "IIM4/1")
    # Wielkość liter rozróżnia mecze: "JmK/1" to nie "JMK/1".
    assert not reminder_is_for_match({"type": "match_reminder", "matchNumber": "JmK/1"}, "", "JMK/1")
    assert not reminder_is_for_match({"type": "push", "matchId": "555"}, "555")


def test_oddany_mecz_gasi_przypomnienie_tylko_gdy_serwer_wie():
    assert holder_rows_say_dropped([{"active": False}])
    assert not holder_rows_say_dropped([])  # mecz ręczny: lecimy jak dotąd
    assert not holder_rows_say_dropped([{"active": False}, {"active": True}])
