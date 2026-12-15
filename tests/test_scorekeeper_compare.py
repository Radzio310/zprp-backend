"""ProEl | Scorekeeper mode - porównanie przebiegu z relacją EHF (czyste reguły)."""
from __future__ import annotations

import gzip
import json
from pathlib import Path

from app import scorekeeper_compare as C
from app.zprp_public import event_ticker as TK

FIX = Path(__file__).parent / "fixtures" / "events"


def _ticker():
    raw = json.load(gzip.open(FIX / "ehf_ticker_030.json.gz"))
    return TK.parse(raw, "030", "2026-12-09T19:00:00Z")


def _mirror(ticker, shift_ms=0):
    """Przebieg ProEla zapisany idealnie (opcjonalnie z przesuniętym zegarem)."""
    kind = {"goal": "goal", "two_min": "penalty1", "yellow": "warning", "red": "disqualification", "timeout": "teamTime"}
    out = []
    for e in ticker["events"]:
        k = kind.get(e["type"])
        if e["type"] in ("save", "post", "miss", "block") and e.get("seven_m"):
            k = "penaltyKickMissed"
        if not k or e["side"] not in ("home", "away"):
            continue
        p = e.get("player") or {}
        out.append({"time": e["sec"] * 1000 + shift_ms, "half": 1 if e["sec"] <= 1800 else 2, "type": k,
                    "team": "host" if e["side"] == "home" else "guest",
                    "player": p.get("number") if p.get("number") is not None else p.get("letter")})
    return out


def test_perfect_run_is_fully_compliant():
    tk = _ticker()
    res = C.compare(_mirror(tk), tk, finished=True)
    assert res["level"] == "ok"
    assert res["pct"] == 100
    assert res["counts"]["extra"] == res["counts"]["missing"] == 0
    assert res["score"]["ok"] and res["final"]


def test_clock_offset_is_estimated_and_ignored():
    tk = _ticker()
    res = C.compare(_mirror(tk, shift_ms=14_000), tk, finished=True)
    assert res["offset_sec"] == 14
    assert res["pct"] == 100


def test_wrong_number_is_certain_error():
    tk = _ticker()
    ev = _mirror(tk)
    goal = next(e for e in ev if e["type"] == "goal")
    goal["player"] = 99
    res = C.compare(ev, tk, finished=True)
    assert res["level"] == "error"
    assert res["counts"]["wrong_number"] == 1
    assert res["first_divergence"]["status"] == "wrong_number"
    assert res["first_divergence"]["ours"]["num"] == "99"


def test_wrong_side_is_certain_error():
    tk = _ticker()
    ev = _mirror(tk)
    pen = next(e for e in ev if e["type"] == "penalty1")
    pen["team"] = "guest" if pen["team"] == "host" else "host"
    res = C.compare(ev, tk, finished=True)
    assert res["counts"]["wrong_side"] == 1
    assert res["level"] == "error"


def test_missing_event_waits_for_grace_while_live():
    tk = _ticker()
    ev = _mirror(tk)
    last_goal = max((e for e in ev if e["type"] == "goal"), key=lambda e: e["time"])
    ev.remove(last_goal)
    live = C.compare(ev, tk, our_clock_ms=last_goal["time"] + 20_000, finished=False)
    assert live["counts"]["missing"] == 0 and live["counts"]["pending"] >= 1
    later = C.compare(ev, tk, our_clock_ms=last_goal["time"] + 200_000, finished=False)
    assert later["counts"]["missing"] == 1
    assert later["level"] == "warn"


def test_our_newer_events_are_pending_not_extra():
    tk = _ticker()
    ev = _mirror(tk)
    ev.append({"time": 3_700_000, "half": 2, "type": "goal", "team": "host", "player": 8})
    res = C.compare(ev, tk, finished=False)
    assert res["counts"]["extra"] == 0
    assert res["counts"]["pending"] == 1


def test_removed_goal_follows_protocol_rule():
    tk = _ticker()
    ev = _mirror(tk)
    g = next(e for e in ev if e["type"] == "goal")
    ev.append({**g})
    ev.append({"time": g["time"], "half": g["half"], "type": "goalRemoved", "team": g["team"], "player": g["player"],
               "extra": {"origTime": g["time"]}})
    res = C.compare(ev, tk, finished=True)
    assert res["pct"] == 100


def test_no_ehf_data_is_never_ok():
    res = C.compare([{"time": 60_000, "half": 1, "type": "goal", "team": "host", "player": 7}], {"events": [], "state": "live"})
    assert res["level"] == "nodata"


def _live_until(sec):
    tk = _ticker()
    return {**tk, "state": "live", "events": [e for e in tk["events"] if e["sec"] <= sec]}


def test_stale_ehf_reports_minutes():
    tk = _live_until(2500)
    res = C.compare(_mirror(tk), tk, now_ts=10_000.0, ehf_updated_ts=10_000.0 - 400)
    assert res["level"] == "nodata" and res["stale_min"] == 6


def test_half_time_break_is_not_stale_and_scores_whole_half():
    tk = _live_until(1800)
    assert max(e["sec"] for e in tk["events"]) == 1800
    ev = _mirror(tk)
    res = C.compare(ev, tk, now_ts=10_000.0, ehf_updated_ts=10_000.0 - 600, our_clock_ms=1_800_000)
    assert res["stale_min"] is None and res["level"] == "ok"
    assert res["score"]["at"] == "30:00"
    goals = sum(1 for e in ev if e["type"] == "goal")
    assert res["score"]["ours"]["home"] + res["score"]["ours"]["away"] == goals
    assert res["counts"]["pending"] == 0


def test_pick_main_prefers_pinned_then_best_pct():
    runs = [{"run_id": "a", "pct": 97, "settled": 70, "status": "finished"},
            {"run_id": "b", "pct": 99, "settled": 71, "status": "finished"},
            {"run_id": "c", "pct": 80, "settled": 60, "status": "active"}]
    assert C.pick_main(runs)["run_id"] == "b"
    runs[2]["pinned"] = True
    assert C.pick_main(runs)["run_id"] == "c"
    assert C.pick_main([]) is None


def test_ticker_keeps_official_letter():
    tk = _ticker()
    letters = [e["player"].get("letter") for e in tk["events"] if e.get("player") and e["player"].get("letter")]
    assert all(len(x) == 1 for x in letters)


# --- Zegar: ProEl w chwili swiezego wpisu EHF -----------------------------------------------------

def _clock_ticker():
    # 10:00 wpisane o 18:10:05, 10:20 o 18:10:30, a o 18:12:00 poprawka starej akcji z 2:00.
    ev = [
        {"order": 1, "period": "H1", "sec": 600, "ts": "2026-12-09T18:10:05Z", "type": "goal", "side": "home"},
        {"order": 2, "period": "H1", "sec": 620, "ts": "2026-12-09T18:10:30Z", "type": "goal", "side": "away"},
        {"order": 0, "period": "H1", "sec": 120, "ts": "2026-12-09T18:12:00Z", "type": "goal", "side": "home"},
    ]
    return {"events": ev, "state": "live"}


def _w(hms):
    return C._epoch(f"2026-12-09T{hms}Z")


def test_ehf_readings_skip_late_edits_newest_first():
    assert C.ehf_readings(_clock_ticker()) == [(_w("18:10:30"), 620.0), (_w("18:10:05"), 600.0)]


def test_edit_of_newest_entry_does_not_raise_false_alarm():
    tk = _clock_ticker()
    tk["events"][1]["ts"] = "2026-12-09T18:14:00Z"  # najnowszy wpis poprawiony po 3,5 min
    log = [{"w": _w("18:00:00") * 1000, "ms": 0, "r": 1}]
    res = C.clock_check(tk, log, saved_at=_w("18:14:30"))
    assert res["flag"] is False and res["ehf_t"] == "10:00"


def test_clock_in_sync_is_not_flagged():
    # Zegar ProEla puszczony o 18:00:00 od zera i nie zatrzymany: o 18:10:30 pokazuje 10:30, EHF 10:20.
    log = [{"w": _w("18:00:00") * 1000, "ms": 0, "r": 1}]
    res = C.clock_check(_clock_ticker(), log, saved_at=_w("18:10:40"))
    assert res["diff_sec"] == 5 and res["flag"] is False  # 10:05 vs 10:00 (mniejsza z dwoch)


def test_clock_divergence_over_30s_warns():
    log = [{"w": _w("18:00:00") * 1000, "ms": 0, "r": 1}, {"w": _w("18:05:00") * 1000, "ms": 300_000, "r": 0},
           {"w": _w("18:06:00") * 1000, "ms": 300_000, "r": 1}]
    # Zatrzymany na minute, a EHF nie: o 18:10:30 ProEl ma 9:30, EHF 10:20.
    res = C.compare([], _clock_ticker(), clock_log=log, saved_at=_w("18:10:40"))
    assert res["clock"]["diff_sec"] == -50 and res["clock"]["flag"] is True
    assert res["clock"]["ehf_t"] == "10:20" and res["clock"]["at"] == "2026-12-09T18:10:30Z"
    assert res["level"] in ("warn", "error")
    assert C.badge(res)["clock_diff"] == -50


def test_no_reading_after_last_phone_save():
    # Telefon zapisal sie przed wpisem EHF: nie wiemy, czy zegar ktos zatrzymal.
    log = [{"w": _w("18:00:00") * 1000, "ms": 0, "r": 1}]
    assert C.clock_check(_clock_ticker(), log, saved_at=_w("18:09:00")) is None
    assert C.clock_check(_clock_ticker(), None, saved_at=_w("18:11:00")) is None


def test_ticker_events_carry_entry_time():
    tk = _ticker()
    assert any(e.get("ts") for e in tk["events"])


def test_clock_history_keeps_flagged_readings_once():
    c = {"at": "2026-12-09T18:10:30Z", "diff_sec": -50, "ehf_t": "10:20", "ours_t": "09:30", "flag": True}
    h = C.clock_history({}, c)
    assert C.clock_history({"clock_hist": h}, c) == h == [{k: c[k] for k in ("at", "diff_sec", "ehf_t", "ours_t")}]
    assert C.clock_history({"clock_hist": h}, {**c, "at": "x", "flag": False}) == h


def test_cofnieta_bramka_po_cofnieciu_zegara_nie_liczy_sie():
    """Bramka i nagrobek przycięte do 00:00, origTime stary (zapis sprzed 13.12.2026)."""
    import json as _json

    from app.scorekeeper_compare import ours_items

    events = [
        {"time": 0, "half": 1, "type": "goal", "team": "host", "player": 12},
        {"time": 0, "half": 1, "type": "goalRemoved", "team": "host", "player": 12,
         "extra": _json.dumps({"origTime": 7000, "penalty": False})},
    ]
    assert ours_items(events) == []


def test_protocol_link_signature_expires_and_binds_run(monkeypatch):
    import time as _t

    monkeypatch.setenv("SECRET_KEY", "test-secret")
    from app import scorekeeper_links as S

    exp = int(_t.time()) + 60
    sig = S.link_sig("run-a", exp)
    assert S.link_ok("run-a", exp, sig)
    assert not S.link_ok("run-b", exp, sig)
    assert not S.link_ok("run-a", exp, "x" * 32)
    past = int(_t.time()) - 1
    assert not S.link_ok("run-a", past, S.link_sig("run-a", past))
    assert S.link_query("run-a").startswith("t=")


def test_accepted_divergence_is_neutral():
    tk = _ticker()
    ev = _mirror(tk)
    goal = next(e for e in ev if e["type"] == "goal")
    goal["player"] = 99
    first = C.compare(ev, tk, finished=True)
    row = next(r for r in first["rows"] if r["status"] == "wrong_number")
    assert row["key"].startswith("e:")
    res = C.compare(ev, tk, finished=True, accepted=[row["key"]])
    assert res["counts"]["accepted"] == 1 and res["counts"]["wrong_number"] == 0
    assert res["pct"] == 100 and res["level"] == "ok"
    assert res["first_divergence"] is None


def test_extra_row_key_is_stable_without_ehf():
    tk = _ticker()
    ev = _mirror(tk)
    ev.append({"time": 600_000, "half": 1, "type": "warning", "team": "host", "player": 42})
    res = C.compare(ev, tk, finished=True)
    row = next(r for r in res["rows"] if r["status"] == "extra")
    assert row["key"] == "o:yellow:home:42:600"
    assert C.compare(ev, tk, finished=True, accepted=[row["key"]])["counts"]["extra"] == 0
