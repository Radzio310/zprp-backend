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
    live = C.compare(ev, tk, our_clock_ms=last_goal["time"] + 30_000, finished=False)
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


def test_stale_ehf_reports_minutes():
    tk = {**_ticker(), "state": "live"}
    res = C.compare(_mirror(tk), tk, now_ts=10_000.0, ehf_updated_ts=10_000.0 - 400)
    assert res["level"] == "nodata" and res["stale_min"] == 6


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
