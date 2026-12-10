"""Kafel wydarzenia na ekranie głównym aplikacji BAZA (10.12.2026): okno widoczności i skrót dnia.

Dane: prawdziwy terminarz EHF z 09.12 (fixture), czas zamrożony.
"""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from app.zprp_public import event_app as AP
from app.zprp_public import event_catalog as CAT
from app.zprp_public import event_rules as R

FIX = Path(__file__).parent / "fixtures" / "events"
EV = CAT.get("euro2026k")
WAW = ZoneInfo("Europe/Warsaw")
NOW = datetime(2026, 12, 9, 17, 0, tzinfo=WAW)


def _full(now=NOW):
    raw = json.loads((FIX / "ehf_standing_matches.json").read_text(encoding="utf-8"))
    payload = {"matches": R.tournament_matches(raw, EV["source"]["round_id"]), "details": {}}
    return R.build_event(EV, payload, {}, now, {"synced_at": "t", "ok": True})


def test_default_window_is_preview_week_tournament_and_two_days_after():
    win = AP.window_for(EV, None)
    assert win["enabled"] is True and win["custom"] is False
    assert win["from"] == datetime(2026, 11, 26, 0, 0, tzinfo=WAW)
    assert win["until"] == datetime(2026, 12, 23, 0, 0, tzinfo=WAW)
    assert AP.visible(win, NOW)
    assert not AP.visible(win, datetime(2026, 11, 25, 23, 59, tzinfo=WAW))
    assert not AP.visible(win, datetime(2026, 12, 23, 0, 0, tzinfo=WAW))


def test_admin_window_and_switch_override_default():
    off = AP.window_for(EV, {"enabled": False})
    assert not AP.visible(off, NOW)
    custom = AP.window_for(EV, {"enabled": True, "show_from": datetime(2026, 12, 10, tzinfo=WAW), "show_until": None})
    assert custom["custom"] and not AP.visible(custom, NOW)
    assert AP.visible(custom, datetime(2026, 12, 10, 12, 0, tzinfo=WAW))


def test_stage_follows_tournament_dates():
    assert AP.stage(EV, datetime(2026, 12, 1, tzinfo=WAW)) == "preview"
    assert AP.stage(EV, NOW) == "live"
    assert AP.stage(EV, datetime(2026, 12, 21, tzinfo=WAW)) == "after"


def test_digest_today_focus_table_and_recent():
    full = _full()
    d = AP.digest(full, EV, NOW)
    assert d["url"] == "https://www.bazapodreka.app/wydarzenia/euro2026k"
    assert d["stage"] == "live"
    days = {datetime.fromisoformat(m["scheduled_at"]).astimezone(WAW).date() for m in d["today"]}
    assert days == {NOW.date()} and d["today_count"] == len(d["today"]) > 0
    # Polki: następny mecz to pierwszy nierozegrany, tabela z ich grupą.
    f = d["focus"]
    assert f["nation"] == "POL" and f["name"] == "Polska"
    assert f["next"]["status"] != "finished" and "POL" in (f["next"]["home_nation"], f["next"]["away_nation"])
    assert f["table"] and any(r["nation"] == "POL" for r in f["table"]["rows"]) and f["path"] is None
    o = f["outlook"]
    me = next(r for r in f["table"]["rows"] if r["nation"] == "POL")
    assert o["pos"] == me["pos"] and o["points"] == me["points"] and o["left"] >= 0
    assert o["zones"][0]["from"] == 1 and o["verdict"] in ("secured", "open", "out")
    # Ostatnie wyniki: zakończone, bez dzisiejszych, najnowsze pierwsze, najwyżej 4.
    assert 0 < len(d["recent"]) <= 4
    assert all(m["status"] == "finished" for m in d["recent"])
    stamps = [m["scheduled_at"] for m in d["recent"]]
    assert stamps == sorted(stamps, reverse=True)


def test_app_item_carries_window_and_link():
    full = _full()
    item = AP.app_item(full, EV, AP.window_for(EV, None), NOW)
    assert item["slug"] == "euro2026k" and item["stage"] == "live"
    assert item["show_from"].startswith("2026-11-26") and item["url"].endswith("/wydarzenia/euro2026k")
    assert item["matches_total"] == len(full["matches"])
    assert "POL" in (item["focus_next"]["home_nation"], item["focus_next"]["away_nation"]) and isinstance(item["focus_live"], bool)
