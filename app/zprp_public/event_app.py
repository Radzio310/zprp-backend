"""Wydarzenia na ekranie głównym aplikacji BAZA (kafel + pełnoekranowy skrót dnia).

Czyste funkcje, bez bazy i sieci:
  * `window_for` - okno widoczności kafla: domyślnie zapowiedź 7 dni przed startem,
    turniej i 2 dni po finale; admin może je nadpisać (od / do),
  * `app_item` - wpis listy kafli (podsumowanie wydarzenia + faza kafla),
  * `digest` - skrót „co się dziś dzieje”: mecze dnia, następny mecz drużyny
    wyróżnionej, jej tabela (albo droga w fazie pucharowej) i ostatnie wyniki.

Pełny widok zostaje na stronie BAZA pod Ręką (`url`).
"""
from __future__ import annotations

from datetime import date, datetime, time, timedelta
from typing import Any, Dict, List, Optional

from app.zprp_public import event_rules as R

PREVIEW_DAYS = 7
AFTER_DAYS = 2
WEB_BASE = "https://www.bazapodreka.app"
KO_PHASES = ("semi", "final", "placement")

_CARD_KEYS = ("match_id", "scheduled_at", "time_tbd", "status", "score_home", "score_away", "halftime_home", "halftime_away",
              "home_team_name", "away_team_name", "home_iso2", "away_iso2", "home_nation", "away_nation",
              "hall_name", "city", "venue_key", "round_name", "number_label", "winner")


def _day_start(d: date) -> datetime:
    return datetime.combine(d, time(0, 0), tzinfo=R.WARSAW)


def default_window(ev: Dict[str, Any]) -> Dict[str, datetime]:
    start = date.fromisoformat(ev["starts_on"])
    end = date.fromisoformat(ev["ends_on"])
    return {"from": _day_start(start - timedelta(days=PREVIEW_DAYS)), "until": _day_start(end + timedelta(days=AFTER_DAYS + 1))}


def window_for(ev: Dict[str, Any], setting: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Okno widoczności i włącznik (brak wpisu admina = włączone, okno domyślne)."""
    base = default_window(ev)
    s = setting or {}
    w_from = s.get("show_from") or base["from"]
    w_until = s.get("show_until") or base["until"]
    return {
        "enabled": bool(s.get("enabled", True)),
        "from": w_from,
        "until": w_until,
        "custom": bool(s.get("show_from") or s.get("show_until")),
        "default_from": base["from"],
        "default_until": base["until"],
    }


def visible(win: Dict[str, Any], now: datetime) -> bool:
    return bool(win["enabled"]) and win["from"] <= now < win["until"]


def stage(ev: Dict[str, Any], now: datetime) -> str:
    """preview (przed startem) / live (w trakcie) / after (po finale)."""
    today = now.astimezone(R.WARSAW).date()
    if today < date.fromisoformat(ev["starts_on"]):
        return "preview"
    if today > date.fromisoformat(ev["ends_on"]):
        return "after"
    return "live"


def page_url(slug: str) -> str:
    return f"{WEB_BASE}/wydarzenia/{slug}"


def slim(card: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not card:
        return None
    out = {k: card.get(k) for k in _CARD_KEYS}
    ev = card.get("event") or {}
    out["phase"] = ev.get("phase")
    out["phase_label"] = ev.get("phase_label")
    out["group"] = ev.get("group")
    return out


def _iso(dt: Optional[datetime]) -> Optional[str]:
    return dt.isoformat() if isinstance(dt, datetime) else None


def app_item(full: Dict[str, Any], ev: Dict[str, Any], win: Dict[str, Any], now: datetime) -> Dict[str, Any]:
    keys = ("slug", "name", "short_name", "starts_on", "ends_on", "status", "accent", "accent2", "home_city", "focus_team",
            "live_count", "today_count", "matches_total", "matches_played", "headline")
    item = {k: full.get(k) for k in keys}
    item["stage"] = stage(ev, now)
    item["next_match"] = slim(full.get("next_match"))
    item["podium"] = full.get("podium")
    item["final_match"] = slim(full.get("final_match"))
    code = full.get("focus_team")
    mine = _sort([c for c in full.get("matches") or [] if code and code in (c.get("home_nation"), c.get("away_nation"))])
    item["focus_next"] = slim(next((c for c in mine if c["status"] != "finished"), None))
    item["focus_live"] = any(c["status"] == "live" for c in mine)
    item["url"] = page_url(full["slug"])
    item["show_from"] = _iso(win["from"])
    item["show_until"] = _iso(win["until"])
    return item


def _sort(cards: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(cards, key=R._sort_key)


def _focus_table(code: str, groups: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Tabela grupy drużyny: runda główna, gdy już w niej gra (albo jest rozstawiona), inaczej wstępna."""
    def has(g: Dict[str, Any]) -> bool:
        return any(r["nation"] == code for r in g.get("standings") or [])

    main = next((g for g in groups if g["phase"] == "main" and has(g)), None)
    pick = main or next((g for g in groups if g["phase"] == "preliminary" and has(g)), None)
    if not pick:
        return None
    return {
        "key": pick["key"],
        "label": pick.get("label"),
        "phase": pick["phase"],
        "complete": bool(pick.get("complete")),
        "rows": [{k: r.get(k) for k in ("pos", "nation", "iso2", "name", "played", "diff", "points", "qualified")}
                 for r in pick.get("standings") or []],
    }


def _outlook(code: str, table: Optional[Dict[str, Any]], mine: List[Dict[str, Any]], scenario: Optional[str]) -> Optional[Dict[str, Any]]:
    """Sytuacja drużyny jako dane do grafiki (zamiast zdania): miejsce, punkty, mecze do
    rozegrania w tej fazie, strefy tabeli i werdykt. Werdykt bierze ten sam rachunek co
    zdanie `scenario` (event_rules.scenario_text) - tu tylko czytamy jego wynik."""
    if not table:
        return None
    me = next((r for r in table["rows"] if r["nation"] == code), None)
    if not me:
        return None
    phase = table["phase"]
    left = sum(1 for c in mine if (c.get("event") or {}).get("phase") == phase and c["status"] != "finished")
    if phase == "main":
        zones = [
            {"from": 1, "to": 2, "label": "Półfinał", "tone": "gold"},
            {"from": 3, "to": 3, "label": "Mecz o 5. miejsce", "tone": "silver"},
            {"from": 4, "to": len(table["rows"]), "label": "Koniec turnieju", "tone": "out"},
        ]
    else:
        zones = [
            {"from": 1, "to": 2, "label": "Runda główna", "tone": "gold"},
            {"from": 3, "to": len(table["rows"]), "label": "Koniec turnieju", "tone": "out"},
        ]
    text = (scenario or "").lower()
    if "zapewniony" in text or "awans" in text:
        verdict = "secured"
    elif "poza zasięgiem" in text or "koniec turnieju" in text:
        verdict = "out"
    else:
        verdict = "open"
    return {"phase": phase, "pos": me["pos"], "points": me["points"], "played": me.get("played"),
            "left": left, "max_points": (me["points"] or 0) + 2 * left, "zones": zones, "verdict": verdict,
            "complete": table["complete"]}


def digest(full: Dict[str, Any], ev: Dict[str, Any], now: datetime) -> Dict[str, Any]:
    cards: List[Dict[str, Any]] = full.get("matches") or []
    today = now.astimezone(R.WARSAW).date()

    def day_of(c: Dict[str, Any]) -> Optional[date]:
        dt = R.parse_client_dt(c.get("scheduled_at"))
        return dt.astimezone(R.WARSAW).date() if dt else None

    todays = _sort([c for c in cards if day_of(c) == today])
    # Na żywo na górze, potem kolejne godziny, zakończone na końcu.
    rank = {"live": 0, "scheduled": 1, "finished": 2}
    todays = sorted(todays, key=lambda c: (rank.get(c["status"], 1), c.get("scheduled_at") or ""))
    recent = sorted((c for c in cards if c["status"] == "finished" and day_of(c) != today),
                    key=lambda c: c.get("scheduled_at") or "", reverse=True)[:4]

    code = full.get("focus_team") or ev.get("focus_team")
    mine = [c for c in cards if code and code in (c.get("home_nation"), c.get("away_nation"))]
    focus_next = next((c for c in _sort(mine) if c["status"] != "finished"), None)
    focus_ko = [c for c in _sort(mine) if (c.get("event") or {}).get("phase") in KO_PHASES]
    focus = None
    if code:
        name = next((t.get("name") for t in full.get("teams") or [] if t.get("nation") == code), None)
        iso = next((t.get("iso2") for t in full.get("teams") or [] if t.get("nation") == code), None)
        focus = {
            "nation": code,
            "name": name,
            "iso2": iso,
            "next": slim(focus_next),
            "scenario": (full.get("focus") or {}).get("scenario"),
            "table": None if focus_ko else _focus_table(code, full.get("groups") or []),
            "outlook": None,
            "branches": (full.get("focus") or {}).get("branches"),
            "path": [slim(c) for c in focus_ko] if focus_ko else None,
        }
        focus["outlook"] = _outlook(code, focus["table"], mine, focus["scenario"])

    return {
        "slug": full["slug"],
        "name": full.get("name"),
        "short_name": full.get("short_name"),
        "accent": full.get("accent"),
        "accent2": full.get("accent2"),
        "starts_on": full.get("starts_on"),
        "ends_on": full.get("ends_on"),
        "stage": stage(ev, now),
        "status": full.get("status"),
        "home_city": full.get("home_city"),
        "matches_total": full.get("matches_total"),
        "matches_played": full.get("matches_played"),
        "live_count": full.get("live_count"),
        "today_count": len(todays),
        "headline": full.get("headline"),
        "podium": full.get("podium"),
        "final_match": slim(full.get("final_match")),
        "today": [slim(c) for c in todays],
        "recent": [slim(c) for c in recent],
        "next_match": slim(full.get("next_match")),
        "focus": focus,
        "url": page_url(full["slug"]),
        "source": {"name": (full.get("source") or {}).get("name"), "url": (full.get("source") or {}).get("url"),
                   "synced_at": (full.get("source") or {}).get("synced_at")},
        "generated_at": now.isoformat(),
    }


def all_matches(full: Dict[str, Any]) -> Dict[str, Any]:
    """Wszystkie mecze wydarzenia dla aplikacji: nadchodzące (od najbliższego) i zakończone (od ostatniego)."""
    cards = _sort(list(full.get("matches") or []))
    upcoming = [slim(c) for c in cards if c.get("status") != "finished"]
    finished = [slim(c) for c in reversed(cards) if c.get("status") == "finished"]
    return {"upcoming": upcoming, "finished": finished}
