"""Relacja akcja po akcji z tickera EHF (`ticker.ehf.eu/v3/TickerData`) - czyste reguły.

Ticker oddaje surowe akcje (kody EHF) z czasem, strefą rzutu, miejscem w bramce
i prędkością rzutu. Tu zamieniamy je na oś zdarzeń portalu i proste wyliczenia:
przebieg prowadzenia, mapy rzutów, serie goli, prędkości i dystans biegowy.

Kody EHF (sprawdzone na meczu 030, 09.12.2026): SHOT (wynik GOAL/SAVE/POST/MISS/BLC),
TO (strata; z `actionAdd=FB` to znacznik kontry przy rzucie), ST (przechwyt),
TE (błąd techniczny), TMS (2 min; równoległe TBP pomijamy), RFP/FRP (wywalczony /
sprokurowany rzut karny), TOUT (przerwa na żądanie), STARTP/ENDP (części meczu).
Wiersze bez `action` to dopiski do sąsiednich akcji - pomijamy je.
Nieznany kod nie psuje osi: jest pomijany.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

TICKER_WEB = "https://ticker.ehf.eu/v3/{id}"
TICKER_DATA = "https://ticker.ehf.eu/v3/TickerData"
ZONES = ("TL", "TC", "TR", "ML", "MC", "MR", "BL", "BC", "BR")
AREAS = ("LW", "RW", "LSD", "CSD", "RSD", "LLD", "CLD", "RLD", "BT", "PTY")
SHOT_RESULTS = {"GOAL": "goal", "SAVE": "save", "POST": "post", "MISS": "miss", "BLC": "block", "BLOCK": "block"}
SIMPLE = {"TO": "turnover", "ST": "steal", "TE": "tech_fault", "TMS": "two_min", "RFP": "seven_m_awarded", "TOUT": "timeout",
          "YC": "yellow", "WAR": "yellow", "RC": "red", "DIS": "red", "BC": "blue"}
MPS_TO_KMH = 3.6
# Wersja kształtu relacji: zapisana relacja w starszej wersji jest pobierana z EHF od nowa.
PARSE_VERSION = 2


def _int(v: Any) -> Optional[int]:
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


def _num(v: Any) -> Optional[float]:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def clock(when: Any) -> Tuple[int, str]:
    """„27:7” -> (1627, „27:07”)."""
    text = str(when or "0:0")
    m, _, s = text.partition(":")
    mi, se = _int(m) or 0, _int(s) or 0
    return mi * 60 + se, f"{mi}:{se:02d}"


COURT_PLAYERS = 7
SQUAD_MAX = 16
SUSPENSION_S = 120


def court_seconds(events: List[Dict[str, Any]]) -> Dict[str, int]:
    """Łączny czas zawodniczek drużyny na boisku: 7 x czas meczu minus 2 min za każdą karę wykluczenia."""
    played = max((e["sec"] for e in events if e.get("sec") is not None), default=0)
    played = min(played, 80 * 60)
    out = {}
    for s in ("home", "away"):
        pen = sum(1 for e in events if e.get("side") == s and e.get("type") in ("two_min", "red") and (e.get("player") or {}).get("number") is not None)
        out[s] = max(0, COURT_PLAYERS * played - pen * SUSPENSION_S)
    return out


def team_total_km(avg_m: Optional[float], avg_play_s: Optional[float], court_s: Optional[int]) -> Optional[float]:
    """Łączny dystans drużyny. EHF daje średnią dystansu i średni czas gry tych samych zawodniczek,
    więc ich iloraz to metry na sekundę na boisku; razy łączny czas na boisku daje sumę.
    Liczba grających nie przekroczy 16 (górna granica, gdy czas na boisku jest zawyżony)."""
    if not avg_m or not avg_play_s or not court_s:
        return None
    players = min(court_s / avg_play_s, SQUAD_MAX)
    return round(avg_m * players / 1000, 1)


def _person(given: Any, family: Any) -> str:
    return " ".join(x for x in (str(given or "").strip(), str(family or "").strip()) if x)


def _actor(a: Dict[str, Any]) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
    comp = (a.get("competitor") or [{}])[0] or {}
    code = comp.get("code")
    ath = ((comp.get("composition") or {}).get("athlete") or [{}])[0] or {}
    if not ath.get("description"):
        # Kara dla osoby towarzyszącej (np. żółta kartka trenera) - EHF podaje ją w `coaches`, z literą w `bib`.
        ath = (comp.get("coaches") or [{}])[0] or {}
    desc = ath.get("description") or {}
    name = _person(desc.get("givenName"), desc.get("familyName"))
    if not name:
        return code, None
    out: Dict[str, Any] = {"name": name, "number": _int(ath.get("bib"))}
    bib = str(ath.get("bib") or "").strip().upper()
    if out["number"] is None and len(bib) == 1 and bib.isalpha():
        out["letter"] = bib  # osoba towarzysząca (A-E) - potrzebna do porównania kar w trybie Scorekeeper
    return code, out


def _team_sides(data: Dict[str, Any]) -> Dict[str, str]:
    lu = data.get("lineup") or {}
    out: Dict[str, str] = {}
    for key, side in (("homeTeam", "home"), ("guestTeam", "away")):
        team = (lu.get(key) or {}).get("team") or {}
        for k in ("id", "ID"):
            if team.get(k):
                out[str(team[k])] = side
    acts = ((((data.get("events") or [{}])[0] or {}).get("actions")) or {})
    if acts.get("homeCompetitorId"):
        out.setdefault(str(acts["homeCompetitorId"]), "home")
    if acts.get("awayCompetitorId"):
        out.setdefault(str(acts["awayCompetitorId"]), "away")
    return out


def _empty_map() -> Dict[str, Any]:
    return {"zones": {z: {"goals": 0, "shots": 0} for z in ZONES}, "areas": {a: {"goals": 0, "shots": 0} for a in AREAS}}


def _state(data: Dict[str, Any], events: List[Dict[str, Any]]) -> str:
    raw = _int((data.get("matchstats") or {}).get("state"))
    if any(e["type"] == "match_end" for e in events) or raw == 2:
        return "finished"
    if events or raw == 1:
        return "live"
    return "scheduled"


def parse(data: Dict[str, Any], match_id: str, fetched_at: str) -> Dict[str, Any]:
    """Pełna relacja meczu w kształcie `EventTicker` (kontrakt klienta)."""
    data = data if isinstance(data, dict) else {}
    sides = _team_sides(data)
    ev0 = ((data.get("events") or [{}])[0]) or {}
    raw_actions = sorted(((ev0.get("actions") or {}).get("action") or []), key=lambda a: (_int(a.get("order")) or 0))

    fb_marks = set()
    for a in raw_actions:
        if a.get("action") == "TO" and a.get("actionAdd") == "FB":
            code, _ = _actor(a)
            fb_marks.add((sides.get(str(code)), str(a.get("when"))))

    events: List[Dict[str, Any]] = []
    for a in raw_actions:
        code_action = a.get("action")
        if not code_action:
            continue
        sec, t = clock(a.get("when"))
        comp_code, player = _actor(a)
        side = sides.get(str(comp_code)) if comp_code else None
        speed = _num(((a.get("motion") or {}).get("shot") or {}).get("speed"))
        base = {
            "id": str(a.get("id") or f"{a.get('order')}"), "order": _int(a.get("order")) or 0,
            "period": a.get("period"), "t": t, "sec": sec, "side": side, "player": player,
            # Godzina wpisu (UTC) - ProEl | Scorekeeper porównuje z nią zegar prowadzącego.
            "ts": a.get("timestamp"),
            "score": [_int(a.get("scoreH")) or 0, _int(a.get("scoreA")) or 0],
            "zone": a.get("actionAdd") if a.get("actionAdd") in ZONES else None,
            "area": a.get("loc") if a.get("loc") in AREAS else None,
            "seven_m": a.get("loc") == "PTY", "fast_break": (side, str(a.get("when"))) in fb_marks,
            "speed_kmh": round(speed * MPS_TO_KMH, 1) if speed else None,
        }
        if code_action == "SHOT":
            kind = SHOT_RESULTS.get(str(a.get("result") or "").upper())
            if not kind:
                continue
            events.append({**base, "type": kind})
        elif code_action == "TO" and a.get("actionAdd") == "FB":
            continue
        elif code_action in SIMPLE:
            events.append({**base, "type": SIMPLE[code_action], "zone": None, "area": None, "speed_kmh": None,
                           "player": None if code_action == "TOUT" else player})
        elif code_action == "STARTP":
            events.append({**base, "type": "period_start", "side": None, "player": None})
        elif code_action == "ENDP":
            kind = "match_end" if a.get("actionAdd") == "END" else "period_end"
            if events and events[-1]["type"] == "period_end" and events[-1]["sec"] == sec and kind == "match_end":
                events.pop()  # EHF wysyła koniec części i koniec meczu w tej samej sekundzie
            events.append({**base, "type": kind, "side": None, "player": None})

    shots = {"home": _empty_map(), "away": _empty_map()}
    lead: List[List[int]] = [[0, 0]]
    timeouts: Dict[str, List[str]] = {"home": [], "away": []}
    runs: List[Dict[str, Any]] = []
    run_side, run_n, run_from, run_to = None, 0, "", ""
    for e in events:
        if e["type"] in ("goal", "save", "post", "miss", "block") and e["side"]:
            m = shots[e["side"]]
            if e["zone"]:
                m["zones"][e["zone"]]["shots"] += 1
                m["zones"][e["zone"]]["goals"] += e["type"] == "goal"
            if e["area"]:
                m["areas"][e["area"]]["shots"] += 1
                m["areas"][e["area"]]["goals"] += e["type"] == "goal"
        if e["type"] == "goal" and e["side"]:
            lead.append([e["sec"], e["score"][0] - e["score"][1]])
            if e["side"] == run_side:
                run_n, run_to = run_n + 1, e["t"]
            else:
                if run_n >= 3:
                    runs.append({"side": run_side, "goals": run_n, "from": run_from, "to": run_to})
                run_side, run_n, run_from, run_to = e["side"], 1, e["t"], e["t"]
        if e["type"] == "timeout" and e["side"]:
            timeouts[e["side"]].append(e["t"])
    if run_n >= 3:
        runs.append({"side": run_side, "goals": run_n, "from": run_from, "to": run_to})

    phase = ev0.get("phaseScores") or []
    half = next((p for p in phase if _int(p.get("periodId")) == 72), None)
    cur = next((p for p in phase if _int(p.get("periodId")) == 0), None)
    last = events[-1] if events else None
    state = _state(data, events)
    score = None
    if cur is not None:
        score = {"home": _int(cur.get("scoreA")) or 0, "away": _int(cur.get("scoreB")) or 0}
    elif last:
        score = {"home": last["score"][0], "away": last["score"][1]}

    ms = data.get("motiondataStatistics") or {}
    team_stats, player_stats = ms.get("teamStats") or {}, ms.get("playerStats") or {}

    def team_side(row: Dict[str, Any]) -> Optional[str]:
        return sides.get(str(((row or {}).get("team") or {}).get("id")))

    def who(row: Dict[str, Any]) -> Dict[str, Any]:
        p = row.get("player") or {}
        return {"name": _person(p.get("firstName"), p.get("lastName")), "number": _int(p.get("shirtNr"))}

    speed_teams: Dict[str, Any] = {"home": None, "away": None}
    for row in team_stats.get("shotSpeeds") or []:
        s = team_side(row)
        if s and _num(row.get("max")):
            speed_teams[s] = {"max": round(_num(row["max"]) * MPS_TO_KMH, 1), "avg": round((_num(row.get("avg")) or 0) * MPS_TO_KMH, 1)}
    sprint_teams: Dict[str, Any] = {"home": None, "away": None}
    for row in team_stats.get("sprintSpeeds") or []:
        s = team_side(row)
        if s and _num(row.get("max")):
            sprint_teams[s] = {"max": round(_num(row["max"]) * MPS_TO_KMH, 1), "avg": round((_num(row.get("avg")) or 0) * MPS_TO_KMH, 1)}
    avg_play = {team_side(r): _num(r.get("avg")) for r in team_stats.get("playingTimes") or []}
    court = court_seconds(events)
    distance: Dict[str, Any] = {"home": None, "away": None}
    for row in team_stats.get("runningDistances") or []:
        s = team_side(row)
        if s and _num(row.get("avg")):
            distance[s] = {"avg_km": round(_num(row["avg"]) / 1000, 2), "max_km": round((_num(row.get("max")) or 0) / 1000, 2),
                           "total_km": team_total_km(_num(row["avg"]), avg_play.get(s), court.get(s))}
    def dist_m(r: Dict[str, Any]) -> Optional[float]:
        return round(_num(r.get("distance")), 1) if _num(r.get("distance")) else None

    fastest = [{"kmh": round(_num(r.get("speed")) * MPS_TO_KMH, 1), "t": clock(r.get("time"))[1], "side": team_side(r), "player": who(r), "dist_m": dist_m(r)}
               for r in (player_stats.get("fastestShots") or [])[:5] if _num(r.get("speed"))]
    sprints = [{"kmh": round(_num(r.get("speed")) * MPS_TO_KMH, 1), "t": clock(r.get("time"))[1], "side": team_side(r), "player": who(r), "dist_m": dist_m(r)}
               for r in (player_stats.get("fastestSprints") or [])[:5] if _num(r.get("speed"))]
    top_distance = [{"km": round(_num(r.get("runningDistance")) / 1000, 2), "side": team_side(r), "player": who(r),
                     "playing_min": round(_int(r.get("playingTime")) / 60) if _int(r.get("playingTime")) else None,
                     "ball_s": _int(r.get("ballPossessionTime"))}
                    for r in (player_stats.get("topRunningDistance") or [])[:5] if _num(r.get("runningDistance"))]

    return {
        "v": PARSE_VERSION,
        "match_id": match_id,
        "live": state == "live",
        "state": state,
        "clock": {"period": last["period"] if last else None, "t": last["t"] if last else None,
                  "running": bool(cur and str(cur.get("clockState") or "").upper() == "RUNNING")},
        "score": score,
        "halftime": {"home": _int(half.get("scoreA")) or 0, "away": _int(half.get("scoreB")) or 0} if half else None,
        "events": events,
        "lead": lead if len(lead) > 1 else [],
        "shots": shots,
        "speed": {"fastest": fastest, "sprints": sprints, "teams": speed_teams,
                  "sprint_teams": sprint_teams if (sprint_teams["home"] or sprint_teams["away"]) else None},
        "distance": distance if (distance["home"] or distance["away"]) else None,
        "top_distance": top_distance,
        "timeouts": timeouts,
        "runs": runs,
        "updated_at": next((a.get("timestamp") for a in reversed(raw_actions) if a.get("timestamp")), None),
        "fetched_at": fetched_at,
        "source_url": TICKER_WEB.format(id=match_id),
    }


def empty(match_id: str, fetched_at: Optional[str] = None) -> Dict[str, Any]:
    """Relacja meczu, który się nie zaczął (albo ticker milczy)."""
    return parse({}, match_id, fetched_at or "")
