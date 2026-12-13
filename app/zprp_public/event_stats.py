"""Wydarzenia portalu - składy meczów i statystyki całego turnieju (10.12.2026).

Czysta logika, bez bazy i sieci. Wejście: odpowiedź EHF `GetMatchDetailsStatistics`
(składy z liczbami każdej zawodniczki) i karty meczów z `event_rules`.

Liczymy tylko to, co EHF podaje w składach meczu: gole i rzuty zawodniczek,
obrony i rzuty na bramkarki, ostrzeżenia, kary 2 min i czerwone kartki.
Rzutów karnych na zawodniczkę EHF w składach nie podaje - są tylko dla drużyny
(`statistics`), więc w rankingach drużyn, nie zawodniczek.
"""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

from app.zprp_public import event_catalog as CAT

DETAILS_VERSION = 2  # szczegóły z wersją niższą są pobierane ponownie (doszły składy)

MIN_GK_SHOTS = 25  # ranking bramkarek: co najmniej tyle rzutów na bramkę
MIN_SHOTS_EFF = 15  # ranking skuteczności: co najmniej tyle rzutów
TOP = 25


def _g(obj: Any, *path: str) -> Any:
    for key in path:
        if not isinstance(obj, dict):
            return None
        obj = obj.get(key)
    return obj


def _n(v: Any) -> int:
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


_PLAYER_URL = re.compile(r"/player/([^/]+)/")


def _member(raw: Any, nation: Optional[str]) -> Optional[Dict[str, Any]]:
    if not isinstance(raw, dict):
        return None
    person = raw.get("person") if isinstance(raw.get("person"), dict) else {}
    first = str(person.get("firstName") or "").strip()
    last = str(person.get("lastName") or "").strip()
    if not (first or last):
        return None
    m = _PLAYER_URL.search(str(raw.get("url") or ""))
    pid = m.group(1) if m else f"{nation or ''}:{first}:{last}".lower()
    sc = raw.get("score") if isinstance(raw.get("score"), dict) else {}
    photo = _g(raw, "newPhoto", "w180") or _g(raw, "photos", "w180") or None
    return {
        "id": pid,
        "number": str(raw.get("shirtNumber") or "").strip() or None,
        "first_name": first,
        "last_name": last,
        "position": str(raw.get("playingPosition") or "").strip() or None,
        "goalkeeper": bool(raw.get("isGoalkeeper")) or str(raw.get("playingPosition") or "") == "Goalkeeper",
        "captain": bool(raw.get("isCaptain")),
        "played": str(raw.get("playingState") or "") == "P",
        "photo": photo,
        "born": (str(person.get("dateOfBirth") or "")[:10] or None) if not str(person.get("dateOfBirth") or "").startswith("0001") else None,
        "goals": _n(sc.get("goals")),
        "shots": _n(sc.get("shots")),
        "saves": _n(sc.get("goalkeeperSaves")),
        "gk_shots": _n(sc.get("goalkeeperRecievedShots")),
        "warnings": _n(sc.get("warningsCount")),
        "two_min": _n(sc.get("twoMinPenaltiesCount")),
        "red": _n(sc.get("redCardsCount")),
    }


def _official(raw: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(raw, dict):
        return None
    person = raw.get("person") if isinstance(raw.get("person"), dict) else {}
    name = " ".join(x for x in (str(person.get("firstName") or "").strip(), str(person.get("lastName") or "").strip()) if x)
    if not name:
        return None
    sc = raw.get("score") if isinstance(raw.get("score"), dict) else {}
    return {"name": name, "letter": str(raw.get("shirtNumber") or "").strip() or None,
            "warnings": _n(sc.get("warningsCount")), "two_min": _n(sc.get("twoMinPenaltiesCount")),
            "red": _n(sc.get("redCardsCount"))}


def trim_lineup(side: Any) -> Optional[Dict[str, Any]]:
    """Skład jednej drużyny z `details.homeTeam/guestTeam` (zawodniczki po numerach)."""
    if not isinstance(side, dict):
        return None
    nation = _g(side, "team", "nationAbbreviation")
    players = [p for p in (_member(x, nation) for x in side.get("players") or []) if p]
    officials = [o for o in (_official(x) for x in side.get("officials") or []) if o]
    if not players and not officials:
        return None

    def num(p: Dict[str, Any]) -> Tuple[int, str]:
        try:
            return (int(p["number"] or 999), p["last_name"])
        except ValueError:
            return (999, p["last_name"])

    players.sort(key=num)
    officials.sort(key=lambda o: o["letter"] or "Z")
    return {"nation": nation, "players": players, "officials": officials}


def player_totals(cards: List[Dict[str, Any]], details: Dict[str, Dict[str, Any]], nation: Optional[str]) -> Dict[str, Dict[str, Any]]:
    """Dorobek zawodniczek jednej drużyny w zakończonych meczach turnieju, po id EHF (skład w ProElu)."""
    out: Dict[str, Dict[str, Any]] = {}
    if not nation:
        return out
    for c in _finished(cards):
        for side in ("home", "away"):
            if c.get(f"{side}_nation") != nation:
                continue
            lu = ((details.get(_src(c["match_id"])) or {}).get("lineups") or {}).get(side) or {}
            for p in lu.get("players") or []:
                row = out.setdefault(p["id"], {"matches": 0, "goals": 0, "shots": 0, "saves": 0, "gk_shots": 0,
                                               "warnings": 0, "two_min": 0, "red": 0, "photo": None})
                if p["played"] or p["goals"] or p["shots"] or p["saves"] or p["gk_shots"]:
                    row["matches"] += 1
                for k in ("goals", "shots", "saves", "gk_shots", "warnings", "two_min", "red"):
                    row[k] += p[k]
                row["photo"] = row["photo"] or p["photo"]
    return out


# ---------------------------------------------------------------- statystyki turnieju

def _pct(a: int, b: int) -> Optional[int]:
    return round(100 * a / b) if b else None


def _player_row(p: Dict[str, Any], nation: str) -> Dict[str, Any]:
    name, iso2 = CAT.nation(nation)
    return {"id": p["id"], "first_name": p["first_name"], "last_name": p["last_name"], "number": p["number"],
            "position": p["position"], "photo": p["photo"], "nation": nation, "iso2": iso2, "team_name": name or nation,
            "goalkeeper": p["goalkeeper"], "matches": 0, "goals": 0, "shots": 0, "saves": 0, "gk_shots": 0,
            "warnings": 0, "two_min": 0, "red": 0, "best_match": None}


def _finished(cards: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [c for c in cards if c.get("status") == "finished" and c.get("score_home") is not None
            and c.get("score_away") is not None]


def _src(mid: str) -> str:
    return mid.rsplit("-", 1)[-1]


def _match_ref(c: Dict[str, Any]) -> Dict[str, Any]:
    return {"match_id": c["match_id"], "home": c["home_team_name"], "away": c["away_team_name"],
            "home_iso2": c.get("home_iso2"), "away_iso2": c.get("away_iso2"),
            "home_nation": c.get("home_nation"), "away_nation": c.get("away_nation"),
            "score_home": c["score_home"], "score_away": c["score_away"],
            "halftime_home": c.get("halftime_home"), "halftime_away": c.get("halftime_away"),
            "scheduled_at": c.get("scheduled_at"), "city": c.get("city"), "hall_name": c.get("hall_name"),
            "phase_label": c.get("round_name"), "spectators": c.get("spectators")}


_TEAM_KEYS = ("shots", "goals", "seven_m_shots", "seven_m_goals", "misses", "technical_faults", "suspensions",
              "warnings", "disqualifications")


def build_stats(ev: Dict[str, Any], cards: List[Dict[str, Any]], details: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    """Statystyki całego turnieju (`GET /events/{slug}/stats`)."""
    played = _finished(cards)
    players: Dict[str, Dict[str, Any]] = {}
    teams: Dict[str, Dict[str, Any]] = {}
    with_lineups = 0

    for c in played:
        det = details.get(_src(c["match_id"])) or {}
        lineups = det.get("lineups") or {}
        if lineups.get("home") or lineups.get("away"):
            with_lineups += 1
        for side, opp in (("home", "away"), ("away", "home")):
            nation = c.get(f"{side}_nation")
            if not nation:
                continue
            name, iso2 = CAT.nation(nation)
            t = teams.setdefault(nation, {"nation": nation, "iso2": iso2, "name": name or nation, "matches": 0,
                                          "wins": 0, "draws": 0, "losses": 0, "goals_for": 0, "goals_against": 0,
                                          **{k: 0 for k in _TEAM_KEYS}, "stats_matches": 0, "saves": 0, "gk_shots": 0})
            gf, ga = c[f"score_{side}"], c[f"score_{opp}"]
            t["matches"] += 1
            t["goals_for"] += gf
            t["goals_against"] += ga
            t["wins" if gf > ga else "losses" if gf < ga else "draws"] += 1
            st = ((det.get("stats") or {}).get(side)) or {}
            if st:
                t["stats_matches"] += 1
                for k in _TEAM_KEYS:
                    t[k] += _n(st.get(k))
            lu = lineups.get(side) or {}
            for p in lu.get("players") or []:
                row = players.get(p["id"])
                if row is None:
                    row = players[p["id"]] = _player_row(p, nation)
                if p["photo"] and not row["photo"]:
                    row["photo"] = p["photo"]
                if p["played"] or p["goals"] or p["shots"] or p["saves"] or p["gk_shots"]:
                    row["matches"] += 1
                for k in ("goals", "shots", "saves", "gk_shots", "warnings", "two_min", "red"):
                    row[k] += p[k]
                t["saves"] += p["saves"]
                t["gk_shots"] += p["gk_shots"]
                if p["goals"] and (row["best_match"] is None or p["goals"] > row["best_match"]["goals"]):
                    row["best_match"] = {"goals": p["goals"], "shots": p["shots"], "match_id": c["match_id"],
                                         "opponent": c[f"{opp}_team_name"], "opponent_iso2": c.get(f"{opp}_iso2")}

    for row in players.values():
        row["efficiency"] = _pct(row["goals"], row["shots"])
        row["save_pct"] = _pct(row["saves"], row["gk_shots"])
        row["goals_per_match"] = round(row["goals"] / row["matches"], 1) if row["matches"] else None
    for t in teams.values():
        m = t["matches"] or 1
        sm = t["stats_matches"] or 1
        t.update({
            "goal_diff": t["goals_for"] - t["goals_against"],
            "goals_per_match": round(t["goals_for"] / m, 1),
            "against_per_match": round(t["goals_against"] / m, 1),
            "shot_efficiency": _pct(t["goals"], t["shots"]),
            "seven_m_efficiency": _pct(t["seven_m_goals"], t["seven_m_shots"]),
            "save_pct": _pct(t["saves"], t["gk_shots"]),
            "faults_per_match": round(t["technical_faults"] / sm, 1) if t["stats_matches"] else None,
            "suspensions_per_match": round(t["suspensions"] / sm, 1) if t["stats_matches"] else None,
        })

    plist = list(players.values())
    field = [p for p in plist if not p["goalkeeper"] or p["goals"]]
    scorers = sorted((p for p in field if p["goals"]),
                     key=lambda p: (-p["goals"], -(p["efficiency"] or 0), p["last_name"]))[:TOP]
    efficient = sorted((p for p in field if p["shots"] >= MIN_SHOTS_EFF),
                       key=lambda p: (-(p["efficiency"] or 0), -p["goals"]))[:10]
    keepers = sorted((p for p in plist if p["goalkeeper"] and p["gk_shots"] >= MIN_GK_SHOTS),
                     key=lambda p: (-(p["save_pct"] or 0), -p["saves"]))[:15]
    saves = sorted((p for p in plist if p["goalkeeper"] and p["saves"]), key=lambda p: (-p["saves"], -(p["save_pct"] or 0)))[:10]
    penalties = sorted((p for p in plist if p["two_min"] or p["red"]),
                       key=lambda p: (-(p["two_min"] + 2 * p["red"]), -p["red"], p["last_name"]))[:10]

    team_list = sorted(teams.values(), key=lambda t: (-t["goals_per_match"], t["name"]))

    def leader(key: str, reverse: bool = True, need: str = "stats_matches") -> Optional[Dict[str, Any]]:
        pool = [t for t in team_list if t.get(key) is not None and t.get(need)]
        if not pool:
            return None
        best = (max if reverse else min)(pool, key=lambda t: t[key])
        return {"nation": best["nation"], "iso2": best["iso2"], "name": best["name"], "value": best[key]}

    leaders = {
        "attack": leader("goals_per_match", need="matches"),
        "defence": leader("against_per_match", reverse=False, need="matches"),
        "shot_efficiency": leader("shot_efficiency"),
        "seven_m": leader("seven_m_efficiency"),
        "goalkeeping": leader("save_pct"),
        "fair_play": leader("suspensions_per_match", reverse=False),
        "fewest_faults": leader("faults_per_match", reverse=False),
    }

    focus = ev.get("focus_team")
    focus_block = None
    if focus:
        mine = sorted((p for p in plist if p["nation"] == focus),
                      key=lambda p: (p["goalkeeper"], -p["goals"], -p["saves"], p["last_name"]))
        focus_block = {"nation": focus, "iso2": CAT.nation(focus)[1], "name": CAT.nation(focus)[0] or focus,
                       "team": teams.get(focus), "players": mine,
                       "ranks": {k: next((i + 1 for i, t in enumerate(
                           sorted(team_list, key=lambda t, k=k: -(t.get(k) or 0))) if t["nation"] == focus), None)
                                 for k in ("goals_per_match", "shot_efficiency", "save_pct")}}

    return {
        "slug": ev["slug"],
        "matches_played": len(played),
        "matches_with_lineups": with_lineups,
        "players": {"scorers": scorers, "efficient": efficient, "goalkeepers": keepers, "saves": saves,
                    "penalties": penalties},
        "teams": team_list,
        "leaders": leaders,
        "focus": focus_block,
        "records": build_records(ev, played),
        "thresholds": {"gk_shots": MIN_GK_SHOTS, "shots": MIN_SHOTS_EFF},
    }


def build_records(ev: Dict[str, Any], played: List[Dict[str, Any]]) -> Dict[str, Any]:
    if not played:
        return {"total_goals": 0, "avg_goals": None, "biggest_win": None, "most_goals": None, "fewest_goals": None,
                "comebacks": [], "draws": 0, "attendance": {"total": 0, "avg": None, "best": None, "venues": []}}
    total = [(c["score_home"] + c["score_away"], c) for c in played]
    diff = sorted(played, key=lambda c: (-abs(c["score_home"] - c["score_away"]), -(c["score_home"] + c["score_away"])))
    comebacks = []
    for c in played:
        hh, ha = c.get("halftime_home"), c.get("halftime_away")
        if hh is None or ha is None or hh == ha:
            continue
        led = "home" if hh > ha else "away"
        won = c.get("winner")
        if won in ("home", "away") and won != led:
            comebacks.append({**_match_ref(c), "deficit": abs(hh - ha)})
    comebacks.sort(key=lambda r: -r["deficit"])

    venues: Dict[str, Dict[str, Any]] = {}
    for c in played:
        if not c.get("spectators"):
            continue
        key = c.get("city") or "?"
        v = venues.setdefault(key, {"city": c.get("city"), "hall_name": c.get("hall_name"), "venue_key": c.get("venue_key"),
                                    "matches": 0, "total": 0, "best": 0})
        v["matches"] += 1
        v["total"] += c["spectators"]
        v["best"] = max(v["best"], c["spectators"])
    for v in venues.values():
        v["avg"] = round(v["total"] / v["matches"]) if v["matches"] else None
    seen = [c for c in played if c.get("spectators")]
    best = max(seen, key=lambda c: c["spectators"]) if seen else None
    att_total = sum(c["spectators"] for c in seen)
    return {
        "total_goals": sum(t for t, _ in total),
        "avg_goals": round(sum(t for t, _ in total) / len(total), 1),
        "biggest_win": _match_ref(diff[0]),
        "most_goals": _match_ref(max(total, key=lambda x: x[0])[1]),
        "fewest_goals": _match_ref(min(total, key=lambda x: x[0])[1]),
        "comebacks": comebacks[:5],
        "draws": sum(1 for c in played if c["score_home"] == c["score_away"]),
        "attendance": {"total": att_total, "avg": round(att_total / len(seen)) if seen else None,
                       "best": _match_ref(best) if best else None,
                       "venues": sorted(venues.values(), key=lambda v: -(v["avg"] or 0))},
    }


def match_leaders(lineups: Dict[str, Any]) -> Dict[str, Any]:
    """Najlepsza strzelczyni i bramkarka meczu po każdej stronie (do nagłówka meczu)."""
    out: Dict[str, Any] = {}
    for side in ("home", "away"):
        ps = (lineups.get(side) or {}).get("players") or []
        top = max((p for p in ps if p["goals"]), key=lambda p: (p["goals"], -p["shots"]), default=None)
        gk = max((p for p in ps if p["goalkeeper"] and p["gk_shots"]), key=lambda p: (p["saves"], -p["gk_shots"]), default=None)
        out[side] = {"scorer": top, "keeper": gk}
    return out
