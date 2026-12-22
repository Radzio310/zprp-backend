"""Wydarzenia portalu (EHF EURO i kolejne) - czysta logika, bez bazy i sieci.

Wejście: przycięte dane źródła (`trim_match`, `trim_details`), katalog
(`event_catalog`) i korekty admina. Wyjście: karty meczów w kształcie
`MatchCard` portalu + pola wydarzenia, tabele grup, drabinka, obsady,
Droga Polek i kalendarz ICS. Kontrakt: dokument `Wydarzenia - v1`.

Tabele liczone są tu, nie pobierane: EHF nie wystawia ich jako danych.
Kolejność wg regulaminu EHF: punkty; przy równej liczbie punktów mecze
bezpośrednie (punkty, różnica, bramki zdobyte), potem różnica bramek
i bramki zdobyte we wszystkich meczach grupy. Runda główna przenosi wyniki
z rundy wstępnej między drużynami, które razem do niej awansowały.
"""
from __future__ import annotations

import json
import re
from datetime import date, datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple
from zoneinfo import ZoneInfo

from app.zprp_public import event_catalog as CAT, event_stats as ES
from app.zprp_public.event_report import VERSION as REPORT_VERSION

WARSAW = ZoneInfo("Europe/Warsaw")
ID_PREFIX = "ev-"
MATCH_LENGTH = timedelta(minutes=150)  # po tylu minutach mecz z wynikiem uznajemy za zakończony

PHASES = {
    "preliminary round": ("preliminary", "Runda wstępna"),
    "main round": ("main", "Runda główna"),
    "semi-finals": ("semi", "Półfinał"),
    "placement match 5/6": ("placement", "Mecz o 5. miejsce"),
    "placement match 3/4": ("placement", "Mecz o 3. miejsce"),
    "final": ("final", "Finał"),
}
OVERRIDE_FIELDS = {
    "score_home": "int", "score_away": "int", "halftime_home": "int", "halftime_away": "int",
    "scheduled_at": "datetime", "hall": "str", "referees": "list", "note": "str", "hidden": "bool",
    "status": "status",
}
STATUSES = ("scheduled", "live", "finished")


# ---------------------------------------------------------------- identyfikatory

def match_id(slug: str, source_id: Any) -> str:
    return f"{ID_PREFIX}{slug}-{source_id}"


def parse_match_id(value: Any) -> Optional[Tuple[str, str]]:
    """`ev-euro2026k-202612010101030` -> ("euro2026k", "202612010101030")."""
    m = re.match(r"^ev-([a-z0-9]+)-([A-Za-z0-9_]+)$", str(value or "").strip())
    return (m.group(1), m.group(2)) if m else None


def is_event_id(value: Any) -> bool:
    return parse_match_id(value) is not None


# ---------------------------------------------------------------- przycinanie źródła

def _g(obj: Any, *path: str) -> Any:
    for key in path:
        if not isinstance(obj, dict):
            return None
        obj = obj.get(key)
    return obj


def _int(v: Any) -> Optional[int]:
    try:
        return int(v) if v is not None and str(v).strip() != "" else None
    except (TypeError, ValueError):
        return None


def _trim_side(side: Any) -> Dict[str, Any]:
    return {
        "name": _g(side, "team", "name") or _g(side, "team", "fullName"),
        "nation": _g(side, "team", "nationAbbreviation"),
        "goals": _int(_g(side, "score", "goals")),
        "half": _int(_g(side, "score", "goalsHalfTime")),
    }


def trim_match(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Pola meczu z `GetStandingMatches`, których używamy (mniejszy zapis w bazie)."""
    return {
        "id": str(raw.get("matchID") or ""),
        "round_id": _g(raw, "comp", "round", "id"),
        "phase": _g(raw, "comp", "phase", "name"),
        "group": _g(raw, "comp", "group", "name"),
        "utc": _g(raw, "venue", "date", "utc"),
        "has_time": bool(_g(raw, "venue", "date", "hasTime")),
        "city": _g(raw, "venue", "place", "cityName"),
        "hall": _g(raw, "venue", "place", "hallName"),
        "spectators": _int(_g(raw, "venue", "place", "spectatorsCount")),
        "finished": bool(raw.get("isFinished")),
        "live": bool(raw.get("isLive")),
        "url": raw.get("url"),
        "home": _trim_side(raw.get("homeTeam")),
        "away": _trim_side(raw.get("guestTeam")),
    }


def _person(p: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(p, dict):
        return None
    name = " ".join(x for x in (str(p.get("firstName") or "").strip(), str(p.get("lastName") or "").strip()) if x)
    if not name:
        return None
    code = str(p.get("nationAbbreviation") or "").strip().upper() or None
    return {"name": name, "nation": code, "iso2": CAT.nation(code)[1]}


_STAT_KEYS = {
    "totalShots": "shots", "totalGoals": "goals", "shotEfficiency": "shot_efficiency",
    "attackEfficiency": "attack_efficiency", "shots7meters": "seven_m_shots", "goals7meters": "seven_m_goals",
    "totalMisses": "misses", "technicalFaults": "technical_faults", "suspensions2minutes": "suspensions",
    "warnings": "warnings", "disqualifications": "disqualifications",
}


def _stats(side: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(side, dict):
        return None
    out = {dst: side.get(src) for src, dst in _STAT_KEYS.items() if side.get(src) is not None}
    return out or None


def trim_details(raw: Dict[str, Any], fetched_at: Optional[str] = None) -> Dict[str, Any]:
    """Szczegóły meczu (`GetMatchDetailsStatistics`): obsada, delegaci, statystyki, odnośniki."""
    md = raw.get("matchDetails") if isinstance(raw, dict) else None
    md = md if isinstance(md, dict) else {}
    det = md.get("details") if isinstance(md.get("details"), dict) else {}
    st = md.get("statistics") if isinstance(md.get("statistics"), dict) else {}
    played = bool(st.get("isLive") or st.get("isAfterMatch") or det.get("isFinished"))
    # Przed meczem EHF oddaje same zera - to nie są statystyki (brak danych = null, nie 0).
    home, away = (_stats(st.get("homeStatistics")), _stats(st.get("guestStatistics"))) if played else (None, None)
    lu_home, lu_away = ES.trim_lineup(det.get("homeTeam")), ES.trim_lineup(det.get("guestTeam"))
    return {
        "version": ES.DETAILS_VERSION,
        "lineups": {"home": lu_home, "away": lu_away} if (lu_home or lu_away) else None,
        "spectators": _int(_g(det, "venue", "place", "spectatorsCount")),
        "home": _trim_side(det.get("homeTeam")),
        "away": _trim_side(det.get("guestTeam")),
        "referees": [x for x in (_person(p) for p in md.get("referees") or []) if x],
        "delegates": [x for x in (_person(p) for p in md.get("delegates") or []) if x],
        "stats": {"home": home, "away": away} if (home or away) else None,
        "is_live": bool(st.get("isLive")),
        "after_match": bool(st.get("isAfterMatch")),
        "finished": bool(det.get("isFinished")),
        "report_pdf": det.get("matchReportUrl") or None,
        "statistics_pdf": det.get("statisticsUrl") or None,
        "play_by_play": det.get("playByPlayUrl") or None,
        "fetched_at": fetched_at,
    }


def tournament_matches(payload: Dict[str, Any], round_id: str) -> List[Dict[str, Any]]:
    """Mecze turnieju finałowego z odpowiedzi `GetStandingMatches` (bez eliminacji)."""
    out = []
    for raw in (payload or {}).get("matches") or []:
        if _g(raw, "comp", "round", "id") == round_id and raw.get("matchID"):
            out.append(trim_match(raw))
    return sorted(out, key=lambda m: m["id"])


# ---------------------------------------------------------------- czas

def _parse_dt(value: Any) -> Optional[datetime]:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    text = str(value or "").strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=WARSAW)


def parse_client_dt(value: Any) -> Optional[datetime]:
    """Data z zapytania (ISO, z offsetem albo bez - wtedy czas warszawski)."""
    return _parse_dt(value)


def kickoff(m: Dict[str, Any]) -> Optional[datetime]:
    """Początek meczu (aware, Warszawa). Bez godziny: północ dnia (portal: 00:00 = do ustalenia)."""
    dt = _parse_dt(m.get("utc"))
    if dt is None:
        return None
    local = dt.astimezone(WARSAW)
    if not m.get("has_time"):
        # EHF podaje datę bez godziny jako 00:00 UTC (= 01:00 CET) - liczy się sama data.
        return datetime.combine(dt.date(), datetime.min.time(), tzinfo=WARSAW)
    return local


# ---------------------------------------------------------------- nazwy i fazy

def phase_of(m: Dict[str, Any]) -> Tuple[str, str]:
    return PHASES.get(str(m.get("phase") or "").strip().lower(), ("other", str(m.get("phase") or "")))


def placeholder_pl(raw: Any) -> str:
    """Miejsce w drabince po polsku: `W.M61`, `L.M61`, `MR 1. I`, `1A`, `A1`..."""
    text = str(raw or "").strip()
    m = re.match(r"^([WL])\.?\s*M\s*(\d+)$", text, re.I)
    if m:
        return f"{'Zwycięzca' if m.group(1).upper() == 'W' else 'Przegrany'} meczu {int(m.group(2))}"
    m = re.match(r"^(?:MR|PR)?\s*(\d)\.?\s*(?:Gr\.?|Group)?\s*([A-F]|I{1,2})$", text, re.I)
    if m:
        return f"{m.group(1)}. miejsce gr. {m.group(2).upper()}"
    m = re.match(r"^([A-F])\s*(\d)$", text, re.I)
    if m:
        return f"{m.group(2)}. miejsce gr. {m.group(1).upper()}"
    return text or "Do ustalenia"


def team_view(side: Dict[str, Any]) -> Dict[str, Any]:
    code = str(side.get("nation") or "").strip().upper() or None
    name_pl, iso2 = CAT.nation(code)
    if code and name_pl:
        return {"nation": code, "iso2": iso2, "name": name_pl}
    if code:
        return {"nation": code, "iso2": None, "name": side.get("name") or code}
    return {"nation": None, "iso2": None, "name": placeholder_pl(side.get("name"))}


# ---------------------------------------------------------------- korekty

def validate_override(fields: Dict[str, Any]) -> Dict[str, Any]:
    """Normalizuje korektę admina albo rzuca `ValueError` z polskim komunikatem."""
    if not isinstance(fields, dict):
        raise ValueError("Korekta musi być obiektem")
    out: Dict[str, Any] = {}
    for key, value in fields.items():
        kind = OVERRIDE_FIELDS.get(key)
        if kind is None:
            raise ValueError(f"Pola {key} nie można korygować")
        if value is None or (isinstance(value, str) and not value.strip()):
            continue
        if kind == "int":
            n = _int(value)
            if n is None or n < 0 or n > 200:
                raise ValueError(f"{key}: podaj liczbę 0-200")
            out[key] = n
        elif kind == "datetime":
            dt = _parse_dt(value)
            if dt is None:
                raise ValueError("scheduled_at: podaj datę ISO, np. 2026-12-18T17:45:00+01:00")
            out[key] = dt.astimezone(WARSAW).isoformat()
        elif kind == "str":
            text = str(value).strip()
            if len(text) > 300:
                raise ValueError(f"{key}: za długi tekst")
            out[key] = text
        elif kind == "bool":
            out[key] = bool(value)
        elif kind == "status":
            if value not in STATUSES:
                raise ValueError("status: scheduled, live albo finished")
            out[key] = value
        elif kind == "list":
            if not isinstance(value, list) or len(value) > 6:
                raise ValueError("referees: lista do 6 osób")
            people = []
            for p in value:
                if isinstance(p, str) and p.strip():
                    people.append({"name": p.strip()[:120], "nation": None, "iso2": None})
                elif isinstance(p, dict) and str(p.get("name") or "").strip():
                    code = str(p.get("nation") or "").strip().upper() or None
                    people.append({"name": str(p["name"]).strip()[:120], "nation": code, "iso2": CAT.nation(code)[1]})
            out[key] = people
    return out


# ---------------------------------------------------------------- karty meczów

def status_of(m: Dict[str, Any], det: Optional[Dict[str, Any]], now: datetime, ov: Dict[str, Any]) -> str:
    if ov.get("status") in STATUSES:
        return ov["status"]
    if m.get("finished") or (det or {}).get("finished") or (det or {}).get("after_match"):
        return "finished"
    if (det or {}).get("is_live") or m.get("live"):
        return "live"
    has_score = m["home"].get("goals") is not None or ((det or {}).get("home") or {}).get("goals") is not None
    if has_score or ov.get("score_home") is not None:
        ko = kickoff(m)
        return "finished" if ko is None or now - ko > MATCH_LENGTH else "live"
    return "scheduled"


def _score(m: Dict[str, Any], det: Optional[Dict[str, Any]], side: str, key: str) -> Optional[int]:
    from_det = ((det or {}).get(side) or {}).get(key)
    return from_det if from_det is not None else m[side].get(key)


def number_info(m: Dict[str, Any], rep: Optional[Dict[str, Any]]) -> Tuple[Optional[int], Optional[str], bool]:
    """Numer meczu: z nagłówka protokołu (potwierdzony); bez protokołu - końcówka ID EHF jako niepotwierdzony."""
    if rep and rep.get("number"):
        return _int(rep["number"]), str(rep["number"]), bool(rep.get("confirmed"))
    tail = re.sub(r"\D", "", str(m.get("id") or ""))[-3:]
    return (_int(tail), tail, False) if tail else (None, None, False)


def build_card(ev: Dict[str, Any], m: Dict[str, Any], det: Optional[Dict[str, Any]], ov: Optional[Dict[str, Any]], now: datetime,
               rep: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    ov = ov or {}
    phase, phase_label = phase_of(m)
    group = m.get("group") or None
    home, away = team_view(m["home"]), team_view(m["away"])
    status = status_of(m, det, now, ov)
    sh = ov.get("score_home", _score(m, det, "home", "goals"))
    sa = ov.get("score_away", _score(m, det, "away", "goals"))
    hh = ov.get("halftime_home", _score(m, det, "home", "half"))
    ha = ov.get("halftime_away", _score(m, det, "away", "half"))
    if status == "scheduled":
        sh = sa = hh = ha = None
    elif sh is None or sa is None:
        hh = ha = None
    elif status == "live" and hh == 0 and ha == 0:
        # EHF w pierwszej połowie podaje „do przerwy 0:0” - to brak wyniku, nie wynik.
        hh = ha = None
    ko = _parse_dt(ov["scheduled_at"]) if ov.get("scheduled_at") else kickoff(m)
    time_tbd = not m.get("has_time") and not ov.get("scheduled_at")
    venue_key = ev.get("city_venue", {}).get(str(m.get("city") or ""))
    venue = next((v for v in ev.get("venues", []) if v["key"] == venue_key), None)
    winner = None
    if status == "finished" and sh is not None and sa is not None:
        winner = "home" if sh > sa else "away" if sa > sh else "draw"
    if phase in ("preliminary", "main") and group:
        comp_name = f"{ev['short_name']} · Gr. {group}" if phase == "preliminary" else f"{ev['short_name']} · Runda główna, gr. {group}"
    else:
        comp_name = f"{ev['short_name']} · {phase_label}"
    referees = ov.get("referees") if ov.get("referees") else (det or {}).get("referees") or []
    number, number_label, number_confirmed = number_info(m, rep)
    return {
        "match_id": match_id(ev["slug"], m["id"]),
        "competition_id": f"ev-{ev['slug']}",
        "competition_name": comp_name,
        "round_name": phase_label,
        "home_team_name": home["name"], "away_team_name": away["name"],
        "home_iso2": home["iso2"], "away_iso2": away["iso2"],
        "home_nation": home["nation"], "away_nation": away["nation"],
        "home_logo_url": None, "away_logo_url": None,
        "scheduled_at": ko.isoformat() if ko else None,
        "time_tbd": time_tbd,
        "status": status,
        "score_home": sh, "score_away": sa,
        "halftime_home": hh, "halftime_away": ha,
        "winner": winner,
        "hall_name": ov.get("hall") or (venue["hall"] if venue else m.get("hall")),
        "city": venue["city"] if venue else m.get("city"),
        # Standardowe pola MatchCard portalu (te same wartości pod nazwami ZPRP).
        "venue_name": ov.get("hall") or (venue["hall"] if venue else m.get("hall")),
        "venue_city": venue["city"] if venue else m.get("city"),
        "match_code": None,
        "kickoff_time_known": not time_tbd,
        "home_team_id": None, "away_team_id": None,
        "venue_key": venue_key,
        "match_number": number,
        "number_label": number_label,
        "number_confirmed": number_confirmed,
        "ehf_id": str(m["id"]),
        "spectators": m.get("spectators") or (det or {}).get("spectators"),
        "referees": [p["name"] for p in referees],
        "note": ov.get("note"),
        "official_url": f"{ev['source']['base']}{m['url']}" if m.get("url") else None,
        "event": {
            "slug": ev["slug"], "short_name": ev["short_name"], "accent": ev["accent"], "accent2": ev["accent2"],
            "phase": phase, "phase_label": phase_label, "group": group,
        },
    }


def _sort_key(card: Dict[str, Any]) -> Tuple[str, int]:
    return (card.get("scheduled_at") or "9999", card.get("match_number") or 0)


def build_cards(ev: Dict[str, Any], matches: List[Dict[str, Any]], details: Dict[str, Dict[str, Any]],
                overrides: Dict[str, Dict[str, Any]], now: datetime,
                reports: Optional[Dict[str, Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
    cards = []
    reports = reports or {}
    for m in matches:
        ov = overrides.get(match_id(ev["slug"], m["id"])) or {}
        if ov.get("hidden"):
            continue
        cards.append(build_card(ev, m, details.get(m["id"]), ov, now, reports.get(m["id"])))
    return sorted(cards, key=_sort_key)


# ---------------------------------------------------------------- tabele

def _row(code: str) -> Dict[str, Any]:
    name, iso2 = CAT.nation(code)
    return {"nation": code, "iso2": iso2, "name": name or code, "played": 0, "won": 0, "drawn": 0, "lost": 0,
            "goals_for": 0, "goals_against": 0, "diff": 0, "points": 0, "form": []}


def _apply(rows: Dict[str, Dict[str, Any]], c: Dict[str, Any]) -> None:
    h, a, sh, sa = c["home_nation"], c["away_nation"], c["score_home"], c["score_away"]
    for code, gf, ga in ((h, sh, sa), (a, sa, sh)):
        r = rows[code]
        r["played"] += 1
        r["goals_for"] += gf
        r["goals_against"] += ga
        r["diff"] = r["goals_for"] - r["goals_against"]
        if gf > ga:
            r["won"] += 1
            r["points"] += 2
            r["form"].append("W")
        elif gf == ga:
            r["drawn"] += 1
            r["points"] += 1
            r["form"].append("D")
        else:
            r["lost"] += 1
            r["form"].append("L")


def _counted(cards: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [c for c in cards if c["status"] == "finished" and c["score_home"] is not None and c["score_away"] is not None
            and c["home_nation"] and c["away_nation"]]


def _mini(codes: List[str], played: List[Dict[str, Any]]) -> Dict[str, Tuple[int, int, int]]:
    """(punkty, różnica, bramki) w meczach wyłącznie między `codes`."""
    s = set(codes)
    out = {c: [0, 0, 0] for c in codes}
    for m in played:
        h, a = m["home_nation"], m["away_nation"]
        if h in s and a in s:
            sh, sa = m["score_home"], m["score_away"]
            out[h][0] += 2 if sh > sa else 1 if sh == sa else 0
            out[a][0] += 2 if sa > sh else 1 if sh == sa else 0
            out[h][1] += sh - sa
            out[a][1] += sa - sh
            out[h][2] += sh
            out[a][2] += sa
    return {k: tuple(v) for k, v in out.items()}


def _order_tied(codes: List[str], rows: Dict[str, Dict[str, Any]], played: List[Dict[str, Any]]) -> List[str]:
    if len(codes) <= 1:
        return list(codes)
    mini = _mini(codes, played)
    buckets: Dict[Tuple[int, int, int], List[str]] = {}
    for c in codes:
        buckets.setdefault(mini[c], []).append(c)
    out: List[str] = []
    for key in sorted(buckets, reverse=True):
        sub = buckets[key]
        if len(sub) > 1 and len(sub) < len(codes):
            out.extend(_order_tied(sub, rows, played))  # mecze bezpośrednie od nowa w mniejszym gronie
        else:
            out.extend(sorted(sub, key=lambda c: (-rows[c]["diff"], -rows[c]["goals_for"], rows[c]["name"])))
    return out


def standings(codes: Iterable[str], played: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Tabela z rozegranych meczów (każdy mecz między drużynami z `codes`)."""
    rows = {c: _row(c) for c in codes}
    games = [m for m in played if m["home_nation"] in rows and m["away_nation"] in rows]
    for m in sorted(games, key=_sort_key):
        _apply(rows, m)
    by_points: Dict[int, List[str]] = {}
    for c, r in rows.items():
        by_points.setdefault(r["points"], []).append(c)
    order: List[str] = []
    for pts in sorted(by_points, reverse=True):
        order.extend(_order_tied(sorted(by_points[pts]), rows, games))
    table = []
    for i, c in enumerate(order, 1):
        r = dict(rows[c])
        r["pos"] = i
        r["form"] = r["form"][-5:]
        table.append(r)
    return table


def _nations_in(cards: Iterable[Dict[str, Any]]) -> List[str]:
    seen: List[str] = []
    for c in cards:
        for code in (c["home_nation"], c["away_nation"]):
            if code and code not in seen:
                seen.append(code)
    return seen


def build_groups(ev: Dict[str, Any], cards: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    played = _counted(cards)
    venue_of_group = {g: v["key"] for v in ev.get("venues", []) for g in v.get("groups", [])}
    semi_teams = set(_nations_in(c for c in cards if c["event"]["phase"] == "semi"))
    fifth_teams = set(_nations_in(c for c in cards if c["event"]["phase"] == "placement" and c["round_name"] == "Mecz o 5. miejsce"))
    groups = []
    for phase in ("preliminary", "main"):
        keys = sorted({c["event"]["group"] for c in cards if c["event"]["phase"] == phase and c["event"]["group"]})
        for key in keys:
            gcards = [c for c in cards if c["event"]["phase"] == phase and c["event"]["group"] == key]
            codes = _nations_in(gcards)
            if phase == "preliminary":
                pool = [m for m in played if m["event"]["phase"] == "preliminary" and m["event"]["group"] == key]
            else:
                s = set(codes)
                carried = [m for m in played if m["event"]["phase"] == "preliminary" and m["home_nation"] in s and m["away_nation"] in s]
                pool = carried + [m for m in played if m["event"]["phase"] == "main" and m["event"]["group"] == key]
            table = standings(codes, pool)
            complete = all(c["status"] == "finished" for c in gcards) and bool(gcards)
            for r in table:
                r["qualified"] = None
                if phase == "preliminary":
                    main_teams = set(_nations_in(c for c in cards if c["event"]["phase"] == "main"))
                    if r["nation"] in main_teams:
                        r["qualified"] = "main"
                    elif complete:
                        r["qualified"] = "out"
                else:
                    if r["nation"] in semi_teams:
                        r["qualified"] = "semi"
                    elif r["nation"] in fifth_teams:
                        r["qualified"] = "placement"
                    elif complete:
                        r["qualified"] = "out"
            groups.append({
                "key": key, "phase": phase,
                "label": f"Grupa {key}" if phase == "preliminary" else f"Runda główna, grupa {key}",
                "venue_key": venue_of_group.get(key),
                "complete": complete,
                "standings": table,
                "match_ids": [c["match_id"] for c in gcards],
            })
    return groups


# ---------------------------------------------------------------- drabinka, drużyny, Droga Polek

def build_bracket(cards: List[Dict[str, Any]]) -> Dict[str, Any]:
    def ids(pred):
        return [c["match_id"] for c in sorted(cards, key=lambda c: c["match_number"] or 0) if pred(c)]
    semis = ids(lambda c: c["event"]["phase"] == "semi")
    final = ids(lambda c: c["event"]["phase"] == "final")
    bronze = ids(lambda c: c["round_name"] == "Mecz o 3. miejsce")
    fifth = ids(lambda c: c["round_name"] == "Mecz o 5. miejsce")
    return {"semis": semis, "final": final[0] if final else None, "bronze": bronze[0] if bronze else None,
            "fifth": fifth[0] if fifth else None}


def _final_ranks(cards: List[Dict[str, Any]]) -> Dict[str, int]:
    ranks: Dict[str, int] = {}
    for c in cards:
        if c["status"] != "finished" or not c["winner"] or c["winner"] == "draw":
            continue
        w, l = (c["home_nation"], c["away_nation"]) if c["winner"] == "home" else (c["away_nation"], c["home_nation"])
        if c["event"]["phase"] == "final":
            ranks.update({w: 1, l: 2})
        elif c["round_name"] == "Mecz o 3. miejsce":
            ranks.update({w: 3, l: 4})
        elif c["round_name"] == "Mecz o 5. miejsce":
            ranks.update({w: 5, l: 6})
    return {k: v for k, v in ranks.items() if k}


def podium(cards: List[Dict[str, Any]]) -> Optional[List[Dict[str, Any]]]:
    """Podium po rozegranym finale (1-3); brak finału albo meczu o 3. miejsce = None."""
    ranks = _final_ranks(cards)
    if not any(r == 1 for r in ranks.values()):
        return None
    meta: Dict[str, Dict[str, Any]] = {}
    for c in cards:
        for side in ("home", "away"):
            code = c.get(f"{side}_nation")
            if code and code not in meta:
                meta[code] = {"nation": code, "iso2": c.get(f"{side}_iso2"), "name": c.get(f"{side}_team_name")}
    out = [{"rank": r, **meta[code]} for code, r in sorted(ranks.items(), key=lambda kv: kv[1]) if r <= 3 and code in meta]
    return out or None


def final_match(cards: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    return next((c for c in cards if c["event"]["phase"] == "final" and c["status"] == "finished"), None)


def build_teams(cards: List[Dict[str, Any]], groups: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    ranks = _final_ranks(cards)
    teams: Dict[str, Dict[str, Any]] = {}
    for g in groups:
        for r in g["standings"]:
            t = teams.setdefault(r["nation"], {"nation": r["nation"], "iso2": r["iso2"], "name": r["name"], "group": None,
                                               "main_group": None, "final_rank": None, "eliminated": False})
            if g["phase"] == "preliminary":
                t["group"] = g["key"]
                if r["qualified"] == "out":
                    t["eliminated"] = True
            else:
                t["main_group"] = g["key"]
                if r["qualified"] == "out":
                    t["eliminated"] = True
    for code, rank in ranks.items():
        if code in teams:
            teams[code]["final_rank"] = rank
    return sorted(teams.values(), key=lambda t: (t["group"] or "Z", t["name"]))


def focus_path(ev: Dict[str, Any], cards: List[Dict[str, Any]], groups: List[Dict[str, Any]]) -> Dict[str, Any]:
    code = ev.get("focus_team")
    path = [c["match_id"] for c in cards if code and code in (c["home_nation"], c["away_nation"])]
    return {"nation": code, "path": path, "scenario": scenario_text(code, cards, groups) if code else None,
            "branches": branches(code, cards, groups)}


# Nazwy krajów tylko w liczbie mnogiej: „Niemcy grają”, ale „Polska gra”.
_PLURAL_NAMES = {"niemcy", "węgry", "czechy", "włochy", "wyspy owcze", "stany zjednoczone"}


def _verb(name: str, singular: str, plural: str) -> str:
    return plural if name.strip().lower() in _PLURAL_NAMES else singular


def scenario_text(code: str, cards: List[Dict[str, Any]], groups: List[Dict[str, Any]]) -> Optional[str]:
    """Krótki, uczciwy opis położenia drużyny (bez prognoz, tylko liczby z tabel)."""
    name = CAT.nation(code)[0] or code
    final_rank = _final_ranks(cards).get(code)
    if final_rank:
        return f"{name} {_verb(name, 'kończy', 'kończą')} turniej na {final_rank}. miejscu."
    ko = [c for c in cards if c["event"]["phase"] in ("semi", "final", "placement") and code in (c["home_nation"], c["away_nation"])]
    if ko:
        nxt = next((c for c in ko if c["status"] != "finished"), None)
        if nxt:
            return f"{name} {_verb(name, 'gra', 'grają')} dalej: {nxt['round_name'].lower()}."
    main = next((g for g in groups if g["phase"] == "main" and any(r["nation"] == code for r in g["standings"])), None)
    if main:
        table = main["standings"]
        me = next(r for r in table if r["nation"] == code)
        left = sum(1 for c in cards if c["event"]["phase"] == "main" and c["event"]["group"] == main["key"]
                   and code in (c["home_nation"], c["away_nation"]) and c["status"] != "finished")
        head = f"{name}: {me['pos']}. miejsce w grupie {main['key']} rundy głównej, {me['points']} pkt"
        if main["complete"]:
            tail = {1: "awans do półfinału.", 2: "awans do półfinału.", 3: "mecz o 5. miejsce."}.get(me["pos"], "koniec turnieju.")
            return f"{head} - {tail}"
        max_pts = me["points"] + 2 * left
        rivals = []
        for r in table:
            if r["nation"] == code:
                continue
            r_left = sum(1 for c in cards if c["event"]["phase"] == "main" and c["event"]["group"] == main["key"]
                         and r["nation"] in (c["home_nation"], c["away_nation"]) and c["status"] != "finished")
            rivals.append((r["points"], r["points"] + 2 * r_left))
        above_now = sorted((p for p, _ in rivals), reverse=True)
        second_best_now = above_now[1] if len(above_now) > 1 else 0
        rivals_max = sorted((mx for _, mx in rivals), reverse=True)
        third_max = rivals_max[1] if len(rivals_max) > 1 else 0
        if me["points"] > third_max:
            verdict = "półfinał zapewniony."
        elif max_pts < second_best_now:
            verdict = "półfinał poza zasięgiem, gra o jak najlepsze miejsce."
        else:
            verdict = f"do półfinału potrzebne miejsce 1-2 (zostało meczów: {left}); 3. miejsce daje mecz o 5. miejsce."
        return f"{head}; {verdict}"
    pre = next((g for g in groups if g["phase"] == "preliminary" and any(r["nation"] == code for r in g["standings"])), None)
    if pre:
        me = next(r for r in pre["standings"] if r["nation"] == code)
        head = f"{name}: {me['pos']}. miejsce w grupie {pre['key']}, {me['points']} pkt"
        if me.get("qualified") == "main":
            return f"{head} - awans do rundy głównej."
        if me.get("qualified") == "out":
            return f"{head} - koniec turnieju."
        return f"{head}; do rundy głównej awansują dwie pierwsze drużyny."
    return None


# ---------------------------------------------------------------- rozgałęzienia „o co grają”

_KO_NEXT = {
    "semi": ({"label": "Finał - gra o złoto", "tone": "gold"}, {"label": "Mecz o 3. miejsce", "tone": "silver"}),
    "final": ({"label": "Złoty medal", "tone": "gold"}, {"label": "Srebrny medal", "tone": "silver"}),
    "Mecz o 3. miejsce": ({"label": "Brązowy medal", "tone": "gold"}, {"label": "4. miejsce", "tone": "silver"}),
    "Mecz o 5. miejsce": ({"label": "5. miejsce", "tone": "gold"}, {"label": "6. miejsce", "tone": "silver"}),
}
_RESULT = {"win": "Wygrana", "draw": "Remis", "loss": "Porażka"}
# Rachunek trwa ułamek sekundy, a zmienia się tylko po nowym wyniku w grupie.
_BRANCH_MEMO: Dict[Tuple[Any, ...], Dict[str, Any]] = {}


def _zones(phase: str, n: int) -> List[Dict[str, Any]]:
    if phase == "main":
        return [{"key": "semi", "from": 1, "to": 2, "label": "Półfinał", "tone": "gold"},
                {"key": "fifth", "from": 3, "to": 3, "label": "Mecz o 5. miejsce", "tone": "silver"},
                {"key": "out", "from": 4, "to": n, "label": "Koniec turnieju", "tone": "out"}]
    return [{"key": "main", "from": 1, "to": 2, "label": "Runda główna", "tone": "gold"},
            {"key": "out", "from": 3, "to": n, "label": "Koniec turnieju", "tone": "out"}]


def _pos_range(pts: Tuple[int, ...], h2h: Tuple[int, ...], games: Tuple[int, ...], me: int) -> Tuple[int, int]:
    """Miejsce drużyny `me` (od-do) przy znanych punktach. Remis punktowy z jedną rywalką
    rozstrzyga mecz bezpośredni, gdy dał komuś więcej punktów; resztę (bramki, remisy
    wielu drużyn) uczciwie zostawiamy jako przedział."""
    mine = pts[me]
    above = sum(1 for i, p in enumerate(pts) if i != me and p > mine)
    tied = [i for i, p in enumerate(pts) if i != me and p == mine]
    if not tied:
        return above + 1, above + 1
    if len(tied) == 1:
        r = tied[0]
        if games[r]:
            if h2h[r] > games[r]:
                return above + 1, above + 1
            if h2h[r] < games[r]:
                return above + 2, above + 2
    return above + 1, above + len(tied) + 1


def _reach(base: Tuple[int, ...], h2h: Tuple[int, ...], me: int,
           rest: List[Tuple[int, int]], fixed_me: Optional[str]) -> Dict[Tuple[Tuple[int, ...], Tuple[int, ...]], int]:
    """Wszystkie możliwe (punkty, mecze bezpośrednie) po rozegraniu `rest` (pary indeksów)
    z liczbą układów wyników, które do nich prowadzą. `fixed_me="win"` = mecze `me`
    w `rest` tylko wygrane (komplet zwycięstw)."""
    states = {(base, h2h): 1}
    for h, a in rest:
        nxt: Dict[Tuple[Tuple[int, ...], Tuple[int, ...]], int] = {}
        for (pts, hh), n in states.items():
            for o in ("home", "draw", "away"):
                if fixed_me == "win" and me in (h, a) and not ((o == "home" and h == me) or (o == "away" and a == me)):
                    continue
                p = list(pts)
                q = list(hh)
                gh, ga = (2, 0) if o == "home" else (1, 1) if o == "draw" else (0, 2)
                p[h] += gh
                p[a] += ga
                if h == me:
                    q[a] += gh
                elif a == me:
                    q[h] += ga
                k = (tuple(p), tuple(q))
                nxt[k] = nxt.get(k, 0) + n
        states = nxt
    return states


def _verdicts(states: Dict[Tuple[Tuple[int, ...], Tuple[int, ...]], int], games: Tuple[int, ...], me: int,
              zones: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], float]:
    """Strefy z werdyktem (pewne / możliwe / nie) i udziałem układów wyników, w których
    drużyna na pewno kończy w strefie; drugi wynik = udział układów „zależy od bramek”."""
    seen = {z["key"]: False for z in zones}
    sure = {z["key"]: True for z in zones}
    weight = {z["key"]: 0 for z in zones}
    tie = 0
    total = 0
    for (pts, hh), n in states.items():
        lo, hi = _pos_range(pts, hh, games, me)
        total += n
        inside = None
        for z in zones:
            hit = lo <= z["to"] and hi >= z["from"]
            seen[z["key"]] = seen[z["key"]] or hit
            if z["from"] <= lo and hi <= z["to"]:
                inside = z["key"]
            else:
                sure[z["key"]] = False
        if inside:
            weight[inside] += n
        else:
            tie += n
    total = total or 1
    out = [{"key": z["key"], "label": z["label"], "tone": z["tone"],
            "state": "sure" if seen[z["key"]] and sure[z["key"]] else "possible" if seen[z["key"]] else "none",
            "share": round(weight[z["key"]] / total, 3)} for z in zones]
    return out, round(tie / total, 3)


def branches(code: Optional[str], cards: List[Dict[str, Any]], groups: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Co daje każdy wynik najbliższego meczu drużyny: liczone z tabeli i wszystkich
    możliwych wyników pozostałych meczów grupy (bez prognoz, tylko arytmetyka)."""
    if not code:
        return None
    mine = sorted((c for c in cards if code in (c["home_nation"], c["away_nation"]) and c["status"] != "finished"), key=_sort_key)
    if not mine:
        return None
    nxt = mine[0]
    phase = nxt["event"]["phase"]
    rival = nxt["away_nation"] if nxt["home_nation"] == code else nxt["home_nation"]
    head = {"match_id": nxt["match_id"], "rival": rival, "rival_name": CAT.nation(rival)[0] or rival if rival else None,
            "rival_iso2": CAT.nation(rival)[1] if rival else None, "scheduled_at": nxt.get("scheduled_at"),
            "time_tbd": nxt.get("time_tbd"), "phase": phase, "round_name": nxt.get("round_name")}
    if phase in ("semi", "final", "placement"):
        key = phase if phase in ("semi", "final") else nxt.get("round_name")
        pair = _KO_NEXT.get(key or "")
        if not pair:
            return None
        win, loss = pair
        return {**head, "kind": "knockout", "branches": [
            {"result": "win", "label": _RESULT["win"], "zones": [{**win, "key": "next", "state": "sure", "share": 1.0}], "tie": 0.0, "if_win_rest": None},
            {"result": "loss", "label": _RESULT["loss"], "zones": [{**loss, "key": "next", "state": "sure", "share": 1.0}], "tie": 0.0, "if_win_rest": None},
        ]}
    group = next((g for g in groups if g["phase"] == phase and g["key"] == nxt["event"]["group"]), None)
    if not group or group["complete"]:
        return None
    teams = [r["nation"] for r in group["standings"]]
    if code not in teams:
        return None
    idx = {c: i for i, c in enumerate(teams)}
    me = idx[code]
    base = tuple(r["points"] for r in group["standings"])
    codes, pool = _group_pool(cards, phase, group["key"], _counted(cards))
    h2h = [0] * len(teams)
    games = [0] * len(teams)
    for m in pool:
        h, a = m["home_nation"], m["away_nation"]
        if code not in (h, a) or h not in idx or a not in idx:
            continue
        r = idx[a] if h == code else idx[h]
        gf, ga = (m["score_home"], m["score_away"]) if h == code else (m["score_away"], m["score_home"])
        h2h[r] += 2 if gf > ga else 1 if gf == ga else 0
        games[r] += 1
    left = [c for c in cards if c["event"]["phase"] == phase and c["event"]["group"] == group["key"] and c["status"] != "finished"
            and c["home_nation"] in idx and c["away_nation"] in idx]
    for c in left:  # mecze bezpośrednie jeszcze do rozegrania też liczą się do porównania
        if code in (c["home_nation"], c["away_nation"]):
            games[idx[c["away_nation"] if c["home_nation"] == code else c["home_nation"]]] += 1
    rest = [(idx[c["home_nation"]], idx[c["away_nation"]]) for c in left if c["match_id"] != nxt["match_id"]]
    sig = (code, nxt["match_id"], tuple(base), tuple(h2h), tuple(games), tuple(rest))
    hit = _BRANCH_MEMO.get(sig)
    if hit is not None:
        return {**head, **hit}
    zones = _zones(phase, len(teams))
    gtuple = tuple(games)
    more = any(me in pr for pr in rest)
    out = []
    for res in ("win", "draw", "loss"):
        p = list(base)
        q = list(h2h)
        gain = 2 if res == "win" else 1 if res == "draw" else 0
        p[me] += gain
        q[idx[rival]] += gain
        p[idx[rival]] += 2 - gain
        start = (tuple(p), tuple(q))
        zs, tie = _verdicts(_reach(start[0], start[1], me, rest, None), gtuple, me, zones)
        row = {"result": res, "label": _RESULT[res], "points": p[me], "max_points": p[me] + 2 * sum(1 for pr in rest if me in pr),
               "zones": zs, "tie": tie, "if_win_rest": None}
        if more:
            bz, btie = _verdicts(_reach(start[0], start[1], me, rest, "win"), gtuple, me, zones)
            row["if_win_rest"] = {**bz[0], "tie": btie}
        out.append(row)
    body = {"kind": "group", "group": group["key"], "points": base[me], "pos": next(r["pos"] for r in group["standings"] if r["nation"] == code),
            "left": sum(1 for c in left if code in (c["home_nation"], c["away_nation"])), "branches": out}
    if len(_BRANCH_MEMO) > 32:
        _BRANCH_MEMO.clear()
    _BRANCH_MEMO[sig] = body
    return {**head, **body}


# ---------------------------------------------------------------- obsady

def build_referees(ev: Dict[str, Any], cards: List[Dict[str, Any]], details: Dict[str, Dict[str, Any]],
                   overrides: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    highlight = [set(p) for p in ev.get("highlight_referees", [])]
    pairs: Dict[Tuple[str, ...], Dict[str, Any]] = {}
    for c in cards:
        src_id = parse_match_id(c["match_id"])[1]
        ov = overrides.get(c["match_id"]) or {}
        people = ov.get("referees") or (details.get(src_id) or {}).get("referees") or []
        if not people:
            continue
        names = [p["name"] for p in people]
        key = tuple(sorted(names))
        nations = {p.get("nation") for p in people if p.get("nation")}
        nation = nations.pop() if len(nations) == 1 else None
        entry = pairs.setdefault(key, {"names": names, "nation": nation, "iso2": CAT.nation(nation)[1],
                                       "match_ids": [], "highlight": False})
        entry["match_ids"].append(c["match_id"])
        if nation == ev.get("focus_team") or any(h == set(names) for h in highlight):
            entry["highlight"] = True
    items = sorted(pairs.values(), key=lambda p: (not p["highlight"], -len(p["match_ids"]), p["names"]))
    return {"pairs": items}


# ---------------------------------------------------------------- całość

def event_status(ev: Dict[str, Any], today: date) -> str:
    start, end = date.fromisoformat(ev["starts_on"]), date.fromisoformat(ev["ends_on"])
    return "upcoming" if today < start else "finished" if today > end else "live"


def _day(card: Dict[str, Any]) -> Optional[date]:
    dt = _parse_dt(card.get("scheduled_at"))
    return dt.astimezone(WARSAW).date() if dt else None


def _hm(card: Dict[str, Any]) -> str:
    dt = _parse_dt(card.get("scheduled_at"))
    return "" if card.get("time_tbd") or not dt else dt.astimezone(WARSAW).strftime("%H:%M")


def headline(ev: Dict[str, Any], cards: List[Dict[str, Any]], today: date) -> Optional[str]:
    todays = [c for c in cards if _day(c) == today]
    focus = ev.get("focus_team")
    pick = next((c for c in todays if focus in (c["home_nation"], c["away_nation"])), None)
    pick = pick or next((c for c in todays if c.get("venue_key") and c["city"] == ev.get("home_city")), None)
    if pick:
        # Miejscownik tylko tam, gdzie jest pewny („w Spodku”); inaczej samo miasto po przecinku.
        where = " w Spodku" if pick.get("hall_name") == "Spodek" else f", {pick['city']}"
        teams = f"{pick['home_team_name']} - {pick['away_team_name']}"
        if pick["status"] == "finished":
            return f"Dziś{where}: {teams} {pick['score_home']}:{pick['score_away']}"
        if pick["status"] == "live":
            return f"Teraz{where}: {teams} {pick['score_home'] or 0}:{pick['score_away'] or 0}"
        return f"Dziś{where}: {teams} {_hm(pick)}".strip()
    nxt = next((c for c in cards if c["status"] != "finished" and _day(c) and _day(c) >= today), None)
    if nxt:
        return f"Następny mecz: {nxt['home_team_name']} - {nxt['away_team_name']}, {_day(nxt).strftime('%d.%m')} {_hm(nxt)}".strip()
    top = podium(cards) if cards and all(c["status"] == "finished" for c in cards) else None
    if top:
        medals = {1: "Złoto", 2: "srebro", 3: "brąz"}
        return " · ".join(f"{medals[t['rank']]}: {t['name']}" for t in top)
    return None


def summary(ev: Dict[str, Any], cards: List[Dict[str, Any]], now: datetime) -> Dict[str, Any]:
    today = now.astimezone(WARSAW).date()
    live = [c for c in cards if c["status"] == "live"]
    upcoming = [c for c in cards if c["status"] == "scheduled" and _day(c) and _day(c) >= today]
    return {
        "slug": ev["slug"], "name": ev["name"], "short_name": ev["short_name"],
        "starts_on": ev["starts_on"], "ends_on": ev["ends_on"], "status": event_status(ev, today),
        "accent": ev["accent"], "accent2": ev["accent2"], "hosts": ev["hosts"], "home_city": ev["home_city"],
        "focus_team": ev.get("focus_team"),
        "next_match": live[0] if live else (upcoming[0] if upcoming else None),
        "live_count": len(live),
        "today_count": sum(1 for c in cards if _day(c) == today),
        "matches_total": len(cards),
        "matches_played": sum(1 for c in cards if c["status"] == "finished"),
        "headline": headline(ev, cards, today),
        "podium": podium(cards),
        "final_match": final_match(cards),
    }


def build_event(ev: Dict[str, Any], payload: Dict[str, Any], overrides: Dict[str, Dict[str, Any]], now: datetime,
                source_state: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Pełny widok wydarzenia (`GET /events/{slug}`) z zapisanej synchronizacji."""
    matches = (payload or {}).get("matches") or []
    details = (payload or {}).get("details") or {}
    cards = build_cards(ev, matches, details, overrides, now, (payload or {}).get("reports") or {})
    groups = build_groups(ev, cards)
    state = source_state or {}
    full = summary(ev, cards, now)
    full.update({
        "description": ev.get("description"),
        "source": {"name": ev["source"]["name"], "url": ev["source"]["url"], "synced_at": state.get("synced_at"),
                   "ok": bool(state.get("ok", bool(matches))), **({"error": state["error"]} if state.get("error") else {})},
        "links": ev.get("links", []),
        "venues": [{k: v for k, v in venue.items()} for venue in ev.get("venues", [])],
        "tv": ev.get("tv", []),
        "teams": build_teams(cards, groups),
        "groups": groups,
        "matches": cards,
        "bracket": build_bracket(cards),
        "focus": focus_path(ev, cards, groups),
        "referees": build_referees(ev, cards, details, overrides),
        "sandbox": ev.get("sandbox"),
        "updated_at": state.get("synced_at"),
    })
    return full


def _group_pool(cards: List[Dict[str, Any]], phase: str, key: str, played: List[Dict[str, Any]]) -> Tuple[List[str], List[Dict[str, Any]]]:
    """(drużyny grupy, mecze do tabeli) - jak w `build_groups` (runda główna z przeniesionymi meczami)."""
    gcards = [c for c in cards if c["event"]["phase"] == phase and c["event"]["group"] == key]
    codes = _nations_in(gcards)
    if phase == "preliminary":
        return codes, [m for m in played if m["event"]["phase"] == "preliminary" and m["event"]["group"] == key]
    s = set(codes)
    carried = [m for m in played if m["event"]["phase"] == "preliminary" and m["home_nation"] in s and m["away_nation"] in s]
    return codes, carried + [m for m in played if m["event"]["phase"] == "main" and m["event"]["group"] == key]


_TABLE_KEYS = ("pos", "nation", "iso2", "name", "played", "won", "drawn", "lost", "goals_for", "goals_against", "diff", "points", "form")


def _slim(table: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [{k: r.get(k) for k in _TABLE_KEYS} for r in table]


def match_table(cards: List[Dict[str, Any]], card: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Tabela grupy meczu: przed nim, po nim (gdy rozegrany) i stawka (co da wygrana/remis/porażka)."""
    phase, key = card["event"]["phase"], card["event"]["group"]
    if phase not in ("preliminary", "main") or not key or not card.get("home_nation") or not card.get("away_nation"):
        return None
    codes, pool = _group_pool(cards, phase, key, _counted(cards))
    if not codes:
        return None
    me = card["match_id"]
    ko = card.get("scheduled_at") or ""
    earlier = [m for m in pool if m["match_id"] != me and (m.get("scheduled_at") or "") < ko]
    before = standings(codes, earlier)
    after = standings(codes, earlier + [card]) if card["status"] == "finished" and card in pool else None
    stake = None
    if card["status"] != "finished":
        stake = {"home": {}, "away": {}}
        for outcome, (sh, sa) in (("home_win", (1, 0)), ("draw", (0, 0)), ("away_win", (0, 1))):
            sim = dict(card, status="finished", score_home=sh, score_away=sa)
            table = standings(codes, earlier + [sim])
            pos = {r["nation"]: r["pos"] for r in table}
            stake["home"][outcome] = pos.get(card["home_nation"])
            stake["away"][outcome] = pos.get(card["away_nation"])
    label = f"Grupa {key}"
    return {"phase": phase, "phase_label": card["event"]["phase_label"], "group": key, "group_label": label,
            "highlight": [card["home_nation"], card["away_nation"]], "before": _slim(before),
            "after": _slim(after) if after else None, "stake": stake,
            "remaining": sum(1 for c in cards if c["event"]["phase"] == phase and c["event"]["group"] == key
                             and c["status"] != "finished" and c["match_id"] != me)}


def _report_view(rep: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not rep:
        return None
    return {k: rep.get(k) for k in ("number", "confirmed", "final", "start_time", "finish_time", "spectators", "timeouts",
                                     "seven_m", "player_of_match", "table", "observer", "supervisor", "url", "fetched_at",
                                     "mismatch")}


def match_detail(ev: Dict[str, Any], full: Dict[str, Any], details: Dict[str, Dict[str, Any]],
                 overrides: Dict[str, Dict[str, Any]], mid: str, payload: Optional[Dict[str, Any]] = None,
                 source_state: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
    card = next((c for c in full["matches"] if c["match_id"] == mid), None)
    if card is None:
        return None
    payload = payload or {}
    src_id = parse_match_id(mid)[1]
    det = details.get(src_id) or {}
    rep = (payload.get("reports") or {}).get(src_id)
    ov = overrides.get(mid) or {}
    venue = next((v for v in ev.get("venues", []) if v["key"] == card.get("venue_key")), None)
    state = card["status"] if card["status"] in ("live", "finished") else "scheduled"
    official = card.get("official_url")
    ticker_url = f"https://ticker.ehf.eu/v3/{src_id}"
    sources = [
        {"key": "schedule", "label": "Terminarz EHF", "url": official, "fetched_at": (source_state or {}).get("synced_at"),
         "ok": bool((source_state or {}).get("ok", True))},
        {"key": "details", "label": "Szczegóły meczu EHF", "url": official, "fetched_at": det.get("fetched_at"), "ok": bool(det)},
        {"key": "report", "label": "Protokół meczu (PDF)", "url": (rep or {}).get("url") or det.get("report_pdf"),
         "fetched_at": (rep or {}).get("fetched_at"), "ok": bool(rep)},
        {"key": "ticker", "label": "Relacja EHF na żywo", "url": ticker_url, "fetched_at": None, "ok": state != "scheduled"},
    ]
    return {
        "match": card,
        "state": state,
        "referees": ov.get("referees") or det.get("referees") or [],
        "delegates": det.get("delegates") or [],
        "stats": det.get("stats") if state != "scheduled" else None,
        "lineups": det.get("lineups"),
        "leaders": ES.match_leaders(det.get("lineups") or {}) if det.get("lineups") and state != "scheduled" else None,
        "links": {"report_pdf": det.get("report_pdf"), "statistics_pdf": det.get("statistics_pdf"),
                  "play_by_play": det.get("play_by_play"), "official": official, "ticker": ticker_url},
        "report": _report_view(rep),
        "sources": sources,
        "changes": (payload.get("changes") or {}).get(src_id) or [],
        "ticker_available": state != "scheduled",
        "table": match_table(full["matches"], card),
        "venue": venue,
        "tv": ev.get("tv", []),
    }


# ---------------------------------------------------------------- synchronizacja: co odświeżyć

def details_due(m: Dict[str, Any], det: Optional[Dict[str, Any]], now: datetime) -> bool:
    """Czy pobrać szczegóły meczu w tym cyklu (obsada, statystyki, raport)."""
    ko = kickoff(m)
    if ko is None:
        return False
    fetched = _parse_dt((det or {}).get("fetched_at"))
    if now - timedelta(hours=3) <= ko <= now + timedelta(minutes=30):
        return True  # trwa albo zaraz się zacznie: co cykl
    if ko < now:
        # Zakończony: raz po końcu meczu (wynik końcowy, raport PDF), i ponownie,
        # gdy zapis jest ze starszej wersji (np. bez składów).
        if det and _int(det.get("version")) is not None and _int(det.get("version")) < ES.DETAILS_VERSION:
            return True
        if det and det.get("version") is None:
            return True
        return fetched is None or fetched < ko + MATCH_LENGTH
    if ko <= now + timedelta(hours=48) and m.get("home", {}).get("nation"):
        # Najbliższe dwa dni: obsady ogłaszane z wyprzedzeniem - co godzinę.
        return fetched is None or now - fetched > timedelta(hours=1)
    if det is None:
        return True  # raz dla każdego meczu: link do protokołu (numer meczu) i obsada, gdy już jest
    return False


REPORT_PRE_TTL = timedelta(hours=12)


def report_due(m: Dict[str, Any], det: Optional[Dict[str, Any]], rep: Optional[Dict[str, Any]], now: datetime) -> bool:
    """Czy pobrać protokół PDF: brak zapisu, starsza wersja, mecz po końcu bez protokołu końcowego,
    a przed meczem niepotwierdzony numer - co 12 h (EHF poprawia nagłówki)."""
    if not (det or {}).get("report_pdf"):
        return False
    if not rep or (_int(rep.get("version")) or 0) < REPORT_VERSION:
        return True
    if rep.get("url") != det.get("report_pdf"):
        return True  # zmienił się link (np. nowa wersja protokołu)
    over = bool(det.get("finished") or det.get("after_match") or m.get("finished"))
    if over and not rep.get("final"):
        fetched = _parse_dt(rep.get("fetched_at"))
        return fetched is None or now - fetched > timedelta(minutes=10)
    if not over and not rep.get("confirmed"):
        fetched = _parse_dt(rep.get("fetched_at"))
        return fetched is None or now - fetched > REPORT_PRE_TTL
    return False


def _slot(side: Dict[str, Any]) -> Optional[str]:
    return (side or {}).get("nation") or (side or {}).get("name")


def track_changes(old: List[Dict[str, Any]], new: List[Dict[str, Any]], changes: Dict[str, List[Dict[str, Any]]],
                  now: datetime) -> Dict[str, List[Dict[str, Any]]]:
    """Historia zmian terminu, hali i obsadzenia miejsc w parze (ten sam mecz = ten sam ID EHF, bez duplikatów)."""
    prev = {m["id"]: m for m in old or []}
    out = {k: list(v) for k, v in (changes or {}).items()}
    for m in new:
        p = prev.get(m["id"])
        if not p:
            continue
        diffs = []
        ko_old, ko_new = kickoff(p), kickoff(m)
        when_old = ko_old.isoformat() if ko_old and p.get("has_time") else (ko_old.date().isoformat() if ko_old else None)
        when_new = ko_new.isoformat() if ko_new and m.get("has_time") else (ko_new.date().isoformat() if ko_new else None)
        if when_old != when_new:
            diffs.append(("scheduled_at", when_old, when_new))
        if (p.get("hall") or None) != (m.get("hall") or None):
            diffs.append(("hall", p.get("hall"), m.get("hall")))
        for side in ("home", "away"):
            a, b = _slot(p.get(side)), _slot(m.get(side))
            if a != b and b:
                diffs.append((side, a, b))
        if diffs:
            hist = out.setdefault(m["id"], [])
            for field, a, b in diffs:
                hist.append({"at": now.isoformat(), "field": field, "from": a, "to": b})
            out[m["id"]] = hist[-20:]
    return out


def hot(matches: List[Dict[str, Any]], now: datetime) -> bool:
    """Trwa mecz albo kickoff w oknie ±3 h - synchronizacja co 2 minuty."""
    for m in matches:
        ko = kickoff(m)
        if ko and m.get("has_time") and abs((ko - now).total_seconds()) <= 3 * 3600:
            return True
    return False


# ---------------------------------------------------------------- ICS

def _ics_escape(text: Any) -> str:
    return str(text or "").replace("\\", "\\\\").replace(";", "\\;").replace(",", "\\,").replace("\n", "\\n")


def _fold(line: str) -> str:
    raw = line.encode("utf-8")
    if len(raw) <= 75:
        return line
    parts, cur = [], b""
    for ch in line:
        b = ch.encode("utf-8")
        if len(cur) + len(b) > (75 if not parts else 74):
            parts.append(cur.decode("utf-8"))
            cur = b""
        cur += b
    parts.append(cur.decode("utf-8"))
    return "\r\n ".join(parts)


def build_ics(ev: Dict[str, Any], cards: List[Dict[str, Any]], now: datetime, team: Optional[str] = None,
              portal_url: str = "https://bazapodreka.app") -> str:
    code = str(team or "").strip().upper() or None
    stamp = now.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    name = ev["short_name"] + (f" - {CAT.nation(code)[0] or code}" if code else "")
    lines = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//BAZA pod Reka//Wydarzenia//PL", "CALSCALE:GREGORIAN",
             "METHOD:PUBLISH", f"X-WR-CALNAME:{_ics_escape(name)}", "X-WR-TIMEZONE:Europe/Warsaw"]
    for c in cards:
        if code and code not in (c["home_nation"], c["away_nation"]):
            continue
        start = _parse_dt(c.get("scheduled_at"))
        if start is None:
            continue
        summary_txt = f"{c['home_team_name']} - {c['away_team_name']}"
        if c["status"] == "finished" and c["score_home"] is not None:
            summary_txt += f" {c['score_home']}:{c['score_away']}"
        lines += ["BEGIN:VEVENT", f"UID:{c['match_id']}@bazapodreka", f"DTSTAMP:{stamp}"]
        if c.get("time_tbd"):
            d = start.astimezone(WARSAW).date()
            lines += [f"DTSTART;VALUE=DATE:{d.strftime('%Y%m%d')}", f"DTEND;VALUE=DATE:{(d + timedelta(days=1)).strftime('%Y%m%d')}"]
        else:
            s = start.astimezone(timezone.utc)
            lines += [f"DTSTART:{s.strftime('%Y%m%dT%H%M%SZ')}", f"DTEND:{(s + timedelta(minutes=90)).strftime('%Y%m%dT%H%M%SZ')}"]
        desc = f"{c['competition_name']}. Mecz nr {c['match_number']}."
        if c.get("referees"):
            desc += f" Sędziowie: {', '.join(c['referees'])}."
        lines += [
            f"SUMMARY:{_ics_escape(summary_txt + ' · ' + ev['short_name'])}",
            f"LOCATION:{_ics_escape(', '.join(x for x in (c.get('hall_name'), c.get('city')) if x))}",
            f"DESCRIPTION:{_ics_escape(desc)}",
            f"URL:{portal_url}/mecze/{c['match_id']}",
            "END:VEVENT",
        ]
    lines.append("END:VCALENDAR")
    return "\r\n".join(_fold(x) for x in lines) + "\r\n"


def dumps(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
