"""Rozszerzenia publicznego API pod portal BAZA pod RĘKĄ (tylko dodatki).

Prefiks jak `app.zprp_public.api` (`/api/v1/handball`). Nic z istniejących
odpowiedzi się nie zmienia - to nowe trasy:

* `GET /map`                         miasta klubów ze współrzędnymi,
* `GET /clubs/{id}/overview`         profil klubu,
* `GET /teams/{id}/overview`         profil drużyny,
* `GET /players/{id}/overview`       profil zawodnika (statystyki per sezon),
* `GET /matches/{id}/overview`       ekran meczu,
* `GET /competitions/{id}/schedule`  terminarz wg kolejek,
* `GET /search/global`               szukajka z miastami i meczami,
* `GET /compare`                     metryki do porównywarki (do 4 podmiotów).
"""

from __future__ import annotations

import asyncio
import re
import time
from datetime import datetime, timedelta
from typing import Any, Optional

from fastapi import APIRouter, HTTPException, Query, Response
from sqlalchemy import and_, func, or_, select, union

from app.db import (
    database,
    national_distance_cities,
    zprp_public_associations,
    zprp_public_clubs,
    zprp_public_competitions,
    zprp_public_match_players,
    zprp_public_match_staff,
    zprp_public_matchdays,
    zprp_public_matches,
    zprp_public_players,
    zprp_public_rounds,
    zprp_public_scorers,
    zprp_public_seasons,
    zprp_public_standings,
    zprp_public_team_rosters,
    zprp_public_teams,
)
from app import time_pl as TP
from app.standings_refresh import apply_provisional
from app.zprp_public import table_groups_rules as TG
from app.national_distance_parser import normalize_city_key
from app.zprp_public import corrections, geocode, portal_rules as R
from app.zprp_public import match_rules as MR
from app.zprp_public import referee_placeholder as RP
from app.zprp_public import search_rules as SR
from app.zprp_public import round_rules as ROUNDS
from app.zprp_public.protocol_times import attach_protocol_times
from app.zprp_public.enrich import attach_standing_records, enrich_matches, seasons_info
from app.zprp_public.ondemand import ensure_details, freshness_inputs, in_hot_window, lineups_complete, match_moment
from app.zprp_public import proel_lineup_rules as PL
from app.zprp_public.proel_lineups import fallback_for as proel_fallback_for
from app.zprp_public.api import _dict, _public_player, search as base_search
from app.zprp_public.privacy import public_club, public_team

router = APIRouter(prefix="/api/v1/handball", tags=["handball_portal"])

M = zprp_public_matches
MP = zprp_public_match_players

CARD_COLUMNS = (
    "match_id", "season_id", "competition_id", "competition_name", "round_name", "matchday_name",
    "home_team_id", "away_team_id", "home_club_id", "away_club_id", "home_team_name", "away_team_name",
    "scheduled_at", "played_at", "score_home", "score_away", "halftime_home", "halftime_away",
    "winner", "withdrawn", "protocol_approved", "venue_name", "venue_city",
    "match_code", "shootout_home", "shootout_away", "walkover_team_id",
)
PLAYER_STAT_COLUMNS = (
    "goals", "warnings", "two_minutes", "disqualifications", "direct_red_cards",
    "penalty_attempts", "penalty_goals", "shootout_attempts", "shootout_goals",
)


# ---------------------------------------------------------------------------
# Wspólne helpery
# ---------------------------------------------------------------------------


def _card_cols():
    return [M.c[name] for name in CARD_COLUMNS]


def _status(card: dict) -> str:
    """Status meczu wyłącznie z danych źródła. Nigdy „live" z heurystyki czasu."""
    if card.get("withdrawn"):
        return "withdrawn"
    if card.get("score_home") is not None and card.get("score_away") is not None:
        return "finished"
    return "scheduled"


async def _club_lookup(club_ids: set[str]) -> dict[str, dict]:
    ids = [c for c in club_ids if c]
    if not ids:
        return {}
    rows = await database.fetch_all(
        select(
            zprp_public_clubs.c.club_id, zprp_public_clubs.c.name,
            zprp_public_clubs.c.logo_url, zprp_public_clubs.c.city,
        ).where(zprp_public_clubs.c.club_id.in_(ids))
    )
    found = {r["club_id"]: _dict(r) for r in rows}
    await corrections.apply("club", list(found.values()))
    return found


async def _cards(rows: list[Any]) -> list[dict[str, Any]]:
    cards = [_dict(r) for r in rows]
    lookup = await _club_lookup({c.get(k) for c in cards for k in ("home_club_id", "away_club_id")})
    for card in cards:
        RP.clean_match_officials(card, RP.REFEREE_SLOTS)  # „--- ---" z niesprzątniętych wierszy = brak obsady
        card["status"] = _status(card)
        card["home_logo_url"] = (lookup.get(card.get("home_club_id")) or {}).get("logo_url")
        card["away_logo_url"] = (lookup.get(card.get("away_club_id")) or {}).get("logo_url")
    await corrections.apply("match", cards)
    await enrich_matches(cards)
    return cards


async def _resolve_season(season_id: str = "") -> Optional[str]:
    if season_id.strip():
        return season_id.strip()
    row = await database.fetch_one(
        select(zprp_public_seasons.c.season_id)
        .order_by(zprp_public_seasons.c.active.desc(), zprp_public_seasons.c.start_year.desc())
        .limit(1)
    )
    return row["season_id"] if row else None


async def _season_info(season_id: Optional[str]) -> Optional[dict]:
    if not season_id:
        return None
    row = await database.fetch_one(
        select(zprp_public_seasons.c.season_id, zprp_public_seasons.c.name, zprp_public_seasons.c.start_year,
               zprp_public_seasons.c.active).where(zprp_public_seasons.c.season_id == season_id)
    )
    return _dict(row) or None


def _split_upcoming(cards: list[dict], now: datetime, limit: int = 5) -> tuple[list[dict], list[dict]]:
    played = [c for c in cards if c["status"] == "finished"]
    played.sort(key=lambda c: c.get("scheduled_at") or datetime.min, reverse=True)
    # Reguła 3 h z czasem polskim; mecz "godz. do ustalenia" (00:00) jest przed nami do końca swojej doby.
    upcoming = [c for c in cards if c["status"] == "scheduled" and TP.is_upcoming_at(c.get("scheduled_at"), now, R.UPCOMING_GRACE)]
    upcoming.sort(key=lambda c: TP.kickoff_sort_key(c.get("scheduled_at")))
    return played[:limit], upcoming[:limit]


async def _standing_rows(team_ids: list[str], season_id: Optional[str]) -> list[dict]:
    if not team_ids:
        return []
    query = (
        select(
            zprp_public_standings.c.competition_id, zprp_public_standings.c.table_id,
            zprp_public_standings.c.group_id, zprp_public_standings.c.team_id,
            zprp_public_standings.c.position, zprp_public_standings.c.matches,
            zprp_public_standings.c.wins, zprp_public_standings.c.draws, zprp_public_standings.c.losses,
            zprp_public_standings.c.goals_for, zprp_public_standings.c.goals_against,
            zprp_public_standings.c.points, zprp_public_standings.c.extra_json,
            zprp_public_competitions.c.name.label("competition_name"),
            zprp_public_competitions.c.season_id,
            zprp_public_competitions.c.team_count,
        )
        .join(zprp_public_competitions, zprp_public_competitions.c.competition_id == zprp_public_standings.c.competition_id)
        .where(zprp_public_standings.c.team_id.in_(team_ids))
    )
    if season_id:
        query = query.where(zprp_public_competitions.c.season_id == season_id)
    rows = [_dict(r) for r in await database.fetch_all(query)]
    await attach_standing_records(rows)
    await apply_provisional(rows)
    return rows


async def _scorers_for_teams(team_ids: list[str], season_id: Optional[str], limit: int = 10) -> list[dict]:
    if not team_ids:
        return []
    query = (
        select(
            zprp_public_players.c.player_id, zprp_public_players.c.first_name, zprp_public_players.c.last_name,
            zprp_public_players.c.birth_year, zprp_public_players.c.photo_url,
            func.sum(zprp_public_scorers.c.goals).label("goals"),
            func.sum(zprp_public_scorers.c.matches).label("matches"),
            func.sum(zprp_public_scorers.c.penalty_goals).label("penalty_goals"),
            func.sum(zprp_public_scorers.c.two_minutes).label("two_minutes"),
        )
        .join(zprp_public_players, zprp_public_players.c.player_id == zprp_public_scorers.c.player_id)
        .join(zprp_public_competitions, zprp_public_competitions.c.competition_id == zprp_public_scorers.c.competition_id)
        .where(zprp_public_scorers.c.team_id.in_(team_ids))
        .group_by(zprp_public_players.c.player_id, zprp_public_players.c.first_name, zprp_public_players.c.last_name,
                  zprp_public_players.c.birth_year, zprp_public_players.c.photo_url)
        .order_by(func.sum(zprp_public_scorers.c.goals).desc())
        .limit(limit)
    )
    if season_id:
        query = query.where(zprp_public_competitions.c.season_id == season_id)
    return [_dict(r) for r in await database.fetch_all(query)]


# ---------------------------------------------------------------------------
# Mapa
# ---------------------------------------------------------------------------

_NODES_TTL = 1800
_MAP_TTL = 300
_nodes_cache: dict[str, Any] = {"at": 0.0, "index": {}}
_map_cache: dict[str, tuple[float, dict]] = {}


async def _node_index() -> dict[str, list[dict]]:
    if time.monotonic() - _nodes_cache["at"] < _NODES_TTL and _nodes_cache["index"]:
        return _nodes_cache["index"]
    rows = await database.fetch_all(
        select(
            national_distance_cities.c.city_key, national_distance_cities.c.name, national_distance_cities.c.name_key,
            national_distance_cities.c.latitude, national_distance_cities.c.longitude,
            national_distance_cities.c.province, national_distance_cities.c.observations,
            national_distance_cities.c.approximate,
        )
    )
    nodes = [
        {
            "key": r["city_key"], "name": r["name"], "name_key": r["name_key"],
            "lat": r["latitude"], "lon": r["longitude"], "province": r["province"] or "",
            "weight": int(r["observations"] or 0), "approximate": bool(r["approximate"]),
        }
        for r in rows
    ]
    index = R.build_index(nodes)
    _nodes_cache.update(at=time.monotonic(), index=index)
    return index


async def _gazetteer_lookup():
    """Skorowidz GeoNames jako rezerwa (ładowany leniwie, poza pętlą zdarzeń)."""
    try:
        from app import national_places

        gaz = await national_places.gazetteer()
    except Exception:  # noqa: BLE001 - brak pliku skorowidza nie wywraca mapy
        return None

    def lookup(key: str) -> list[dict]:
        return [
            {"key": f"gz:{p.gid}", "name": p.name, "lat": p.lat, "lon": p.lon, "province": p.province,
             "weight": p.population, "approximate": False}
            for p in gaz.candidates(key)
        ]

    return lookup


async def build_map(season_id: Optional[str]) -> dict[str, Any]:
    now = TP.warsaw_now()
    day_start, _ = TP.day_bounds(now.date())
    index = await _node_index()
    venue_scope = M.c.season_id == season_id if season_id else M.c.scheduled_at >= day_start - timedelta(days=365)
    club_rows, assoc_rows, team_rows, today_rows, venue_rows = await asyncio.gather(
        database.fetch_all(
            select(zprp_public_clubs.c.club_id, zprp_public_clubs.c.name, zprp_public_clubs.c.city,
                   zprp_public_clubs.c.logo_url, zprp_public_clubs.c.association_id)
            .where(zprp_public_clubs.c.archived.is_(False))
        ),
        database.fetch_all(select(zprp_public_associations.c.association_id, zprp_public_associations.c.name)),
        database.fetch_all(
            select(zprp_public_teams.c.club_id, func.count().label("n"))
            .where(zprp_public_teams.c.season_id == season_id if season_id else True)
            .group_by(zprp_public_teams.c.club_id)
        ),
        database.fetch_all(
            select(M.c.match_id, M.c.venue_city, M.c.home_club_id)
            .where(and_(M.c.scheduled_at >= day_start, M.c.scheduled_at < day_start + timedelta(days=1)))
        ),
        # Miasta hal sezonu i najbliższych tygodni (także bez klubu) - do `places`.
        database.fetch_all(
            select(M.c.venue_city, M.c.home_club_id, func.count().label("n"))
            .where(and_(M.c.venue_city.is_not(None), or_(
                venue_scope,
                and_(M.c.scheduled_at >= day_start - timedelta(days=14), M.c.scheduled_at < day_start + timedelta(days=30)),
            )))
            .group_by(M.c.venue_city, M.c.home_club_id)
        ),
    )
    assoc_province = {r["association_id"]: R.province_hint(r["name"]) for r in assoc_rows}
    teams_by_club = {r["club_id"]: int(r["n"]) for r in team_rows}
    club_by_id = {r["club_id"]: _dict(r) for r in club_rows}

    # (nazwa miasta, województwo-wskazówka) -> rekord miasta
    groups: dict[str, dict] = {}
    unresolved: dict[str, dict] = {}

    def slot(raw: object, hint: str) -> Optional[dict]:
        variants = R.city_variants(raw)
        if not variants:
            return None
        bucket = unresolved.setdefault(variants[0], {"city": R.display_city(raw), "hint": hint, "raw": raw, "clubs": [], "matches": []})
        if hint and not bucket["hint"]:
            bucket["hint"] = hint
        return bucket

    for club in club_rows:
        bucket = slot(club["city"], assoc_province.get(club["association_id"], ""))
        if bucket:
            bucket["clubs"].append(club["club_id"])
    for match in today_rows:
        home = club_by_id.get(match["home_club_id"]) or {}
        raw = match["venue_city"] or home.get("city")
        hint = assoc_province.get(home.get("association_id"), "")
        bucket = slot(raw, hint)
        if bucket:
            bucket["matches"].append(match["match_id"])

    fallback_fn = None
    resolved_map: dict[str, Optional[dict]] = {}
    for vkey, bucket in unresolved.items():
        resolved_map[vkey] = R.resolve_city(bucket["raw"], index, bucket["hint"])
    if any(v is None for v in resolved_map.values()):
        fallback_fn = await _gazetteer_lookup()
        cache_fn = await geocode.cache_lookup()
        for vkey, bucket in unresolved.items():
            if resolved_map[vkey] is None:
                resolved_map[vkey] = R.resolve_city(bucket["raw"], index, bucket["hint"], fallback_fn, cache_fn)

    unmatched = []
    for vkey, bucket in unresolved.items():
        place = resolved_map[vkey]
        if not place:
            unmatched.append({"city": bucket["city"], "clubs": len(bucket["clubs"]), "matches_today": len(bucket["matches"])})
            continue
        gkey = place["key"]
        group = groups.setdefault(gkey, {
            "key": gkey, "city": place["name"] or bucket["city"], "lat": place["lat"], "lon": place["lon"],
            "province": place.get("province") or "", "voivodeship": R.voivodeship(place.get("province") or ""),
            "approximate": bool(place.get("approximate")), "source": place["source"],
            "club_ids": [], "match_ids": [], "aliases": [],
        })
        group["club_ids"] += bucket["clubs"]
        group["match_ids"] += bucket["matches"]
        if bucket["city"] not in group["aliases"]:
            group["aliases"].append(bucket["city"])

    cities = []
    for group in groups.values():
        clubs = [
            {"club_id": cid, "name": club_by_id[cid]["name"], "logo_url": club_by_id[cid]["logo_url"]}
            for cid in group.pop("club_ids")
        ]
        clubs.sort(key=lambda c: c["name"])
        match_ids = group.pop("match_ids")
        cities.append({
            **group,
            "clubs": clubs,
            "clubs_count": len(clubs),
            "teams_count": sum(teams_by_club.get(c["club_id"], 0) for c in clubs),
            "matches_today": len(match_ids),
            "today_match_ids": match_ids[:20],
        })
    cities.sort(key=lambda c: (-c["clubs_count"], c["city"]))
    places, unmatched_places = await _venue_places(venue_rows, unresolved, groups, index, assoc_province, club_by_id, fallback_fn)
    club_total = len(club_rows)
    matched_clubs = sum(c["clubs_count"] for c in cities)
    return {
        "season_id": season_id,
        "generated_at": now,
        "cities": cities,
        # Miasta hal spoza `cities` (bez klubu albo inna pisownia) - te same współrzędne,
        # po które sięgają hale, ekran meczu i atlasy; na warstwy mapy NIE trafiają.
        "places": places,
        "stats": {
            "cities": len(cities), "clubs": club_total, "clubs_on_map": matched_clubs,
            "matches_today": sum(c["matches_today"] for c in cities),
            "places": len(places), "places_unmatched": unmatched_places,
        },
        "unmatched": {"count": len(unmatched), "clubs": club_total - matched_clubs, "items": unmatched[:100]},
    }


async def _venue_places(venue_rows, club_buckets: dict, groups: dict, index: dict, assoc_province: dict,
                        club_by_id: dict, fallback_fn) -> tuple[list[dict], int]:
    """Miasta hal, których nie ma w `cities` pod tą pisownią: {key, city, lat, lon,
    voivodeship, aliases, source, matches, city_key}. `city_key` wskazuje miasto
    klubowe, gdy to tylko inna pisownia tego samego miejsca."""
    names: dict[str, dict] = {}
    for row in venue_rows:
        variants = R.city_variants(row["venue_city"])
        if not variants or variants[0] in club_buckets:
            continue
        entry = names.setdefault(variants[0], {"raw": row["venue_city"], "hint": "", "n": 0})
        entry["n"] += int(row["n"] or 0)
        if not entry["hint"]:
            entry["hint"] = assoc_province.get((club_by_id.get(row["home_club_id"]) or {}).get("association_id"), "")
    if not names:
        return [], 0
    cache_fn = await geocode.cache_lookup()
    if fallback_fn is None:
        fallback_fn = await _gazetteer_lookup()
    out: dict[str, dict] = {}
    missing = 0
    for entry in names.values():
        place = R.resolve_city(entry["raw"], index, entry["hint"], fallback_fn, cache_fn)
        if not place:
            missing += 1
            continue
        label = R.display_city(entry["raw"])
        item = out.setdefault(place["key"], {
            "key": place["key"], "city": place.get("name") or label, "lat": place["lat"], "lon": place["lon"],
            "province": place.get("province") or "", "voivodeship": R.voivodeship(place.get("province") or ""),
            "approximate": bool(place.get("approximate")), "source": place["source"],
            "aliases": [], "matches": 0, "city_key": place["key"] if place["key"] in groups else None,
        })
        item["matches"] += entry["n"]
        if label not in item["aliases"]:
            item["aliases"].append(label)
    places = sorted(out.values(), key=lambda p: (-p["matches"], p["city"]))
    return places, missing


async def _cached_map(season_id: Optional[str]) -> dict[str, Any]:
    # Doba w kluczu: "mecze dziś" w mapie nie przeżywają północy.
    key = f"{season_id or ''}|{TP.warsaw_today()}"
    hit = _map_cache.get(key)
    if hit and time.monotonic() - hit[0] < _MAP_TTL:
        return hit[1]
    payload = await build_map(season_id)
    for stale in [k for k in _map_cache if not k.endswith(key[key.rindex("|"):])]:
        _map_cache.pop(stale, None)
    _map_cache[key] = (time.monotonic(), payload)
    return payload


@router.get("/map")
async def handball_map(season_id: str = "") -> dict[str, Any]:
    """Miasta klubów (i meczów dziś) ze współrzędnymi do warstw mapy."""
    return await _cached_map(await _resolve_season(season_id))


# ---------------------------------------------------------------------------
# Klub
# ---------------------------------------------------------------------------


@router.get("/clubs/{club_id}/overview")
async def club_overview(club_id: str, season_id: str = "") -> dict[str, Any]:
    club = await database.fetch_one(select(zprp_public_clubs).where(zprp_public_clubs.c.club_id == club_id))
    if not club:
        raise HTTPException(404, "Nie znaleziono klubu")
    all_teams = await database.fetch_all(
        select(zprp_public_teams).where(zprp_public_teams.c.club_id == club_id)
        .order_by(zprp_public_teams.c.season_name.desc(), zprp_public_teams.c.name)
    )
    seasons = []
    for t in all_teams:
        if t["season_id"] not in {s["season_id"] for s in seasons}:
            seasons.append({"season_id": t["season_id"], "season_name": t["season_name"]})
    chosen = season_id.strip() or (seasons[0]["season_id"] if seasons else await _resolve_season())
    teams = [t for t in all_teams if t["season_id"] == chosen]
    team_ids = [t["team_id"] for t in teams]
    now = TP.warsaw_now()

    match_rows, players_count, assoc = await asyncio.gather(
        database.fetch_all(
            select(*_card_cols()).where(and_(
                M.c.season_id == chosen,
                or_(M.c.home_club_id == club_id, M.c.away_club_id == club_id),
            )).order_by(M.c.scheduled_at)
        ),
        database.fetch_val(
            select(func.count(func.distinct(zprp_public_team_rosters.c.player_id))).where(and_(
                zprp_public_team_rosters.c.season_id == chosen,
                zprp_public_team_rosters.c.team_id.in_(team_ids or [""]),
                zprp_public_team_rosters.c.active.is_(True),
            ))
        ),
        database.fetch_val(select(zprp_public_associations.c.name).where(
            zprp_public_associations.c.association_id == club["association_id"])) if club["association_id"] else asyncio.sleep(0),
    )
    cards = await _cards(match_rows)
    recent, upcoming = _split_upcoming(cards, now)
    today = sorted((c for c in cards if c.get("scheduled_at") and c["scheduled_at"].date() == now.date()),
                   key=lambda c: TP.kickoff_sort_key(c.get("scheduled_at")))
    record = R.team_record(
        cards, lambda side, m: m.get(f"{side}_club_id") == club_id,
    )
    club_out = await corrections.apply_one("club", public_club(club))
    teams_out = [public_team(t) for t in teams]
    await corrections.apply("team", teams_out)
    return {
        "club": club_out,
        "association_name": assoc or None,
        "season": await _season_info(chosen),
        "seasons": seasons,
        "teams": teams_out,
        "teams_count": len(teams),
        "players_count": int(players_count or 0),
        # recent/upcoming to podgląd (po 5); pełna lista sezonu i liczniki z niej - `matches`, `match_counts`.
        "recent_matches": recent,
        "upcoming_matches": upcoming,
        "today_matches": today,
        "matches": cards,
        "match_counts": R.match_counts(cards, now),
        "stats": record,
        "standings": await _standing_rows(team_ids, chosen),
        "top_scorers": await _scorers_for_teams(team_ids, chosen, 10),
    }


# ---------------------------------------------------------------------------
# Drużyna
# ---------------------------------------------------------------------------


@router.get("/teams/{team_id}/overview")
async def team_overview(team_id: str, season_id: str = "") -> dict[str, Any]:
    seasons_rows = await database.fetch_all(
        select(zprp_public_teams.c.season_id, zprp_public_teams.c.season_name)
        .where(zprp_public_teams.c.team_id == team_id).order_by(zprp_public_teams.c.season_name.desc())
    )
    if not seasons_rows:
        raise HTTPException(404, "Nie znaleziono drużyny")
    chosen = season_id.strip() or seasons_rows[0]["season_id"]
    team = await database.fetch_one(select(zprp_public_teams).where(and_(
        zprp_public_teams.c.team_id == team_id, zprp_public_teams.c.season_id == chosen)))
    if not team:
        raise HTTPException(404, "Nie znaleziono drużyny w tym sezonie")
    club = await database.fetch_one(select(zprp_public_clubs).where(zprp_public_clubs.c.club_id == team["club_id"])) if team["club_id"] else None
    now = TP.warsaw_now()

    roster_rows, stat_rows, match_rows, lineup_matches = await asyncio.gather(
        database.fetch_all(
            select(zprp_public_team_rosters, zprp_public_players)
            .join(zprp_public_players, zprp_public_players.c.player_id == zprp_public_team_rosters.c.player_id)
            .where(and_(zprp_public_team_rosters.c.team_id == team_id, zprp_public_team_rosters.c.season_id == chosen,
                        zprp_public_team_rosters.c.active.is_(True)))
            .order_by(zprp_public_players.c.last_name, zprp_public_players.c.first_name)
        ),
        database.fetch_all(
            select(
                MP.c.player_id, func.count().label("matches"),
                *[func.coalesce(func.sum(MP.c[c]), 0).label(c) for c in PLAYER_STAT_COLUMNS],
            )
            .join(M, M.c.match_id == MP.c.match_id)
            .where(and_(MP.c.team_id == team_id, M.c.season_id == chosen))
            .group_by(MP.c.player_id)
        ),
        database.fetch_all(
            select(*_card_cols()).where(and_(
                M.c.season_id == chosen, or_(M.c.home_team_id == team_id, M.c.away_team_id == team_id)
            )).order_by(M.c.scheduled_at)
        ),
        # Mianownik dyscypliny: mecze, w których drużyna ma skład w źródle.
        database.fetch_val(
            select(func.count(func.distinct(MP.c.match_id)))
            .join(M, M.c.match_id == MP.c.match_id)
            .where(and_(MP.c.team_id == team_id, M.c.season_id == chosen))
        ),
    )
    stats = {r["player_id"]: _dict(r) for r in stat_rows}
    roster = []
    for row in roster_rows:
        data = _dict(row)
        s = stats.get(data["player_id"], {})
        roster.append({
            **_public_player(data),
            "shirt_number": data.get("shirt_number"), "position_id": data.get("position_id"),
            "position": data.get("position"),
            "stats": {"matches": s.get("matches", 0), **{c: int(s.get(c) or 0) for c in PLAYER_STAT_COLUMNS}},
        })
    cards = await _cards(match_rows)
    recent, upcoming = _split_upcoming(cards, now)
    club_out = await corrections.apply_one("club", public_club(club)) if club else None
    await corrections.apply("player", roster)
    return {
        "team": await corrections.apply_one("team", public_team(team)),
        "club": club_out,
        "club_logo_url": club_out["logo_url"] if club_out else None,
        "season": await _season_info(chosen),
        "seasons": [_dict(r) for r in seasons_rows],
        "roster": roster,
        "roster_count": len(roster),
        "matches": cards,
        "match_counts": R.match_counts(cards, now),
        "upcoming_count": sum(1 for c in cards if R.is_upcoming(c, now)),
        "recent_matches": recent,
        "upcoming_matches": upcoming,
        "stats": R.team_record(cards, lambda side, m: m.get(f"{side}_team_id") == team_id),
        "standings": await _standing_rows([team_id], chosen),
        "top_scorers": await _scorers_for_teams([team_id], chosen, 10),
        "discipline": _team_discipline(stat_rows, int(lineup_matches or 0)),
    }


def _team_discipline(stat_rows: list[Any], matches: int) -> dict[str, Any]:
    """Kary drużyny w sezonie - po WSZYSTKICH zawodnikach z protokołów, nie tylko
    z aktywnej kadry (kto odszedł w trakcie, też łapał kary). `per_match` = None,
    gdy nie ma ani jednego meczu ze składem."""
    keys = ("two_minutes", "warnings", "disqualifications", "direct_red_cards")
    totals = {k: sum(int(_dict(r).get(k) or 0) for r in stat_rows) for k in keys}
    return {
        "matches": matches, **totals,
        "per_match": {k: round(totals[k] / matches, 2) for k in keys} if matches else None,
    }


# ---------------------------------------------------------------------------
# Zawodnik
# ---------------------------------------------------------------------------


_BEST_MATCH_FIELDS = ("home_team_name", "away_team_name", "home_team_id", "away_team_id", "scheduled_at",
                      "competition_name", "score_home", "score_away", "season_id", "player_team_id")


def _player_totals(rows: list[dict]) -> dict[str, Any]:
    total = {c: 0 for c in PLAYER_STAT_COLUMNS}
    best: Optional[dict] = None
    for r in rows:
        for c in PLAYER_STAT_COLUMNS:
            total[c] += int(r.get(c) or 0)
        if best is None or int(r.get("goals") or 0) > best["goals"]:
            best = {"goals": int(r.get("goals") or 0), "match_id": r.get("match_id"),
                    # Opis meczu z protokołu - karta rekordu nie zależy od tego, czy mecz jest wśród 10 ostatnich.
                    **{k: r.get(k) for k in _BEST_MATCH_FIELDS if r.get(k) is not None}}
    matches = len(rows)
    return {
        "matches": matches, **total,
        "goals_per_match": round(total["goals"] / matches, 2) if matches else None,
        "penalty_accuracy": round(total["penalty_goals"] / total["penalty_attempts"], 3) if total["penalty_attempts"] else None,
        "best_match": best if best and best["goals"] > 0 else None,
    }


@router.get("/players/{player_id}/overview")
async def player_overview(player_id: str) -> dict[str, Any]:
    player = await database.fetch_one(select(zprp_public_players).where(zprp_public_players.c.player_id == player_id))
    if not player:
        raise HTTPException(404, "Nie znaleziono zawodnika")
    roster_rows, line_rows = await asyncio.gather(
        database.fetch_all(
            select(
                zprp_public_team_rosters.c.team_id, zprp_public_team_rosters.c.season_id,
                zprp_public_team_rosters.c.shirt_number, zprp_public_team_rosters.c.position,
                zprp_public_teams.c.name.label("team_name"), zprp_public_teams.c.season_name,
                zprp_public_teams.c.category, zprp_public_teams.c.club_id,
                zprp_public_clubs.c.name.label("club_name"), zprp_public_clubs.c.logo_url.label("club_logo_url"),
            )
            .join(zprp_public_teams, and_(zprp_public_teams.c.team_id == zprp_public_team_rosters.c.team_id,
                                          zprp_public_teams.c.season_id == zprp_public_team_rosters.c.season_id))
            .outerjoin(zprp_public_clubs, zprp_public_clubs.c.club_id == zprp_public_teams.c.club_id)
            .where(and_(zprp_public_team_rosters.c.player_id == player_id, zprp_public_team_rosters.c.active.is_(True)))
            .order_by(func.length(zprp_public_team_rosters.c.season_id).desc(), zprp_public_team_rosters.c.season_id.desc())
        ),
        _player_lines(player_id),
    )
    lines = line_rows
    by_season: dict[str, list[dict]] = {}
    for line in lines:
        by_season.setdefault(line["season_id"] or "", []).append(line)
    # Nazwy sezonów z tabeli sezonów (nie tylko ze składów - mecz bez zgłoszenia też ma sezon).
    known = (await seasons_info())[0]
    season_names = {r["season_id"]: r["season_name"] for r in roster_rows}
    season_names.update({sid: info.get("name") for sid, info in known.items() if info.get("name")})

    def newest_first(sid: Optional[str]) -> tuple:
        # Rok startu z tabeli sezonów (identyfikatory ZPRP to liczby w tekście - „99” > „100”).
        return ((known.get(sid or "") or {}).get("start_year") or 0, len(sid or ""), sid or "")

    seasons = [
        {"season_id": sid, "season_name": season_names.get(sid), "team_ids": sorted({l["player_team_id"] for l in rows}),
         "teams": _line_teams(rows), **_player_totals(rows)}
        for sid, rows in sorted(by_season.items(), key=lambda kv: newest_first(kv[0]), reverse=True)
    ]
    roster_rows = sorted(roster_rows, key=lambda r: newest_first(r["season_id"]), reverse=True)
    recent = await _line_cards(lines[:10])
    teams_out = [_dict(r) for r in roster_rows]
    over = await corrections.active_overrides()
    for t in teams_out:
        club_patch = over.get("club", {}).get(str(t.get("club_id")), {})
        team_patch = over.get("team", {}).get(str(t.get("team_id")), {})
        if "name" in club_patch:
            t["club_name"] = club_patch["name"]
        if "logo_url" in club_patch:
            t["club_logo_url"] = club_patch["logo_url"]
        if "name" in team_patch:
            t["team_name"] = team_patch["name"]
    return {
        "player": await corrections.apply_one("player", _public_player(player)),
        "teams": teams_out,
        "totals": _player_totals(lines),
        "seasons": seasons,
        # Podgląd 10 ostatnich; pełna lista (bez limitu, też per sezon): GET /players/{id}/matches.
        "recent_matches": recent,
        "matches_count": len(lines),
        "seasons_count": len(seasons),
    }


async def _player_lines(player_id: str, season_id: Optional[str] = None) -> list[dict]:
    """Wszystkie wiersze protokołów zawodnika (najnowsze najpierw), opcjonalnie z jednego sezonu."""
    cond = [MP.c.player_id == player_id]
    if season_id:
        cond.append(M.c.season_id == season_id)
    rows = await database.fetch_all(
        select(*_card_cols(), *[MP.c[c] for c in PLAYER_STAT_COLUMNS], MP.c.team_id.label("player_team_id"),
               MP.c.shirt_number.label("player_shirt_number"))
        .join(M, M.c.match_id == MP.c.match_id)
        .where(and_(*cond)).order_by(M.c.scheduled_at.desc())
    )
    return [_dict(r) for r in rows]


def _line_teams(rows: list[dict]) -> list[dict]:
    """Drużyny zawodnika z protokołów sezonu: {team_id, team_name, matches} (nazwa ze strony meczu)."""
    out: dict[str, dict] = {}
    for line in rows:
        tid = line.get("player_team_id")
        if not tid:
            continue
        side = "home" if line.get("home_team_id") == tid else "away"
        entry = out.setdefault(tid, {"team_id": tid, "team_name": line.get(f"{side}_team_name"), "matches": 0})
        entry["matches"] += 1
    return sorted(out.values(), key=lambda t: -t["matches"])


async def _line_cards(lines: list[dict]) -> list[dict]:
    cards = await _cards([{k: v for k, v in line.items() if k in CARD_COLUMNS} for line in lines])
    for card, line in zip(cards, lines):
        card["player_line"] = {c: line.get(c) for c in PLAYER_STAT_COLUMNS}
        card["player_team_id"] = line["player_team_id"]
    return cards


@router.get("/players/{player_id}/matches")
async def player_matches(player_id: str, season_id: str = "") -> dict[str, Any]:
    """Wszystkie mecze zawodnika z protokołów (bez limitu) w zakresie: cała kariera
    albo `season_id`. `totals` liczone z tej samej listy, więc licznik zakładki, kafle
    statystyk i lista zawsze się zgadzają."""
    exists = await database.fetch_val(select(zprp_public_players.c.player_id).where(zprp_public_players.c.player_id == player_id))
    if not exists:
        raise HTTPException(404, "Nie znaleziono zawodnika")
    sid = season_id.strip() or None
    lines = await _player_lines(player_id, sid)
    return {
        "player_id": player_id,
        "season_id": sid,
        "season": await _season_info(sid),
        "count": len(lines),
        "totals": _player_totals(lines),
        "teams": _line_teams(lines),
        "matches": await _line_cards(lines),
    }


# ---------------------------------------------------------------------------
# Mecz
# ---------------------------------------------------------------------------


@router.post("/matches/{match_id}/refresh")
async def match_refresh(match_id: str) -> dict[str, Any]:
    """Odświeża mecz z ZPRP (limit 1 na 2 min na mecz); błąd ZPRP nie psuje odpowiedzi."""
    from app.zprp_public import friendly_rules as FRR
    from app.zprp_public.ondemand import refresh_match

    if FRR.is_friendly_id(match_id):
        return {"refreshed": False, "changed": False, "throttled": False, "friendly": True}
    exists = await database.fetch_one(select(M.c.match_id).where(M.c.match_id == match_id))
    if not exists:
        raise HTTPException(404, "Nie znaleziono meczu")
    return await refresh_match(match_id)


async def _venue_payload(m: dict) -> dict[str, Any]:
    """Hala meczu; `lat`/`lon` tylko z adresu hali (geokoder ulic, `coords_precision:
    "address"`) - bez niego puste, klient bierze punkt miasta z /venues/{key} albo /map."""
    venue: dict[str, Any] = {k: m.get(f"venue_{k}") for k in ("name", "city", "street", "number", "capacity")}
    city = R.display_city(venue["city"]) if venue.get("city") else None
    exact = await geocode.venue_point(city, venue.get("street"), venue.get("number")) if city else None
    venue["lat"], venue["lon"] = (exact["lat"], exact["lon"]) if exact else (None, None)
    venue["coords_precision"] = "address" if exact else None
    return venue


@router.get("/matches/{match_id}/overview")
async def match_overview(match_id: str) -> dict[str, Any]:
    from app.zprp_public import friendly as FR, friendly_rules as FRR

    if FRR.is_friendly_id(match_id):
        return await FR.overview(match_id)
    match = await database.fetch_one(select(M).where(M.c.match_id == match_id))
    if not match:
        raise HTTPException(404, "Nie znaleziono meczu")
    fresh = (await freshness_inputs([str(match_id)])).get(str(match_id))
    details_pending = await ensure_details(match, fresh)
    if not details_pending:
        match = await database.fetch_one(select(M).where(M.c.match_id == match_id)) or match
    m = RP.clean_match_officials({k: v for k, v in _dict(match).items() if k not in {"source_hash", "source_json"}})
    await corrections.apply_one("match", m)
    await enrich_matches([m])
    clubs = await _club_lookup({m.get("home_club_id"), m.get("away_club_id")})

    def side(prefix: str) -> dict:
        club = clubs.get(m.get(f"{prefix}_club_id")) or {}
        return {
            "team_id": m.get(f"{prefix}_team_id"), "team_name": m.get(f"{prefix}_team_name"),
            "club_id": m.get(f"{prefix}_club_id"), "club_name": club.get("name"),
            "logo_url": club.get("logo_url"), "city": club.get("city"),
            "score": m.get(f"score_{prefix}"), "halftime": m.get(f"halftime_{prefix}"),
            "shootout": m.get(f"shootout_{prefix}"),
        }

    player_rows, staff_rows = await asyncio.gather(
        database.fetch_all(
            select(MP, zprp_public_players).join(zprp_public_players, zprp_public_players.c.player_id == MP.c.player_id)
            .where(MP.c.match_id == match_id).order_by(MP.c.side, MP.c.goals.desc())
        ),
        database.fetch_all(
            select(zprp_public_match_staff.c.team_id, zprp_public_match_staff.c.person_id, zprp_public_match_staff.c.side,
                   zprp_public_match_staff.c.first_name, zprp_public_match_staff.c.last_name,
                   zprp_public_match_staff.c.role, zprp_public_match_staff.c.function,
                   zprp_public_match_staff.c.license, zprp_public_match_staff.c.source_json)
            .where(zprp_public_match_staff.c.match_id == match_id)
        ),
    )
    lineups: dict[str, list[dict]] = {"home": [], "away": []}
    for row in player_rows:
        d = _dict(row)
        lineups.setdefault(d["side"], []).append({
            **_public_player(d),
            **{k: d.get(k) for k in ("team_id", "side", "shirt_number", "position", *PLAYER_STAT_COLUMNS)},
            **MR.penalty_fields(d.get("warnings"), d.get("two_minutes"), d.get("disqualifications"), d.get("direct_red_cards")),
        })
    staff_items = [MR.staff_view(_dict(r)) for r in staff_rows]
    # Zabezpieczenie: stare wiersze mogły powstać ze składami zamienionymi stronami przez źródło.
    sums = {k: sum(int(p.get("goals") or 0) for p in v) for k, v in lineups.items()}
    sc_h, sc_a = m.get("score_home"), m.get("score_away")
    if MR.lineups_swapped(sums["home"], sums["away"], sc_h, sc_a):
        lineups = {"home": lineups["away"], "away": lineups["home"]}
        for key, tid in (("home", m.get("home_team_id")), ("away", m.get("away_team_id"))):
            for p in lineups[key]:
                p["side"] = key
                if tid:
                    p["team_id"] = tid
        for it in staff_items:
            if it.get("side") in ("home", "away"):
                it["side"] = "away" if it["side"] == "home" else "home"
        sums = {"home": sums["away"], "away": sums["home"]}
    # Protokół ZPRP niepełny (sekretarz jeszcze wysyła albo portal nie zdążył pobrać):
    # strona bez składu w ZPRP bierze numery i statystyki z protokołu elektronicznego,
    # nazwiska wyłącznie z publicznego ZPRP (proel_lineup_rules). Komplet w ZPRP = tylko ZPRP.
    # Wynik WYŁĄCZNIE z ZPRP (wiersz z bazy): karta może mieć już wynik z ProEla (`score_source`).
    zs_h, zs_a = match["score_home"], match["score_away"]
    complete = lineups_complete(len(lineups["home"]), len(lineups["away"]), zs_h, zs_a, sums["home"], sums["away"])
    fallback = None if complete else await proel_fallback_for(m)
    sources = PL.choose_sources(lineups, fallback["lineups"] if fallback else None, complete)
    zprp_players = [p for side_list in lineups.values() for p in side_list]
    zprp_staff = list(staff_items)
    if fallback:
        for key in PL.SIDES:
            if sources[key] == "proel":
                lineups[key] = fallback["lineups"][key]
                staff_items = [it for it in staff_items if it.get("side") != key] + [
                    it for it in fallback["staff"] if it.get("side") == key]
        sums = {k: sum(int(p.get("goals") or 0) for p in v) for k, v in lineups.items()}
    lineups_score = None
    if zs_h is None or zs_a is None:
        # Ten sam wynik co karta meczu (enrich: `score_source == "proel"`), a gdy jej zapas nie zadziałał - z protokołu tutaj.
        if m.get("score_source") == "proel" and sc_h is not None and sc_a is not None:
            lineups_score = {"home": int(sc_h), "away": int(sc_a)}
        elif fallback and fallback.get("score"):
            lineups_score = fallback["score"]
    goals_h, goals_a = (lineups_score["home"], lineups_score["away"]) if lineups_score else (sc_h, sc_a)
    hot = not complete and in_hot_window(
        match_moment(m.get("played_at"), m.get("scheduled_at")), TP.utc_now(), (fresh or {}).get("proel_done_at"),
        TP.has_kickoff_time(m.get("played_at") or m.get("scheduled_at")),
    )
    # Dotychczasowe spotkania tych drużyn (po klubach - id drużyn zmieniają się z sezonem).
    h2h_rows = []
    if m.get("home_club_id") and m.get("away_club_id"):
        pair = {m["home_club_id"], m["away_club_id"]}
        h2h_cond = [M.c.match_id != match_id, M.c.home_club_id.in_(pair), M.c.away_club_id.in_(pair),
                    M.c.score_home.is_not(None)]
        # Tylko ta sama kategoria i płeć co bieżący mecz (seniorzy nie mieszają się z juniorami).
        C = zprp_public_competitions
        if m.get("competition_category") or m.get("competition_gender"):
            kind = [cond for cond in (
                (C.c.category == m["competition_category"]) if m.get("competition_category") else None,
                (C.c.gender == m["competition_gender"]) if m.get("competition_gender") else None,
            ) if cond is not None]
            h2h_cond.append(M.c.competition_id.in_(select(C.c.competition_id).where(and_(*kind))))
        elif m.get("competition_name"):
            h2h_cond.append(M.c.competition_name == m["competition_name"])
        h2h_rows = await database.fetch_all(
            select(*_card_cols()).where(and_(*h2h_cond)).order_by(M.c.scheduled_at.desc())
        )
        # Tylko te dwie drużyny (nie inne drużyny tych klubów, nie mecz klubu z samym sobą).
        h2h_rows = R.h2h_between(
            [_dict(r) for r in h2h_rows],
            {"club_id": m.get("home_club_id"), "team_id": m.get("home_team_id"), "name": m.get("home_team_name")},
            {"club_id": m.get("away_club_id"), "team_id": m.get("away_team_id"), "name": m.get("away_team_name")},
        )[:5]
    team_ids = [t for t in (m.get("home_team_id"), m.get("away_team_id")) if t]
    standing = [r for r in await _standing_rows(team_ids, m.get("season_id")) if r["competition_id"] == m.get("competition_id")]
    # Jedna tabela: drużyny bywają w kilku (faza zasadnicza i grupa „Miejsca 1-6”).
    standing = TG.rows_for_match(standing, m.get("round_id"), team_ids)
    officials = RP.match_officials(m)
    status = _status(m)
    # Czasy kar z protokołu BAZA tylko dla wierszy ZPRP - skład z ProEla ma je już wpisane.
    m["times_source"] = await attach_protocol_times(
        m, [p for p in zprp_players if p.get("side") in sources and sources[p["side"]] != "proel"],
        [it for it in zprp_staff if sources.get(it.get("side")) != "proel"],
    )
    if fallback and "proel" in sources.values():
        m["times_source"] = m["times_source"] or "baza_protocol"
    return {
        "match": m,
        "status": status,
        "home": side("home"),
        "away": side("away"),
        "venue": await _venue_payload(m),
        "officials": officials,
        "lineups": lineups,
        # False = źródło nie podało bramek zawodników (front pokazuje "brak danych", nie 0).
        "lineups_goals_known": MR.goals_known(sums["home"], sums["away"], goals_h, goals_a),
        # Skład z protokołu elektronicznego, póki ZPRP go nie opublikuje (na stronę: zprp | proel | null).
        "lineups_source": sources,
        "lineups_complete": complete,
        # True = mecz świeżo po syrenie, protokół ZPRP niepełny - serwer dociąga go co kilka minut.
        "lineups_refresh": bool(hot),
        # Wynik z zakończonego protokołu ProEl, gdy ZPRP jeszcze go nie podał (tylko do sum składów).
        "lineups_score": lineups_score,
        "staff": staff_items,
        "head_to_head": await _cards(h2h_rows),
        "standings": standing,
        # Źródło nie udostępnia przebiegu meczu (bramki w czasie) - tylko statystyki zawodników.
        "events": [],
        "events_available": False,
        "details_pending": bool(details_pending),
    }


# ---------------------------------------------------------------------------
# Rozgrywki - terminarz wg kolejek
# ---------------------------------------------------------------------------


@router.get("/competitions/{competition_id}/schedule")
async def competition_schedule(competition_id: str, team_id: str = "") -> dict[str, Any]:
    competition = await database.fetch_one(
        select(zprp_public_competitions.c.competition_id, zprp_public_competitions.c.name,
               zprp_public_competitions.c.season_id, zprp_public_competitions.c.gender,
               zprp_public_competitions.c.category)
        .where(zprp_public_competitions.c.competition_id == competition_id)
    )
    if not competition:
        raise HTTPException(404, "Nie znaleziono rozgrywek")
    conditions = [M.c.competition_id == competition_id]
    if team_id:
        conditions.append(or_(M.c.home_team_id == team_id, M.c.away_team_id == team_id))
    rounds, matchdays, match_rows = await asyncio.gather(
        database.fetch_all(select(zprp_public_rounds.c.round_id, zprp_public_rounds.c.name)
                           .where(zprp_public_rounds.c.competition_id == competition_id)),
        database.fetch_all(
            select(zprp_public_matchdays.c.matchday_id, zprp_public_matchdays.c.round_id, zprp_public_matchdays.c.number,
                   zprp_public_matchdays.c.sequence, zprp_public_matchdays.c.name, zprp_public_matchdays.c.starts_on,
                   zprp_public_matchdays.c.ends_on)
            .join(zprp_public_rounds, zprp_public_rounds.c.round_id == zprp_public_matchdays.c.round_id)
            .where(zprp_public_rounds.c.competition_id == competition_id).order_by(zprp_public_matchdays.c.sequence)
        ),
        database.fetch_all(select(*_card_cols()).where(and_(*conditions)).order_by(M.c.scheduled_at)),
    )
    cards = await _cards(match_rows)
    return await _schedule_payload(competition, rounds, matchdays, cards, team_id)


async def _schedule_payload(competition, rounds, matchdays, cards, team_id) -> dict[str, Any]:
    # `matchday_id` nie jest w kartach (lżejsze), dociągamy mapę jednym zapytaniem.
    ids = [c["match_id"] for c in cards]
    day_of: dict[str, Optional[str]] = {}
    if ids:
        rows = await database.fetch_all(select(M.c.match_id, M.c.matchday_id, M.c.round_id).where(M.c.match_id.in_(ids)))
        day_of = {r["match_id"]: r["matchday_id"] for r in rows}
    days_by_round: dict[str, list[dict]] = {}
    known_days = set()
    for d in matchdays:
        day = {**_dict(d), "matches": []}
        known_days.add(day["matchday_id"])
        days_by_round.setdefault(day["round_id"], []).append(day)
    day_index = {d["matchday_id"]: d for days in days_by_round.values() for d in days}
    unassigned = []
    for card in cards:
        did = day_of.get(card["match_id"])
        if did in day_index:
            day_index[did]["matches"].append(card)
        else:
            unassigned.append(card)
    for day in day_index.values():
        # W dniu: mecze z godziną przed „do ustalenia" (godzina z ProEla mogła dojść na karcie).
        day["matches"].sort(key=lambda c: TP.kickoff_sort_key(c.get("scheduled_at")))
        # „Kolejka 8" zamiast „Seria 8", zakres dat i liczniki (pola addytywne, surowe zostają).
        ROUNDS.decorate_matchday(day, day["matches"])
    out_rounds = []
    for r in rounds:
        days = [d for d in days_by_round.get(r["round_id"], []) if d["matches"] or not team_id]
        out_rounds.append({"round_id": r["round_id"], "name": r["name"], "matchdays": days})
    return {"competition": _dict(competition), "rounds": out_rounds, "unassigned": unassigned, "count": len(cards)}


# ---------------------------------------------------------------------------
# Wyszukiwarka globalna
# ---------------------------------------------------------------------------


_REF_INDEX: dict[str, Any] = {"at": 0.0, "rows": []}
_REF_TTL = 600


def invalidate_caches() -> None:
    """Zmiana obsady/wyniku: zapomnij indeks sędziów i gotowe mapy."""
    _REF_INDEX.update(at=0.0)  # zostaje stary indeks, odświeży się w tle
    _SEARCH_CACHE.clear()
    _map_cache.clear()
    _nodes_cache.update(at=0.0, index={})
    from app.zprp_public import extras

    extras._cache.clear()  # indeks hal, rekordy, strzelcy


def _clean_ref_name(raw: str) -> str:
    """Nazwisko z ZPRP bywa dopełnione spacjami i znacznikiem na końcu ("KOWALCZYK Jan          O").
    Znacznik odcięty tylko, gdy stoi za długim odstępem; reszta spacji zwinięta do jednej."""
    s = re.sub(r"\s{2,}\S\s*$", "", raw or "")
    return re.sub(r"\s+", " ", s).strip()


def _match_referees(rows: list[dict], q: str, limit: int) -> list[dict]:
    """Sędziowie pasujący do frazy: wszystkie słowa frazy w nazwisku, bez wielkości liter i ogonków.
    Najpierw nazwisko zaczynające się od frazy, potem więcej meczów."""
    tokens = [t for t in MR._fold(q).split("-") if t]
    if not tokens:
        return []
    hits = []
    for r in rows:
        folded = r.get("_folded") or MR._fold(r["name"])
        parts = folded.split("-")
        if all(any(p.startswith(t) or t in p for p in parts) for t in tokens):
            starts = folded.startswith(tokens[0]) or any(p.startswith(tokens[0]) for p in parts[:1])
            hits.append((0 if starts else 1, -r["matches"], r))
    hits.sort(key=lambda x: x[:2])
    return [h[2] for h in hits[:limit]]


async def _referee_match_totals() -> dict[str, int]:
    """Mecze sędziego w całej karierze: różne mecze z jego id na którejkolwiek pozycji obsady
    (para, delegaci, stolik), także te bez nazwiska w terminarzu - ta sama definicja co profil
    (`career.matches`)."""
    pairs = union(*(
        select(M.c.match_id, M.c[idc].label("rid")).where(and_(M.c[idc].isnot(None), M.c[idc] != ""))
        for idc, _ in RP.OFFICIAL_SLOTS
    )).subquery()
    rows = await database.fetch_all(select(pairs.c.rid, func.count().label("n")).group_by(pairs.c.rid))
    return {r["rid"]: int(r["n"]) for r in rows}


def note_referee_total(referee_id: str, matches: int) -> None:
    """Profil policzył karierę na świeżo: indeks wyszukiwarki pokaże tę samą liczbę od razu."""
    for row in _REF_INDEX["rows"]:
        if row["referee_id"] == referee_id:
            row["matches"] = matches


async def _build_referee_index() -> list[dict]:
    acc: dict[str, dict] = {}
    marked: dict[str, int] = {}  # mecze numeru przy znaczniku braku obsady („--- ---")
    for idc, nmc in RP.OFFICIAL_SLOTS:
        rows = await database.fetch_all(
            select(M.c[idc].label("rid"), M.c[nmc].label("rname"), func.count().label("n"))
            .where(and_(M.c[idc].isnot(None), M.c[idc] != "", M.c[nmc].isnot(None), M.c[nmc] != ""))
            .group_by(M.c[idc], M.c[nmc])
        )
        for r in rows:
            name = _clean_ref_name(r["rname"])
            if RP.is_placeholder_referee(r["rid"], name) or RP.is_placeholder_id(r["rid"]):
                marked[r["rid"]] = marked.get(r["rid"], 0) + int(r["n"])
                continue
            e = acc.setdefault(r["rid"], {"referee_id": r["rid"], "name": name, "matches": 0, "_best": 0})
            e["matches"] += int(r["n"])
            if int(r["n"]) > e["_best"]:
                e["_best"], e["name"] = int(r["n"]), name
    # Numer, przy którym znaczniki przeważają (wspólny numer placeholdera), nie jest sędzią.
    for rid in [rid for rid, e in acc.items() if marked.get(rid, 0) >= e["matches"]]:
        acc.pop(rid)
    # Suma po nazwiskach gubiła mecze bez nazwiska w terminarzu - liczba meczów z samego id.
    totals = await _referee_match_totals()
    for rid, e in acc.items():
        e["matches"] = totals.get(rid, e["matches"])
    out = [{k: v for k, v in e.items() if k != "_best"} for e in acc.values()]
    for e in out:  # złożone raz, żeby fraza nie składała nazwisk przy każdym żądaniu
        e["_folded"] = MR._fold(e["name"])
    return out


_REF_BUILDING: Optional["asyncio.Task"] = None


async def _refresh_referees() -> None:
    global _REF_BUILDING
    try:
        _REF_INDEX.update(at=time.time(), rows=await _build_referee_index())
    except Exception:  # noqa: BLE001 - zostaje poprzedni indeks
        pass
    finally:
        _REF_BUILDING = None


def _kick_referees() -> None:
    global _REF_BUILDING
    if _REF_BUILDING is None:
        _REF_BUILDING = asyncio.ensure_future(_refresh_referees())


async def _referee_index() -> list[dict]:
    """Indeks sędziów żyje w tle: żądanie nigdy na niego nie czeka (zimny start = pusta lista,
    rozgrzewka z `warm_search`). Przeterminowany wraca od razu, a odświeża się w tle."""
    if not _REF_INDEX["rows"] or time.time() - _REF_INDEX["at"] >= _REF_TTL:
        _kick_referees()
    return _REF_INDEX["rows"]


async def warm_search() -> None:
    """Start serwera: zbuduj indeks sędziów i pierwszą mapę, zanim ktoś wpisze pierwszą literę."""
    await _refresh_referees()
    try:
        await _cached_map(await _resolve_season())
    except Exception:  # noqa: BLE001
        pass


# Krótki cache gorących fraz: paleta pyta o każdy prefiks, a ten sam wpis wraca często.
_SEARCH_CACHE: dict[tuple, tuple[float, dict]] = {}
_SEARCH_TTL = 20.0
_SEARCH_MAX = 400
_CITY_IDX: dict[str, Any] = {"src": None, "rows": []}
_SEASON_CACHE: dict[str, Any] = {"at": 0.0, "id": None}


async def _current_season() -> Optional[str]:
    if time.time() - _SEASON_CACHE["at"] > 300:
        _SEASON_CACHE.update(at=time.time(), id=await _resolve_season())
    return _SEASON_CACHE["id"]


def _city_rows(map_payload: dict) -> list[tuple[dict, list[str]]]:
    """Miasta z już znormalizowanymi nazwami (raz na wersję mapy)."""
    cities = map_payload["cities"]
    if _CITY_IDX["src"] is not cities:
        _CITY_IDX.update(
            src=cities,
            rows=[(c, [normalize_city_key(n) for n in [c["city"], *c.get("aliases", [])]]) for c in cities],
        )
    return _CITY_IDX["rows"]


async def _match_by_number(q: str, limit: int, season: Optional[str]) -> list[Any]:
    keys = SR.variants(q)
    folded = func.lower(func.replace(M.c.match_code, " ", ""))
    cond = or_(*[folded.like(k.replace("%", "").replace("_", r"\_") + "%") for k in keys])
    rows = await database.fetch_all(
        select(*_card_cols()).where(and_(M.c.match_code.isnot(None), cond))
        .order_by(M.c.scheduled_at.desc()).limit(120)
    )
    ranked = SR.rank([_dict(r) for r in rows], q, current_season=season)
    return ranked[: max(limit, 10)]


@router.get("/search/global")
async def search_global(
    q: str = Query(..., min_length=2),
    limit_per_type: int = Query(8, ge=1, le=25),
    response: Response = None,  # type: ignore[assignment]
) -> dict[str, Any]:
    t0 = time.perf_counter()
    ckey = (q.strip().lower(), limit_per_type)
    hit = _SEARCH_CACHE.get(ckey)
    if hit and time.time() - hit[0] < _SEARCH_TTL:
        if response is not None:
            response.headers["X-Search-Ms"] = "0"
        return hit[1]
    out = await _search_global(q, limit_per_type)
    if len(_SEARCH_CACHE) >= _SEARCH_MAX:
        _SEARCH_CACHE.clear()
    _SEARCH_CACHE[ckey] = (time.time(), out)
    if response is not None:
        response.headers["X-Search-Ms"] = str(int((time.perf_counter() - t0) * 1000))
    return out


async def _search_global(q: str, limit_per_type: int) -> dict[str, Any]:
    like = f"%{q.strip()}%"
    by_number = SR.looks_like_number(q)
    season = await _current_season()
    team_matches = (
        database.fetch_all(
            select(*_card_cols()).where(or_(M.c.home_team_name.ilike(like), M.c.away_team_name.ilike(like)))
            .order_by(M.c.scheduled_at.desc()).limit(limit_per_type)
        )
        if "/" not in q
        else _empty()
    )
    base, match_rows, num_rows, map_payload = await asyncio.gather(
        base_search(q=q, limit_per_type=limit_per_type),
        team_matches,
        _match_by_number(q, limit_per_type, season) if by_number else _empty(),
        _cached_map(season),
    )
    referees = _match_referees(await _referee_index(), q, limit_per_type)
    needle = normalize_city_key(q)
    cities = []
    for c, names in _city_rows(map_payload):
        if any(needle in n for n in names):
            starts = any(n.startswith(needle) for n in names)
            cities.append((0 if starts else 1, -c["clubs_count"], c))
    cities.sort(key=lambda x: x[:2])
    # Trafienia po numerze idą pierwsze, bez dubli z wyszukiwania po nazwie drużyny.
    num_ids = {r["match_id"] for r in num_rows}
    merged = [*num_rows, *[r for r in match_rows if r["match_id"] not in num_ids]]
    cards = await _cards(merged)
    for card in cards:
        card["by_number"] = card["match_id"] in num_ids
    return {
        **base,
        "cities": [
            {k: c[k] for k in ("key", "city", "lat", "lon", "voivodeship", "clubs_count", "teams_count", "matches_today")}
            for _, _, c in cities[:limit_per_type]
        ],
        "matches": cards,
        "referees": [{k: v for k, v in r.items() if not k.startswith("_")} for r in referees],
    }


async def _empty() -> list:
    return []


# ---------------------------------------------------------------------------
# Porównywarka
# ---------------------------------------------------------------------------

COMPARE_TYPES = {"club", "team", "player"}
# Bilans w czterech stanach (Z/Zk/Pk/P) - remisu w piłce ręcznej nie ma. Pola
# `wins`/`draws`/`losses` nadal są w `metrics` (zgodność), ale nie jako metryki.
RECORD_METRICS = ["played", "wins_regular", "wins_shootout", "losses_shootout", "losses_regular",
                  "goals_for", "goals_against", "goal_difference", "avg_goals_for", "avg_goals_against", "win_rate"]
PLAYER_METRICS = ["matches", "goals", "goals_per_match", "penalty_goals", "penalty_accuracy", "two_minutes",
                  "warnings", "disqualifications"]


@router.get("/compare")
async def compare(
    type: str = Query(..., description="club | team | player"),
    ids: str = Query(..., description="do 4 identyfikatorów po przecinku"),
    season_id: str = "",
) -> dict[str, Any]:
    if type not in COMPARE_TYPES:
        raise HTTPException(400, "type musi być jednym z: club, team, player")
    wanted = list(dict.fromkeys(i.strip() for i in ids.split(",") if i.strip()))
    if not 2 <= len(wanted) <= 4:
        raise HTTPException(400, "Podaj od 2 do 4 identyfikatorów")
    season = await _resolve_season(season_id) if type != "player" or season_id else None
    items: list[dict] = []
    for ident in wanted:
        if type == "club":
            items.append(await _compare_club(ident, season))
        elif type == "team":
            items.append(await _compare_team(ident, season))
        else:
            items.append(await _compare_player(ident, season))
    missing = [w for w, i in zip(wanted, items) if i is None]
    items = [i for i in items if i is not None]
    metrics = RECORD_METRICS + (["teams_count", "players_count"] if type == "club" else
                                ["players_count", "position", "points", "top_scorer_goals"] if type == "team" else [])
    if type == "player":
        metrics = PLAYER_METRICS
    metrics = [m for m in metrics if m != "position"]
    scale = R.normalise_for_radar(items, metrics)
    return {"type": type, "season_id": season, "metrics": metrics, "max": scale["max"], "items": items, "missing": missing}


async def _compare_club(club_id: str, season: Optional[str]) -> Optional[dict]:
    club = await database.fetch_one(select(zprp_public_clubs).where(zprp_public_clubs.c.club_id == club_id))
    if not club:
        return None
    rows = await database.fetch_all(
        select(*_card_cols()).where(and_(M.c.season_id == season, or_(M.c.home_club_id == club_id, M.c.away_club_id == club_id)))
    )
    team_ids = [r["team_id"] for r in await database.fetch_all(
        select(zprp_public_teams.c.team_id).where(and_(zprp_public_teams.c.club_id == club_id, zprp_public_teams.c.season_id == season)))]
    players = await database.fetch_val(
        select(func.count(func.distinct(zprp_public_team_rosters.c.player_id))).where(and_(
            zprp_public_team_rosters.c.season_id == season, zprp_public_team_rosters.c.team_id.in_(team_ids or [""]),
            zprp_public_team_rosters.c.active.is_(True))))
    record = R.team_record([_dict(r) for r in rows], lambda side, m: m.get(f"{side}_club_id") == club_id)
    return {"id": club_id, "name": club["name"], "logo_url": club["logo_url"], "subtitle": club["city"],
            "metrics": {**record, "teams_count": len(team_ids), "players_count": int(players or 0)}}


async def _compare_team(team_id: str, season: Optional[str]) -> Optional[dict]:
    team = await database.fetch_one(select(zprp_public_teams).where(and_(
        zprp_public_teams.c.team_id == team_id, zprp_public_teams.c.season_id == season)))
    if not team:
        return None
    rows = await database.fetch_all(
        select(*_card_cols()).where(and_(M.c.season_id == season, or_(M.c.home_team_id == team_id, M.c.away_team_id == team_id)))
    )
    club = await database.fetch_one(select(zprp_public_clubs.c.logo_url).where(zprp_public_clubs.c.club_id == team["club_id"])) if team["club_id"] else None
    players = await database.fetch_val(
        select(func.count()).select_from(zprp_public_team_rosters).where(and_(
            zprp_public_team_rosters.c.team_id == team_id, zprp_public_team_rosters.c.season_id == season,
            zprp_public_team_rosters.c.active.is_(True))))
    standings = await _standing_rows([team_id], season)
    scorers = await _scorers_for_teams([team_id], season, 1)
    record = R.team_record([_dict(r) for r in rows], lambda side, m: m.get(f"{side}_team_id") == team_id)
    best = min(standings, key=lambda s: s["position"] or 999, default=None)
    return {"id": team_id, "name": team["name"], "logo_url": club["logo_url"] if club else None,
            "subtitle": team["season_name"],
            "position": best["position"] if best else None,
            "metrics": {**record, "players_count": int(players or 0), "points": best["points"] if best else None,
                        "top_scorer_goals": int(scorers[0]["goals"]) if scorers else 0}}


async def _compare_player(player_id: str, season: Optional[str]) -> Optional[dict]:
    player = await database.fetch_one(select(zprp_public_players).where(zprp_public_players.c.player_id == player_id))
    if not player:
        return None
    query = (
        select(MP.c.match_id, *[MP.c[c] for c in PLAYER_STAT_COLUMNS])
        .join(M, M.c.match_id == MP.c.match_id).where(MP.c.player_id == player_id)
    )
    if season:
        query = query.where(M.c.season_id == season)
    rows = [_dict(r) for r in await database.fetch_all(query)]
    return {"id": player_id, "name": f"{player['first_name']} {player['last_name']}", "logo_url": player["photo_url"],
            "subtitle": str(player["birth_year"]) if player["birth_year"] else None,
            "metrics": _player_totals(rows)}
