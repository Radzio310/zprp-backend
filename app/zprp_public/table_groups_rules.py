"""Podział jednej tabeli ZPRP na grupy fazy końcowej.

ZPRP potrafi oddać pod jednym `tabela_id` drużyny z dwóch (albo więcej) grup
ostatniej fazy - np. Śląska Liga Juniorów Młodszych 2026/27: po rundach
„Grupa A/B” liga dzieli się na „Miejsca 1-6” i „Miejsca 7-12”. Strona ZPRP
pokazuje wtedy dwie tabele po 6 drużyn, a my zapisywaliśmy jedną na 12
(zgłoszenie 02.12.2026).

Grupy bierzemy z meczów: runda, w której grają wyłącznie drużyny tej tabeli.
Grupa to mini-liga: co najmniej 3 drużyny i mecze w co najmniej 3 różnych dniach.
Turniej jednego dnia (ligi turniejowe, rozgrywki regionalne) i para pucharowa nie
są grupą - tam tabela ZPRP jest jedna, zbiorcza dla wszystkich turniejów. Szukamy najpóźniejszego
zestawu rund o rozłącznych składach, który pokrywa CAŁĄ tabelę. Nie ma takiego
zestawu (jedna grupa, faza zasadnicza z tym samym składem) - tabela zostaje jedna.
Czyste funkcje, bez bazy.
"""

from __future__ import annotations

from typing import Dict, Iterable, List, Optional, Set, Tuple


#: Grupa = mini-liga, nie turniej jednego dnia ani para pucharowa.
MIN_TEAMS = 3
MIN_DAYS = 3


def round_teams(matches: Iterable[dict]) -> Dict[str, dict]:
    """round_id -> {"teams": {team_id}, "days": {dzień}, "last": najpóźniejszy termin (ISO) albo ""}."""
    out: Dict[str, dict] = {}
    for m in matches:
        rid = str(m.get("round_id") or "")
        home = str(m.get("home_team_id") or "")
        away = str(m.get("away_team_id") or "")
        if not rid or not home or not away:
            continue
        item = out.setdefault(rid, {"teams": set(), "days": set(), "last": ""})
        item["teams"].update((home, away))
        when = m.get("scheduled_at")
        when = when.isoformat() if hasattr(when, "isoformat") else str(when or "")
        if when:
            item["days"].add(when[:10])
        if when > item["last"]:
            item["last"] = when
    return out


def split_groups(table_team_ids: List[str], rounds: Dict[str, dict]) -> Dict[str, str]:
    """team_id -> round_id grupy. Pusty słownik = tabela się nie dzieli."""
    table: Set[str] = {str(t) for t in table_team_ids if t}
    if len(table) < 4:
        return {}
    candidates: List[Tuple[str, str, Set[str]]] = [
        (rid, info["last"], set(info["teams"]))
        for rid, info in rounds.items()
        if MIN_TEAMS <= len(info["teams"]) < len(table)
        and len(info.get("days") or ()) >= MIN_DAYS
        and set(info["teams"]) <= table
    ]
    # Najpóźniejsze rundy najpierw: faza końcowa wygrywa z wcześniejszymi grupami.
    candidates.sort(key=lambda c: (c[1], c[0]), reverse=True)
    chosen: List[Tuple[str, Set[str]]] = []
    covered: Set[str] = set()
    for rid, _last, teams in candidates:
        if teams & covered:
            continue
        chosen.append((rid, teams))
        covered |= teams
        if covered == table:
            break
    if covered != table or len(chosen) < 2:
        return {}
    return {tid: rid for rid, teams in chosen for tid in teams}


def group_rows(rows: List[dict], rounds: Dict[str, dict]) -> List[Tuple[str, int, dict]]:
    """[(group_id, pozycja w grupie, wiersz)] w kolejności źródła.

    Kolejność w grupie = kolejność ZPRP w całej tabeli (te same kryteria), więc
    wystarczy przenumerować. Bez podziału: group_id "" i pozycje 1..n.
    """
    groups = split_groups([str(r.get("ID_zespoly") or "") for r in rows], rounds)
    counter: Dict[str, int] = {}
    out: List[Tuple[str, int, dict]] = []
    for r in rows:
        gid: Optional[str] = groups.get(str(r.get("ID_zespoly") or "")) if groups else ""
        gid = gid or ""
        counter[gid] = counter.get(gid, 0) + 1
        out.append((gid, counter[gid], r))
    return out


def table_label(team_ids: Iterable[str], rounds: Dict[str, dict], names: Dict[str, str]) -> Optional[str]:
    """Podpis tabeli bez podziału z nazw rund, w których gra dokładnie ten skład.

    „Grupa A - Runda I” + „Grupa A - Runda II” -> „Grupa A”. Brak takich rund
    albo nazwy bez wspólnego początku -> None (klient zostaje przy „Grupa N”).
    """
    table = {str(t) for t in team_ids if t}
    own = sorted({names.get(rid, "").strip() for rid, info in rounds.items() if set(info["teams"]) == table} - {""})
    if not own:
        return None
    if len(own) == 1:
        return own[0]
    # Wspólne CAŁE człony („Grupa A - Runda I” i „... Runda II” -> „Grupa A”),
    # nie wspólne litery (wtedy „Runda I” byłaby początkiem „Runda II”).
    parts = [[p.strip() for p in name.split(" - ")] for name in own]
    common: List[str] = []
    for column in zip(*parts):
        if len(set(column)) != 1:
            break
        common.append(column[0])
    label = " - ".join(common)
    return label if len(label) >= 3 else None


def rows_for_match(rows: List[dict], round_id: Optional[str], team_ids: Iterable[str]) -> List[dict]:
    """Jedna tabela do meczu: ta, w której grają obie drużyny w fazie tego meczu.

    Drużyna bywa w kilku tabelach jednej ligi (grupa fazy zasadniczej i grupa
    „Miejsca 1-6”). Kolejność: grupa = runda meczu, potem tabela z obiema
    drużynami o najwyższym numerze (ZPRP numeruje kolejne fazy rosnąco).
    """
    keys: Dict[Tuple[str, str], List[dict]] = {}
    for r in rows:
        keys.setdefault((str(r.get("table_id") or ""), str(r.get("group_id") or "")), []).append(r)
    if len(keys) <= 1:
        return rows
    if round_id:
        for key, items in keys.items():
            if key[1] == str(round_id):
                return items
    wanted = {str(t) for t in team_ids if t}
    both = [k for k, items in keys.items() if wanted <= {str(i.get("team_id")) for i in items}]
    pool = both or list(keys)

    def num(key: Tuple[str, str]) -> Tuple[int, str]:
        return (int(key[0]) if key[0].isdigit() else -1, key[1])

    return keys[max(pool, key=num)]
