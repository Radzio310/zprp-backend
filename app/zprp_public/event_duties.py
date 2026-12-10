"""Obsada stolikowa wydarzenia (mierzący czas, sekretarz) - czyste reguły importu i dopasowania (10.12.2026).

Arkusz koordynatora („Assignments per Match”): Date, Time, Match Day, Group, Match Nr., Match, Function, Name.
Data, godzina, numer i para stoją tylko w pierwszym wierszu pary osób - resztę uzupełniamy z góry.

Zasady (wytyczne właściciela):
  - numer, godzina, para i funkcja z arkusza zostają zapisane tak, jak w pliku,
  - dopasowanie do meczu EHF sprawdzamy dwiema drogami: po numerze i po godzinie w tej samej hali;
    gdy wskazują różne mecze, to KONFLIKT dla koordynatora - nikogo nie przenosimy sami,
  - decyzja koordynatora jest osobnym zapisem i ma pierwszeństwo,
  - dane obsady są prywatne (admin i zalogowana osoba z arkusza), nigdy w widoku publicznym.
"""
from __future__ import annotations

import csv
import io
import re
import unicodedata
from collections import Counter
from datetime import date, datetime, time
from typing import Any, Dict, Iterable, List, Optional, Tuple

MONTHS = {"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6, "jul": 7, "aug": 8, "sep": 9, "oct": 10,
          "nov": 11, "dec": 12, "sty": 1, "lut": 2, "kwi": 4, "maj": 5, "cze": 6, "lip": 7, "sie": 8, "wrz": 9,
          "paz": 10, "lis": 11, "gru": 12}
FUNCTIONS = {"timekeeper": ("timekeeper", "Mierzący czas"), "scorekeeper": ("scorekeeper", "Sekretarz"),
             "secretary": ("scorekeeper", "Sekretarz")}
HEADERS = {"date": "date", "time": "time", "match day": "day", "group": "stage", "match nr": "no", "match nr.": "no",
           "match": "pairing", "function": "function", "function:": "function"}


# ---------------------------------------------------------------- pomocnicze

def fold(text: Any) -> str:
    raw = unicodedata.normalize("NFKD", str(text or "").replace("ł", "l").replace("Ł", "L"))
    return "".join(ch for ch in raw if not unicodedata.combining(ch)).upper().strip()


def name_key(name: Any) -> frozenset:
    """„Witkowicz Radosław” i „Radosław WITKOWICZ” dają ten sam klucz."""
    return frozenset(t for t in re.split(r"[\s\-]+", fold(name)) if len(t) > 1)


def _int(v: Any) -> Optional[int]:
    try:
        return int(float(str(v).strip()))
    except (TypeError, ValueError):
        return None


def _date(v: Any, year: int) -> Optional[str]:
    if isinstance(v, datetime):
        return v.date().isoformat()
    if isinstance(v, date):
        return v.isoformat()
    text = str(v or "").strip().lower()
    m = re.match(r"^(\d{1,2})[\s.]*([a-ząćęłńóśźż]{3})", text)
    if m and fold(m.group(2)).lower() in MONTHS:
        return date(year, MONTHS[fold(m.group(2)).lower()], int(m.group(1))).isoformat()
    m = re.match(r"^(\d{1,2})\.(\d{1,2})(?:\.(\d{4}))?$", text)
    if m:
        return date(int(m.group(3) or year), int(m.group(2)), int(m.group(1))).isoformat()
    m = re.match(r"^(\d{4})-(\d{2})-(\d{2})", text)
    return f"{m.group(1)}-{m.group(2)}-{m.group(3)}" if m else None


def _time(v: Any) -> Optional[str]:
    if isinstance(v, datetime):
        v = v.time()
    if isinstance(v, time):
        return f"{v.hour:02d}:{v.minute:02d}"
    m = re.match(r"^(\d{1,2})[:.](\d{2})", str(v or "").strip())
    return f"{int(m.group(1)):02d}:{m.group(2)}" if m else None


def slot_key(text: Any) -> Optional[str]:
    """Miejsce w parze bez drużyny: „1MRI” (arkusz) i „MR 1. I” (EHF) -> „MR1-I”; „1F”/„F1” -> „1F”."""
    t = fold(text).replace(" ", "").replace(".", "")
    m = re.fullmatch(r"(\d)MR(I{1,2})", t) or re.fullmatch(r"MR(\d)(I{1,2})", t)
    if m:
        return f"MR{m.group(1)}-{m.group(2)}"
    m = re.fullmatch(r"(\d)([A-H])", t) or re.fullmatch(r"([A-H])(\d)", t)
    if m:
        a, b = m.groups()
        return f"{a}{b}" if a.isdigit() else f"{b}{a}"
    return None


def pairing_parts(text: Any) -> List[str]:
    return [p.strip() for p in re.split(r"[:\-–]", str(text or "")) if p.strip()]


# ---------------------------------------------------------------- odczyt pliku

def read_table(data: bytes, filename: str) -> List[List[Any]]:
    """Wiersze arkusza (.xlsx: arkusz z „Assignments” albo pierwszy; .csv: ; albo ,)."""
    name = (filename or "").lower()
    if name.endswith(".csv") or not data.startswith(b"PK"):
        text = data.decode("utf-8-sig", errors="replace")
        dialect = csv.Sniffer().sniff(text[:2000], delimiters=";,\t") if text.strip() else csv.excel
        return [list(r) for r in csv.reader(io.StringIO(text), dialect)]
    import openpyxl

    wb = openpyxl.load_workbook(io.BytesIO(data), data_only=True, read_only=True)
    ws = next((w for w in wb.worksheets if "assign" in w.title.lower()), wb.worksheets[0])
    return [list(r) for r in ws.iter_rows(values_only=True)]


def parse_rows(table: List[List[Any]], year: int) -> List[Dict[str, Any]]:
    """Wiersze tabeli -> pozycje arkusza {sheet_no, sheet_date, sheet_time, sheet_stage, sheet_pairing, sheet_day, people}."""
    cols: Dict[str, int] = {}
    start = 0
    for i, row in enumerate(table[:15]):
        labels = [fold(c).lower().rstrip(":") for c in row]
        found = {}
        for j, lab in enumerate(labels):
            if lab.startswith("name"):
                found["name"] = j
            for key, dst in HEADERS.items():
                if lab == key.rstrip(":") or lab == key:
                    found.setdefault(dst, j)
        if "no" in found and "name" in found:
            cols, start = found, i + 1
            break
    if not cols:
        raise ValueError("Nie znalazłem nagłówka arkusza (kolumny „Match Nr.” i „Name”).")

    def cell(row: List[Any], key: str) -> Any:
        j = cols.get(key)
        return row[j] if j is not None and j < len(row) else None

    items: Dict[int, Dict[str, Any]] = {}
    order: List[int] = []
    cur: Dict[str, Any] = {"date": None, "time": None, "stage": None, "day": None, "no": None, "pairing": None}
    for row in table[start:]:
        if not any(c not in (None, "") for c in row):
            continue
        no = _int(cell(row, "no"))
        if no is not None:
            cur.update(no=no, time=_time(cell(row, "time")) or None, pairing=str(cell(row, "pairing") or "").strip() or None)
        for key, fn in (("date", lambda v: _date(v, year)), ("stage", lambda v: str(v).strip()), ("day", _int)):
            v = cell(row, key)
            if v not in (None, ""):
                cur[key] = fn(v)
        if no is not None and cell(row, "time") in (None, ""):
            cur["time"] = None
        name = str(cell(row, "name") or "").strip()
        if cur["no"] is None or not name:
            continue
        func_raw = fold(cell(row, "function")).lower().rstrip(":")
        func, label = FUNCTIONS.get(func_raw, (func_raw or "official", str(cell(row, "function") or "Funkcja").strip(": ")))
        if cur["no"] not in items:
            items[cur["no"]] = {"sheet_no": cur["no"], "sheet_date": cur["date"], "sheet_time": cur["time"],
                                "sheet_stage": cur["stage"], "sheet_day": cur["day"], "sheet_pairing": cur["pairing"], "people": []}
            order.append(cur["no"])
        items[cur["no"]]["people"].append({"function": func, "function_label": label, "name": name})
    return [items[n] for n in order]


# ---------------------------------------------------------------- dopasowanie do meczów EHF

def _local(card: Dict[str, Any]) -> Tuple[Optional[str], Optional[str]]:
    at = str(card.get("scheduled_at") or "")
    if len(at) < 16:
        return None, None
    return at[:10], (None if card.get("time_tbd") else at[11:16])


def candidate(card: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not card:
        return None
    return {"match_id": card["match_id"], "label": f"{card['home_team_name']} – {card['away_team_name']}",
            "scheduled_at": card.get("scheduled_at"), "time_tbd": bool(card.get("time_tbd")),
            "number_label": card.get("number_label"), "phase_label": (card.get("event") or {}).get("phase_label")}


def _card_pair(card: Dict[str, Any], raw: Dict[str, Dict[str, Any]]) -> Tuple[List[Optional[str]], List[Optional[str]]]:
    """(kody drużyn, klucze miejsc) meczu EHF."""
    m = raw.get(card["match_id"]) or {}
    nations = [card.get("home_nation"), card.get("away_nation")]
    slots = [slot_key((m.get("home") or {}).get("name")), slot_key((m.get("away") or {}).get("name"))]
    return nations, slots


def venue_of(rows: List[Dict[str, Any]], cards: List[Dict[str, Any]]) -> Optional[str]:
    """Hala arkusza: najczęstsza hala meczów, których numer i data zgadzają się z arkuszem."""
    by_no = {c.get("number_label"): c for c in cards}
    votes = Counter()
    for r in rows:
        c = by_no.get(f"{r['sheet_no']:03d}")
        if c and _local(c)[0] == r.get("sheet_date") and c.get("venue_key"):
            votes[c["venue_key"]] += 1
    return votes.most_common(1)[0][0] if votes else None


def match_row(row: Dict[str, Any], cards: List[Dict[str, Any]], venue: Optional[str],
              raw: Optional[Dict[str, Dict[str, Any]]] = None, decision: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    raw = raw or {}
    no = f"{row['sheet_no']:03d}"
    by_number = next((c for c in cards if c.get("number_label") == no and c.get("number_confirmed")), None) \
        or next((c for c in cards if c.get("number_label") == no), None)
    here = [c for c in cards if not venue or c.get("venue_key") == venue]
    by_time = next((c for c in here if _local(c) == (row.get("sheet_date"), row.get("sheet_time"))), None) \
        if row.get("sheet_time") else None
    issues: List[Dict[str, str]] = []
    parts = pairing_parts(row.get("sheet_pairing"))
    by_pair = None
    sheet_slots = [slot_key(p) for p in parts]
    if len(parts) == 2 and all(sheet_slots):
        by_pair = next((c for c in here if _card_pair(c, raw)[1] == sheet_slots), None)

    if by_number:
        d, t = _local(by_number)
        if row.get("sheet_date") and d and d != row["sheet_date"]:
            issues.append({"code": "date", "message": f"Arkusz: {row['sheet_date']}, EHF: {d} (mecz {no})."})
        if row.get("sheet_time") and t and t != row["sheet_time"]:
            issues.append({"code": "time", "message": f"Arkusz: {row['sheet_time']}, EHF: {t} (mecz {no})."})
        if row.get("sheet_time") and not t:
            issues.append({"code": "ehf_time_tbd", "message": f"EHF nie podał jeszcze godziny meczu {no} (arkusz: {row['sheet_time']})."})
        nations, slots = _card_pair(by_number, raw)
        if len(parts) == 2 and all(len(p) == 3 and p.isalpha() for p in parts) and all(nations):
            if [p.upper() for p in parts] != [n.upper() for n in nations]:
                issues.append({"code": "pairing", "message": f"Arkusz: {row['sheet_pairing']}, EHF: {nations[0]}:{nations[1]}."})
        if all(sheet_slots) and all(slots) and sheet_slots != slots:
            issues.append({"code": "pairing", "message": f"Para {row['sheet_pairing']} w EHF to inny mecz niż {no}."})
    else:
        issues.append({"code": "number", "message": f"EHF nie ma meczu nr {no}."})
    if by_time and by_number and by_time["match_id"] != by_number["match_id"]:
        issues.append({"code": "number_time", "message": f"O {row['sheet_time']} tego dnia gra mecz {by_time.get('number_label')} "
                                                         f"({by_time['home_team_name']} – {by_time['away_team_name']})."})
    if by_pair and by_number and by_pair["match_id"] != by_number["match_id"]:
        issues.append({"code": "pairing_number", "message": f"Para {row['sheet_pairing']} to w EHF mecz {by_pair.get('number_label')}."})

    blocking = [i for i in issues if i["code"] != "ehf_time_tbd"]
    if decision:
        status, mid = "decided", decision.get("match_id")
    elif by_number and not blocking:
        status, mid = "ok", by_number["match_id"]
    elif by_number or by_time or by_pair:
        status, mid = "conflict", None  # nikogo nie przenosimy sami - decyduje koordynator
    else:
        status, mid = "unmatched", None
    return {**{k: row.get(k) for k in ("sheet_no", "sheet_date", "sheet_time", "sheet_stage", "sheet_pairing", "people")},
            "status": status, "issues": issues, "by_number": candidate(by_number), "by_time": candidate(by_time),
            "by_pairing": candidate(by_pair), "match_id": mid, "decision": decision}


def report_check(row: Dict[str, Any], rep: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Porównanie z podpisami w protokole po meczu (sekretarz = scorekeeper)."""
    if not rep or not rep.get("final"):
        return None
    table = rep.get("table") or {}
    sec = (table.get("secretary") or {}).get("name")
    tk = (table.get("timekeeper") or {}).get("name")
    want = {p["function"]: name_key(p["name"]) for p in row.get("people") or []}
    differs = False
    if sec and "scorekeeper" in want and name_key(sec) != want["scorekeeper"]:
        differs = True
    if tk and "timekeeper" in want and name_key(tk) != want["timekeeper"]:
        differs = True
    note = None
    if differs:
        got = {name_key(sec) if sec else None, name_key(tk) if tk else None}
        note = "W protokole funkcje są zamienione." if got == set(want.values()) else "W protokole podpisały się inne osoby."
    return {"secretary": sec, "timekeeper": tk, "differs": differs, "note": note}


def board(rows: List[Dict[str, Any]], cards: List[Dict[str, Any]], raw: Dict[str, Dict[str, Any]],
          decisions: Dict[int, Dict[str, Any]], reports: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    venue = venue_of(rows, cards)
    by_id = {c["match_id"]: c for c in cards}
    out = []
    for r in rows:
        item = match_row(r, cards, venue, raw, decisions.get(r["sheet_no"]))
        card = by_id.get(item["match_id"]) if item["match_id"] else None
        item["match"] = card
        item["report_check"] = report_check(r, reports.get(item["match_id"])) if item["match_id"] else None
        out.append(item)
    return out


def mine(items: Iterable[Dict[str, Any]], display_name: Any) -> List[Dict[str, Any]]:
    """Pozycje, w których występuje zalogowana osoba (nazwisko i imię bez kolejności i ogonków)."""
    me = name_key(str(display_name or "").split("|")[0])
    if len(me) < 2:
        return []
    out = []
    for it in items:
        hit = next((p for p in it.get("people") or [] if name_key(p["name"]) == me), None)
        if hit:
            out.append({**it, "my_function": hit["function"]})
    return out
