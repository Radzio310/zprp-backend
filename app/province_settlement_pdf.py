"""
PDF-y rozliczeniowe okregu: zestawienie ekwiwalentow i lista kosztow przejazdow.

Wzorzec 1:1 jak `app/beach/settlements_pdf.py` - Jinja2 + WeasyPrint, logo
wpisane w HTML jako base64, gotowy plik pod jednorazowym tokenem. Roznica jest
jedna i istotna: NUMER DOKUMENTU rezerwuje sie dopiero przy udanym wydruku.
Numer bez pliku to dziura w ksiazce, a ksiegowosc pyta wtedy, co sie stalo
z „SL/01/2026/2".
"""

from __future__ import annotations

import base64
import logging
import os
import shutil
import tempfile
import urllib.parse
import uuid
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy import select, text

from app import manual_people_rules as MP
from app import settlement_accounting_rules as A
from app import settlement_rates as R
from app import settlement_register_rules as G
from app.deps import get_optional_jwt_payload
from app.province_panel_access import PANEL_SETTLEMENTS
from app.province_panel_guard import ensure_panel_write
from app.national_lookup_rules import NATIONAL_FOOTNOTE, SOURCE_NATIONAL as NATIONAL_SOURCE
from app.db import database, province_settlement_documents
from app.province_settlement_sync import module_enabled
from app.province_settlements import (
    load_settlement,
    month_range,
    province_short,
    require_province,
)
from app.settlement_province import display
from app.settlement_engine import display_judge_name
from app.settlement_home_lock import lock_homes, lock_keys_of
from app.settlement_pdf_groups import group_by_judge
from app.settlement_money import money as round2
from app.settlement_words import amount_in_words, money, number

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/province/settlements/pdf", tags=["province_settlements"])

TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"
DOWNLOAD_DIR = "/tmp/province_settlement_downloads"

MONTHS_PL = (
    "", "styczeń", "luty", "marzec", "kwiecień", "maj", "czerwiec",
    "lipiec", "sierpień", "wrzesień", "październik", "listopad", "grudzień",
)

#: Dane na papierze firmowym. Okreg, ktorego tu nie ma, dostanie sama nazwe -
#: lepszy naglowek bez adresu niz cudzy adres.
ORG_DETAILS: dict[str, dict[str, str]] = {
    "SLASKIE": {
        "name": "Śląski Związek Piłki Ręcznej",
        "address": "ul. Jesionowa 15, 40-159 Katowice",
    },
}


#: Logo okregu po przeskalowaniu: (slug, mtime pliku) -> base64. Bez tego kazdy PDF
#: skanowal katalog, dekodowal PNG, skalowal LANCZOS-em i kompresowal od nowa.
_LOGO_CACHE: dict[tuple[str, float], str] = {}


def _province_logo_b64(province: str) -> str:
    """Logo okregu, przeskalowane - pelnowymiarowy PNG puchnie plik bez potrzeby."""
    slug = R.province_key(province).lower()
    candidates = [
        TEMPLATE_DIR / "okregi" / f"{slug}.png",
        TEMPLATE_DIR / "okregi" / f"{slug.replace('_', '')}.png",
    ]
    # „KUJAWSKOPOMORSKIE" -> „kujawsko_pomorskie" i podobne warianty z podkresleniem.
    for name in os.listdir(TEMPLATE_DIR / "okregi") if (TEMPLATE_DIR / "okregi").exists() else []:
        if name.lower().replace("_", "").replace(".png", "") == slug:
            candidates.append(TEMPLATE_DIR / "okregi" / name)

    path = next((p for p in candidates if p.exists()), None)
    if not path:
        return ""
    try:
        cache_key = (path.name, path.stat().st_mtime)
    except OSError:
        cache_key = None
    if cache_key and cache_key in _LOGO_CACHE:
        return _LOGO_CACHE[cache_key]
    try:
        from PIL import Image
        import io as _io

        image = Image.open(path)
        image.thumbnail((420, 420), Image.LANCZOS)
        buffer = _io.BytesIO()
        image.save(buffer, "PNG")
        out = base64.b64encode(buffer.getvalue()).decode()
    except Exception:
        try:
            out = base64.b64encode(path.read_bytes()).decode()
        except Exception:
            return ""
    if cache_key:
        _LOGO_CACHE[cache_key] = out
    return out


def _org(province: str) -> dict[str, str]:
    key = R.province_key(province)
    hit = ORG_DETAILS.get(key)
    if hit:
        return hit
    pretty = display(province).title()
    return {"name": f"Związek Piłki Ręcznej - {pretty}", "address": ""}


def _plural(count: int, one: str, few: str, many: str) -> str:
    if count == 1:
        return one
    last_two, last = count % 100, count % 10
    if 2 <= last <= 4 and not 12 <= last_two <= 14:
        return few
    return many


def _period_label(year: int, month: int, date_to: date, *, include_future: bool) -> str:
    start, end = month_range(year, month)
    today = datetime.now(timezone.utc).date()
    # Miesiac, ktory jeszcze trwa, oznaczamy tak samo - decyzja uzytkownika -
    # ale piszemy wprost, do kiedy naliczono, zeby nikt nie szukal reszty.
    if not include_future and today < end:
        return f"{MONTHS_PL[month]} {year} (do {min(today, end).strftime('%d.%m.%Y')})"
    return f"{MONTHS_PL[month]} {year}"


_JINJA_ENV = None


def _jinja_env():
    """Jedno środowisko na proces - szablon kompiluje się raz, nie przy każdym PDF-ie."""
    global _JINJA_ENV
    if _JINJA_ENV is None:
        from jinja2 import Environment, FileSystemLoader

        env = Environment(loader=FileSystemLoader(str(TEMPLATE_DIR)), autoescape=True)
        env.filters["money"] = money
        env.filters["km"] = lambda value: f"{number(value, 1)} km"
        env.filters["rate"] = lambda value: f"{number(value, 2)} zł/km"
        # „3 wyjazdy" w wierszu „Razem" sędziego na liście przejazdów.
        env.filters["trips"] = lambda n: f"{n} {_plural(int(n), 'wyjazd', 'wyjazdy', 'wyjazdów')}"
        _JINJA_ENV = env
    return _JINJA_ENV


def _render(template_name: str, context: dict) -> str:
    return _jinja_env().get_template(template_name).render(**context)


def _offline_fetcher():
    """WeasyPrint nie wychodzi do sieci: obrazki są osadzone jako data URI, a fonty systemowe.
    Zablokowany zasób to szybki błąd (WeasyPrint go pomija), nie wiszące połączenie.
    WeasyPrint 70 przyjmuje tylko instancję URLFetcher, zwykła funkcja już nie działa."""
    from weasyprint.urls import URLFetcher

    return URLFetcher(allowed_protocols=("data",))


def _to_pdf(html: str, base_name: str, filename: str) -> dict:
    import weasyprint

    os.makedirs(DOWNLOAD_DIR, exist_ok=True)
    token = str(uuid.uuid4())
    # Prosto do katalogu pobrań (bez tymczasowego HTML-a i kopii pliku).
    weasyprint.HTML(string=html, url_fetcher=_offline_fetcher()).write_pdf(
        os.path.join(DOWNLOAD_DIR, f"{token}.pdf")
    )
    return {
        "token": token,
        "download_url": (
            f"/province/settlements/pdf/download/{token}"
            f"?filename={urllib.parse.quote(filename)}"
        ),
    }


def _pl_date(value: Optional[str]) -> str:
    """„2026-10-04" -> „04.10.2026"."""
    text = str(value or "")
    return f"{text[8:10]}.{text[5:7]}.{text[0:4]}" if len(text) >= 10 else "-"


class PdfRequest(BaseModel):
    province: str
    year: int
    month: int
    include_future: bool = False
    #: Doliczyc obsady rozliczane przez ZPRP (przelacznik panelu webowego).
    include_zprp: bool = False
    #: Puste = wszyscy sedziowie okregu z tego miesiaca.
    judge_ids: list[str] = []
    created_by: Optional[str] = None
    period_id: Optional[str] = None
    #: Szkic (False) nie zuzywa numeru i nie trafia do rejestru. Oficjalny
    #: dostaje numer ciagly w sezonie i zajmuje swoje pozycje (06.10.2026).
    official: bool = False
    #: Numer kolejny wpisany recznie przed wydaniem; brak = podpowiedz rejestru.
    seq: Optional[int] = None
    #: Czesci puli sedziow z podzialem: {judge_id: ["A"]}. Sedzia, ktorego tu
    #: nie ma, idzie ze wszystkimi czesciami; pusta lista = bez tego sedziego.
    parts: dict[str, list[str]] = {}
    #: Zestawienie JEDNEJ listy (07.10.2026): „A", „B"... - na dokumencie tylko
    #: ta czesc kazdego sedziego, a sedziowie bez podzialu ida na liste A.
    #: Brak = jeden dokument ze wszystkimi czesciami (scalonymi w wiersz).
    letter: Optional[str] = None


#: Szablon kazdego rodzaju dokumentu z rejestru.
TEMPLATES = {G.ZESTAWIENIE: "okreg_zestawienie.html", G.PRZEJAZDY: "okreg_przejazdy.html"}

#: Napis w miejscu numeru na szkicu.
DRAFT_NUMBER = "SZKIC"


def render_kind(province: str, kind: str, context: dict) -> dict:
    """
    PDF z kontekstu szablonu - wspolne dla wydania i ponownego pobrania
    z rejestru (`province_settlement_register`), zeby duplikat byl tym samym
    papierem. Logo dokladamy tutaj, bo nie trzymamy go w bazie.
    """
    html = _render(TEMPLATES[kind], {**context, "logo": _province_logo_b64(province)})
    number = str(context.get("document_number") or DRAFT_NUMBER)
    if context.get("draft"):
        filename = f"{kind}_SZKIC_{context.get('file_period') or ''}.pdf".replace("__", "_")
    else:
        filename = f"{kind}_{number.replace('/', '_')}.pdf"
    return {"filename": filename, **_to_pdf(html, kind, filename)}


def _period_info(payload: PdfRequest, data: dict) -> dict:
    date_from = date.fromisoformat(data["period"]["from"])
    date_to = date.fromisoformat(data["period"]["to"])
    label = (
        f"{date_from.strftime('%d.%m.%Y')} - {date_to.strftime('%d.%m.%Y')}"
        if payload.period_id
        else _period_label(payload.year, payload.month, date_to, include_future=payload.include_future)
    )
    return {
        "year": payload.year,
        "month": payload.month,
        # Sezon numeracji (07.10.2026): sezon OKRESU, nie dnia wydania.
        "season": G.period_season(date_from, data["period"].get("season")) or payload.year,
        "id": (payload.period_id or "").strip().lower() or None,
        "label": label,
        "from": date_from.isoformat(),
        "to": date_to.isoformat(),
    }


async def _issue(
    province: str,
    kind: str,
    payload: PdfRequest,
    period: dict,
    candidates: list[dict],
    build,
) -> dict:
    """
    Szkic albo oficjalny dokument z tych samych pozycji.

    `candidates` - pozycje dokumentu w kolejnosci ({judge_id, part, ...}),
    `build(items, number, draft)` -> (kontekst szablonu, sumy do rejestru).

    Szkic bierze wszystko, a pozycje juz wydane oznacza (`taken_by`). Oficjalny
    pomija pozycje zajete na innych oficjalnych dokumentach okresu i wydaje
    reszte pod blokada - dwa wydania naraz nie wezma ani tego samego numeru,
    ani tej samej czesci. PDF powstaje PRZED wpisem do rejestru: nieudany
    wydruk cofa transakcje i numer zostaje wolny.
    """
    from app import province_settlement_register as REG

    pid = period["id"] or ""
    if not payload.official:
        taken = await REG.period_taken(province, kind, period["year"], period["month"], pid)
        items, _ = G.select_items(candidates, taken, skip_taken=False)
        if not items:
            raise HTTPException(400, "Nie wybrano żadnej pozycji do dokumentu.")
        context, _totals = build(items, DRAFT_NUMBER, True)
        result = render_kind(province, kind, context)
        return {
            "success": True,
            "official": False,
            "number": DRAFT_NUMBER,
            "taken": [
                {"judge_id": i["judge_id"], "part": i.get("part") or "", "number": i["taken_by"]}
                for i in items
                if i.get("taken_by")
            ],
            **result,
        }

    async with database.transaction():
        await database.execute(
            text("SELECT pg_advisory_xact_lock(hashtext(:k))").bindparams(k=REG.issue_lock(province, kind))
        )
        taken = await REG.period_taken(province, kind, period["year"], period["month"], pid)
        items, skipped = G.select_items(candidates, taken, skip_taken=True)
        if not items:
            numbers = sorted({s["taken_by"] for s in skipped})
            raise HTTPException(
                409,
                "Wszystkie wybrane pozycje są już na oficjalnych dokumentach"
                + (f" ({', '.join(numbers)})" if numbers else "")
                + " - nie ma czego wydać.",
            )
        # Wzór numeru z ustawień „Księgowość" (04.11.2026): sezonowy albo
        # kalendarzowy - każdy z własnym licznikiem.
        scheme, mark = await REG.numbering(province, kind)
        number_year = REG.counter_year(scheme, period["season"])
        used = await REG.used_seqs(province, kind, number_year, scheme)
        seq = payload.seq or G.suggest_seq(used, await REG.start_after(province, kind, number_year, scheme))
        problem = G.seq_problem(seq, used)
        if problem:
            raise HTTPException(409, problem)
        number = G.number_text(province_short(province), number_year, int(seq), kind, scheme, mark)
        context, totals = build(items, number, False)
        result = render_kind(province, kind, context)
        doc_id = await REG.insert_document(
            province,
            kind=kind,
            seq=int(seq),
            number=number,
            period=period,
            include_future=payload.include_future,
            include_zprp=payload.include_zprp,
            items=[_register_item(i) for i in items],
            totals=totals,
            context=context,
            created_by=payload.created_by,
            number_scheme=scheme,
            number_year=number_year,
        )
        # MOMENT ROZLICZENIA (06.11.2026): miasto zamieszkania i dojazd meczów
        # z tego dokumentu zostają takie, jak teraz - przeprowadzka sędziego
        # zmienia już tylko to, co jeszcze nierozliczone (`settlement_home_lock`).
        keys_by_judge: dict[str, list[str]] = {}
        for item in items:
            keys_by_judge.setdefault(item["judge_id"], []).extend(item.get("lock_keys") or [])
        await lock_homes(province, keys_by_judge, number)
    return {
        "success": True,
        "official": True,
        "id": doc_id,
        "number": number,
        # Numer kolejny wprost (04.11.2026): przy wzorze „10/S/2026" ostatni
        # człon numeru to rok, a teczka list liczy z tego następny numer.
        "seq": int(seq),
        "skipped": [
            {
                "judge_id": i["judge_id"],
                "name": i.get("name"),
                "part": i.get("part") or "",
                "number": i["taken_by"],
            }
            for i in skipped
        ],
        **result,
    }


def _register_item(item: dict) -> dict:
    """Pozycja w rejestrze - tyle, ile trzeba do zajetosci i do podgladu."""
    # KUP, podstawa i podatek (04.11.2026) - plik księgowej z rejestru pokazuje
    # dokładnie to, co stało na papierze, część po części.
    keep = (
        "judge_id", "name", "part", "part_of", "matches", "gross", "costs", "taxable", "tax",
        "net", "payable", "amount", "km", "manual_person", "tax_mode",
    )
    return {key: item.get(key) for key in keep if key in item}


#: Pola kwot, które przy scalaniu części jednego sędziego się sumuje.
_MERGE_SUM = (
    "matches", "future", "gross", "costs", "taxable", "tax", "net",
    "penalty", "penalty_left", "penalty_gross", "gross_due", "payable",
)


def merge_parts(items: list[dict]) -> list[dict]:
    """
    Kilka części puli JEDNEGO sędziego na jednym dokumencie = jeden wiersz
    (decyzja z 07.10.2026): dwa wiersze z tym samym nazwiskiem nie mają sensu.

    Kwoty to suma części - każda część dalej jest osobnym rachunkiem (koszty
    i podatek z podziału), więc wiersz mówi dokładnie tyle, ile sędzia dostaje
    z tych części. W rejestrze zostają osobne pozycje (każda część oznaczona
    jako wykorzystana), a podział puli się nie zmienia. Kolejność - pierwszego
    wystąpienia sędziego.
    """
    merged: dict[str, dict] = {}
    order: list[str] = []
    for item in items:
        judge_id = item["judge_id"]
        taken = [item["taken_by"]] if item.get("taken_by") else []
        if judge_id not in merged:
            merged[judge_id] = {**item, "parts": [item.get("part") or ""], "taken_numbers": taken}
            order.append(judge_id)
            continue
        row = merged[judge_id]
        row["parts"].append(item.get("part") or "")
        for doc_number in taken:
            if doc_number not in row["taken_numbers"]:
                row["taken_numbers"].append(doc_number)
        for key in _MERGE_SUM:
            if key in item or key in row:
                total = float(row.get(key) or 0) + float(item.get(key) or 0)
                row[key] = int(total) if key in ("matches", "future", "tax") else round2(total)
    return [merged[judge_id] for judge_id in order]


def _show_period(look: dict, letter: str) -> bool:
    """
    Czy w naglowku stoi okres rozliczenia (ustawienie „Wyglad dokumentow",
    07.10.2026): wszedzie, nigdzie albo tylko na liscie glownej - liscie A
    i dokumencie bez podzialu na listy.
    """
    mode = look.get("period_display") or "all"
    if mode == "none":
        return False
    if mode == "main_only":
        return not letter or letter == WHOLE_POOL_LETTER
    return True


#: Lista, na ktora ida sedziowie bez podzialu puli (decyzja z 07.10.2026).
WHOLE_POOL_LETTER = "A"


def _zestawienie_candidates(
    entries: list,
    parts: dict[str, list[str]],
    letter: Optional[str] = None,
    penalty_list: str = "A",
) -> list[dict]:
    """
    Wiersze zestawienia: sedzia bez podzialu jednym wierszem, sedzia
    z obowiazujacym podzialem - wierszem na kazda WYBRANA czesc (kazda czesc
    to osobny rachunek: koszty, podatek, netto).

    `letter` - zestawienie jednej listy: od sedziego z podzialem tylko ta
    czesc, sedzia bez podzialu tylko na liscie A.
    """
    wanted = {str(k): v for k, v in (parts or {}).items()}
    only = (letter or "").strip().upper() or None
    out: list[dict] = []
    for e in entries:
        name = display_judge_name(e.judge_name)
        # Mecze okresu do zamrożenia miasta zamieszkania przy oficjalnym
        # wydaniu (06.11.2026) - całego okresu sędziego, także przy liście
        # jednej części: okres ma jedno miasto. Do rejestru nie idą.
        lock = lock_keys_of(e.matches)
        split_parts = list((e.split or {}).get("parts") or [])
        if not split_parts and only and only != WHOLE_POOL_LETTER:
            continue
        if not split_parts:
            out.append(
                {
                    "judge_id": e.judge_id,
                    "name": name,
                    "part": G.WHOLE,
                    "part_of": 0,
                    "matches": e.match_count,
                    "future": e.future_count,
                    "gross": e.gross,
                    "costs": e.costs,
                    "taxable": e.taxable,
                    "tax": e.tax,
                    "net": e.net,
                    # 12.10.2026: kara jest JUŻ w brutto i netto (`settlement_bombs`)
                    # - wiersz pokazuje ją tylko dopiskiem pod brutto.
                    "penalty": e.penalty,
                    "penalty_left": e.penalty_left,
                    "penalty_gross": e.penalty_gross,
                    "gross_due": e.gross_due if e.gross_due is not None else e.gross,
                    "payable": e.net,
                    "lock_keys": lock,
                    "manual_person": e.manual_person,
                    "tax_mode": e.tax_mode,
                }
            )
            continue
        letters = G.wanted_parts(
            [p["letter"] for p in split_parts], wanted.get(e.judge_id)
        )
        # Kara jest już rozłożona na części w rozliczeniu (najpierw lista kar).
        penalty_lead = next(
            (p["letter"] for p in split_parts if p["letter"] == penalty_list), split_parts[0]["letter"]
        )
        future_keys = {m.match_key for m in e.matches if m.future}
        for part in split_parts:
            letter = part["letter"]
            # Pusta część (0 zł - sędzia „nie uwzględniony" na tej liście) nie
            # trafia na żaden dokument.
            if letter not in letters or not part["gross"] or (only and letter != only):
                continue
            penalty = float(part.get("penalty") or 0)
            out.append(
                {
                    "judge_id": e.judge_id,
                    "name": name,
                    "part": letter,
                    "part_of": len(split_parts),
                    "matches": part["match_count"],
                    "future": sum(1 for k in part.get("match_keys") or [] if k in future_keys),
                    "gross": part["gross"],
                    "costs": part["costs"],
                    "taxable": part["taxable"],
                    "tax": part["tax"],
                    "net": part["net"],
                    "penalty": penalty,
                    "penalty_left": e.penalty_left if letter == penalty_lead else 0,
                    "penalty_gross": float(part.get("penalty_gross") or 0),
                    "gross_due": float(part.get("gross_due") or part["gross"]),
                    "payable": part["net"],
                    "lock_keys": lock,
                    "manual_person": e.manual_person,
                    "tax_mode": e.tax_mode,
                }
            )
    return out


def apply_formula(items: list[dict], formula: str) -> list[dict]:
    """
    Formuła podatku okręgu (04.11.2026, ustawienie „Księgowość"). „baza" -
    kwoty z rozliczenia bez zmian (tak liczy ekran). „enova" i „arkusz" - KUP,
    podstawa, podatek i do wypłaty na nowo z brutto KAŻDEJ części. Brutto
    i kara zostają.
    """
    formula = A.formula_of(formula)
    if formula == A.FORMULA_BAZA:
        return items
    out = []
    for item in items:
        if MP.is_flat(item.get("tax_mode")):
            # Osoba ręczna bez potrąceń: formuła księgowej jej nie dotyczy.
            out.append(item)
            continue
        parts = A.tax_parts(item.get("gross") or 0, formula)
        out.append(
            {
                **item,
                "costs": parts["costs"],
                "taxable": parts["taxable"],
                "tax": parts["tax"],
                "net": parts["net"],
                "payable": parts["net"],
            }
        )
    return out


async def zestawienie_job(payload: PdfRequest, jwt: Optional[dict]):
    """
    Wszystko, z czego powstaje zestawienie: okres, pozycje i `build` -
    wspólne dla PDF-u i pliku księgowej (`province_settlement_accounting`),
    żeby oba miały co do grosza te same wiersze.
    """
    province = require_province(payload.province)
    if not await module_enabled(province, "settlements"):
        raise HTTPException(403, "Moduł Rozliczeń nie jest włączony w tym okręgu")
    if payload.official:
        await ensure_panel_write(
            jwt, province=province, panel=PANEL_SETTLEMENTS, action="Wydanie oficjalnego zestawienia"
        )

    data = await load_settlement(
        province,
        year=payload.year,
        month=payload.month,
        include_future=payload.include_future,
        include_zprp=payload.include_zprp,
        judge_ids=payload.judge_ids or None,
        period_id=payload.period_id,
    )
    period = _period_info(payload, data)
    outside = data["outside_district"]
    bombs = data.get("bombs") or []
    from app.province_settlement_register import doc_settings

    look = await doc_settings(province)
    extra = look.get("extra") or A.clean_extra({})
    formula = A.formula_of(extra.get("tax_formula"))
    candidates = apply_formula(
        _zestawienie_candidates(data["entries"], payload.parts, payload.letter, look.get("penalty_list") or "A"),
        formula,
    )
    list_letter = (payload.letter or "").strip().upper()
    absences_on = G.section_on(look.get("show_absences", True), look.get("absences_list"), list_letter)
    outside_on = G.section_on(look.get("show_outside", False), look.get("outside_list"), list_letter)

    def build(items: list[dict], number: str, draft: bool) -> tuple[dict, dict]:
        judges = {item["judge_id"] for item in items}
        rows = [
            {
                **item,
                # Część puli idzie na dokument BEZ oznaczenia „część A"
                # (decyzja z 07.10.2026) - wiersz to po prostu kwota sędziego.
                "split_note": "",
                "split_applied": False,
                # Na szkicu: pozycja jest juz na oficjalnym dokumencie.
                "taken_note": (
                    f"już na {', '.join(item['taken_numbers'])}"
                    if draft and item.get("taken_numbers")
                    else ""
                ),
            }
            for item in merge_parts(items)
        ]
        totals = {
            "judges": len(judges),
            "matches": sum(int(r["matches"] or 0) for r in rows),
            "gross": round2(sum(float(r["gross"] or 0) for r in rows)),
            "costs": round2(sum(float(r["costs"] or 0) for r in rows)),
            "taxable": round2(sum(float(r["taxable"] or 0) for r in rows)),
            "tax": sum(int(r["tax"] or 0) for r in rows),
            "net": round2(sum(float(r["net"] or 0) for r in rows)),
        }
        penalty_total = round2(sum(float(r["penalty"] or 0) for r in rows))
        # Kara jest już w netto - do wypłaty to suma netto (12.10.2026).
        payable_total = round2(totals["net"])
        context = {
            "draft": draft,
            "show_matches": bool(look.get("show_matches")),
            "show_subtitle": bool(look.get("show_subtitle", True)),
            "show_period": _show_period(look, list_letter),
            "file_period": (f"lista_{list_letter}_" if list_letter else "") + f"{payload.month:02d}_{payload.year}",
            # Znacznik listy - drobny, pod numerem (decyzja z 07.10.2026).
            "list_letter": list_letter,
            "org_name": _org(province)["name"],
            "org_address": _org(province)["address"],
            "document_number": number,
            "period_label": period["label"],
            "generated_at": datetime.now(timezone.utc).strftime("%d.%m.%Y"),
            "include_future": payload.include_future,
            "include_zprp": payload.include_zprp,
            "judges_count": totals["judges"],
            "judges_word": _plural(totals["judges"], "sędzia", "sędziów", "sędziów"),
            "matches_count": totals["matches"],
            "matches_word": _plural(totals["matches"], "mecz", "mecze", "meczów"),
            "rows": rows,
            "has_penalty": penalty_total > 0,
            "penalty_total": penalty_total,
            "payable_total": payable_total,
            # Nieobecnosci z Rejestru: mecz zdjety z wyplaty (i ewentualna kara).
            "bomb_rows": [
                {
                    "name": row.get("name") or row["judge_id"],
                    "day": _pl_date(row.get("day")),
                    "code": row.get("code") or "",
                    "teams": row.get("teams") or "",
                    "role": row.get("role") or "",
                    "lost": round(float(row.get("lost_gross") or 0) + float(row.get("lost_travel") or 0), 2),
                    "penalty": float(row.get("penalty") or 0),
                }
                for row in bombs
                if row["judge_id"] in judges
                # Sekcja nieobecności: włączana w „Wyglądzie dokumentów"
                # (domyślnie tak) i tylko na swojej liście (domyślnie A) - jak
                # kary; dokument bez list ma ją zawsze, gdy włączona.
                and absences_on
            ],
            # Przypis o czesciach puli - wylaczony razem z oznaczeniem czesci.
            "split_rows": 0,
            "totals": totals,
            "total_in_words": amount_in_words(payable_total),
            "outside_rows": [
                {"judge_id": e.judge_id, "name": display_judge_name(e.judge_name),
                 "matches": e.match_count, "gross": e.gross, "net": e.net,
                 "travel": e.travel, "total": e.total}
                for e in outside["entries"]
                # Kluby rozliczające się same: domyślnie bez tej sekcji,
                # włączona - tylko na swojej liście (domyślnie A).
                if e.judge_id in judges and outside_on
            ],
            "outside_totals": outside["totals"],
            "outside_clubs": outside["clubs"],
            # Stopka (04.11.2026): klauzula zgody na samym dole - z ustawień.
            "consent_text": extra.get("consent_text") if extra.get("show_consent", True) else "",
            # Formuła podatku z dnia wydania - plik księgowej z rejestru liczy nią.
            "tax_formula": formula,
            "tax_formula_label": A.formula_label(formula),
        }
        register_totals = {
            **totals,
            "penalty": penalty_total,
            "payable": payable_total,
            "letter": list_letter or None,
        }
        return context, register_totals

    return province, period, candidates, build, extra


@router.post("/zestawienie", summary="PDF: zestawienie ekwiwalentów sędziowskich (szkic albo oficjalne)")
async def zestawienie_pdf(payload: PdfRequest, jwt: Optional[dict] = Depends(get_optional_jwt_payload)):
    province, period, candidates, build, _extra = await zestawienie_job(payload, jwt)
    return await _issue(province, G.ZESTAWIENIE, payload, period, candidates, build)


@router.post("/przejazdy", summary="PDF: lista kosztów przejazdów (szkic albo oficjalna)")
async def przejazdy_pdf(payload: PdfRequest, jwt: Optional[dict] = Depends(get_optional_jwt_payload)):
    province = require_province(payload.province)
    if not await module_enabled(province, "settlements"):
        raise HTTPException(403, "Moduł Rozliczeń nie jest włączony w tym okręgu")
    if payload.official:
        await ensure_panel_write(
            jwt, province=province, panel=PANEL_SETTLEMENTS, action="Wydanie oficjalnej listy przejazdów"
        )

    data = await load_settlement(
        province,
        year=payload.year,
        month=payload.month,
        include_future=payload.include_future,
        include_zprp=payload.include_zprp,
        judge_ids=payload.judge_ids or None,
        period_id=payload.period_id,
    )
    period = _period_info(payload, data)
    travel = data["travel"]
    outside = data["outside_district"]
    from app.province_settlement_register import doc_settings

    look = await doc_settings(province)

    # Przejazdy ida cale - sedzia jest pozycja, bez czesci puli.
    lock_by_judge = {e.judge_id: lock_keys_of(e.matches) for e in data["entries"]}
    candidates: list[dict] = []
    seen: set[str] = set()
    for item in travel:
        if item.judge_id in seen:
            continue
        seen.add(item.judge_id)
        mine = [t for t in travel if t.judge_id == item.judge_id]
        candidates.append(
            {
                "judge_id": item.judge_id,
                "name": display_judge_name(item.judge_name),
                "part": G.WHOLE,
                "amount": round2(sum(t.amount for t in mine)),
                "km": sum(t.total_km for t in mine),
                "lock_keys": lock_by_judge.get(item.judge_id) or [],
                "manual_person": MP.is_person_id(item.judge_id),
            }
        )
    if not candidates:
        raise HTTPException(400, "W wybranym okresie nie ma przejazdów do rozliczenia.")

    def build(items: list[dict], number: str, draft: bool) -> tuple[dict, dict]:
        judges = {item["judge_id"] for item in items}
        taken_by = {item["judge_id"]: item.get("taken_by") for item in items}
        rows: list[dict] = []
        previous = None
        for item in travel:
            if item.judge_id not in judges:
                continue
            rows.append(
                {
                    "judge_id": item.judge_id,
                    "name": display_judge_name(item.judge_name),
                    "day_label": item.day.strftime("%d.%m.%Y") if item.day else "-",
                    "route": item.route,
                    "one_way_km": item.one_way_km,
                    "total_km": item.total_km,
                    "rate": item.rate,
                    "amount": item.amount,
                    "first_of_judge": item.judge_id != previous,
                    # Kilometry z ogolnopolskiej tabeli ZPRP - znacznik przy odleglosci.
                    "national_km": item.distance_source == NATIONAL_SOURCE,
                    "taken_note": (
                        f"już na {taken_by[item.judge_id]}"
                        if draft and taken_by.get(item.judge_id) and item.judge_id != previous
                        else ""
                    ),
                }
            )
            previous = item.judge_id

        total_amount = round(sum(r["amount"] for r in rows), 2)
        total_km = sum(r["total_km"] for r in rows)
        outside_rows = []
        previous_outside = None
        for item in outside["travel"]:
            # Przejazdy to jeden dokument bez list - sekcja klubów
            # rozliczających się samych tylko, gdy włączona w ustawieniach.
            if item.judge_id not in judges or not look.get("show_outside", False):
                continue
            outside_rows.append({
                "judge_id": item.judge_id,
                "name": display_judge_name(item.judge_name),
                "day_label": item.day.strftime("%d.%m.%Y") if item.day else "-",
                "route": item.route,
                "total_km": item.total_km,
                "amount": item.amount,
                "first_of_judge": item.judge_id != previous_outside,
                "national_km": item.distance_source == NATIONAL_SOURCE,
            })
            previous_outside = item.judge_id

        context = {
            "draft": draft,
            "show_matches": bool(look.get("show_matches")),
            "show_subtitle": bool(look.get("show_subtitle", True)),
            "show_period": _show_period(look, ""),
            "file_period": f"{payload.month:02d}_{payload.year}",
            "org_name": _org(province)["name"],
            "org_address": _org(province)["address"],
            "document_number": number,
            "period_label": period["label"],
            "include_future": payload.include_future,
            "include_zprp": payload.include_zprp,
            "judges_count": len(judges),
            "judges_word": _plural(len(judges), "sędzia", "sędziów", "sędziów"),
            "trips_word": _plural(len(rows), "wyjazd", "wyjazdy", "wyjazdów"),
            "rows": rows,
            # Wyjazdy zebrane pod sedziami, z wierszem „Razem" dla kazdego.
            "groups": group_by_judge(rows),
            "total_amount": total_amount,
            "total_km": total_km,
            "total_in_words": amount_in_words(total_amount),
            "outside_rows": outside_rows,
            "outside_groups": group_by_judge(outside_rows),
            "outside_total_amount": round(sum(r["amount"] for r in outside_rows), 2),
            "outside_total_km": sum(r["total_km"] for r in outside_rows),
            "outside_clubs": outside["clubs"],
            "national_km": any(r["national_km"] for r in rows),
            "outside_national_km": any(r["national_km"] for r in outside_rows),
            "national_footnote": NATIONAL_FOOTNOTE,
        }
        totals = {"judges": len(judges), "amount": total_amount, "km": total_km, "trips": len(rows)}
        return context, totals

    return await _issue(province, G.PRZEJAZDY, payload, period, candidates, build)


@router.get("/documents", summary="Wystawione dokumenty okręgu")
async def documents(
    province: str = Query(...),
    year: Optional[int] = Query(None),
    limit: int = Query(100, ge=1, le=500),
):
    query = (
        select(province_settlement_documents)
        .where(province_settlement_documents.c.province == require_province(province))
        .order_by(province_settlement_documents.c.created_at.desc())
        .limit(limit)
    )
    if year:
        query = query.where(province_settlement_documents.c.period_year == year)
    rows = await database.fetch_all(query)
    return {
        "documents": [
            {
                "id": row["id"],
                "kind": row["kind"],
                "number": row["number"],
                "year": row["period_year"],
                "month": row["period_month"],
                "include_future": row["include_future"],
                "judges": len(row["judge_ids"] or []),
                "totals": row["totals_json"],
                "created_at": row["created_at"].isoformat() if row["created_at"] else None,
                "created_by": row["created_by"],
                # „anulowana" = numer unieważniony przy odblokowaniu podziału na listy.
                "status": row["status"],
            }
            for row in rows
        ]
    }


class ZipFile(BaseModel):
    token: str
    filename: str


class ZipRequest(BaseModel):
    files: list[ZipFile]
    filename: str = "teczka.zip"


@router.post("/zip", summary="Teczka: kilka wygenerowanych PDF-ów w jednym ZIP-ie")
async def zip_pdfs(payload: ZipRequest):
    """
    Listy A, B, C... wygenerowane osobno (07.10.2026) - jednym pobraniem.
    Pliki muszą jeszcze leżeć w katalogu pobrań (żyją tyle, co zwykły PDF).
    """
    import zipfile

    if not payload.files:
        raise HTTPException(400, "Teczka jest pusta.")
    if len(payload.files) > 40:
        raise HTTPException(400, "Za dużo plików w jednej teczce.")
    os.makedirs(DOWNLOAD_DIR, exist_ok=True)
    token = str(uuid.uuid4())
    target = os.path.join(DOWNLOAD_DIR, f"{token}.zip")
    used: set[str] = set()
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for item in payload.files:
            source = os.path.join(DOWNLOAD_DIR, f"{os.path.basename(item.token)}.pdf")
            if not os.path.exists(source):
                raise HTTPException(404, f"Plik {item.filename} wygasł - wygeneruj teczkę jeszcze raz.")
            name = os.path.basename(item.filename) or f"{item.token}.pdf"
            while name in used:
                name = f"_{name}"
            used.add(name)
            archive.write(source, arcname=name)
    filename = os.path.basename(payload.filename) or "teczka.zip"
    return {
        "token": token,
        "filename": filename,
        "download_url": (
            f"/province/settlements/pdf/download-zip/{token}?filename={urllib.parse.quote(filename)}"
        ),
    }


@router.get("/download-zip/{token}", summary="Pobierz teczkę ZIP")
async def download_zip(token: str, filename: str = Query("teczka.zip")):
    path = os.path.join(DOWNLOAD_DIR, f"{os.path.basename(token)}.zip")
    if not os.path.exists(path):
        raise HTTPException(404, "Teczka wygasła albo nie istnieje")
    return FileResponse(path, media_type="application/zip", filename=filename)


@router.get("/download/{token}", summary="Pobierz wygenerowany PDF")
async def download(token: str, filename: str = Query("rozliczenie.pdf")):
    safe = os.path.basename(token)
    path = os.path.join(DOWNLOAD_DIR, f"{safe}.pdf")
    if not os.path.exists(path):
        raise HTTPException(404, "Plik wygasł albo nie istnieje")
    return FileResponse(path, media_type="application/pdf", filename=filename)
