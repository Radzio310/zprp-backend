"""
Kartoteka osób dodanych ręcznie (bez numeru ZPRP) - reguły.

Decyzje właściciela (02.12.2026):
  - kartoteka stała per okręg: imię i nazwisko, miasto zamieszkania, notatka,
    archiwizacja (osoba z pozycjami nie jest kasowana, tylko archiwizowana),
  - tryb podatku jest na OSOBIE:
      `judge`  - jak sędzia (KUP 20% powyżej 200 zł, 12% od sumy miesiąca),
                 domyślny,
      `gross`  - brutto bez potrąceń (do wypłaty = brutto),
      `net`    - wpisana kwota to kwota do ręki, bez potrąceń.
    Silnik liczy `gross` i `net` identycznie (bez KUP i podatku); różnią się
    tylko opisem kwoty na ekranie,
  - klucz silnika to `judge_id` (napis). Osoba ręczna dostaje `mp:<id>` -
    numery ZPRP są liczbowe, więc przedrostek nigdy się z nimi nie zderzy
    (tak samo jak `manual:` przy meczach i `OKREG` przy płatniku).

MODUŁ-LIŚĆ: bez bazy i bez silnika (silnik importuje ten moduł).
"""

from __future__ import annotations

from typing import Any, Optional

PERSON_PREFIX = "mp:"

TAX_JUDGE = "judge"
TAX_GROSS = "gross"
TAX_NET = "net"
TAX_MODES = (TAX_JUDGE, TAX_GROSS, TAX_NET)
#: Tryby bez potrąceń - kwota wpisana = kwota wypłacana.
FLAT_MODES = (TAX_GROSS, TAX_NET)

_WORDS = {
    "judge": TAX_JUDGE,
    "sedzia": TAX_JUDGE,
    "sędzia": TAX_JUDGE,
    "gross": TAX_GROSS,
    "brutto": TAX_GROSS,
    "net": TAX_NET,
    "netto": TAX_NET,
}

NAME_MAX = 120
CITY_MAX = 80
NOTE_MAX = 300


def _s(value: Any) -> str:
    return str(value if value is not None else "").strip()


def person_id(pk: Any) -> str:
    return f"{PERSON_PREFIX}{pk}"


def is_person_id(judge_id: Any) -> bool:
    return _s(judge_id).startswith(PERSON_PREFIX)


def person_pk(judge_id: Any) -> Optional[int]:
    text = _s(judge_id)
    if not text.startswith(PERSON_PREFIX):
        return None
    try:
        return int(text[len(PERSON_PREFIX):])
    except ValueError:
        return None


def clean_tax_mode(value: Any, fallback: Optional[str] = TAX_JUDGE) -> Optional[str]:
    """„judge"/„gross"/„net" (także po polsku); inne słowo -> `fallback`."""
    return _WORDS.get(_s(value).lower(), fallback)


def is_flat(mode: Any) -> bool:
    return clean_tax_mode(mode) in FLAT_MODES


def tax_mode_of(judge_id: Any, modes: Optional[dict[str, str]] = None) -> str:
    """Tryb podatku numeru: sędzia z ZPRP zawsze `judge`, osoba ręczna - z kartoteki."""
    if not is_person_id(judge_id):
        return TAX_JUDGE
    return clean_tax_mode((modes or {}).get(_s(judge_id)), TAX_JUDGE) or TAX_JUDGE


def tax_mode_label(mode: Any) -> str:
    return {
        TAX_GROSS: "brutto, bez potrąceń",
        TAX_NET: "do ręki, bez potrąceń",
    }.get(clean_tax_mode(mode) or TAX_JUDGE, "jak sędzia")


def clean_person(raw: dict) -> tuple[dict, list[str]]:
    """Pola osoby z formularza i lista braków (każdy własnym zdaniem)."""
    name = " ".join(_s(raw.get("name")).split())[:NAME_MAX]
    city = " ".join(_s(raw.get("home_city")).split())[:CITY_MAX]
    note = _s(raw.get("note"))[:NOTE_MAX]
    mode = clean_tax_mode(raw.get("tax_mode"), None) if _s(raw.get("tax_mode")) else TAX_JUDGE
    problems: list[str] = []
    if not name:
        problems.append("Podaj imię i nazwisko osoby.")
    elif len(name.split()) < 2:
        problems.append("Podaj imię i nazwisko osoby (co najmniej dwa wyrazy).")
    if mode is None:
        problems.append("Tryb podatku to: jak sędzia, brutto albo do ręki.")
    return {"name": name, "home_city": city, "note": note, "tax_mode": mode or TAX_JUDGE}, problems
