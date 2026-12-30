"""
Ręczne mecze z rachunkiem (np. SPARING) - cała reguła wyceny.

Decyzje użytkownika z 23.09.2026:
  - mecz dopisany z karty klubu „działa jak wypłata, ale tworzy mecz z
    rachunkiem": trafia do OBCIĄŻEŃ klubu (nie do wpłat/wypłat) i jednocześnie
    do rozliczeń SĘDZIÓW jak zwykły mecz - ryczałt i przejazd w miesiącu dnia
    meczu, w zestawieniu ekwiwalentów, na liście przejazdów i w „Moich
    rozliczeniach" w aplikacji,
  - kwota to RYCZAŁT ZA MECZ NA SĘDZIEGO, osobno boiskowy i stolikowy.
    Domyślnie z tabeli okręgu obowiązującej w dniu meczu (numer bez kategorii,
    np. „SPARING", liczy się jak „Inne"); wartości można zmienić,
  - przełącznik brutto/netto: podana kwota netto jest zamieniana na brutto
    DOKŁADNĄ odwrotnością `settlement_rates.net_parts` (patrz `gross_from_net`),
  - przejazd sędziego = km w jedną stronę (miasto domowe -> miasto meczu) x 2
    x stawka za km okręgu (Śląsk 0,70 zł). Przełącznik „zwrot za dojazd"
    wyłącza przejazdy całej obsadzie,
  - rachunek klubu = suma ryczałtów + przejazdy.

Decyzja z 25.09.2026 - STAWKA NA SĘDZIEGO: kwota roli (boiskowy/stolikowy)
jest tylko DOMYŚLNA. Każdy sędzia może mieć własny ryczałt (`fee_amount`
w swojej podstawie `fee_mode` - brutto albo netto) i własny zwrot za dojazd
(`travel_on`). Brak tych pól = sędzia idzie za stawką roli, więc stare
rekordy (sprzed 25.09) liczą się dokładnie tak jak wcześniej. Rachunek klubu
= suma brutto KAŻDEGO sędziego + jego przejazd; w rozliczeniu sędziego silnik
bierze jego własne brutto (`Assignment.fixed_gross`).

JEDEN RACHUNEK, DWIE STRONY. Rekord ręcznego meczu zamienia się tu na zwykłe
obsady silnika (`settlement_engine.Assignment`) z GOTOWĄ kwotą
(`fixed_gross`, `fixed_travel`) zamiast stawki z tabeli. Z tych obsad liczy się
i miesiąc sędziego (KUP i podatek od sumy miesiąca - `settle_period`), i wiersz
obciążenia klubu (`charge_rows`) - więc kwoty po obu stronach nie mają jak się
rozjechać.

MODUŁ-LIŚĆ: bez bazy i sieci, żeby cała reguła chodziła w teście.
"""

from __future__ import annotations

import json
import re
from datetime import date, datetime, time, timedelta
from typing import Any, Iterable, Optional
from zoneinfo import ZoneInfo

from app import club_charges as C
from app import manual_people_rules as MP
from app import settlement_engine as E
from app import settlement_rates as R
from app.district_payer import DISTRICT_PAYER_ID, is_district_payer
from app.settlement_money import money, money_sum

#: Prefiks klucza meczu. Terminarz okręgu ma „d:", lista sędziego „o:".
KEY_PREFIX = "manual:"
#: `origin` obsady z ręcznego meczu - po nim silnik i statystyki go poznają.
ORIGIN = "manual"
#: Numer meczu, gdy nikt go nie podał.
DEFAULT_CODE = "SPARING"

#: Rodzaj pozycji: zwykły mecz albo TURNIEJ jako jedna pozycja zbiorcza
#: (02.12.2026): nazwa, dni od-do, hala, miasto i lista osób - każdej osobie
#: kwota za turniej ALBO stawka x liczba meczów, dojazd raz na dzień obecności.
KIND_MATCH = "match"
KIND_TOURNAMENT = "tournament"
#: Numer meczu w wierszu turnieju - po nim silnik i listy poznają pozycję.
TOURNAMENT_CODE = "TURNIEJ"
PAY_LUMP = "lump"
PAY_RATE = "rate"
#: Najdłuższy turniej (dni) i górna granica kwoty jednej osoby za cały turniej.
MAX_TOURNAMENT_DAYS = 31
MAX_TOURNAMENT_FEE = 20000

#: Płatnik: klub (obciążenie i budżet klubu) albo okręg - sama wypłata, żaden
#: klub nie jest obciążony. Okręg to zarezerwowany numer `OKREG`
#: (`district_payer`), więc w bazie nadal jest to `club_id`.
PAYER_CLUB = "club"
PAYER_DISTRICT = "district"

FIELD = "field"
TABLE = "table"
ROLE_OF = {FIELD: R.ROLE_FIELD, TABLE: R.ROLE_TABLE}

MODE_GROSS = "gross"
MODE_NET = "net"
#: Słowa, którymi ekran może nazwać podstawę kwoty.
_MODE_WORDS = {
    "gross": MODE_GROSS,
    "brutto": MODE_GROSS,
    "net": MODE_NET,
    "netto": MODE_NET,
}

#: Górna granica ryczałtu jednego sędziego za jeden mecz - wyżej to niemal
#: na pewno literówka (dodatkowe zero), więc zapis się zatrzymuje i mówi dlaczego.
MAX_FEE = 5000

#: Godzina meczu bez podanej godziny - środek dnia, żeby żadna strefa czasowa
#: nie przesunęła meczu na inny dzień (a więc na inny miesiąc rozliczenia).
DEFAULT_TIME = time(12, 0)
WARSAW = ZoneInfo("Europe/Warsaw")

#: Ostatnia deska, gdy okręg nie ma żadnej tabeli stawek (ani własnej, ani
#: gałęzi „okręgowe" tabeli centralnej). Tylko podpowiedź - pole jest edytowalne.
FALLBACK_FEES = {FIELD: 117, TABLE: 77}

#: Źródła kilometrów - te same słowa co w rozliczeniu (`settlement_distances`,
#: `national_lookup_rules`: „zprp-table" = ogólnopolska tabela ZPRP), plus
#: ręczne wpisanie.
KM_SOURCES = ("same-city", "table", "zprp-table", "google", "manual", "none")


def _s(value: Any) -> str:
    return str(value if value is not None else "").strip()


def _num(value: Any) -> Optional[float]:
    if value is None or value == "":
        return None
    try:
        out = float(str(value).replace(",", "."))
    except (TypeError, ValueError):
        return None
    return out if out == out else None  # NaN


def is_manual_key(match_key: Any) -> bool:
    return _s(match_key).startswith(KEY_PREFIX)


def match_key(record_id: Any) -> str:
    return f"{KEY_PREFIX}{record_id}"


def record_id_of(key: Any) -> Optional[int]:
    text = _s(key)
    if not text.startswith(KEY_PREFIX):
        return None
    try:
        return int(text[len(KEY_PREFIX):])
    except ValueError:
        return None


def normalize_role(value: Any) -> str:
    """„field" / „table" - przyjmuje też pełne nazwy ról z rozliczeń."""
    text = _s(value).lower()
    if text in (TABLE, "stolik", "stolikowy") or text.startswith("sędzia stolik") or text.startswith("sedzia stolik"):
        return TABLE
    return FIELD


def clean_code(value: Any) -> str:
    """Numer meczu jak wpisany; pusto = „SPARING"."""
    text = " ".join(_s(value).split())
    return text[:40] or DEFAULT_CODE


#: Prawdziwy numer meczu: człony po ukośniku bez spacji i liczba na końcu.
_MATCH_NUMBER = re.compile(r"[^\s/]+(/[^\s/]+)*/\d+")
#: Sam skrót rozgrywek („IIM4", „S/JmK", „LCK 12").
_LEAGUE_ONLY = re.compile(
    r"([A-Z]{1,2}/)?(MP[A-Z0-9]*|PP[MK]?|SP[MK]|ML[MK](1213)?M?R?|JM[MK]|J[MK]|DZ[MK]|III[MK]|II[MK]|I[MK][A-D]?"
    r"|LC[MK]?|BS[MK]|OS[MK]|S[MK])\d*( \d+)?"
)


def rate_code(value: Any) -> str:
    """
    Numer, po którym wolno rozpoznać ligę: stawkę, zł/km i źródło kilometrów.

    `settlement_rates` szuka skrótu ligi jako PODCIĄGU, a tu człowiek wpisuje
    dowolną nazwę: „Stolik nr 1" i „10-lecie Górnika" (IK), „Mecz towarzyski"
    (SK) stawały się meczami centralnymi - 0,80 zł/km i bez tabeli okręgu
    (zgłoszenie z 30.12.2026). Nazwa, która nie jest numerem, liczy się jak
    zwykły mecz okręgu (`DEFAULT_CODE`).
    """
    text = clean_code(value)
    folded = re.sub(r"\s*/\s*", "/", R.strip_dia(text).upper().strip())
    if _MATCH_NUMBER.fullmatch(folded) or _LEAGUE_ONLY.fullmatch(folded):
        return text
    return DEFAULT_CODE


def club_season(day: Optional[date]) -> str:
    """
    Sezon panelu klubów dla dnia meczu - ta sama granica co
    `province_clubs.season_range` (1.09 - 31.08), bo to ona decyduje, w którym
    sezonie karta klubu pokaże mecz.
    """
    if day is None:
        return ""
    start = day.year if day.month >= 9 else day.year - 1
    return f"{start}/{start + 1}"


def parse_time(value: Any) -> Optional[time]:
    match = re.match(r"^\s*(\d{1,2})[:.](\d{2})", _s(value))
    if not match:
        return None
    hour, minute = int(match.group(1)), int(match.group(2))
    if hour > 23 or minute > 59:
        return None
    return time(hour, minute)


def match_instant(day: date, match_time: Any = None) -> datetime:
    """Dzień i godzina meczu w czasie POLSKIM jako chwila ze strefą."""
    return datetime.combine(day, parse_time(match_time) or DEFAULT_TIME, tzinfo=WARSAW)


# ---------------------------------------------------------------------------
# Brutto / netto
# ---------------------------------------------------------------------------

def net_of(gross: float) -> float:
    """Netto jednego ryczałtu - wprost z `settlement_rates.net_parts` (z groszami)."""
    return money(R.net_parts(money(gross))["net"])


def gross_from_net(net: float) -> float:
    """
    Najmniejsze brutto, którego netto (`net_parts`) jest >= podanego.

    Odwrotność liczona dokładnie, przeszukaniem, a nie wzorem: `net_parts`
    zaokrągla koszty i podatek do złotówki (tak każe ordynacja podatkowa) i ma
    próg 200 zł (KUP 20% dopiero POWYŻEJ 200 zł, podatek 12% od reszty), więc
    wzór odwrotny myliłby się o złotówkę przy zaokrągleniach.

    Grosze netto zostają: podatek jest w pełnych złotych, więc brutto ma te same
    grosze co netto - szukamy tylko pełnych złotych (24.09.2026: kwoty nigdzie
    nie mogą być zaokrąglane do złotówki).

    ⚠ Luka przy progu: brutto 200 zł daje 176 zł netto, a 201 zł już 182 zł
    (od 201 zł wchodzą koszty uzyskania). Netto 177-181 zł nie da się więc
    uzyskać DOKŁADNIE - dostaje brutto 201 zł, a wycena mówi, ile wyjdzie netto
    naprawdę (`net_of`).
    """
    target = money(net)
    if target <= 0:
        return 0
    cents = int(round(target * 100)) % 100
    # Netto to co najmniej ~84% brutto (0.88 poniżej progu, 0.904 powyżej),
    # więc brutto nie przekroczy 1.2 x netto + zapas na zaokrąglenia.
    low = max(0, int(target * 0.95) - 2)
    high = int(target * 1.25) + 10
    for whole in range(low, high + 1):
        gross = money(whole + cents / 100)
        if gross > 0 and net_of(gross) >= target:
            return gross
    return money(high + cents / 100)


def normalize_mode(value: Any, fallback: Optional[str] = MODE_GROSS) -> Optional[str]:
    """„gross"/„brutto" -> gross, „net"/„netto" -> net; inne słowo -> `fallback`."""
    return _MODE_WORDS.get(_s(value).lower(), fallback)


def fee_gross(amount: Any, mode: str) -> float:
    """Ryczałt z formularza (brutto albo netto) -> brutto z groszami."""
    value = _num(amount) or 0.0
    if value <= 0:
        return 0
    if normalize_mode(mode) == MODE_NET:
        return gross_from_net(value)
    return money(value)


def person_tax_mode(raw: dict) -> str:
    """Tryb podatku pozycji: sędzia z ZPRP zawsze `judge`, osoba ręczna - z jej wpisu."""
    if not MP.is_person_id(raw.get("judge_id")):
        return MP.TAX_JUDGE
    return MP.clean_tax_mode(raw.get("tax_mode"), MP.TAX_JUDGE) or MP.TAX_JUDGE


def official_fee(raw: dict, *, role_gross: float, record_mode: Any = MODE_GROSS) -> dict:
    """
    Ryczałt JEDNEGO sędziego - własny albo domyślny z roli.

    `fee_amount` podany (liczba) = własna stawka w podstawie `fee_mode`
    (brak podstawy = podstawa całego meczu). Brak `fee_amount` = sędzia idzie
    za stawką roli - tak liczą się wszystkie rekordy sprzed 25.09.2026.

    Zwraca: fee_amount (None = domyślna), fee_mode, fee_custom, fee_gross, fee_net.
    """
    base_mode = normalize_mode(record_mode) or MODE_GROSS
    mode = normalize_mode(raw.get("fee_mode"), base_mode) or base_mode
    amount = _num(raw.get("fee_amount"))
    tax_mode = person_tax_mode(raw)
    if tax_mode in MP.FLAT_MODES:
        # Osoba bez potrąceń: wpisana kwota to kwota wypłacana (brutto = netto),
        # bez przeliczania netto -> brutto.
        gross = money(amount) if amount is not None else money(role_gross)
        return {
            "fee_amount": money(amount) if amount is not None else None,
            "fee_mode": tax_mode,
            "fee_custom": amount is not None and gross != money(role_gross),
            "fee_gross": gross,
            "fee_net": gross,
        }
    if amount is None:
        gross = money(role_gross)
        return {
            "fee_amount": None,
            "fee_mode": mode,
            "fee_custom": False,
            "fee_gross": gross,
            "fee_net": net_of(gross) if gross > 0 else 0.0,
        }
    amount = money(amount)
    gross = fee_gross(amount, mode)
    return {
        "fee_amount": amount,
        "fee_mode": mode,
        # Kwota równa domyślnej to wciąż „za rolą" - ekran nie pokaże znacznika.
        "fee_custom": gross != money(role_gross),
        "fee_gross": gross,
        "fee_net": net_of(gross) if gross > 0 else 0.0,
    }


# ---------------------------------------------------------------------------
# Podpowiedzi z tabel okręgu
# ---------------------------------------------------------------------------

def _content(version: Any) -> Any:
    if version is None:
        return None
    return version.get("content") if isinstance(version, dict) else getattr(version, "content", None)


def default_fee(
    code: Any,
    role: str,
    day: date,
    *,
    central_versions: Iterable[Any],
    province_versions: Iterable[Any],
    distance_km: float = 10.0,
) -> tuple[float, str]:
    """
    Domyślny ryczałt brutto dla roli - (kwota, skąd).

    Kolejność: numer meczu rozpoznany przez `calculate_gross` (np. „S/JmM/12"),
    potem kategoria „Inne" z tabeli okręgu z dnia meczu (tak liczy się numer
    bez kategorii, np. „SPARING"), potem gałąź „okręgowe" tabeli centralnej,
    a na końcu stała podpowiedź. Źródło idzie do ekranu, żeby było widać, czy
    kwota pochodzi z tabeli, czy jest zgadnięta.
    """
    role_name = ROLE_OF.get(role, R.ROLE_FIELD)
    central = _content(R.pick_version(list(central_versions or []), day))
    provincial = _content(R.pick_version(list(province_versions or []), day))
    km = float(distance_km or 0)

    text = rate_code(code)
    if text != DEFAULT_CODE:
        hit = R.calculate_gross(
            code=text,
            role=role_name,
            distance_km=km,
            when=day,
            central_book=central,
            province_content=provincial,
        )
        if hit > 0:
            return money(hit), "code"

    other = R.provincial_gross(provincial, km, "Inne", role_name, day)
    if other > 0:
        return money(other), "province"
    fallback = R.district_fallback(central, km, role_name)
    if fallback > 0:
        return money(fallback), "central"
    return FALLBACK_FEES.get(role, FALLBACK_FEES[FIELD]), "fallback"


def km_rate(
    code: Any,
    province: str,
    day: date,
    *,
    central_versions: Iterable[Any],
    province_versions: Iterable[Any],
) -> float:
    """Stawka za km (w jedną stronę) - ta sama funkcja co w rozliczeniu."""
    central = _content(R.pick_version(list(central_versions or []), day))
    provincial = _content(R.pick_version(list(province_versions or []), day))
    return float(
        R.kilometer_rate(
            code=rate_code(code),
            province=province,
            province_content=provincial,
            central_book=central,
            when=day,
        )
    )


# ---------------------------------------------------------------------------
# Wycena
# ---------------------------------------------------------------------------

def price_officials(
    officials: Iterable[dict],
    *,
    field_fee: float,
    table_fee: float,
    rate: float,
    travel_enabled: bool,
    rate_mode: Any = MODE_GROSS,
) -> list[dict]:
    """
    Obsada z kwotami: ryczałt sędziego (własny albo z roli), przejazd
    z km x 2 x stawka.

    Każdy wiersz: judge_id, name, role (field|table), home_city, km_one_way,
    km_source, fee_amount, fee_mode, fee_custom, fee_gross, fee_net,
    travel_on, travel. Przejazd liczy `settlement_rates.travel_pln` - ta sama
    funkcja co dla meczów z terminarza, do grosza. Przejazd sędziego wymaga
    OBU zgód: zwrotu za dojazd całego meczu i jego własnego `travel_on`
    (brak = tak).
    """
    out: list[dict] = []
    for raw in officials or []:
        role = normalize_role(raw.get("role"))
        km = _num(raw.get("km_one_way"))
        km = max(0.0, round(km, 1)) if km is not None else None
        source = _s(raw.get("km_source")) or ("none" if km is None else "manual")
        if source not in KM_SOURCES:
            source = "manual"
        travel_on = raw.get("travel_on")
        travel_on = True if travel_on is None else bool(travel_on)
        travel = R.travel_pln(km, rate) if (travel_enabled and travel_on and km) else 0.0
        fee = official_fee(
            raw,
            role_gross=field_fee if role == FIELD else table_fee,
            record_mode=rate_mode,
        )
        out.append(
            {
                "judge_id": _s(raw.get("judge_id")),
                "name": _s(raw.get("name")),
                "role": role,
                "home_city": _s(raw.get("home_city")),
                "km_one_way": km,
                "km_source": source,
                **fee,
                "travel_on": travel_on,
                "travel": float(travel),
                "manual_person": MP.is_person_id(raw.get("judge_id")),
                "tax_mode": person_tax_mode(raw),
            }
        )
    # Boiskowi przed stolikowymi - kolejność rachunku i listy w karcie klubu.
    out.sort(key=lambda item: (0 if item["role"] == FIELD else 1))
    return out


def totals_of(priced: Iterable[dict]) -> dict:
    items = list(priced)
    gross = money_sum(item["fee_gross"] for item in items)
    travel = money_sum(item["travel"] for item in items)
    return {
        "officials": len(items),
        "field": sum(1 for item in items if item["role"] == FIELD),
        "table": sum(1 for item in items if item["role"] == TABLE),
        # Ilu sędziów ma własną stawkę (inną niż stawka roli).
        "custom": sum(1 for item in items if item.get("fee_custom")),
        "gross": gross,
        # Netto przy jednym meczu w miesiącu - podpowiedź; naprawdę KUP
        # i podatek liczą się od sumy miesiąca sędziego.
        "net": money_sum(
            item["fee_net"] if item.get("fee_net") is not None else net_of(item["fee_gross"])
            for item in items
        ),
        "travel": travel,
        "km": round(
            sum(
                float(item["km_one_way"] or 0) * max(1, int(item.get("travel_days") or 1))
                for item in items
                if item["travel"]
            )
            * R.ROUND_TRIP,
            1,
        ),
        "total": money_sum((gross, travel)),
    }


def problems(
    *,
    day: Optional[date],
    city: Any,
    officials: Iterable[dict],
    field_fee: float,
    table_fee: float,
    travel_enabled: bool,
) -> list[str]:
    """
    Czego brakuje do zapisu - każdy brak własnym zdaniem, nigdy cicha blokada.
    Pusta lista = można zapisać.
    """
    items = list(officials or [])
    out: list[str] = []
    if day is None:
        out.append("Wybierz dzień meczu.")
    if not _s(city):
        out.append("Podaj miasto meczu.")
    if not items:
        out.append("Dodaj co najmniej jednego sędziego.")
    if any(not item.get("judge_id") for item in items):
        out.append("Każdy sędzia musi być wybrany z listy okręgu.")
    seen: set[tuple[str, str]] = set()
    for item in items:
        key = (_s(item.get("judge_id")), normalize_role(item.get("role")))
        if key[0] and key in seen:
            out.append(f"{item.get('name') or key[0]} jest dodany dwa razy w tej samej roli.")
        seen.add(key)
    # Stawka roli musi być dodatnia tylko wtedy, gdy ktoś za nią idzie.
    following = {normalize_role(item.get("role")) for item in items if _num(item.get("fee_amount")) is None}
    if FIELD in following and field_fee <= 0:
        out.append("Podaj ryczałt boiskowego większy od zera.")
    if TABLE in following and table_fee <= 0:
        out.append("Podaj ryczałt stolikowego większy od zera.")
    for item in items:
        name = item.get("name") or item.get("judge_id") or "sędzia"
        own = _num(item.get("fee_amount"))
        if own is not None and own <= 0:
            out.append(f"Ryczałt dla {name} musi być większy od zera - wpisz kwotę albo przywróć domyślną.")
        gross = _num(item.get("fee_gross")) or 0
        if gross > MAX_FEE:
            out.append(
                f"Ryczałt dla {name} ({_pln(gross)} brutto) wygląda na pomyłkę - "
                f"najwyżej {_pln(MAX_FEE)} za mecz."
            )
    if travel_enabled:
        missing = [
            item.get("name") or item.get("judge_id") or "sędzia"
            for item in items
            if item.get("travel_on", True) is not False and _num(item.get("km_one_way")) is None
        ]
        if missing:
            out.append(
                "Brak kilometrów dla: " + ", ".join(str(name) for name in missing)
                + ". Wpisz je albo wyłącz zwrot za dojazd."
            )
    return out


def _pln(value: float) -> str:
    """„5 000,00 zł" - kwota w komunikacie, po polsku."""
    whole, cents = f"{money(value):.2f}".split(".")
    groups = []
    while len(whole) > 3:
        groups.insert(0, whole[-3:])
        whole = whole[:-3]
    groups.insert(0, whole)
    return f"{' '.join(groups)},{cents} zł"


# ---------------------------------------------------------------------------
# Turniej jako jedna pozycja zbiorcza
# ---------------------------------------------------------------------------

def tournament_days(day_from: Optional[date], day_to: Optional[date]) -> list[date]:
    """Dni turnieju od-do włącznie; pusta lista przy braku albo odwróconym zakresie."""
    if day_from is None or day_to is None or day_to < day_from:
        return []
    count = min((day_to - day_from).days + 1, MAX_TOURNAMENT_DAYS + 1)
    return [day_from + timedelta(days=offset) for offset in range(count)]


def present_days(raw: Any, window: list[date]) -> list[date]:
    """
    Dni obecności osoby w oknie turnieju. Brak pola = cały turniej; dni spoza
    okna i powtórzenia odpadają, kolejność rosnąca.
    """
    if raw is None:
        return list(window)
    allowed = set(window)
    found: set[date] = set()
    for item in raw if isinstance(raw, (list, tuple)) else []:
        day = R.as_date(item)
        if day is not None and day in allowed:
            found.add(day)
    return sorted(found)


def price_tournament_officials(
    officials: Iterable[dict],
    *,
    day_from: Optional[date],
    day_to: Optional[date],
    rate: float,
    travel_enabled: bool,
    rate_mode: Any = MODE_GROSS,
) -> list[dict]:
    """
    Osoby turnieju z kwotami. Każda dostaje JEDNĄ kwotę za turniej:
      - `pay_mode` "lump": `fee_amount` = kwota za cały turniej,
      - `pay_mode` "rate": `rate` x `matches` (stawka x liczba meczów).
    Podstawa kwoty (`fee_mode` brutto/netto) działa jak przy meczu; osoba bez
    potrąceń (`tax_mode` gross/net) dostaje kwotę wprost. Dojazd = km w obie
    strony x stawka x LICZBA DNI OBECNOŚCI (raz na dzień).
    """
    window = tournament_days(day_from, day_to)
    base_mode = normalize_mode(rate_mode) or MODE_GROSS
    out: list[dict] = []
    for raw in officials or []:
        role = normalize_role(raw.get("role"))
        km = _num(raw.get("km_one_way"))
        km = max(0.0, round(km, 1)) if km is not None else None
        source = _s(raw.get("km_source")) or ("none" if km is None else "manual")
        if source not in KM_SOURCES:
            source = "manual"
        travel_on = raw.get("travel_on")
        travel_on = True if travel_on is None else bool(travel_on)
        days = present_days(raw.get("days"), window)
        pay_mode = PAY_RATE if _s(raw.get("pay_mode")).lower() == PAY_RATE else PAY_LUMP
        matches = int(_num(raw.get("matches")) or 0)
        unit = _num(raw.get("rate"))
        lump = _num(raw.get("fee_amount"))
        if pay_mode == PAY_RATE:
            entered = money((unit or 0) * matches) if (unit or 0) > 0 and matches > 0 else 0
        else:
            entered = money(lump) if lump is not None and lump > 0 else 0
        tax_mode = person_tax_mode(raw)
        fee_mode = normalize_mode(raw.get("fee_mode"), base_mode) or base_mode
        if tax_mode in MP.FLAT_MODES:
            gross = money(entered)
            fee_mode = tax_mode
        else:
            gross = fee_gross(entered, fee_mode)
        per_day = R.travel_pln(km, rate) if (travel_enabled and travel_on and km) else 0.0
        travel = money(per_day * len(days)) if per_day else 0.0
        out.append(
            {
                "judge_id": _s(raw.get("judge_id")),
                "name": _s(raw.get("name")),
                "role": role,
                "home_city": _s(raw.get("home_city")),
                "km_one_way": km,
                "km_source": source,
                "pay_mode": pay_mode,
                "fee_amount": money(lump) if (pay_mode == PAY_LUMP and lump is not None) else None,
                "rate": money(unit) if (pay_mode == PAY_RATE and unit is not None) else None,
                "matches": matches if pay_mode == PAY_RATE else None,
                "fee_entered": float(entered),
                "fee_mode": fee_mode,
                "fee_custom": False,
                "fee_gross": gross,
                "fee_net": gross if tax_mode in MP.FLAT_MODES else (net_of(gross) if gross > 0 else 0.0),
                "days": [day.isoformat() for day in days],
                "travel_days": len(days),
                "travel_on": travel_on,
                "travel": float(travel),
                "manual_person": MP.is_person_id(raw.get("judge_id")),
                "tax_mode": tax_mode,
            }
        )
    out.sort(key=lambda item: (0 if item["role"] == FIELD else 1))
    return out


def tournament_problems(
    *,
    name: Any,
    day_from: Optional[date],
    day_to: Optional[date],
    city: Any,
    officials: Iterable[dict],
    travel_enabled: bool,
) -> list[str]:
    """Czego brakuje do zapisu turnieju - każdy brak własnym zdaniem."""
    items = list(officials or [])
    out: list[str] = []
    if not _s(name):
        out.append("Podaj nazwę turnieju.")
    if day_from is None:
        out.append("Wybierz pierwszy dzień turnieju.")
    elif day_to is None:
        out.append("Wybierz ostatni dzień turnieju.")
    elif day_to < day_from:
        out.append("Ostatni dzień turnieju nie może być przed pierwszym.")
    elif (day_to - day_from).days + 1 > MAX_TOURNAMENT_DAYS:
        out.append(f"Turniej może trwać najwyżej {MAX_TOURNAMENT_DAYS} dni.")
    if not _s(city):
        out.append("Podaj miasto turnieju.")
    if not items:
        out.append("Dodaj co najmniej jedną osobę.")
    if any(not item.get("judge_id") for item in items):
        out.append("Każda osoba musi być wybrana z listy sędziów albo z kartoteki.")
    seen: set[str] = set()
    for item in items:
        who = item.get("name") or item.get("judge_id") or "osoba"
        key = _s(item.get("judge_id"))
        if key and key in seen:
            out.append(f"{who} jest dodana dwa razy.")
        seen.add(key)
        if not item.get("days"):
            out.append(f"Zaznacz co najmniej jeden dzień obecności dla {who}.")
        if item.get("pay_mode") == PAY_RATE:
            if not _num(item.get("rate")) or float(item["rate"]) <= 0:
                out.append(f"Podaj stawkę za mecz dla {who}.")
            if not item.get("matches") or int(item["matches"]) < 1:
                out.append(f"Podaj liczbę meczów dla {who}.")
        elif not item.get("fee_amount") or float(item["fee_amount"]) <= 0:
            out.append(f"Podaj kwotę za turniej dla {who}.")
        gross = _num(item.get("fee_gross")) or 0
        if gross > MAX_TOURNAMENT_FEE:
            out.append(
                f"Kwota dla {who} ({_pln(gross)} brutto) wygląda na pomyłkę - "
                f"najwyżej {_pln(MAX_TOURNAMENT_FEE)} za turniej."
            )
    if travel_enabled:
        missing = [
            item.get("name") or item.get("judge_id") or "osoba"
            for item in items
            if item.get("travel_on", True) is not False and _num(item.get("km_one_way")) is None
        ]
        if missing:
            out.append(
                "Brak kilometrów dla: " + ", ".join(str(label) for label in missing)
                + ". Wpisz je albo wyłącz zwrot za dojazd."
            )
    return out


# ---------------------------------------------------------------------------
# Rekord -> obsady silnika -> wiersz obciążenia
# ---------------------------------------------------------------------------

def officials_of(record: dict) -> list[dict]:
    """Obsada z rekordu - JSON trzymany w kolumnie tekstowej."""
    raw = record.get("officials")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw or "[]")
        except ValueError:
            raw = []
    return [item for item in (raw or []) if isinstance(item, dict)]


def _teams_label(club_name: str) -> str:
    """
    Napis „drużyn" przy obsadzie - sama nazwa klubu, BEZ „ - ".

    ⚠ Separator „ - " oznacza dla `club_charges.host_from_teams` parę
    „Gospodarz - Gość". Bez niego gospodarz jest pusty, więc most
    `settlement_club_scope` nie przeniesie ręcznego meczu do rozliczenia
    klubu płacącego samemu - sędziom płaci okręg, a klub oddaje to okręgowi.
    """
    return " ".join(_s(club_name).replace(" - ", " ").split())


def _totals(record: dict) -> dict:
    raw = record.get("totals")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw or "{}")
        except ValueError:
            raw = {}
    return raw if isinstance(raw, dict) else {}


def _km_rate_of(record: dict) -> Optional[float]:
    """Stawka za km zapisana przy wycenie - idzie do kolumny „stawka" listy przejazdów."""
    value = _num(_totals(record).get("km_rate"))
    return value if value and value > 0 else None


def assignments_of(record: dict, *, club_name: str = "") -> list[E.Assignment]:
    """Rekord ręcznego meczu jako zwykłe obsady silnika z gotową kwotą."""
    day = record.get("day")
    if isinstance(day, datetime):
        day = day.date()
    if not isinstance(day, date):
        day = R.as_date(day)
    if day is None:
        return []
    when = match_instant(day, record.get("match_time"))
    key = match_key(record.get("id"))
    if kind_of(record) == KIND_TOURNAMENT:
        return _tournament_assignments(record, key, when, day)
    code = clean_code(record.get("code"))
    city = _s(record.get("city"))
    travel_enabled = bool(record.get("travel_enabled", True))
    out: list[E.Assignment] = []
    for item in officials_of(record):
        judge_id = _s(item.get("judge_id"))
        if not judge_id:
            continue
        km = _num(item.get("km_one_way"))
        # Sędzia bez własnego zwrotu (`travel_on` false) nie trafia na listę
        # przejazdów - jak przy wyłączonym zwrocie całego meczu.
        travel_on = travel_enabled and item.get("travel_on", True) is not False
        travel = float(item.get("travel") or 0) if travel_on else 0.0
        out.append(
            E.Assignment(
                match_key=key,
                judge_id=judge_id,
                judge_name=_s(item.get("name")),
                match_at=when,
                match_code=code,
                role=ROLE_OF[normalize_role(item.get("role"))],
                origin=ORIGIN,
                city=city,
                home_city=_s(item.get("home_city")),
                teams=_teams_label(club_name),
                distance_km=km if travel_on else None,
                distance_source=_s(item.get("km_source")) or None,
                fixed_gross=float(item.get("fee_gross") or 0),
                fixed_travel=travel,
                fixed_km_rate=_km_rate_of(record),
                tax_mode=person_tax_mode(item),
                manual_info={"kind": KIND_MATCH, "record_id": record.get("id")},
            )
        )
    return out


def payer_club_id(payer: Any, club_id: Any) -> str:
    """Numer płatnika z pola `payer`: okręg = `OKREG`, inaczej wskazany klub."""
    if _s(payer).lower() == PAYER_DISTRICT or is_district_payer(club_id):
        return DISTRICT_PAYER_ID
    return _s(club_id)


def kind_of(record: dict) -> str:
    """Rodzaj pozycji; stare rekordy (bez kolumny) to zwykłe mecze."""
    return KIND_TOURNAMENT if _s(record.get("kind")) == KIND_TOURNAMENT else KIND_MATCH


def tournament_name(record: dict) -> str:
    return " ".join(_s(record.get("name")).split())


def _day_of(value: Any) -> Optional[date]:
    if isinstance(value, datetime):
        return value.date()
    return value if isinstance(value, date) else R.as_date(value)


def _tournament_assignments(record: dict, key: str, when: datetime, day: date) -> list[E.Assignment]:
    """
    Turniej = JEDNA obsada na osobę (jeden wiersz turnieju w jej rozliczeniu).
    Miesiąc rozliczenia to miesiąc PIERWSZEGO dnia turnieju. Dojazd jest już
    policzony na liczbę dni obecności (`price_tournament_officials`).
    """
    day_to = _day_of(record.get("day_to")) or day
    name = tournament_name(record)
    city = _s(record.get("city"))
    hall = _s(record.get("hall"))
    travel_enabled = bool(record.get("travel_enabled", True))
    out: list[E.Assignment] = []
    for item in officials_of(record):
        judge_id = _s(item.get("judge_id"))
        if not judge_id:
            continue
        km = _num(item.get("km_one_way"))
        travel_on = travel_enabled and item.get("travel_on", True) is not False
        days = [d for d in (item.get("days") or []) if R.as_date(d)]
        travel = float(item.get("travel") or 0) if travel_on else 0.0
        out.append(
            E.Assignment(
                match_key=key,
                judge_id=judge_id,
                judge_name=_s(item.get("name")),
                match_at=when,
                match_code=TOURNAMENT_CODE,
                role=ROLE_OF[normalize_role(item.get("role"))],
                origin=ORIGIN,
                city=city,
                hall=hall,
                home_city=_s(item.get("home_city")),
                teams=_teams_label(name),
                distance_km=km if travel_on else None,
                distance_source=_s(item.get("km_source")) or None,
                fixed_gross=float(item.get("fee_gross") or 0),
                fixed_travel=travel,
                fixed_km_rate=_km_rate_of(record),
                tax_mode=person_tax_mode(item),
                travel_days=max(1, len(days)) if travel_on else 1,
                manual_info={
                    "kind": KIND_TOURNAMENT,
                    "record_id": record.get("id"),
                    "name": name,
                    "day_from": day.isoformat(),
                    "day_to": day_to.isoformat(),
                    "hall": hall,
                    "days": days,
                    "pay_mode": item.get("pay_mode") or PAY_LUMP,
                    "matches": item.get("matches"),
                    "rate": item.get("rate"),
                    "fee_entered": item.get("fee_entered"),
                },
            )
        )
    return out


def charge_rows(
    records: Iterable[dict],
    settled: Iterable[Any],
    *,
    judge_names: Optional[dict[str, str]] = None,
    club_names: Optional[dict[str, str]] = None,
) -> list[C.ChargeRow]:
    """
    Wiersze obciążeń z ręcznych meczów - z obsad JUŻ przeliczonych przez silnik.

    Bierzemy przeliczone (`SettledMatch`), a nie surowe rekordy, bo silnik
    zastosował już zakres sezonu i przełącznik przyszłych meczów - karta klubu
    i rozliczenie sędziego widzą więc dokładnie te same mecze.

    Status zawsze `charged`: ręczny mecz dopisuje się świadomie z karty
    konkretnego klubu, więc ani rozpoznawanie gospodarza, ani „rozlicza się
    przez okręg" go nie dotyczy. Klub oddaje okręgowi to, co okręg wypłaca
    sędziom.
    """
    judge_names = judge_names or {}
    club_names = club_names or {}
    by_id = {int(record["id"]): record for record in records if record.get("id") is not None}
    grouped: dict[str, C.ChargeRow] = {}
    for item in settled:
        record_id = record_id_of(getattr(item, "match_key", ""))
        record = by_id.get(record_id) if record_id is not None else None
        if record is None:
            continue
        row = grouped.get(item.match_key)
        if row is None:
            club_id = _s(record.get("club_id"))
            name = club_names.get(club_id, "")
            row = C.ChargeRow(
                match_key=item.match_key,
                match_at=item.match_at,
                day=item.day,
                code=item.match_code,
                category="Turniej ręczny" if kind_of(record) == KIND_TOURNAMENT else "Mecz ręczny",
                city=item.city,
                host_name=name,
                team_id="",
                team_name="",
                club_id=club_id,
                status=C.CHARGED,
                teams=tournament_name(record) if kind_of(record) == KIND_TOURNAMENT else _s(record.get("note")),
                manual_id=record_id,
            )
            grouped[item.match_key] = row
        row.referees.append(
            C.RefereeShare(
                judge_id=item.judge_id,
                name=judge_names.get(item.judge_id, ""),
                role=item.role,
                gross=money(item.gross),
                travel=float(item.travel or 0),
            )
        )
    out: list[C.ChargeRow] = []
    for row in grouped.values():
        row.referees.sort(key=lambda share: (share.role, share.name, share.judge_id))
        row.gross = money_sum(share.gross for share in row.referees)
        row.travel = money_sum(share.travel for share in row.referees)
        row.amount = money_sum((row.gross, row.travel))
        out.append(row)
    return out


def record_json(record: dict) -> dict:
    """Rekord do edycji w kreatorze."""
    day = record.get("day")
    totals = _totals(record)

    def iso(value: Any) -> Optional[str]:
        return value.isoformat() if hasattr(value, "isoformat") else (value or None)

    return {
        "id": record.get("id"),
        "match_key": match_key(record.get("id")),
        "club_id": _s(record.get("club_id")),
        "payer": PAYER_DISTRICT if is_district_payer(record.get("club_id")) else PAYER_CLUB,
        "kind": kind_of(record),
        "name": tournament_name(record),
        "day_to": iso(record.get("day_to")),
        "hall": _s(record.get("hall")),
        "season": _s(record.get("season")),
        "day": iso(day),
        "match_time": _s(record.get("match_time")) or None,
        "code": clean_code(record.get("code")),
        "city": _s(record.get("city")),
        "distance_source": _s(record.get("distance_source")) or None,
        "travel_enabled": bool(record.get("travel_enabled", True)),
        "rate_mode": _s(record.get("rate_mode")) or MODE_GROSS,
        "field_fee": record.get("field_fee"),
        "table_fee": record.get("table_fee"),
        "officials": officials_of(record),
        "totals": totals or {},
        "note": _s(record.get("note")),
        "created_by": _s(record.get("created_by")) or None,
        "created_at": iso(record.get("created_at")),
        "updated_by": _s(record.get("updated_by")) or None,
        "updated_at": iso(record.get("updated_at")),
    }
