"""Zbieracz liczb Wideoteki w tle - czyste reguły (bez bazy i sieci). Pętla: `app/mentor_vl_collect.py`.

Po co (decyzja właściciela 26.12.2026): administrator ma widzieć liczby Wideoteki KAŻDEGO sędziego z połączonym
kontem Bastionu, także tych, którzy nie biorą udziału w wyścigu i nie otwierają Wideoteki w BAZIE, oraz rozdzielać je na
„przed apką” (linia bazowa dziennika `mentor_vl_activity`, `source=baseline`) i „w apce” (wszystko, co doszło później:
`sync` + `baza`). Serwer czyta wtedy zakładkę „Rozwiązane” sesją osobistego połączenia tej osoby, bez niej przy
telefonie - tak samo jak `GET /bastion/video-library/summary`, ale NIE zapisuje ruchu w wyścigu (to nie jest aktywność).

Tu: kto jest do odczytu, jak czytać odpowiedź connectora, kiedy przerwać przebieg, ile czekać, a dla tras admina -
stan danych osoby (`data_status`), filtr `data` i liczby przed apką / w apce z dziennika.
"""

from __future__ import annotations

import datetime as dt
import os
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Mapping, Optional

#: Co ile przebieg (s). `BASTION_VL_COLLECT_SECONDS=0` wyłącza zbieracz.
SWEEP_S = 600
#: Po jakim czasie liczby osoby są nieświeże i wracają do kolejki (s).
STALE_S = 6 * 3600
#: Najwyżej tyle osób w jednym przebiegu (portal bez serii).
BATCH = 12
#: Odstęp między osobami w przebiegu (s).
STAGGER_S = 4.0
#: Pierwszy przebieg po starcie serwera (s) - po rozgrzaniu connectora i podtrzymaniu sesji.
FIRST_RUN_S = 300
#: Limit portalu (429): przerwa przed następnym przebiegiem, podwajana przy kolejnych limitach, z górną granicą.
RATE_BACKOFF_S = 1800
RATE_BACKOFF_MAX_S = 4 * 3600
#: Osoba z nieudanym odczytem (nie z powodu sesji): przerwa dla niej, podwajana, z górną granicą.
PERSON_COOLDOWN_S = 1800
PERSON_COOLDOWN_MAX_S = 24 * 3600
#: Tyle kolejnych błędów portalu w jednym przebiegu = przerywamy (portal ma kłopot, nie męczymy go dalej).
ERRORS_STOP = 3
#: Klucz advisory locka Postgresa: jeden przebieg naraz na wszystkich instancjach.
LOCK_ID = 7419101

#: Stany połączenia, w których czytamy. `reauth_required` pomijamy (cichą odnowę robi podtrzymanie sesji co 3 h;
#: po odnowie stan wraca na `ready`), `revoked`/`unconfigured` to brak sesji.
COLLECT_STATES = ("ready", "checking", "unavailable")
#: Stany „sesja wygasła” (`auth_required` to dawna nazwa spotykana w starszych wierszach i testach).
AUTH_STATES = ("reauth_required", "auth_required")

DATA_STATUSES = ("ok", "pending", "auth_required", "not_connected")
DATA_FILTERS = ("all", "with_data", "no_data")
MSG_BAD_DATA = "Filtr danych to all, with_data albo no_data."

#: Wynik odczytu jednej osoby.
OUTCOMES = ("ok", "auth_required", "not_connected", "forbidden", "rate_limited", "unavailable", "error")


@dataclass(frozen=True)
class Config:
    interval_s: float
    batch: int
    stale_s: float
    stagger_s: float


def _num(raw: Optional[str], default: float, lo: float, hi: float) -> float:
    try:
        value = float(str(raw).strip())
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, value))


def load_config(env: Optional[Mapping[str, str]] = None) -> Config:
    """Ustawienia z env (wartości poza zakresem przycinane; 0 albo mniej w `..._SECONDS` = wyłączone)."""
    e = os.environ if env is None else env
    interval = _num(e.get("BASTION_VL_COLLECT_SECONDS"), SWEEP_S, -1, 24 * 3600)
    return Config(
        interval_s=0.0 if interval <= 0 else max(60.0, interval),
        batch=int(_num(e.get("BASTION_VL_COLLECT_BATCH"), BATCH, 1, 50)),
        stale_s=_num(e.get("BASTION_VL_COLLECT_STALE_SECONDS"), STALE_S, 1800, 7 * 24 * 3600),
        stagger_s=STAGGER_S,
    )


def _aware(value: Any) -> Optional[dt.datetime]:
    if not isinstance(value, dt.datetime):
        return None
    return value if value.tzinfo else value.replace(tzinfo=dt.timezone.utc)


def pick_due(candidates: Iterable[Mapping[str, Any]], now: dt.datetime, cfg: Config,
             cooldown: Optional[Mapping[str, dt.datetime]] = None) -> List[str]:
    """Kogo czytać w tym przebiegu: osoby z żywym połączeniem osobistym, których liczb nie znamy albo których pełny
    odczyt (`synced_at` = `mentor_vl_user_stats.activity_synced_at`) jest starszy niż `stale_s`; bez osób w przerwie.
    Kolejność: nigdy nieczytane (bez wiersza liczb), potem znane tylko z listy (bez pełnego odczytu), potem najstarsze."""
    cooldown = cooldown or {}
    epoch = dt.datetime.min.replace(tzinfo=dt.timezone.utc)
    due = []
    for c in candidates:
        judge = str(c.get("judge_id") or "")
        if not judge or c.get("status") not in COLLECT_STATES:
            continue
        until = _aware(cooldown.get(judge))
        if until and until > now:
            continue
        synced = _aware(c.get("synced_at"))
        if synced is None:
            rank = 1 if c.get("has_stats") else 0
        elif (now - synced).total_seconds() >= cfg.stale_s:
            rank = 2
        else:
            continue
        due.append((rank, synced or epoch, judge))
    due.sort()
    seen: List[str] = []
    for _, _, judge in due:
        if judge not in seen:
            seen.append(judge)
        if len(seen) >= cfg.batch:
            break
    return seen


def classify(status: int, body: Optional[Mapping[str, Any]]) -> str:
    """Odpowiedź connectora na `GET /video-library` -> jeden z `OUTCOMES`."""
    body = body if isinstance(body, Mapping) else {}
    code = str(body.get("error") or body.get("code") or "")
    if status == 200:
        return "ok"
    if code == "BASTION_RATE_LIMITED" or status == 429:
        return "rate_limited"
    if code == "BASTION_AUTH_REQUIRED":
        return "auth_required"
    if code == "BASTION_NOT_CONNECTED":
        return "not_connected"
    if code == "BASTION_RESOURCE_FORBIDDEN" or status == 403:
        return "forbidden"
    if code == "BASTION_UNAVAILABLE" or status >= 500:
        return "unavailable"
    return "error"


def stops_sweep(outcome: str, errors_in_row: int) -> Optional[str]:
    """Powód przerwania przebiegu po tym wyniku (None = jedziemy dalej). Limit i awaria portalu przerywają od razu,
    zwykłe błędy - po `ERRORS_STOP` z rzędu."""
    if outcome in ("rate_limited", "unavailable"):
        return outcome
    if outcome == "error" and errors_in_row >= ERRORS_STOP:
        return "errors"
    return None


def person_cooldown(outcome: str, fails: int) -> Optional[float]:
    """Przerwa dla osoby po wyniku (s); None = bez przerwy (udany odczyt albo limit/awaria portalu - to nie wina
    osoby, przebieg i tak się przerywa). `fails` = liczba kolejnych nieudanych odczytów tej osoby, łącznie z tym."""
    if outcome == "forbidden":
        return float(PERSON_COOLDOWN_MAX_S)
    if outcome == "auth_required":
        # Zwykle zbędne (werdykt zmienia stan na `reauth_required`, więc osoba wypada z kolejki) - bezpiecznik na
        # wypadek, gdyby zapis stanu się nie udał.
        return float(PERSON_COOLDOWN_S)
    if outcome in ("not_connected", "error"):
        return float(min(PERSON_COOLDOWN_S * 2 ** max(fails - 1, 0), PERSON_COOLDOWN_MAX_S))
    return None


def next_delay(cfg: Config, stopped: Optional[str], rate_streak: int) -> float:
    """Ile czekać do następnego przebiegu. Po limicie portalu dłużej (podwajane przy kolejnych limitach)."""
    if stopped == "rate_limited":
        return float(min(RATE_BACKOFF_S * 2 ** max(rate_streak - 1, 0), RATE_BACKOFF_MAX_S))
    return float(cfg.interval_s or SWEEP_S)


# ─── Trasy admina: stan danych i liczby przed apką / w apce ─────────────────


def data_status(conn_status: Optional[str], known: bool) -> str:
    """`auth_required` - sesja wygasła (ostatnie znane liczby zostają); `ok` - liczby znane; `pending` - połączone,
    jeszcze nie odczytane (zbieracz zrobi to w najbliższych przebiegach); `not_connected` - bez połączenia osobistego
    (albo odłączone i bez żadnych liczb), więc danych nie da się zebrać."""
    if conn_status in AUTH_STATES:
        return "auth_required"
    if known:
        return "ok"
    if conn_status in COLLECT_STATES:
        return "pending"
    return "not_connected"


def data_filter(raw: Any) -> str:
    """`data` z zapytania; brak/obiekt Query przy wywołaniu wprost = `all`. Nieznana wartość -> ValueError."""
    if not isinstance(raw, str) or not raw.strip():
        return "all"
    value = raw.strip()
    if value not in DATA_FILTERS:
        raise ValueError(value)
    return value


def matches_data(item: Mapping[str, Any], data: str) -> bool:
    """`with_data` = znamy liczby osoby (także ostatnie sprzed wygaśnięcia sesji), `no_data` = reszta."""
    if data == "with_data":
        return bool(item.get("known"))
    if data == "no_data":
        return not item.get("known")
    return True


def numbers(groups: Iterable[Mapping[str, Any]]) -> Dict[str, Any]:
    """Liczby osoby z dziennika `mentor_vl_activity` pogrupowanego po `source` (`{source, n, first}`):
    `before_app` = linia bazowa (rozwiązane, zanim BAZA pierwszy raz zobaczyła liczby osoby), `in_app` = wszystko
    później (`sync` - zauważone przy odczycie, także rozwiązane w portalu; `baza` - odpowiedź złożona w BAZIE),
    `in_app_baza` = sama część `baza`, `data_since` = pierwszy wpis dziennika (od kiedy liczymy)."""
    out: Dict[str, Any] = {"before_app": 0, "in_app": 0, "in_app_baza": 0, "data_since": None}
    first: Optional[dt.datetime] = None
    for g in groups:
        n = int(g.get("n") or 0)
        src = g.get("source")
        if src == "baseline":
            out["before_app"] += n
        else:
            out["in_app"] += n
            if src == "baza":
                out["in_app_baza"] += n
        at = _aware(g.get("first"))
        if at and (first is None or at < first):
            first = at
    out["data_since"] = first
    return out


def reconcile(nums: Mapping[str, Any], solved: int, known: bool) -> Dict[str, Any]:
    """Przed apką + w apce = licznik „Rozwiązane” osoby (27.12.2026). Linia bazowa dziennika liczy tylko klipy z wynikiem,
    a licznik portalu także rozwiązane bez wyniku (np. własne klipy, pytania bez oceny) - stąd było „przed 4, razem 10,
    w apce 0”. `before_app` = licznik minus przyrost w apce (nie mniej niż 0); bez znanych liczb zostaje dziennik."""
    out = dict(nums)
    if known:
        out["before_app"] = max(0, int(solved or 0) - int(out.get("in_app") or 0))
    return out


def data_summary(items: Iterable[Mapping[str, Any]]) -> Dict[str, int]:
    """Dopisek do `summary` listy admina (cała populacja): sumy przed apką / w apce i liczność stanów danych."""
    rows = list(items)
    return {
        "before_app_sum": sum(int(i.get("before_app") or 0) for i in rows),
        "in_app_sum": sum(int(i.get("in_app") or 0) for i in rows),
        "with_data": sum(1 for i in rows if i.get("known")),
        "pending": sum(1 for i in rows if i.get("data_status") == "pending"),
        "auth_required": sum(1 for i in rows if i.get("data_status") == "auth_required"),
        "not_connected": sum(1 for i in rows if i.get("data_status") == "not_connected"),
    }
