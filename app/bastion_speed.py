"""Szybkość Wideoteki i Klipoteki Bastionu (27.12.2026). Opis i kontrakt: `docs/mentor-panel.md` §22.

Moduł-liść (bez bazy i bez importów aplikacji, testy `tests/test_bastion_speed.py`):

* `TTLCache` - pamięć odpowiedzi portalu W PROCESIE: świeża / nieświeża (stale-while-revalidate) / brak,
  pokolenia na osobę i na klip (zapis osoby unieważnia też pobranie, które właśnie leci), limit wpisów (LRU),
* `SingleFlight` - jedno pobranie naraz na klucz (równoległe identyczne żądania czekają na ten sam wynik),
* `Deferred` - praca po odpowiedzi (zapisy w bazie, zdarzenia wyścigu, kolejka miniatur): osobne zadanie, po kolei
  na osobę, błąd zawsze w logu; `BASTION_FAST=0` wykonuje ją jak dawniej przed odpowiedzią,
* `KeyedLimiter` + `Cooldown` - ile równoległych wywołań portalu na osobę i przerwa dla wczytywania z wyprzedzeniem
  po `BASTION_RATE_LIMITED`,
* `timed` / `span` / `note` - jedna linia logu `bastion-czas route=... total_ms=... portal_ms=... db_ms=...` na żądanie
  (+ zbiorczo w `GET /admin/loop-lag` jako trasy `[bastion] <trasa>.<etap>`).

Kilka instancji (Railway): każda ma własną pamięć. Zapis osoby czyści pamięć instancji, która go obsłużyła; inna
instancja może oddać dane sprzed zapisu najdłużej przez okno nieświeżości list (domyślnie 90 s) albo czas życia klipu.
Dlatego odpowiedzi na quiz nigdy nie są brane z pamięci (każda idzie do portalu), a klucz zawsze zawiera osobę.
"""

from __future__ import annotations

import asyncio
import contextvars
import logging
import math
import os
import time
from collections import OrderedDict
from contextlib import asynccontextmanager, contextmanager, nullcontext
from dataclasses import dataclass
from typing import Any, AsyncIterator, Awaitable, Callable, Dict, Hashable, Iterator, List, Mapping, Optional, Tuple
from urllib.parse import parse_qs, urlsplit

logger = logging.getLogger("app.bastion_speed")

Key = Tuple[Any, ...]


# ─── Konfiguracja ───────────────────────────────────────────────────────────


def fast_on() -> bool:
    """Wyłącznik awaryjny: `BASTION_FAST=0` = bez pamięci odpowiedzi i bez pracy po odpowiedzi (jak przed 27.12.2026)."""
    return os.environ.get("BASTION_FAST", "1").strip().lower() not in ("0", "false", "off", "no")


@dataclass(frozen=True)
class Config:
    list_fresh_s: float = 20.0  # lista/liczniki prosto z pamięci
    list_stale_s: float = 90.0  # do tylu sekund oddajemy listę z pamięci i odświeżamy ją w tle
    vl_clip_ttl_s: float = 600.0  # klip Wideoteki (pytanie, odpowiedzi do wyboru, film) jednej osoby
    klip_ctx_ttl_s: float = 60.0  # kontekst klipu Klipoteki (zmienia go też para, więc krótko)
    embed_margin_s: float = 300.0  # zapas do terminu adresu filmu (`expires` w adresie embed)
    rate_cooldown_s: float = 30.0  # po 429 portalu wczytywanie z wyprzedzeniem czeka tyle sekund
    judge_calls: int = 4  # równoległe wywołania portalu jednej osoby
    judge_prefetch: int = 1  # z czego wczytywanie z wyprzedzeniem
    list_entries: int = 800
    clip_entries: int = 3000


def _num(name: str, default: float, lo: float, hi: float) -> float:
    try:
        value = float(os.environ.get(name, default))
    except ValueError:
        return default
    if math.isnan(value):
        return default
    return min(hi, max(lo, value))


def load_config() -> Config:
    """Zmienne środowiska z bezpiecznymi granicami (nieświeża lista najwyżej 120 s, klip najwyżej 30 min)."""
    fresh = _num("BASTION_LIST_FRESH_S", Config.list_fresh_s, 0, 60)
    stale = max(fresh, _num("BASTION_LIST_STALE_S", Config.list_stale_s, 0, 120))
    return Config(
        list_fresh_s=fresh, list_stale_s=stale,
        vl_clip_ttl_s=_num("BASTION_VL_CLIP_TTL_S", Config.vl_clip_ttl_s, 0, 1800),
        klip_ctx_ttl_s=_num("BASTION_KLIP_CTX_TTL_S", Config.klip_ctx_ttl_s, 0, 300),
        rate_cooldown_s=_num("BASTION_PREFETCH_COOLDOWN_S", Config.rate_cooldown_s, 0, 600),
        judge_calls=int(_num("BASTION_JUDGE_CALLS", Config.judge_calls, 1, 16)),
    )


# ─── Klucze i reguły pamięci ────────────────────────────────────────────────


def query_key(query: Mapping[str, Any]) -> Tuple[Tuple[str, Any], ...]:
    """Zapytanie jako klucz: kolejność pól i powtórzonych wartości bez znaczenia, puste pola pomijane."""
    out = []
    for k, v in query.items():
        if v is None or v == "" or v == [] or v is False:
            continue
        if isinstance(v, (list, tuple, set)):
            v = tuple(sorted(str(x) for x in v))
        else:
            v = str(v)
        out.append((str(k), v))
    return tuple(sorted(out))


def list_key(kind: str, judge: Any, scopes: Any, query: Mapping[str, Any]) -> Key:
    return (kind, str(judge), _scopes_key(scopes), query_key(query))


def item_key(kind: str, judge: Any, scopes: Any, item_id: int) -> Key:
    return (kind, str(judge), _scopes_key(scopes), int(item_id))


def _scopes_key(scopes: Any) -> str:
    return "+".join(scopes) if isinstance(scopes, (list, tuple)) else str(scopes)


def embed_ttl(embed_url: Any, cap_s: float, *, now: Optional[float] = None, margin_s: float = 300.0) -> float:
    """Ile sekund wolno trzymać odpowiedź z adresem filmu: `cap_s`, ale nie dłużej niż do `expires` z adresu (Bunny)
    minus zapas. Brak terminu w adresie = `cap_s`. 0 = nie trzymać."""
    cap = max(0.0, float(cap_s))
    if not isinstance(embed_url, str) or not embed_url:
        return cap
    try:
        values = parse_qs(urlsplit(embed_url).query).get("expires") or []
        expires = float(values[0]) if values else None
    except (ValueError, IndexError):
        expires = None
    if expires is None or expires <= 0:
        return cap
    left = expires - (time.time() if now is None else now) - margin_s
    return max(0.0, min(cap, left))


def _int(v: Any) -> Optional[int]:
    if isinstance(v, bool):
        return None
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def patch_answered(body: Mapping[str, Any], clip_id: int) -> Optional[Dict[str, Any]]:
    """Lista „Do rozwiązania” (surowa odpowiedź portalu) po odpowiedzi na klip: bez tego klipu, licznik `todo` - 1,
    `solved` + 1. None, gdy klipu na liście nie było (wtedy nie zgadujemy liczników)."""
    items = body.get("items") if isinstance(body.get("items"), list) else None
    if items is None:
        return None
    keep = [it for it in items if not (isinstance(it, Mapping) and _int(it.get("clip_id")) == int(clip_id))]
    if len(keep) == len(items):
        return None
    counts = body.get("counts") if isinstance(body.get("counts"), Mapping) else {}
    todo, solved = _int(counts.get("todo")), _int(counts.get("solved"))
    new_counts = {**counts, "todo": max(0, (todo if todo is not None else len(items)) - 1),
                  "solved": (solved or 0) + 1}
    return {**body, "items": keep, "counts": new_counts}


def parse_ids(raw: str, limit: int = 3) -> List[int]:
    """`ids=1,2,3` (albo powtórzone) -> lista bez powtórzeń, 1..limit identyfikatorów, każdy 0 < id < 10**12."""
    out: List[int] = []
    for part in str(raw or "").replace(" ", "").split(","):
        if not part:
            continue
        if not part.isdigit():
            raise ValueError(part)
        value = int(part)
        if not 0 < value < 10**12:
            raise ValueError(part)
        if value not in out:
            out.append(value)
    if not out or len(out) > limit:
        raise ValueError(raw)
    return out


# ─── Pamięć odpowiedzi ──────────────────────────────────────────────────────


@dataclass
class _Entry:
    value: Any
    at: float
    max_age: Optional[float]


class TTLCache:
    """Klucz `(rodzaj, osoba, konta, zapytanie | id klipu)`. `get` mówi: fresh (wiek < fresh_s), stale (wiek < stale_s,
    wołający odświeża w tle) albo miss. `stamp` przed pobraniem + `put(stamp=...)` = wynik pobrania, które zaczęło się
    przed zapisem osoby (albo klipu), nie wraca do pamięci."""

    def __init__(self, name: str, max_entries: int = 1000, clock: Callable[[], float] = time.monotonic):
        self.name = name
        self.max_entries = max(1, int(max_entries))
        self.clock = clock
        self._data: "OrderedDict[Key, _Entry]" = OrderedDict()
        self._judge_gen: Dict[str, int] = {}
        self._item_gen: Dict[Any, int] = {}

    def __len__(self) -> int:
        return len(self._data)

    def stamp(self, key: Key) -> Tuple[int, int]:
        item = key[3] if len(key) > 3 and isinstance(key[3], int) else None
        return self._judge_gen.get(key[1], 0), self._item_gen.get(item, 0) if item is not None else 0

    def get(self, key: Key, fresh_s: float, stale_s: Optional[float] = None) -> Tuple[Any, str, float]:
        entry = self._data.get(key)
        if entry is None:
            return None, "miss", 0.0
        age = max(0.0, self.clock() - entry.at)
        if entry.max_age is not None and age >= entry.max_age:
            self._data.pop(key, None)
            return None, "miss", age
        if age < fresh_s:
            self._data.move_to_end(key)
            return entry.value, "fresh", age
        if stale_s is not None and age < stale_s:
            self._data.move_to_end(key)
            return entry.value, "stale", age
        return None, "miss", age

    def stored_at(self, key: Key) -> Optional[float]:
        entry = self._data.get(key)
        return entry.at if entry else None

    def put(self, key: Key, value: Any, *, stamp: Optional[Tuple[int, int]] = None, max_age_s: Optional[float] = None,
            at: Optional[float] = None) -> bool:
        if stamp is not None and stamp != self.stamp(key):
            return False
        if max_age_s is not None and max_age_s <= 0:
            self._data.pop(key, None)
            return False
        self._data[key] = _Entry(value, self.clock() if at is None else at, max_age_s)
        self._data.move_to_end(key)
        while len(self._data) > self.max_entries:
            self._data.popitem(last=False)
        return True

    def drop(self, key: Key) -> None:
        self._data.pop(key, None)

    def forget_judge(self, judge: Any) -> int:
        """Zapis osoby: wszystkie jej wpisy znikają, a pobrania w locie nie wrócą do pamięci."""
        j = str(judge)
        self._judge_gen[j] = self._judge_gen.get(j, 0) + 1
        gone = [k for k in self._data if k[1] == j]
        for k in gone:
            self._data.pop(k, None)
        return len(gone)

    def forget_item(self, item_id: int, judge: Any = None) -> int:
        """Zapis klipu: wpisy tego klipu (jednej osoby albo wszystkich) znikają, pobrania w locie nie wrócą."""
        iid = int(item_id)
        self._item_gen[iid] = self._item_gen.get(iid, 0) + 1
        gone = [k for k in self._data if len(k) > 3 and k[3] == iid and (judge is None or k[1] == str(judge))]
        for k in gone:
            self._data.pop(k, None)
        return len(gone)

    def clear(self) -> None:
        self._data.clear()
        self._judge_gen.clear()
        self._item_gen.clear()


class SingleFlight:
    """Jedno pobranie naraz na klucz. Rezygnacja jednego czekającego (zerwane połączenie) nie przerywa pobrania."""

    def __init__(self) -> None:
        self._tasks: Dict[Hashable, "asyncio.Task[Any]"] = {}

    def __len__(self) -> int:
        return len(self._tasks)

    def _task(self, key: Hashable, factory: Callable[[], Awaitable[Any]]) -> "asyncio.Task[Any]":
        task = self._tasks.get(key)
        if task is None or task.done():
            task = asyncio.ensure_future(factory())
            self._tasks[key] = task

            def done(t: "asyncio.Task[Any]", k: Hashable = key) -> None:
                if self._tasks.get(k) is t:
                    self._tasks.pop(k, None)
                if not t.cancelled():
                    t.exception()  # odebrany tu: czekający dostają go sami, tło loguje go w `start`

            task.add_done_callback(done)
        return task

    async def run(self, key: Hashable, factory: Callable[[], Awaitable[Any]]) -> Any:
        return await asyncio.shield(self._task(key, factory))

    def start(self, key: Hashable, factory: Callable[[], Awaitable[Any]], label: str = "") -> bool:
        """Odświeżenie w tle (nikt nie czeka). False = już leci. Błąd tylko do logu (na poziomie info)."""
        if key in self._tasks and not self._tasks[key].done():
            return False

        async def quiet() -> Any:
            _REQ.set(None)
            try:
                return await factory()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - odświeżenie w tle nie ma komu zgłosić błędu
                logger.info("bastion-szybkosc: odswiezenie w tle %s nieudane: %s", label or "-", _exc_text(exc))
                return None

        self._task(key, quiet)
        return True


def _exc_text(exc: BaseException) -> str:
    detail = getattr(exc, "detail", None)
    if isinstance(detail, Mapping) and detail.get("code"):
        return f"{getattr(exc, 'status_code', '?')} {detail.get('code')}"
    return type(exc).__name__


# ─── Praca po odpowiedzi ────────────────────────────────────────────────────


class Deferred:
    """Zapisy, których odpowiedź nie potrzebuje. Każde zadanie osobno (`create_task`), po kolei w obrębie osoby
    (kolejność zgłoszeń), błąd zawsze w logu, przerwanie (zamknięcie procesu) też. `inline=True` = jak dawniej."""

    SLOW_S = 1.0

    def __init__(self) -> None:
        self._tasks: "set[asyncio.Task[Any]]" = set()
        self._locks: Dict[str, List[Any]] = {}  # osoba -> [Lock, ilu czeka]
        self.done = 0
        self.failed = 0

    @property
    def pending(self) -> int:
        return len(self._tasks)

    async def submit(self, judge: Any, name: str, factory: Callable[[], Awaitable[Any]], *, inline: bool) -> None:
        if inline:
            await self._guard(str(judge), name, factory)
            return
        key = str(judge)
        slot = self._locks.setdefault(key, [asyncio.Lock(), 0])
        slot[1] += 1  # rezerwacja przed startem zadania: kolejność = kolejność zgłoszeń
        task = asyncio.get_running_loop().create_task(self._run(key, name, factory, slot), name=f"bastion-po-odpowiedzi:{name}")
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _run(self, key: str, name: str, factory: Callable[[], Awaitable[Any]], slot: List[Any]) -> None:
        _REQ.set(None)
        try:
            async with slot[0]:
                await self._guard(key, name, factory)
        except asyncio.CancelledError:
            self.failed += 1
            logger.error("bastion-szybkosc: praca po odpowiedzi %s przerwana (judge=%s) - nie zapisano", name, key)
            raise
        finally:
            slot[1] -= 1
            if slot[1] <= 0 and self._locks.get(key) is slot:
                self._locks.pop(key, None)

    async def _guard(self, key: str, name: str, factory: Callable[[], Awaitable[Any]]) -> None:
        t0 = time.monotonic()
        try:
            await factory()
            self.done += 1
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - praca po odpowiedzi nie może zginąć po cichu
            self.failed += 1
            logger.warning("bastion-szybkosc: praca po odpowiedzi %s nieudana (judge=%s)", name, key, exc_info=True)
        took = time.monotonic() - t0
        if took >= self.SLOW_S:
            logger.info("bastion-szybkosc: praca po odpowiedzi %s trwala %d ms (judge=%s)", name, round(took * 1000), key)

    async def drain(self, timeout: Optional[float] = None) -> int:
        """Czeka na zgłoszoną pracę (testy, zamknięcie procesu). Zwraca, ile zadań nie zdążyło."""
        deadline = None if timeout is None else time.monotonic() + timeout
        while self._tasks:
            left = None if deadline is None else deadline - time.monotonic()
            if left is not None and left <= 0:
                break
            await asyncio.wait(list(self._tasks), timeout=left)
        if self._tasks:
            logger.error("bastion-szybkosc: %d prac po odpowiedzi nie zdazylo przed zamknieciem", len(self._tasks))
        return len(self._tasks)


# ─── Limity na osobę ────────────────────────────────────────────────────────


class KeyedLimiter:
    """Najwyżej `limit` równoległych wejść na klucz; wpis znika, gdy nikt nie czeka."""

    def __init__(self, limit: int):
        self.limit = max(1, int(limit))
        self._slots: Dict[str, List[Any]] = {}

    def __len__(self) -> int:
        return len(self._slots)

    @asynccontextmanager
    async def hold(self, key: Any) -> AsyncIterator[None]:
        k = str(key)
        slot = self._slots.setdefault(k, [asyncio.Semaphore(self.limit), 0])
        slot[1] += 1
        try:
            async with slot[0]:
                yield
        finally:
            slot[1] -= 1
            if slot[1] <= 0 and self._slots.get(k) is slot:
                self._slots.pop(k, None)


class Cooldown:
    def __init__(self, clock: Callable[[], float] = time.monotonic):
        self.clock = clock
        self._until: Dict[str, float] = {}

    def note(self, key: Any, seconds: float) -> None:
        if seconds > 0:
            self._until[str(key)] = self.clock() + seconds

    def left(self, key: Any) -> float:
        until = self._until.get(str(key))
        if until is None:
            return 0.0
        left = until - self.clock()
        if left <= 0:
            self._until.pop(str(key), None)
            return 0.0
        return left

    def clear(self) -> None:
        self._until.clear()


# ─── Pomiar ─────────────────────────────────────────────────────────────────


class Timing:
    def __init__(self, route: str, judge: Any = None, clock: Callable[[], float] = time.monotonic):
        self.route = route
        self.judge = judge
        self.clock = clock
        self.t0 = clock()
        self.spans: Dict[str, float] = {}
        self.notes: Dict[str, Any] = {}

    @contextmanager
    def span(self, name: str) -> Iterator[None]:
        t0 = self.clock()
        try:
            yield
        finally:
            self.spans[name] = self.spans.get(name, 0.0) + (self.clock() - t0)

    def note(self, **values: Any) -> None:
        self.notes.update({k: v for k, v in values.items() if v is not None})

    def total_s(self) -> float:
        return self.clock() - self.t0

    def line(self) -> str:
        parts = [f"route={self.route}"]
        if self.judge is not None:
            parts.append(f"judge={self.judge}")
        parts.append(f"total_ms={round(self.total_s() * 1000)}")
        parts += [f"{k}_ms={round(v * 1000)}" for k, v in sorted(self.spans.items())]
        parts += [f"{k}={v}" for k, v in sorted(self.notes.items())]
        return "bastion-czas " + " ".join(parts)


_REQ: "contextvars.ContextVar[Optional[Timing]]" = contextvars.ContextVar("bastion_speed_timing", default=None)


@contextmanager
def timed(route: str, judge: Any = None) -> Iterator[Timing]:
    """Pomiar jednej trasy: na koniec jedna linia logu (info) i etapy w `GET /admin/loop-lag`. Nigdy nie psuje żądania."""
    t = Timing(route, judge)
    token = _REQ.set(t)
    try:
        yield t
    except BaseException as exc:
        t.note(status=getattr(exc, "status_code", None) or type(exc).__name__)
        raise
    finally:
        _REQ.reset(token)
        try:
            logger.info(t.line())
            _record(t)
        except Exception:  # noqa: BLE001
            pass


def _record(t: Timing) -> None:
    try:
        from app import loop_lag
    except Exception:  # noqa: BLE001
        return
    loop_lag.record_route(f"[bastion] {t.route}", t.total_s())
    for name, seconds in t.spans.items():
        loop_lag.record_route(f"[bastion] {t.route}.{name}", seconds)


def span(name: str):
    t = _REQ.get()
    return t.span(name) if t is not None else nullcontext()


def note(**values: Any) -> None:
    t = _REQ.get()
    if t is not None:
        t.note(**values)


# ─── Wspólny stan procesu ───────────────────────────────────────────────────

_CFG = Config()
VL_LISTS = TTLCache("vl_lists", _CFG.list_entries)
VL_CLIPS = TTLCache("vl_clips", _CFG.clip_entries)
CL_LISTS = TTLCache("cl_lists", _CFG.list_entries)
CL_CTX = TTLCache("cl_ctx", _CFG.clip_entries)
CACHES = (VL_LISTS, VL_CLIPS, CL_LISTS, CL_CTX)
FLIGHT = SingleFlight()
DEFER = Deferred()
COOLDOWN = Cooldown()
_CALLS: Dict[int, KeyedLimiter] = {}
PREFETCH = KeyedLimiter(_CFG.judge_prefetch)


def forget_judge(judge: Any) -> None:
    """Zmiana połączenia Bastionu osoby (rozłączenie, nowe konto, wygasła sesja): nic z pamięci tej osoby nie zostaje."""
    if judge is None:
        return
    for cache in CACHES:
        cache.forget_judge(judge)


def reset() -> None:
    """Testy: czysty stan procesu."""
    for cache in CACHES:
        cache.clear()
    COOLDOWN.clear()
    _CALLS.clear()


async def defer(judge: Any, name: str, factory: Callable[[], Awaitable[Any]]) -> None:
    await DEFER.submit(judge, name, factory, inline=not fast_on())


def prefetch_blocked(judge: Any) -> bool:
    """Wczytywanie z wyprzedzeniem w przerwie po 429 portalu tej osoby: odmawiamy bez wołania portalu."""
    return fast_on() and COOLDOWN.left(judge) > 0


def note_rate_limited(judge: Any) -> None:
    COOLDOWN.note(judge, load_config().rate_cooldown_s)


@asynccontextmanager
async def gate(judge: Any, prefetch: bool = False) -> AsyncIterator[None]:
    """Limit równoległych wywołań portalu jednej osoby (wczytywanie z wyprzedzeniem: najwyżej 1 naraz, w ramach limitu)."""
    if not fast_on() or judge is None:
        yield
        return
    limit = load_config().judge_calls
    calls = _CALLS.get(limit)
    if calls is None:
        calls = _CALLS[limit] = KeyedLimiter(limit)
    if prefetch:
        async with PREFETCH.hold(judge), calls.hold(judge):
            yield
    else:
        async with calls.hold(judge):
            yield
