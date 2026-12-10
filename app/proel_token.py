# app/proel_token.py
#
# Włączanie i wyłączanie tokenu ProEl dla pojedynczego meczu.
#
# Na stronie ZPRP (lista meczów sędziego) przy numerze meczu stoi checkbox
# „Włącz / Wyłącz ProEl". Jego `onclick` woła `zapiszProtok3(IdZawody,'ProEl',
# this.value, this.checked)` z `zawody_zapisz3.js`, a ta funkcja robi zwykły
# POST formularzowy:
#
#     POST /zawody_zapisz3.php
#     ad1=<IdZawody>&ad2=ProEl&ad3=1&ad4=<true|false>&sid=<losowe>
#
# Odpowiedź jest tekstowa: "OK|<TOKEN>" przy powodzeniu (przy wyłączeniu token
# jest pusty), "ERROR" przy odmowie. Strona rozcina ją po „|" i wstawia drugą
# część do <span id="token_proel_<IdZawody>">.
#
# NAJPIERW KLIK, LISTA DOPIERO PRZY ODMOWIE (zmiana 06.12.2026). Wcześniej
# każde włączenie zaczynało się od listy meczów sędziego - najcięższej strony
# ZPRP, z całym sezonem w jednej tabeli. Przy domyślnym limicie httpx (5 s)
# 3-6.12.2026 padło na niej ~370 włączeń (`ReadTimeout`), a sędzia widział
# „Brama ZPRP została zamknięta" przy wyniku skróconym meczów spoza ProEla.
# Klik to lekki POST; lista jest potrzebna tylko po odmowie, bo:
#   1. ZPRP odpowiada ERROR na „włącz" dla meczu, który JUŻ jest włączony -
#      kod istnieje, stoi na liście i go oddajemy.
#   2. Tylko lista odróżnia „nie masz prawa" od „tego meczu nie ma na Twojej
#      liście" - a te dwie rzeczy naprawia się inaczej.
#
# PONAWIAMY W TLE. Czkawka ZPRP (limit czasu, zerwane połączenie, 5xx) nie
# jest odmową: jedno zadanie na mecz ponawia do JOB_DEADLINE_S, a kolejne
# próby telefonu dołączają do niego - patrz `set_match_proel`.
#
# Akcję wykonuje serwer, tak samo jak edycję danych sędziego i zapis
# niedyspozycyjności: aplikacja przysyła zaszyfrowane RSA poświadczenia, serwer
# loguje się do ZPRP i klika. Telefon nie musi trzymać żywej sesji ZPRP.

import asyncio
import base64
import hashlib
import logging
import random
import re
import time
from typing import Any, Dict, List, Optional, Tuple

import httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from bs4 import BeautifulSoup
from cryptography.hazmat.primitives.asymmetric import padding

from app.deps import get_settings, Settings, get_rsa_keys
from app.utils import fetch_with_correct_encoding

router = APIRouter()
logger = logging.getLogger(__name__)

#: Ile sezonów wstecz wolno przejrzeć w poszukiwaniu meczu. Domyślna strona
#: pokazuje bieżący sezon i to on pokrywa każdy mecz, który da się jeszcze
#: rozegrać. Starsze przeglądamy tylko awaryjnie i nie bez końca - to koszt
#: kolejnych żądań do ZPRP.
MAX_SEASONS_TO_SCAN = 4


class ProelTokenRequest(BaseModel):
    #: Base64-RSA, jak w pozostałych akcjach idących przez serwer.
    username: str
    password: str
    judge_id: str
    #: `IdZawody` z listy meczów - jawne, to nie jest tajemnica.
    match_id: str
    #: Czy token ma być włączony.
    enabled: bool
    #: Ile sekund telefon gotów czekać na odpowiedź. Brak = DEFAULT_WAIT_S
    #: (starsze wersje aplikacji zrywają połączenie po 15 s).
    wait_seconds: Optional[float] = None


def _find_proel_cell(html: str, match_id: str) -> Optional[str]:
    """Zwraca HTML komórki z checkboxem ProEla dla danego meczu (albo None).

    Komórka jest jedna na wiersz i trzyma naraz link do meczu, checkbox i
    miejsce na kod. Szukamy po `zapiszProtok3(<IdZawody>,'ProEl'`, bo to
    jedyne miejsce na stronie, gdzie numer meczu stoi tuż przy tym checkboxie.
    """
    marker = re.search(
        r"zapiszProtok3\(\s*%s\s*,\s*'ProEl'" % re.escape(match_id),
        html,
    )
    if not marker:
        return None
    start = html.rfind("<td", 0, marker.start())
    end = html.find("</td>", marker.start())
    if start < 0 or end < 0:
        return None
    return html[start:end]


def _read_proel_cell(cell_html: str) -> Tuple[bool, str]:
    """(czy włączony, token) - dokładnie tak, jak czyta to aplikacja."""
    input_tag = re.search(r'<input[^>]*name="ProEl"[^>]*>', cell_html, re.I)
    enabled = bool(input_tag) and bool(
        re.search(r"\schecked(\s|=|>)", input_tag.group(0), re.I)
    )

    token = ""
    span = re.search(
        r'id="token_proel_\d+"[^>]*>(.*?)</span>', cell_html, re.I | re.S
    )
    if span:
        raw = re.sub(r"<[^>]*>", " ", span.group(1))
        raw = re.sub(r"ProEl\s*:", " ", raw, flags=re.I)
        raw = raw.replace("&nbsp;", " ")
        token = re.sub(r"\s+", " ", raw).strip()

    return enabled, token


def _season_values(html: str) -> List[str]:
    soup = BeautifulSoup(html, "html.parser")
    sel = soup.find("select", {"name": "Filtr_sezon"})
    if not sel:
        return []
    out: List[str] = []
    for opt in sel.find_all("option"):
        v = (opt.get("value") or "").strip()
        if v:
            out.append(v)
    return out




# ── Zadanie włączania: jedno na mecz, żyje dłużej niż pojedyncze żądanie ─────

class _Terminal(Exception):
    """Odmowa, której ponawianie nie zmieni (złe hasło, mecz spoza listy)."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


def _fail(status: int, code: str, message: str) -> Tuple[int, Dict[str, Any]]:
    """Odpowiedź błędu: `code` dla aplikacji (dobiera zdanie i wyjście),
    `message` dla starszych wersji, które pokazują zdanie serwera."""
    return status, {"code": code, "message": message}


class _Transient(Exception):
    """Czkawka ZPRP: limit czasu, zerwane połączenie, strona błędu 5xx."""


#: Łączny czas pracy jednego zadania, liczony od pierwszego żądania.
JOB_DEADLINE_S = 100.0
#: Ile czeka żądanie, które nie podało `wait_seconds`. Starsze aplikacje
#: zrywają połączenie po 15 s - odpowiadamy przed nimi, zadanie trwa dalej.
DEFAULT_WAIT_S = 12.0
MAX_WAIT_S = 85.0
#: Jak długo pamiętamy gotowy wynik dla kolejnej próby telefonu.
RESULT_TTL_S = 180.0
#: Ile jawnych odmów kliknięcia (ERROR przy niezgodnym stanie) znosimy.
MAX_CLICK_REFUSALS = 3

LOGIN_TIMEOUT = httpx.Timeout(25.0, connect=10.0)
CLICK_TIMEOUT = httpx.Timeout(25.0, connect=10.0)
#: Lista meczów sędziego to najcięższa strona ZPRP (cały sezon w jednej
#: tabeli). Przy domyślnych 5 s httpx właśnie na niej padało włączanie.
LIST_TIMEOUT = httpx.Timeout(50.0, connect=10.0)

_jobs: Dict[str, Tuple[asyncio.Task, float]] = {}

#: PAMIĘĆ SESJI (08.12.2026, decyzja właściciela). Logowanie do baza.zprp.pl
#: to osobne żądanie przed każdym kliknięciem. Po udanym logowaniu trzymamy
#: ciasteczka konta przez SESSION_TTL_S i kolejne włączenie idzie od razu
#: kliknięciem. Z zapamiętanej sesji przyjmujemy WYŁĄCZNIE odpowiedź „OK" -
#: cokolwiek innego (wygasła sesja, odmowa, czkawka) kasuje wpis i całe
#: podejście idzie po staremu, świeżym logowaniem. Dzięki temu wygasła sesja
#: nigdy nie trafi do listy meczów i nie udaje „meczu spoza listy".
SESSION_TTL_S = 10 * 60
_sessions: Dict[str, Tuple[Dict[str, str], float]] = {}


def _session_key(user: str, password: str) -> str:
    raw = "\x1f".join([user, password])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _session_cookies(key: str) -> Optional[Dict[str, str]]:
    entry = _sessions.get(key)
    if entry is None:
        return None
    cookies, born = entry
    if time.monotonic() - born > SESSION_TTL_S:
        _sessions.pop(key, None)
        return None
    return cookies


def _remember_session(key: str, client: httpx.AsyncClient) -> None:
    now = time.monotonic()
    # Sprzątanie przy zapisie: wygasłe sesje innych kont nie zostają w pamięci.
    for other, (_, born) in list(_sessions.items()):
        if now - born > SESSION_TTL_S:
            _sessions.pop(other, None)
    cookies = {c.name: c.value for c in client.cookies.jar}
    if cookies:
        _sessions[key] = (cookies, now)


def _job_key(user: str, password: str, judge: str, match_id: str, enabled: bool) -> str:
    # Hasło w kluczu: do cudzego zadania nie dołączy ktoś bez tych samych danych.
    raw = "\x1f".join([user, password, judge, match_id, "1" if enabled else "0"])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _client(settings: Settings) -> httpx.AsyncClient:
    return httpx.AsyncClient(base_url=settings.ZPRP_BASE_URL, follow_redirects=True)


async def _get(client, path, **kw):
    try:
        resp, text = await fetch_with_correct_encoding(client, path, **kw)
    except (httpx.TimeoutException, httpx.TransportError) as e:
        raise _Transient(f"{type(e).__name__} przy {path.split('?')[0]}") from e
    if resp.status_code >= 500:
        raise _Transient(f"HTTP {resp.status_code} przy {path.split('?')[0]}")
    return resp, text


async def _find_cell(client, judge: str, match_id: str, list_path: str) -> Optional[str]:
    _, html = await _get(client, list_path, method="GET", timeout=LIST_TIMEOUT)
    cell = _find_proel_cell(html, match_id)
    if cell is not None:
        return cell
    # Mecz ze starszego sezonu nie jest na stronie domyślnej - patrz MAX_SEASONS_TO_SCAN.
    seasons = await asyncio.to_thread(_season_values, html)
    for season in seasons[:MAX_SEASONS_TO_SCAN]:
        _, html_season = await _get(
            client,
            f"/index.php?a=statystyki&b=sedzia&NrSedzia={judge}&Filtr_sezon={season}",
            method="GET",
            timeout=LIST_TIMEOUT,
        )
        cell = _find_proel_cell(html_season, match_id)
        if cell is not None:
            return cell
    return None


class _ClickRefused(Exception):
    """ZPRP odpowiedział na klik czymś innym niż OK, a lista pokazuje stary stan."""


async def _click(client, settings: Settings, match_id: str, enabled: bool,
                 list_path: str) -> str:
    """Klik przełącznika ProEl. `ad3` to `this.value` checkboxa (na stronie
    zawsze "1"), `ad4` to `this.checked` - żądanie jest jawne, nie przełącza
    w ciemno."""
    _, body = await _get(
        client,
        "/zawody_zapisz3.php",
        method="POST",
        data={
            "ad1": match_id,
            "ad2": "ProEl",
            "ad3": "1",
            "ad4": "true" if enabled else "false",
            "sid": str(random.random()),
        },
        headers={
            "X-Requested-With": "XMLHttpRequest",
            "Referer": f"{settings.ZPRP_BASE_URL.rstrip('/')}{list_path}",
        },
        timeout=CLICK_TIMEOUT,
    )
    return (body or "").strip()


def _ok_result(text: str, enabled: bool) -> Optional[Dict[str, Any]]:
    if not text.upper().startswith("OK"):
        return None
    parts = text.split("|")
    token = parts[1].strip() if len(parts) > 1 else ""
    # Przy wyłączaniu strona czyści miejsce na kod - pusty jest poprawny.
    return {"success": True, "enabled": enabled,
            "token": token if enabled else "", "changed": True}


async def _attempt(settings: Settings, user: str, password: str, judge: str,
                   match_id: str, enabled: bool) -> Dict[str, Any]:
    """Jedno podejście. Rzuca _Transient albo _Terminal."""
    list_path = f"/index.php?a=statystyki&b=sedzia&NrSedzia={judge}&Filtr_sezon="
    skey = _session_key(user, password)

    # 0) Zapamiętana sesja: sam klik, bez logowania. Tylko „OK" się liczy.
    cached = _session_cookies(skey)
    if cached:
        text = ""
        async with _client(settings) as client:
            client.cookies.update(cached)
            try:
                text = await _click(client, settings, match_id, enabled, list_path)
            except _Transient:
                text = ""
        result = _ok_result(text, enabled)
        if result is not None:
            return result
        _sessions.pop(skey, None)

    async with _client(settings) as client:
        resp_login, _ = await _get(
            client,
            "/login.php",
            method="POST",
            data={"login": user, "haslo": password, "from": "/index.php?"},
            timeout=LOGIN_TIMEOUT,
        )
        if "/index.php" not in resp_login.url.path:
            raise _Terminal(
                401,
                "ZPRP_LOGIN",
                "ZPRP nie przyjął loginu lub hasła konta zapisanego w aplikacji.",
            )
        # Sesja powstaje w PRZEKIEROWANIU, a `resp_login` to już strona docelowa.
        client.cookies.update(resp_login.cookies)
        _remember_session(skey, client)

        # 1) Najpierw klik: lekki POST zamiast ciężkiej listy całego sezonu.
        text = await _click(client, settings, match_id, enabled, list_path)
        result = _ok_result(text, enabled)
        if result is not None:
            return result

        # 2) Odmowa. ZPRP mówi ERROR także wtedy, gdy przełącznik JUŻ stoi
        #    tam, gdzie chcemy - dopiero lista mówi prawdę i daje kod.
        cell = await _find_cell(client, judge, match_id, list_path)
        if cell is None:
            raise _Terminal(
                404,
                "NOT_ON_LIST",
                "Tego meczu nie ma na Twojej liście w ZPRP - ProEla można "
                "włączyć tylko z własnej obsady.",
            )
        current_enabled, current_token = _read_proel_cell(cell)
        if current_enabled == enabled:
            return {"success": True, "enabled": current_enabled,
                    "token": current_token if current_enabled else "", "changed": False}
        raise _ClickRefused(text[:200] or "pusta odpowiedź")


async def _run_job(settings: Settings, user: str, password: str, judge: str,
                   match_id: str, enabled: bool) -> Tuple[int, Dict[str, Any]]:
    """Ponawia do skutku albo do JOB_DEADLINE_S. Nigdy nie rzuca."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + JOB_DEADLINE_S
    attempt = 0
    refusals = 0
    last = "ZPRP nie odpowiada"
    while True:
        attempt += 1
        try:
            result = await _attempt(settings, user, password, judge, match_id, enabled)
            if attempt > 1:
                logger.info("match/proel %s: udane w podejściu %d", match_id, attempt)
            return 200, result
        except _Terminal as e:
            return _fail(e.status, e.code, e.message)
        except _ClickRefused as e:
            refusals += 1
            last = f"ZPRP nie przyjął zmiany ProEl: {e}"
            if refusals >= MAX_CLICK_REFUSALS:
                return _fail(
                    502,
                    "ZPRP_REFUSED",
                    "ZPRP odmówił włączenia ProEla przy tym meczu.",
                )
        except _Transient as e:
            last = str(e)
        except Exception as e:  # zadanie nie może umrzeć po cichu
            logger.exception("match/proel %s: nieoczekiwany błąd", match_id)
            last = type(e).__name__
        logger.warning("match/proel %s: podejście %d nieudane (%s)", match_id, attempt, last)
        pause = min(2.0 * attempt, 8.0)
        if loop.time() + pause >= deadline:
            logger.warning("match/proel %s: koniec czasu po %d podejściach", match_id, attempt)
            return _fail(
                504,
                "ZPRP_UNREACHABLE",
                "Baza ZPRP nie odpowiada - nie da się teraz włączyć ProEla.",
            )
        await asyncio.sleep(pause)


def _sweep(now: float) -> None:
    for key, (task, born) in list(_jobs.items()):
        if task.done() and now - born > JOB_DEADLINE_S + RESULT_TTL_S:
            _jobs.pop(key, None)


@router.post("/match/proel")
async def set_match_proel(
    data: ProelTokenRequest,
    settings: Settings = Depends(get_settings),
    keys=Depends(get_rsa_keys),
):
    private_key, _ = keys

    def decrypt_field(enc_b64: str) -> str:
        cipher = base64.b64decode(enc_b64)
        return private_key.decrypt(cipher, padding.PKCS1v15()).decode("utf-8")

    try:
        user_plain = decrypt_field(data.username)
        pass_plain = decrypt_field(data.password)
        judge_plain = decrypt_field(data.judge_id)
    except Exception as e:
        raise HTTPException(400, f"Decryption error: {e}")

    match_id = (data.match_id or "").strip()
    if not match_id.isdigit():
        raise HTTPException(400, "match_id musi być numerem IdZawody")
    enabled = bool(data.enabled)

    # ZADANIE ŻYJE DŁUŻEJ NIŻ ŻĄDANIE. ZPRP potrafi odpowiadać minutę; telefon
    # zrywa połączenie wcześniej i ponawia. Kolejne żądanie dołącza do tego
    # samego zadania zamiast zaczynać od zera, a gotowy wynik czeka na nie
    # jeszcze RESULT_TTL_S. Jeden proces (uvicorn bez workerów) - słownik w
    # pamięci wystarcza.
    loop = asyncio.get_running_loop()
    now = loop.time()
    _sweep(now)
    key = _job_key(user_plain, pass_plain, judge_plain, match_id, enabled)
    entry = _jobs.get(key)
    if entry is not None:
        task, born = entry
        # Gotowa porażka nie zamyka drogi: nowe żądanie = nowe zadanie.
        # Sukces oddajemy kolejnym próbom, póki jest świeży.
        if task.done() and (
            task.result()[0] != 200 or now - born > JOB_DEADLINE_S + RESULT_TTL_S
        ):
            entry = None
    if entry is None:
        task = asyncio.create_task(
            _run_job(settings, user_plain, pass_plain, judge_plain, match_id, enabled)
        )
        _jobs[key] = (task, now)
    else:
        task = entry[0]

    wait = DEFAULT_WAIT_S if data.wait_seconds is None else data.wait_seconds
    wait = max(1.0, min(float(wait), MAX_WAIT_S))
    try:
        status, body = await asyncio.wait_for(asyncio.shield(task), timeout=wait)
    except asyncio.TimeoutError:
        # Telefon i tak ponowi; zadanie pracuje dalej i odda wynik tamtej próbie.
        raise HTTPException(
            503,
            {
                "code": "PROEL_ENABLE_PENDING",
                "message": "ZPRP odpowiada wolno - włączam ProEla w tle.",
            },
        )
    if status != 200:
        raise HTTPException(status, body)
    return body
