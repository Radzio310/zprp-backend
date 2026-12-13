# app/results.py

import base64
import gzip
import hashlib
import json
import logging
import random
import re
import secrets
import time
import unicodedata
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qs, urlencode

from bs4 import BeautifulSoup
from fastapi import (
    APIRouter,
    Depends,
    File,
    Header,
    HTTPException,
    Query,
    Request,
    UploadFile,
    Path as ApiPath,
)
# Tożsamość aktora — ta sama zależność co przy zapisach ProEl, żeby wgląd w
# dziennik protokołów miał dokładnie tych samych adminów co reszta systemu.
from app.proel_admin_guard import proel_admin_guard
from app.proel_auth import proel_actor
from app.proel_journal import log_match_event, soft_actor
from app.proel_match_key import is_shared_key
from app.proel_training_key import is_training_key
from app.zprp_public.proel_live_rules import OT_STAGE_MS, _stage_of as _ot_stage_of
from app.protocol_shootout import (
    recorded_shot_count as _recorded_shot_count,
    shootout_row_slots as _shootout_row_slots,
    shootout_rows as _shootout_rows,
)
from pathlib import Path as SysPath
from httpx import AsyncClient
from pydantic import BaseModel

from cryptography.hazmat.primitives.asymmetric import padding

from app.deps import Settings, get_rsa_keys, get_settings
from app.utils import fetch_with_correct_encoding
from app.proel_fields import exam_mark_meets
from app.proel_training_key import blob_is_training
from app.zprp_comment_rules import fit_comment_limit, preserve_extra_block
from app.protocol_category import (
    HeaderMarks,
    exam_requirement_for_code,
    header_marks,
)
from starlette.background import BackgroundTask

from openpyxl.styles import Alignment, Font
from openpyxl.styles.borders import Border, Side
import copy
from openpyxl.drawing.image import Image

logger = logging.getLogger(__name__)
from app.proel_match_key import shared_key_of_blob  # noqa: E402
from app.shared_match_pdf import store_pdf as store_shared_pdf  # noqa: E402
router = APIRouter(tags=["Results"])

class ShortResultRequest(BaseModel):
    username: str    # Base64-RSA
    password: str    # Base64-RSA
    details_path: str
    wynik_gosp_pol: str
    wynik_gosc_pol: str
    wynik_gosp_full: str
    wynik_gosc_full: str
    dogrywka_karne_gosp: str
    dogrywka_karne_gosc: str
    karne_ile_gosp: str
    karne_bramki_gosp: str
    karne_ile_gosc: str
    karne_bramki_gosc: str
    timeout1_gosp_ii: str
    timeout1_gosp_ss: str
    timeout2_gosp_ii: str
    timeout2_gosp_ss: str
    timeout3_gosp_ii: str
    timeout3_gosp_ss: str
    timeout1_gosc_ii: str
    timeout1_gosc_ss: str
    timeout2_gosc_ii: str
    timeout2_gosc_ss: str
    timeout3_gosc_ii: str
    timeout3_gosc_ss: str
    widzowie: Optional[str] = ""
    #: Pola stoją już w orientacji NOMINALNEJ (jak kolumny w bazie ZPRP).
    #:
    #: Starsze wydania aplikacji wysyłały pola w kolejności protokołu i ta
    #: droga przestawiała je sama po wykryciu ikony zamiany gospodarza na
    #: stronie meczu. Aplikacja liczy dziś orientację u siebie, tą samą regułą
    #: co dla oficjalnego API, i mówi o tym tym znacznikiem. Bez niego zostaje
    #: dawne zachowanie, żeby wydanie 2.0.1 dalej wysyłało poprawnie.
    pola_nominalne: bool = False


def _legacy_swap_needed(host_swapped: bool, pola_nominalne: bool) -> bool:
    """Czy stara droga ma jeszcze sama przestawić strony.

    Dwa przestawienia (aplikacja + backend) dają lustro, a zero przestawień
    przy starym wydaniu zostawia kolejność protokołu w kolumnach nominalnych.
    Przestawiamy więc dokładnie wtedy, gdy mecz ma zamianę, a aplikacja
    orientacji nie policzyła.
    """
    return bool(host_swapped) and not bool(pola_nominalne)


def _decrypt_field(enc_b64: str, private_key) -> str:
    """
    Odszyfrowuje pole zaszyfrowane RSA+Base64.
    """
    try:
        cipher = base64.b64decode(enc_b64)
        plain = private_key.decrypt(
            cipher,
            padding.PKCS1v15()
        )
        return plain.decode('utf-8')
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Błąd deszyfrowania: {e}")


async def _login_and_client(user: str, pwd: str, settings: Settings) -> AsyncClient:
    client = AsyncClient(
        base_url=settings.ZPRP_BASE_URL,
        follow_redirects=True
    )
    resp_login, _ = await fetch_with_correct_encoding(
        client,
        "/login.php",
        method="POST",
        data={"login": user, "haslo": pwd, "from": "/index.php?"},
    )
    if "/index.php" not in resp_login.url.path:
        await client.aclose()
        logger.error("Logowanie nie powiodło się dla user %s", user)
        raise HTTPException(status_code=401, detail="Logowanie nie powiodło się")
    client.cookies.update(resp_login.cookies)
    return client


async def _submit_short_result(
    client: AsyncClient,
    match_id: str,
    user: str,
    overrides: Dict[str, str],
) -> bool:
    # 1) Otwórz modal 'Wynik skrócony'
    initial_data = {
        "IdZawody": match_id,
        "akcja": "WynikSkrocony",
        "user": user,
    }
    _, html = await fetch_with_correct_encoding(
        client,
        "/zawody_WynikSkrocony.php",
        method="POST",
        data=initial_data,
    )
    soup = await asyncio.to_thread(BeautifulSoup, html, "html.parser")
    form = soup.find("form", {"name": "zawody_WynikSkrocony"})
    if not form:
        return False

    # 2) Parsowanie pól formularza
    form_fields: Dict[str, str] = {}
    for inp in form.find_all(["input", "select", "textarea"]):
        name = inp.get("name")
        if not name:
            continue
        if inp.name == "select":
            opt = inp.find("option", selected=True)
            form_fields[name] = opt.get("value", "") if opt else ""
        elif inp.name == "textarea":
            form_fields[name] = inp.text or ""
        else:
            form_fields[name] = inp.get("value", "") or ""

    # 3) Nadpisanie wybranych pól
    form_fields.update(overrides)

    # 4) Zatwierdzenie zmian
    body = urlencode(form_fields, encoding="iso-8859-2", errors="replace")
    headers = {"Content-Type": "application/x-www-form-urlencoded; charset=ISO-8859-2"}
    resp = await client.request(
        "POST",
        "/zawody_WynikSkrocony.php",
        content=body.encode("ascii"),
        headers=headers,
        cookies=client.cookies,
    )

    text = resp.content.decode("iso-8859-2", errors="replace")
    if resp.status_code != 200:
        raise RuntimeError(f"Błąd HTTP {resp.status_code}: {text[:200]}")

    # jeżeli pojawił się komunikat „Zapisano zmiany” → sukces
    return "Zapisano zmiany" in text

import unicodedata

def _norm(s: str) -> str:
    """lower + usunięcie znaków diakrytycznych, by porównania były odporne na warianty."""
    if not s:
        return ""
    s = unicodedata.normalize("NFKD", s)
    s = "".join(ch for ch in s if not unicodedata.combining(ch))
    return s.lower()

def _is_host_swapped(soup: BeautifulSoup) -> bool:
    """
    Elastyczne wykrywanie zmiany gospodarza:
    1) dowolny <img> ze źródłem zawierającym 'zmiana' (np. 'pliki/zmiana.png')
    2) alt/title zawierające rdzenie 'zmian' i 'gospod' (np. 'nastapila zmiana gospodarza')
    3) fallback: sam tekst strony z taką frazą (na wypadek braku obrazka)
    """
    # 1) Po nazwie pliku/ścieżce (najstabilniejsze)
    for img in soup.find_all("img"):
        src_norm = _norm(img.get("src", ""))
        if "zmiana" in src_norm:   # łapie też '.../Zmiana.png', '.../ico-zmiana.svg' itd.
            return True

        # 2) Po alt/title (luźne dopasowanie rdzeni)
        meta = _norm((img.get("alt") or "") + " " + (img.get("title") or ""))
        if ("zmian" in meta) and ("gospod" in meta):
            return True

    # 3) Fallback: tekstowy komunikat na stronie
    page_text = _norm(soup.get_text(" ", strip=True))
    if ("zmian" in page_text) and ("gospod" in page_text):
        return True

    return False


def _swap_gosp_gosc(overrides: Dict[str, str]) -> Dict[str, str]:
    """
    Zamienia wartości par kluczy *_gosp* ↔ *_gosc* w słowniku overrides.
    Działa dla wszystkich wariantów nazw (np. *_full, *_pol, *_ii, *_ss, itp.).
    """
    swapped = overrides.copy()
    visited = set()

    for k in list(overrides.keys()):
        if k in visited:
            continue
        if "gosp" in k:
            twin = k.replace("gosp", "gosc")
            if twin in overrides:
                swapped[k], swapped[twin] = overrides[twin], overrides[k]
                visited.add(k)
                visited.add(twin)
        elif "gosc" in k:
            twin = k.replace("gosc", "gosp")
            if twin in overrides:
                swapped[k], swapped[twin] = overrides[twin], overrides[k]
                visited.add(k)
                visited.add(twin)

    return swapped


@router.post(
    "/judge/results/short",
    summary="Zapisz wynik skrócony meczu",
)
async def short_result(
    req: ShortResultRequest,
    settings: Settings = Depends(get_settings),
    keys=Depends(get_rsa_keys),       # tu pobieramy (private_key, public_key)
):
    private_key, _ = keys
    # 1) odszyfruj login i hasło
    user_plain = _decrypt_field(req.username, private_key)
    pass_plain = _decrypt_field(req.password, private_key)

    try:
        client = await _login_and_client(user_plain, pass_plain, settings)
        try:
            # 2) Wejdź na stronę szczegółów meczu
            details_url = _details_path_to_url(req.details_path)
            resp, html = await fetch_with_correct_encoding(
                client,
                details_url,
                method="GET",
                cookies=client.cookies,
            )
            soup = await asyncio.to_thread(BeautifulSoup, html, "html.parser")
            host_swapped = _is_host_swapped(soup)

            # 3) sprawdź dostępność przycisku/modalu
            if not soup.find("button", class_="przycisk3", string="Wynik skrócony"):
                return {"success": False, "error": "Wynik skrócony niedostępny"}

            # 4) Wyciągnij IdZawody
            match_id = _extract_match_id(req.details_path)

            # 5) Przygotuj overrides (w tym wynik_bramki_* z wynik_*_full)
            overrides = {
                "wynik_gosp_pol": req.wynik_gosp_pol,
                "wynik_gosc_pol": req.wynik_gosc_pol,
                "wynik_gosp_full": req.wynik_gosp_full,
                "wynik_gosc_full": req.wynik_gosc_full,
                "wynik_bramki_gosp": req.wynik_gosp_full,
                "wynik_bramki_gosc": req.wynik_gosc_full,
                "dogrywka_karne_gosp": req.dogrywka_karne_gosp,
                "dogrywka_karne_gosc": req.dogrywka_karne_gosc,
                "karne_ile_gosp": req.karne_ile_gosp,
                "karne_bramki_gosp": req.karne_bramki_gosp,
                "karne_ile_gosc": req.karne_ile_gosc,
                "karne_bramki_gosc": req.karne_bramki_gosc,
                "timeout1_gosp_ii": req.timeout1_gosp_ii,
                "timeout1_gosp_ss": req.timeout1_gosp_ss,
                "timeout2_gosp_ii": req.timeout2_gosp_ii,
                "timeout2_gosp_ss": req.timeout2_gosp_ss,
                "timeout3_gosp_ii": req.timeout3_gosp_ii,
                "timeout3_gosp_ss": req.timeout3_gosp_ss,
                "timeout1_gosc_ii": req.timeout1_gosc_ii,
                "timeout1_gosc_ss": req.timeout1_gosc_ss,
                "timeout2_gosc_ii": req.timeout2_gosc_ii,
                "timeout2_gosc_ss": req.timeout2_gosc_ss,
                "timeout3_gosc_ii": req.timeout3_gosc_ii,
                "timeout3_gosc_ss": req.timeout3_gosc_ss,
                "widzowie": req.widzowie or ""
            }

            if _legacy_swap_needed(host_swapped, req.pola_nominalne):
                overrides = _swap_gosp_gosc(overrides)
            logger.info(
                "short_result: IdZawody=%s zamiana=%s pola_nominalne=%s",
                match_id, host_swapped, req.pola_nominalne,
            )

            ok = await _submit_short_result(
                client,
                match_id=match_id,
                user=user_plain,
                overrides=overrides,
            )
        finally:
            await client.aclose()

        if not ok:
            return {"success": False, "error": "Zapis nie powiódł się"}
        return {"success": True}

    except HTTPException:
        raise
    except Exception as e:
        logger.error("short_result error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail=f"Nie udało się zapisać wyniku skróconego: {e}")


# =========================
# NEW - protokół pełny
# =========================

# =========================
# New model: Protocol save
# =========================

#: Bloki protokołu, które ta droga potrafi wypełnić.
PROTOCOL_SECTIONS = ("players", "companions", "comment")


class ProtocolSaveRequest(BaseModel):
    username: str              # Base64-RSA
    password: str              # Base64-RSA
    details_path: str          # np. "a=zawody&b=protokol&Filtr_sezon=...&IdZawody=..."
    data_json: Dict[str, Any]  # cały JSON meczu (jak w przykładzie)
    #: Które bloki wypełnić. Brak = wszystkie (tak działała ta droga zawsze).
    #:
    #: Odkąd statystyki zawodników mają własny endpoint w API ZPRP, ta droga
    #: bywa potrzebna WYŁĄCZNIE do tego, czego API nie obsługuje: osób
    #: towarzyszących i uwag sędziów. Wtedy przychodzi tu ["companions",
    #: "comment"] i strona protokołu jest otwierana raz, zamiast przechodzić
    #: przez kilkadziesiąt pól zawodników, które przed chwilą zapisało API.
    sections: Optional[List[str]] = None


def _details_path_to_url(details_path: str) -> str:
    dp = (details_path or "").strip()
    if not dp:
        raise HTTPException(400, "details_path jest pusty")

    if dp.startswith("http://") or dp.startswith("https://"):
        m = re.match(r"^https?://[^/]+(?P<path>/.*)$", dp)
        return m.group("path") if m else dp

    if dp.startswith("/index.php"):
        return dp
    if dp.startswith("index.php"):
        return "/" + dp
    if dp.startswith("/"):
        return dp
    return f"/index.php?{dp}"


def _extract_match_id(details_path: str) -> str:
    q = details_path
    if "?" in q:
        q = q.split("?", 1)[1]
    params = parse_qs(q)
    match_id = params.get("IdZawody", [None])[0]
    if not match_id:
        raise HTTPException(400, "Brak parametru IdZawody w details_path")
    return str(match_id)


# ============================================================
# PROTOCOL SAVE (4 BLOCKS) + DELTA MODE
#
# Zmiana wg Twojej obserwacji:
# - Nazwa drużyny do identyfikacji bloków ma sens wyłącznie w:
#   (a) nagłówku tabeli zawodników danej drużyny
#   (b) nagłówku tabeli osób towarzyszących danej drużyny
# - Ignorujemy “zestawienie drużyn grających” na górze strony.
#
# Mapowanie:
# - zawodnicy mapowani po numerze koszulki (NrKoszulki2 value)
# - jeśli ProEl ma numer, którego nie ma w tabeli -> skip (idziemy dalej)
# - jeśli numer koszulki jest zdublowany w HTML -> bierzemy pierwszy napotkany (resztę ignorujemy)
#
# Zapis:
# - zapiszProtok  -> zawody_zapisz2.php (ad1..ad4)
# - zapiszProtok4 -> zawody_zapisz4.php (ad1..ad8)
#
# DELTA:
# - wysyłamy tylko jeśli docelowa wartość != DOM
# ============================================================

PLAYERS_FIELD_TO_KIND = {
    "bramki": "goals",
    "wyjscie": "entered",  # checkbox "W" (played/entered)
    "upomnienie": "warn",  # warning checkbox
    "2minuty": "p2",       # count of 2'
    "dyskwalifikacja": "disq",  # D
    "karne_liczba": "pk_total",
    "karne_bramki": "pk_goals",
    "karne_liczba_seria": "so_total",
    "karne_bramki_seria": "so_goals",
    # "kd": (intentionally not forced here)
}

COMP_CHECKBOX_VALUE_TO_KIND = {
    "1": "warn",  # U
    "2": "p2",    # 2'
    "3": "disq",  # D
}


def _count_nonempty_penalties(ps: Dict[str, Any]) -> int:
    c = 0
    for k in ("penalty1", "penalty2", "penalty3"):
        v = ps.get(k)
        if isinstance(v, str) and v.strip():
            c += 1
    return c


def _truthy(v: Any) -> bool:
    if v is None:
        return False
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v != 0
    if isinstance(v, str):
        return v.strip() != ""
    return True


def _build_event_counters(data_json: Dict[str, Any]) -> Dict[str, Dict[str, Dict[str, int]]]:
    """
    Counters from `protocol` section:
      - warning count (type == warning)
      - penalty kick totals/goals (type == penaltyKickScored / penaltyKickMissed)
      - companion 2' (type == penalty1/2/3) also counted here as p2_events
      - disqualification count (type == disqualification)
    Keys:
      team: host/guest
      player: str(number) or "A".."E"
    """
    counters: Dict[str, Dict[str, Dict[str, int]]] = {"host": {}, "guest": {}}
    prot = data_json.get("protocol") or []

    for ev in prot:
        if not isinstance(ev, dict):
            continue
        team = ev.get("team")
        if team not in ("host", "guest"):
            continue
        player = ev.get("player")
        if player is None:
            continue

        key = str(player).strip().upper() if isinstance(player, str) else str(int(player))

        if key not in counters[team]:
            counters[team][key] = {
                "warning": 0,
                "pk_total": 0,
                "pk_goals": 0,
                "p2_events": 0,     # for companions (and fallback)
                "disq": 0,
            }

        t = ev.get("type")

        if t == "warning":
            counters[team][key]["warning"] += 1
        elif t == "penaltyKickScored":
            counters[team][key]["pk_total"] += 1
            counters[team][key]["pk_goals"] += 1
        elif t == "penaltyKickMissed":
            counters[team][key]["pk_total"] += 1
        elif t in ("penalty1", "penalty2", "penalty3"):
            counters[team][key]["p2_events"] += 1
        elif t in ("disqualification", "disqualificationBlue"):
            # Licznik `disq` obsługuje WYŁĄCZNIE osoby towarzyszące (zawodnicy
            # mają własne pole w statystykach), a dla nich obie kartki znaczą to
            # samo: rubrykę D. Bez niebieskiej trener z dyskwalifikacją
            # z raportem szedł na formularz jako nieukarany.
            counters[team][key]["disq"] += 1

    return counters


def _build_shootout_counters(data_json: Dict[str, Any]) -> Dict[str, Dict[str, Dict[str, int]]]:
    shoot: Dict[str, Dict[str, Dict[str, int]]] = {"host": {}, "guest": {}}
    pshots = data_json.get("penaltyShots") or {}
    for team in ("host", "guest"):
        arr = pshots.get(team) or []
        for item in arr:
            if not isinstance(item, dict):
                continue
            p = item.get("player")
            if p is None:
                continue
            key = str(int(p))
            if key not in shoot[team]:
                shoot[team][key] = {"so_total": 0, "so_goals": 0}
            shoot[team][key]["so_total"] += 1
            shoot[team][key]["so_goals"] += 1 if int(item.get("result") or 0) == 1 else 0
    return shoot


def _build_stats_map(data_json: Dict[str, Any]) -> Dict[str, Dict[str, Dict[str, Any]]]:
    """
    Output:
      out["host"]["11"] = {goals, entered, warn, p2, disq, pk_total, pk_goals, so_total, so_goals}
      out["host"]["C"]  = {warn, p2, disq} (companions A..E)
    """
    eventc = _build_event_counters(data_json)
    shootc = _build_shootout_counters(data_json)

    out: Dict[str, Dict[str, Dict[str, Any]]] = {"host": {}, "guest": {}}

    # ---- players (numbers) ----
    for team, stats_list_key in (("host", "hostPlayerStats"), ("guest", "guestPlayerStats")):
        arr = data_json.get(stats_list_key) or []
        for ps in arr:
            if not isinstance(ps, dict):
                continue
            num = ps.get("number")
            if num is None:
                continue
            k = str(int(num))

            goals = int(ps.get("goals") or 0)
            entered = bool(ps.get("entered")) if "entered" in ps else False
            p2 = _count_nonempty_penalties(ps)
            disq = _truthy(ps.get("disqualification")) or _truthy(ps.get("disqualificationDesc"))

            w = eventc.get(team, {}).get(k, {}).get("warning", 0)
            pk_total = eventc.get(team, {}).get(k, {}).get("pk_total", 0)
            pk_goals = eventc.get(team, {}).get(k, {}).get("pk_goals", 0)
            so_total = shootc.get(team, {}).get(k, {}).get("so_total", 0)
            so_goals = shootc.get(team, {}).get(k, {}).get("so_goals", 0)

            out[team][k] = {
                "goals": goals,
                "entered": entered,
                "warn": w > 0,
                "p2": p2,
                "disq": disq,
                "pk_total": pk_total,
                "pk_goals": pk_goals,
                "so_total": so_total,
                "so_goals": so_goals,
            }

    # ---- companions A..E ----
    mc = data_json.get("matchConfig") or {}
    valid_letters = {"A", "B", "C", "D", "E"}

    for team in ("host", "guest"):
        comp_key = f"{team}Companions"
        comps = mc.get(comp_key) or []

        for c in comps:
            if not isinstance(c, dict):
                continue
            cid = str(c.get("id") or "").strip().upper()
            if cid not in valid_letters:
                continue

            warn_cfg = bool(c.get("warned")) if "warned" in c else False
            warn_ev = eventc.get(team, {}).get(cid, {}).get("warning", 0) > 0
            warn = warn_cfg or warn_ev

            p2_cfg = len(c.get("penaltyTimes") or []) if isinstance(c.get("penaltyTimes"), list) else 0
            p2_ev = eventc.get(team, {}).get(cid, {}).get("p2_events", 0)
            p2 = max(p2_cfg, p2_ev)

            disq = eventc.get(team, {}).get(cid, {}).get("disq", 0) > 0

            out[team][cid] = {
                "warn": warn,
                "p2": p2,
                "disq": disq,
            }

    return out


def _split_js_args(argstr: str) -> List[str]:
    s = argstr.strip()
    out: List[str] = []
    buf = []
    in_q: Optional[str] = None
    esc = False

    for ch in s:
        if esc:
            buf.append(ch)
            esc = False
            continue
        if ch == "\\":
            buf.append(ch)
            esc = True
            continue
        if in_q:
            buf.append(ch)
            if ch == in_q:
                in_q = None
            continue
        if ch in ("'", '"'):
            buf.append(ch)
            in_q = ch
            continue
        if ch == ",":
            out.append("".join(buf).strip())
            buf = []
            continue
        buf.append(ch)

    if buf:
        out.append("".join(buf).strip())
    return out


def _unquote_js(s: str) -> str:
    s2 = s.strip()
    if len(s2) >= 2 and ((s2[0] == "'" and s2[-1] == "'") or (s2[0] == '"' and s2[-1] == '"')):
        return s2[1:-1]
    return s2


def _extract_zapisz2_args(js: str) -> Optional[List[str]]:
    if not js:
        return None
    m = re.search(r"zapiszProtok\s*\(\s*(.*?)\s*\)", js, flags=re.IGNORECASE | re.DOTALL)
    if not m:
        return None
    args = _split_js_args(m.group(1))
    if len(args) < 4:
        return None
    return args[:4]

def _extract_zapisz3_args(js: str) -> Optional[List[str]]:
    if not js:
        return None
    m = re.search(r"zapiszProtok3\s*\(\s*(.*?)\s*\)", js, flags=re.IGNORECASE | re.DOTALL)
    if not m:
        return None
    args = _split_js_args(m.group(1))
    if len(args) < 4:
        return None
    return args[:4]

def _extract_zapisz4_args(js: str) -> Optional[List[str]]:
    if not js:
        return None
    m = re.search(r"zapiszProtok4\s*\(\s*(.*?)\s*\)", js, flags=re.IGNORECASE | re.DOTALL)
    if not m:
        return None
    args = _split_js_args(m.group(1))
    if len(args) < 8:
        return None
    return args[:8]


def _js_token_eval(token: str, *, value_str: str, checked: bool) -> str:
    t = token.strip()
    if re.fullmatch(r"this\.value", t, flags=re.IGNORECASE):
        return value_str
    if re.fullmatch(r"this\.checked", t, flags=re.IGNORECASE):
        return "true" if checked else "false"
    return _unquote_js(t)


async def _save_via_zapisz2(
    client: AsyncClient,
    args4: List[str],
    *,
    value_str: str,
    checked: bool,
) -> Tuple[bool, str]:
    payload = {
        "ad1": _js_token_eval(args4[0], value_str=value_str, checked=checked),
        "ad2": _js_token_eval(args4[1], value_str=value_str, checked=checked),
        "ad3": _js_token_eval(args4[2], value_str=value_str, checked=checked),
        "ad4": _js_token_eval(args4[3], value_str=value_str, checked=checked),
        "sid": str(random.random()),
    }
    _, text = await fetch_with_correct_encoding(
        client,
        "/zawody_zapisz2.php",
        method="POST",
        data=payload,
        cookies=client.cookies,
    )
    t = (text or "").strip()
    ok = (t == "OK") or ("OK" in t and "ERROR" not in t)
    return ok, t[:200]

async def _save_via_zapisz3(
    client: AsyncClient,
    args4: List[str],
    *,
    value_str: str,
    checked: bool,
) -> Tuple[bool, str]:
    payload = {
        "ad1": _js_token_eval(args4[0], value_str=value_str, checked=checked),
        "ad2": _js_token_eval(args4[1], value_str=value_str, checked=checked),
        "ad3": _js_token_eval(args4[2], value_str=value_str, checked=checked),
        "ad4": _js_token_eval(args4[3], value_str=value_str, checked=checked),
        "sid": str(random.random()),
    }
    _, text = await fetch_with_correct_encoding(
        client,
        "/zawody_zapisz3.php",
        method="POST",
        data=payload,
        cookies=client.cookies,
    )
    t = (text or "").strip()
    ok = (t == "OK") or ("OK" in t and "ERROR" not in t)
    return ok, t[:200]

async def _save_via_zapisz4(
    client: AsyncClient,
    args8: List[str],
    *,
    value_str: str,
    checked: bool,
) -> Tuple[bool, str]:
    payload = {
        "ad1": _js_token_eval(args8[0], value_str=value_str, checked=checked),
        "ad2": _js_token_eval(args8[1], value_str=value_str, checked=checked),
        "ad3": _js_token_eval(args8[2], value_str=value_str, checked=checked),
        "ad4": _js_token_eval(args8[3], value_str=value_str, checked=checked),
        "ad5": _js_token_eval(args8[4], value_str=value_str, checked=checked),
        "ad6": _js_token_eval(args8[5], value_str=value_str, checked=checked),
        "ad7": _js_token_eval(args8[6], value_str=value_str, checked=checked),
        "ad8": _js_token_eval(args8[7], value_str=value_str, checked=checked),
        "sid": str(random.random()),
    }
    _, text = await fetch_with_correct_encoding(
        client,
        "/zawody_zapisz4.php",
        method="POST",
        data=payload,
        cookies=client.cookies,
    )
    t = (text or "").strip()
    ok = (t == "OK") or ("OK" in t and "ERROR" not in t)
    return ok, t[:200]


def _normalize_space(s: str) -> str:
    return re.sub(r"\s+", " ", (s or "").strip())

def _sanitize_comment_text(s: str) -> str:
    """
    Minimalna, bezpieczna normalizacja:
    - zamienia CRLF na LF
    - usuwa znaki kontrolne
    - podmienia apostrofy / myślniki typograficzne na proste odpowiedniki
    """
    if not isinstance(s, str):
        return ""
    x = s.replace("\r\n", "\n").replace("\r", "\n")

    # normalizacja unicode (usuwa część "dziwnych" wariantów)
    x = unicodedata.normalize("NFKC", x)

    # typograficzne znaki na proste (częsty powód ostrzeżeń)
    x = x.replace("’", "'").replace("`", "'")
    x = x.replace("–", "-").replace("—", "-")

    # usuń znaki kontrolne poza \n i \t
    x = "".join(ch for ch in x if ch in ("\n", "\t") or ord(ch) >= 32)

    # Limit długości zostaje (2000 znaków), ale NIE tnie już od końca: ramka
    # dodatkowego raportu stoi na końcu i ginęła jako pierwsza (LCK/17).
    # `fit_comment_limit` przycina verte PRZED ramką - patrz
    # `app/zprp_comment_rules.py`. O przycięciu mówi `_comment_truncated`.
    return fit_comment_limit(x.strip())[0]


def _comment_truncated(s: str) -> bool:
    """Czy uwagi musiały zostać przycięte do limitu drogi awaryjnej."""
    if not isinstance(s, str):
        return False
    return fit_comment_limit(s.strip())[1]


def _table_text(table) -> str:
    return _normalize_space(table.get_text(" ", strip=True))


import os
import uuid

# =========================
# DEBUG helpers (Railway logs)
# =========================

def _dbg_enabled() -> bool:
    """
    W Railway ustaw env:
      RESULTS_PROTOCOL_DEBUG=1
    aby włączyć bardzo obszerny log.
    """
    v = (os.getenv("RESULTS_PROTOCOL_DEBUG") or "").strip().lower()
    return v in ("1", "true", "yes", "on")


def _dbg(msg: str, **kw):
    if not _dbg_enabled():
        return
    if kw:
        try:
            extras = " ".join([f"{k}={repr(v)[:400]}" for k, v in kw.items()])
        except Exception:
            extras = ""
        logger.warning("[protocol-debug] %s | %s", msg, extras)  # <-- WARNING
    else:
        logger.warning("[protocol-debug] %s", msg)               # <-- WARNING


def _short_html(el, limit: int = 240) -> str:
    try:
        s = str(el)
    except Exception:
        return ""
    s = re.sub(r"\s+", " ", s).strip()
    return s[:limit]


def _summarize_table_candidate(table, host_name: str, guest_name: str, team_header_min_colspan: int) -> Dict[str, Any]:
    rows = _iter_team_blocks_rows_by_order(
        table,
        team_header_min_colspan=team_header_min_colspan,
        debug_tag="candidate",
    )

    teams = {t for (t, _) in rows}
    jersey_inputs = len(table.find_all("input", attrs={"name": re.compile(r"^NrKoszulki2\d+$")}))
    has_z2 = bool(
        table.find(attrs={"onchange": re.compile(r"zapiszProtok\s*\(", re.IGNORECASE)})
        or table.find(attrs={"onclick": re.compile(r"zapiszProtok\s*\(", re.IGNORECASE)})
    )
    has_z4 = bool(table.find(attrs={"onclick": re.compile(r"zapiszProtok4\s*\(", re.IGNORECASE)}))
    # prosta "głębokość" zagnieżdżeń
    nested_tables = len(table.find_all("table"))

    return {
        "teams": sorted(list(teams)),
        "rows": len(rows),
        "jersey_inputs": jersey_inputs,
        "has_z2": has_z2,
        "has_z4": has_z4,
        "nested_tables": nested_tables,
        "sample_text": _table_text(table)[:240],
    }


# =========================
# TABLE FINDERS (with verbose logs)
# =========================

def _find_players_table(soup: BeautifulSoup, *, host_name: str, guest_name: str):
    """
    Wybiera najlepszą tabelę zawodników wg scoringu.
    Loguje kandydatów i finalny wybór.
    """
    best = None
    best_score = -1
    best_summary = None

    cand_idx = 0
    for table in soup.find_all("table"):
        if not table.find("input", attrs={"name": re.compile(r"^NrKoszulki2\d+$")}):
            continue
        if not (
            table.find(attrs={"onchange": re.compile(r"zapiszProtok\s*\(", re.IGNORECASE)})
            or table.find(attrs={"onclick": re.compile(r"zapiszProtok\s*\(", re.IGNORECASE)})
        ):
            continue

        cand_idx += 1
        summary = _summarize_table_candidate(table, host_name, guest_name, team_header_min_colspan=15)
        teams = set(summary["teams"])

        score = 0
        if "host" in teams:
            score += 1000
        if "guest" in teams:
            score += 1000

        score += summary["rows"]

        # mocna kara za "tabelę-kontener" z masą zagnieżdżeń
        score -= 50 * int(summary["nested_tables"] or 0)

        # kara za layout / menu / “API | rozgrywki…”
        sample_l = (summary.get("sample_text") or "").lower()
        if "api | rozgrywki" in sample_l:
            score -= 500


        _dbg(
            "players_table candidate",
            idx=cand_idx,
            score=score,
            teams=summary["teams"],
            rows=summary["rows"],
            jersey_inputs=summary["jersey_inputs"],
            nested_tables=summary["nested_tables"],
            has_z2=summary["has_z2"],
            sample_text=summary["sample_text"],
        )

        if score > best_score:
            best_score = score
            best = table
            best_summary = summary

    _dbg(
        "players_table chosen",
        best_score=best_score,
        best_summary=best_summary,
        found=("yes" if best else "no"),
    )
    return best


def _find_companions_table(soup: BeautifulSoup, *, host_name: str, guest_name: str):
    """
    Stabilne znalezienie tabeli 'Osoby towarzyszące' dla ZPRP.

    W realnym HTML masz:
      <td colspan="3">
        Osoby towarzyszące:
        <table> ... (nagłówki drużyn colspan=10, kolumny Osoba/Funkcja/... + checkboxy zapiszProtok4) ...
        </table>
      </td>

    Czyli: tabela jest ZAGNIEŻDŻONA wewnątrz tego samego <td>, a nie "po markerze".
    """

    def _norm_no_diacritics(s: str) -> str:
        # odporne na polskie znaki + różne encodowania
        s = (s or "").strip()
        s = unicodedata.normalize("NFKD", s)
        s = "".join(ch for ch in s if not unicodedata.combining(ch))
        s = s.lower()
        s = re.sub(r"\s+", " ", s)
        return s

    def _has_z4(table) -> bool:
        return bool(table and table.find(attrs={"onclick": re.compile(r"zapiszProtok4\s*\(", re.IGNORECASE)}))

    def _has_team_header_colspan10(table) -> bool:
        if not table:
            return False
        for tr in table.find_all("tr"):
            hn = _extract_team_header_name_from_tr(tr, team_header_min_colspan=10)
            if hn:
                return True
        return False

    def _looks_like_companions_table(table) -> bool:
        """
        Minimalne, ale trafne warunki dla Twojego HTML:
        - musi zawierać zapiszProtok4 (checkboxy U/2'/D)
        - musi mieć nagłówki drużyn w wierszach <td colspan="10"><b>...</b>
        - musi zawierać nagłówki 'Osoba' i 'Funkcja' (często są w rowspans)
        """
        if not table:
            return False
        if not _has_z4(table):
            return False
        if not _has_team_header_colspan10(table):
            return False

        txt = _norm_no_diacritics(_table_text(table))
        if ("osoba" not in txt) or ("funkcja" not in txt):
            return False

        # "Kary" zwykle występuje, ale różne encodowania mogą je psuć – nie blokujemy twardo.
        # Jeśli chcesz twardo, odkomentuj:
        # if "kary" not in txt:
        #     return False

        return True

    # ------------------------------------------------------------
    # 1) TRYB PEWNY: znajdź kontener z tekstem "Osoby towarzyszące"
    #    i weź tabelę zagnieżdżoną w środku.
    # ------------------------------------------------------------
    best = None
    best_score = -1
    best_summary = None
    cand_idx = 0

    # Szukamy tagów (np. td), w których tekst zawiera frazę.
    # Uwaga: w HTML bywa "Osoby towarzysz\u0105ce:" albo krzaki po ISO-8859-2,
    # dlatego dopasowujemy po rdzeniu "osoby towarzysz".
    for tag in soup.find_all(["td", "div", "span", "p"]):
        t = _norm_no_diacritics(tag.get_text(" ", strip=True))
        if "osoby towarzysz" not in t:
            continue

        # najczęściej tabela jest bezpośrednio w tym tagu (td colspan="3")
        inner_tables = tag.find_all("table")
        if not inner_tables:
            continue

        for tbl in inner_tables:
            if not _looks_like_companions_table(tbl):
                continue

            cand_idx += 1
            summary = _summarize_table_candidate(tbl, host_name, guest_name, team_header_min_colspan=10)
            teams = set(summary["teams"])

            # scoring: preferuj tabelę, która ma oba bloki (host+guest), ale nie wymagaj
            score = 0
            if "host" in teams:
                score += 1000
            if "guest" in teams:
                score += 1000
            score += int(summary["rows"] or 0)
            score -= 50 * int(summary["nested_tables"] or 0)

            _dbg(
                "companions_table candidate (container)",
                idx=cand_idx,
                score=score,
                teams=summary["teams"],
                rows=summary["rows"],
                nested_tables=summary["nested_tables"],
                has_z4=summary["has_z4"],
                sample_text=summary["sample_text"],
            )

            if score > best_score:
                best = tbl
                best_score = score
                best_summary = summary

    _dbg(
        "companions_table chosen (container)",
        best_score=best_score,
        best_summary=best_summary,
        found=("yes" if best else "no"),
    )
    if best:
        return best

    # ------------------------------------------------------------
    # 2) FALLBACK: globalny skan po wszystkich tabelach
    # ------------------------------------------------------------
    best = None
    best_score = -1
    best_summary = None
    cand_idx = 0

    for table in soup.find_all("table"):
        if not _looks_like_companions_table(table):
            continue

        cand_idx += 1
        summary = _summarize_table_candidate(table, host_name, guest_name, team_header_min_colspan=10)
        teams = set(summary["teams"])

        score = 0
        if "host" in teams:
            score += 1000
        if "guest" in teams:
            score += 1000
        score += int(summary["rows"] or 0)
        score -= 50 * int(summary["nested_tables"] or 0)

        _dbg(
            "companions_table candidate (fallback)",
            idx=cand_idx,
            score=score,
            teams=summary["teams"],
            rows=summary["rows"],
            nested_tables=summary["nested_tables"],
            has_z4=summary["has_z4"],
            sample_text=summary["sample_text"],
        )

        if score > best_score:
            best = table
            best_score = score
            best_summary = summary

    _dbg(
        "companions_table chosen (fallback)",
        best_score=best_score,
        best_summary=best_summary,
        found=("yes" if best else "no"),
    )
    return best


# =========================
# TEAM BLOCKS (verbose)
# =========================

def _iter_team_blocks_rows(
    table,
    *,
    host_name: str,
    guest_name: str,
    team_header_min_colspan: int,
    debug_tag: str = "main",
) -> List[Tuple[str, Any]]:
    """
    Zwraca listę (team, tr) tylko gdy current_team jest host/guest.
    Loguje wykryte nagłówki i mapping do teamów.
    """
    out: List[Tuple[str, Any]] = []
    current_team: Optional[str] = None

    if _dbg_enabled():
        _dbg(
            "iter_team_blocks_rows start",
            debug_tag=debug_tag,
            team_header_min_colspan=team_header_min_colspan,
            host_name=host_name,
            guest_name=guest_name,
            table_sample=_table_text(table)[:200],
        )

    seen_headers = 0
    for tr_i, tr in enumerate(table.find_all("tr")):
        header_name = _extract_team_header_name_from_tr(tr, team_header_min_colspan=team_header_min_colspan)
        if header_name:
            seen_headers += 1
            matched = _team_from_header_text(header_name, host_name, guest_name)
            _dbg(
                "team header detected",
                debug_tag=debug_tag,
                tr_index=tr_i,
                header_name=header_name,
                matched_team=matched,
                tr_html=_short_html(tr),
            )
            current_team = matched  # może być None
            continue

        if current_team in ("host", "guest"):
            out.append((current_team, tr))

    if _dbg_enabled():
        c_host = sum(1 for t, _ in out if t == "host")
        c_guest = sum(1 for t, _ in out if t == "guest")
        _dbg(
            "iter_team_blocks_rows end",
            debug_tag=debug_tag,
            headers_seen=seen_headers,
            rows_total=len(out),
            rows_host=c_host,
            rows_guest=c_guest,
        )

    return out

def _iter_team_blocks_rows_by_order(
    table,
    *,
    team_header_min_colspan: int,
    debug_tag: str = "main",
) -> List[Tuple[str, Any]]:
    """
    Zwraca listę (team, tr) na podstawie KOLEJNOŚCI nagłówków drużyn:
      - pierwszy wykryty nagłówek drużyny => host
      - drugi wykryty nagłówek drużyny   => guest
    Ignoruje dopasowanie po nazwie (odpornie na mojibake typu 'Zag³êbie').
    """
    out: List[Tuple[str, Any]] = []
    current_team: Optional[str] = None
    header_index = -1  # 0->host, 1->guest

    if _dbg_enabled():
        _dbg(
            "iter_team_blocks_rows_by_order start",
            debug_tag=debug_tag,
            team_header_min_colspan=team_header_min_colspan,
            table_sample=_table_text(table)[:200],
        )

    for tr_i, tr in enumerate(table.find_all("tr")):
        header_name = _extract_team_header_name_from_tr(tr, team_header_min_colspan=team_header_min_colspan)
        if header_name:
            header_index += 1
            if header_index == 0:
                current_team = "host"
            elif header_index == 1:
                current_team = "guest"
            else:
                current_team = None  # kolejne nagłówki ignorujemy

            _dbg(
                "team header detected (by_order)",
                debug_tag=debug_tag,
                tr_index=tr_i,
                header_name=header_name,
                assigned_team=current_team,
                tr_html=_short_html(tr),
            )
            continue

        if current_team in ("host", "guest"):
            out.append((current_team, tr))

    if _dbg_enabled():
        c_host = sum(1 for t, _ in out if t == "host")
        c_guest = sum(1 for t, _ in out if t == "guest")
        _dbg(
            "iter_team_blocks_rows_by_order end",
            debug_tag=debug_tag,
            headers_seen=header_index + 1,
            rows_total=len(out),
            rows_host=c_host,
            rows_guest=c_guest,
        )

    return out



# =========================
# INPUT COLLECTORS (verbose)
# =========================

def _collect_players_inputs(
    soup: BeautifulSoup,
    *,
    host_name: str,
    guest_name: str,
) -> Dict[Tuple[str, str, str], Dict[str, Any]]:
    table = _find_players_table(soup, host_name=host_name, guest_name=guest_name)
    if not table:
        _dbg("collect_players_inputs: no table found")
        return {}

    result: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    seen_jerseys: Dict[str, set] = {"host": set(), "guest": set()}

    rows = _iter_team_blocks_rows_by_order(
        table,
        team_header_min_colspan=15,
        debug_tag="players",
    )


    jersey_seen_counts = {"host": 0, "guest": 0}
    row_with_jersey_counts = {"host": 0, "guest": 0}

    for team, tr in rows:
        jersey_inp = None

        # find jersey input (field == NrKoszulki2)
        for inp in tr.find_all(["input", "select", "textarea"]):
            js = inp.get("onchange") or inp.get("onclick") or ""
            if "zapiszProtok" not in js:
                continue
            args4 = _extract_zapisz2_args(js)
            if not args4:
                continue
            field = _unquote_js(args4[1]).strip()
            if field == "NrKoszulki2":
                jersey_inp = inp
                break

        if not jersey_inp:
            continue

        jersey_val = (jersey_inp.get("value") or "").strip()
        if not re.fullmatch(r"\d{1,3}", jersey_val):
            _dbg("players row jersey invalid", team=team, jersey_val=jersey_val, tr_html=_short_html(tr))
            continue

        jersey = str(int(jersey_val))
        row_with_jersey_counts[team] += 1

        if jersey in seen_jerseys[team]:
            _dbg("players row jersey duplicate in HTML", team=team, jersey=jersey, tr_html=_short_html(tr))
            continue
        seen_jerseys[team].add(jersey)
        jersey_seen_counts[team] += 1

        # collect mapped inputs (kinds)
        for inp in tr.find_all(["input", "select", "textarea"]):
            js = inp.get("onchange") or inp.get("onclick") or ""
            if "zapiszProtok" not in js:
                continue
            args4 = _extract_zapisz2_args(js)
            if not args4:
                continue
            field = _unquote_js(args4[1]).strip()
            if field == "NrKoszulki2":
                continue
            kind = PLAYERS_FIELD_TO_KIND.get(field)
            if not kind:
                continue

            key = (team, jersey, kind)
            if key in result:
                _dbg("players input duplicate key ignored", team=team, jersey=jersey, kind=kind, field=field)
                continue

            result[key] = {"inp": inp, "field": field, "args4": args4}
            _dbg(
                "players input mapped",
                team=team,
                jersey=jersey,
                kind=kind,
                field=field,
                dom_value=_current_text_value(inp),
                dom_checked=_is_checked_dom(inp),
                args4=args4,
            )

    _dbg(
        "collect_players_inputs summary",
        total=len(result),
        host_keys=sum(1 for k in result.keys() if k[0] == "host"),
        guest_keys=sum(1 for k in result.keys() if k[0] == "guest"),
        jerseys_host=sorted(list(seen_jerseys["host"]))[:80],
        jerseys_guest=sorted(list(seen_jerseys["guest"]))[:80],
        rows_with_jersey_host=row_with_jersey_counts["host"],
        rows_with_jersey_guest=row_with_jersey_counts["guest"],
    )
    return result


def _collect_companion_inputs(
    soup: BeautifulSoup,
    *,
    host_name: str,
    guest_name: str,
) -> Dict[Tuple[str, str, str], Dict[str, Any]]:
    table = _find_companions_table(soup, host_name=host_name, guest_name=guest_name)
    if not table:
        _dbg("collect_companion_inputs: no table found")
        return {}

    letter_col = _find_letter_col_index(table)
    result: Dict[Tuple[str, str, str], Dict[str, Any]] = {}

    rows = _iter_team_blocks_rows_by_order(
        table,
        team_header_min_colspan=10,
        debug_tag="companions",
    )

    for team, tr in rows:
        tds = tr.find_all("td")
        if not tds or len(tds) < 3:
            continue

        letter = None
        if letter_col is not None and letter_col < len(tds):
            letter = _extract_letter_from_cell(tds[letter_col])
        else:
            for td in tds:
                cand = _extract_letter_from_cell(td)
                if cand:
                    letter = cand
                    break

        if not letter:
            continue

        for inp in tr.find_all("input"):
            js = inp.get("onclick") or ""
            if "zapiszProtok4" not in js:
                continue
            args8 = _extract_zapisz4_args(js)
            if not args8:
                continue

            v = (inp.get("value") or "").strip()
            kind = COMP_CHECKBOX_VALUE_TO_KIND.get(v)
            if not kind:
                continue

            key = (team, letter, kind)
            if key in result:
                _dbg("companions input duplicate key ignored", team=team, letter=letter, kind=kind)
                continue

            result[key] = {"inp": inp, "args8": args8, "checkbox_value": v}
            _dbg(
                "companions input mapped",
                team=team,
                letter=letter,
                kind=kind,
                checkbox_value=v,
                dom_checked=_is_checked_dom(inp),
                args8=args8,
            )

    _dbg(
        "collect_companion_inputs summary",
        total=len(result),
        host_keys=sum(1 for k in result.keys() if k[0] == "host"),
        guest_keys=sum(1 for k in result.keys() if k[0] == "guest"),
        letter_col=letter_col,
    )
    return result


def _collect_comment_input(soup: BeautifulSoup) -> Optional[Dict[str, Any]]:
    """
    Szuka textarea name="komentarz" z onchange="zapiszProtok3(...)".
    Zwraca meta: {inp, args4}
    """
    ta = soup.find("textarea", attrs={"name": "komentarz"})
    if not ta:
        return None

    js = ta.get("onchange") or ta.get("onclick") or ""
    if "zapiszProtok3" not in js:
        # czasem bywa w onchange, ale zostawiamy defensywnie
        return None

    args4 = _extract_zapisz3_args(js)
    if not args4:
        return None

    return {"inp": ta, "args4": args4}


def _norm_team_name(s: str) -> str:
    s = (s or "").strip().lower()
    s = unicodedata.normalize("NFKD", s)
    s = "".join(ch for ch in s if not unicodedata.combining(ch))
    s = re.sub(r"[^a-z0-9]+", "", s)
    return s


def _team_from_header_text(header_txt: str, host_name: str, guest_name: str) -> Optional[str]:
    """
    Dopasowanie po nazwie drużyny z nagłówka <b>...</b>.
    Bez fallbacków: jeśli nie pasuje do host ani guest -> None.
    """
    ht = _norm_team_name(header_txt)
    h = _norm_team_name(host_name)
    g = _norm_team_name(guest_name)

    if not ht:
        return None

    has_h = bool(h and (ht == h or h in ht or ht in h))
    has_g = bool(g and (ht == g or g in ht or ht in g))

    if has_h and has_g:
        # nagłówek nie powinien zawierać obu nazw (w praktyce ignorujemy taki wiersz)
        return None
    if has_h:
        return "host"
    if has_g:
        return "guest"
    return None


def _extract_team_header_name_from_tr(tr, *, team_header_min_colspan: int) -> Optional[str]:
    """
    Prawdziwy nagłówek sekcji drużyny w ZPRP:
      - komórka td/th z dużym colspan (players ~15, companions ~10)
      - w środku <b>NAZWA DRUŻYNY</b>
    """
    for cell in tr.find_all(["td", "th"]):
        try:
            cs = int(cell.get("colspan") or 0)
        except Exception:
            cs = 0
        if cs < int(team_header_min_colspan or 0):
            continue

        b = cell.find("b")
        if not b:
            continue

        name = _normalize_space(b.get_text(" ", strip=True))
        if not name:
            continue

        # odfiltruj wiersze typu "Osoby towarzyszące:" jeśli kiedykolwiek trafią tu przez colspan
        if "osoby towarzysz" in name.lower():
            continue

        return name

    return None


def _find_letter_col_index(table) -> Optional[int]:
    for tr in table.find_all("tr"):
        cells = tr.find_all(["th", "td"])
        if not cells:
            continue
        row_text = _normalize_space(tr.get_text(" ", strip=True)).lower()
        if "kolejność" in row_text and "klik" in row_text and "sortowanie" in row_text:
            for i, c in enumerate(cells):
                t = _normalize_space(c.get_text(" ", strip=True)).lower()
                if "kolejność" in t and "sortowanie" in t:
                    return i
    return None


def _extract_letter_from_cell(td) -> Optional[str]:
    sel = td.find("select")
    if sel:
        opt = sel.find("option", selected=True)
        v = (opt.get("value") if opt else "") or ""
        v = v.strip().upper()
        if re.fullmatch(r"[A-E]", v):
            return v
    txt = _normalize_space(td.get_text(" ", strip=True)).upper()
    if re.fullmatch(r"[A-E]", txt):
        return txt
    if "ZGŁOŚ" in txt or "ZGLOS" in txt:
        return None
    return None

def _desired_value_for_player_kind(st: Dict[str, Any], kind: str) -> Any:
    if kind == "goals":
        return int(st.get("goals") or 0)
    if kind == "entered":
        return bool(st.get("entered") or False)
    if kind == "warn":
        return bool(st.get("warn") or False)
    if kind == "p2":
        return int(st.get("p2") or 0)
    if kind == "disq":
        return bool(st.get("disq") or False)
    if kind == "pk_total":
        return int(st.get("pk_total") or 0)
    if kind == "pk_goals":
        return int(st.get("pk_goals") or 0)
    if kind == "so_total":
        return int(st.get("so_total") or 0)
    if kind == "so_goals":
        return int(st.get("so_goals") or 0)
    return None


def _desired_value_for_companion_kind(st: Dict[str, Any], kind: str) -> bool:
    if kind == "warn":
        return bool(st.get("warn") or False)
    if kind == "p2":
        return int(st.get("p2") or 0) >= 1
    if kind == "disq":
        return bool(st.get("disq") or False)
    return False


# -------------------------
# DELTA helpers
# -------------------------

_NUMERIC_KINDS = {"goals", "p2", "pk_total", "pk_goals", "so_total", "so_goals"}


def _is_checked_dom(inp) -> bool:
    """
    In BeautifulSoup DOM of HTML:
      checked can be: checked="checked" / checked (attribute exists) / value in some cases.
    We treat attribute presence as True.
    """
    if inp is None:
        return False
    if inp.has_attr("checked"):
        return True
    v = (inp.get("checked") or "").strip().lower()
    return v in ("checked", "true", "1", "yes")


def _current_text_value(inp) -> str:
    if inp is None:
        return ""
    if inp.name == "textarea":
        return (inp.text or "").strip()
    if inp.name == "select":
        opt = inp.find("option", selected=True)
        return ((opt.get("value", "") if opt else "") or "").strip()
    return (inp.get("value") or "").strip()


def _norm_num_str(s: str) -> int:
    """
    Treat empty / '0' / '00' as 0.
    Non-numeric -> raises.
    """
    s2 = (s or "").strip()
    if s2 == "":
        return 0
    s2 = s2.replace("\xa0", "").strip()
    return int(s2)


def _desired_str_for_numeric(desired_int: int) -> str:
    # In ZPRP protocol, "0" is commonly represented as empty.
    return "" if int(desired_int) == 0 else str(int(desired_int))


def _delta_equal_player(inp, kind: str, desired: Any) -> bool:
    t = (inp.get("type") or "").lower()

    # checkbox kinds
    if t == "checkbox":
        cur = _is_checked_dom(inp)
        des = bool(desired)
        return cur == des

    # numeric kinds
    cur_s = _current_text_value(inp)
    if kind in _NUMERIC_KINDS:
        try:
            cur_i = _norm_num_str(cur_s)
            des_i = int(desired or 0)
            return cur_i == des_i
        except Exception:
            return cur_s.strip() == _desired_str_for_numeric(int(desired or 0)).strip()

    # fallback as text
    return cur_s.strip() == (str(desired) if desired is not None else "").strip()


def _delta_equal_companion(inp, desired_checked: bool) -> bool:
    return _is_checked_dom(inp) == bool(desired_checked)


async def _apply_protocol_updates_4blocks(
    client: AsyncClient,
    soup: BeautifulSoup,
    stats_map: Dict[str, Dict[str, Dict[str, Any]]],
    *,
    host_name: str,
    guest_name: str,
    referee_comment: str = "",
    sections: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    """
    Wersja z bardzo obszernym loggingiem:
    - ile inputów znaleziono per team
    - jakie jersey w HTML wykryto
    - dla KAŻDEGO update: current vs desired, delta-skip, payload/args, response
    """

    do = set(sections) if sections else set(PROTOCOL_SECTIONS)

    # request correlation id (żebyś mógł filtrować logi jednego requestu)
    req_id = str(uuid.uuid4())[:8]
    _dbg("apply_protocol start", req_id=req_id, host_name=host_name, guest_name=guest_name)

    players_inputs = _collect_players_inputs(soup, host_name=host_name, guest_name=guest_name)
    comp_inputs = _collect_companion_inputs(soup, host_name=host_name, guest_name=guest_name)
    comment_meta = _collect_comment_input(soup)

    players_inputs_host = sum(1 for k in players_inputs.keys() if k[0] == "host")
    players_inputs_guest = sum(1 for k in players_inputs.keys() if k[0] == "guest")
    comp_inputs_host = sum(1 for k in comp_inputs.keys() if k[0] == "host")
    comp_inputs_guest = sum(1 for k in comp_inputs.keys() if k[0] == "guest")

    _dbg(
        "inputs counts",
        req_id=req_id,
        players_inputs_total=len(players_inputs),
        players_inputs_host=players_inputs_host,
        players_inputs_guest=players_inputs_guest,
        companions_inputs_total=len(comp_inputs),
        companions_inputs_host=comp_inputs_host,
        companions_inputs_guest=comp_inputs_guest,
        comment_found=bool(comment_meta),
    )

    updated = 0
    skipped = 0
    failed: List[Dict[str, Any]] = []
    missing: List[Dict[str, Any]] = []
    skipped_items: List[Dict[str, Any]] = []

    player_kinds_order = ["goals", "entered", "warn", "p2", "disq", "pk_total", "pk_goals", "so_total", "so_goals"]
    comp_kinds_order = ["warn", "p2", "disq"]

    # ---- players ----
    for team in ("host", "guest") if "players" in do else ():
        team_stats = stats_map.get(team) or {}
        _dbg("team players processing", req_id=req_id, team=team, players_in_stats=len(team_stats))

        for key, st in team_stats.items():
            if not re.fullmatch(r"\d{1,3}", str(key)):
                continue
            jersey = str(int(key))

            for kind in player_kinds_order:
                desired = _desired_value_for_player_kind(st, kind)
                if desired is None:
                    continue

                meta = players_inputs.get((team, jersey, kind))
                if not meta:
                    missing.append({"section": "players", "team": team, "player": jersey, "kind": kind})
                    _dbg("MISSING players input", req_id=req_id, team=team, jersey=jersey, kind=kind, desired=desired)
                    continue

                inp = meta["inp"]
                args4 = meta["args4"]

                cur_val = _current_text_value(inp)
                cur_checked = _is_checked_dom(inp)

                # DELTA: skip if already equal
                if _delta_equal_player(inp, kind, desired):
                    skipped += 1
                    skipped_items.append({"section": "players", "team": team, "player": jersey, "kind": kind})
                    continue

                inp_type = (inp.get("type") or "").lower()
                if inp_type == "checkbox":
                    checked = bool(desired)
                    value_str = (inp.get("value") or "1").strip()
                else:
                    checked = False
                    if kind in _NUMERIC_KINDS:
                        value_str = _desired_str_for_numeric(int(desired or 0))
                    else:
                        value_str = str(desired)

                _dbg(
                    "UPDATE players sending",
                    req_id=req_id,
                    team=team,
                    jersey=jersey,
                    kind=kind,
                    desired=desired,
                    cur_val=cur_val,
                    cur_checked=cur_checked,
                    send_value=value_str,
                    send_checked=checked,
                    args4=args4,
                )

                ok, resp_txt = await _save_via_zapisz2(client, args4, value_str=value_str, checked=checked)
                if ok:
                    updated += 1
                    _dbg(
                        "UPDATE players OK",
                        req_id=req_id,
                        team=team,
                        jersey=jersey,
                        kind=kind,
                        resp=resp_txt,
                    )
                else:
                    failed.append({
                        "section": "players",
                        "team": team,
                        "player": jersey,
                        "kind": kind,
                        "sent_value": value_str,
                        "sent_checked": checked,
                        "resp": resp_txt,
                    })
                    _dbg(
                        "UPDATE players FAIL",
                        req_id=req_id,
                        team=team,
                        jersey=jersey,
                        kind=kind,
                        resp=resp_txt,
                    )

    # ---- companions A..E ----
    for team in ("host", "guest") if "companions" in do else ():
        team_stats = stats_map.get(team) or {}
        _dbg("team companions processing", req_id=req_id, team=team, items_in_stats=len(team_stats))

        for key, st in team_stats.items():
            if not re.fullmatch(r"[A-E]", str(key).upper()):
                continue
            letter = str(key).upper()

            for kind in comp_kinds_order:
                desired_checked = _desired_value_for_companion_kind(st, kind)
                meta = comp_inputs.get((team, letter, kind))
                if not meta:
                    missing.append({"section": "companions", "team": team, "player": letter, "kind": kind})
                    _dbg("MISSING companions input", req_id=req_id, team=team, letter=letter, kind=kind, desired=desired_checked)
                    continue

                inp = meta["inp"]
                args8 = meta["args8"]
                cur_checked = _is_checked_dom(inp)
                value_str = (inp.get("value") or "").strip()

                if _delta_equal_companion(inp, desired_checked):
                    skipped += 1
                    skipped_items.append({"section": "companions", "team": team, "player": letter, "kind": kind})
                    _dbg(
                        "SKIP delta companions",
                        req_id=req_id,
                        team=team,
                        letter=letter,
                        kind=kind,
                        desired=desired_checked,
                        cur_checked=cur_checked,
                        args8=args8,
                    )
                    continue

                _dbg(
                    "UPDATE companions sending",
                    req_id=req_id,
                    team=team,
                    letter=letter,
                    kind=kind,
                    desired=desired_checked,
                    cur_checked=cur_checked,
                    send_checked=desired_checked,
                    checkbox_value=value_str,
                    args8=args8,
                )

                ok, resp_txt = await _save_via_zapisz4(client, args8, value_str=value_str, checked=desired_checked)
                if ok:
                    updated += 1
                    _dbg("UPDATE companions OK", req_id=req_id, team=team, letter=letter, kind=kind, resp=resp_txt)
                else:
                    failed.append({
                        "section": "companions",
                        "team": team,
                        "player": letter,
                        "kind": kind,
                        "sent_value": value_str,
                        "sent_checked": desired_checked,
                        "resp": resp_txt,
                    })
                    _dbg("UPDATE companions FAIL", req_id=req_id, team=team, letter=letter, kind=kind, resp=resp_txt)
    # ---- referee comment (zapiszProtok3 -> zawody_zapisz3.php) ----
    if "comment" not in do:
        comment_meta = None
        referee_comment = ""
    if comment_meta:
        inp = comment_meta["inp"]
        args4 = comment_meta["args4"]

        desired_text = _sanitize_comment_text(referee_comment or "")
        if desired_text.strip() == "":
            _dbg("SKIP comment empty desired", req_id=req_id)
        else:
            cur_text = _current_text_value(inp)

            # Pełna blokada ramki raportu (29.09.2026): tekst bez ramki nie
            # zdejmuje ramki, która stoi w polu na stronie ZPRP.
            guarded = preserve_extra_block(cur_text or "", referee_comment or "")
            desired_text = _sanitize_comment_text(guarded)
            if _comment_truncated(guarded):
                logger.warning(
                    "protokół: uwagi przycięte do limitu (req_id=%s, długość=%s)",
                    req_id,
                    len(guarded),
                )
                skipped_items.append(
                    {
                        "section": "comment",
                        "team": None,
                        "player": None,
                        "kind": "komentarz_przyciety",
                    }
                )

            # DELTA
            cur_norm = _sanitize_comment_text(cur_text or "")
            des_norm = desired_text
            if cur_norm == des_norm:
                skipped += 1
                skipped_items.append({"section": "comment", "team": None, "player": None, "kind": "komentarz"})
                _dbg("SKIP delta comment", req_id=req_id, desired=desired_text[:200], cur=cur_text[:200], args4=args4)
            else:
                _dbg("UPDATE comment sending", req_id=req_id, desired=desired_text[:200], cur=cur_text[:200], args4=args4)

                # w JS jest this.checked, ale textarea nie ma sensownego checked => wysyłamy false
                ok, resp_txt = await _save_via_zapisz3(client, args4, value_str=desired_text, checked=False)

                if ok:
                    updated += 1
                    _dbg("UPDATE comment OK", req_id=req_id, resp=resp_txt)
                else:
                    failed.append({
                        "section": "comment",
                        "team": None,
                        "player": None,
                        "kind": "komentarz",
                        "sent_value": desired_text[:4000],
                        "resp": resp_txt,
                    })
                    _dbg("UPDATE comment FAIL", req_id=req_id, resp=resp_txt)
    else:
        # textarea nie istnieje na stronie protokołu
        if (referee_comment or "").strip():
            missing.append({"section": "comment", "team": None, "player": None, "kind": "komentarz"})
            _dbg("MISSING comment textarea", req_id=req_id)

    _dbg(
        "apply_protocol end",
        req_id=req_id,
        updated_cells=updated,
        skipped_cells=skipped,
        failed=len(failed),
        missing=len(missing),
        players_inputs_host=players_inputs_host,
        players_inputs_guest=players_inputs_guest,
        companions_inputs_host=comp_inputs_host,
        companions_inputs_guest=comp_inputs_guest,
    )

    return {
        "updated_cells": updated,
        "skipped_cells": skipped,
        "failed": failed,
        "missing": missing,
        "skipped": skipped_items,
        "debug": {
            "req_id": req_id,
            "host_name": host_name,
            "guest_name": guest_name,
            "players_inputs_host": players_inputs_host,
            "players_inputs_guest": players_inputs_guest,
            "companions_inputs_host": comp_inputs_host,
            "companions_inputs_guest": comp_inputs_guest,
            "players_inputs_total": len(players_inputs),
            "companions_inputs_total": len(comp_inputs),
        },
    }


@router.post(
    "/judge/results/protocol",
    summary="Zapisz protokół na baza.zprp.pl na podstawie data_json (zawodnicy + osoby towarzyszące; 4 bloki; delta)",
)
async def save_protocol_from_json(
    req: ProtocolSaveRequest,
    settings: Settings = Depends(get_settings),
    keys=Depends(get_rsa_keys),
):
    logger.warning(
        "[protocol-debug] ENTER save_protocol_from_json env=%r enabled=%s",
        os.getenv("RESULTS_PROTOCOL_DEBUG"),
        _dbg_enabled(),
    )
    private_key, _ = keys
    user_plain = _decrypt_field(req.username, private_key)
    pass_plain = _decrypt_field(req.password, private_key)

    match_id = _extract_match_id(req.details_path)

    data_json = req.data_json or {}
    if not isinstance(data_json, dict):
        raise HTTPException(400, "data_json musi być obiektem JSON")

    try:
        client = await _login_and_client(user_plain, pass_plain, settings)
        try:
            details_url = _details_path_to_url(req.details_path)
            _, html = await fetch_with_correct_encoding(
                client,
                details_url,
                method="GET",
                cookies=client.cookies,
            )
            soup = await asyncio.to_thread(BeautifulSoup, html, "html.parser")

            stats_map = _build_stats_map(data_json)
            mc = data_json.get("matchConfig") or {}
            host_name = mc.get("hostTeamName") or ""
            guest_name = mc.get("guestTeamName") or ""

            mc = data_json.get("matchConfig") or {}
            extras = mc.get("extras") or {}
            ref_comment = extras.get("detailedRefereeNotesText") or ""

            requested = [
                str(x).strip().lower()
                for x in (req.sections or [])
                if str(x).strip().lower() in PROTOCOL_SECTIONS
            ]

            result = await _apply_protocol_updates_4blocks(
                client,
                soup,
                stats_map,
                host_name=host_name,
                guest_name=guest_name,
                referee_comment=ref_comment,
                sections=set(requested) if requested else None,
            )
        finally:
            await client.aclose()

        failed = result.get("failed") or []
        success = (len(failed) == 0)

        return {
            "success": success,
            "match_id": match_id,
            **result,
        }

    except HTTPException:
        raise
    except Exception as e:
        logger.error("save_protocol_from_json error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail=f"Nie udało się zapisać protokołu: {e}")

# ============================================================
# EXPORT PROTOCOL PDF FROM ProEl data_json -> XLSX TEMPLATE -> PDF
# ============================================================

import asyncio
import os
import math
import shutil
import subprocess
import tempfile

from fastapi.responses import FileResponse
from openpyxl import load_workbook
from io import BytesIO
import zipfile

def _load_template_media_bytes(template_path: str) -> Dict[str, bytes]:
    """
    Czyta wszystkie pliki xl/media/* z szablonu XLSX do pamięci.
    Klucz: 'xl/media/image1.png'
    """
    media: Dict[str, bytes] = {}
    with zipfile.ZipFile(template_path, "r") as z:
        for name in z.namelist():
            if name.startswith("xl/media/"):
                media[name] = z.read(name)
    return media


def _rehydrate_images_in_workbook(wb, media: Dict[str, bytes]) -> None:
    """
    Podmienia obrazy w każdym arkuszu na takie, które trzymają dane w BytesIO,
    żeby wb.save() nie próbował czytać z zamkniętego strumienia.
    """
    for ws in wb.worksheets:
        imgs = list(getattr(ws, "_images", []) or [])
        if not imgs:
            continue

        # usuń stare
        ws._images = []

        for img in imgs:
            # openpyxl trzyma ścieżkę jako '/xl/media/imageX.png'
            path = (getattr(img, "path", "") or "").lstrip("/")
            blob = media.get(path)

            if not blob:
                # jeśli z jakiegoś powodu nie ma w media, to lepiej pominąć niż wywalić save()
                logger.warning("Protocol PDF: missing media for image path=%r", path)
                continue

            bio = BytesIO(blob)
            new_img = Image(bio)
            new_img.width = img.width
            new_img.height = img.height
            new_img.anchor = copy.deepcopy(img.anchor)

            ws.add_image(new_img)


def _copy_images_safe(src_ws, dst_ws):
    """
    Kopiuje obrazy, zakładając że src_ws ma już rehydratowane obrazy (ref=BytesIO).
    """
    for img in getattr(src_ws, "_images", []) or []:
        data: Optional[bytes] = None

        ref = getattr(img, "ref", None)
        if ref is not None and hasattr(ref, "getvalue"):
            data = ref.getvalue()

        if not data:
            # fallback (powinno już być bezpieczne po rehydratacji)
            try:
                data = img._data()
            except Exception as e:
                logger.warning("Protocol PDF: could not clone image: %s", e)
                continue

        bio = BytesIO(data)
        new_img = Image(bio)
        new_img.width = img.width
        new_img.height = img.height
        new_img.anchor = copy.deepcopy(img.anchor)

        dst_ws.add_image(new_img)


class ProtocolPdfRequest(BaseModel):
    data_json: Dict[str, Any]  # dokładnie ten sam JSON ProEl


def _ms_to_mmss(ms: Optional[int]) -> str:
    if ms is None:
        return ""
    try:
        ms_i = int(ms)
    except Exception:
        return ""
    if ms_i < 0:
        ms_i = 0
    mm = ms_i // 60000
    ss = (ms_i % 60000) // 1000
    return f"{mm:02d}:{ss:02d}"


def _event_minute_from_ms(ms: int, period_end_ms: int = 0) -> int:
    """
    Numeracja minut: 0:00 => 1, 53:12 => 54 (floor + 1).

    `period_end_ms` to koniec okresu, w ktorym lezy zdarzenie - konca pierwszej
    polowy albo konca meczu. Na tej jednej wartosci zegar STAJE, wiec akcja
    nalezy jeszcze do ostatniej minuty okresu: gol z 60:00 przy polowach 2 x 30
    to 60 minuta, a nie 61, bo 61 minuty w tym meczu nie bylo. Analogicznie przy
    krotszych polowach (2 x 20 -> sufit 40, 2 x 15 -> sufit 30).

    Zdarzenie z 30:00 na POCZATKU drugiej polowy zostaje 31 minuta - sufit
    liczy sie dla okresu zdarzenia, a nie dla kazdej pelnej minuty.
    """
    try:
        ms_i = int(ms)
    except Exception:
        ms_i = 0
    if ms_i < 0:
        ms_i = 0

    minute = (ms_i // 60000) + 1

    try:
        end_ms = int(period_end_ms)
    except Exception:
        end_ms = 0
    if end_ms > 0:
        cap = end_ms // 60000
        if cap > 0 and minute > cap:
            return cap

    return minute


def _cap_minute_text(value: Any, max_minute: int) -> str:
    """
    Minuta zapisana przez aplikacje, przycieta do ostatniej minuty meczu.

    Rubryka upomnienia dostaje gotowy tekst z telefonu, wiec zapisy sprzed
    poprawki sufitu (patrz `_event_minute_from_ms`) niosa jeszcze "61" przy
    meczu 2 x 30. Obnizamy WYLACZNIE wartosci niemozliwe - minuta wieksza niz
    ostatnia minuta meczu jest bledem z definicji, a nie decyzja sedziego.
    Sufiks ("61'") zostaje nietkniety.
    """
    text = str(value or "").strip()
    if not text or max_minute <= 0:
        return text
    m = re.match(r"^(\d{1,3})(.*)$", text)
    if not m:
        return text
    if int(m.group(1)) <= max_minute:
        return text
    return f"{max_minute}{m.group(2)}"


def _safe_int(v: Any, default: int = 0) -> int:
    try:
        return int(v)
    except Exception:
        return default


def _get_match_core(data_json: Dict[str, Any]) -> Dict[str, Any]:
    mc = data_json.get("matchConfig") or {}
    officials = ((mc.get("extras") or {}).get("officials") or {})

    def official_name(key: str) -> str:
        flat = str(mc.get(key) or "").strip()
        if flat:
            return flat
        person = officials.get(key) or {}
        if isinstance(person, dict):
            return str(person.get("fullName") or person.get("name") or "").strip()
        return str(person or "").strip()

    return {
        "matchNumber": (mc.get("matchNumber") or "").strip(),
        "hostName": (mc.get("hostTeamName") or "").strip(),
        "guestName": (mc.get("guestTeamName") or "").strip(),
        "halfTimeMin": _safe_int(mc.get("halfTime") or 30, 30),
        "scoreHost": _safe_int(data_json.get("scoreHost"), 0),
        "scoreGuest": _safe_int(data_json.get("scoreGuest"), 0),
        "halfScoreHost": _safe_int((data_json.get("halfScore") or {}).get("host"), 0),
        "halfScoreGuest": _safe_int((data_json.get("halfScore") or {}).get("guest"), 0),
        "hostPlayers": list(mc.get("hostPlayers") or []),
        "guestPlayers": list(mc.get("guestPlayers") or []),
        "venueAddress": (mc.get("venueAddress") or "").strip(),
        # `Hala_miasto` z ZPRP - miejscowość do nagłówka strony uwag.
        "venueCity": (mc.get("venueCity") or "").strip(),
        "referee1": official_name("referee1"),
        "referee2": official_name("referee2"),
        "delegate": official_name("delegate"),
        "delegate2": official_name("delegate2"),
        "timekeeper": official_name("timekeeper"),
        "secretary": official_name("secretary"),
        "hostPlayerCards": list(mc.get("hostPlayerCards") or []),
        "guestPlayerCards": list(mc.get("guestPlayerCards") or []),
        "hostCompanions": list(mc.get("hostCompanions") or []),
        "guestCompanions": list(mc.get("guestCompanions") or []),

    }


def _protocol_template_name(core: Dict[str, Any]) -> str:
    return (
        "protocol_template_2.xlsx"
        if str(core.get("delegate2") or "").strip()
        else "protocol_template.xlsx"
    )


def _configure_protocol_page(ws_raw, *, has_second_delegate: bool) -> None:
    if not has_second_delegate:
        return
    # Wariant z drugim delegatem ma o jeden wiersz więcej niż standardowy,
    # dlatego schodzimy o dwa punkty skali. Kompaktowe szablony 67/68-wierszowe
    # zachowują dokładnie wysokość dawnych 71/72-wierszowych odpowiedników.
    ws_raw.page_setup.paperSize = 9  # A4
    ws_raw.page_setup.orientation = "portrait"
    ws_raw.page_setup.scale = 88


def _place_timeouts(ws, *, team_timeouts: Dict[str, Any], half_ms: int, is_host: bool) -> None:
    """
    Wypełnia czasy zgodnie z Twoimi regułami, ale uproszczone do logiki:
    - w 1. połowie: pierwszy timeout do (row10), drugi do (row11)
    - w 2. połowie: pierwszy timeout do (row10), drugi do (row11)
    Zgadza się z opisanymi przypadkami (max 2 czasy na połowę).
    """
    t1 = team_timeouts.get("first")
    t2 = team_timeouts.get("second")
    t3 = team_timeouts.get("third")
    times = [t for t in [t1, t2, t3] if t is not None]

    # sort rosnąco po czasie (ms)
    def _as_int(x):
        try:
            return int(x)
        except Exception:
            return 10**18

    times.sort(key=_as_int)

    half1 = [t for t in times if _as_int(t) < half_ms]
    half2 = [t for t in times if _as_int(t) >= half_ms]

    # host: half1 -> AL10/AL11, half2 -> AW10/AW11
    # guest: half1 -> AU10/AU11, half2 -> BF10/BF11
    if is_host:
        h1_cells = ["AL10", "AL11"]
        h2_cells = ["AW10", "AW11"]
    else:
        h1_cells = ["AU10", "AU11"]
        h2_cells = ["BF10", "BF11"]

    # 1. połowa
    if len(half1) == 0:
        # Nie wzięto żadnego czasu w 1. połowie - wpisujemy "---" w AL10 i AL11
        ws[h1_cells[0]].value = "---"
        ws[h1_cells[1]].value = "---"
    elif len(half1) == 1:
        # Wzięto tylko 1 czas - wpisujemy w AL10 oraz AL11
        ws[h1_cells[0]].value = _ms_to_mmss(half1[0])
        ws[h1_cells[1]].value = "---"
    else:
        # Wzięto dwa czasy - wpisujemy oba
        ws[h1_cells[0]].value = _ms_to_mmss(half1[0])
        ws[h1_cells[1]].value = _ms_to_mmss(half1[1])

    # 2. połowa
    if len(half2) == 0:
        # Nie wzięto żadnego czasu w 2. połowie - wpisujemy "---" w AW10 i AW11
        ws[h2_cells[0]].value = "---"
        ws[h2_cells[1]].value = "---"
    elif len(half2) == 1:
        # Wzięto tylko 1 czas w 2. połowie - wpisujemy w AW10 oraz AW11
        ws[h2_cells[0]].value = _ms_to_mmss(half2[0])
        ws[h2_cells[1]].value = "---"
    else:
        # Wzięto dwa czasy w 2. połowie - wpisujemy oba
        ws[h2_cells[0]].value = _ms_to_mmss(half2[0])
        ws[h2_cells[1]].value = _ms_to_mmss(half2[1])


def _player_stats_map(data_json: Dict[str, Any], team: str) -> Dict[int, Dict[str, Any]]:
    key = "hostPlayerStats" if team == "host" else "guestPlayerStats"
    arr = data_json.get(key) or []
    out: Dict[int, Dict[str, Any]] = {}
    for ps in arr:
        if not isinstance(ps, dict):
            continue
        n = ps.get("number")
        if n is None:
            continue
        try:
            out[int(n)] = ps
        except Exception:
            continue
    return out

# ============================================================================
# Ptaszki badań lekarskich w protokole
# ============================================================================
#
# Szablon protocol_template.xlsx dostał JEDNĄ nową, wąską kolumnę PRZED kolumną
# A — wyłącznie na ptaszki. Cała dotychczasowa zawartość arkusza przesunęła się
# o kolumnę w prawo.
#
# Zamiast przepisywać ~170 literalnych adresów w tym pliku, zakładamy na arkusz
# nakładkę: ws["A11"] trafia do fizycznego "B11". Wycofanie zmiany to
# ustawienie PROTOCOL_COL_SHIFT na 0 i przywrócenie
# protocol_template_BACKUP_preExamCol.xlsx.

PROTOCOL_COL_SHIFT = 1

_A1_RE = re.compile(r"^(\$?)([A-Za-z]{1,3})(\$?)(\d+)$")


def _col_to_idx(letters: str) -> int:
    n = 0
    for ch in letters.upper():
        n = n * 26 + (ord(ch) - 64)
    return n


def _idx_to_col(idx: int) -> str:
    out = ""
    while idx > 0:
        idx, rem = divmod(idx - 1, 26)
        out = chr(65 + rem) + out
    return out


def shift_ref(ref: str, shift: int = PROTOCOL_COL_SHIFT) -> str:
    """"A11" -> "B11", "AL15:AV15" -> "AM15:AW15". Obsługuje też "$A$1"."""
    if not shift:
        return ref
    parts = str(ref).split(":")
    out: List[str] = []
    for part in parts:
        m = _A1_RE.match(part.strip())
        if not m:
            return ref  # nieznany kształt — lepiej nie ruszać
        d1, col, d2, row = m.groups()
        out.append("%s%s%s%s" % (d1, _idx_to_col(_col_to_idx(col) + shift), d2, row))
    return ":".join(out)


class ShiftedWS:
    """
    Przezroczysta nakładka na arkusz: adresy w kodzie zostają takie, jak przed
    dołożeniem kolumny ptaszków, a trafiają o kolumnę dalej.

    Do `wb.copy_worksheet`, `_copy_images_safe` i wstawiania samych ptaszków
    trzeba brać `.raw` — one operują na fizycznych współrzędnych.
    """

    __slots__ = ("_ws", "_shift")

    def __init__(self, ws, shift: int = PROTOCOL_COL_SHIFT):
        self._ws = ws
        self._shift = shift

    @property
    def raw(self):
        return self._ws

    def __getitem__(self, ref):
        return self._ws[shift_ref(ref, self._shift)]

    def __setitem__(self, ref, value):
        self._ws[shift_ref(ref, self._shift)] = value

    def merge_cells(self, range_string=None, **kwargs):
        if range_string is not None:
            return self._ws.merge_cells(shift_ref(range_string, self._shift), **kwargs)
        return self._ws.merge_cells(**kwargs)

    def add_image(self, img, anchor=None):
        if isinstance(anchor, str):
            anchor = shift_ref(anchor, self._shift)
        return self._ws.add_image(img, anchor)

    def __getattr__(self, name):
        return getattr(self._ws, name)


# Whitelista dozwolonych wartości pola `exam`. Zostaje jako mapa (a nie zbiór),
# bo po tych kluczach chodzi `_player_exam_map_from_cards` i testy; wartości to
# barwa wiodąca statusu, ta sama co `EXAM_COLORS` po stronie aplikacji.
EXAM_MARK_RGB = {
    "zprp": (46, 158, 91),
    "wzpr": (47, 158, 126),
    "manual": (28, 52, 122),
}

# Paleta pieczątki — port z `components/matchDetails/ExamBadge.tsx`, żeby ten
# sam status wyglądał tak samo w składzie i na wydruku. Zieleń jest o stopień
# jaśniejsza niż `EXAM_MARK_RGB`: tamta jest do obwódek, ta do wypełnienia.
_EXAM_RAMP = {
    "zprp": ("#5FE3C2", "#49D3B0", "#22A06B"),
    "wzpr": ("#5FE3C2", "#49D3B0", "#22A06B"),
    "manual": ("#5B84D8", "#3E63BE", "#24408A"),
}
_EXAM_RAMP_STOPS = (0.0, 0.46, 1.0)
_EXAM_CHECK = (247, 255, 251)
_EXAM_PLATE_BG = (15, 11, 9, 235)
_EXAM_PLATE_RIM = (95, 227, 194, 107)
_EXAM_WZPR_TEXT = (141, 240, 212)

# Podpis pod ptaszkiem WZPR. Pieczątka jest teraz tak samo wąska jak zwykły
# ptaszek (3,7 mm zamiast 5,3 mm), więc napis schodzi do ~1,0 mm wysokości liter
# (≈2,9 pt). Czytelne, bo PNG jedzie w wysokiej rozdzielczości, ale to granica.
# Gdyby na papierze okazało się za drobne, jedyna zmiana to podmiana tej stałej
# na "W" — wtedy o wysokości znowu decyduje stopka, a nie szerokość.
EXAM_WZPR_CAPTION = "WZPR"

_EXAM_MARK_CACHE: Dict[str, bytes] = {}

# Rozmiar znaczka wynika z twardego ograniczenia szablonu, nie z gustu: kolumna
# ptaszków ma 20 px, bo dokładnie tyle miejsca oddaje jej dawny LEWY MARGINES
# (0,19685" przy skali 90 %). Szerzej = tabela nie mieści się na A4 i prawy skraj
# protokołu wyjeżdża na osobną stronę. Wiersz zawodnika ma 13,2 pt ≈ 17,6 px.
EXAM_MARK_W = 20
EXAM_MARK_H = 16
# Rysujemy _EXAM_SS razy większe i — w odróżnieniu od poprzedniej wersji — NIE
# skalujemy w dół. PNG zostaje w pełnej rozdzielczości, a do 20×16 px sprowadza
# go dopiero rozmiar wyświetlania w arkuszu. Wcześniejszy `resize` zapisywał
# bitmapę 20×15 px, czyli ~96 DPI — na wydruku znaczek był z tego powodu
# rozmyty niezależnie od tego, jak starannie go narysowaliśmy.
_EXAM_SS = 8
# Znaczek zajmuje całą szerokość kolumny; w pionie 1 px zapasu, żeby nie kleił
# się do linii wiersza (16 + 1 mieści się w 17,6 px wiersza).
_EXAM_MARK_OFFSET_X_PX = 0
_EXAM_MARK_OFFSET_Y_PX = 1


def _hex_rgb(value: str) -> Tuple[int, int, int]:
    v = value.lstrip("#")
    return (int(v[0:2], 16), int(v[2:4], 16), int(v[4:6], 16))


def _ramp_color(ramp: Tuple[str, ...], stops: Tuple[float, ...], t: float):
    """Kolor z trójstopniowej rampy w punkcie t∈[0,1] (interpolacja liniowa)."""
    t = 0.0 if t < 0 else (1.0 if t > 1 else t)
    cols = [_hex_rgb(c) for c in ramp]
    for i in range(len(stops) - 1):
        lo, hi = stops[i], stops[i + 1]
        if t <= hi or i == len(stops) - 2:
            k = 0.0 if hi <= lo else (t - lo) / (hi - lo)
            k = 0.0 if k < 0 else (1.0 if k > 1 else k)
            a, b = cols[i], cols[i + 1]
            return tuple(int(round(a[j] + (b[j] - a[j]) * k)) for j in range(3))
    return cols[-1]


def _exam_gradient(size, ramp, stops, start=(0.18, 0.0), end=(0.82, 1.0)):
    """Gradient liniowy w zadanym kierunku. Liczony raz na rodzaj i cache'owany."""
    w, h = size
    sx, sy = start
    ex, ey = end
    dx, dy = ex - sx, ey - sy
    denom = (dx * dx + dy * dy) or 1.0
    lut = [_ramp_color(ramp, stops, i / 255.0) + (255,) for i in range(256)]
    px = []
    for y in range(h):
        vy = ((y + 0.5) / h - sy) * dy
        for x in range(w):
            t = (((x + 0.5) / w - sx) * dx + vy) / denom
            idx = int(t * 255)
            px.append(lut[0 if idx < 0 else (255 if idx > 255 else idx)])
    img = PILImage.new("RGBA", (w, h))
    img.putdata(px)
    return img


def _exam_gloss(size):
    """Rozbłysk u góry i ciemny rant u dołu — bez tego kwadrat jest płaski."""
    w, h = size
    px = []
    for y in range(h):
        for x in range(w):
            t = (((x + 0.5) / w) + ((y + 0.5) / h)) / 2.0
            if t <= 0.46:
                px.append((255, 255, 255, int(round(76 * (1 - t / 0.46)))))
            else:
                px.append((11, 60, 40, int(round(51 * (t - 0.46) / 0.54))))
    img = PILImage.new("RGBA", (w, h))
    img.putdata(px)
    return img


def _exam_rounded_mask(size, radius: int):
    from PIL import ImageDraw

    mask = PILImage.new("L", size, 0)
    ImageDraw.Draw(mask).rounded_rectangle(
        [0, 0, size[0] - 1, size[1] - 1], radius=radius, fill=255
    )
    return mask


def _exam_draw_check(draw, box, color, stroke: int) -> None:
    """
    Ptaszek dokładnie z makiety aplikacji (viewBox 52×52, „M12 27.5 L21.5 37
    L40 15.5"). Ionicons rysuje go pod innym kątem, a chodzi o to, żeby wydruk
    i skład miały ten sam znak.
    """
    x0, y0, x1, y1 = box
    w, h = x1 - x0, y1 - y0
    pts = [
        (x0 + nx * w, y0 + ny * h)
        for nx, ny in ((12 / 52, 27.5 / 52), (21.5 / 52, 37 / 52), (40 / 52, 15.5 / 52))
    ]
    draw.line(pts, fill=color, width=stroke, joint="curve")
    # PIL nie zna zaokrąglonych końców linii — dokładamy je kółkami.
    r = stroke / 2.0
    for px_, py_ in pts:
        draw.ellipse([px_ - r, py_ - r, px_ + r, py_ + r], fill=color)


def _exam_text_strip(text: str, rgb, max_w: int, max_h: int):
    """
    Napis dopasowany do prostokąta. Renderujemy w dużej skali i dopiero potem
    skalujemy — dzięki temu wynik nie zależy od tego, czy w obrazie znalazła się
    jakakolwiek czcionka TTF (fallback `load_default` to bitmapa 11 px, która
    bez tego kroku byłaby mikroskopijna względem kanwy).
    """
    from PIL import ImageDraw, ImageFont

    font = None
    for name in ("DejaVuSans-Bold.ttf", "arialbd.ttf", "DejaVuSans.ttf", "arial.ttf"):
        try:
            font = ImageFont.truetype(name, 96)
            break
        except Exception:
            continue
    if font is None:
        font = ImageFont.load_default()

    probe = ImageDraw.Draw(PILImage.new("RGBA", (1, 1)))
    box = probe.textbbox((0, 0), text, font=font)
    tw, th = max(1, box[2] - box[0]), max(1, box[3] - box[1])

    layer = PILImage.new("RGBA", (tw, th), (0, 0, 0, 0))
    ImageDraw.Draw(layer).text(
        (-box[0], -box[1]), text, font=font, fill=tuple(rgb) + (255,)
    )
    k = min(max_w / float(tw), max_h / float(th))
    return layer.resize((max(1, int(tw * k)), max(1, int(th * k))), PILImage.LANCZOS)


def _exam_mark_png(kind: str) -> bytes:
    """
    PNG ze znaczkiem badań — pieczątka w stylu `ExamBadge` z aplikacji.
    Deterministyczny i cache'owany (trzy obrazy na cały proces).

      • zprp / manual → squircle z trójstopniowym gradientem i białym ptaszkiem,
      • wzpr          → ta sama zielona głowa z ptaszkiem, a pod nią ciemna
                        stopka z podpisem: status ma być rozpoznawalny bez
                        porównywania odcieni zieleni z sąsiednim wierszem.
    """
    kind = str(kind or "").strip().lower()
    if kind not in EXAM_MARK_RGB:
        return b""
    cached = _EXAM_MARK_CACHE.get(kind)
    if cached is not None:
        return cached
    if PILImage is None:
        return b""

    try:
        from PIL import ImageDraw
    except Exception:
        return b""

    ss = _EXAM_SS
    W, H = EXAM_MARK_W * ss, EXAM_MARK_H * ss
    img = PILImage.new("RGBA", (W, H), (0, 0, 0, 0))
    ramp = _EXAM_RAMP[kind]

    # WSPÓLNA szerokość wszystkich trzech pieczątek i wspólna oś.
    #
    # Zwykły ptaszek zawsze był kwadratem o boku `H - 2*ss` wyśrodkowanym
    # w kolumnie, a pieczątka WZPR rozlewała się na całą jej szerokość. W
    # kolumnie, w której wiersze stoją jeden pod drugim, ta różnica czytała się
    # jako krzywo wklejone naklejki - a to nie jest różnica statusu, tylko
    # skutek tego, że napis „WZPR" potrzebował miejsca. Teraz miejsce dostaje
    # kosztem własnego napisu, nie kosztem równej kolumny.
    plate_w = H - 2 * ss
    plate_x = int((W - plate_w) / 2)

    if kind == "wzpr":
        # ── pieczątka dwuczęściowa: głowa + stopka z podpisem ──
        radius = int(0.26 * plate_w)
        head_h = int(0.60 * H)

        plate = PILImage.new("RGBA", (plate_w, H), _EXAM_PLATE_BG)
        head = _exam_gradient((plate_w, head_h), ramp, _EXAM_RAMP_STOPS)
        head.alpha_composite(_exam_gloss((plate_w, head_h)))
        plate.paste(head, (0, 0), head)

        mask = _exam_rounded_mask((plate_w, H), radius)
        img.paste(plate, (plate_x, 0), mask)

        d = ImageDraw.Draw(img)
        side = int(0.42 * plate_w)
        cx, cy = plate_x + plate_w / 2.0, head_h / 2.0
        _exam_draw_check(
            d,
            (cx - side / 2.0, cy - side / 2.0, cx + side / 2.0, cy + side / 2.0),
            _EXAM_CHECK,
            max(1, int(0.085 * plate_w)),
        )

        # Napis dostaje CAŁĄ szerokość stopki i wyższe pole niż wcześniej -
        # inaczej zwężenie pieczątki zjadłoby go dwa razy: raz szerokością,
        # raz proporcją.
        caption = _exam_text_strip(
            EXAM_WZPR_CAPTION,
            _EXAM_WZPR_TEXT,
            int(plate_w * 0.94),
            int((H - head_h) * 0.72),
        )
        img.alpha_composite(
            caption,
            (
                plate_x + int((plate_w - caption.width) / 2),
                int(head_h + ((H - head_h) - caption.height) / 2),
            ),
        )

        d.rounded_rectangle(
            [plate_x, 0, plate_x + plate_w - 1, H - 1],
            radius=radius,
            outline=_EXAM_PLATE_RIM,
            width=max(1, int(0.35 * ss)),
        )
    else:
        # ── squircle z pełnym wypełnieniem ──
        side = plate_w
        radius = int(0.36 * side)
        badge = _exam_gradient((side, side), ramp, _EXAM_RAMP_STOPS)
        badge.alpha_composite(_exam_gloss((side, side)))

        d = ImageDraw.Draw(badge)
        inner = 0.60 * side
        off = (side - inner) / 2.0
        _exam_draw_check(
            d,
            (off, off, off + inner, off + inner),
            _EXAM_CHECK,
            max(1, int(0.105 * side)),
        )

        img.paste(
            badge,
            (plate_x, int((H - side) / 2)),
            _exam_rounded_mask((side, side), radius),
        )

    bio = BytesIO()
    img.save(bio, format="PNG")
    data = bio.getvalue()
    _EXAM_MARK_CACHE[kind] = data
    return data


def _add_exam_mark(ws_raw, *, row: int, kind: str) -> bool:
    """
    Wstawia ptaszek w NOWEJ kolumnie A (fizycznej), czyli tej dołożonej przed
    dawną kolumną numeru. Dlatego bierze arkusz surowy, nie przesunięty.
    """
    data = _exam_mark_png(kind)
    if not data:
        return False
    try:
        from openpyxl.drawing.spreadsheet_drawing import (
            AnchorMarker,
            OneCellAnchor,
        )
        from openpyxl.drawing.xdr import XDRPositiveSize2D
        from openpyxl.utils.units import pixels_to_EMU

        # Każdy obrazek MUSI mieć własny BytesIO — openpyxl trzyma referencję do
        # strumienia i współdzielenie jednego bufora psuje zapis pliku.
        img = Image(BytesIO(data))
        img.width = EXAM_MARK_W
        img.height = EXAM_MARK_H
        # Kotwica budowana ręcznie, a nie przez add_image(img, "A11"): tamta
        # postać zostawia zwykły string i nie da się ustawić przesunięcia, więc
        # ptaszek kleiłby się do lewej krawędzi komórki.
        img.anchor = OneCellAnchor(
            _from=AnchorMarker(
                col=0,  # FIZYCZNA kolumna A = kolumna ptaszków
                colOff=pixels_to_EMU(_EXAM_MARK_OFFSET_X_PX),
                row=row - 1,
                rowOff=pixels_to_EMU(_EXAM_MARK_OFFSET_Y_PX),
            ),
            ext=XDRPositiveSize2D(
                pixels_to_EMU(EXAM_MARK_W), pixels_to_EMU(EXAM_MARK_H)
            ),
        )
        ws_raw.add_image(img)
        return True
    except Exception:
        logger.warning("Nie udało się wstawić ptaszka badań (wiersz %s)", row, exc_info=True)
        return False


# ── Skreślenie wiersza zawodnika bez ważnych badań ──────────────────────────
#
# Zawodnik bez ważnych badań nie gra, ale ZOSTAJE na protokole: numer i nazwisko
# muszą być widoczne, bo był zgłoszony do meczu. Skreślamy cały jego wiersz -
# fizycznie od kolumny B (numer) po AL, czyli wszystko poza wąską kolumną
# ptaszków, która i tak zostaje pusta.
#
# Linia jedzie jako obrazek rozciągnięty kotwicą DWUKOMÓRKOWĄ, a nie jako
# `Font(strike=True)` na kolejnych komórkach. Powód jest prosty: przekreślenie
# czcionki tnie wyłącznie tam, gdzie stoi tekst, a wiersz jest w większości
# wypełniony myślnikami i pustkami - wyszłaby z tego linia przerywana w
# nieregularnych odstępach, czytana raczej jako usterka wydruku niż skreślenie.
#
# Kotwica dwukomórkowa daje krawędzie DOKŁADNIE na granicach kolumn, bez
# przeliczania szerokości na piksele (te zależą od czcionki i skali wydruku).

#: Fizyczne kolumny (0-based): B = 1, koniec = początek AM, czyli prawa krawędź AL.
#: Kotwica dwukomórkowa kończy się NA POCZĄTKU kolumny `to`, więc żeby kreska
#: objęła AL (37), `to` musi wskazywać kolejną kolumnę.
_STRIKE_COL_FROM = 1
_STRIKE_COL_TO = 38
#: Grubość kreski i domyślna wysokość wiersza zawodnika (pt) z szablonu.
#: Wyraźnie CIEŃSZA niż linie tabeli: ciągła kreska 0,8 pt czytała się jak druga
#: krawędź wiersza i wzrok gubił, gdzie kończy się jeden zawodnik, a zaczyna
#: następny. Do tego kreska jest PRZERYWANA - pełna linia przez całą szerokość
#: tabeli wygląda jak element formularza, przerywana od razu czyta się jako
#: skreślenie zrobione ręką.
_STRIKE_THICKNESS_PT = 0.5
#: Gdzie w wierszu leży kreska (0 = góra, 1 = dół). Nie 0,5: przy dokładnym
#: środku geometrycznym kreska siedziała pod tekstem zamiast przez niego.
_STRIKE_CENTER_RATIO = 0.42
#: Wzór kreskowania w pikselach źródła: ile widać, ile przerwy. Źródło jest
#: szerokie z rozmysłem - obrazek i tak jest rozciągany na całą szerokość
#: tabeli, więc przy krótkim źródle kreski rozjechałyby się w grube pasy.
_STRIKE_DASH_ON = 6
_STRIKE_DASH_OFF = 5
_STRIKE_SRC_WIDTH = 660
_STRIKE_DEFAULT_ROW_PT = 13.2
_EMU_PER_PT = 12700

_STRIKE_PNG_CACHE: Dict[str, bytes] = {}


def _strike_png() -> bytes:
    """Jednolity prostokąt w kolorze długopisu. Rozciąga go dopiero kotwica."""
    cached = _STRIKE_PNG_CACHE.get("line")
    if cached is not None:
        return cached
    # Ten sam warunek co przy ptaszkach: bez Pillow po prostu nie skreślamy,
    # zamiast wywracać generowanie całego protokołu.
    if PILImage is None:
        return b""
    # Jeden piksel wysokości, nie cztery: obrazek jest rozciągany do wysokości
    # kotwicy (ułamek punktu), a wyższe źródło przy zmniejszaniu rozlewa się
    # w renderze na dwa piksele - i cała oszczędność na grubości przepada.
    img = PILImage.new("RGBA", (_STRIKE_SRC_WIDTH, 1), (0, 0, 0, 0))
    px = img.load()
    period = _STRIKE_DASH_ON + _STRIKE_DASH_OFF
    for x in range(_STRIKE_SRC_WIDTH):
        if x % period < _STRIKE_DASH_ON:
            px[x, 0] = (40, 40, 40, 255)
    buf = BytesIO()
    img.save(buf, format="PNG")
    data = buf.getvalue()
    _STRIKE_PNG_CACHE["line"] = data
    return data


def _add_strike_line(ws_raw, *, row: int) -> bool:
    """Pozioma kreska przez środek komórek wiersza `row` (arkusz SUROWY)."""
    data = _strike_png()
    if not data:
        return False
    try:
        from openpyxl.drawing.spreadsheet_drawing import (
            AnchorMarker,
            TwoCellAnchor,
        )

        height_pt = float(
            getattr(ws_raw.row_dimensions[row], "height", None) or _STRIKE_DEFAULT_ROW_PT
        )
        mid = height_pt * _STRIKE_CENTER_RATIO
        half = _STRIKE_THICKNESS_PT / 2.0
        top_emu = int(max(0.0, mid - half) * _EMU_PER_PT)
        bottom_emu = int(min(height_pt, mid + half) * _EMU_PER_PT)

        # Każdy obrazek MUSI mieć własny BytesIO - openpyxl trzyma referencję
        # do strumienia i współdzielenie jednego bufora psuje zapis pliku.
        img = Image(BytesIO(data))
        img.anchor = TwoCellAnchor(
            editAs="oneCell",
            _from=AnchorMarker(
                col=_STRIKE_COL_FROM, colOff=0, row=row - 1, rowOff=top_emu
            ),
            to=AnchorMarker(
                col=_STRIKE_COL_TO, colOff=0, row=row - 1, rowOff=bottom_emu
            ),
        )
        ws_raw.add_image(img)
        return True
    except Exception:
        logger.warning(
            "Nie udało się skreślić wiersza zawodnika (wiersz %s)", row, exc_info=True
        )
        return False


def _struck_numbers_from_cards(cards: List[Any]) -> set:
    """
    Numery zawodników WYKREŚLONYCH przez sędziego (`struck: true` na karcie).

    Wykreślony nie bierze udziału w meczu, więc jego wiersz jest skreślony
    dokładnie tak jak przy braku ważnych badań - choćby badania miał ważne.
    Badania zostają w zapisie nietknięte (sędzia może wykreślenie cofnąć),
    tylko wydruk ich nie pokazuje. Starsze wersje aplikacji pola nie wysyłają -
    zbiór jest wtedy pusty i nic się nie zmienia.
    """
    out = set()
    for c in cards or []:
        if not isinstance(c, dict) or not c.get("struck"):
            continue
        try:
            num = int(c.get("number"))
        except Exception:
            continue
        if num > 0:
            out.add(num)
    return out


def _player_exam_map_from_cards(
    cards: List[Any], requirement: str = "any"
) -> Dict[int, str]:
    """
    number -> "zprp" | "wzpr" | "manual".

    Starsze wersje aplikacji nie wysyłają pola `exam` — wtedy mapa jest pusta,
    kolumna ptaszków zostaje czysta i wydruk wygląda dokładnie jak dotąd.

    `requirement` to próg rozgrywki. W Superlidze, Lidze Centralnej, I lidze,
    Pucharze Polski i Superpucharze badania WZPR nie uprawniają do gry, więc
    NIE dostają ptaszka - dokładnie jak brak badań. Ten jeden filtr wystarcza
    na cały wydruk: karta bywa z overlaya, z bloba i ze starej aplikacji, ale
    kolumna ptaszków powstaje wyłącznie tutaj.
    """
    out: Dict[int, str] = {}
    for c in cards or []:
        if not isinstance(c, dict):
            continue
        n = c.get("number")
        if n is None:
            continue
        try:
            num = int(n)
        except Exception:
            continue
        kind = str(c.get("exam") or "").strip().lower()
        if kind in EXAM_MARK_RGB and exam_mark_meets(kind, requirement):
            out[num] = kind
    return out


def _player_fullname_map_from_cards(cards: List[Any]) -> Dict[int, str]:
    out: Dict[int, str] = {}
    for c in cards or []:
        if not isinstance(c, dict):
            continue
        n = c.get("number")
        if n is None:
            continue
        try:
            num = int(n)
        except Exception:
            continue
        name = (c.get("fullName") or "").strip()
        if name:
            out[num] = name
    return out


def _player_fullname_map_from_stats(stats_by_number: Dict[int, Dict[str, Any]]) -> Dict[int, str]:
    out: Dict[int, str] = {}
    for num, ps in (stats_by_number or {}).items():
        if not isinstance(ps, dict):
            continue
        name = (ps.get("fullName") or "").strip()
        if name:
            out[int(num)] = name
    return out


def _pick_companion_time(c: Dict[str, Any], *keys: str) -> str:
    for k in keys:
        v = c.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return ""

def _companion_events_penalties(
    data_json: Dict[str, Any],
) -> Dict[str, Dict[str, Dict[str, Any]]]:
    """
    Kary osób towarzyszących odczytane z PRZEBIEGU MECZU.

    Drugie źródło obok `matchConfig`, i bez niego wydruk bywał pusty tam, gdzie
    kary naprawdę padły: flagi ławki wpisuje do konfiguracji dopiero ostatni
    gwizdek, więc każda paczka złożona z odtworzonego zapisu (dymek po
    restarcie, „Ostatnie mecze", podgląd archiwalny) przychodziła tu z ławką bez
    ani jednej kary - mimo że komplet zdarzeń leżał obok, w `protocol`.

    Aplikacja ma już swoją poprawkę (`utils/companionsFromProtocol.ts`), ale ta
    dojeżdża dopiero z nową wersją, a protokoły składane z zapisów sprzed niej
    mają się drukować poprawnie od zaraz.

    Zwraca: team -> litera -> {"warn": "MM:00", "p2": ["MM:SS", ...], "disq": "MM:SS"}
    """
    out: Dict[str, Dict[str, Dict[str, Any]]] = {"host": {}, "guest": {}}

    for ev in data_json.get("protocol") or []:
        if not isinstance(ev, dict):
            continue
        team = ev.get("team")
        if team not in ("host", "guest"):
            continue
        player = ev.get("player")
        if not isinstance(player, str):
            continue
        letter = player.strip().upper()
        if letter not in ("A", "B", "C", "D", "E"):
            continue

        slot = out[team].setdefault(letter, {"warn": "", "p2": [], "disq": ""})
        try:
            ms = int(ev.get("time") or 0)
        except (TypeError, ValueError):
            ms = 0
        t = _ms_to_mmss(ms)

        kind = ev.get("type")
        if kind == "warning":
            # Upomnienie jest MINUTĄ - protokół nie ma dla niego rubryki na
            # sekundy. Zaokrąglenie w górę, tak samo jak `warningMinuteClock`
            # w aplikacji, żeby wydruk nie różnił się od ekranu o sekundę.
            if not slot["warn"]:
                minute = max(1, -(-ms // 60000))
                slot["warn"] = "%02d:00" % minute
        elif kind in ("penalty1", "penalty2", "penalty3"):
            if t not in slot["p2"]:
                slot["p2"].append(t)
        elif kind in ("disqualification", "disqualificationBlue"):
            # Niebieska kartka to dyskwalifikacja z raportem - w rubryce D
            # protokołu obie wyglądają tak samo.
            if not slot["disq"]:
                slot["disq"] = t

    return out


def _companion_penalty_strings(
    comp_list: List[Any],
    events: Optional[Dict[str, Any]] = None,
) -> Dict[str, Dict[str, str]]:
    """
    Zwraca mapę:
      "A".."E" -> {"warn": "U - MM:SS" | "---", "p2": "2' - MM:SS" | "---", "disq": "D - MM:SS" | "---"}
    Źródła:
      - upomnienie: warned + warnTime/warningTime/warnedTime (jeśli istnieje)
      - 2 minuty: penaltyTimes[0] (pierwsza 2')
      - dyskwalifikacja: red / redBlue + czas
      - a gdy w konfiguracji nie ma czegoś, co JEST w przebiegu meczu (`events`),
        wygrywa przebieg. Suma, nie wybór: wydruk nie ma prawa pokazać MNIEJ niż
        księga zdarzeń.
    """
    ev_all = events or {}
    out: Dict[str, Dict[str, str]] = {}
    seen = set()

    def _row(cid: str, c: Dict[str, Any]) -> Dict[str, str]:
        ev = ev_all.get(cid) or {}

        # --- warning ---
        warned = bool(c.get("warned")) if "warned" in c else bool(c.get("warn")) if "warn" in c else False
        warn_time = _pick_companion_time(c, "warnTime", "warningTime", "warnedTime", "warning")
        if ev.get("warn"):
            warned = True
            warn_time = warn_time or str(ev["warn"])
        warn_str = f"U - {warn_time}" if (warned and warn_time) else ("U - __:__" if warned else "")

        # --- 2' ---
        p_times = c.get("penaltyTimes") if isinstance(c.get("penaltyTimes"), list) else []
        p2_time = ""
        if p_times:
            first = p_times[0]
            if isinstance(first, str) and first.strip():
                p2_time = first.strip()
        # czasem możesz mieć boola "twoMinutes" bez listy — wtedy wpisz placeholder
        two_min = bool(c.get("twoMinutes")) if "twoMinutes" in c else False
        ev_p2 = ev.get("p2") or []
        if ev_p2:
            two_min = True
            p2_time = p2_time or str(ev_p2[0])
        p2_str = f"2' - {p2_time}" if p2_time else ("2' - __:__" if two_min else "")

        # --- disq (czerwona albo czerwona z niebieską) ---
        red = bool(c.get("red")) if "red" in c else bool(c.get("disq")) if "disq" in c else False
        red = red or bool(c.get("redBlue"))
        red_time = _pick_companion_time(
            c, "redTime", "redBlueTime", "disqTime", "disqualificationTime"
        )
        if ev.get("disq"):
            red = True
            red_time = red_time or str(ev["disq"])
        disq_str = f"D - {red_time}" if (red and red_time) else ("D - __:__" if red else "")

        return {"warn": warn_str, "p2": p2_str, "disq": disq_str}

    for c in comp_list or []:
        if not isinstance(c, dict):
            continue
        cid = str(c.get("id") or "").strip().upper()
        if cid not in ("A", "B", "C", "D", "E"):
            continue
        seen.add(cid)
        out[cid] = _row(cid, c)

    # Osoba ukarana, której nie ma w konfiguracji - rubryka i tak musi się
    # wypełnić. Nazwisko weźmie się skądinąd albo zostanie puste, ale kara
    # z przebiegu meczu nie ma prawa zniknąć z wydruku.
    for cid in ("A", "B", "C", "D", "E"):
        if cid in seen:
            continue
        if ev_all.get(cid):
            out[cid] = _row(cid, {})

    return out

def _companion_fullname_map(comp_list: List[Any]) -> Dict[str, str]:
    """
    Zwraca mapę: "A".."E" -> "NAZWISKO Imię"
    """
    out: Dict[str, str] = {}
    for c in comp_list or []:
        if not isinstance(c, dict):
            continue
        cid = str(c.get("id") or "").strip().upper()
        if cid not in ("A", "B", "C", "D", "E"):
            continue
        name = (c.get("fullName") or "").strip()
        if name:
            out[cid] = name
    return out

def _companion_meta_map(comp_list: List[Any]) -> Dict[str, Dict[str, str]]:
    """
    Zwraca mapę: "A".."E" -> {"function": "...", "license": "..."}
    """
    out: Dict[str, Dict[str, str]] = {}
    for c in comp_list or []:
        if not isinstance(c, dict):
            continue
        cid = str(c.get("id") or "").strip().upper()
        if cid not in ("A", "B", "C", "D", "E"):
            continue

        func = (c.get("function") or "").strip()
        lic = (c.get("license") or "").strip()

        out[cid] = {"function": func, "license": lic}
    return out


def _fill_players_block(
    ws,
    *,
    players: List[Any],
    stats_by_number: Dict[int, Dict[str, Any]],
    fullnames_by_number: Dict[int, str],
    start_row: int,
    end_row: int,
    exam_by_number: Optional[Dict[int, str]] = None,
    mark_ws=None,
    # Ostatnia minuta meczu - sufit dla rubryki upomnienia. 0 = bez przycinania.
    max_minute: int = 0,
    # Wykreśleni przez sędziego - skreślenie niezależne od badań.
    struck_numbers: Optional[set] = None,
) -> None:
    """
    Kolumny wg Twojej specyfikacji:
      - A: numer
      - Q: wejście "W" / "-"
      - S: bramki liczba / "-"
      - U: upomnienie "[minuta]'" / "-"
      - W: 2' #1 (MM:SS) / "---"
      - Z: 2' #2 / "---"
      - AC: 2' #3 / "---"
      - AF: dyskwalifikacja lub dysq z opisem / "---"
      - AI: zawsze "---"

    Dodatkowo, jeśli podano `exam_by_number` i `mark_ws` (arkusz SUROWY), w
    nowej kolumnie A ląduje ptaszek badań lekarskich. Zawodnicy bez ważnych
    badań nie dostają nic — puste miejsce jest tu informacją.
    """
    nums: List[int] = []
    for p in players or []:
        try:
            nums.append(int(p))
        except Exception:
            continue
    nums = sorted(set(nums))

    max_rows = (end_row - start_row + 1)
    nums = nums[:max_rows]

    for i in range(max_rows):
        row = start_row + i

        if i >= len(nums):
            # Wiersz bez zawodnika: jedna pozioma kreska przez całą szerokość,
            # ta sama co przy braku badań. Rząd myślników w każdej rubryce
            # czytał się jak wypełnione pola z wartością "brak" - kreska od
            # razu mówi „tu nie ma nikogo".
            if mark_ws is not None and _add_strike_line(mark_ws, row=row):
                continue
            # Bez arkusza surowego albo bez Pillow kreski nie narysujemy -
            # wtedy zostają myślniki, żeby wiersz nie został zupełnie pusty.
            ws[f"A{row}"].value = "--"
            ws[f"C{row}"].value = "-------------------------------------------"
            ws[f"Q{row}"].value = "-"
            ws[f"S{row}"].value = "-"
            ws[f"U{row}"].value = "-"
            ws[f"W{row}"].value = "---"
            ws[f"Z{row}"].value = "---"
            ws[f"AC{row}"].value = "---"
            ws[f"AF{row}"].value = "---"
            ws[f"AI{row}"].value = "---"
            continue

        # Rubryka Kd (kara dodatkowa) wypelnia sie nizej razem z reszta statystyk.

        num = nums[i]
        ps = stats_by_number.get(num) or {}

        entered = bool(ps.get("entered") or False)
        goals = _safe_int(ps.get("goals") or 0, 0)
        warning = ps.get("warning")  # w ProEl bywa "12'"
        penalty1 = (ps.get("penalty1") or "").strip()
        penalty2 = (ps.get("penalty2") or "").strip()
        penalty3 = (ps.get("penalty3") or "").strip()
        disq_time = (ps.get("disqualification") or "").strip()
        disq_desc = (ps.get("disqualificationDesc") or "").strip()
        # Kara dodatkowa (Kd): kolumna AJ szablonu, czyli "AI" przed nakladka
        # ShiftedWS. Czas jak przy karach 2-minutowych ("MM:SS"), bez wplywu
        # na drabinke I-III - patrz PlayerStats.penaltyExtra w aplikacji.
        penalty_extra = (ps.get("penaltyExtra") or "").strip()
        has_red = bool(ps.get("hasRedCard") or False)

        ws[f"A{row}"].value = num
        ws[f"C{row}"].value = (fullnames_by_number.get(num) or "")

        kind = (exam_by_number or {}).get(num)
        if num in (struck_numbers or ()) and mark_ws is not None:
            # Wykreślony: skreślenie jak przy braku badań, bez ptaszka -
            # nie zagrał, więc badania nic na tym wierszu nie znaczą.
            _add_strike_line(mark_ws, row=row)
        elif kind and mark_ws is not None:
            _add_exam_mark(mark_ws, row=row, kind=kind)
        # Brak ważnych badań NIE skreśla wiersza (decyzja Radka 13.10.2026):
        # zawodnik może stać w protokole, tylko nie bierze udziału w akcjach
        # meczu - tego pilnuje aplikacja. Na wydruku mówi o tym samo puste
        # pole ptaszka. Skreślenie zostaje dla wykreślonych i pustych wierszy.
        ws[f"Q{row}"].value = "W" if entered else "-"
        ws[f"S{row}"].value = goals if goals > 0 else "-"
        warning_text = (
            _cap_minute_text(warning, max_minute)
            if isinstance(warning, str)
            else ""
        )
        ws[f"U{row}"].value = warning_text if warning_text else "-"

        ws[f"W{row}"].value = penalty1 if penalty1 else "---"
        ws[f"Z{row}"].value = penalty2 if penalty2 else "---"
        ws[f"AC{row}"].value = penalty3 if penalty3 else "---"

        if disq_time or disq_desc:
            if disq_time and disq_desc:
                ws[f"AF{row}"].value = f"{disq_time} {disq_desc}"
            elif disq_time:
                ws[f"AF{row}"].value = disq_time
            elif disq_desc:
                ws[f"AF{row}"].value = disq_desc
        else:
            ws[f"AF{row}"].value = "---"

        ws[f"AI{row}"].value = penalty_extra if penalty_extra else "---"


#: Rzut karny NIEWYKORZYSTANY w przebiegu meczu - "K w kółku" (U+24C0).
#:
#: Znak jest jeden i nie zajmuje więcej miejsca niż zwykłe "K" plus jedna
#: trzecia szerokości, a rubryka przebiegu (dwie wąskie kolumny, ~40 px przy
#: czcionce 9 pt) mieści "17Ⓚ" z zapasem. Nawiasy "(K)" by się tam nie zmieściły.
#:
#: WARUNEK: font `app/fonts/NotoSansSymbols-Regular.ttf` musi być
#: zainstalowany w obrazie (Dockerfile kopiuje go do /usr/local/share/fonts
#: i odświeża cache). Sprawdzone w cmapach: U+24C0 nie ma ani DejaVu, ani
#: Times New Roman, ani Liberation, ani GNU FreeFont, ani Noto
#: Sans/Serif/Symbols2 - brakującego znaku LibreOffice nie pomija, tylko rysuje
#: pustą ramkę. `tests/test_protocol_penalty_mark.py` pilnuje, że font leży
#: w repozytorium i ten znak ma.
PENALTY_MISS_MARK = "\u24C0"

#: Font dokładany do obrazu wyłącznie po to, żeby `PENALTY_MISS_MARK` miał się
#: czym narysować. Ścieżka używana przez test - nie przez generator.
SYMBOL_FONT_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "fonts", "NotoSansSymbols-Regular.ttf"
)

PROTOCOL_PLAYER_ROWS = 16
HOST_PLAYER_START_ROW = 11
HOST_PLAYER_END_ROW = HOST_PLAYER_START_ROW + PROTOCOL_PLAYER_ROWS - 1
GUEST_PLAYER_START_ROW = 35
GUEST_PLAYER_END_ROW = GUEST_PLAYER_START_ROW + PROTOCOL_PLAYER_ROWS - 1

TIMELINE_START_ROW = 15
TIMELINE_END_ROW = 59
TIMELINE_SKIP_ROWS = {29, 53}

TIMELINE_ROWS = [r for r in range(TIMELINE_START_ROW, TIMELINE_END_ROW + 1) if r not in TIMELINE_SKIP_ROWS]
TIMELINE_MAX_ROWS = len(TIMELINE_ROWS)  # 43 pozycje na każdą połowę

def _filter_protocol_events_for_timeline(protocol: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Zwraca listę eventów do przebiegu meczu po uwzględnieniu cofniętych bramek.

    Reguła:
    - zwykłe bramki (`goal`) trafiają do przebiegu,
    - jeśli później pojawi się `goalRemoved` z extra.origTime wskazującym na tę bramkę,
      to ta wcześniejsza bramka jest usuwana z przebiegu,
    - `penaltyKickScored` / `penaltyKickMissed` zostają bez zmian.
    """
    if not isinstance(protocol, list):
        return []

    filtered: List[Dict[str, Any]] = []
    # Nagrobki z origTime, które nie znalazły bramki PRZED sobą (patrz niżej).
    pending: List[Tuple[str, Any, Any, Any, Any]] = []

    for ev in protocol:
        if not isinstance(ev, dict):
            continue

        ev_type = ev.get("type")

        # Najpierw normalne zdarzenia, które realnie mogą być pokazane w przebiegu
        if ev_type in ("goal", "penaltyKickScored", "penaltyKickMissed"):
            filtered.append(ev)
            continue

        # Cofnięcie bramki - usuń wcześniej dodany odpowiadający event "goal"
        if ev_type == "goalRemoved":
            team = ev.get("team")
            player = ev.get("player")
            extra_raw = ev.get("extra")

            orig_time = None
            penalty_flag = False

            if isinstance(extra_raw, str) and extra_raw.strip():
                try:
                    extra_obj = json.loads(extra_raw)
                    if isinstance(extra_obj, dict):
                        orig_time = extra_obj.get("origTime")
                        penalty_flag = bool(extra_obj.get("penalty", False))
                except Exception:
                    pass
            elif isinstance(extra_raw, dict):
                orig_time = extra_raw.get("origTime")
                penalty_flag = bool(extra_raw.get("penalty", False))

            # Cofnięcie bramki z RZUTU KARNEGO zabiera cały rzut.
            #
            # Do 12.09.2026 stało tu `if penalty_flag: continue`, czyli karnego
            # nie ruszaliśmy wcale - a wtedy sędzia cofał bramkę, licznik
            # karnych schodził do zera (aplikacja odejmuje `total` i `goals`),
            # ale w przebiegu meczu w protokole PDF dalej stał wiersz „karny -
            # trafiony" z nieaktualnym wynikiem. Protokół mówił wtedy co innego
            # niż tabela nad nim.
            #
            # Regulaminowo to jest jedno zdarzenie: cofnięta bramka z karnego
            # znaczy, że rzutu nie było (pomyłka przy stoliku). Gdyby rzut się
            # odbył, a bramka nie padła, sędzia notuje pudło - i to jest osobny
            # wpis, którego nikt tu nie rusza.
            wanted_type = "penaltyKickScored" if penalty_flag else "goal"

            # Szukamy od końca ostatniego pasującego zdarzenia
            for i in range(len(filtered) - 1, -1, -1):
                prev = filtered[i]
                if not isinstance(prev, dict):
                    continue
                if prev.get("type") != wanted_type:
                    continue
                if prev.get("team") != team:
                    continue
                # Numer bywa napisem po jednej stronie i liczbą po drugiej -
                # porównanie surowych wartości gubiło wtedy dopasowanie i
                # cofnięta bramka zostawała w przebiegu.
                if str(prev.get("player")) != str(player):
                    continue

                prev_time = prev.get("time")

                # Preferuj dopasowanie po origTime, a jeśli go nie ma - po czasie goalRemoved
                if orig_time is not None:
                    if prev_time == orig_time:
                        filtered.pop(i)
                        break
                else:
                    if prev_time == ev.get("time"):
                        filtered.pop(i)
                        break
            else:
                if orig_time is not None:
                    pending.append((wanted_type, team, player, orig_time, ev.get("time")))

    # Nagrobek przed swoją bramką: w chwili cofania zegar stał niżej niż czas
    # bramki (00:00, korekta w tył), a przebieg posortowano po czasie. origTime
    # wskazuje bramkę jednoznacznie - ta sama reguła co `pairTombstones` w aplikacji.
    for wanted_type, team, player, orig_time, own_time in pending:
        for i, prev in enumerate(filtered):
            if (prev.get("type") == wanted_type and prev.get("team") == team
                    and str(prev.get("player")) == str(player) and prev.get("time") == orig_time):
                filtered.pop(i)
                break
        else:
            # Zapis sprzed 13.12.2026: cofnięcie zegara przycięło bramkę i nagrobek do
            # tego samego czasu, a origTime został stary. Para ma wtedy ten sam czas,
            # mniejszy od origTime - ta sama reguła co `_drop_clamped` i aplikacja.
            try:
                clamped = own_time is not None and float(own_time) < float(orig_time)
            except (TypeError, ValueError):
                clamped = False
            if clamped:
                for i in range(len(filtered) - 1, -1, -1):
                    prev = filtered[i]
                    if (isinstance(prev, dict) and prev.get("type") == wanted_type and prev.get("team") == team
                            and str(prev.get("player")) == str(player) and prev.get("time") == own_time):
                        filtered.pop(i)
                        break

    return filtered


def _extract_timeline_events(data_json: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Zwraca (evs1, evs2) dla przebiegu meczu po odfiltrowaniu cofniętych bramek.
    Uwzględnia typy:
      - goal
      - penaltyKickScored
      - penaltyKickMissed
    oraz usuwa z przebiegu te `goal`, które zostały później cofnięte przez `goalRemoved`.
    """
    prot = data_json.get("protocol") or []
    filtered_protocol = _filter_protocol_events_for_timeline(prot)

    evs1: List[Dict[str, Any]] = []
    evs2: List[Dict[str, Any]] = []

    for ev in filtered_protocol:
        if not isinstance(ev, dict):
            continue

        t = ev.get("type")
        if t not in ("goal", "penaltyKickScored", "penaltyKickMissed"):
            continue

        half = ev.get("half")
        if half == 1:
            evs1.append(ev)
        elif half == 2:
            # Dogrywka (Scorekeeper mode) ma wlasne strony - `_overtime_pages`.
            if _ot_stage_of(ev, _protocol_half_ms(data_json)) > 0:
                continue
            evs2.append(ev)

    def _ev_ms(e: Dict[str, Any]) -> int:
        return _safe_int(e.get("time") or 0, 0)

    evs1.sort(key=_ev_ms)
    evs2.sort(key=_ev_ms)
    return evs1, evs2


def _advance_scores_for_events(
    evs: List[Dict[str, Any]],
    start_host: int,
    start_guest: int,
) -> Tuple[int, int]:
    """
    Przelicza score po zdarzeniach (liczymy tylko goal i penaltyKickScored).
    penaltyKickMissed nie zmienia wyniku.
    """
    h = _safe_int(start_host, 0)
    g = _safe_int(start_guest, 0)

    for ev in evs:
        if not isinstance(ev, dict):
            continue
        t = ev.get("type")
        team = ev.get("team")
        if t == "goal" or t == "penaltyKickScored":
            if team == "host":
                h += 1
            elif team == "guest":
                g += 1

    return h, g


def _force_h_align(cell, horizontal: str) -> None:
    """Wymusza poziome wyrównanie, zostawiając resztę stylu bez zmian."""
    try:
        al = cell.alignment
        if al is not None and al.horizontal == horizontal:
            return
        cell.alignment = Alignment(
            horizontal=horizontal,
            vertical=getattr(al, "vertical", None),
            wrap_text=getattr(al, "wrap_text", None),
            shrink_to_fit=getattr(al, "shrinkToFit", None),
            indent=getattr(al, "indent", 0) or 0,
        )
    except Exception:
        pass


def _fill_timeline_half_chunk(
    ws,
    *,
    evs: List[Dict[str, Any]],
    start_row: int,
    end_row: int,
    half_ms: int,
    # Koniec okresu, ktorego dotyczy ten kawalek przebiegu. Na nim zegar staje,
    # wiec to on jest sufitem numeracji minut - patrz `_event_minute_from_ms`.
    # Domyslne 0 znaczy "bez sufitu": generator podaje te wartosc przy kazdym
    # wywolaniu, ale testy stylu wypelniaja sam arkusz i minuty ich nie dotycza.
    period_end_ms: int = 0,
    start_score_host: int,
    start_score_guest: int,
    col_minute: str,
    col_host_action: str,
    col_host_score: str,
    col_guest_score: str,
    col_guest_action: str,
) -> Tuple[int, int]:
    def _ev_ms(e: Dict[str, Any]) -> int:
        return _safe_int(e.get("time") or 0, 0)

    h_score = _safe_int(start_score_host, 0)
    g_score = _safe_int(start_score_guest, 0)

    # bierzemy tylko te wiersze, które faktycznie wolno ruszać
    rows = [r for r in TIMELINE_ROWS if start_row <= r <= end_row]

    def _align_score(r: int) -> None:
        """
        Wynik ma się kleić do dwukropka: gospodarz do prawej, gość do lewej.

        W szablonie DWA wiersze przebiegu (28 i 52, czyli te na styku sekcji
        formularza) mają wyrównanie do środka zamiast do krawędzi. Przy
        jednocyfrowym wyniku nikt tego nie zauważał, ale przy dwucyfrowym
        liczby odsuwały się od dwukropka i cały wpis rozjeżdżał się w bok -
        stąd „11 : 10" szersze niż wszystko dookoła. Wyrównanie ustawiamy
        więc sami, w każdym wierszu, zamiast ufać szablonowi.
        """
        _force_h_align(ws[f"{col_host_score}{r}"], "right")
        _force_h_align(ws[f"{col_guest_score}{r}"], "left")

    def _write_blank(r: int) -> None:
        ws[f"{col_minute}{r}"].value = "--"
        ws[f"{col_host_action}{r}"].value = "--"
        ws[f"{col_host_score}{r}"].value = "--"
        ws[f"{col_guest_score}{r}"].value = "--"
        ws[f"{col_guest_action}{r}"].value = "--"
        _align_score(r)

    # 1) wypełnij eventami tyle ile się da
    i = 0
    for ev in evs:
        if i >= len(rows):
            break
        r = rows[i]

        ms = _ev_ms(ev)
        minute = _event_minute_from_ms(ms, period_end_ms)

        team = ev.get("team")
        player = ev.get("player")
        t = ev.get("type")

        _write_blank(r)  # default

        ws[f"{col_minute}{r}"].value = str(minute)

        host_action = ""
        guest_action = ""

        if player is not None:
            ptxt = str(player).strip()
            if isinstance(t, str) and t.startswith("penaltyKick"):
                ptxt = f"{ptxt}{PENALTY_MISS_MARK if t == 'penaltyKickMissed' else 'K'}"
            if team == "host":
                host_action = ptxt
            elif team == "guest":
                guest_action = ptxt

        ws[f"{col_host_action}{r}"].value = host_action if host_action else "--"
        ws[f"{col_guest_action}{r}"].value = guest_action if guest_action else "--"

        if t in ("goal", "penaltyKickScored"):
            if team == "host":
                h_score += 1
            elif team == "guest":
                g_score += 1
            ws[f"{col_host_score}{r}"].value = str(h_score)
            ws[f"{col_guest_score}{r}"].value = str(g_score)
        else:
            ws[f"{col_host_score}{r}"].value = "--"
            ws[f"{col_guest_score}{r}"].value = "--"
        _align_score(r)

        i += 1

    # 2) resztę dozwolonych wierszy wyczyść na "--"
    while i < len(rows):
        _write_blank(rows[i])
        i += 1

    return h_score, g_score


def _fill_timeline_pages(
    ws_page1,
    ws_page2,
    *,
    data_json: Dict[str, Any],
    half_ms: int,
    half_score_host: int,
    half_score_guest: int,
) -> bool:
    """
    Wypełnia przebieg na stronie 1 i (opcjonalnie) kontynuację na stronie 2.
    Zwraca True jeśli powstała strona 2 (overflow), inaczej False.
    """
    evs1, evs2 = _extract_timeline_events(data_json)

    overflow1 = len(evs1) > TIMELINE_MAX_ROWS
    overflow2 = len(evs2) > TIMELINE_MAX_ROWS
    needs_page2 = overflow1 or overflow2

    # podział na chunk'i
    evs1_p1 = evs1[:TIMELINE_MAX_ROWS]
    evs1_p2 = evs1[TIMELINE_MAX_ROWS:]
    evs2_p1 = evs2[:TIMELINE_MAX_ROWS]
    evs2_p2 = evs2[TIMELINE_MAX_ROWS:]

    # --- PAGE 1 ---
    # 1 połowa startuje od 0:0
    _fill_timeline_half_chunk(
        ws_page1,
        evs=evs1_p1,
        start_row=TIMELINE_START_ROW,
        end_row=TIMELINE_END_ROW,
        half_ms=half_ms,
        period_end_ms=half_ms,
        start_score_host=0,
        start_score_guest=0,
        col_minute="AL",
        col_host_action="AN",
        col_host_score="AP",
        col_guest_score="AS",
        col_guest_action="AU",
    )

    # 2 połowa startuje od halfScore
    _fill_timeline_half_chunk(
        ws_page1,
        evs=evs2_p1,
        start_row=TIMELINE_START_ROW,
        end_row=TIMELINE_END_ROW,
        half_ms=half_ms,
        period_end_ms=half_ms * 2,
        start_score_host=_safe_int(half_score_host, 0),
        start_score_guest=_safe_int(half_score_guest, 0),
        col_minute="AW",
        col_host_action="AY",
        col_host_score="BA",
        col_guest_score="BD",
        col_guest_action="BF",
    )

    if not needs_page2:
        return False

        # --- PAGE 2 ---
    if ws_page2 is None:
        # teoretycznie nie powinno się zdarzyć, ale bezpiecznie
        return False

    # jeśli nie ma kontynuacji danej połowy -> i tak wypełniamy "--"
    # 1 połowa (kontynuacja): start score musi być po evs1_p1
    h1_after, g1_after = _advance_scores_for_events(evs1_p1, 0, 0)
    _fill_timeline_half_chunk(
        ws_page2,
        evs=evs1_p2,
        start_row=TIMELINE_START_ROW,
        end_row=TIMELINE_END_ROW,
        half_ms=half_ms,
        period_end_ms=half_ms,
        start_score_host=h1_after,
        start_score_guest=g1_after,
        col_minute="AL",
        col_host_action="AN",
        col_host_score="AP",
        col_guest_score="AS",
        col_guest_action="AU",
    )

    # 2 połowa (kontynuacja): start score musi być po evs2_p1 (od halfScore)
    h2_start = _safe_int(half_score_host, 0)
    g2_start = _safe_int(half_score_guest, 0)
    h2_after, g2_after = _advance_scores_for_events(evs2_p1, h2_start, g2_start)

    _fill_timeline_half_chunk(
        ws_page2,
        evs=evs2_p2,
        start_row=TIMELINE_START_ROW,
        end_row=TIMELINE_END_ROW,
        half_ms=half_ms,
        period_end_ms=half_ms * 2,
        start_score_host=h2_after,
        start_score_guest=g2_after,
        col_minute="AW",
        col_host_action="AY",
        col_host_score="BA",
        col_guest_score="BD",
        col_guest_action="BF",
    )

    return True


# ─────────────────────── dogrywka (Scorekeeper mode) ───────────────────────
#
# Każdy etap dogrywki (2 × 5 min) dostaje własną kartkę - kopię strony pierwszej,
# tak jak rzuty karne. Lewy blok przebiegu to I połowa dogrywki, prawy - II,
# czyli dokładnie układ połów meczu. Etap zdarzenia liczy ta sama reguła co
# portal (`proel_live_rules._stage_of`), więc zwykłe mecze ProEla, w których
# dogrywki nie ma, drukują się bez zmian.

OT_HALF_MS = OT_STAGE_MS // 2
OT_STAGE_NAMES = {1: "I DOGRYWKA", 2: "II DOGRYWKA"}


def _protocol_half_ms(data_json: Dict[str, Any]) -> int:
    mc = data_json.get("matchConfig") or {}
    return _safe_int(mc.get("halfTime") or 30, 30) * 60 * 1000


def _overtime_events(data_json: Dict[str, Any]) -> Dict[int, Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]]:
    """{etap: (I połowa dogrywki, II połowa dogrywki)} - tylko etapy, które się odbyły.

    Granica połów dogrywki nie ma znacznika, więc zdarzenie dokładnie na niej
    (np. 65:00) zostaje przy starszej połowie - jak każda granica bez znacznika.
    """
    hms = _protocol_half_ms(data_json)
    reg = 2 * hms
    reached = max(0, min(2, _safe_int(data_json.get("otStage"), 0)))
    out: Dict[int, Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]] = {}
    for ev in _filter_protocol_events_for_timeline(data_json.get("protocol") or []):
        if not isinstance(ev, dict) or ev.get("shootout"):
            continue
        if ev.get("type") not in ("goal", "penaltyKickScored", "penaltyKickMissed"):
            continue
        stage = _ot_stage_of(ev, hms)
        if stage <= 0:
            continue
        reached = max(reached, stage)
        mid = reg + (stage - 1) * OT_STAGE_MS + OT_HALF_MS
        first, second = out.setdefault(stage, ([], []))
        (first if _safe_int(ev.get("time"), 0) <= mid else second).append(ev)
    for stage in range(1, reached + 1):
        first, second = out.setdefault(stage, ([], []))
        first.sort(key=lambda e: _safe_int(e.get("time"), 0))
        second.sort(key=lambda e: _safe_int(e.get("time"), 0))
    return dict(sorted(out.items()))


def _fill_overtime_page(
    ws,
    ws_raw,
    *,
    stage: int,
    first: List[Dict[str, Any]],
    second: List[Dict[str, Any]],
    half_ms: int,
    start_host: int,
    start_guest: int,
) -> Tuple[int, int]:
    """Kartka etapu dogrywki. Zwraca wynik po etapie (start następnego)."""
    reg = 2 * half_ms
    begin = reg + (stage - 1) * OT_STAGE_MS

    # Opisy rubryk po fizycznych adresach (scalenia AM9:BH9, AV8:BB8, AO10:AU10, AZ10:BF10).
    ws_raw["AM9"].value = "Przebieg zawodów – %s" % ("I dogrywka" if stage == 1 else "II dogrywka")
    # Rubryki są wąskie: tytuł kartki mówi już „dogrywka", więc tu same połowy.
    ws_raw["AV8"].value = "po I połowie"

    # W dogrywce nie ma czasów dla drużyny - rubryki z kopii strony 1 gasimy kreską.
    for cell in ("AL10", "AL11", "AU10", "AU11", "AW10", "AW11", "BF10", "BF11"):
        ws[cell].value = "---"

    cols_left = dict(col_minute="AL", col_host_action="AN", col_host_score="AP",
                     col_guest_score="AS", col_guest_action="AU")
    cols_right = dict(col_minute="AW", col_host_action="AY", col_host_score="BA",
                      col_guest_score="BD", col_guest_action="BF")
    h1, g1 = _fill_timeline_half_chunk(
        ws, evs=first[:TIMELINE_MAX_ROWS], start_row=TIMELINE_START_ROW, end_row=TIMELINE_END_ROW,
        half_ms=half_ms, period_end_ms=begin + OT_HALF_MS,
        start_score_host=start_host, start_score_guest=start_guest, **cols_left,
    )
    h2, g2 = _fill_timeline_half_chunk(
        ws, evs=second[:TIMELINE_MAX_ROWS], start_row=TIMELINE_START_ROW, end_row=TIMELINE_END_ROW,
        half_ms=half_ms, period_end_ms=begin + OT_STAGE_MS,
        start_score_host=h1, start_score_guest=g1, **cols_right,
    )
    # „do przerwy" tej kartki = wynik po I połowie dogrywki.
    ws["AU6"].value = str(h1)
    ws["AY6"].value = str(g1)
    return h2, g2


#: Ile protokołów wolno konwertować JEDNOCZEŚNIE.
#
# Każda konwersja to osobny proces LibreOffice po kilkaset megabajtów pamięci.
# `asyncio.to_thread` korzysta z domyślnej puli wątków, a ta dopuszcza ich
# kilkadziesiąt naraz - i nikt tego dotąd nie ograniczał, bo protokoły powstają
# zwykle pojedynczo.
#
# Kursokonferencja łamie to założenie: sto telefonów kończy ćwiczenie w
# zbliżonym czasie i każde generuje protokół. Ten sam kontener obsługuje w tym
# momencie ProEla meczu prowadzonego NAPRAWDĘ, a wyczerpanie pamięci nie kończy
# się wolniejszym PDF-em, tylko restartem serwera - czyli utratą łączności
# stolikowi w trakcie meczu.
#
# Czekanie na wolne miejsce jest asynchroniczne, więc kolejka nie kosztuje ani
# wątku, ani pamięci; rośnie wyłącznie czas oczekiwania na plik.
_PDF_CONCURRENCY = max(1, int(os.getenv("PROTOCOL_PDF_CONCURRENCY", "3")))
_pdf_semaphore: Optional[asyncio.Semaphore] = None


def _pdf_slot() -> asyncio.Semaphore:
    """Semafor zakładany leniwie - w tej pętli zdarzeń, która go użyje."""
    global _pdf_semaphore
    if _pdf_semaphore is None:
        _pdf_semaphore = asyncio.Semaphore(_PDF_CONCURRENCY)
    return _pdf_semaphore


def _convert_xlsx_to_pdf(xlsx_path: str, out_dir: str) -> str:
    """
    Konwersja przez LibreOffice:
      soffice --headless --convert-to pdf --outdir <out_dir> <xlsx_path>
    Zwraca ścieżkę do PDF.
    """
    soffice = shutil.which("soffice") or shutil.which("libreoffice")
    if not soffice:
        raise RuntimeError("Brak LibreOffice (soffice) w środowisku. Doinstaluj libreoffice w Dockerfile.")

    # LO w kontenerze często próbuje pisać do HOME — zabezpieczamy to envem
    env = os.environ.copy()
    env.setdefault("HOME", "/tmp")
    env.setdefault("XDG_CACHE_HOME", "/tmp")
    env.setdefault("XDG_CONFIG_HOME", "/tmp")

    profile_dir = os.path.join(out_dir, "lo_profile")
    os.makedirs(profile_dir, exist_ok=True)

    cmd = [
        soffice,
        "--headless",
        "--nologo",
        "--nolockcheck",
        "--nodefault",
        "--norestore",
        f"-env:UserInstallation=file://{profile_dir}",
        "--convert-to",
        "pdf",
        "--outdir",
        out_dir,
        xlsx_path,
    ]


    proc = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        timeout=90,  # ważne: żeby request nie wisiał wiecznie
    )

    if proc.returncode != 0:
        raise RuntimeError(
            f"LibreOffice convert failed (code={proc.returncode}). "
            f"stderr={proc.stderr[:500]} stdout={proc.stdout[:200]}"
        )

    base = os.path.splitext(os.path.basename(xlsx_path))[0]
    pdf_path = os.path.join(out_dir, base + ".pdf")

    if not os.path.exists(pdf_path):
        # fallback: znajdź najbardziej pasujący PDF w out_dir
        pdfs = [p for p in os.listdir(out_dir) if p.lower().endswith(".pdf")]
        if len(pdfs) == 1:
            pdf_path = os.path.join(out_dir, pdfs[0])
        else:
            # spróbuj dopasować po base
            cand = [p for p in pdfs if os.path.splitext(p)[0] == base]
            if len(cand) == 1:
                pdf_path = os.path.join(out_dir, cand[0])
            else:
                raise RuntimeError(f"Nie znaleziono wyjściowego PDF po konwersji. Pliki: {pdfs[:10]}")

    return pdf_path

def _parse_penalty_score(penalty_score: str) -> Tuple[int, int]:
    """
    "5 - 4" / "5-4" -> (5,4)
    """
    s = (penalty_score or "").strip()
    if not s:
        return (0, 0)
    m = re.search(r"(\d+)\s*-\s*(\d+)", s)
    if not m:
        return (0, 0)
    return int(m.group(1)), int(m.group(2))


def _shootout_needed(data_json: Dict[str, Any]) -> bool:
    """
    Karne tylko gdy:
      - wynik końcowy remis
      - i jest penaltyScore albo penaltyShots
    """
    try:
        sh = int(data_json.get("scoreHost") or 0)
        sg = int(data_json.get("scoreGuest") or 0)
    except Exception:
        sh, sg = 0, 0

    if sh != sg:
        return False

    ps = (data_json.get("penaltyScore") or "").strip()
    shots = data_json.get("penaltyShots") or {}
    has_shots = bool((shots.get("host") or []) or (shots.get("guest") or []))
    return bool(ps) or has_shots


def _fill_shootout_page(ws, *, data_json: Dict[str, Any]) -> None:
    """
    Strona "RZUTY KARNE" w przebiegu (kolumny AL..AU). Zaczynamy od wiersza 16,
    bo 15 zajmuje scalony nagłówek.

    Zasięg bierzemy z `TIMELINE_END_ROW`, a nie z wpisanej na sztywno liczby:
    tabela przebiegu ma własną granicę, a te pętle kończyły się przed nią - dwa
    ostatnie wiersze zostawały puste, bo strona karnych powstaje z KOPII
    arkusza i nikt ich potem nie dotykał.

    (Kopia z `wb.copy_worksheet` nie przenosi scaleń, więc w odróżnieniu od
    strony pierwszej wiersze 29 i 53 są tu zwykłymi komórkami i wypełniamy je
    razem z resztą.)
    """
    # 1) Nagłówek: merge + tekst
    ws.merge_cells("AL15:AV15")
    ws["AL15"].value = "RZUTY KARNE"
    ws["AL15"].alignment = Alignment(horizontal="center", vertical="center")
    ws["AL15"].font = Font(bold=True)

    # 2) Wyczyść/ustaw "--" w obu blokach przebiegu żeby nie było śmieci z kopiowanego arkusza
    # lewy blok (AL..AU)
    for r in range(16, TIMELINE_END_ROW + 1):
        ws[f"AL{r}"].value = "--"
        ws[f"AN{r}"].value = "--"
        ws[f"AP{r}"].value = "--"
        ws[f"AS{r}"].value = "--"
        ws[f"AU{r}"].value = "--"

    # prawy blok (AW..BF) – na stronie karnych nie używamy, więc czyścimy
    for r in range(TIMELINE_START_ROW, TIMELINE_END_ROW + 1):
        ws[f"AW{r}"].value = "--"
        ws[f"AY{r}"].value = "--"
        ws[f"BA{r}"].value = "--"
        ws[f"BD{r}"].value = "--"
        ws[f"BF{r}"].value = "--"

    # 3) Dane karnych
    #
    # Kolejność i treść wierszy liczy `app.protocol_shootout` - lustro reguły
    # z aplikacji (`getTeamForShotIndex`). Tutejsza wersja liczyła ją własnym
    # przełącznikiem `flip = not flip` odpalanym w KAŻDEJ serii z przedziału
    # 6-10 zamiast raz na pięć, więc serie 7 i 9 wychodziły w wydruku
    # odwrócone, a od serii 11 wszystko było zamienione na stałe.
    rows = _shootout_rows(
        data_json.get("penaltyShots") or {},
        str(data_json.get("penaltyStarterTeam") or "guest"),
    )

    # Wiersze 29 i 53 NIE są wierszami przebiegu - w tych miejscach formularz
    # ma szew między sekcjami (blok „osoba odpowiedzialna za drużynę"), więc to,
    # co się w nich napisze, na wydruku nie istnieje. Przebieg meczu omija je od
    # dawna (`TIMELINE_SKIP_ROWS`), a strona karnych szła prosto przez nie -
    # i czternasty rzut, czyli ten rozstrzygający przy siedmiu seriach, znikał
    # z protokołu bez śladu. Krótsze serie mieściły się przed wierszem 29
    # i dlatego problem pokazywał się tylko przy dogrywce.
    slots = _shootout_row_slots(TIMELINE_ROWS)
    if len(rows) > len(slots):
        logger.warning(
            "protokół: strona karnych nie pomieściła %s wierszy (mecz %s)",
            len(rows) - len(slots),
            (data_json.get("matchConfig") or {}).get("matchNumber"),
        )
    written = 0
    for entry, r in zip(rows, slots):
        ws[f"AL{r}"].value = entry["series"]
        ws[f"AN{r}"].value = entry["host"]
        ws[f"AU{r}"].value = entry["guest"]
        ws[f"AP{r}"].value = entry["score_host"]
        ws[f"AS{r}"].value = entry["score_guest"]
        written += 1

    # Miara kontrolna: tyle rubryk z numerem, ile oddanych rzutów. Rozjazd
    # znaczy, że wydruk zgubił rzut - i ma to zostać w logu, a nie w protokole.
    printed = sum(
        1 for e in rows[:written] if e["host"] != "--" or e["guest"] != "--"
    )
    recorded = _recorded_shot_count(data_json.get("penaltyShots") or {})
    if printed != recorded:
        logger.warning(
            "protokół: w serii karnych oddano %s rzutów, a wydrukowano %s (mecz %s)",
            recorded,
            printed,
            (data_json.get("matchConfig") or {}).get("matchNumber"),
        )

from datetime import datetime, date, timezone
from io import BytesIO
from typing import Callable

# jeśli masz pillow (zwykle jest), to da nam rozmiar obrazka do skalowania
try:
    from PIL import Image as PILImage
except Exception:
    PILImage = None


BACKEND_STATIC_PREFIX = "https://zprp-backend-production.up.railway.app"


def _full_static_url(rel_or_abs: str) -> str:
    """
    '/static/xxx.png' -> 'https://.../static/xxx.png'
    jeśli już jest absolutny URL -> zwraca bez zmian
    """
    s = (rel_or_abs or "").strip()
    if not s:
        return ""
    if s.startswith("http://") or s.startswith("https://"):
        return s
    if not s.startswith("/"):
        s = "/" + s
    return BACKEND_STATIC_PREFIX + s


def _fmt_date_ddmmyyyy(iso_ymd: str) -> str:
    """
    '2026-02-23' -> '23.02.2026'
    """
    s = (iso_ymd or "").strip()
    if not s:
        return ""
    try:
        d = datetime.strptime(s, "%Y-%m-%d").date()
        return d.strftime("%d.%m.%Y")
    except Exception:
        return ""


def _fmt_time_hhmm(hhmm: str) -> str:
    """
    '18:00' -> '18:00' (waliduje format)
    """
    s = (hhmm or "").strip()
    if not s:
        return ""
    try:
        t = datetime.strptime(s, "%H:%M").time()
        return t.strftime("%H:%M")
    except Exception:
        return ""


def _set_yes_no_x(ws, *, yes_cell: str, no_cell: str, value: Any, yes_when_true: bool = True) -> None:
    """
    Wstawia "X" do pary komórek (tak/nie albo brak/verte).
    Jeśli value truthy -> X do yes_cell (gdy yes_when_true=True), inaczej do no_cell.
    """
    v = bool(value) if value is not None else False
    ws[yes_cell].value = ""
    ws[no_cell].value = ""
    if yes_when_true:
        ws[yes_cell].value = "X" if v else ""
        ws[no_cell].value = "" if v else "X"
    else:
        # odwrotna logika (raczej niepotrzebna tutaj, ale zostawiam)
        ws[yes_cell].value = "" if v else "X"
        ws[no_cell].value = "X" if v else ""


def _mark_protocol_header(ws_raw, *, match_number: Any, player_names: List[Any]) -> HeaderMarks:
    """
    Krzyżyki i napisy kratki „ZAWODY" w nagłówku - patrz `app/protocol_category.py`.

    Adresy w znacznikach są FIZYCZNE (jak w Excelu), dlatego piszemy wprost do
    arkusza, a nie przez `ShiftedWS`. Nadpisany napis (np. LIGA CENTRALNA w
    miejscu SUPERLIGA) dostaje policzony rozmiar czcionki, a do tego
    `shrinkToFit` jak nazwiska oficjeli - gdyby DIN Pro okazał się szerszy od
    oszacowania, LibreOffice zmniejszy go jeszcze sam. Napis dwuwierszowy
    dostaje zamiast tego zawijanie (Excel nie łączy obu ustawień).
    """
    marks = header_marks(match_number, player_names)
    for ref in marks.crosses:
        cell = ws_raw[ref]
        cell.value = "X"
        alignment = copy.copy(cell.alignment)
        alignment.horizontal = "center"
        alignment.vertical = "center"
        cell.alignment = alignment
    for label in marks.labels:
        cell = ws_raw[label.cell]
        cell.value = label.text
        font = copy.copy(cell.font)
        font.sz = label.size_pt
        cell.font = font
        alignment = copy.copy(cell.alignment)
        alignment.wrapText = label.wrap
        alignment.shrinkToFit = not label.wrap
        alignment.vertical = "center"
        cell.alignment = alignment
    return marks


async def _fetch_png_bytes(url: str) -> bytes:
    """
    Pobiera obraz PNG/JPG z URL. Zwraca bytes albo b'' gdy brak/nieprawidłowy.
    """
    u = (url or "").strip()
    if not u:
        return b""
    try:
        async with AsyncClient(follow_redirects=True, timeout=15.0) as c:
            r = await c.get(u)
            if r.status_code != 200:
                return b""
            return r.content or b""
    except Exception:
        return b""


def _trim_ink_margins(data: bytes, pad_ratio: float = 0.04) -> bytes:
    """
    Obcina puste marginesy wokół podpisu.

    Podpis powstaje na płótnie o stałych proporcjach, a sędzia rzadko zapisuje
    je w całości - w pliku zostaje ramka pustego miejsca. Skalowanie takiego
    obrazka do ramki w protokole skaluje głównie tę pustkę, przez co sam podpis
    wychodzi mikroskopijny. Po obcięciu ta sama ramka mieści dwa, trzy razy
    większy podpis, bez ruszania układu arkusza.

    Rozpoznajemy dwa rodzaje plików: z przezroczystym tłem (bierzemy kanał
    alfa) i z tłem białym (bierzemy jasność). Cokolwiek pójdzie nie tak,
    oddajemy oryginał - podpis ma się wydrukować nawet wtedy, gdy nie da się
    go przyciąć.
    """
    if PILImage is None or not data:
        return data
    try:
        im = PILImage.open(BytesIO(data))
        im.load()
        alpha = None
        if im.mode in ("RGBA", "LA"):
            alpha = im.getchannel("A")
        if alpha is not None and alpha.getextrema()[0] < 250:
            mask = alpha.point(lambda v: 255 if v > 12 else 0)
        else:
            mask = im.convert("L").point(lambda v: 255 if v < 235 else 0)
        bbox = mask.getbbox()
        if not bbox:
            return data
        w, h = im.size
        pad_x = int((bbox[2] - bbox[0]) * pad_ratio) + 2
        pad_y = int((bbox[3] - bbox[1]) * pad_ratio) + 2
        box = (
            max(0, bbox[0] - pad_x),
            max(0, bbox[1] - pad_y),
            min(w, bbox[2] + pad_x),
            min(h, bbox[3] + pad_y),
        )
        # Za mały wycinek znaczy, że maska złapała szum, a nie podpis.
        if box[2] - box[0] < 8 or box[3] - box[1] < 4:
            return data
        out = BytesIO()
        im.crop(box).save(out, format="PNG")
        return out.getvalue()
    except Exception:
        return data


def _add_signature_image(
    ws,
    *,
    image_bytes: bytes,
    anchor_cell: str,
    max_width_px: int = 220,
    max_height_px: int = 90,
    x_offset_px: int = 0,
    y_offset_px: int = 0,
) -> bool:
    """
    Wstawia obraz do arkusza, zakotwiczony w anchor_cell.
    Skaluje do max_width/max_height (px).
    Opcjonalnie przesuwa obraz o x/y w pikselach (przydatne do centrowania).
    """
    if not image_bytes:
        return False

    # Jedno miejsce dla wszystkich podpisów w protokole - drużyn, medyka,
    # oficjeli i tych ze strony uwag.
    image_bytes = _trim_ink_margins(image_bytes)

    bio = BytesIO(image_bytes)
    img = Image(bio)

    # Skala (jeśli mamy PIL, weźmiemy faktyczny rozmiar)
    if PILImage is not None:
        try:
            bio2 = BytesIO(image_bytes)
            pil = PILImage.open(bio2)
            w, h = pil.size
            if w and h:
                scale = min(max_width_px / float(w), max_height_px / float(h), 1.0)
                img.width = int(w * scale)
                img.height = int(h * scale)
        except Exception:
            pass
    else:
        img.width = min(img.width or max_width_px, max_width_px)
        img.height = min(img.height or max_height_px, max_height_px)

    ws.add_image(img, anchor_cell)

    # offset (działa w nowszych openpyxl; jak nie zadziała to nic nie popsuje)
    try:
        anchor = getattr(img, "anchor", None)
        if anchor is not None and hasattr(anchor, "_from"):
            if x_offset_px:
                anchor._from.colOff = int(x_offset_px) * 9525  # px -> EMU
            if y_offset_px:
                anchor._from.rowOff = int(y_offset_px) * 9525
    except Exception:
        pass

    return True

#: Przedrostki, po których wiadomo, że segment adresu to ULICA, a nie miasto.
_STREET_PREFIXES = ("ul.", "ul ", "al.", "al ", "os.", "os ", "pl.", "pl ", "ulica ")


def _looks_like_street(segment: str) -> bool:
    """Czy ten kawałek adresu jest ulicą z numerem, a nie miejscowością."""
    s = (segment or "").strip().lower()
    if not s:
        return True
    if any(s.startswith(pref) for pref in _STREET_PREFIXES):
        return True
    return any(ch.isdigit() for ch in s)


def _extract_city_from_venue_address(venue_address: str) -> str:
    """
    Miejscowość wyciągnięta z adresu hali - DROGA AWARYJNA.

    Właściwym źródłem jest `matchConfig.venueCity`, czyli `Hala_miasto` z ZPRP
    zapamiętane przy wczytywaniu meczu (patrz `_notes_place`). Tutaj trafiają
    tylko mecze złożone ręcznie albo zapisane przez starszą wersję aplikacji.

    Dwa układy adresu, jeden obok drugiego:

      "Hala MOSiR Pszelnik, Siemianowice Śląskie"          ← miasto NA KOŃCU
      "Hala Relax Piotrków Trybunalski, Stefana Batorego 8" ← miasto w nazwie

    Pierwszy składa sama aplikacja z pól `Hala_*` (nazwa, ulica, miasto), drugi
    bierze się z tytułu linku do mapy. Rozstrzyga OSTATNI segment: ulica ma numer
    albo przedrostek („ul.", „al."), miejscowość nie ma ani jednego, ani drugiego.

    Stara reguła znała tylko drugi układ - brała wszystko przed pierwszym
    przecinkiem i z tego dwa ostatnie wyrazy - więc dla pierwszego drukowała
    w rogu protokołu „MOSiR Pszelnik", czyli nazwę hali zamiast miejscowości.
    """
    s = (venue_address or "").strip()
    if not s:
        return ""

    segments = [seg.strip() for seg in s.split(",") if seg.strip()]
    if len(segments) >= 2 and not _looks_like_street(segments[-1]):
        return segments[-1]

    left = segments[0] if segments else ""
    parts = [p for p in left.split() if p.strip()]
    if not parts:
        return ""
    if len(parts) >= 2:
        return " ".join(parts[-2:])
    return parts[-1]


def _notes_place(core: Dict[str, Any]) -> str:
    """Miejscowość do nagłówka strony uwag: „Siemianowice Śląskie, 20.08.2026".

    Kolejność jest tu całą treścią: najpierw to, co związek podał WPROST
    (`Hala_miasto`), a dopiero potem cokolwiek wyciąganego z adresu.
    """
    city = str(core.get("venueCity") or "").strip()
    if city:
        return city
    return _extract_city_from_venue_address(core.get("venueAddress") or "")


#: Układ strony uwag liczony w PUNKTACH, nie w wierszach.
#:
#: Tylko w punktach da się odpowiedzieć na pytanie, które tu decyduje o
#: wszystkim: czy blok podpisów jeszcze mieści się na tej stronie, czy schodzi
#: na następną. Wiersze mają różne wysokości (linia tekstu, nazwisko, podpis),
#: więc liczenie „ile wierszy na stronę" dawało układ zależny od długości opisu.
_NOTES_LINE_PT = 16.5          # jedna linia opisu (czcionka 12)
_NOTES_HEADER_PT = 18.0        # wiersz „Strona X/Y" + miejscowość i data
_NOTES_HEADER_GAP_PT = 10.0    # odstęp pod nagłówkiem
_NOTES_TEXT_GAP_PT = 14.0      # odstęp między końcem opisu a podpisami
_NOTES_NAME_PT = 16.0          # wiersz z nazwiskiem sędziego
_NOTES_SIGN_PT = 42.0          # wiersz z samym podpisem
_NOTES_BETWEEN_PT = 8.0        # przerwa między jednym a drugim sędzią
#: Wysokość obszaru druku A4 przy marginesach 0,6 cala: (11,69 - 1,2) * 72 pt.
#: Zaniżone o zapas - lepiej zostawić pasek pustego papieru niż wypchnąć jedną
#: linijkę na osobną stronę.
_NOTES_PAGE_BUDGET_PT = 720.0
#: Kroje strony uwag - WPISANE WPROST, nie odziedziczone z szablonu.
#:
#: Szablon stoi na Times New Roman, a w kontenerze jest tylko `fonts-dejavu-core`
#: (patrz Dockerfile) - żadnego kroju metrycznie zgodnego z Timesem. LibreOffice
#: podstawiał więc DejaVu Serif, która jest o jedną czwartą SZERSZA, i każdy
#: rachunek szerokości robiony na metryce Timesa był o tę jedną czwartą za mały.
#: Skoro i tak drukuje się DejaVu, to ją tu piszemy: wtedy zmierzone szerokości
#: znaków opisują dokładnie ten krój, który wyjdzie z drukarki.
_NOTES_BODY_FONT = "DejaVu Serif"
#: Nazwiska sędziów pod opisem - bezszeryfowo i bez pogrubienia. Szeryfowy
#: wersalik nad podpisem ciążył bardziej niż sam podpis.
_NOTES_NAME_FONT = "DejaVu Sans"
#: Szerokość kolumn arkusza uwag (jednostki Excela).
#:
#: 6,05 zamiast 5,6, bo arkusz kończył się grubo przed prawym marginesem kartki.
#: Przy 6,1 mamy dowód z gotowego PDF: arkusz sięga wtedy dokładnie prawego
#: marginesu obszaru druku, strona uwag nie ciągnie za sobą pustej kartki i nic
#: się nie pomniejsza. Schodzimy o włos poniżej tamtej krawędzi (o milimetr),
#: żeby zaokrąglenia w przeliczniku nie wypchnęły arkusza za kartkę.
_NOTES_COL_WIDTH = 6.05
_NOTES_EDGE_COL_WIDTH = 4.0
#: Ile pikseli daje jedna jednostka szerokości kolumny.
#:
#: Wartość ZMIERZONA na gotowym PDF, nie wyprowadzona ze wzoru: przy kolumnach
#: 4,0 + 12x6,1 opis został ucięty dokładnie na prawym marginesie kartki, czyli
#: arkusz miał wtedy równo 678 px obszaru druku. Stąd (678 - 14*5) / 81,2 = 7,5.
#: Wzór z dokumentacji Excela (szerokość cyfry czcionki domyślnej) dawał tu 7,0
#: i to właśnie ta różnica kosztowała ucięte wyrazy.
_NOTES_COL_PX_PER_UNIT = 7.5
#: Piksele dokładane przez arkusz na każdą komórkę (obramowanie i wcięcia).
_NOTES_COL_PX_PADDING = 5


def _excel_col_px(width_chars: float) -> float:
    """Szerokość kolumny w pikselach (96 dpi) z jednostki Excela."""
    return width_chars * _NOTES_COL_PX_PER_UNIT + _NOTES_COL_PX_PADDING


#: Szerokość całego arkusza uwag (kolumny A..N) w pikselach i punktach.
_NOTES_SHEET_PX = (
    2 * _excel_col_px(_NOTES_EDGE_COL_WIDTH) + 12 * _excel_col_px(_NOTES_COL_WIDTH)
)
_NOTES_SHEET_PT = _NOTES_SHEET_PX * 72.0 / 96.0
#: Szerokość obszaru druku A4 przy marginesach 0,6 cala: (8,27 - 1,2) * 96 px.
#: Arkusz szerszy od tego renderer pomniejsza (`fitToWidth`), przez co rozjechałby
#: się rachunek wysokości strony liczony w punktach - dlatego zostawiamy zapas.
_NOTES_PRINT_AREA_PX = 678.0
#: Czcionka opisu i zapas na wcięcia komórki scalonej oraz na wersję kroju
#: w kontenerze. Linia dłuższa niż komórka nie zawija się ani nie wystaje -
#: zostaje UCIĘTA W POŁOWIE SŁOWA, więc ten zapas jest jedyną obroną przed cichą
#: utratą tekstu.
_NOTES_FONT_PT = 12.0
#: 8% zapasu, nie 4%: obcięte słowo jest błędem, którego w wydruku nie widać bez
#: porównania z oryginałem, a kilka milimetrów marginesu nie kosztuje nic.
_NOTES_LINE_SAFETY = 0.92
#: Ile firetów (jednostek szerokości znaku) mieści się w jednej linii opisu.
#: Liczone z geometrii arkusza, a nie zgadywane w znakach: znaki mają różne
#: szerokości i przy stałej liczbie znaków linia z samych „i" kończyła się
#: w jednej trzeciej strony, a z samych „W" wyjeżdżała poza kartkę.
_NOTES_LINE_BUDGET = int(
    _NOTES_SHEET_PT * _NOTES_LINE_SAFETY / _NOTES_FONT_PT * 1000
)
#: Podpis na stronie uwag: od której kolumny i jak duży.
#: Nazwane, bo to jedyne miejsce, w którym za szeroki obrazek nie psuje układu,
#: tylko DOKŁADA pustą stronę - renderer wypycha na nią wszystko, co wystaje
#: poza prawą krawędź obszaru druku.
_NOTES_SIGN_ANCHOR_COL = "J"
_NOTES_SIGN_MAX_W_PX = 130
_NOTES_SIGN_MAX_H_PX = 38
#: Wysokość całego bloku podpisów - traktujemy go jako jedną, niepodzielną
#: całość. Nazwisko na dole jednej strony i podpis na górze następnej to nie
#: jest podpisany protokół.
_NOTES_SIGN_BLOCK_PT = (
    _NOTES_NAME_PT + _NOTES_SIGN_PT + _NOTES_BETWEEN_PT + _NOTES_NAME_PT + _NOTES_SIGN_PT
)


#: Szerokości znaków w tysięcznych częściach firetu (em) dla DejaVu Serif -
#: kroju, którym strona uwag jest wpisana i którym naprawdę się drukuje.
#:
#: Zmierzone wprost z pliku kroju. Po co: rubryka opisu to komórka SCALONA,
#: a taka nie zawija tekstu i nie wylewa go na sąsiednie - obcina. Zawijanie
#: „co N znaków" musiało zakładać najgorszy przypadek i marnowało ćwierć
#: szerokości kartki w każdej linii; z prawdziwymi szerokościami linia kończy
#: się tam, gdzie naprawdę się kończy.
#:
#: DejaVu jest szeroka: przeciętna litera ma tu ponad pół firetu, podczas gdy
#: Times ma nieco ponad czterdzieści setnych. Pomiar na metryce Timesa dawał
#: linie o jedną czwartą za długie - i to one wychodziły poza kartkę.
_NOTES_WIDTH_GROUPS: Tuple[Tuple[int, str], ...] = (
    (275, "'"),
    (310, "j"),
    (318, " ,.\u00a0"),
    (320, "il"),
    (324, "ł"),
    (337, "/:;\\|"),
    (338, "-"),
    (370, "f"),
    (390, "()[]"),
    (395, "I"),
    (401, "J"),
    (402, "!t"),
    (460, '"'),
    (478, "r"),
    (500, "*_`–°§"),
    (511, "”"),
    (513, "sś"),
    (518, "„"),
    (527, "zźż"),
    (536, "?"),
    (560, "cć"),
    (564, "x"),
    (565, "vy"),
    (592, "eę"),
    (596, "aą"),
    (602, "oó"),
    (606, "k"),
    (636, "$0123456789{}"),
    (640, "bdgpq"),
    (644, "hnuń"),
    (660, "Y"),
    (664, "L"),
    (667, "T"),
    (669, "Ł"),
    (673, "P"),
    (685, "SŚ"),
    (694, "F"),
    (695, "ZŹŻ"),
    (712, "X"),
    (722, "AVĄ"),
    (730, "EĘ"),
    (735, "B"),
    (747, "K"),
    (753, "R"),
    (765, "CĆ"),
    (799, "G"),
    (802, "D"),
    (820, "OQÓ"),
    (838, "#+<=>^~"),
    (843, "U"),
    (856, "w"),
    (872, "H"),
    (875, "NŃ"),
    (890, "&"),
    (948, "m"),
    (950, "%"),
    (1000, "@—…"),
    (1024, "M"),
    (1028, "W"),
)
_NOTES_CHAR_WIDTHS: Dict[str, int] = {
    ch: width for width, chars in _NOTES_WIDTH_GROUPS for ch in chars
}
#: Znak spoza tablicy liczymy jak najszerszą literę małą. Zaniżenie jest tu
#: groźne (ucięta linia), zawyżenie kosztuje tylko kawałek marginesu.
_NOTES_DEFAULT_CHAR_WIDTH = 660


def _text_width_em1000(text: str) -> int:
    """Szerokość napisu w tysięcznych częściach firetu."""
    return sum(
        _NOTES_CHAR_WIDTHS.get(ch, _NOTES_DEFAULT_CHAR_WIDTH) for ch in text or ""
    )


def _wrap_notes_text(text: str, budget_em1000: int) -> List[str]:
    """Łamie opis na linie, zachowując akapity wpisane przez sędziego.

    Miarą jest RZECZYWISTA szerokość napisu, nie liczba znaków - patrz
    `_NOTES_WIDTH_GROUPS`.
    """
    out: List[str] = []
    budget = max(1, int(budget_em1000))
    raw = (text or "").replace("\r\n", "\n").replace("\r", "\n")
    space = _NOTES_CHAR_WIDTHS.get(" ", 318)

    def _split_long(word: str) -> List[str]:
        """Słowo szersze niż cała linia (np. wklejony link) - tniemy je."""
        chunks: List[str] = []
        cur = ""
        cur_w = 0
        for ch in word:
            w = _NOTES_CHAR_WIDTHS.get(ch, _NOTES_DEFAULT_CHAR_WIDTH)
            if cur and cur_w + w > budget:
                chunks.append(cur)
                cur, cur_w = ch, w
            else:
                cur += ch
                cur_w += w
        if cur:
            chunks.append(cur)
        return chunks

    for para in raw.split("\n"):
        words = para.split()
        if not words:
            out.append("")
            continue
        line = ""
        line_w = 0
        for word in words:
            word_w = _text_width_em1000(word)
            extra = word_w if not line else space + word_w
            if line_w + extra <= budget:
                line = word if not line else line + " " + word
                line_w += extra
                continue
            if line:
                out.append(line)
                line, line_w = "", 0
            if word_w <= budget:
                line, line_w = word, word_w
                continue
            chunks = _split_long(word)
            out.extend(chunks[:-1])
            line = chunks[-1]
            line_w = _text_width_em1000(line)
        if line:
            out.append(line)
    return out


def _create_detailed_notes_sheet(
    wb,
    *,
    date_ddmmyyyy: str,
    place: str,
    notes_text: str,
    referee1_name: str,
    referee2_name: str,
    referee1_sig_bytes: bytes,
    referee2_sig_bytes: bytes,
):
    """
    Strona (albo strony) szczegółowych uwag sędziów.

    Wysokość opisu jest dowolna, więc arkusz budujemy wiersz po wierszu i sami
    pilnujemy, gdzie kończy się kartka. Podpisy idą ZARAZ pod opisem - nie na
    sztywnej pozycji przy dolnej krawędzi. Przy krótkiej uwadze siedzą wysoko,
    przy długiej schodzą niżej, a gdy opis wypełni całą stronę, przechodzą na
    następną razem z nagłówkiem.

    Każda linia opisu to osobny wiersz arkusza, a nie jedna wielka scalona
    komórka. Scalona komórka nie umie pęknąć na granicy stron - przy dłuższym
    opisie albo zostałaby obcięta, albo w całości zeszłaby na kolejną kartkę.

    Zwraca (arkusz, numery wierszy z nagłówkiem) - po jednym na każdą stronę
    uwag, żeby wołający mógł wpisać w nie „Strona X/Y" po policzeniu wszystkich
    stron protokołu.
    """
    ws_notes = wb.create_sheet(title="Uwagi sędziów")

    try:
        ws_notes.page_setup.paperSize = ws_notes.PAPERSIZE_A4
        ws_notes.page_setup.orientation = ws_notes.ORIENTATION_PORTRAIT
    except Exception:
        pass

    # „Jedna strona wszerz, dowolnie dużo wzdłuż".
    #
    # Wysokości NIE ograniczamy - ta strona ma prawo się rozlać, a sami
    # pilnujemy, gdzie ją złamać. Szerokość ograniczamy na sztywno: to jedyny
    # bezpiecznik przed pustą kartką z pionowym paskiem papieru, gdyby arkusz
    # okazał się choć o włos za szeroki. Konwerter tylko ZMNIEJSZA skalę, więc
    # przy kolumnach, które i tak się mieszczą, zostaje 100% i nasz rachunek
    # wysokości pozostaje prawdziwy.
    try:
        ws_notes.sheet_properties.pageSetUpPr.fitToPage = True
        ws_notes.page_setup.fitToWidth = 1
        ws_notes.page_setup.fitToHeight = 0
    except Exception:
        pass

    try:
        ws_notes.page_margins.left = 0.6
        ws_notes.page_margins.right = 0.6
        ws_notes.page_margins.top = 0.6
        ws_notes.page_margins.bottom = 0.6
        # Zerowy pasek nagłówka i stopki - inaczej renderer rezerwuje na nie
        # miejsce, którego nie ma w naszym rachunku wysokości.
        ws_notes.page_margins.header = 0.0
        ws_notes.page_margins.footer = 0.0
    except Exception:
        pass

    # Szerokość arkusza kontra kartka. Obszar druku A4 przy marginesach 0,6
    # cala ma 678 px i tyle samo ma arkusz - to jest szerokość zmierzona na
    # gotowym wydruku, a nie wyprowadzona ze wzoru. Zapas na obciętą literę
    # siedzi nie tutaj, tylko w budżecie linii (`_NOTES_LINE_SAFETY`).
    #
    # Ten zapas jest potrzebny dwa razy. Arkusz szerszy od kartki renderer
    # pomniejsza (`fitToWidth`), przez co rozjechałby się rachunek wysokości
    # strony liczony w punktach; a wszystko, co mimo to wystaje w prawo,
    # wypycha na dodatkową kartkę - stąd brała się kiedyś pusta czwarta strona
    # z pionowym paskiem papieru.
    for col in ["B", "C", "D", "E", "F", "G", "H", "I", "J", "K", "L", "M"]:
        try:
            ws_notes.column_dimensions[col].width = _NOTES_COL_WIDTH
        except Exception:
            pass
    try:
        ws_notes.column_dimensions["A"].width = _NOTES_EDGE_COL_WIDTH
        ws_notes.column_dimensions["N"].width = _NOTES_EDGE_COL_WIDTH
    except Exception:
        pass

    right_hdr = ""
    if date_ddmmyyyy and place:
        right_hdr = place + ", " + date_ddmmyyyy
    elif date_ddmmyyyy:
        right_hdr = date_ddmmyyyy
    elif place:
        right_hdr = place

    header_rows: List[int] = []
    page_breaks: List[int] = []
    state = {"row": 1, "y": 0.0}

    def open_page() -> None:
        row = int(state["row"])
        if header_rows:
            # Łamanie ZA poprzednim wierszem, czyli tuż przed nagłówkiem.
            page_breaks.append(row - 1)
        header_rows.append(row)

        ws_notes.merge_cells(start_row=row, start_column=1, end_row=row, end_column=6)
        left = ws_notes.cell(row=row, column=1)
        left.value = "Strona"  # numer dopisze wołający, po policzeniu stron
        left.alignment = Alignment(horizontal="left", vertical="center")
        left.font = Font(name=_NOTES_BODY_FONT, size=10)

        # Do kolumny N, czyli do tej samej krawędzi, na której kończy się opis.
        # Przy końcu na M data wisiała pół centymetra przed prawym marginesem
        # i nie trzymała się żadnej linii układu.
        ws_notes.merge_cells(start_row=row, start_column=7, end_row=row, end_column=14)
        right = ws_notes.cell(row=row, column=7)
        right.value = right_hdr
        right.alignment = Alignment(horizontal="right", vertical="center")
        right.font = Font(name=_NOTES_BODY_FONT, size=10)

        ws_notes.row_dimensions[row].height = _NOTES_HEADER_PT
        ws_notes.row_dimensions[row + 1].height = _NOTES_HEADER_GAP_PT
        state["row"] = row + 2
        state["y"] = _NOTES_HEADER_PT + _NOTES_HEADER_GAP_PT

    def add_row(height: float) -> int:
        row = int(state["row"])
        ws_notes.row_dimensions[row].height = height
        state["row"] = row + 1
        state["y"] = state["y"] + height
        return row

    open_page()

    for text_line in _wrap_notes_text(notes_text, _NOTES_LINE_BUDGET):
        if state["y"] + _NOTES_LINE_PT > _NOTES_PAGE_BUDGET_PT:
            open_page()
        row = add_row(_NOTES_LINE_PT)
        ws_notes.merge_cells(start_row=row, start_column=1, end_row=row, end_column=14)
        cell = ws_notes.cell(row=row, column=1)
        cell.value = text_line
        cell.alignment = Alignment(horizontal="left", vertical="top")
        cell.font = Font(name=_NOTES_BODY_FONT, size=_NOTES_FONT_PT)

    # Podpisy: albo cały blok mieści się pod opisem, albo idzie na nową stronę.
    if state["y"] + _NOTES_TEXT_GAP_PT + _NOTES_SIGN_BLOCK_PT > _NOTES_PAGE_BUDGET_PT:
        open_page()
    else:
        add_row(_NOTES_TEXT_GAP_PT)

    def add_official(name: str, sig_bytes: bytes) -> None:
        name_row = add_row(_NOTES_NAME_PT)
        ws_notes.merge_cells(
            start_row=name_row, start_column=9, end_row=name_row, end_column=14
        )
        cell = ws_notes.cell(row=name_row, column=9)
        cell.value = (name or "").strip()
        # `shrinkToFit`, bo podwójne nazwisko nie ma dokąd się wylać: to komórka
        # scalona, więc zamiast wyjechać poza rubrykę po prostu by się urwało.
        cell.alignment = Alignment(
            horizontal="center", vertical="center", shrinkToFit=True
        )
        cell.font = Font(name=_NOTES_NAME_FONT, size=11)

        sign_row = add_row(_NOTES_SIGN_PT)
        # Kotwica w J, nie w K, i węższa ramka. Od kolumny K do prawej krawędzi
        # obszaru druku zostaje ~181 px, więc podpis szeroki na 190 px wystawał
        # POZA kartkę - a wszystko, co wystaje w prawo, renderer wypycha na
        # dodatkową stronę. Stąd czwarta strona z jednym zawijasem w rogu.
        _add_signature_image(
            ws_notes,
            image_bytes=sig_bytes or b"",
            anchor_cell=_NOTES_SIGN_ANCHOR_COL + str(sign_row),
            max_width_px=_NOTES_SIGN_MAX_W_PX,
            max_height_px=_NOTES_SIGN_MAX_H_PX,
        )

    add_official(referee1_name, referee1_sig_bytes)
    add_row(_NOTES_BETWEEN_PT)
    add_official(referee2_name, referee2_sig_bytes)

    last_row = int(state["row"]) - 1
    try:
        ws_notes.print_area = "A1:N" + str(last_row)
    except Exception:
        pass

    if page_breaks:
        try:
            from openpyxl.worksheet.pagebreak import Break

            for br in page_breaks:
                ws_notes.row_breaks.append(Break(id=br))
        except Exception:
            logger.warning("Nie udało się złamać strony uwag", exc_info=True)

    return ws_notes, header_rows

def _safe_filename_from_match_number(match_number: str) -> str:
    base = (match_number or "mecz").strip().replace("/", "-")
    base = re.sub(r"[^0-9A-Za-z._-]+", "_", base)
    return f"protokol_{base}.pdf"

DOWNLOAD_DIR = "/tmp/protocol_downloads"
DOWNLOAD_TTL_SECONDS = 10 * 60  # 10 min

def _ensure_download_dir():
    os.makedirs(DOWNLOAD_DIR, exist_ok=True)

def _cleanup_expired_downloads():
    try:
        _ensure_download_dir()
        now = time.time()
        for fn in os.listdir(DOWNLOAD_DIR):
            p = os.path.join(DOWNLOAD_DIR, fn)
            try:
                st = os.stat(p)
                if now - st.st_mtime > DOWNLOAD_TTL_SECONDS:
                    os.remove(p)
            except Exception:
                pass
    except Exception:
        pass


OFFICIAL_NAME_FALLBACK = "--------------------------"
OFFICIAL_CITY_FALLBACK = "     -------------     "
OFFICIAL_SIGN_FALLBACK = "-------"

#: Kotwice podpisów w protokole - adresy LOGICZNE, czyli o kolumnę mniejsze niż
#: w pliku szablonu (przesuwa je `ShiftedWS`). Każda musi wskazywać LEWĄ GÓRNĄ
#: komórkę scalonej rubryki podpisu; kotwica w środku scalenia przesuwa obraz
#: w prawo i podpis wychodzi poza rubrykę.
#:
#: Rubryki oficjeli to w pliku AH..AL (do sierpnia 2026 było AJ..AL - rubryka
#: miejscowości oddała im dwie kolumny). Pilnuje tego
#: `tests/test_protocol_signature_anchors.py`.
SIGN_ANCHORS: Dict[str, str] = {
    "hostTeamSignature": "F27",
    "guestTeamSignature": "F51",
    # Rubryka podpisu medyka: w szablonie scalenie AF..AL (dawniej AA..AG).
    # Zwolnione miejsce po lewej dostała jego rola - patrz `MEDIC_ROLE_CELL`.
    "medic": "AE59",
    "referee1": "AG62",
    "referee2": "AG63",
    "secretary": "AG64",
    "timekeeper": "AG65",
    "delegate": "AG66",
    "delegate2": "AG67",
}

#: Rola medyka („lekarz medycyny”, „ratownik medyczny”, ...). Rubryka V59:AE60
#: w pliku, czyli logicznie U59. Powstała z połączenia dawnego pustego pola
#: V59:Z60 z lewą częścią rubryki podpisu.
MEDIC_ROLE_CELL = "U59"

#: Ramka podpisu oficjela w pikselach. Szerokość to dokładnie rubryka AH..AL
#: (5 kolumn po 16 px), wysokość - wiersz oficjela (17,6-19,2 px).
OFFICIAL_SIGN_MAX_W_PX = 80
OFFICIAL_SIGN_MAX_H_PX = 18

def _fallback_text(v: Any, fallback: str) -> str:
    s = (v or "").strip() if isinstance(v, str) else str(v).strip() if v is not None else ""
    return s if s else fallback

def _set_cell_fallback(ws, cell: str, v: Any, fallback: str) -> None:
    ws[cell].value = _fallback_text(v, fallback)

def _is_blank_str(v: Any) -> bool:
    return (v is None) or (isinstance(v, str) and v.strip() == "")

def _is_empty_companion_block(
    letter: str,
    *,
    names_map: Dict[str, str],
    meta_map: Dict[str, Dict[str, str]],
    pen_map: Dict[str, Dict[str, str]],
) -> bool:
    """
    True gdy dana osoba towarzysząca (B-E) jest „pusta”:
    - brak fullName
    - brak function
    - brak license
    - oraz brak jakichkolwiek kar (warn/p2/disq)
    """
    l = (letter or "").strip().upper()
    name = (names_map.get(l) or "").strip()
    func = ((meta_map.get(l) or {}).get("function") or "").strip()
    lic  = ((meta_map.get(l) or {}).get("license") or "").strip()

    pen = pen_map.get(l) or {}
    warn = (pen.get("warn") or "").strip()
    p2   = (pen.get("p2") or "").strip()
    disq = (pen.get("disq") or "").strip()

    # Uwaga: u Ciebie pen_map daje "---" tylko gdy klucza brak,
    # ale gdy osoba jest pusta zazwyczaj będzie "" lub "---" — traktujemy oba jako puste.
    def _pen_empty(s: str) -> bool:
        return s == "" or s == "---"

    return (
        name == ""
        and func == ""
        and lic == ""
        and _pen_empty(warn)
        and _pen_empty(p2)
        and _pen_empty(disq)
    )

def _merge_and_diagonal_cross(ws, *, start_cell: str, end_cell: str) -> None:
    """
    Scala zakres i robi diagonalne przekreślenie całej scalonej komórki.
    Ustawia też alignment: left + top (z wrap).
    """
    rng = f"{start_cell}:{end_cell}"
    ws.merge_cells(rng)

    tl = ws[start_cell]  # top-left cell zakresu scalonego

    # wyczyść wartość (żeby nie zostały śmieci po wcześniejszych wpisach)
    tl.value = ""

    # wyrównanie: lewo + góra (jak chciałeś)
    tl.alignment = Alignment(horizontal="left", vertical="top", wrap_text=True)

    # diagonalne przekreślenie (jedna przekątna przez cały merge)
    # Jeśli chcesz „X”, daj diagonalUp + diagonalDown; Ty pisałeś „diagonalne przekreślenie” -> zazwyczaj 1 linia.
    thin = Side(style="thin", color="000000")

    # zachowaj istniejące obramowania (jeśli jakieś były) i tylko dodaj diagonal
    cur = tl.border or Border()
    tl.border = Border(
        left=cur.left,
        right=cur.right,
        top=cur.top,
        bottom=cur.bottom,
        diagonal=thin,
        diagonalDown=True,   # linia z lewego-górnego do prawego-dolnego
        diagonalUp=False,
        outline=cur.outline,
        vertical=cur.vertical,
        horizontal=cur.horizontal,
    )

def _apply_companion_crossouts(ws, *, host_names, host_meta, host_pen, guest_names, guest_meta, guest_pen) -> None:
    """
    Jeśli B-E są puste dla danej drużyny => scal + diagonal.
    """
    HOST_RANGES = {
        "B": ("J27", "P30"),
        "C": ("Q27", "W30"),
        "D": ("X27", "AD30"),
        "E": ("AE27", "AK30"),
    }
    GUEST_RANGES = {
        "B": ("J51", "P54"),
        "C": ("Q51", "W54"),
        "D": ("X51", "AD54"),
        "E": ("AE51", "AK54"),
    }

    for ltr, (a, b) in HOST_RANGES.items():
        if _is_empty_companion_block(ltr, names_map=host_names, meta_map=host_meta, pen_map=host_pen):
            _merge_and_diagonal_cross(ws, start_cell=a, end_cell=b)

    for ltr, (a, b) in GUEST_RANGES.items():
        if _is_empty_companion_block(ltr, names_map=guest_names, meta_map=guest_meta, pen_map=guest_pen):
            _merge_and_diagonal_cross(ws, start_cell=a, end_cell=b)

# ============================================================================
# Nagłówek i stopka wydruku (IdZawody + kto/kiedy wygenerował)
# ============================================================================
#
# Oba napisy idą przez NAGŁÓWEK i STOPKĘ STRONY, a nie przez komórki. Powód jest
# twardy: kompaktowy arkusz ma 67 wierszy, lecz dzięki wyższym wierszom składów
# zachowuje dokładnie wysokość dawnego układu 71-wierszowego. Przy skali 90 %
# wypełnia A4 co do milimetra. Dołożenie wysokości wypchnęłoby ostatnią linię
# protokołu na drugą stronę.
#
# Marginesy przestawiamy tak, żeby wysokość obszaru druku została DOKŁADNIE
# taka sama. Szablon ma górny margines 8 mm i zerowy dolny; dzielimy te same
# 8 mm na 5,2 mm u góry i 2,8 mm u dołu. Suma się zgadza co do zera, więc blok
# protokołu tylko przesuwa się o 2,8 mm w górę — i nic poza tym.
#
# Liczymy w milimetrach, a nie w zaokrąglonych calach, właśnie po to, żeby ta
# suma była równa dokładnie, a nie „prawie".
_MM_IN = 1.0 / 25.4
PROTOCOL_TOP_MARGIN_IN = 5.2 * _MM_IN
PROTOCOL_HEADER_MARGIN_IN = 0.5 * _MM_IN
PROTOCOL_BOTTOM_MARGIN_IN = 2.8 * _MM_IN
PROTOCOL_FOOTER_MARGIN_IN = 0.0

# ============================================================================
# Pola, które muszą zostać w jednym wierszu
# ============================================================================
#
# Szablon jest pod tym względem niespójny: „osoba towarzysząca A" ma
# `wrapText`, B i E mają `shrinkToFit`, C i D nie mają nic. Efekt widać na
# wydruku — długie nazwisko w rubryce A łamie się na dwa wiersze, choć obok, w
# rubryce B, to samo nazwisko mieści się w jednej linii.
#
# `shrinkToFit` zmniejsza czcionkę TYLKO wtedy, gdy treść się nie mieści.
# Krótkie miasto („Płock") zachowuje rozmiar z szablonu, a „Piotrków
# Trybunalski" zjeżdża tyle, ile trzeba. To ta sama metoda, co
# `_set_fitted_text` w protokole BAZA Beach.
#
# Dlaczego nie „niech tekst wyjedzie na sąsiednie komórki": wszystkie te pola
# to komórki SCALONE, a scalona komórka nie przelewa treści poza swój obszar —
# ani w Excelu, ani w LibreOffice. Wyjazd w bok wymagałby rozsunięcia scaleń,
# czyli przebudowy rubryk pod podpisy.
#
# Zmierzone przypadki, dla których to jest konieczne (szerokość rubryki kontra
# potrzebna szerokość tekstu, przy skali wydruku 90 %):
#   • miejscowość sędziego     12,8 mm ← „Piotrków Trybunalski"  24,7 mm
#     (rubryka zwężona z ośmiu kolumn na sześć - X..AC zamiast X..AE - żeby
#      dołożyć miejsca podpisom; `shrinkToFit` tym bardziej jest tu konieczny)
#   • nazwisko sędziego        28,6 mm ← podwójne nazwisko       40,9 mm
#   • osoba towarzysząca A     12,1 mm ← „MALINOWSKI Wojciech"   16,8 mm
#   • osoba towarzysząca D/E   12,9 mm ← to samo                 13,4 mm
#   • funkcja D/E              15,0 mm ← „OSOBA TOWARZYSZĄCA"    15,9 mm
FITTED_TEXT_CELLS: Tuple[str, ...] = (
    # medyk — rola (rubryka mieści „pielęgniarka systemu" z zapasem, ale
    # nazwy funkcji bywają dopisywane ręcznie i mają rosnąć w dół czcionki,
    # a nie łamać wiersz)
    MEDIC_ROLE_CELL,
    # sędziowie i oficjele — nazwisko i miejscowość
    "I62", "I63", "I64", "I65", "I66",
    "W62", "W63", "W64", "W65", "W66",
    # osoby towarzyszące — nazwisko (gospodarze / goście)
    "B27", "K27", "R27", "Y27", "AF27",
    "B51", "K51", "R51", "Y51", "AF51",
    # osoby towarzyszące — funkcja
    "A28", "J28", "Q28", "X28", "AE28",
    "A52", "J52", "Q52", "X52", "AE52",
    # osoby towarzyszące — licencja
    "A29", "J29", "Q29", "X29", "AE29",
    "A53", "J53", "Q53", "X53", "AE53",
)

# Adres hali (`AL4`) świadomie NIE jest na tej liście: jego rubryka ma 59,5 mm
# przy tekście 59,3 mm, czyli jest zaprojektowana pod DWA wiersze. Wyłączenie
# tam zawijania skróciłoby adres zamiast go pokazać.


def _apply_fitted_text(ws_raw) -> None:
    """Jeden wiersz zamiast łamania — bez ruszania scaleń i rozmiarów rubryk."""
    cells = FITTED_TEXT_CELLS
    # W zwykłym szablonie wiersz 67 jest stopką scaloną przez całą stronę.
    # Dopiero wariant 68-wierszowy ma tam dane delegata 2.
    if ws_raw.max_row >= 68:
        cells = cells + ("I67", "W67")
    for logical in cells:
        try:
            cell = ws_raw[shift_ref(logical)]
            alignment = copy.copy(cell.alignment)
            alignment.shrinkToFit = True
            alignment.wrapText = False
            cell.alignment = alignment
        except Exception:
            logger.warning("Nie udało się ustawić dopasowania w %s", logical, exc_info=True)


_ZPRP_ID_IN_LINK = re.compile(r"[?&](?:IdZawody|Zawody|Mecz|match_id)=([0-9]+)", re.I)


def _zprp_match_id(data_json: Dict[str, Any]) -> str:
    """
    IdZawody — identyfikator meczu w systemie ZPRP, ten sam, który drukuje się
    w prawym górnym rogu oryginalnego protokołu.

    Świadomie NIE bierzemy `data_json["id"]`: to znacznik czasu nadawany przez
    aplikację przy budowaniu paczki, a nie identyfikator zawodów. Wpisanie go w
    nagłówek dałoby liczbę, która wygląda wiarygodnie i nie znaczy nic.
    """
    mc = data_json.get("matchConfig") or {}
    extras = mc.get("extras") or {} if isinstance(mc, dict) else {}
    for src in (mc, extras, data_json):
        if not isinstance(src, dict):
            continue
        for key in ("matchId", "match_id", "IdZawody", "idZawody", "zawodyId", "Id"):
            v = str(src.get(key) or "").strip()
            if v.isdigit():
                return v
        for key in ("details_path", "detailsPath", "matchLink", "href", "url"):
            m = _ZPRP_ID_IN_LINK.search(str(src.get(key) or ""))
            if m:
                return m.group(1)
    return ""


def _warsaw_now() -> datetime:
    try:
        from zoneinfo import ZoneInfo

        return datetime.now(timezone.utc).astimezone(ZoneInfo("Europe/Warsaw"))
    except Exception:
        # Bez bazy stref (okrojony obraz) lepiej wydrukować czas serwera niż nic.
        return datetime.now()


def _hf_escape(text: str) -> str:
    """W nagłówku/stopce arkusza `&` otwiera kod formatujący — trzeba go podwoić."""
    return str(text or "").replace("&", "&&")


def _admin_approval_note(data_json: Dict[str, Any]) -> str:
    """Adnotacja, gdy administrator zamknął protokół mimo braków (opcje admina)."""
    extras = ((data_json or {}).get("matchConfig") or {}).get("extras") or {}
    skips = extras.get("adminSkippedPostMatchActions")
    if isinstance(skips, list):
        for item in skips:
            if isinstance(item, dict) and item.get("key") == "approve":
                return "Zatwierdzone przez administratora"
    return ""


def _apply_protocol_page_marks(
    wb,
    *,
    match_id: str,
    generated_by: str,
    generated_at: str,
    audit_code: str = "",
    admin_note: str = "",
    footer: str = "",
) -> None:
    """
    Nakłada na WSZYSTKIE arkusze skoroszytu nagłówek z IdZawody i stopkę z
    podpisem generowania. Wołane po `copy_worksheet`, żeby strona uwag i strona
    rzutów karnych też były opisane — inaczej wyrwana kartka byłaby anonimowa.

    Kod dziennika w stopce jest tu KLUCZOWY, nie ozdobny: znacznik w metadanych
    PDF-a ginie razem z plikiem w chwili druku, więc bez tego wydrukowana kartka
    jest maszynowo anonimowa i nie da się jej powiązać z wpisem. Dwanaście
    znaków tekstem czyta i skaner, i człowiek przepisujący je z ręki — a kosztuje
    zero milimetrów układu, w przeciwieństwie do kodu 2D.

    Sam kod NICZEGO nie potwierdza. Mówi wyłącznie „ta kartka pochodzi z tego
    wpisu"; czy widoczna treść jest prawdziwa, rozstrzyga dopiero porównanie
    z dziennikiem.
    """
    footer = footer or "Wygenerowano automatycznie przez użytkownika %s dnia %s" % (
        generated_by,
        generated_at,
    )
    if audit_code:
        footer = "%s · %s" % (footer, audit_code)
    header = "IdZawody: %s" % match_id if match_id else ""

    for ws in wb.worksheets:
        # Dopasowanie treści do rubryk — tu, razem z nagłówkiem, bo obie rzeczy
        # muszą objąć także arkusze powstałe przez `copy_worksheet`.
        _apply_fitted_text(ws)

        pm = ws.page_margins
        pm.top = PROTOCOL_TOP_MARGIN_IN
        pm.header = PROTOCOL_HEADER_MARGIN_IN
        pm.bottom = PROTOCOL_BOTTOM_MARGIN_IN
        pm.footer = PROTOCOL_FOOTER_MARGIN_IN

        if header:
            ws.oddHeader.right.text = _hf_escape(header)
            ws.oddHeader.right.size = 6
            ws.oddHeader.right.font = "Arial,Regular"
            ws.oddHeader.right.color = "808080"

        # Kod dziennika CZARNY, nie szary, i grubszy niż reszta opisów.
        #
        # To jedyny napis na kartce adresowany do maszyny, a nie do człowieka,
        # więc rządzą nim inne reguły niż dyskretną stopką. Przy 6 pt w szarości
        # 808080 aparat dostaje ~40 px wysokości znaku o mizernym kontraście —
        # i to kontrast, nie rozmiar, wywraca odczyt jako pierwszy. Rozmiar 7 to
        # maksimum, jakie mieści się w paśmie nagłówka (2,54 mm) bez wjeżdżania
        # w ramkę protokołu.
        if audit_code:
            ws.oddHeader.left.text = _hf_escape(audit_code)
            ws.oddHeader.left.size = 7
            ws.oddHeader.left.font = "Arial,Bold"
            ws.oddHeader.left.color = "000000"

        # Adnotacja administratora (zatwierdzenie mimo braków) - środek nagłówka,
        # w tym samym paśmie co kod dziennika, więc nie rusza układu kartki.
        if admin_note:
            ws.oddHeader.center.text = _hf_escape(admin_note)
            ws.oddHeader.center.size = 7
            ws.oddHeader.center.font = "Arial,Bold"
            ws.oddHeader.center.color = "000000"

        ws.oddFooter.center.text = _hf_escape(footer)
        ws.oddFooter.center.size = 6
        ws.oddFooter.center.font = "Arial,Regular"
        ws.oddFooter.center.color = "808080"


# ============================================================================
# Dziennik generowania protokołów + podpis pliku
# ============================================================================
#
# Dwie warstwy, bo żadna sama nie wystarcza:
#
#  1. DZIENNIK NA SERWERZE (`protocol_audit`) — jedyne miejsce, które odpowiada
#     na pytanie „jak wyglądał oryginał, zanim ktoś przy nim grzebał". Trzyma
#     pełny stan meczu, więc protokół da się odtworzyć co do treści.
#  2. PODPIS RSA W PLIKU — pozwala potwierdzić autora, czas i stan komuś, kto ma
#     sam PDF i klucz publiczny, bez dostępu do bazy.
#
# Znacznik w pliku NIE jest zabezpieczeniem sam w sobie: metadane kasuje się
# jednym poleceniem, a „drukuj do PDF" gubi je same z siebie. Jest wskaźnikiem
# do dziennika i dowodem integralności — dlatego dziennik zapisuje też
# `pdf_sha256` i numer meczu, czyli drogi dojścia do wpisu, gdy znacznika już
# w pliku nie ma.

# Alfabet bez I, L, O, U — kod bywa przepisywany z wydruku ręcznie.
_AUDIT_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_XMP_NS = "https://baza.zprp.pl/ns/protocol/1.0/"


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64u_dec(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _protocol_audit_code() -> str:
    """BZ-XXXX-XXXX. 32^8 ≈ 1,1e12 kombinacji; kolizję i tak łapie klucz główny."""
    raw = "".join(secrets.choice(_AUDIT_ALPHABET) for _ in range(8))
    return "BZ-%s-%s" % (raw[:4], raw[4:])


def _sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 256), b""):
            h.update(chunk)
    return h.hexdigest()


def _canonical_json(obj: Any) -> bytes:
    """Bajty do podpisu. Sortowane klucze i brak spacji — inaczej ten sam stan
    dałby dwa różne skróty w zależności od kolejności pól w JSON-ie."""
    return json.dumps(
        obj, separators=(",", ":"), sort_keys=True, ensure_ascii=False
    ).encode("utf-8")


def _sign_protocol_claim(claim: Dict[str, Any]) -> str:
    """
    Podpis RSA-PSS SHA-256 kluczem serwera (`RSA_PRIVATE_KEY`, ten sam, którym
    szyfrujemy IdZawody przy wysyłce protokołu). Token ma postać
    `payload_b64.sig_b64`, więc czytelny jest bez klucza — a wiarygodny dopiero
    z kluczem publicznym.
    """
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    payload = _canonical_json(claim)
    private_key, _ = get_rsa_keys()
    sig = private_key.sign(
        payload,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )
    return "%s.%s" % (_b64u(payload), _b64u(sig))


def _verify_protocol_signature(token: str) -> Tuple[bool, Dict[str, Any]]:
    """(czy podpis jest nasz, odczytany claim). Claim zwracamy także dla podpisu
    fałszywego — po to, żeby admin widział, co ktoś próbował podstawić."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    claim: Dict[str, Any] = {}
    try:
        payload_b64, sig_b64 = str(token or "").split(".", 1)
        payload = _b64u_dec(payload_b64)
        claim = json.loads(payload.decode("utf-8"))
    except Exception:
        return False, {}

    try:
        _, public_key = get_rsa_keys()
        public_key.verify(
            _b64u_dec(sig_b64),
            payload,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        return True, claim
    except (InvalidSignature, Exception):  # noqa: B014 — celowo szeroko
        return False, claim


def _xml_escape(v: Any) -> str:
    return (
        str(v or "")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def _protocol_xmp(fields: Dict[str, Any]) -> str:
    body = "".join(
        "<baza:%s>%s</baza:%s>" % (k, _xml_escape(v), k)
        for k, v in fields.items()
        if str(v or "").strip()
    )
    return (
        '<?xpacket begin="﻿" id="W5M0MpCehiHzreSzNTczkc9d"?>'
        '<x:xmpmeta xmlns:x="adobe:ns:meta/">'
        '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        '<rdf:Description rdf:about="" xmlns:baza="%s">%s</rdf:Description>'
        "</rdf:RDF></x:xmpmeta>"
        '<?xpacket end="w"?>' % (_XMP_NS, body)
    )


def _stamp_pdf_metadata(
    pdf_path: str,
    *,
    code: str,
    signature: str,
    match_id: str,
    match_number: str,
    state_sha256: str,
    generated_by: str,
    generated_at_iso: str,
) -> bool:
    """
    Wpisuje znacznik w metadane pliku — niewidocznie na stronie.

    Dwa miejsca naraz, bo przeżywają różne rzeczy: standardowe pola /Info
    (`subject`, `keywords`) zachowuje większość narzędzi, XMP przeżywa część
    konwersji, które /Info gubią. Awaria tego kroku NIE może przewrócić
    generowania — sędzia ma dostać protokół, a ślad i tak został w dzienniku.
    """
    try:
        import fitz  # pymupdf
    except Exception:
        logger.warning("Brak pymupdf — PDF bez znacznika audytu (kod %s)", code)
        return False

    try:
        doc = fitz.open(pdf_path)
        try:
            doc.set_metadata(
                {
                    "title": "Protokół zawodów %s" % (match_number or ""),
                    "author": generated_by,
                    "subject": "IdZawody %s | %s" % (match_id or "-", code),
                    "keywords": "BazaCode=%s; BazaState=%s; BazaSig=%s"
                    % (code, state_sha256, signature),
                    "creator": "BAZA",
                    "producer": "BAZA protocol generator",
                }
            )
            doc.set_xml_metadata(
                _protocol_xmp(
                    {
                        "code": code,
                        "matchId": match_id,
                        "matchNumber": match_number,
                        "generatedBy": generated_by,
                        "generatedAt": generated_at_iso,
                        "stateSha256": state_sha256,
                        "signature": signature,
                    }
                )
            )
            # Zapis obok i podmiana, a nie `saveIncr()`: zapis przyrostowy
            # potrafi odmówić (linearyzacja, dziwny xref), a wtedy plik zostaje
            # bez znacznika mimo braku wyjątku.
            stamped = pdf_path + ".stamped"
            doc.save(stamped)
        finally:
            doc.close()
        os.replace(stamped, pdf_path)
        return True
    except Exception:
        logger.warning("Nie udało się opisać PDF-a (kod %s)", code, exc_info=True)
        return False


def _extract_pdf_text(data: bytes) -> str:
    """
    Tekst wszystkich stron PDF-a, wiersz po wierszu.

    Zapisujemy go przy generowaniu, żeby przy weryfikacji dało się powiedzieć
    nie tylko „plik został zmieniony", ale też CO. Sam skrót pliku wykrywa
    każdą edycję, lecz o zmienionej wartości nie mówi nic — a właśnie ona jest
    pytaniem admina.
    """
    try:
        import fitz  # pymupdf
    except Exception:
        return ""
    try:
        doc = fitz.open(stream=data, filetype="pdf")
    except Exception:
        return ""
    try:
        return "\n".join(page.get_text() or "" for page in doc)
    except Exception:
        return ""
    finally:
        try:
            doc.close()
        except Exception:
            pass


def _extract_pdf_text_pages(data: bytes) -> List[str]:
    """Tekst PDF-a STRONA PO STRONIE - do wskazania miejsca zmiany.

    Osobno od `_extract_pdf_text`, bo tamten format leży w dzienniku przy każdej
    wygenerowanej kartce i nie wolno go ruszyć: dołożenie znaczników stron
    zamieniłoby każdy stary wpis w jedną wielką różnicę. Numer strony jest
    potrzebny tylko po stronie pliku WGRANEGO do sprawdzenia, więc liczymy go
    tutaj i tylko wtedy.
    """
    try:
        import fitz  # pymupdf
    except Exception:
        return []
    try:
        doc = fitz.open(stream=data, filetype="pdf")
    except Exception:
        return []
    try:
        return [page.get_text() or "" for page in doc]
    except Exception:
        return []
    finally:
        try:
            doc.close()
        except Exception:
            pass


def _normalize_pdf_lines(text: str) -> List[str]:
    """Wiersze bez pustych i bez różnic w białych znakach — inaczej diff
    pokazywałby przesunięcia układu zamiast zmian treści."""
    out: List[str] = []
    for raw in str(text or "").splitlines():
        line = " ".join(raw.split())
        if line:
            out.append(line)
    return out


#: Powyżej tylu różnic przestajemy wyliczać — plik przepuszczony przez inny
#: program potrafi mieć przebudowany cały strumień tekstu i lista zmian robi
#: się bezużyteczna. Lepiej powiedzieć „przebudowany", niż zasypać admina.
PDF_DIFF_LIMIT = 40


#: Pola protokołu, po których admin realnie pyta „co ktoś podmienił".
#:
#: Sam diff tekstu widzi wyłącznie gołe wartości: w strumieniu PDF-a komórka
#: z liczbą widzów to samotny wiersz „2318" bez żadnej etykiety obok — nagłówek
#: leży w zupełnie innym miejscu strony. Nazwę pola odzyskujemy więc ze STANU
#: zapisanego w dzienniku: szukamy, które pole miało dokładnie tę wartość.
#: Lista jest ręczna, nie automatyczna — lepiej nie nazwać zmiany wcale niż
#: nazwać ją źle.
PROTOCOL_VALUE_LABELS: List[tuple] = [
    (("matchConfig", "extras", "spectatorsCount"), "Liczba widzów"),
    (("matchConfig", "extras", "venueCapacity"), "Pojemność obiektu"),
    (("matchConfig", "extras", "matchDate"), "Data zawodów"),
    (("matchConfig", "extras", "matchTime"), "Godzina zawodów"),
    (("matchConfig", "extras", "medic", "fullName"), "Osoba medyczna"),
    (("matchConfig", "extras", "medic", "number"), "Nr uprawnień medyka"),
    (("matchConfig", "matchNumber"), "Numer meczu"),
    (("matchConfig", "hostTeamName"), "Gospodarz"),
    (("matchConfig", "guestTeamName"), "Gość"),
    (("scoreHost",), "Wynik gospodarzy"),
    (("scoreGuest",), "Wynik gości"),
    (("halfScore", "host"), "Wynik do przerwy — gospodarze"),
    (("halfScore", "guest"), "Wynik do przerwy — goście"),
    (("matchConfig", "extras", "officials", "referee1", "city"), "Miejscowość sędziego 1"),
    (("matchConfig", "extras", "officials", "referee2", "city"), "Miejscowość sędziego 2"),
    (("matchConfig", "extras", "officials", "secretary", "city"), "Miejscowość sekretarza"),
    (("matchConfig", "extras", "officials", "timekeeper", "city"), "Miejscowość mierzącego czas"),
    (("matchConfig", "extras", "officials", "delegate", "city"), "Miejscowość delegata"),
    (("matchConfig", "extras", "officials", "delegate2", "city"), "Miejscowość delegata 2"),
]


def _dig(obj: Any, path: tuple) -> Any:
    for key in path:
        if not isinstance(obj, dict):
            return None
        obj = obj.get(key)
    return obj


def _label_for_value(state: Optional[Dict[str, Any]], value: str) -> str:
    """
    Nazwa pola, które w chwili generowania miało dokładnie tę wartość.

    Pusty string, gdy nie ma pewności — niepodpisana zmiana jest uczciwsza od
    podpisanej błędnie.
    """
    needle = str(value or "").strip()
    if not needle or not isinstance(state, dict):
        return ""
    hits = [
        label
        for path, label in PROTOCOL_VALUE_LABELS
        if str(_dig(state, path) if _dig(state, path) is not None else "").strip() == needle
    ]
    # Dwa pola o tej samej wartości (np. równy wynik połów) — nie zgadujemy.
    return hits[0] if len(hits) == 1 else ""


#: Jak daleko od siebie mogą leżeć usunięcie i dopisanie, żeby uznać je za
#: JEDNĄ podmianę. Edytor PDF przesuwa zmienioną wartość o kilka pozycji
#: w strumieniu tekstu; przy większym rozjeździe to już nie jest ta sama rzecz.
_SWAP_WINDOW = 3


def _pair_value_swaps(changes: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Skleja „usunięto X" + „dopisano Y" w jedną podmianę X → Y.

    Po co: `difflib` rozbija podmianę na parę delete+insert, gdy edycja ruszy
    układ strumienia tekstu — a to jest NORMA przy pliku przepuszczonym przez
    edytor PDF. Admin widział wtedy dwie pozycje („usunięte 2318", „dopisane
    2319") i musiał sam się domyślić, że chodzi o tę samą liczbę.

    Parujemy po POŁOŻENIU, nie po nazwie pola: nowa wartość jest z definicji
    tą, której w zapisanym stanie nie ma, więc etykieta po stronie dopisania
    nigdy by się nie znalazła.
    """
    removed = [c for c in changes if c["kind"] == "removed"]
    added = [c for c in changes if c["kind"] == "added"]
    if not removed or not added:
        return changes

    paired: Dict[int, Dict[str, Any]] = {}
    used_added: set = set()

    for rc in removed:
        best = None
        best_dist = _SWAP_WINDOW + 1
        for ac in added:
            if id(ac) in used_added:
                continue
            dist = abs(int(ac.get("pos", 0)) - int(rc.get("pos", 0)))
            if dist < best_dist:
                best, best_dist = ac, dist
        # Jedno usunięcie i jedno dopisanie w całym pliku to klasyczna podmiana
        # jednej wartości — wtedy odległość nie ma znaczenia, nie ma z czym
        # tego pomylić.
        lone = len(removed) == 1 and len(added) == 1
        if best is None and lone:
            best = added[0]
        if best is None:
            continue
        used_added.add(id(best))
        paired[id(rc)] = {
            "kind": "changed",
            "before": rc["before"],
            "after": best["after"],
            # Etykieta zawsze z ORYGINAŁU — to jego wartość leży w dzienniku.
            "label": rc.get("label") or "",
        }

    if not paired:
        return changes

    out: List[Dict[str, Any]] = []
    for c in changes:
        if id(c) in paired:
            out.append(paired[id(c)])
        elif id(c) in used_added:
            continue
        else:
            out.append(c)
    return out


#: Ile znaków może się różnić, żeby uznać to za PODMIANĘ tej samej wartości.
#: Jedna trzecia długości, minimum jeden - „350" kontra „351" to podmiana,
#: a „350" kontra „1050" to już inna liczba.
def _swap_tolerance(text: str) -> int:
    return max(1, len(text) // 3)


def _guess_replaced_fragment(
    added: str,
    old_lines: List[str],
    taken: set,
) -> tuple:
    """Czego najprawdopodobniej dotyczy dopisana wartość.

    Zwraca `(zastąpiona wartość, wiersz oryginału, czy to cały wiersz)` albo
    trzy pustki, gdy odpowiedź nie jest jednoznaczna.

    Po co: edytor PDF potrafi NARYSOWAĆ nową wartość na starej, zamiast ją
    podmienić. Stary napis zostaje wtedy w strumieniu tekstu (na wydruku
    niewidoczny, bo zakryty), więc różnica widzi samo dopisanie i admin dostaje
    „dopisane 351" bez cienia informacji, czego to dotyczy.

    Szukamy dwóch rzeczy naraz, bo tak wyglądają prawdziwe podróbki:
      • całego wiersza tej samej długości („350" pod „351"),
      • fragmentu wewnątrz dłuższego wiersza („…przepisu 8:5a." pod „8:5b.").

    I szukamy WĄSKO: ta sama długość, różnica najwyżej w jednej trzeciej znaków,
    dokładnie jeden kandydat na najlepszym wyniku. Przy dwóch równie bliskich
    nie zgadujemy - niepodpisana zmiana jest uczciwsza od podpisanej błędnie
    (ta sama zasada co w `_label_for_value`).
    """
    needle = str(added or "").strip()
    if not needle:
        return "", "", False

    width = len(needle)
    limit = _swap_tolerance(needle)
    scored: List[tuple] = []

    # Porównujemy CAŁE słowa, nie dowolne wycinki. Bez tego „350" pasowałoby do
    # kawałka „050" w liczbie „1050" - odpowiedź wyglądająca wiarygodnie
    # i nieprawdziwa, a tego właśnie ten moduł ma nie robić.
    for line in old_lines:
        for token in line.split():
            if len(token) != width or token == needle or token in taken:
                continue
            diff = sum(1 for x, y in zip(token, needle) if x != y)
            if 0 < diff <= limit:
                whole = token == line
                # Cały wiersz bije słowo w zdaniu przy tej samej liczbie różnic:
                # „350" kontra „351" to twardsza odpowiedź niż kawałek zdania.
                scored.append((diff, 0 if whole else 1, token, line, whole))

    if not scored:
        return "", "", False

    best = min(s[:2] for s in scored)
    winners = [s for s in scored if s[:2] == best]
    # Ten sam kawałek znaleziony w kilku miejscach to nadal jedna odpowiedź.
    unique = {(w[2], w[3]) for w in winners}
    if len(unique) != 1:
        return "", "", False
    return winners[0][2], winners[0][3], winners[0][4]


def _page_of_line(pages_lines: List[List[str]], value: str) -> int:
    """Numer strony (od 1), na której stoi ten napis. 0 = nie wiadomo."""
    needle = str(value or "").strip()
    if not needle:
        return 0
    for idx, lines in enumerate(pages_lines):
        if needle in lines:
            return idx + 1
    return 0


def _diff_pdf_text(
    before: str,
    after: str,
    state: Optional[Dict[str, Any]] = None,
    after_pages: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Co się zmieniło między wydrukiem z chwili generowania a wgranym plikiem.

    Wynik jest tak prosty, jak się da: jedna pozycja na jedną zmianę, z nazwą
    pola, gdy da się ją ustalić ze stanu z dziennika. `state` jest opcjonalny —
    bez niego zostają same wartości.
    """
    import difflib

    old = _normalize_pdf_lines(before)
    new = _normalize_pdf_lines(after)

    changes: List[Dict[str, str]] = []
    truncated = False
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(
        None, old, new, autojunk=False
    ).get_opcodes():
        if tag == "equal":
            continue
        if len(changes) >= PDF_DIFF_LIMIT:
            truncated = True
            break
        if tag == "replace":
            for k in range(max(i2 - i1, j2 - j1)):
                changes.append(
                    {
                        "kind": "changed",
                        "before": old[i1 + k] if i1 + k < i2 else "",
                        "after": new[j1 + k] if j1 + k < j2 else "",
                        "pos": i1 + k,
                    }
                )
        elif tag == "delete":
            changes.extend(
                {"kind": "removed", "before": old[k], "after": "", "pos": k}
                for k in range(i1, i2)
            )
        elif tag == "insert":
            changes.extend(
                {"kind": "added", "before": "", "after": new[k], "pos": j1}
                for k in range(j1, j2)
            )

    changes = _pair_value_swaps(changes)

    # Dopisanie bez pary: szukamy w oryginale wartości, którą przykryto.
    taken = {str(c.get("before") or "") for c in changes if c.get("before")}
    for c in changes:
        if c.get("kind") != "added" or c.get("before"):
            continue
        replaced, line, whole = _guess_replaced_fragment(
            str(c.get("after") or ""), old, taken
        )
        if not replaced:
            continue
        taken.add(replaced)
        c["kind"] = "changed"
        c["before"] = replaced
        # Zgadnięte, nie odczytane - ekran ma to powiedzieć wprost.
        c["guessed"] = True
        # Otoczenie pokazujemy tylko przy fragmencie zdania: przy podmienionej
        # liczbie powtarzałoby samą liczbę.
        if not whole:
            c["context"] = line

    # Etykieta ZAWSZE po wartości z oryginału: to ona leży w dzienniku.
    for c in changes:
        c["label"] = _label_for_value(state, c.get("before") or c.get("after") or "")

    # Miejsce zmiany. Numer strony bierzemy z pliku WGRANEGO, bo to jego układ
    # ogląda człowiek trzymający wydruk w ręku.
    pages_lines = [_normalize_pdf_lines(t) for t in (after_pages or [])]
    if pages_lines:
        for c in changes:
            page = _page_of_line(pages_lines, str(c.get("after") or ""))
            if not page:
                page = _page_of_line(pages_lines, str(c.get("before") or ""))
            if page:
                c["page"] = page

    # `pos` służy wyłącznie parowaniu — na zewnątrz to szum.
    for c in changes:
        c.pop("pos", None)

    return {
        "changes": changes[:PDF_DIFF_LIMIT],
        "truncated": truncated or len(changes) > PDF_DIFF_LIMIT,
        "pages": len(pages_lines) or None,
    }


async def _record_protocol_audit(row: Dict[str, Any]) -> None:
    """
    Wpis do dziennika. Świadomie nie przewraca żądania: sędzia stojący przy
    stoliku ma dostać protokół nawet wtedy, gdy baza akurat nie odpowiada —
    stratą jest brak wpisu, a nie brak dokumentu. Awaria idzie do logów jako
    ostrzeżenie, bo to realna dziura w audycie.
    """
    try:
        from app.db import database, protocol_audit

        await database.execute(protocol_audit.insert().values(**row))
    except Exception:
        logger.warning(
            "protocol_audit: nie udało się zapisać wpisu %s", row.get("code"), exc_info=True
        )


async def _may_read_shared_key(key: str, judge_id: str) -> bool:
    """Klucz meczu ręcznego `M-...` z bloba klienta wolno użyć jako klucza odczytu overlaya tylko wołającemu, który ma do
    tego meczu prawo: jest piszącym ten protokół albo członkiem meczu wspólnego z tą tuleją. Inaczej cudzy klucz w blobie
    wydrukowałby badania z cudzego protokołu."""
    judge = str(judge_id or "").strip()
    if not judge:
        return False
    try:
        from sqlalchemy import select as _select

        from app.db import database, saved_matches
        from app.proel_fields import same_judge_number
        from app.proel_list_scope import member_stems
        from app.proel_match_key import shared_stem_of_key

        if shared_stem_of_key(key) in await member_stems(judge):
            return True
        row = await database.fetch_one(
            _select(saved_matches.c.doc_writer_judge).where(saved_matches.c.match_number == key)
        )
        writer = str(row["doc_writer_judge"] or "").strip() if row is not None else ""
        return bool(writer) and same_judge_number(writer, judge)
    except Exception:  # noqa: BLE001 - brak pewności = brak prawa
        logger.warning("protokół PDF: nie sprawdzono prawa do klucza meczu ręcznego", exc_info=True)
        return False


async def _with_exam_overlay(data_json: Dict[str, Any], judge_id: str = "") -> Dict[str, Any]:
    """Blob DO WYDRUKU z nałożonymi wpisami badań z overlaya.

    Telefon generuje protokół ze SWOJEGO stanu, a ten o awansie z bazy związku
    (`proel_exams`) ani o potwierdzeniu z drugiego urządzenia nie musi jeszcze
    wiedzieć. Overlay jest źródłem prawdy o badaniach - nakładamy więc jego
    wpisy na karty zawodników przed rysowaniem ptaszków, dokładnie tak, jak
    robi to zapis bloba. TYLKO badania: reszta overlaya nie ma prawa podmieniać
    tego, co sędzia widzi na ekranie i co podpisał odciskiem stanu.

    Dwie odmowy, obie twarde: ćwiczenie i mecz testowy nie dostają cudzych
    badań spod prawdziwego numeru, a wiersz stanu innego meczu o tym samym
    numerze (inny sezon) jest cudzy - ten sam guard, co przy zapisie bloba.
    Wszystko best-effort: protokół jest ważniejszy od swojej dekoracji.
    """
    mc = data_json.get("matchConfig") if isinstance(data_json, dict) else None
    if not isinstance(mc, dict):
        return data_json
    if blob_is_training(data_json):
        return data_json
    number = str(mc.get("matchNumber") or "").strip()
    if not number:
        return data_json
    # Mecz ręczny leży pod własnym kluczem (M-<tuleja>/<numer>), a nie pod numerem z wydruku.
    from app.proel_match_key import is_shared_key as _is_shared_key

    explicit_key = str(mc.get("proelKey") or "").strip()
    if _is_shared_key(explicit_key):
        if not await _may_read_shared_key(explicit_key, judge_id):
            return data_json  # cudzy klucz M-: bez nakładki, protokół drukuje się ze stanu sędziego
        number = explicit_key
    try:
        from sqlalchemy import select as _select

        from app.db import database, proel_match_state
        from app.proel_fields import project
        from app.proel_match_key import match_id_conflict

        row = await database.fetch_one(
            _select(proel_match_state.c.fields_json, proel_match_state.c.zprp_match_id).where(
                proel_match_state.c.match_number == number
            )
        )
        if row is None:
            return data_json
        if match_id_conflict(str(row["zprp_match_id"] or ""), _zprp_match_id(data_json)):
            return data_json
        overlay = row["fields_json"]
        if not isinstance(overlay, dict):
            return data_json
        exams = {path: entry for path, entry in overlay.items() if str(path).startswith("exam.")}
        if not exams:
            return data_json
        return project(exams, copy.deepcopy(data_json))
    except Exception:  # noqa: BLE001
        logger.warning("protokół PDF: nie nałożono overlaya badań", exc_info=True)
        return data_json


async def _render_protocol_pdf(
    data_json: Dict[str, Any],
    *,
    generated_by: str,
    generated_at: str,
    audit_code: str = "",
    admin_note: str = "",
    match_id: str = "",
    footer: str = "",
) -> Tuple[str, str, Dict[str, Any]]:
    """
    SAM wydruk protokolu: szablon XLSX -> wypelnienie -> PDF przez LibreOffice.

    Zwraca (katalog roboczy, sciezka PDF, rdzen meczu). Bez dziennika, podpisu
    i zapisu do pobrania - to robi wolajacy. Wydzielone, zeby Scorekeeper mode
    drukowal ten sam protokol bez wpisow w dzienniku protokolow sedziow.
    `footer` podmienia stopke "Wygenerowano automatycznie przez...".
    """
    core = _get_match_core(data_json)
    has_second_delegate = bool(core.get("delegate2"))

    # Drugi delegat ma własny, dodatkowy wiersz w oficjalnym wzorze. Zwykły
    # mecz nadal korzysta z dotychczasowego pliku, więc jego układ i wydruk
    # pozostają bit po bicie po staremu.
    template_name = _protocol_template_name(core)
    template_path = SysPath(__file__).resolve().parent / "templates" / template_name
    if not template_path.exists():
        raise HTTPException(
            500,
            f"Brak szablonu XLSX: {template_path}. Umieść plik w app/templates/{template_name} i dodaj do repo.",
        )

    half_ms = core["halfTimeMin"] * 60 * 1000
    ot_events = _overtime_events(data_json)

    # penalties totals
    pen = data_json.get("penaltyStats") or {}
    pen_h = pen.get("host") or {}
    pen_g = pen.get("guest") or {}
    pk_host_total = _safe_int(pen_h.get("total"), 0)
    pk_host_goals = _safe_int(pen_h.get("goals"), 0)
    pk_guest_total = _safe_int(pen_g.get("total"), 0)
    pk_guest_goals = _safe_int(pen_g.get("goals"), 0)

    # timeouts
    tt = data_json.get("teamTimeouts") or {}
    tt_host = tt.get("host") or {}
    tt_guest = tt.get("guest") or {}

    # players stats
    host_stats = _player_stats_map(data_json, "host")
    guest_stats = _player_stats_map(data_json, "guest")
    host_names = _player_fullname_map_from_cards(core.get("hostPlayerCards") or [])
    guest_names = _player_fullname_map_from_cards(core.get("guestPlayerCards") or [])

    if not host_names:
        host_names = _player_fullname_map_from_stats(host_stats)
    if not guest_names:
        guest_names = _player_fullname_map_from_stats(guest_stats)

    # Badania lekarskie — pusta mapa dla starszych wersji aplikacji.
    exam_requirement = exam_requirement_for_code(core["matchNumber"])
    host_exams = _player_exam_map_from_cards(
        core.get("hostPlayerCards") or [], exam_requirement
    )
    guest_exams = _player_exam_map_from_cards(
        core.get("guestPlayerCards") or [], exam_requirement
    )
    host_struck = _struck_numbers_from_cards(core.get("hostPlayerCards") or [])
    guest_struck = _struck_numbers_from_cards(core.get("guestPlayerCards") or [])

    host_comp_names = _companion_fullname_map(core.get("hostCompanions") or [])
    guest_comp_names = _companion_fullname_map(core.get("guestCompanions") or [])

    host_comp_meta = _companion_meta_map(core.get("hostCompanions") or [])
    guest_comp_meta = _companion_meta_map(core.get("guestCompanions") or [])

    # Przebieg meczu jako drugie źródło kar ławki - patrz `_companion_events_penalties`.
    comp_events = _companion_events_penalties(data_json)
    host_comp_pen = _companion_penalty_strings(
        core.get("hostCompanions") or [], comp_events.get("host")
    )
    guest_comp_pen = _companion_penalty_strings(
        core.get("guestCompanions") or [], comp_events.get("guest")
    )

    # winner (A/B) – przy remisie rozstrzygamy z penaltyScore
    winner = ""
    if core["scoreHost"] > core["scoreGuest"]:
        winner = "A"
    elif core["scoreGuest"] > core["scoreHost"]:
        winner = "B"
    else:
        ph, pg = _parse_penalty_score(data_json.get("penaltyScore") or "")
        if ph > pg:
            winner = "A"
        elif pg > ph:
            winner = "B"
        else:
            winner = ""  # jeśli brak/niepoprawny penaltyScore


    td = tempfile.mkdtemp(prefix="protocol_")  # ✅ nie usuwa się samo
    safe_code = re.sub(r"[^0-9A-Za-z_-]+", "_", (core.get("matchNumber") or "mecz"))
    filled_xlsx = os.path.join(td, f"protocol_{safe_code}.xlsx")

    wb = load_workbook(str(template_path))

    # 🔥 kluczowe: zanim cokolwiek zapiszesz / skopiujesz arkusze, rehydratacja obrazów
    media = _load_template_media_bytes(str(template_path))
    _rehydrate_images_in_workbook(wb, media)

    # Szablon ma dołożoną kolumnę ptaszków przed dawną kolumną A, więc
    # adresujemy arkusz przez nakładkę. `ws_raw` jest potrzebny wszędzie
    # tam, gdzie liczą się współrzędne fizyczne: kopiowanie arkuszy,
    # przenoszenie obrazków i wstawianie samych ptaszków.
    ws_raw = wb.active
    _configure_protocol_page(
        ws_raw, has_second_delegate=has_second_delegate
    )
    ws = ShiftedWS(ws_raw)

    # --- extras (NOWE POLA Z data_json) ---
    mc = data_json.get("matchConfig") or {}
    extras = mc.get("extras") or {}

    # --- detailed referee notes (last page) ---
    detailed_notes = bool(extras.get("detailedRefereeNotes")) if extras.get("detailedRefereeNotes") is not None else False
    detailed_notes_text = (extras.get("detailedRefereeNotesText") or "").strip()

    needs_detailed_notes_page = bool(detailed_notes and detailed_notes_text != "")

    # data/godzina
    ws["AB8"].value = _fmt_date_ddmmyyyy(extras.get("matchDate"))
    ws["AH8"].value = _fmt_time_hhmm(extras.get("matchTime"))

    # medyk
    medic = extras.get("medic") or {}
    ws["U57"].value = (medic.get("fullName") or "").strip()
    ws["U58"].value = (medic.get("number") or "").strip()
    # Rola z wielkiej litery: aplikacja trzyma ją małymi („ratownik
    # medyczny"), ale na ekranie i na protokole pokazuje jako nazwę własną
    # rubryki. Pusta rola zostawia rubrykę pustą - medyk bywa nieobecny,
    # a kreska sugerowałaby, że ktoś tu jest bez wpisanej funkcji.
    medic_role = (medic.get("role") or "").strip()
    ws[MEDIC_ROLE_CELL].value = (
        medic_role[:1].upper() + medic_role[1:] if medic_role else ""
    )

    # widzowie / pojemność
    ws["G58"].value = extras.get("spectatorsCount") if extras.get("spectatorsCount") is not None else ""
    ws["Q58"].value = extras.get("venueCapacity") if extras.get("venueCapacity") is not None else ""

    # szczegółowe uwagi sędziów: brak -> O57, verte -> S57
    ws["O57"].value = "X" if not detailed_notes else ""
    ws["S57"].value = "X" if detailed_notes else ""

    # rejestracja zawodów: tak -> O59, nie -> S59
    event_reg = bool(extras.get("eventRegistration")) if extras.get("eventRegistration") is not None else False
    ws["O59"].value = "X" if event_reg else ""
    ws["S59"].value = "X" if not event_reg else ""

    # dodatkowy raport: tak -> O60, nie -> S60
    extra_report = bool(extras.get("extraReport")) if extras.get("extraReport") is not None else False
    ws["O60"].value = "X" if extra_report else ""
    ws["S60"].value = "X" if not extra_report else ""

    # miejscowości sędziów (W62..W66)
    officials = extras.get("officials") or {}

    _set_cell_fallback(ws, "W62", (officials.get("referee1") or {}).get("city"), OFFICIAL_CITY_FALLBACK)
    _set_cell_fallback(ws, "W63", (officials.get("referee2") or {}).get("city"), OFFICIAL_CITY_FALLBACK)
    _set_cell_fallback(ws, "W64", (officials.get("secretary") or {}).get("city"), OFFICIAL_CITY_FALLBACK)
    _set_cell_fallback(ws, "W65", (officials.get("timekeeper") or {}).get("city"), OFFICIAL_CITY_FALLBACK)
    _set_cell_fallback(ws, "W66", (officials.get("delegate") or {}).get("city"), OFFICIAL_CITY_FALLBACK)
    if has_second_delegate:
        _set_cell_fallback(ws, "W67", (officials.get("delegate2") or {}).get("city"), OFFICIAL_CITY_FALLBACK)

    # --- SIGNATURES (PNG z backendu) ---
    # 1) podpisy drużyn
    host_sig_url = _full_static_url(extras.get("hostTeamSignature") or "")
    guest_sig_url = _full_static_url(extras.get("guestTeamSignature") or "")

    host_sig_bytes = await _fetch_png_bytes(host_sig_url)
    guest_sig_bytes = await _fetch_png_bytes(guest_sig_url)

    _add_signature_image(
        ws,
        image_bytes=host_sig_bytes,
        anchor_cell=SIGN_ANCHORS["hostTeamSignature"],
        max_width_px=74,
        max_height_px=41,
    )
    _add_signature_image(
        ws,
        image_bytes=guest_sig_bytes,
        anchor_cell=SIGN_ANCHORS["guestTeamSignature"],
        max_width_px=74,
        max_height_px=41,
    )

    # 2) podpis medyka
    medic_sig_url = _full_static_url((medic.get("signature") or "").strip())
    medic_sig_bytes = await _fetch_png_bytes(medic_sig_url)
    _add_signature_image(
        ws,
        image_bytes=medic_sig_bytes,
        anchor_cell=SIGN_ANCHORS["medic"],
        max_width_px=112,
        max_height_px=37,
    )

    # 3) podpisy officials
    def _off_sig_url(key: str) -> str:
        return _full_static_url((((officials.get(key) or {}).get("signature")) or "").strip())

    official_sig_bytes: Dict[str, bytes] = {}

    signature_roles = ["referee1", "referee2", "secretary", "timekeeper", "delegate"]
    if has_second_delegate:
        signature_roles.append("delegate2")
    for key in signature_roles:
        url = _off_sig_url(key)
        blob = await _fetch_png_bytes(url)
        official_sig_bytes[key] = blob or b""

        # Ramka podpisu sędziego, liczona z rubryki w szablonie, a nie
        # na oko: AH..AL to pięć kolumn po 1,332 znaku, czyli 5 x 16 px.
        # Ta sama arytmetyka trzyma ramkę medyka (AA..AG = 7 x 16 = 112).
        # Rubryka urosła z trzech kolumn na pięć, więc szerokość idzie z
        # 60 na 80 px - dokładnie tyle, ile jest miejsca, ani piksela
        # w blok RZUTÓW KARNYCH zaczynający się w AM.
        #
        # Wysokość podnosimy razem z nią i to ona zwykle decyduje:
        # `_add_signature_image` skaluje proporcjonalnie, a podpis po
        # obcięciu marginesów (`_trim_ink_margins`) jest przeważnie
        # węższy niż 5:1. Przy 16 px szerokie 80 px zostawałoby puste.
        # Wiersz oficjela ma 17,6-19,2 px, więc 18 px wypełnia go bez
        # wchodzenia w wiersz niżej.
        ok = _add_signature_image(
            ws,
            image_bytes=blob,
            anchor_cell=SIGN_ANCHORS[key],
            max_width_px=OFFICIAL_SIGN_MAX_W_PX,
            max_height_px=OFFICIAL_SIGN_MAX_H_PX,
        )

        if not ok:
            ws[SIGN_ANCHORS[key]].value = OFFICIAL_SIGN_FALLBACK


    # --- header mapping ---
    ws["AY1"].value = core["matchNumber"]
    ws["AL4"].value = core.get("venueAddress") or ""
    ws["C4"].value = core["hostName"]
    ws["C7"].value = core["guestName"]
    # Nazwa drużyny w wierszach 9 i 33: scalenie zaczyna się od fizycznej
    # kolumny D (logicznie C), tuż za etykietą „A (nazwa)" w B:C - bliżej
    # lewej krawędzi niż dawne E:U. Szablony mają to scalenie od 2026-09-07.
    ws["C9"].value = core["hostName"]
    ws["C33"].value = core["guestName"]

    # Kratka „ZAWODY": rodzaj rozgrywek, wiek i płeć z numeru meczu, a gdy
    # numer nie ma litery płci - ze składów obu drużyn. Adresy fizyczne,
    # stąd `ws_raw`. Nierozpoznany numer zostawia kratkę pustą jak dotąd.
    _mark_protocol_header(
        ws_raw,
        match_number=core["matchNumber"],
        player_names=[*host_names.values(), *guest_names.values()],
    )

    ws["AL6"].value = str(core["scoreHost"])
    ws["AQ6"].value = str(core["scoreGuest"])
    ws["AU6"].value = str(core["halfScoreHost"])
    ws["AY6"].value = str(core["halfScoreGuest"])
    ws["BB6"].value = winner

    # --- timeouts mapping ---
    _place_timeouts(ws, team_timeouts=tt_host, half_ms=half_ms, is_host=True)
    _place_timeouts(ws, team_timeouts=tt_guest, half_ms=half_ms, is_host=False)

    # --- penalties totals ---
    ws["AN61"].value = str(pk_host_total)
    ws["AR61"].value = str(pk_host_goals)
    ws["AY61"].value = str(pk_guest_total)
    ws["BC61"].value = str(pk_guest_goals)

    # --- players numbers + stats ---
    # UWAGA: ptaszki wstawiamy TU, czyli PRZED wb.copy_worksheet niżej —
    # dzięki temu _copy_images_safe przeniesie je na stronę 2 i na stronę
    # rzutów karnych. Przeniesienie tego bloku poniżej kopiowania sprawi,
    # że ptaszki znikną z kolejnych stron.
    _fill_players_block(
        ws,
        players=core["hostPlayers"],
        stats_by_number=host_stats,
        fullnames_by_number=host_names,
        start_row=HOST_PLAYER_START_ROW,
        end_row=HOST_PLAYER_END_ROW,
        exam_by_number=host_exams,
        mark_ws=ws_raw,
        max_minute=core["halfTimeMin"] * 2 + 10 * len(ot_events),
        struck_numbers=host_struck,
    )
    _fill_players_block(
        ws,
        players=core["guestPlayers"],
        stats_by_number=guest_stats,
        fullnames_by_number=guest_names,
        start_row=GUEST_PLAYER_START_ROW,
        end_row=GUEST_PLAYER_END_ROW,
        exam_by_number=guest_exams,
        mark_ws=ws_raw,
        max_minute=core["halfTimeMin"] * 2 + 10 * len(ot_events),
        struck_numbers=guest_struck,
    )

    # Osoby towarzyszące gospodarzy
    ws["B27"].value  = host_comp_names.get("A", "")
    ws["K27"].value  = host_comp_names.get("B", "")
    ws["R27"].value  = host_comp_names.get("C", "")
    ws["Y27"].value  = host_comp_names.get("D", "")
    ws["AF27"].value = host_comp_names.get("E", "")

    # Osoby towarzyszące gości
    ws["B51"].value  = guest_comp_names.get("A", "")
    ws["K51"].value  = guest_comp_names.get("B", "")
    ws["R51"].value  = guest_comp_names.get("C", "")
    ws["Y51"].value  = guest_comp_names.get("D", "")
    ws["AF51"].value = guest_comp_names.get("E", "")

    # =========================
    # FUNKCJA + LICENCJA osób towarzyszących
    # (wg Twojego mapowania komórek)
    # =========================

    # GOSPODARZE:
    # A: function A28, license A29
    ws["A28"].value  = host_comp_meta.get("A", {}).get("function", "")
    ws["A29"].value  = host_comp_meta.get("A", {}).get("license", "")

    # B: function J28, license J29
    ws["J28"].value  = host_comp_meta.get("B", {}).get("function", "")
    ws["J29"].value  = host_comp_meta.get("B", {}).get("license", "")

    # C: function Q28, license Q29
    ws["Q28"].value  = host_comp_meta.get("C", {}).get("function", "")
    ws["Q29"].value  = host_comp_meta.get("C", {}).get("license", "")

    # D: function X28, license X29
    ws["X28"].value  = host_comp_meta.get("D", {}).get("function", "")
    ws["X29"].value  = host_comp_meta.get("D", {}).get("license", "")

    # E: function AE28, license AE29
    ws["AE28"].value = host_comp_meta.get("E", {}).get("function", "")
    ws["AE29"].value = host_comp_meta.get("E", {}).get("license", "")


    # GOŚCIE:
    # A: function A52, license A53
    ws["A52"].value  = guest_comp_meta.get("A", {}).get("function", "")
    ws["A53"].value  = guest_comp_meta.get("A", {}).get("license", "")

    # B: function J52, license J53
    ws["J52"].value  = guest_comp_meta.get("B", {}).get("function", "")
    ws["J53"].value  = guest_comp_meta.get("B", {}).get("license", "")

    # C: function Q52, license Q53
    ws["Q52"].value  = guest_comp_meta.get("C", {}).get("function", "")
    ws["Q53"].value  = guest_comp_meta.get("C", {}).get("license", "")

    # D: function X52, license X53
    ws["X52"].value  = guest_comp_meta.get("D", {}).get("function", "")
    ws["X53"].value  = guest_comp_meta.get("D", {}).get("license", "")

    # E: function AE52, license AE53
    ws["AE52"].value = guest_comp_meta.get("E", {}).get("function", "")
    ws["AE53"].value = guest_comp_meta.get("E", {}).get("license", "")


    # --- Kary osób towarzyszących (format: U/2'/D - MM:SS) ---

    # HOST A..E (row 30)
    ws["A30"].value  = host_comp_pen.get("A", {}).get("warn", "---")
    ws["D30"].value  = host_comp_pen.get("A", {}).get("p2", "---")
    ws["G30"].value  = host_comp_pen.get("A", {}).get("disq", "---")

    ws["J30"].value  = host_comp_pen.get("B", {}).get("warn", "---")
    ws["L30"].value  = host_comp_pen.get("B", {}).get("p2", "---")
    ws["O30"].value  = host_comp_pen.get("B", {}).get("disq", "---")

    ws["Q30"].value  = host_comp_pen.get("C", {}).get("warn", "---")
    ws["S30"].value  = host_comp_pen.get("C", {}).get("p2", "---")
    ws["V30"].value  = host_comp_pen.get("C", {}).get("disq", "---")

    ws["X30"].value  = host_comp_pen.get("D", {}).get("warn", "---")
    ws["Z30"].value  = host_comp_pen.get("D", {}).get("p2", "---")
    ws["AC30"].value = host_comp_pen.get("D", {}).get("disq", "---")

    ws["AE30"].value = host_comp_pen.get("E", {}).get("warn", "---")
    ws["AH30"].value = host_comp_pen.get("E", {}).get("p2", "---")
    ws["AJ30"].value = host_comp_pen.get("E", {}).get("disq", "---")

    # GUEST A..E (row 54)
    ws["A54"].value  = guest_comp_pen.get("A", {}).get("warn", "---")
    ws["D54"].value  = guest_comp_pen.get("A", {}).get("p2", "---")
    ws["G54"].value  = guest_comp_pen.get("A", {}).get("disq", "---")

    ws["J54"].value  = guest_comp_pen.get("B", {}).get("warn", "---")
    ws["L54"].value  = guest_comp_pen.get("B", {}).get("p2", "---")
    ws["O54"].value  = guest_comp_pen.get("B", {}).get("disq", "---")

    ws["Q54"].value  = guest_comp_pen.get("C", {}).get("warn", "---")
    ws["S54"].value  = guest_comp_pen.get("C", {}).get("p2", "---")
    ws["V54"].value  = guest_comp_pen.get("C", {}).get("disq", "---")

    ws["X54"].value  = guest_comp_pen.get("D", {}).get("warn", "---")
    ws["Z54"].value  = guest_comp_pen.get("D", {}).get("p2", "---")
    ws["AC54"].value = guest_comp_pen.get("D", {}).get("disq", "---")

    ws["AE54"].value = guest_comp_pen.get("E", {}).get("warn", "---")
    ws["AH54"].value = guest_comp_pen.get("E", {}).get("p2", "---")
    ws["AJ54"].value = guest_comp_pen.get("E", {}).get("disq", "---")

    # --- Companion crossouts (B-E) if empty ---
    _apply_companion_crossouts(
        ws,
        host_names=host_comp_names,
        host_meta=host_comp_meta,
        host_pen=host_comp_pen,
        guest_names=guest_comp_names,
        guest_meta=guest_comp_meta,
        guest_pen=guest_comp_pen,
    )

    # Sędziowie
    _set_cell_fallback(ws, "I62", core.get("referee1"), OFFICIAL_NAME_FALLBACK)
    _set_cell_fallback(ws, "I63", core.get("referee2"), OFFICIAL_NAME_FALLBACK)
    _set_cell_fallback(ws, "I64", core.get("secretary"), OFFICIAL_NAME_FALLBACK)
    _set_cell_fallback(ws, "I65", core.get("timekeeper"), OFFICIAL_NAME_FALLBACK)
    _set_cell_fallback(ws, "I66", core.get("delegate"), OFFICIAL_NAME_FALLBACK)
    if has_second_delegate:
        _set_cell_fallback(ws, "I67", core.get("delegate2"), OFFICIAL_NAME_FALLBACK)

    # --- timeline (match events) + optional pages (overflow + shootout) ---
    evs1, evs2 = _extract_timeline_events(data_json)
    needs_timeline_page2 = (len(evs1) > TIMELINE_MAX_ROWS) or (len(evs2) > TIMELINE_MAX_ROWS)

    needs_shootout_page = _shootout_needed(data_json)

    # Tworzymy listę stron (arkuszy) w kolejności: 1, (2 - overflow), (shootout), (UWAGI - zawsze ostatnie jeśli warunek)
    pages = [ws]

    ws2 = None
    if needs_timeline_page2:
        ws2_raw = wb.copy_worksheet(ws_raw)
        _copy_images_safe(ws_raw, ws2_raw)
        try:
            ws2_raw.title = "Strona 2"
        except Exception:
            pass
        ws2 = ShiftedWS(ws2_raw)
        pages.append(ws2)

    # Dogrywka: kartka na każdy rozegrany etap, przed rzutami karnymi.
    ot_pages: List[Tuple[int, Any, Any]] = []
    for stage in ot_events:
        ws_ot_raw = wb.copy_worksheet(ws_raw)
        _copy_images_safe(ws_raw, ws_ot_raw)
        try:
            ws_ot_raw.title = "Dogrywka %d" % stage
        except Exception:
            pass
        ws_ot = ShiftedWS(ws_ot_raw)
        ot_pages.append((stage, ws_ot, ws_ot_raw))
        pages.append(ws_ot)

    ws_shoot = None
    if needs_shootout_page:
        ws_shoot_raw = wb.copy_worksheet(ws_raw)
        _copy_images_safe(ws_raw, ws_shoot_raw)
        try:
            ws_shoot_raw.title = "Rzuty karne"
        except Exception:
            pass
        ws_shoot = ShiftedWS(ws_shoot_raw)
        pages.append(ws_shoot)

    ws_notes = None
    notes_header_rows: List[int] = []
    if needs_detailed_notes_page:
        date_ddmmyyyy = _fmt_date_ddmmyyyy(extras.get("matchDate") or "")
        place = _notes_place(core)

        # preferuj dane z extras.officials (bo tam masz fullName + signature)
        ref1_name = ((officials.get("referee1") or {}).get("fullName") or core.get("referee1") or "").strip()
        ref2_name = ((officials.get("referee2") or {}).get("fullName") or core.get("referee2") or "").strip()

        ref1_sig = official_sig_bytes.get("referee1", b"")
        ref2_sig = official_sig_bytes.get("referee2", b"")

        # Numery stron znamy dopiero po zbudowaniu wszystkich arkuszy, a
        # sama strona uwag może zająć więcej niż jedną kartkę - dlatego
        # helper oddaje wiersze nagłówków, a wpisujemy w nie numery niżej.
        ws_notes, notes_header_rows = _create_detailed_notes_sheet(
            wb,
            date_ddmmyyyy=date_ddmmyyyy,
            place=place,
            notes_text=detailed_notes_text,
            referee1_name=ref1_name,
            referee2_name=ref2_name,
            referee1_sig_bytes=ref1_sig,
            referee2_sig_bytes=ref2_sig,
        )
        pages.append(ws_notes)

    # 1) Numeracja stron. Arkusz uwag NIE jest jedną stroną - przy długim
    #    opisie rozlewa się na kilka kartek, więc do sumy wchodzi tyle
    #    stron, ile nagłówków w nim postawiliśmy.
    notes_pages = len(notes_header_rows)
    protocol_pages = len(pages) - (1 if ws_notes is not None else 0)
    total_pages = protocol_pages + notes_pages

    # Arkusze protokołu: AQ2 = STRONA X/N (jak dotychczas)
    # Kartki dogrywki i - gdy dogrywka była - karnych mówią w nawiasie, czym są.
    page_kind = {id(p): OT_STAGE_NAMES.get(st, "DOGRYWKA") for st, p, _ in ot_pages}
    if ot_pages and ws_shoot is not None:
        page_kind[id(ws_shoot)] = "RZUTY KARNE"
    if total_pages > 1:
        for i, p in enumerate(pages, start=1):
            if p is ws_notes:
                continue
            kind = page_kind.get(id(p))
            p["AQ2"].value = f"STRONA {i}/{total_pages}" + (f" ({kind})" if kind else "")
    else:
        ws["AQ2"].value = ""

    # Strony uwag numerujemy dalej, od miejsca, w którym skończył protokół.
    if ws_notes is not None:
        for i, hdr_row in enumerate(notes_header_rows):
            ws_notes.cell(row=hdr_row, column=1).value = (
                f"Strona {protocol_pages + 1 + i}/{total_pages}"
            )

    # 2) Wypełnij przebieg meczu na stronach 1 oraz (opcjonalnie) 2
    if needs_timeline_page2 and ws2 is not None:
        _fill_timeline_pages(
            ws,
            ws2,
            data_json=data_json,
            half_ms=half_ms,
            half_score_host=core["halfScoreHost"],
            half_score_guest=core["halfScoreGuest"],
        )
    else:
        _fill_timeline_pages(
            ws,
            None,
            data_json=data_json,
            half_ms=half_ms,
            half_score_host=core["halfScoreHost"],
            half_score_guest=core["halfScoreGuest"],
        )

    # 2b) Dogrywka: start = wynik po czasie regulaminowym, potem po każdym etapie.
    if ot_pages:
        _reg1, reg2 = _extract_timeline_events(data_json)
        h_at, g_at = _advance_scores_for_events(
            reg2, core["halfScoreHost"], core["halfScoreGuest"]
        )
        for stage, ws_ot, ws_ot_raw in ot_pages:
            first, second = ot_events[stage]
            h_at, g_at = _fill_overtime_page(
                ws_ot, ws_ot_raw, stage=stage, first=first, second=second,
                half_ms=half_ms, start_host=h_at, start_guest=g_at,
            )

    # 3) Jeśli jest strona karnych – podmień przebieg na "RZUTY KARNE"
    if ws_shoot is not None:
        _fill_shootout_page(ws_shoot, data_json=data_json)


    # Nagłówek/stopka DOPIERO tutaj — po wszystkich `copy_worksheet`, żeby
    # objęły też stronę uwag i stronę rzutów karnych.
    _apply_protocol_page_marks(
        wb,
        match_id=match_id,
        generated_by=generated_by,
        generated_at=generated_at,
        audit_code=audit_code,
        admin_note=admin_note,
        footer=footer,
    )

    wb.save(filled_xlsx)

    # --- convert to PDF ---
    # `_convert_xlsx_to_pdf` woła `subprocess.run` na LibreOffice, co blokuje
    # wątek na kilka sekund. Ta funkcja jest `async def`, a serwer startuje
    # jako `uvicorn main:app` BEZ `--workers`, więc jedna pętla zdarzeń
    # obsługuje całą flotę: bez `to_thread` generowanie jednego protokołu
    # zawiesza KAŻDE inne żądanie w tym czasie.
    # Miejsce w kolejce PRZED odpaleniem LibreOffice - patrz `_pdf_slot`.
    async with _pdf_slot():
        pdf_path = await asyncio.to_thread(_convert_xlsx_to_pdf, filled_xlsx, td)
    return td, pdf_path, core


@router.post(
    "/judge/results/protocol/pdf",
    summary="Generuj PDF z protokołu na podstawie data_json (ProEl) i szablonu XLSX",
)
async def generate_protocol_pdf(
    req: ProtocolPdfRequest,
    request: Request,
    x_judge_id: Optional[str] = Header(None, alias="X-Judge-Id"),
    x_installation_id: Optional[str] = Header(None, alias="X-Installation-Id"),
    x_actor_name: Optional[str] = Header(None, alias="X-Actor-Name"),
    x_app_version: Optional[str] = Header(None, alias="X-App-Version"),
    authorization: Optional[str] = Header(None),
    x_elevation: Optional[str] = Header(None, alias="X-Elevation"),
):
    data_json = req.data_json or {}
    if not isinstance(data_json, dict):
        raise HTTPException(400, "data_json musi być obiektem JSON")

    # Tożsamość generującego czytana MIĘKKO, w odróżnieniu od `proel_actor`,
    # który przy braku nagłówków rzuca 401. Wersje aplikacji sprzed tej zmiany
    # ich nie wysyłają, a protokół musi się wygenerować także im — wtedy stopka
    # mówi wprost, że autor jest nieznany, zamiast zmyślać nazwisko.
    # Ten sam resolver co historia meczu: token konta ProEl przed nagłówkami
    # pozostałymi po sędzim BAZY; dla starszych aplikacji także naprawa UTF-8.
    actor = await soft_actor(
        x_judge_id, x_installation_id, x_actor_name,
        authorization=authorization, x_elevation=x_elevation,
    )
    actor_name = actor.name if actor else ""
    actor_judge_id = actor.judge_id if actor else ""
    actor_install = actor.installation_id if actor else ""
    actor_verified = bool(actor and actor.verified)
    if actor_name:
        generated_by = actor_name
    elif actor_judge_id:
        generated_by = "nr %s" % actor_judge_id
    else:
        generated_by = "nieznanego"
    generated_dt = _warsaw_now()
    generated_at = generated_dt.strftime("%d.%m.%Y %H:%M:%S")
    generated_at_iso = generated_dt.isoformat()
    zprp_match_id = _zprp_match_id(data_json)
    match_number = str((data_json.get("matchConfig") or {}).get("matchNumber") or "").strip()
    # Każdy zapis szkoleniowy rozpoznajemy z SAMEGO stanu meczu, a nie z
    # osobnej flagi w żądaniu. Flagę dałoby się podnieść przy prawdziwym
    # protokole i wypisać go z dziennika; znacznik w `matchConfig` jedzie razem
    # z danymi, które i tak trafiają do podpisu, więc kłamstwo kosztowałoby
    # podrobienie całego stanu meczu.
    is_training = blob_is_training(data_json)

    # Ślad audytu liczony PRZED generowaniem: skrót stanu ma opisywać to, co
    # sędzia wysłał, a nie to, co po drodze zrobił z tym generator.
    audit_code = _protocol_audit_code()
    state_bytes = _canonical_json(data_json)
    state_sha256 = _sha256_bytes(state_bytes)
    try:
        signature = _sign_protocol_claim(
            {
                "v": 1,
                "c": audit_code,
                "m": zprp_match_id,
                "n": match_number,
                "j": actor_judge_id,
                "a": actor_name,
                "t": generated_at_iso,
                "s": state_sha256,
            }
        )
    except Exception:
        # Brak/zły RSA_PRIVATE_KEY nie może zatrzymać protokołu — dziennik i tak
        # zapisze stan, tylko bez dowodu działającego bez dostępu do bazy.
        signature = ""
        logger.warning("Nie udało się podpisać protokołu %s", audit_code, exc_info=True)

    # Overlay badań na blob do wydruku - PO policzeniu odcisku stanu, bo odcisk
    # opisuje to, co przysłał sędzia, a nie to, co dołożył serwer.
    data_json = await _with_exam_overlay(data_json, actor_judge_id)

    try:
        td, pdf_path, core = await _render_protocol_pdf(
            data_json,
            generated_by=generated_by,
            generated_at=generated_at,
            audit_code=audit_code,
            admin_note=_admin_approval_note(data_json),
            match_id=zprp_match_id,
        )

        # Znacznik w metadanych, a potem skrót — w tej kolejności, bo liczy się
        # suma kontrolna pliku, który dostanie użytkownik.
        _stamp_pdf_metadata(
            pdf_path,
            code=audit_code,
            signature=signature,
            match_id=zprp_match_id,
            match_number=match_number,
            state_sha256=state_sha256,
            generated_by=generated_by,
            generated_at_iso=generated_at_iso,
        )
        pdf_sha256 = _sha256_file(pdf_path)
        # Treść wydruku zapisujemy TERAZ, na gotowym pliku — to jedyny moment,
        # w którym mamy oryginał w ręku.
        with open(pdf_path, "rb") as _fh:
            pdf_text = _extract_pdf_text(_fh.read())

        await _record_protocol_audit(
            {
                "code": audit_code,
                "match_id": zprp_match_id or None,
                "match_number": match_number or None,
                "judge_id": actor_judge_id or None,
                "actor_name": actor_name or None,
                "installation_id": actor_install or None,
                "verified": actor_verified,
                "state_sha256": state_sha256,
                "pdf_sha256": pdf_sha256,
                "state_gzip": gzip.compress(state_bytes),
                "pdf_text_gzip": (
                    gzip.compress(pdf_text.encode("utf-8")) if pdf_text else None
                ),
                "signature": signature or None,
                "app_version": str(x_app_version or "").strip() or None,
                "client_ip": (request.client.host if request and request.client else None),
                "training": is_training,
                "created_at": generated_dt,
            }
        )

        # Dziennik protokołów przechowuje dowód i stan dokumentu, a dziennik
        # MECZU odpowiada na prostsze pytanie administratora: kto i kiedy
        # wygenerował PDF dla tego spotkania. Oba wpisy powstają dopiero po
        # udanej konwersji i ostemplowaniu gotowego pliku.
        # Dziennik MECZU leży pod kluczem wiersza (`M-…/EHF/1`, `T-…/SSL/1`), nie
        # pod numerem z wydruku: wpis pod gołym numerem wpadał do dziennika
        # innego meczu o tym samym numerze albo ginął.
        _journal_key = str((data_json.get("matchConfig") or {}).get("proelKey") or "").strip()
        if not (_journal_key and (is_shared_key(_journal_key) or is_training_key(_journal_key))):
            _journal_key = match_number
        await log_match_event(
            match_number=_journal_key,
            zprp_match_id=zprp_match_id,
            event="protocol.pdf_generated",
            actor=actor,
            details={"audit_code": audit_code},
            event_key=f"protocol-pdf:{audit_code}",
            app_version=x_app_version,
            ip=(request.client.host if request and request.client else None),
        )

        # Mecz ręczny (klucz `M-`) nie ma ZPRP: PDF zostaje na naszym serwerze,
        # a obsada pobiera go z meczu wspólnego. Szkoleniowych nie trzymamy.
        _shared_key = shared_key_of_blob(data_json)
        if _shared_key and not is_training:
            with open(pdf_path, "rb") as _fh:
                await store_shared_pdf(
                    _shared_key, _fh.read(),
                    filename=_safe_filename_from_match_number(core.get("matchNumber") or "mecz"),
                    audit_code=audit_code, actor_name=actor_name, actor_judge_id=actor_judge_id,
                )

        # przygotuj plik do pobrania po tokenie
        _cleanup_expired_downloads()
        _ensure_download_dir()

        token = str(uuid.uuid4())
        filename = _safe_filename_from_match_number(core.get("matchNumber") or "mecz")

        # zapisujemy finalny plik w /tmp (nie usuwamy go BackgroundTask od razu)
        download_path = os.path.join(DOWNLOAD_DIR, f"{token}.pdf")
        shutil.copyfile(pdf_path, download_path)

        # sprzątnij roboczy katalog po konwersji (xlsx + profile LO)
        shutil.rmtree(td, ignore_errors=True)

        # zwróć link do pobrania
        return {
            "success": True,
            "token": token,
            "filename": filename,
            "download_url": f"/judge/results/protocol/pdf/download/{token}?filename={filename}",
            # Kod audytu wraca do aplikacji świadomie: pozwala sędziemu podać go
            # przy zgłoszeniu („wygenerowałem BZ-…, coś jest nie tak"), zanim
            # ktokolwiek zacznie szukać po numerze meczu i godzinie.
            "audit_code": audit_code,
        }


    except HTTPException:
        raise
    except Exception as e:
        logger.error("generate_protocol_pdf error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail=f"Nie udało się wygenerować PDF: {e}")


# ─────────────────────── dziennik: wgląd dla admina ───────────────────────
#
# Każda trasa niżej ma `dependencies=[Depends(proel_admin_guard)]`: dziennik
# protokołów i sprawdzanie plików to wgląd w CUDZE mecze, a numer sędziego
# admina z nagłówka `X-Judge-Id` jest tylko deklaracją. Bramka żąda jego dowodu
# (token BAZY w `X-Admin-Token`, sesja podniesiona albo token konta ProEl -
# `app/proel_admin_guard.py`), a odmowę 403 dla nie-admina wystawia dalej
# `_require_protocol_admin`.


async def _require_protocol_admin(actor) -> None:
    from app.proel_auth import is_admin

    if not await is_admin(actor.judge_id):
        raise HTTPException(403, detail={"code": "ADMIN_REQUIRED", "message": "Brak uprawnień"})


def _audit_public(row: Any) -> Dict[str, Any]:
    """
    Wpis dziennika w postaci nadającej się do JSON-a.

    Spakowane blob-y wypadają w całości: stan wydajemy osobnym endpointem i
    tylko na żądanie, a treść wydruku służy wyłącznie do porównania po stronie
    serwera.

    Zamiatanie po TYPIE, nie po nazwie, jest tu celowe. Wersja wymieniająca
    kolumny z nazwy przepuściła `pdf_text_gzip` dodane później i wywracała
    KAŻDĄ odpowiedź dziennika błędem 500: FastAPI serializuje `bytes` przez
    `.decode()`, a gzip zaczyna się od bajtu, którego UTF-8 nie zna. Padał
    wtedy nie tylko podgląd wpisu, ale i lista — czyli całe okno dziennika.
    """
    d = dict(row)
    for key, value in list(d.items()):
        if isinstance(value, (bytes, bytearray, memoryview)):
            d.pop(key, None)
    created = d.get("created_at")
    if hasattr(created, "isoformat"):
        d["created_at"] = created.isoformat()
    return d


@router.get(
    "/judge/results/protocol/audit/{code}",
    summary="[admin] Wpis dziennika generowania protokołu (kto, kiedy, jaki stan)",
    dependencies=[Depends(proel_admin_guard)],
)
async def protocol_audit_entry(
    code: str = ApiPath(...),
    actor=Depends(proel_actor),
):
    await _require_protocol_admin(actor)
    from sqlalchemy import select as _select

    from app.db import database, protocol_audit

    row = await database.fetch_one(
        _select(protocol_audit).where(protocol_audit.c.code == code.strip().upper())
    )
    if row is None:
        raise HTTPException(404, "Nie ma takiego kodu w dzienniku")

    out = _audit_public(row)
    ok, claim = _verify_protocol_signature(str(row["signature"] or ""))
    out["signature_valid"] = ok
    out["signature_claim"] = claim
    return out


@router.get(
    "/judge/results/protocol/audit",
    summary="[admin] Historia generowania protokołów (po meczu lub sędzim)",
    dependencies=[Depends(proel_admin_guard)],
)
async def protocol_audit_list(
    match: Optional[str] = Query(None, description="IdZawody albo numer meczu (dokładnie)"),
    judge_id: Optional[str] = Query(None),
    pdf_sha256: Optional[str] = Query(None, description="Skrót pliku, gdy metadane wyczyszczono"),
    q: Optional[str] = Query(None, description="Szukaj w kodzie, meczu, nazwisku"),
    limit: int = Query(50, ge=1, le=500),
    actor=Depends(proel_actor),
):
    await _require_protocol_admin(actor)
    from sqlalchemy import func as _func, or_, select as _select

    from app.db import database, protocol_audit

    query = _select(protocol_audit)
    m = str(match or "").strip()
    if m:
        query = query.where(
            or_(protocol_audit.c.match_id == m, protocol_audit.c.match_number == m)
        )
    if judge_id:
        query = query.where(protocol_audit.c.judge_id == str(judge_id).strip())
    if pdf_sha256:
        query = query.where(protocol_audit.c.pdf_sha256 == str(pdf_sha256).strip().lower())

    # Szukanie tekstowe po stronie bazy, a nie filtrowanie doładowanej strony:
    # inaczej „znajdź mi wszystko od tego sędziego" działałoby wyłącznie w
    # obrębie ostatnich 50 wpisów i po cichu gubiło starsze.
    text_q = str(q or "").strip().lower()
    if text_q:
        like = "%%%s%%" % text_q
        query = query.where(
            or_(
                _func.lower(protocol_audit.c.code).like(like),
                _func.lower(protocol_audit.c.match_number).like(like),
                _func.lower(protocol_audit.c.match_id).like(like),
                _func.lower(protocol_audit.c.actor_name).like(like),
                _func.lower(protocol_audit.c.judge_id).like(like),
            )
        )

    rows = await database.fetch_all(
        query.order_by(protocol_audit.c.created_at.desc()).limit(limit)
    )
    return {"count": len(rows), "items": [_audit_public(r) for r in rows]}


@router.get(
    "/judge/results/protocol/audit/{code}/state",
    summary="[admin] Stan meczu, z którego powstał ten protokół (do odtworzenia)",
    dependencies=[Depends(proel_admin_guard)],
)
async def protocol_audit_state(
    code: str = ApiPath(...),
    actor=Depends(proel_actor),
):
    """
    Zwraca dokładnie ten `data_json`, który przyszedł z aplikacji. Wysłany z
    powrotem na `POST /judge/results/protocol/pdf` odtwarza protokół co do
    treści — stopka i kod audytu będą inne, i tak ma być: kopia ma dać się
    odróżnić od oryginału.
    """
    await _require_protocol_admin(actor)
    from sqlalchemy import select as _select

    from app.db import database, protocol_audit

    row = await database.fetch_one(
        _select(protocol_audit).where(protocol_audit.c.code == code.strip().upper())
    )
    if row is None:
        raise HTTPException(404, "Nie ma takiego kodu w dzienniku")

    raw = gzip.decompress(row["state_gzip"])
    return {
        "code": row["code"],
        "state_sha256": row["state_sha256"],
        "matches_stored_hash": _sha256_bytes(raw) == row["state_sha256"],
        "data_json": json.loads(raw.decode("utf-8")),
    }


class ProtocolVerifyRequest(BaseModel):
    signature: str
    pdf_sha256: Optional[str] = None


@router.post(
    "/judge/results/protocol/verify",
    summary="[admin] Sprawdź podpis protokołu (i czy plik jest tym z dziennika)",
    dependencies=[Depends(proel_admin_guard)],
)
async def protocol_verify(
    req: ProtocolVerifyRequest,
    actor=Depends(proel_actor),
):
    await _require_protocol_admin(actor)
    ok, claim = _verify_protocol_signature(req.signature)

    out: Dict[str, Any] = {"signature_valid": ok, "claim": claim}
    code = str(claim.get("c") or "").strip()
    if not code:
        return out

    from sqlalchemy import select as _select

    from app.db import database, protocol_audit

    row = await database.fetch_one(
        _select(protocol_audit).where(protocol_audit.c.code == code)
    )
    if row is None:
        out["known_in_ledger"] = False
        return out

    out["known_in_ledger"] = True
    out["entry"] = _audit_public(row)
    # Rozróżnienie, na którym wszystko stoi: podpis mówi „to nasz plik dla tego
    # stanu", a skrót — „to TEN egzemplarz, nikt go po drodze nie tknął".
    out["state_matches_ledger"] = str(claim.get("s") or "") == str(row["state_sha256"] or "")
    if req.pdf_sha256:
        out["pdf_matches_ledger"] = (
            str(req.pdf_sha256).strip().lower() == str(row["pdf_sha256"] or "").lower()
        )
    return out


_PDF_MARK_RE = {
    "code": re.compile(r"BazaCode=([^;\s]+)"),
    "signature": re.compile(r"BazaSig=([^;\s]+)"),
    "state_sha256": re.compile(r"BazaState=([0-9a-fA-F]+)"),
}
_XMP_MARK_RE = re.compile(r"<baza:(\w+)>(.*?)</baza:\1>", re.S)


def _extract_pdf_marks(data: bytes) -> Dict[str, str]:
    """
    Wyciąga znacznik z metadanych PDF-a — z `/Info` i z XMP naraz.

    Dwa miejsca, bo przeżywają różne rzeczy: `keywords` zachowuje większość
    narzędzi, XMP bywa jedynym, co zostaje po konwersji, która `/Info` gubi.
    Bierzemy pierwszą niepustą wartość z każdego pola.
    """
    out: Dict[str, str] = {}
    try:
        import fitz  # pymupdf
    except Exception:
        return out

    try:
        doc = fitz.open(stream=data, filetype="pdf")
    except Exception:
        return out

    try:
        blob = " ".join(
            str(v or "") for v in (doc.metadata or {}).values()
        )
        for key, rx in _PDF_MARK_RE.items():
            m = rx.search(blob)
            if m:
                out[key] = m.group(1)

        try:
            xmp = doc.get_xml_metadata() or ""
        except Exception:
            xmp = ""
        for key, value in _XMP_MARK_RE.findall(xmp):
            mapped = {"stateSha256": "state_sha256"}.get(key, key)
            if mapped in ("code", "signature", "state_sha256") and not out.get(mapped):
                out[mapped] = value.strip()
    finally:
        try:
            doc.close()
        except Exception:
            pass
    return out


@router.post(
    "/judge/results/protocol/verify-file",
    summary="[admin] Sprawdź plik PDF protokołu — znacznik, podpis i zgodność z dziennikiem",
    dependencies=[Depends(proel_admin_guard)],
)
async def protocol_verify_file(
    file: UploadFile = File(..., description="Plik PDF protokołu"),
    actor=Depends(proel_actor),
):
    """
    Weryfikacja od strony pliku, a nie wklejonego tokenu.

    Robi trzy rzeczy naraz, których wklejanie podpisu z ręki nie potrafi:
      • czyta znacznik samo, więc nikt nie musi grzebać we właściwościach PDF-a,
      • liczy skrót TEGO egzemplarza i porównuje go z dziennikiem, czyli
        odpowiada nie tylko „czy nasz", ale „czy nietknięty",
      • gdy metadane wyczyszczono, próbuje trafić do wpisu po samym skrócie —
        bo skasowanie znacznika nie zmienia bajtów strony.
    """
    await _require_protocol_admin(actor)

    data = await file.read()
    if not data[:5] == b"%PDF-":
        raise HTTPException(400, "To nie jest plik PDF")

    marks = _extract_pdf_marks(data)
    pdf_sha256 = _sha256_bytes(data)

    out: Dict[str, Any] = {
        "pdf_sha256": pdf_sha256,
        "has_marks": bool(marks),
        "code": marks.get("code") or None,
    }

    signature = marks.get("signature") or ""
    if signature:
        ok, claim = _verify_protocol_signature(signature)
        out["signature_valid"] = ok
        out["claim"] = claim
    else:
        out["signature_valid"] = None
        out["claim"] = {}

    from sqlalchemy import select as _select

    from app.db import database, protocol_audit

    row = None
    if marks.get("code"):
        row = await database.fetch_one(
            _select(protocol_audit).where(protocol_audit.c.code == marks["code"])
        )
        if row is not None:
            out["found_by"] = "code"
    if row is None:
        row = await database.fetch_one(
            _select(protocol_audit).where(protocol_audit.c.pdf_sha256 == pdf_sha256)
        )
        if row is not None:
            out["found_by"] = "hash"

    if row is None:
        out["known_in_ledger"] = False
        return out

    out["known_in_ledger"] = True
    out["entry"] = _audit_public(row)
    # Trzy RÓŻNE pytania, często mylone:
    #  • podpis           — czy znacznik wystawił nasz serwer,
    #  • state_sha256     — czy znacznik wskazuje TEN wpis w dzienniku
    #                       (czyli czy nikt nie przekleił znacznika z innego
    #                       protokołu); NIC nie mówi o treści strony,
    #  • pdf_sha256       — czy bajty pliku są te, które wydaliśmy.
    # Edycja liczby widzów w gotowym PDF-ie zmienia wyłącznie to ostatnie —
    # dlatego „stan" potrafi się zgadzać przy ewidentnie podrobionym wydruku.
    out["pdf_matches_ledger"] = pdf_sha256 == str(row["pdf_sha256"] or "")
    if marks.get("state_sha256"):
        out["marker_points_to_entry"] = marks["state_sha256"] == str(
            row["state_sha256"] or ""
        )
        # Stara nazwa zostaje dla zgodności z wcześniejszą wersją aplikacji.
        out["state_matches_ledger"] = out["marker_points_to_entry"]

    # Co konkretnie się zmieniło — tylko gdy plik faktycznie odbiega od
    # oryginału i mamy z czym porównać.
    if not out["pdf_matches_ledger"]:
        stored = row["pdf_text_gzip"]
        if stored:
            try:
                before = gzip.decompress(stored).decode("utf-8")
                # Stan z dziennika służy WYŁĄCZNIE do nazwania zmienionego pola:
                # w strumieniu tekstu PDF-a liczba widzów to samotny „2318" bez
                # etykiety, więc bez tego admin widzi gołe liczby.
                try:
                    state_json = json.loads(
                        gzip.decompress(row["state_gzip"]).decode("utf-8")
                    )
                except Exception:
                    state_json = None
                out["text_diff"] = _diff_pdf_text(
                    before,
                    _extract_pdf_text(data),
                    state_json,
                    _extract_pdf_text_pages(data)
                )
            except Exception:
                logger.warning("Nie udało się porównać treści PDF", exc_info=True)
                out["text_diff"] = None
        else:
            # Wpis sprzed wersji, która zapisuje treść wydruku — wiemy, że plik
            # jest inny, ale nie mamy oryginału do porównania.
            out["text_diff"] = None
    return out


# ─────────────────── sprawdzanie wizualne (zdjęcie kartki) ───────────────────
#
# Po co osobna droga, skoro jest już weryfikacja pliku: plik zwykle jest nie do
# zdobycia. Delegat dostaje do ręki WYDRUK, a wydruk nie ma metadanych, nie ma
# podpisu i nie ma skrótu — z chwilą druku zostaje z niego sam obraz.
#
# Dlatego tu weryfikacja idzie odwrotnie niż przy pliku: zamiast liczyć skrót
# i porównywać go z dziennikiem, ODCZYTUJEMY to, co widać, i pytamy dziennik,
# czy tak właśnie było w chwili generowania. Kod `BZ-…` w stopce mówi tylko,
# o który wpis chodzi — sam z siebie nie potwierdza niczego, bo fałszerz może
# poprawić liczbę widzów, nie tykając kodu.

SCAN_MAX_BYTES = 12 * 1024 * 1024

_SCAN_MAGIC = (
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"\x89PNG\r\n\x1a\n", "image/png"),
)

#: Kod dziennika wydrukowany w stopce. Litery i cyfry z alfabetu bez znaków
#: mylących się przy odczycie (patrz `_AUDIT_ALPHABET`).
_SCAN_CODE_RE = re.compile(r"\bBZ[-\s]?([0-9A-Z]{4})[-\s]?([0-9A-Z]{4})\b", re.I)

#: Pola czytane ze zdjęcia i porównywane z dziennikiem.
#: (klucz w odpowiedzi modelu, ścieżka w stanie, etykieta, rodzaj porównania)
PROTOCOL_SCAN_FIELDS: List[Tuple[str, tuple, str, str]] = [
    ("match_number", ("matchConfig", "matchNumber"), "Numer meczu", "text"),
    ("host_team", ("matchConfig", "hostTeamName"), "Gospodarz", "text"),
    ("guest_team", ("matchConfig", "guestTeamName"), "Gość", "text"),
    ("score_host", ("scoreHost",), "Wynik gospodarzy", "number"),
    ("score_guest", ("scoreGuest",), "Wynik gości", "number"),
    ("half_host", ("halfScore", "host"), "Wynik do przerwy — gospodarze", "number"),
    ("half_guest", ("halfScore", "guest"), "Wynik do przerwy — goście", "number"),
    ("spectators", ("matchConfig", "extras", "spectatorsCount"), "Liczba widzów", "number"),
    ("venue_capacity", ("matchConfig", "extras", "venueCapacity"), "Pojemność obiektu", "number"),
    ("match_date", ("matchConfig", "extras", "matchDate"), "Data zawodów", "date"),
    ("match_time", ("matchConfig", "extras", "matchTime"), "Godzina zawodów", "time"),
    ("medic_name", ("matchConfig", "extras", "medic", "fullName"), "Osoba medyczna", "text"),
]

_SCAN_SYSTEM_PROMPT = (
    "Odczytujesz zdjęcie protokołu meczu piłki ręcznej (ZPRP). Wszystkie "
    "wartości na formularzu są DRUKOWANE, nie odręczne.\n\n"
    "Zwróć wyłącznie JSON z kluczami: audit_code, match_number, host_team, "
    "guest_team, score_host, score_guest, half_host, half_guest, spectators, "
    "venue_capacity, match_date, match_time, medic_name.\n\n"
    "ZASADY, od których zależy poprawność:\n"
    "1. Przepisuj DOKŁADNIE to, co widać — nie poprawiaj, nie uzupełniaj, "
    "nie licz niczego samodzielnie.\n"
    "2. Gdy pole jest nieczytelne, ucięte, zasłonięte albo puste, wpisz null. "
    "NIGDY nie zgaduj: zmyślona cyfra zostanie odczytana jako dowód "
    "fałszerstwa i uderzy w niewinnego człowieka.\n"
    "3. audit_code to kod ze stopki w formacie BZ-XXXX-XXXX.\n"
    "4. match_date w formacie dd.mm.rrrr, match_time w formacie gg:mm — tak, "
    "jak są wydrukowane.\n"
    "5. Wynik do przerwy to liczby z rubryki połowy, nie wynik końcowy."
)


def _scan_media_type(data: bytes) -> str:
    for magic, mime in _SCAN_MAGIC:
        if data.startswith(magic):
            return mime
    return ""


def _scan_code_from_text(text: str) -> str:
    """Kod dziennika z dowolnego tekstu — model bywa kreatywny z myślnikami."""
    m = _SCAN_CODE_RE.search(str(text or ""))
    return "BZ-%s-%s" % (m.group(1).upper(), m.group(2).upper()) if m else ""


async def _read_protocol_photo(data: bytes, media_type: str) -> Dict[str, Any]:
    """
    Odczyt pól ze zdjęcia przez model z widzeniem.

    Wydzielone osobno, bo to jedyny kawałek chodzący do sieci — porównanie
    z dziennikiem jest czystą funkcją i testuje się bez modelu.
    """
    import openai

    client = openai.AsyncOpenAI()
    b64 = base64.b64encode(data).decode("ascii")
    resp = await client.chat.completions.create(
        model=os.getenv("PROTOCOL_SCAN_MODEL", "gpt-4o"),
        response_format={"type": "json_object"},
        temperature=0,
        max_tokens=400,
        messages=[
            {"role": "system", "content": _SCAN_SYSTEM_PROMPT},
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "Odczytaj pola z tego protokołu."},
                    {
                        "type": "image_url",
                        "image_url": {"url": "data:%s;base64,%s" % (media_type, b64)},
                    },
                ],
            },
        ],
    )
    raw = (resp.choices[0].message.content or "{}").strip()
    parsed = json.loads(raw)
    return parsed if isinstance(parsed, dict) else {}


def _scan_norm_text(s: str) -> str:
    """
    Nazwa do porównania: bez wielkości liter i bez ogonków.

    `_norm` samo nie wystarcza, bo `ł` NIE rozkłada się przez NFKD — to osobna
    litera, a nie „l z kreską". Bez tej podmianki „Azoty Puławy" z dziennika
    nigdy nie zgodziłoby się z „AZOTY PULAWY" odczytanym ze zdjęcia i każdy
    skan meldowałby podmienioną nazwę drużyny.
    """
    return _norm(str(s or "").replace("ł", "l").replace("Ł", "L"))


def _printed_form(value: Any, kind: str) -> str:
    """Wartość ze stanu w takiej postaci, w jakiej trafiła na papier."""
    if value is None:
        return ""
    if kind == "date":
        return _fmt_date_ddmmyyyy(value) or ""
    if kind == "time":
        return _fmt_time_hhmm(value) or ""
    return str(value).strip()


def _scan_values_match(printed: str, seen: str, kind: str) -> bool:
    left = " ".join(str(printed or "").split())
    right = " ".join(str(seen or "").split())
    if kind == "number":
        try:
            return float(left.replace(",", ".")) == float(right.replace(",", "."))
        except (TypeError, ValueError):
            return left == right
    if kind == "text":
        # Nazwy drużyn bywają drukowane wersalikami, a odczyt bywa mieszany —
        # różnica wielkości liter ani ogonków nie jest fałszerstwem.
        return _scan_norm_text(left) == _scan_norm_text(right)
    return left == right


def _compare_scan_to_state(
    read: Dict[str, Any],
    state: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Zestawienie odczytu ze zdjęcia ze stanem z dziennika.

    Trzy rozłączne kubełki, bo mieszanie ich jest tu groźne:
      • `changes`   — pole odczytane PEWNIE i różne od dziennika,
      • `checked`   — odczytane i zgodne,
      • `unreadable`— nieodczytane; MILCZYMY o nich, zamiast zgłaszać różnicę.

    Ostatni punkt jest sednem: fałszywe „podrobiony" na rozmazanym zdjęciu
    kosztuje czyjąś opinię, a brak odpowiedzi kosztuje jedno kolejne zdjęcie.
    """
    changes: List[Dict[str, str]] = []
    checked: List[Dict[str, str]] = []
    unreadable: List[str] = []

    if not isinstance(state, dict):
        state = {}

    for key, path, label, kind in PROTOCOL_SCAN_FIELDS:
        seen_raw = read.get(key)
        seen = "" if seen_raw is None else str(seen_raw).strip()
        printed = _printed_form(_dig(state, path), kind)

        if not seen:
            # Pole puste także w dzienniku — nie ma o czym mówić.
            if printed:
                unreadable.append(label)
            continue
        if not printed:
            # Na papierze coś jest, w dzienniku pusto — to też jest różnica.
            changes.append({"label": label, "before": "—", "after": seen})
            continue
        if _scan_values_match(printed, seen, kind):
            checked.append({"label": label, "value": printed})
        else:
            changes.append({"label": label, "before": printed, "after": seen})

    return {"changes": changes, "checked": checked, "unreadable": unreadable}


@router.post(
    "/judge/results/protocol/scan",
    summary="[admin] Sprawdź protokół ze zdjęcia — papier albo ekran",
    dependencies=[Depends(proel_admin_guard)],
)
async def protocol_scan(
    file: UploadFile = File(..., description="Zdjęcie protokołu (JPEG/PNG)"),
    code: Optional[str] = Query(None, description="Kod BZ-…, gdy stopka nieczytelna"),
    actor=Depends(proel_actor),
):
    await _require_protocol_admin(actor)

    data = await file.read()
    if not data:
        raise HTTPException(400, "Puste zdjęcie")
    if len(data) > SCAN_MAX_BYTES:
        raise HTTPException(413, "Zdjęcie jest za duże — zmniejsz je przed wysłaniem")
    media_type = _scan_media_type(data)
    if not media_type:
        raise HTTPException(400, "To nie jest zdjęcie JPEG ani PNG")
    if not os.getenv("OPENAI_API_KEY"):
        raise HTTPException(503, "Odczyt zdjęć nie jest skonfigurowany na serwerze")

    try:
        read = await _read_protocol_photo(data, media_type)
    except Exception as e:
        logger.warning("Nie udało się odczytać zdjęcia protokołu", exc_info=True)
        raise HTTPException(502, "Nie udało się odczytać zdjęcia: %s" % e)

    out: Dict[str, Any] = {
        "code": _scan_code_from_text(code or "") or _scan_code_from_text(read.get("audit_code") or ""),
        "read": read,
    }

    from sqlalchemy import select as _select

    from app.db import database, protocol_audit

    row = None
    if out["code"]:
        row = await database.fetch_one(
            _select(protocol_audit).where(protocol_audit.c.code == out["code"])
        )
        out["found_by"] = "code" if row is not None else None

    # Stopka bywa ucięta albo zamazana — wtedy szukamy po numerze meczu.
    # Bierzemy NAJNOWSZĄ generację, bo to ona odpowiada temu, co ktoś trzyma
    # w ręku; starsze wersje admin obejrzy w dzienniku.
    if row is None:
        number = str(read.get("match_number") or "").strip()
        if number:
            row = await database.fetch_one(
                _select(protocol_audit)
                .where(protocol_audit.c.match_number == number)
                .order_by(protocol_audit.c.created_at.desc())
            )
            if row is not None:
                out["found_by"] = "match_number"
                out["code"] = row["code"]

    if row is None:
        out["known_in_ledger"] = False
        return out

    out["known_in_ledger"] = True
    out["entry"] = _audit_public(row)
    ok, claim = _verify_protocol_signature(str(row["signature"] or ""))
    out["signature_valid"] = ok
    out["signature_claim"] = claim

    try:
        state = json.loads(gzip.decompress(row["state_gzip"]).decode("utf-8"))
    except Exception:
        logger.warning("Nie udało się rozpakować stanu %s", row["code"], exc_info=True)
        state = None

    out.update(_compare_scan_to_state(read, state))
    out["matches_ledger"] = not out["changes"]
    return out


@router.get(
    "/judge/results/protocol/public-key",
    summary="Klucz publiczny do weryfikacji podpisu protokołu (PEM)",
)
async def protocol_public_key():
    """Bez autoryzacji — klucz publiczny jest publiczny z definicji, a bez niego
    dowód „to plik z naszego serwera" działałby wyłącznie przez nasz serwer."""
    from cryptography.hazmat.primitives import serialization

    _, public_key = get_rsa_keys()
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return {"algorithm": "RSA-PSS/SHA-256", "public_key_pem": pem}


from fastapi.responses import FileResponse

@router.get(
    "/judge/results/protocol/pdf/download/{token}",
    summary="Pobierz wygenerowany PDF protokołu (attachment)",
)
async def download_protocol_pdf(
    token: str = ApiPath(...),
    filename: str = Query("protokol.pdf"),
):
    _ensure_download_dir()
    file_path = os.path.join(DOWNLOAD_DIR, f"{token}.pdf")
    if not os.path.exists(file_path):
        raise HTTPException(404, "Plik wygasł lub nie istnieje")

    # nagłówki jak w excelu
    headers = {
        "Content-Disposition": f'attachment; filename="{filename}"',
        "Cache-Control": "no-store",
    }

    # po pobraniu: możesz sprzątnąć (opcjonalnie)
    # UWAGA: czasem system pobierania może dociągać plik chwilę,
    # ale FileResponse(background=...) sprząta po zakończeniu odpowiedzi.
    return FileResponse(
        path=file_path,
        media_type="application/pdf",
        filename=filename,
        headers=headers,
        background=BackgroundTask(lambda: os.remove(file_path) if os.path.exists(file_path) else None),
    )
