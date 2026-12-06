"""Wideoteka portalu (sekcja `video_library`, ADR-0064 portalu): lista klipow z quizem, jeden klip, odpowiedz, ulubione.

Kontrakt z publicznego /static/video_library.js (05.12.2026; wewnetrzne API portalu, nie publiczna umowa):
  GET  /api/video-library?tab=todo|solved&season_id&q&favourite=true&quiz*&video_tags*&educational_level*
       -> {counts:{todo,solved}, filters:{seasons:[{id,name}], quiz, video_tags, educational_levels},
           items:[{clip_id, clip_code, favourite, game_code, date, home_team, away_team, video_tags,
                   educational_level, result:{right,total}|null}]}
  GET  /api/video-library/clip?clip_id=N -> {clip_id, clip_code, favourite, solved, exempt, next_clip_id,
       video:{embed_url}, question, subanswers:[{id,text,correct?}], results:[{text,correct,chosen}],
       score:{right,total}, reveal:{game, video_tags, educational_level, description, interpretation,
       correct_decision, frames:[{src, ms, caption, width, height, marks, outside}]}}
       Przed odpowiedzia portal NIE wysyla klucza (brak `correct`, brak `reveal`).
  POST /api/video-library/answer {clip_id, selected:[id]} -> to samo co clip; 409 = juz odpowiedziano (jednorazowo).
  POST /api/video-library/favourite {clip_id, favourite}.

Connector przekazuje tresc portalu (serwer-serwer, za tokenem); backend BAZY sam wybiera pola dla klienta.
Adres embed spoza dozwolonych hostow jest usuwany (jak w game-context)."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlencode, urlsplit

from .urlrules import embed_url_ok

TABS = ("todo", "solved")
QUIZ = ("correct", "incorrect", "own")
KEY_RE = re.compile(r"^[A-Z0-9_]{1,40}$")
#: Sciezki, ktorych GET z sesja cos zmienia albo nie jest obrazem (wylogowanie, podszywanie, zarzadzanie).
BLOCKED_PREFIXES = ("/auth", "/dev", "/mgmt", "/forms", "/api/impersonate", "/api/video-library/answer",
                    "/api/video-library/favourite", "/api/clip-review", "/api/clip-agree", "/api/clip-proposal-push",
                    "/api/clip-verdict", "/api/clip-duplicate", "/api/clip-frame")
#: Klatki: tylko obrazy, do tylu bajtow.
MAX_FRAME_BYTES = 8 * 1024 * 1024


class VlError(Exception):
    def __init__(self, code: str, status: int, detail: str | None = None):
        super().__init__(code)
        self.code, self.status, self.detail = code, status, detail


def list_params(tab: str, season_id: int | None, q: str, favourite: bool, quiz: list[str],
                video_tags: list[str], educational_level: list[str]) -> list[tuple[str, str]]:
    """Parametry listy dokladnie jak strona portalu; filtry Quiz/tagi/poziom tylko w zakladce Rozwiazane."""
    q = (q or "").strip()
    if tab not in TABS or len(q) > 80 or any(ord(c) < 32 for c in q):
        raise VlError("BAD_QUERY", 400)
    if season_id is not None and not 0 < season_id < 10_000_000:
        raise VlError("BAD_QUERY", 400)
    out: list[tuple[str, str]] = [("tab", tab)]
    if season_id is not None:
        out.append(("season_id", str(season_id)))
    if q:
        out.append(("q", q))
    if favourite:
        out.append(("favourite", "true"))
    if tab == "solved":
        for name, vals, ok in (("quiz", quiz, lambda v: v in QUIZ), ("video_tags", video_tags, KEY_RE.match),
                               ("educational_level", educational_level, KEY_RE.match)):
            if len(vals) > 30 or not all(ok(v) for v in vals):
                raise VlError("BAD_QUERY", 400)
            out.extend((name, v) for v in vals)
    return out


def answer_body(clip_id: int, selected: list[int]) -> dict:
    if not 0 < clip_id < 10**12 or not selected or len(selected) > 20 or len(set(selected)) != len(selected) \
            or not all(isinstance(x, int) and 0 < x < 10**12 for x in selected):
        raise VlError("BAD_ANSWER", 400)
    return {"clip_id": clip_id, "selected": selected}


def frame_path(src: str, portal_host: str) -> str | None:
    """Sciezka klatki na portalu (wzgledna albo na hoscie portalu), ktora connector pobiera sesja. Inny host = None."""
    if not isinstance(src, str) or not src or len(src) > 500 or any(ord(c) < 33 for c in src) or "\\" in src:
        return None
    if src.startswith("/") and not src.startswith("//"):
        path = src
    else:
        u = urlsplit(src)
        if u.scheme != "https" or u.hostname != portal_host or u.port or u.username or u.password:
            return None
        path = u.path + (f"?{u.query}" if u.query else "")
    if ".." in path.split("?")[0].split("/") or path.lower().startswith(BLOCKED_PREFIXES):
        return None
    return path


def sanitize_clip(body: dict, embed_suffixes: list[str], portal_host: str) -> dict:
    """Kopia klipu: embed tylko z dozwolonego hosta; klatki dostaja `portal_path` (pobierane przez connector)."""
    out = dict(body)
    video = body.get("video")
    if isinstance(video, dict):
        v = dict(video)
        url = v.get("embed_url")
        if url and not embed_url_ok(str(url), embed_suffixes):
            v["embed_url"] = None
            v["embed_host_rejected"] = (urlsplit(str(url)).hostname or "")[:80]
        out["video"] = v
    reveal = body.get("reveal")
    if isinstance(reveal, dict) and isinstance(reveal.get("frames"), list):
        frames = []
        for f in reveal["frames"]:
            if isinstance(f, dict):
                f = dict(f)
                f["portal_path"] = frame_path(str(f.get("src") or ""), portal_host)
                frames.append(f)
        out["reveal"] = {**reveal, "frames": frames}
    return out


def classify(status: int, body: Any) -> str:
    if status == 200:
        return "OK" if isinstance(body, dict) else "BASTION_BAD_RESPONSE"
    return {401: "BASTION_AUTH_REQUIRED", 403: "BASTION_RESOURCE_FORBIDDEN", 404: "VL_NOT_FOUND",
            409: "VL_ALREADY_ANSWERED", 422: "VL_INVALID", 429: "BASTION_RATE_LIMITED"}.get(status, "BASTION_UNAVAILABLE")


HTTP = {"OK": 200, "BASTION_AUTH_REQUIRED": 409, "BASTION_RESOURCE_FORBIDDEN": 403, "VL_NOT_FOUND": 404,
        "VL_ALREADY_ANSWERED": 409, "VL_INVALID": 422, "BASTION_RATE_LIMITED": 429, "BASTION_BAD_RESPONSE": 502,
        "BASTION_UNAVAILABLE": 503}


async def call(req, method: str, url: str, params: list[tuple[str, str]] | None = None,
               body: dict | None = None) -> tuple[str, int | None, Any]:
    """Jedno zadanie JSON do portalu sesja polaczenia. Zwraca (kod, http, cialo)."""
    try:
        if method == "GET":
            full = url + ("?" + urlencode(params) if params else "")
            resp = await req.get(full, timeout=15000, max_redirects=0, headers={"Cache-Control": "no-cache"})
        else:
            resp = await req.post(url, data=body, timeout=20000, max_redirects=0,
                                  headers={"Content-Type": "application/json", "Cache-Control": "no-cache"})
        try:
            data = await resp.json()
        except Exception:  # noqa: BLE001
            data = None
    except Exception as e:  # noqa: BLE001
        return "BASTION_UNAVAILABLE", None, type(e).__name__
    return classify(resp.status, data), resp.status, data


async def fetch_frame(req, url: str) -> tuple[str, bytes | None, str | None]:
    """Obraz klatki z portalu sesja. Tylko image/*, do MAX_FRAME_BYTES."""
    try:
        resp = await req.get(url, timeout=15000, max_redirects=0)
    except Exception:  # noqa: BLE001
        return "BASTION_UNAVAILABLE", None, None
    code = classify(resp.status, {})
    if code != "OK":
        return code, None, None
    ctype = (resp.headers.get("content-type") or "").split(";")[0].strip().lower()
    if not ctype.startswith("image/"):
        return "VL_FRAME_NOT_IMAGE", None, None
    data = await resp.body()
    if len(data) > MAX_FRAME_BYTES:
        return "VL_FRAME_TOO_LARGE", None, None
    return "OK", data, ctype
