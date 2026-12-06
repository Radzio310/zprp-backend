"""bastion-connector: HTTP (serwer-serwer, token) + WSS widoku logowania (bilet jednorazowy + Origin)."""
from __future__ import annotations

import asyncio
import hmac
import json
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel

from .bastion import REFEREE_PARAMS, parse_portal_params
from .config import Settings
from .service import ConnectorError, Service
from .tickets import TicketError
from .urlrules import JUDGE_ID_RE, origin_allowed, parse_game_url
from .clip_library import ClError, agree_body as cl_agree_body, list_params as cl_list_params, reclip_body as cl_reclip_body, review_body as cl_review_body
from .video_library import VlError, list_params as vl_list_params

settings = Settings.from_env()
svc: Service | None = None
STATIC = Path(__file__).resolve().parent.parent / "static"


@asynccontextmanager
async def lifespan(app: FastAPI):
    global svc
    if len(settings.connector_token) < 32 or len(settings.ticket_secret) < 32:
        raise RuntimeError("BASTION_CONNECTOR_TOKEN i BASTION_TICKET_SECRET musza miec >= 32 znaki")
    svc = Service(settings)
    await svc.start()
    app.state.sweeper = asyncio.create_task(_sweeper())
    yield
    app.state.sweeper.cancel()
    await svc.stop()


async def _sweeper():
    while True:
        await asyncio.sleep(300)
        svc.sweep()


app = FastAPI(title="bastion-connector", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
# CORS tylko dla jawnie dozwolonych Origin (strona testowa na domenie BAZY wola /playback z tokenem).
app.add_middleware(CORSMiddleware, allow_origins=settings.allowed_origins, allow_methods=["GET", "POST", "DELETE"],
                   allow_headers=["Authorization", "Content-Type"], max_age=600)


@app.exception_handler(ConnectorError)
async def _ce(_: Request, e: ConnectorError):
    return JSONResponse({"error": e.code, "detail": e.detail}, status_code=e.status,
                        headers={"Cache-Control": "no-store"})


@app.exception_handler(VlError)
async def _vle(_: Request, e: VlError):
    return JSONResponse({"error": e.code, "detail": e.detail}, status_code=e.status,
                        headers={"Cache-Control": "no-store"})


def auth(authorization: str = Header(default="")) -> None:
    scheme, _, tok = authorization.partition(" ")
    if scheme.lower() != "bearer" or not hmac.compare_digest(tok.encode(), settings.connector_token.encode()):
        raise HTTPException(401, "unauthorized")


def _judge(v: str | None) -> str | None:
    if v is not None and not JUDGE_ID_RE.match(v):
        raise ConnectorError("BAD_JUDGE_ID", 400)
    return v


def _scope(scope: str, judge_id: str | None) -> str | None:
    if scope not in ("default", "personal"):
        raise ConnectorError("BAD_SCOPE", 400)
    if scope == "personal" and not _judge(judge_id):
        raise ConnectorError("BAD_JUDGE_ID", 400)
    return judge_id


@app.get("/health")
async def health():
    return {"ok": True, "browser": svc._browser is not None and svc._browser.is_connected()}


class AttemptIn(BaseModel):
    scope: str
    judge_id: str  # prawdziwy judge_id inicjatora (backend BAZY ustala go z sesji, nie z act_as)
    probe_bunny_item_id: int | None = None


@app.post("/attempts", dependencies=[Depends(auth)])
async def create_attempt(body: AttemptIn):
    _judge(body.judge_id)
    _scope(body.scope, body.judge_id)
    a, ticket, resumed = await svc.create_attempt(body.scope, body.judge_id, body.probe_bunny_item_id)
    return JSONResponse({**svc.public_attempt(a), "ticket": ticket, "ticket_ttl_s": settings.ticket_ttl_s,
                         "ws_path": f"/ws/login/{a.id}", "resumed": resumed}, headers={"Cache-Control": "no-store"})


@app.get("/attempts/{attempt_id}", dependencies=[Depends(auth)])
async def get_attempt(attempt_id: str):
    return JSONResponse(svc.public_attempt(svc.get_attempt(attempt_id)), headers={"Cache-Control": "no-store"})


@app.post("/attempts/{attempt_id}/ticket", dependencies=[Depends(auth)])
async def new_ticket(attempt_id: str):
    a = svc.get_attempt(attempt_id)
    return JSONResponse({"ticket": svc.new_ticket(a), "ticket_ttl_s": settings.ticket_ttl_s},
                        headers={"Cache-Control": "no-store"})


@app.post("/attempts/{attempt_id}/cancel", dependencies=[Depends(auth)])
async def cancel_attempt(attempt_id: str):
    a = svc.get_attempt(attempt_id)
    await svc.cancel(a)
    return svc.public_attempt(a)


@app.get("/connections/status", dependencies=[Depends(auth)])
async def conn_status(scope: str, judge_id: str | None = None):
    _scope(scope, judge_id)
    return JSONResponse(svc.status(scope, judge_id), headers={"Cache-Control": "no-store"})


@app.get("/connections/check", dependencies=[Depends(auth)])
async def conn_check(scope: str, judge_id: str | None = None, probe_bunny_item_id: int | None = None):
    """Lekka weryfikacja sesji bez wydawania embedu. 200 + verdict: ok | auth_required | unavailable."""
    _scope(scope, judge_id)
    return JSONResponse(await svc.check(scope, judge_id, probe_bunny_item_id), headers={"Cache-Control": "no-store"})


class ImportIn(BaseModel):
    scope: str
    judge_id: str | None = None
    #: Ciasteczka portalu z okna logowania w aplikacji BAZA (WebView): name, value, domain, path, expires, httpOnly, secure.
    cookies: list[dict]
    probe_bunny_item_id: int | None = None


@app.post("/connections/import", dependencies=[Depends(auth)])
async def conn_import(body: ImportIn):
    """Logowanie w oknie aplikacji: zapis sesji portalu z ciasteczek telefonu, tylko po udanej weryfikacji."""
    _scope(body.scope, body.judge_id)
    return JSONResponse(await svc.import_session(body.scope, body.judge_id, body.cookies, body.probe_bunny_item_id),
                        headers={"Cache-Control": "no-store"})


@app.delete("/connections", dependencies=[Depends(auth)])
async def conn_delete(scope: str, judge_id: str | None = None):
    _scope(scope, judge_id)
    return {"deleted": svc.disconnect(scope, judge_id)}


class FrameIn(BaseModel):
    scope: str
    judge_id: str | None = None
    bunny_item_id: int
    at_s: float | None = None


@app.post("/frame", dependencies=[Depends(auth)])
async def frame(body: FrameIn):
    """Miniatura kasety (klatka z odtwarzacza). Tylko odczyt; JPEG w base64, bez zapisu na dysku connectora."""
    _scope(body.scope, body.judge_id)
    if body.bunny_item_id < 1 or (body.at_s is not None and not 0 <= body.at_s <= 86400):
        raise ConnectorError("BAD_PARAMS", 400)
    res = await svc.frame(body.scope, body.judge_id, body.bunny_item_id, body.at_s)
    return JSONResponse(res, headers={"Cache-Control": "no-store"})


class ClipIn(BaseModel):
    scope: str
    judge_id: str
    bunny_item_id: int
    start_s: int  # calkowite sekundy; ulamek = 422 (nic nie zaokraglamy po cichu)
    end_s: int


def _clip_id(v: str) -> str:
    if not v.isdigit() or len(v) > 12:
        raise ConnectorError("BAD_CLIP_ID", 400)
    return v


@app.post("/probe/clip", dependencies=[Depends(auth)])
async def probe_clip(body: ClipIn):
    """P8: JEDEN prywatny klip na koncie Bastionu tego polaczenia. Zlecenie wysylane raz; po timeoucie
    needs_reconciliation (202) i zero ponowien."""
    _judge(body.judge_id)
    _scope(body.scope, body.judge_id)
    if body.bunny_item_id < 1:
        raise ConnectorError("BAD_GAME_URL", 400)
    rec, http = await svc.clip_submit(body.scope, body.judge_id, body.bunny_item_id, body.start_s, body.end_s)
    return JSONResponse(rec, status_code=http, headers={"Cache-Control": "no-store"})


@app.get("/probe/clip/{clip_id}", dependencies=[Depends(auth)])
async def probe_clip_context(clip_id: str, scope: str, judge_id: str | None = None):
    _scope(scope, judge_id)
    return JSONResponse(await svc.clip_context(scope, judge_id, _clip_id(clip_id)), headers={"Cache-Control": "no-store"})


@app.post("/probe/clip/{clip_id}/download", dependencies=[Depends(auth)])
async def probe_clip_download(clip_id: str, scope: str, judge_id: str | None = None):
    _scope(scope, judge_id)
    return JSONResponse(await svc.clip_download(scope, judge_id, _clip_id(clip_id)), headers={"Cache-Control": "no-store"})


class ClipCreateIn(BaseModel):
    scope: str
    judge_id: str | None = None  # wymagane dla scope=personal
    bunny_item_id: int
    start_s: int  # calkowite sekundy 2-300; ulamek = 422 (nic nie zaokraglamy po cichu)
    end_s: int
    fingerprint: str  # odcisk zlecenia z BAZY: ten sam odcisk = ten sam wynik, zero drugiego POST
    correlation: str  # nieczytelny id zadania; trafia do tresci klipu w Bastionie ("BAZA Mentor <korelacja>")


@app.post("/clips", dependencies=[Depends(auth)])
async def create_clip(body: ClipCreateIn):
    """Produkcja: JEDEN prywatny klip (ONLY_ME, NORMAL, PLAY_ON). 200 = zlecono (remote_id), 202 = needs_reconciliation
    (bez ponowien), ten sam odcisk = ten sam wynik z ksiegi (`idempotent: true`)."""
    _scope(body.scope, body.judge_id)
    if body.bunny_item_id < 1:
        raise ConnectorError("BAD_GAME_URL", 400)
    rec, http = await svc.clip_create(body.scope, body.judge_id, body.bunny_item_id, body.start_s, body.end_s,
                                      body.fingerprint, body.correlation)
    return JSONResponse(rec, status_code=http, headers={"Cache-Control": "no-store"})


@app.get("/clips/{remote_id}", dependencies=[Depends(auth)])
async def clip_state(remote_id: str, scope: str, judge_id: str | None = None):
    _scope(scope, judge_id)
    ctx = await svc.clip_context(scope, judge_id, _clip_id(remote_id), strict=True)
    return JSONResponse({**ctx, "ready": bool(ctx.get("download_available"))}, headers={"Cache-Control": "no-store"})


@app.post("/clips/{remote_id}/download-url", dependencies=[Depends(auth)])
async def clip_download_url(remote_id: str, scope: str, judge_id: str | None = None):
    _scope(scope, judge_id)
    return JSONResponse(await svc.clip_download_url(scope, judge_id, _clip_id(remote_id)), headers={"Cache-Control": "no-store"})


@app.get("/games/search", dependencies=[Depends(auth)])
async def games_search(scope: str, q: str = "", judge_id: str | None = None, limit: int = 20, offset: int = 0,
                       season_id: int | None = None, video: str = "with", referee: str = "", referee_param: str = "q", debug: bool = False, portal: str = ""):
    """Meczoteka: lista meczow z nagraniem (bunny_item_id) pasujacych do tekstu (druzyny/kod/data) albo do sedziego
    (`referee` = imie i nazwisko, `referee_param` = nazwa parametru portalu do prob: q|referee|referees|referee_name|judge|sedzia).
    Tylko odczyt."""
    _scope(scope, judge_id)
    q = q.strip()
    referee = referee.strip()
    if len(q) > 80 or len(referee) > 80 or any(ord(c) < 32 for c in q + referee) or referee_param not in REFEREE_PARAMS:
        raise ConnectorError("BAD_QUERY", 400)
    if not 1 <= limit <= 50 or not 0 <= offset <= 5000 or video not in ("with", "without", "any"):
        raise ConnectorError("BAD_PARAMS", 400)
    extra = parse_portal_params(portal)
    if extra is None:
        raise ConnectorError("BAD_PARAMS", 400)
    res = await svc.games_search(scope, judge_id, q, limit, offset, season_id, video, referee, referee_param, debug, extra)
    return JSONResponse(res, headers={"Cache-Control": "no-store"})


@app.get("/playback", dependencies=[Depends(auth)])
async def playback(scope: str, bunny_item_id: int | None = None, game_url: str | None = None,
                   judge_id: str | None = None, include_embed: bool = True):
    """Zwraca game-context sesji. embed_url jest czasowym, wrazliwym adresem: no-store, nigdy do logow."""
    _scope(scope, judge_id)
    item = bunny_item_id or (parse_game_url(game_url) if game_url else None)
    if not item or item < 1:
        raise ConnectorError("BAD_GAME_URL", 400)
    res, info = await svc.game_context(scope, judge_id, item)
    http = {"OK": 200, "BASTION_AUTH_REQUIRED": 409, "BASTION_RESOURCE_FORBIDDEN": 403,
            "BASTION_RATE_LIMITED": 429}.get(res.code, 503 if res.code != "BASTION_BAD_RESPONSE" else 502)
    body = {"code": res.code, "bunny_item_id": item, "video_state": res.video_state, "expires_at": res.expires_at,
            "game_context_keys": res.top_keys, "detail": res.detail, "match": res.match,
            "thumbnail_url": res.thumbnail_url, "duration_s": res.duration_s, "video_keys": res.video_keys, **info}
    if res.embed_url and include_embed:
        body["embed_url"] = res.embed_url
    return JSONResponse(body, status_code=http, headers={"Cache-Control": "no-store"})


# ---------- Wideoteka (video_library portalu) ----------
def _vl_try(fn, *a):
    try:
        return fn(*a)
    except VlError as e:
        raise ConnectorError(e.code, e.status, e.detail) from e


@app.get("/video-library", dependencies=[Depends(auth)])
async def vl_list(scope: str, judge_id: str | None = None, tab: str = "todo", season_id: int | None = None,
                  q: str = "", favourite: bool = False, quiz: list[str] = Query(default=[]),
                  video_tags: list[str] = Query(default=[]), educational_level: list[str] = Query(default=[])):
    """Lista Wideoteki (Do rozwiazania / Rozwiazane) sesja polaczenia. Tylko odczyt."""
    _scope(scope, judge_id)
    params = _vl_try(vl_list_params, tab, season_id, q, favourite, quiz, video_tags, educational_level)
    return JSONResponse(await svc.vl_list(scope, judge_id, params), headers={"Cache-Control": "no-store"})


@app.get("/video-library/clip", dependencies=[Depends(auth)])
async def vl_clip(scope: str, clip_id: int, judge_id: str | None = None):
    """Jeden klip: przed odpowiedzia bez klucza (portal go nie wysyla), po odpowiedzi wyniki i wykladnia. Tylko odczyt."""
    _scope(scope, judge_id)
    if not 0 < clip_id < 10**12:
        raise ConnectorError("BAD_CLIP_ID", 400)
    return JSONResponse(await svc.vl_clip(scope, judge_id, clip_id), headers={"Cache-Control": "no-store"})


@app.get("/video-library/frame", dependencies=[Depends(auth)])
async def vl_frame(scope: str, path: str, judge_id: str | None = None):
    """Obraz klatki wykladni z portalu (gdy wymaga sesji). Tylko odczyt, tylko image/*."""
    _scope(scope, judge_id)
    data, ctype = await svc.vl_frame(scope, judge_id, path)
    return Response(content=data, media_type=ctype, headers={"Cache-Control": "private, max-age=3600"})


class VlAnswerIn(BaseModel):
    scope: str
    judge_id: str | None = None
    clip_id: int
    selected: list[int]


class VlFavouriteIn(BaseModel):
    scope: str
    judge_id: str | None = None
    clip_id: int
    favourite: bool


def _vl_writes() -> None:
    if not settings.vl_writes:
        raise ConnectorError("VL_WRITES_DISABLED", 403)


@app.post("/video-library/answer", dependencies=[Depends(auth)])
async def vl_answer(body: VlAnswerIn):
    """ZAPIS w portalu: jednorazowa odpowiedz na quiz klipu (409 VL_ALREADY_ANSWERED = juz odpowiedziano)."""
    _vl_writes()
    _scope(body.scope, body.judge_id)
    res = await svc.vl_answer(body.scope, body.judge_id, body.clip_id, body.selected)
    return JSONResponse(res, headers={"Cache-Control": "no-store"})


@app.post("/video-library/favourite", dependencies=[Depends(auth)])
async def vl_favourite(body: VlFavouriteIn):
    """ZAPIS w portalu: gwiazdka klipu."""
    _vl_writes()
    _scope(body.scope, body.judge_id)
    if not 0 < body.clip_id < 10**12:
        raise ConnectorError("BAD_CLIP_ID", 400)
    res = await svc.vl_favourite(body.scope, body.judge_id, body.clip_id, body.favourite)
    return JSONResponse(res, headers={"Cache-Control": "no-store"})


class VlThumbIn(BaseModel):
    scope: str
    judge_id: str | None = None
    clip_id: int


@app.post("/video-library/thumb", dependencies=[Depends(auth)])
async def vl_thumb(body: VlThumbIn):
    """Miniatura klipu Wideoteki (klatka z polowy klipu). Tylko odczyt w portalu."""
    _scope(body.scope, body.judge_id)
    if not 0 < body.clip_id < 10**12:
        raise ConnectorError("BAD_CLIP_ID", 400)
    return JSONResponse(await svc.vl_thumb(body.scope, body.judge_id, body.clip_id), headers={"Cache-Control": "no-store"})


# ---------- Klipoteka (clip_library portalu) ----------
def _cl_try(fn, *a):
    try:
        return fn(*a)
    except ClError as e:
        raise ConnectorError(e.code, e.status, e.detail) from e


@app.get("/clip-library", dependencies=[Depends(auth)])
async def cl_list(scope: str, judge_id: str | None = None, section: str = "", season_id: int | None = None, q: str = "",
                  offset: int = 0, limit: int = 50, new_only: bool = False,
                  scope_f: list[str] = Query(default=[], alias="scope_filter"),
                  situation_type: list[str] = Query(default=[]), video_tags: list[str] = Query(default=[]),
                  done_state: list[str] = Query(default=[]), my_task: list[str] = Query(default=[])):
    """Lista Klipoteki sesja polaczenia (wiersze widoczne dla tego konta). Tylko odczyt."""
    _scope(scope, judge_id)
    multi = {"scope": scope_f, "situation_type": situation_type, "video_tags": video_tags, "done_state": done_state,
             "my_task": my_task}
    params = _cl_try(cl_list_params, section, season_id, q, offset, limit, multi, new_only)
    return JSONResponse(await svc.cl_list(scope, judge_id, params), headers={"Cache-Control": "no-store"})


@app.get("/clip-library/context", dependencies=[Depends(auth)])
async def cl_context(scope: str, clip_id: int, judge_id: str | None = None):
    """Kontekst klipu (arkusz, formularz, wlasna ocena, para). Tylko odczyt."""
    _scope(scope, judge_id)
    if not 0 < clip_id < 10**12:
        raise ConnectorError("BAD_CLIP_ID", 400)
    return JSONResponse(await svc.cl_context(scope, judge_id, clip_id), headers={"Cache-Control": "no-store"})


@app.post("/clip-library/thumb", dependencies=[Depends(auth)])
async def cl_thumb(body: VlThumbIn):
    """Kadr klipu Klipoteki (klatka z polowy klipu). Tylko odczyt w portalu."""
    _scope(body.scope, body.judge_id)
    if not 0 < body.clip_id < 10**12:
        raise ConnectorError("BAD_CLIP_ID", 400)
    return JSONResponse(await svc.cl_thumb(body.scope, body.judge_id, body.clip_id), headers={"Cache-Control": "no-store"})


class ClWriteIn(BaseModel):
    scope: str
    judge_id: str | None = None
    body: dict


def _cl_write_scope(body: ClWriteIn) -> None:
    _scope(body.scope, body.judge_id)
    if body.scope != "personal":
        raise ConnectorError("CL_PERSONAL_ONLY", 403)


@app.post("/clip-library/review", dependencies=[Depends(auth)])
async def cl_review(body: ClWriteIn):
    """ZAPIS w portalu: ocena nominowanego (szkic, wyslanie do oceny albo do uzgodnienia w parze). Tylko konto osobiste."""
    _cl_write_scope(body)
    payload = _cl_try(cl_review_body, body.body)
    return JSONResponse(await svc.cl_write(body.scope, body.judge_id, "review", payload), headers={"Cache-Control": "no-store"})


@app.post("/clip-library/agree", dependencies=[Depends(auth)])
async def cl_agree(body: ClWriteIn):
    """ZAPIS w portalu: zgoda z ocena z pary (albo z ocena innej osoby). Tylko konto osobiste."""
    _cl_write_scope(body)
    payload = _cl_try(cl_agree_body, body.body)
    return JSONResponse(await svc.cl_write(body.scope, body.judge_id, "agree", payload), headers={"Cache-Control": "no-store"})


@app.post("/clip-library/push", dependencies=[Depends(auth)])
async def cl_push(body: ClWriteIn):
    """ZAPIS w portalu: wlasna propozycja dalej bez uzgodnienia w parze. Tylko konto osobiste."""
    _cl_write_scope(body)
    clip_id = body.body.get("clip_id")
    if isinstance(clip_id, bool) or not isinstance(clip_id, int) or not 0 < clip_id < 10**12:
        raise ConnectorError("BAD_CLIP_ID", 400)
    return JSONResponse(await svc.cl_write(body.scope, body.judge_id, "push", {"clip_id": clip_id}),
                        headers={"Cache-Control": "no-store"})


@app.post("/clip-library/reclip", dependencies=[Depends(auth)])
async def cl_reclip(body: ClWriteIn):
    """ZAPIS w portalu: ponowne ciecie klipu (nowa wersja z nowym zakresem z pelnego meczu). Tylko konto osobiste."""
    _cl_write_scope(body)
    payload = _cl_try(cl_reclip_body, body.body)
    return JSONResponse(await svc.cl_write(body.scope, body.judge_id, "reclip", payload), headers={"Cache-Control": "no-store"})


@app.websocket("/ws/login/{attempt_id}")
async def ws_login(ws: WebSocket, attempt_id: str):
    # Origin sprawdzany PRZED zaakceptowaniem polaczenia
    if not origin_allowed(ws.headers.get("origin"), settings.allowed_origins):
        await ws.close(code=4403)
        return
    a = svc.attempts.get(attempt_id)
    if not a or not a.active:
        await ws.close(code=4404)
        return
    await ws.accept()
    try:
        first = json.loads(await asyncio.wait_for(ws.receive_text(), timeout=10))
        if first.get("type") != "auth":
            raise TicketError("brak biletu")
        svc.registry.consume(settings.ticket_secret, str(first.get("ticket", "")), a.id, a.judge_id)
        await svc.attach_viewer(a, ws)
    except (TicketError, ConnectorError, asyncio.TimeoutError, ValueError, WebSocketDisconnect):
        await ws.close(code=4401)
        return
    await ws.send_json({"type": "ready", "w": 1100, "h": 700, "status": a.status})
    try:
        while a.active and a.viewer is ws:
            raw = await ws.receive_text()
            if len(raw) > 4096 or a.viewer is not ws:  # widok przejety przez inna karte: wejscie ignorowane
                continue
            try:
                await svc.handle_input(a, json.loads(raw))
            except (ValueError, TypeError):
                continue
    except (WebSocketDisconnect, RuntimeError):  # RuntimeError: odbior po zamknieciu przy przejeciu widoku
        pass
    finally:
        await svc.detach_viewer(a, ws)  # rozlaczenie widoku NIE jest sukcesem ani anulowaniem; proba wygasa sama


if settings.test_page:
    @app.get("/test")
    async def test_page():
        return FileResponse(STATIC / "test.html", headers={"Cache-Control": "no-store"})
