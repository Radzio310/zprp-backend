"""Klipoteka portalu (sekcja `clip_library`): klipy do oceny wstepnej (ARKUSZ2028) i ich stan, ocena nominowanego.

Kontrakt z publicznych /static/clip_library.js i /static/clip.js (06.12.2026; wewnetrzne API portalu, nie publiczna umowa):
  GET  /api/clips?season_id&section&scope*&situation_type*&video_tags*&my_task*&done_state*&q&limit&offset
       -> {viewer, filters:{seasons, selected, section:{sections, counts}, my_action, done, ...}, items:[...], paging}
       Wiersz: clip_id, clip_code, game_code, date, home_team, away_team, score, review_state, my_task,
       awaiting_role, done_state, phase, flow, requested_by, version_count, unread, new, thread, ...
  GET  /api/clip-context?clip_id=N -> klip (video.embed_url, match, zprp: arkusz), review_form ('nominee'/...),
       existing_review (wlasna ocena: DRAFT/FINAL), other_reviews, pair {partner_name, can_propose, pen, proposal},
       pair_round, review_path, slot_taken_by, outward_mark, version_count, ...
  POST /api/clip-review {clip_id, evaluability, comment?, description?, decisionEvaluation?, criteriaMet?, reclip?,
       situationType?, finalize, propose?, inReplyToSeq?, basedOnUserId?} -> {status: DRAFT|FINAL|PROPOSED, ...}
       finalize=false = szkic (edytowalny), finalize=true = wyslanie do oceny (blokuje), propose = do uzgodnienia w parze.
  POST /api/clip-agree {clip_id, concurs_with_user_id, seq?, comment?, situationType?} - zgoda z ocena z pary.
  POST /api/clip-proposal-push {clip_id} - wlasna propozycja dalej bez uzgodnienia.
  POST /api/game-submit {bunny_item_id, supersedes_clip_id, clips:[{clipNumber:1, startTime, endTime}]} - ponowne
       ciecie (ADR-0023 portalu, /static/game.js 07.12.2026): nowa wersja klipu z samym nowym zakresem, reszta
       (adresat, opis, klasyfikacja, oceny) z wersji poprzedniej -> {clip_codes, clip_ids}.

Odmowy portalu niosa `error` (np. partner_proposed, with_partner, reclip_unconfirmed) - connector przekazuje
sam klucz i krotki komunikat, nic wiecej. ZAPISY tylko kontem osobistym (decyzja wlasciciela 06.12.2026)."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from . import clips as _clips
from .urlrules import embed_url_ok

KEY_RE = re.compile(r"^[A-Za-z0-9_]{1,40}$")
ERR_RE = re.compile(r"^[a-z][a-z0-9_]{0,40}$")
SECTIONS = ("", "my_action", "nominee", "editorial", "awaiting_expert", "in_progress", "done")
MULTI = ("scope", "situation_type", "video_tags", "done_state", "my_task")
EVALUABILITY = ("YES", "IMPOSSIBLE_OFFCAM", "IMPOSSIBLE_WRONGCLIP", "IMPOSSIBLE_OTHER")
DECISIONS = ("GOOD", "BAD", "AMB")
MAX_TEXT = 4000
MAX_COMMENT = 2000


class ClError(Exception):
    def __init__(self, code: str, status: int, detail: str | None = None):
        super().__init__(code)
        self.code, self.status, self.detail = code, status, detail


def _id(v: Any) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or not 0 < v < 10**12:
        raise ClError("BAD_CLIP_ID", 400)
    return v


def _text(v: Any, limit: int) -> str:
    s = (v or "").strip() if isinstance(v, str) else ""
    if len(s) > limit or "\x00" in s:
        raise ClError("CL_INVALID", 422, "text_too_long")
    return s


def list_params(section: str, season_id: int | None, q: str, offset: int, limit: int,
                multi: dict[str, list[str]], new_only: bool = False) -> list[tuple[str, str]]:
    """Parametry listy dokladnie jak strona portalu: filtry wierszy zakladek tylko przy ich zakladce."""
    q = (q or "").strip()
    if section not in SECTIONS or len(q) > 80 or any(ord(c) < 32 for c in q):
        raise ClError("BAD_QUERY", 400)
    if season_id is not None and not 0 < season_id < 10_000_000:
        raise ClError("BAD_QUERY", 400)
    if not 0 <= offset <= 5000 or not 1 <= limit <= 200:
        raise ClError("BAD_QUERY", 400)
    out: list[tuple[str, str]] = []
    if q:
        out.append(("q", q))
    if season_id is not None:
        out.append(("season_id", str(season_id)))
    if section:
        out.append(("section", section))
    if new_only:
        out.append(("new_only", "true"))
    allowed = {"scope", "situation_type", "video_tags"}
    if section == "done":
        allowed.add("done_state")
    if section == "my_action":
        allowed.add("my_task")
    for name in MULTI:
        vals = multi.get(name) or []
        if len(vals) > 30 or not all(isinstance(v, str) and KEY_RE.match(v) for v in vals):
            raise ClError("BAD_QUERY", 400)
        if name in allowed:
            out.extend((name, v) for v in vals)
    out += [("limit", str(limit)), ("offset", str(offset))]
    return out


def review_body(raw: dict) -> dict:
    """Cialo /api/clip-review jak collectFormData() strony: pola zalezne od `evaluability`. Walidacja szkicu po stronie
    portalu (jego komunikaty wracaja jako odmowa); tu tylko ksztalt i limity."""
    clip_id = _id(raw.get("clip_id"))
    ev = raw.get("evaluability")
    if ev not in EVALUABILITY:
        raise ClError("CL_INVALID", 422, "evaluability")
    body: dict[str, Any] = {"clip_id": clip_id, "evaluability": ev}
    comment = _text(raw.get("comment"), MAX_COMMENT)
    if comment:
        body["comment"] = comment
    if ev == "YES":
        body["description"] = _text(raw.get("description"), MAX_TEXT)
        dec = raw.get("decisionEvaluation")
        if dec not in DECISIONS:
            raise ClError("CL_INVALID", 422, "decisionEvaluation")
        body["decisionEvaluation"] = dec
        body["criteriaMet"] = _text(raw.get("criteriaMet"), MAX_TEXT)
        if raw.get("reclip") == "NO":
            body["reclip"] = "NO"
        sit = raw.get("situationType")
        if sit:
            if not isinstance(sit, str) or not KEY_RE.match(sit):
                raise ClError("CL_INVALID", 422, "situationType")
            body["situationType"] = sit
    elif ev == "IMPOSSIBLE_OTHER" and not comment:
        raise ClError("CL_INVALID", 422, "comment_required")
    body["finalize"] = bool(raw.get("finalize"))
    if raw.get("propose"):
        if body["finalize"]:
            raise ClError("CL_INVALID", 422, "propose_and_finalize")
        body["propose"] = True
    for k in ("inReplyToSeq", "basedOnUserId"):
        v = raw.get(k)
        if v is not None:
            body[k] = _id(v) if k == "inReplyToSeq" else _ident(v)
    return body


def reclip_body(raw: dict) -> dict:
    """Cialo /api/game-submit ponownego ciecia: tylko zakres (calkowite sekundy, 2-300 s) i klip, ktory zastepuje."""
    clip_id = _id(raw.get("clip_id"))
    item = _id(raw.get("bunny_item_id"))
    try:
        start, end = _clips.validate_range(raw.get("start_s"), raw.get("end_s"))
    except _clips.ClipError as e:
        raise ClError("CL_INVALID", 422, e.detail or e.code) from e
    return {"bunny_item_id": item, "supersedes_clip_id": clip_id,
            "clips": [{"clipNumber": 1, "startTime": _clips.clock(start), "endTime": _clips.clock(end)}]}


def _ident(v: Any) -> Any:
    if isinstance(v, bool) or not isinstance(v, (int, str)) or len(str(v)) > 40 or not KEY_RE.match(str(v)):
        raise ClError("CL_INVALID", 422, "user_id")
    return v


def agree_body(raw: dict) -> dict:
    body: dict[str, Any] = {"clip_id": _id(raw.get("clip_id")), "concurs_with_user_id": _ident(raw.get("concurs_with_user_id"))}
    seq = raw.get("seq")
    body["seq"] = None if seq is None else _id(seq)
    comment = _text(raw.get("comment"), MAX_COMMENT)
    if comment:
        body["comment"] = comment
    sit = raw.get("situationType")
    if sit:
        if not isinstance(sit, str) or not KEY_RE.match(sit):
            raise ClError("CL_INVALID", 422, "situationType")
        body["situationType"] = sit
    return body


def sanitize_context(body: dict, embed_suffixes: list[str]) -> dict:
    """Kopia kontekstu: embed tylko z dozwolonego hosta (jak Wideoteka)."""
    out = dict(body)
    video = body.get("video")
    if isinstance(video, dict):
        v = dict(video)
        url = v.get("embed_url")
        if url and not embed_url_ok(str(url), embed_suffixes):
            v["embed_url"] = None
            v["embed_host_rejected"] = (urlsplit(str(url)).hostname or "")[:80]
        out["video"] = v
    return out


def refusal(body: Any) -> tuple[str | None, str | None]:
    """Klucz odmowy portalu (`error`) i jego komunikat, gdy wygladaja na takie (bez zadnych innych pol)."""
    if not isinstance(body, dict):
        return None, None
    err = body.get("error")
    msg = body.get("message")
    key = err if isinstance(err, str) and ERR_RE.match(err) else None
    text = msg.strip()[:300] if isinstance(msg, str) and msg.strip() else None
    return key, text


def classify(status: int, body: Any) -> str:
    if status == 200:
        return "OK" if isinstance(body, dict) else "BASTION_BAD_RESPONSE"
    return {400: "CL_INVALID", 401: "BASTION_AUTH_REQUIRED", 403: "BASTION_RESOURCE_FORBIDDEN", 404: "CL_NOT_FOUND",
            409: "CL_CONFLICT", 410: "CL_GONE", 422: "CL_INVALID", 429: "BASTION_RATE_LIMITED"}.get(status, "BASTION_UNAVAILABLE")


HTTP = {"OK": 200, "BASTION_AUTH_REQUIRED": 409, "BASTION_RESOURCE_FORBIDDEN": 403, "CL_NOT_FOUND": 404,
        "CL_CONFLICT": 409, "CL_GONE": 410, "CL_INVALID": 422, "BASTION_RATE_LIMITED": 429,
        "BASTION_BAD_RESPONSE": 502, "BASTION_UNAVAILABLE": 503}
