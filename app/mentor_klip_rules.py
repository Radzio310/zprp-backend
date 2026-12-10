"""Klipoteka Bastionu w Mentorze - czyste reguły (bez bazy i sieci). Kontrakt portalu: bastion_connector/connector/clip_library.py.

Klipoteka to sekcja `clip_library` portalu Handball Bastion: klipy z meczów, które delegat (ARKUSZ2028) albo klub
zgłosił do oceny. Sędziowie z obsady i delegat oceniają klip wstępnie (EWALUACJA): czy sytuację można ocenić, opis
podjętej decyzji, ocena decyzji (dobra / zła / niejednoznaczna), kryteria prawidłowej decyzji, zakres klipu. Sędziowie
w parze uzgadniają jedną ocenę (propozycja -> zgoda albo poprawka). Wszystko per konto Bastionu: tylko konto osobiste.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Optional, Tuple

SECTIONS = ("", "my_action", "nominee", "editorial", "awaiting_expert", "in_progress", "done")
EVALUABILITY = ("YES", "IMPOSSIBLE_OFFCAM", "IMPOSSIBLE_WRONGCLIP", "IMPOSSIBLE_OTHER")
DECISIONS = ("GOOD", "BAD", "AMB")
MODES = ("draft", "submit", "propose")
KEY_RE = re.compile(r"^[A-Za-z0-9_]{1,40}$")
MAX_TEXT = 4000

MSG_CONNECT = "Połącz swoje konto Bastionu, aby oceniać klipy z Klipoteki."
MSG_NOT_FOUND = "Tego klipu nie ma w Twojej Klipotece."
MSG_GONE = "Ten klip został wycofany z Klipoteki."
MSG_BAD_QUERY = "Nieprawidłowe filtry Klipoteki."
MSG_GENERIC = "Bastion nie przyjął tej oceny. Odśwież klip i spróbuj ponownie."

#: Odmowy portalu (klucz `error`) po polsku - teksty z katalogu portalu, żeby brzmiały tak samo.
REFUSALS = {
    "partner_proposed": "Ocena z pary właśnie do Ciebie dotarła. Odśwież klip, żeby ją przeczytać.",
    "with_partner": "Ocena czeka na uzgodnienie w parze. Wyślij ją bez uzgodnienia albo poczekaj.",
    "proposal_changed": "Ta ocena zmieniła się po otwarciu klipu. Odśwież go.",
    "no_proposal": "Nie ma już oceny czekającej na uzgodnienie. Odśwież klip.",
    "no_partner": "Nie ma drugiej osoby z pary, do której można to wysłać.",
    "reclip_unconfirmed": "Potwierdź, że klip nie wymaga ponownego cięcia (albo wytnij go ponownie w portalu).",
    "locked": "Ta ocena jest już wysłana i zablokowana.",
    "moved_on": "Klip poszedł dalej. Odśwież go.",
}
#: Odmowy, po których widok klipu jest nieaktualny (klient odświeża klip).
STALE = {"partner_proposed", "proposal_changed", "no_proposal", "moved_on", "locked"}

REVIEW_STATE = {
    "missing_both": "Moja kolej!", "missing_one_me": "Moja kolej!",
    "missing_one_partner": "Oczekuje na drugą stronę", "awaiting_editorial_me": "Moja kolej! (REDAKCJA)",
    "awaiting_editorial": "REDAKCJA", "returned": "Zwrócony do Redaktorów", "returned_me": "Moja kolej! (zwrócony)",
    "awaiting_expert_me": "Moja kolej! (EKSPERTYZA)", "awaiting_expert": "EKSPERTYZA", "complete": "ZAKOŃCZONY",
    "trashed": "ZAKOŃCZONY", "official": "ZAKOŃCZONY", "in_progress": "W OPRACOWANIU", "closed": "ZAKOŃCZONY",
}
AWAITING = {"referee": "Oczekuje na Sędziów", "delegate": "Oczekuje na Delegata", "pair": "Czeka na uzgodnienie w parze"}
MY_TASK = {"write": "Moja kolej! (pełny opis)", "agree": "Moja kolej! (wystarczy zgoda)"}
DONE_STATE = {"video_library": "Wideoteka", "nominees": "nominowani", "club": "klub", "private": "prywatny",
              "bin": "hasiok", "closed": "bez wykładni"}
SECTION_LABEL = {"": "Wszystkie", "my_action": "Moja kolej", "nominee": "Oceny wstępne", "editorial": "Redakcja",
                 "awaiting_expert": "Ekspertyza", "in_progress": "W opracowaniu", "done": "Zakończone"}
SITUATION = {"NORMAL": "Normalna", "TRAINING": "Szkoleniowa", "CURIOSITY": "Ciekawostka", "NEEDS_ANALYSIS": "Wymaga analizy"}


class KlipRuleError(ValueError):
    def __init__(self, code: str, message: str, status: int = 422):
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


def _s(v: Any, limit: int = 300) -> Optional[str]:
    if isinstance(v, bool) or v is None or isinstance(v, (dict, list)):
        return None
    t = str(v).strip()
    return t[:limit] if t else None


def _i(v: Any) -> Optional[int]:
    if isinstance(v, bool):
        return None
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _key(v: Any) -> Optional[str]:
    return v if isinstance(v, str) and KEY_RE.match(v) else None


def _keys(v: Any) -> List[str]:
    return [x for x in v if _key(x)][:30] if isinstance(v, list) else []


def list_query(section: str, season_id: Optional[int], q: str, offset: int, limit: int, my_task: List[str],
               done_state: List[str], situation_type: List[str], video_tags: List[str]) -> Dict[str, Any]:
    q = (q or "").strip()
    if section not in SECTIONS or len(q) > 80 or any(ord(c) < 32 for c in q):
        raise KlipRuleError("BAD_QUERY", MSG_BAD_QUERY)
    if season_id is not None and not 0 < season_id < 10_000_000:
        raise KlipRuleError("BAD_QUERY", MSG_BAD_QUERY)
    if not 0 <= offset <= 5000 or not 1 <= limit <= 200:
        raise KlipRuleError("BAD_QUERY", MSG_BAD_QUERY)
    for vals in (my_task, done_state, situation_type, video_tags):
        if len(vals) > 30 or not all(_key(v) for v in vals):
            raise KlipRuleError("BAD_QUERY", MSG_BAD_QUERY)
    params: Dict[str, Any] = {"section": section, "offset": offset, "limit": limit}
    if season_id is not None:
        params["season_id"] = season_id
    if q:
        params["q"] = q
    for name, vals in (("my_task", my_task), ("done_state", done_state), ("situation_type", situation_type),
                       ("video_tags", video_tags)):
        if vals:
            params[name] = list(vals)
    return params


def my_status(row: Mapping[str, Any]) -> Optional[str]:
    """Gdzie jest MOJA ocena klipu: todo (do zrobienia), with_pair (wysłana do uzgodnienia w parze), sent (wysłana,
    czeka na drugą stronę), done (klip poszedł dalej). None = klip udostępniony, bez oceny."""
    st = row.get("review_state")
    if not st:
        return None
    if st in ("missing_both", "missing_one_me") or row.get("my_task"):
        return "todo"
    if st == "missing_one_partner":
        return "with_pair" if row.get("awaiting_role") == "pair" else "sent"
    return "done"


def state_label(row: Mapping[str, Any]) -> Optional[str]:
    st = row.get("review_state")
    if not st:
        return None
    if st == "missing_one_partner" and row.get("awaiting_role") in AWAITING:
        return AWAITING[row["awaiting_role"]]
    if row.get("my_task") in MY_TASK:
        return MY_TASK[row["my_task"]]
    label = REVIEW_STATE.get(st, st)
    if row.get("done_state") in DONE_STATE:
        return f"{label} · {DONE_STATE[row['done_state']]}"
    return label


def score_text(sc: Any) -> Optional[str]:
    if isinstance(sc, str):
        return _s(sc, 40)
    if not isinstance(sc, Mapping) or sc.get("missing"):
        return None
    h, a = _i(sc.get("full_home")), _i(sc.get("full_away"))
    return f"{h}:{a}" if h is not None and a is not None else None


def list_row(it: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(it, Mapping) or _i(it.get("clip_id")) is None:
        return None
    row = {
        "clip_id": _i(it.get("clip_id")), "clip_code": _s(it.get("clip_code"), 40) or "",
        "game_code": _s(it.get("game_code"), 40), "date": _s(it.get("date"), 40),
        "home_team": _s(it.get("home_team"), 120), "away_team": _s(it.get("away_team"), 120),
        "score": score_text(it.get("score")), "review_state": _key(it.get("review_state")),
        "my_task": _key(it.get("my_task")), "awaiting_role": _key(it.get("awaiting_role")),
        "done_state": _key(it.get("done_state")), "flow": _key(it.get("flow")),
        "situation_type": _key(it.get("situation_type")), "video_tags": _keys(it.get("video_tags")),
        "requested_by": _s(it.get("requested_by"), 120), "version_count": _i(it.get("version_count")) or 1,
        "new": bool(it.get("new")), "unread": _i(it.get("unread")) or 0, "text": _s(it.get("text"), 600),
        "comment": _s(it.get("comment"), 600),
    }
    row["my_status"] = my_status(row)
    row["state_label"] = state_label(row)
    return row


def list_view(body: Mapping[str, Any]) -> Dict[str, Any]:
    f = body.get("filters") if isinstance(body.get("filters"), Mapping) else {}
    sec = f.get("section") if isinstance(f.get("section"), Mapping) else {}
    counts = sec.get("counts") if isinstance(sec.get("counts"), Mapping) else {}
    sections = [{"key": k, "label": SECTION_LABEL.get(k, k), "count": _i(counts.get(k))}
                for k in (sec.get("sections") or []) if k in SECTIONS and k]
    seasons = [{"id": _i(s.get("id")), "name": _s(s.get("name"), 40)} for s in (f.get("seasons") or [])
               if isinstance(s, Mapping) and _i(s.get("id")) is not None]
    sel = f.get("selected") if isinstance(f.get("selected"), Mapping) else {}
    paging = body.get("paging") if isinstance(body.get("paging"), Mapping) else {}
    return {
        "sections": [{"key": "", "label": "Wszystkie", "count": None}] + sections,
        "seasons": seasons, "season_id": _i(sel.get("season_id")),
        "items": [r for r in (list_row(x) for x in (body.get("items") or [])) if r],
        "paging": {"total": _i(paging.get("total")), "offset": _i(paging.get("offset")) or 0,
                   "has_more": bool(paging.get("has_more")) if "has_more" in paging else None},
    }


# ─── Kontekst klipu ─────────────────────────────────────────────────────────


def _verdict(v: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(v, Mapping):
        return None
    return {
        "evaluability": v.get("evaluability") if v.get("evaluability") in EVALUABILITY else None,
        "description": _s(v.get("description"), 8000), "decisionEvaluation": v.get("decisionEvaluation")
        if v.get("decisionEvaluation") in DECISIONS else None, "criteriaMet": _s(v.get("criteriaMet"), 8000),
        "comment": _s(v.get("comment"), 4000), "reclip": "NO" if v.get("reclip") == "NO" else None,
    }


def _ident(v: Any) -> Any:
    if isinstance(v, bool):
        return None
    if isinstance(v, int) or (isinstance(v, str) and KEY_RE.match(v)):
        return v
    return None


def _flat(m: Any, limit: int = 30) -> Dict[str, Any]:
    """Proste pola obiektu (napisy, liczby) - np. `match`, którego pełnego kształtu portal nie opisuje."""
    out: Dict[str, Any] = {}
    if not isinstance(m, Mapping):
        return out
    for k, v in list(m.items())[:limit]:
        if not isinstance(k, str) or not KEY_RE.match(k):
            continue
        if isinstance(v, bool):
            out[k] = v
        elif isinstance(v, (int, float)):
            out[k] = v
        elif isinstance(v, str):
            out[k] = v[:200]
    return out


def context_view(body: Mapping[str, Any]) -> Dict[str, Any]:
    clip = body.get("clip") if isinstance(body.get("clip"), Mapping) else {}
    zprp = body.get("zprp") if isinstance(body.get("zprp"), Mapping) else {}
    req = body.get("request") if isinstance(body.get("request"), Mapping) else {}
    video = body.get("video") if isinstance(body.get("video"), Mapping) else {}
    pair = body.get("pair") if isinstance(body.get("pair"), Mapping) else None
    er = body.get("existing_review") if isinstance(body.get("existing_review"), Mapping) else None
    embed = video.get("embed_url")
    game_sec = zprp.get("game_sec")
    review_form = body.get("review_form") if body.get("review_form") in ("nominee", "verdict") else None
    version_count = _i(body.get("version_count")) or 1
    pair_out = None
    if pair:
        prop = pair.get("proposal") if isinstance(pair.get("proposal"), Mapping) else None
        pair_out = {
            "partner_name": _s(pair.get("partner_name"), 120), "can_propose": bool(pair.get("can_propose")),
            "pen": pair.get("pen") if pair.get("pen") in ("me", "partner") else None,
            "proposal": {"seq": _i(prop.get("seq")), "by": _s(prop.get("by"), 120), "by_user_id": _ident(prop.get("by_user_id")),
                         "verdict": _verdict(prop.get("verdict"))} if prop else None,
        }
    others = []
    for rv in body.get("other_reviews") or []:
        if not isinstance(rv, Mapping):
            continue
        others.append({
            "role": _key(rv.get("role")), "own": bool(rv.get("own")), "kind": _key(rv.get("kind")),
            "reviewer_name": _s(rv.get("reviewer_name"), 120), "reviewer_user_id": _ident(rv.get("reviewer_user_id")),
            "carried": bool(rv.get("carried")), "verdict": _verdict(rv.get("verdict")), "comment": _s(rv.get("comment"), 4000),
            "reason": _s(rv.get("reason"), 600), "concurs_with": _s(rv.get("concurs_with"), 120),
        })
    existing = None
    if er:
        existing = {**(_verdict(er) or {}), "status": er.get("status") if er.get("status") in ("DRAFT", "FINAL") else None,
                    "kind": _key(er.get("kind"))}
    outward = body.get("outward_mark") if isinstance(body.get("outward_mark"), Mapping) else {}
    return {
        "clip_id": _i(body.get("clip_id")), "clip_code": _s(clip.get("clip_code"), 40) or "",
        "embed_url": embed if isinstance(embed, str) and embed.startswith("https://") else None,
        "match": _flat(body.get("match")),
        "sheet": {"description": _s(zprp.get("situation_description") or clip.get("description"), 4000),
                  "game_sec": _i(game_sec), "clock": _s(req.get("clock"), 20),
                  "evaluation_status": _s(zprp.get("verdict_text"), 600),
                  "requester_name": _s(zprp.get("requester_name") or body.get("requester_name"), 120)},
        "review_required": bool(body.get("review_required")), "review_form": review_form,
        "review_stage": _key(body.get("review_stage")), "outward_state": _key(outward.get("state")),
        "review_path": _key(body.get("review_path")),
        "slot_taken_by": _flat(body.get("slot_taken_by")) or None,
        "situation_type": _key(clip.get("situation_type")), "video_tags": _keys(clip.get("video_tags")),
        "version_count": version_count, "range_asked": review_form == "nominee" and version_count <= 1,
        "reclipped_by": _s(body.get("reclipped_by"), 120) if not isinstance(body.get("reclipped_by"), Mapping)
        else _s(body["reclipped_by"].get("name"), 120),
        "existing_review": existing, "other_reviews": others, "agree_target_user_id": _ident(body.get("agree_target_user_id")),
        "pair": pair_out, "pair_round": bool(body.get("pair_round")),
        "flow": _key(body.get("flow")),
        # Ponowne cięcie (07.12.2026, ADR-0023 portalu): czy wolno, obecny zakres w pełnym meczu i nowsza wersja.
        "can_reclip": bool(body.get("can_reclip")) and source_item(body) is not None and not body.get("superseded_by"),
        "range": {"start_s": _i(clip.get("time_start_sec")), "end_s": _i(clip.get("time_end_sec"))},
        "superseded_by": _superseded(body.get("superseded_by")),
    }


def source_item(body: Mapping[str, Any]) -> Optional[int]:
    """Film całego meczu, z którego wycięto klip (tylko serwer - klient nigdy go nie podaje)."""
    v = _i(body.get("source_bunny_item_id"))
    return v if v and 0 < v < 10**12 else None


def _superseded(v: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(v, Mapping):
        return None
    cid = _i(v.get("clip_id"))
    return {"clip_id": cid, "clip_code": _s(v.get("clip_code"), 40)} if cid else None


RECLIP_MIN_S, RECLIP_MAX_S = 2, 300
MSG_NO_RECLIP = "Tego klipu nie da się teraz przyciąć - Bastion nie pozwala na ponowne cięcie na tym etapie."


def reclip_range(start_s: Any, end_s: Any, duration_s: Optional[int] = None) -> Tuple[int, int]:
    """Nowy zakres jak w /game portalu: całe sekundy, 2-300 s, w granicach nagrania."""
    for v in (start_s, end_s):
        if isinstance(v, bool) or not isinstance(v, int) or v < 0:
            raise KlipRuleError("CL_INVALID", "Zakres klipu: podaj początek i koniec w pełnych sekundach.")
    if duration_s and end_s > duration_s:
        raise KlipRuleError("CL_INVALID", "Koniec klipu wychodzi poza nagranie meczu.")
    if end_s - start_s < RECLIP_MIN_S:
        raise KlipRuleError("CL_INVALID", f"Klip musi trwać co najmniej {RECLIP_MIN_S} s.")
    if end_s - start_s > RECLIP_MAX_S:
        raise KlipRuleError("CL_INVALID", f"Klip może trwać najwyżej {RECLIP_MAX_S // 60} min.")
    return start_s, end_s


def reclip_result(body: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """Nowa wersja z odpowiedzi /api/game-submit: `{clip_id, clip_code}` albo None (odpowiedź bez numeru)."""
    ids = body.get("clip_ids") if isinstance(body.get("clip_ids"), list) else []
    codes = body.get("clip_codes") if isinstance(body.get("clip_codes"), list) else []
    cid = _i(ids[0]) if ids else None
    if not cid:
        return None
    return {"clip_id": cid, "clip_code": _s(codes[0], 40) if codes else None}


def can_edit(ctx: Mapping[str, Any]) -> bool:
    """Formularz nominowanego jest otwarty: mój formularz, nic wysłanego, nic u partnera, miejsce nie zajęte."""
    er = ctx.get("existing_review") or {}
    pair = ctx.get("pair") or {}
    return (ctx.get("review_form") == "nominee" and er.get("status") != "FINAL" and pair.get("pen") != "partner"
            and not ctx.get("slot_taken_by"))


# ─── Ocena (formularz) ──────────────────────────────────────────────────────


def _text(v: Any, field: str) -> str:
    t = (v or "").strip() if isinstance(v, str) else ""
    if len(t) > MAX_TEXT:
        raise KlipRuleError("CL_INVALID", f"Pole „{field}” jest za długie (do {MAX_TEXT} znaków).")
    return t


def review_body(clip_id: int, raw: Mapping[str, Any], *, range_asked: bool) -> Dict[str, Any]:
    """Ciało oceny dla portalu jak `collectFormData()` + ta sama walidacja co strona portalu (szkic potrzebuje mniej)."""
    mode = raw.get("mode")
    if mode not in MODES:
        raise KlipRuleError("CL_INVALID", "Nieznany sposób wysłania oceny.")
    ev = raw.get("evaluability")
    if ev not in EVALUABILITY:
        raise KlipRuleError("CL_INVALID", "Zaznacz, czy tę sytuację można ocenić.")
    body: Dict[str, Any] = {"clip_id": int(clip_id), "evaluability": ev}
    comment = _text(raw.get("comment"), "Komentarz techniczny")
    if comment:
        body["comment"] = comment
    if ev == "IMPOSSIBLE_OTHER" and not comment:
        raise KlipRuleError("CL_INVALID", "Podaj powód, dlaczego nie można ocenić.")
    if ev == "YES":
        desc = _text(raw.get("description"), "Opis podjętej decyzji")
        crit = _text(raw.get("criteriaMet"), "Kryteria")
        dec = raw.get("decisionEvaluation")
        missing = [n for n, ok in (("opis podjętej decyzji", bool(desc)), ("ocenę decyzji", dec in DECISIONS),
                                   ("kryteria prawidłowej decyzji", bool(crit))) if not ok]
        if missing:
            raise KlipRuleError("CL_INVALID", "Uzupełnij: " + ", ".join(missing) + ".")
        body.update(description=desc, decisionEvaluation=dec, criteriaMet=crit)
        if range_asked and raw.get("reclip") == "NO":
            body["reclip"] = "NO"
        if range_asked and mode != "draft" and raw.get("reclip") != "NO":
            raise KlipRuleError("CL_INVALID", REFUSALS["reclip_unconfirmed"])
        sit = raw.get("situationType")
        if sit:
            if sit not in SITUATION:
                raise KlipRuleError("CL_INVALID", "Nieznany typ sytuacji.")
            body["situationType"] = sit
    if mode == "propose" and ev == "IMPOSSIBLE_WRONGCLIP":
        raise KlipRuleError("CL_INVALID", "Zły klip idzie do ponownego cięcia, nie do uzgodnienia w parze.")
    body["finalize"] = mode == "submit"
    if mode == "propose":
        body["propose"] = True
    seq = raw.get("inReplyToSeq")
    if seq is not None and mode != "draft":
        if isinstance(seq, bool) or not isinstance(seq, int) or seq <= 0:
            raise KlipRuleError("CL_INVALID", MSG_GENERIC)
        body["inReplyToSeq"] = seq
    based = _ident(raw.get("basedOnUserId"))
    if based is not None:
        body["basedOnUserId"] = based
    return body


def refusal_message(portal_error: Optional[str], portal_message: Optional[str], code: str) -> str:
    if portal_error in REFUSALS:
        return REFUSALS[portal_error]
    if code == "CL_GONE":
        return MSG_GONE
    if code == "CL_NOT_FOUND":
        return MSG_NOT_FOUND
    if portal_message and len(portal_message) <= 300:
        return portal_message
    return MSG_GENERIC


# --- Podglad kafla (runda 3, 06.12.2026) ---

PREVIEW_TTL_S = 6 * 3600


FULL_TEXT_LIMIT = 2000  # pelne pola obok skroconych (ekran meczu pokazuje werdykty w calosci)


def _short(v: Any, limit: int) -> Optional[str]:
    s = _s(v, 4000)
    if not s:
        return None
    s = " ".join(s.split())
    return s if len(s) <= limit else s[: limit - 1].rstrip() + "…"


def preview_from_context(ctx: Mapping[str, Any]) -> Dict[str, Any]:
    """Skrot kontekstu klipu na kafel: opis z arkusza, stan oceny, zglaszajacy i cudze oceny (rola, osoba, decyzja,
    pierwsze zdania). Wlasna ocena osoby nie wchodzi (jej tresc widac po otwarciu klipu)."""
    sheet = ctx.get("sheet") if isinstance(ctx.get("sheet"), Mapping) else {}
    reviews: List[Dict[str, Any]] = []
    for r in ctx.get("other_reviews") or []:
        if not isinstance(r, Mapping) or r.get("own"):
            continue
        v = r.get("verdict") if isinstance(r.get("verdict"), Mapping) else {}
        raw = v.get("description") or v.get("criteriaMet") or r.get("comment") or v.get("comment") or r.get("reason")
        text = _short(raw, 220)
        text_full = _short(raw, FULL_TEXT_LIMIT)
        reviews.append({"role": _key(r.get("role")), "name": _s(r.get("reviewer_name"), 120),
                        "decision": v.get("decisionEvaluation") if v.get("decisionEvaluation") in DECISIONS else None,
                        "text": text, "text_full": text_full})
        if len(reviews) >= 3:
            break
    return {"sheet": _short(sheet.get("description"), 260), "sheet_full": _short(sheet.get("description"), FULL_TEXT_LIMIT),
            "verdict_text": _short(sheet.get("evaluation_status"), 120),
            "requester": _s(sheet.get("requester_name"), 120), "reviews": reviews, "has_video": bool(ctx.get("embed_url"))}


_HOME = ("home_team", "home", "home_name", "team_home", "homeTeam", "host", "host_team", "team1", "home_club")
_AWAY = ("away_team", "away", "away_name", "team_away", "awayTeam", "guest", "guest_team", "team2", "away_club")
_SCORE_PAIRS = (("full_home", "full_away"), ("home_score", "away_score"), ("score_home", "score_away"),
                ("goals_home", "goals_away"), ("home_goals", "away_goals"), ("homeScore", "awayScore"))
_SCORE_RE = re.compile(r"^\s*(\d{1,3})\s*[:\-]\s*(\d{1,3})\s*$")


def _name(v: Any) -> Optional[str]:
    if isinstance(v, Mapping):
        v = v.get("name") or v.get("full_name") or v.get("short_name") or v.get("label")
    return _s(v, 120) if isinstance(v, str) and v.strip() else None


def _score_of(m: Mapping[str, Any]) -> Optional[str]:
    for a, b in _SCORE_PAIRS:
        x, y = _i(m.get(a)), _i(m.get(b))
        if x is not None and y is not None:
            return f"{x}:{y}"
    for key in ("score", "result", "final_score", "wynik"):
        v = m.get(key)
        if isinstance(v, Mapping):
            got = _score_of(v) or _score_of({"full_home": v.get("home"), "full_away": v.get("away")})
            if got:
                return got
        elif isinstance(v, str):
            hit = _SCORE_RE.match(v)
            if hit:
                return f"{int(hit.group(1))}:{int(hit.group(2))}"
    return None


def match_view(body: Mapping[str, Any], row: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """Mecz klipu w jednym kształcie: drużyny, wynik, numer i data - z `match` portalu (nazwy pól różnią się),
    a czego brak, z ostatniego wiersza listy Klipoteki (`row`). Herby dokłada warstwa wyżej."""
    raw = body.get("match") if isinstance(body.get("match"), Mapping) else {}
    m: Mapping[str, Any] = raw
    pick = lambda keys: next((n for n in (_name(m.get(k)) for k in keys) if n), None)  # noqa: E731
    row = row or {}
    date = m.get("date") or m.get("game_date") or m.get("played_at") or m.get("start")
    return {
        "home_team": pick(_HOME) or _s(row.get("home_team"), 120),
        "away_team": pick(_AWAY) or _s(row.get("away_team"), 120),
        "score": _score_of(m) or _s(row.get("score"), 20),
        "game_code": _s(m.get("game_code") or m.get("code") or m.get("match_code") or m.get("number"), 40) or _s(row.get("game_code"), 40),
        "date": (_s(date, 40) or _s(row.get("date"), 40) or None),
        "home_crest": None,
        "away_crest": None,
    }


# --- Podpowiedź z ProEla przy przycinaniu (07.12.2026) ---
# Lekka sugestia: zdarzenia protokołu meczu wokół czasu z arkusza. Mecz pary to ten sam numer i ta sama data
# co mecz klipu (numer nie jest kluczem między sezonami - bez zgodnej daty nic nie podpowiadamy).

PROEL_KINDS = ("penalty", "card", "seven", "goal", "timeout")
PROEL_WINDOW_S = 240


def _norm_code(v: Any) -> str:
    return "".join(str(v or "").split()).upper()


def pick_card(cards: List[Mapping[str, Any]], game_code: Optional[str], date: Optional[str]) -> Optional[Mapping[str, Any]]:
    """Mecz pary dla klipu: zgodny numer i data (±1 dzień na strefę czasu). Bez daty klipu - tylko jedyny taki numer."""
    code = _norm_code(game_code)
    if not code:
        return None
    same = [c for c in cards if _norm_code(c.get("match_code")) == code]
    day = str(date or "")[:10]
    if not day:
        return same[0] if len(same) == 1 else None
    from datetime import date as _d

    try:
        want = _d.fromisoformat(day)
    except ValueError:
        return None
    for c in same:
        try:
            got = _d.fromisoformat(str(c.get("scheduled_at") or "")[:10])
        except ValueError:
            continue
        if abs((got - want).days) <= 1:
            return c
    return None


def proel_hint(timeline: Mapping[str, Any], game_sec: Optional[int], sync: Optional[Mapping[str, Any]]) -> Optional[Dict[str, Any]]:
    """Oś ProEla przycięta do okolicy czasu z arkusza (z synchronizacją nagrania - cała). Brak punktu zaczepienia = None."""
    if not timeline.get("available") or (game_sec is None and not sync):
        return None
    events = []
    for e in timeline.get("events") or []:
        if not isinstance(e, Mapping) or e.get("kind") not in PROEL_KINDS or _i(e.get("match_ms")) is None:
            continue
        if game_sec is not None and abs(_i(e["match_ms"]) / 1000 - game_sec) > PROEL_WINDOW_S:
            continue
        events.append(dict(e))
    if not events:
        return None
    return {"events": events[:200], "half_minutes": timeline.get("half_minutes") or 30,
            "break_minutes": timeline.get("break_minutes") or 10, "teams": timeline.get("teams") or {},
            "clock": timeline.get("clock"), "available": True, "game_sec": game_sec, "sync": dict(sync) if sync else None}


# --- Klipy meczu i indeks znacznikow (szczegoly meczu w aplikacji, 09.12.2026) ---

_GAME_CODE_OK = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._- ")


def norm_game_code(code: Any) -> str:
    """Kod meczu do porownan: wersaliki, bez spacji; pusty, gdy nie wyglada na kod meczu."""
    raw = str(code or "").strip().upper()
    if not raw or len(raw) > 24 or any(c not in _GAME_CODE_OK for c in raw):
        return ""
    return raw.replace(" ", "")


def of_match(items: List[Mapping[str, Any]], code: str) -> List[Dict[str, Any]]:
    """Wiersze listy z jednego meczu (kod porownany po `norm_game_code`)."""
    return [dict(r) for r in items if code and norm_game_code(r.get("game_code")) == code]


def stale_clip_ids(rows: List[Mapping[str, Any]], code: str, keep_ids: List[int]) -> List[int]:
    """Id zapamietanych klipow meczu `code`, ktorych nie ma wsrod `keep_ids` (aktualnej listy meczu z portalu)."""
    keep = {int(i) for i in keep_ids}
    return [int(r["clip_id"]) for r in rows if code and norm_game_code(r.get("game_code")) == code and int(r["clip_id"]) not in keep]


def fresh_turns(items: List[Mapping[str, Any]], known: Mapping[int, Optional[str]]) -> List[Dict[str, Any]]:
    """Klipy, ktore wlasnie trafily do mojej kolejki: teraz `todo`, a w ostatnim znanym stanie nie byly `todo`."""
    out = []
    for r in items:
        if r.get("my_status") != "todo":
            continue
        try:
            cid = int(r.get("clip_id"))
        except (TypeError, ValueError):
            continue
        if known.get(cid) != "todo":
            out.append(dict(r))
    return out


def tally_add(m: Dict[str, Any], row: Mapping[str, Any]) -> None:
    """Jedna reguła liczenia klipu do znacznika meczu (indeks i lista meczu): total + licznik stanu."""
    m["total"] += 1
    st = row.get("my_status")
    if st in ("todo", "with_pair", "sent", "done"):
        m[st] += 1


def match_counts(items: List[Mapping[str, Any]]) -> Dict[str, int]:
    """Liczniki meczu z listy klipow (te same co w `index_view`, ten sam zbior co widzi ekran meczu)."""
    m = {"todo": 0, "with_pair": 0, "sent": 0, "done": 0, "total": 0}
    for r in items:
        tally_add(m, r)
    return m


def index_view(rows: List[Mapping[str, Any]], limit: int = 200) -> List[Dict[str, Any]]:
    """Ostatni znany stan moich klipow pogrupowany po meczach: `{game_code, date, todo, with_pair, sent, done, total}`."""
    by: Dict[str, Dict[str, Any]] = {}
    seen = set()
    for r in rows:
        code = norm_game_code(r.get("game_code"))
        if not code or (code, r.get("clip_id")) in seen:
            continue
        seen.add((code, r.get("clip_id")))
        m = by.setdefault(code, {"game_code": code, "date": r.get("date"), "todo": 0, "with_pair": 0, "sent": 0, "done": 0, "total": 0})
        tally_add(m, r)
        if not m["date"] and r.get("date"):
            m["date"] = r.get("date")
    return sorted(by.values(), key=lambda m: str(m.get("date") or ""), reverse=True)[:limit]


def push_text(items: List[Mapping[str, Any]]) -> Tuple[str, str]:
    """Tekst pusha o nowych klipach do oceny (jeden klip: mecz i kto prosi; kilka: liczba i mecze)."""
    if len(items) == 1:
        r = items[0]
        teams = " - ".join(t for t in (_s(r.get("home_team"), 60), _s(r.get("away_team"), 60)) if t)
        who = _s(r.get("requested_by"), 60)
        where = " · ".join(t for t in (_s(r.get("game_code"), 24), teams) if t)
        return ("Handball Bastion: klip do oceny",
                f"{where}: {who + ' prosi o ocenę' if who else 'czeka Twoja ocena'} ({_s(r.get('clip_code'), 24) or 'klip'}).")
    codes = []
    for r in items:
        c = _s(r.get("game_code"), 24)
        if c and c not in codes:
            codes.append(c)
    n = len(items)
    word = "klipy" if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14 else "klipów"
    return (f"Handball Bastion: {n} {word} do oceny", ("Mecze: " + ", ".join(codes[:4])) if codes else "Czekają w Klipotece.")
