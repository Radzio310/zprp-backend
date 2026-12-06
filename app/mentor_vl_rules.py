"""Wideoteka Bastionu w Mentorze - czyste reguły (bez bazy i sieci).

Wideoteka to sekcja `video_library` portalu Handball Bastion: oficjalne wykładnie KS ZPRP, każdy klip z quizem
(zaznacz wszystkie prawidłowe odpowiedzi, odpowiadasz raz), po odpowiedzi wynik i wykładnia. Wyniki są per konto
Bastionu, więc (decyzja właściciela 05.12.2026) każdy używa SWOJEGO połączenia osobistego; administrator najpierw
domyślnego (to jego konto), potem własnego. Kontrakt portalu: `bastion_connector/connector/video_library.py`.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import time
from typing import Any, Callable, Dict, List, Mapping, Optional
from urllib.parse import urlsplit

TABS = ("todo", "solved")
QUIZ = ("correct", "incorrect", "own")
KEY_RE = re.compile(r"^[A-Z0-9_]{1,40}$")
FRAME_TTL_S = 3600

MSG_CONNECT = "Połącz swoje konto Bastionu, aby rozwiązywać klipy z Wideoteki."
MSG_NOT_FOUND = "Tego klipu nie ma w Twojej Wideotece."
MSG_INVALID = "Bastion nie przyjął tej odpowiedzi. Odśwież klip i spróbuj ponownie."
MSG_WRITES_OFF = "Odpowiadanie w Wideotece jest chwilowo wyłączone."
MSG_BAD_QUERY = "Nieprawidłowe filtry Wideoteki."
MSG_BAD_ANSWER = "Zaznacz co najmniej jedną odpowiedź."


class VlRuleError(ValueError):
    def __init__(self, code: str, message: str, status: int = 422):
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


def scopes_for(*, is_admin: bool, default_on: bool, personal_on: bool) -> List[str]:
    """Kolejność kont: admin - domyślne (jego konto), potem własne; reszta - tylko własne (nigdy cudze wyniki)."""
    out = []
    if is_admin and default_on:
        out.append("default")
    if personal_on:
        out.append("personal")
    return out


def list_query(tab: str, season_id: Optional[int], q: str, favourite: bool, quiz: List[str],
               video_tags: List[str], educational_level: List[str]) -> Dict[str, Any]:
    q = (q or "").strip()
    if tab not in TABS or len(q) > 80 or any(ord(c) < 32 for c in q):
        raise VlRuleError("BAD_QUERY", MSG_BAD_QUERY)
    if season_id is not None and not 0 < season_id < 10_000_000:
        raise VlRuleError("BAD_QUERY", MSG_BAD_QUERY)
    for vals, ok in ((quiz, lambda v: v in QUIZ), (video_tags, KEY_RE.match), (educational_level, KEY_RE.match)):
        if len(vals) > 30 or not all(ok(v) for v in vals):
            raise VlRuleError("BAD_QUERY", MSG_BAD_QUERY)
    params: Dict[str, Any] = {"tab": tab}
    if season_id is not None:
        params["season_id"] = season_id
    if q:
        params["q"] = q
    if favourite:
        params["favourite"] = "true"
    if tab == "solved":
        if quiz:
            params["quiz"] = list(quiz)
        if video_tags:
            params["video_tags"] = list(video_tags)
        if educational_level:
            params["educational_level"] = list(educational_level)
    return params


def check_selected(selected: Any) -> List[int]:
    if not isinstance(selected, list) or not selected or len(selected) > 20:
        raise VlRuleError("BAD_ANSWER", MSG_BAD_ANSWER)
    out = []
    for x in selected:
        if isinstance(x, bool) or not isinstance(x, int) or not 0 < x < 10**12 or x in out:
            raise VlRuleError("BAD_ANSWER", MSG_BAD_ANSWER)
        out.append(x)
    return out


# ─── Kształty dla klienta (tylko znane pola) ───────────────────────────────


def _s(v: Any, limit: int = 300) -> Optional[str]:
    if isinstance(v, bool) or v is None:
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


def _keys(v: Any) -> List[str]:
    return [str(x) for x in v if isinstance(x, str) and KEY_RE.match(x)][:30] if isinstance(v, list) else []


def score_text(sc: Any) -> Optional[str]:
    """Wynik meczu z obiektu portalu: "29:27" (+ " k. 5:4" po karnych); brak wyniku = None."""
    if not isinstance(sc, Mapping) or sc.get("missing"):
        return None
    h, a = _i(sc.get("full_home")), _i(sc.get("full_away"))
    if h is None or a is None:
        return None
    out = f"{h}:{a}"
    ph, pa = _i(sc.get("pen_home")), _i(sc.get("pen_away"))
    if ph is not None and pa is not None and (ph or pa):
        out += f" k. {ph}:{pa}"
    return out


def _result(r: Any) -> Optional[Dict[str, int]]:
    if not isinstance(r, Mapping):
        return None
    right, total = _i(r.get("right")), _i(r.get("total"))
    if right is None or not total or total < 0 or not 0 <= right <= total:
        return None
    return {"right": right, "total": total}


def list_row(it: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(it, Mapping) or _i(it.get("clip_id")) is None:
        return None
    return {
        "clip_id": _i(it.get("clip_id")), "clip_code": _s(it.get("clip_code"), 40) or "",
        "favourite": bool(it.get("favourite")), "game_code": _s(it.get("game_code"), 40),
        "date": _s(it.get("date"), 40), "home_team": _s(it.get("home_team"), 120), "away_team": _s(it.get("away_team"), 120),
        "score": score_text(it.get("score")), "nominees": _s(it.get("nominees"), 400),
        "video_tags": _keys(it.get("video_tags")), "educational_level": _s(it.get("educational_level"), 40),
        "exempt": bool(it.get("exempt")), "result": _result(it.get("result")),
    }


def list_view(body: Mapping[str, Any]) -> Dict[str, Any]:
    counts = body.get("counts") if isinstance(body.get("counts"), Mapping) else {}
    f = body.get("filters") if isinstance(body.get("filters"), Mapping) else {}
    seasons = [{"id": _i(s.get("id")), "name": _s(s.get("name"), 40)} for s in (f.get("seasons") or [])
               if isinstance(s, Mapping) and _i(s.get("id")) is not None]
    items = [r for r in (list_row(x) for x in (body.get("items") or [])) if r]
    return {
        "tab": body.get("tab") if body.get("tab") in TABS else None,
        "counts": {"todo": _i(counts.get("todo")) or 0, "solved": _i(counts.get("solved")) or 0},
        "filters": {"seasons": seasons, "quiz": [q for q in (f.get("quiz") or []) if q in QUIZ],
                    "video_tags": _keys(f.get("video_tags")), "educational_levels": _keys(f.get("educational_levels"))},
        "items": items,
    }


def mark_state(correct: bool, chosen: bool) -> str:
    """Znaczniki jak w portalu (quiz_marks.js): 🟢👍 dobra zaznaczona, 🟡👉 dobra pominięta, 🔴👎 zła zaznaczona."""
    if correct:
        return "correct_chosen" if chosen else "correct_skipped"
    return "incorrect_chosen" if chosen else "incorrect_skipped"


def _game(g: Any) -> Dict[str, Any]:
    g = g if isinstance(g, Mapping) else {}
    return {"game_code": _s(g.get("game_code"), 40), "date": _s(g.get("date"), 40), "home_team": _s(g.get("home_team"), 120),
            "away_team": _s(g.get("away_team"), 120), "score": score_text(g.get("score")), "nominees": _s(g.get("nominees"), 400)}


def _marks(v: Any) -> List[Dict[str, Any]]:
    """Oznaczenia redakcji na klatce: przekazujemy tylko proste liczby i krótkie napisy (kształt portalu, do rysowania)."""
    out = []
    for m in v if isinstance(v, list) else []:
        if not isinstance(m, Mapping):
            continue
        clean = {}
        for k, x in list(m.items())[:20]:
            if isinstance(x, bool) or isinstance(x, (int, float)):
                clean[str(k)[:20]] = x
            elif isinstance(x, str):
                clean[str(k)[:20]] = x[:80]
            elif isinstance(x, list) and all(isinstance(y, (int, float)) and not isinstance(y, bool) for y in x[:200]):
                clean[str(k)[:20]] = x[:200]
        out.append(clean)
        if len(out) >= 40:
            break
    return out


def frame_view(f: Mapping[str, Any], frame_url: Callable[[str], Optional[str]]) -> Optional[Dict[str, Any]]:
    path = f.get("portal_path")
    src = frame_url(path) if isinstance(path, str) and path else None
    if not src:
        raw = _s(f.get("src"), 600) or ""
        u = urlsplit(raw)
        src = raw if u.scheme == "https" and u.hostname and not u.username and not u.port else None
    if not src:
        return None
    return {"src": src, "ms": _i(f.get("ms")) or 0, "caption": _s(f.get("caption"), 300), "width": _i(f.get("width")),
            "height": _i(f.get("height")), "outside": bool(f.get("outside")), "marks": _marks(f.get("marks"))}


def clip_view(body: Mapping[str, Any], frame_url: Callable[[str], Optional[str]]) -> Dict[str, Any]:
    video = body.get("video") if isinstance(body.get("video"), Mapping) else {}
    solved, exempt = bool(body.get("solved")), bool(body.get("exempt"))
    subs = []
    for s in body.get("subanswers") or []:
        if isinstance(s, Mapping) and _i(s.get("id")) is not None:
            row = {"id": _i(s.get("id")), "text": _s(s.get("text"), 600) or ""}
            if exempt and "correct" in s:  # klucz tylko dla własnego klipu (portal sam go wtedy wysyła)
                row["correct"] = bool(s.get("correct"))
            subs.append(row)
    results = []
    for r in body.get("results") or []:
        if isinstance(r, Mapping):
            c, ch = bool(r.get("correct")), bool(r.get("chosen"))
            results.append({"id": _i(r.get("id")), "text": _s(r.get("text"), 600) or "", "correct": c, "chosen": ch,
                            "state": mark_state(c, ch)})
    reveal = body.get("reveal") if isinstance(body.get("reveal"), Mapping) else None
    rv = None
    if reveal:
        frames = [x for x in (frame_view(f, frame_url) for f in (reveal.get("frames") or []) if isinstance(f, Mapping)) if x]
        rv = {"game": _game(reveal.get("game")), "video_tags": _keys(reveal.get("video_tags")),
              "educational_level": _s(reveal.get("educational_level"), 40), "description": _s(reveal.get("description"), 8000),
              "interpretation": _s(reveal.get("interpretation"), 8000),
              "correct_decision": _s(reveal.get("correct_decision"), 2000), "frames": frames}
    embed = video.get("embed_url")
    return {
        "clip_id": _i(body.get("clip_id")), "clip_code": _s(body.get("clip_code"), 40) or "",
        "favourite": bool(body.get("favourite")), "solved": solved, "exempt": exempt,
        "next_clip_id": _i(body.get("next_clip_id")), "question": _s(body.get("question"), 600) or "",
        "embed_url": embed if isinstance(embed, str) and embed.startswith("https://") else None,
        "subanswers": subs, "results": results, "score": _result(body.get("score")), "reveal": rv,
    }


def stats(items: List[Mapping[str, Any]]) -> Dict[str, Any]:
    """Skuteczność z rozwiązanych (wiersze z `list_row`): klip „dobrze” = pełny wynik; własne klipy osobno."""
    solved = [r for r in items if r.get("result")]
    right = sum(r["result"]["right"] for r in solved)
    total = sum(r["result"]["total"] for r in solved)
    full = sum(1 for r in solved if r["result"]["right"] == r["result"]["total"])
    tags: Dict[str, Dict[str, int]] = {}
    for r in solved:
        for t in r.get("video_tags") or []:
            d = tags.setdefault(t, {"tag": t, "solved": 0, "full": 0})
            d["solved"] += 1
            d["full"] += 1 if r["result"]["right"] == r["result"]["total"] else 0
    return {
        "solved": len(solved), "full": full, "partial": len(solved) - full,
        "own": sum(1 for r in items if r.get("exempt") and not r.get("result")),
        "right": right, "total": total, "accuracy": round(right / total, 4) if total else None,
        "clip_rate": round(full / len(solved), 4) if solved else None,
        "by_tag": sorted(tags.values(), key=lambda d: (-d["solved"], d["tag"])),
    }


# ─── Podpisane adresy klatek (obraz w <img> bez nagłówka autoryzacji) ───────


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def sign_frame(secret: str, path: str, scope: str, judge: str, exp: int) -> str:
    msg = f"vlframe|{path}|{scope}|{judge}|{exp}".encode()
    return _b64(hmac.new(secret.encode(), msg, hashlib.sha256).digest()[:18])


def frame_ok(secret: str, path: str, scope: str, judge: str, exp: int, sig: str, now: Optional[float] = None) -> bool:
    if not secret or exp < (now if now is not None else time.time()):
        return False
    return hmac.compare_digest(sign_frame(secret, path, scope, judge, exp), sig or "")
