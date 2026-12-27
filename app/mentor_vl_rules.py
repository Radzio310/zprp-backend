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
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional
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


def scopes_for(*, personal_on: bool) -> List[str]:
    """Wideoteka działa wyłącznie na osobistym koncie Bastionu - także u admina (decyzja właściciela 06.12.2026):
    połączenie domyślne nigdy nie odpowiada w quizie ani nie czyta cudzych wyników."""
    return ["personal"] if personal_on else []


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


def race_solved(counts: Mapping[str, Any], st: Mapping[str, Any]) -> int:
    """Rozwiazane do wyscigu = licznik zakladki „Rozwiazane” (z wlasnymi klipami bez wyniku), nie tylko ocenione."""
    n = counts.get("solved")
    return int(n) if n is not None else int(st.get("solved") or 0)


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


# ─── Handball Bastion 2.0 (06.12.2026): kafle, wyszukiwanie, mapa aktywności, wyścig ─────

import datetime as _dt
import json as _json
import unicodedata as _ud

#: Temat pytania z treści odpowiedzi do wyboru (pytanie bywa ogólne: „Jaka decyzja jest prawidłowa?”).
#: Odpowiedzi są widoczne przed rozwiązaniem, więc temat niczego nie zdradza. Kolejność = ważność.
TOPICS = (
    ("dyskwalifikac", "Dyskwalifikacja"),
    ("wykluczeni", "Wykluczenie"),
    ("ostrzezeni", "Ostrzeżenie"),
    ("rzut karny", "Rzut karny"),
    ("rzut wolny", "Rzut wolny"),
    ("faul w ataku", "Faul w ataku"),
    ("gra pasywn", "Gra pasywna"),
    ("pasywn", "Gra pasywna"),
    ("krok", "Błąd kroków"),
    ("podwojn", "Podwójny kozioł"),
    ("pole bramkowe", "Pole bramkowe"),
    ("obszar bramkow", "Pole bramkowe"),
    ("bramkarz", "Bramkarz"),
    ("zmian", "Zmiany"),
    ("rzut od bramki", "Rzut od bramki"),
    ("rzut z autu", "Rzut z autu"),
    ("rzut sedziowski", "Rzut sędziowski"),
    ("time-out", "Time-out"),
    ("czas gry", "Czas gry"),
    ("gol", "Bramka"),
    ("bramka", "Bramka"),
    ("korzysc", "Korzyść"),
    ("grac dalej", "Gra dalej"),
)
QUESTION_GENERIC = ("jaka decyzja jest prawidlowa", "jaka decyzja jest prawidłowa")


def is_generic(question: Optional[str]) -> bool:
    """Pytanie powtarzane w prawie każdym klipie („Jaka decyzja jest prawidłowa?”) - kafel pokazuje wtedy odpowiedzi."""
    q = fold(question)
    return not q or q.strip(" ?") in QUESTION_GENERIC


def fold(text: Any) -> str:
    """Małe litery bez polskich znaków (wyszukiwanie „wykluczenie” = „WYKLUCZENIE” = „wykluczenie”)."""
    t = str(text or "").replace("ł", "l").replace("Ł", "L")
    t = _ud.normalize("NFKD", t)
    return "".join(c for c in t if not _ud.combining(c)).lower()


def topics(options: List[str], question: Optional[str] = None, limit: int = 3) -> List[str]:
    """Do trzech tematów z odpowiedzi (i pytania, gdy nie jest ogólne)."""
    hay = " | ".join(fold(o) for o in options)
    q = fold(question)
    if q and q.strip(" ?") not in QUESTION_GENERIC:
        hay = q + " | " + hay
    out: List[str] = []
    for key, label in TOPICS:
        if key in hay and label not in out:
            out.append(label)
        if len(out) >= limit:
            break
    return out


def json_list(raw: Any) -> List[str]:
    if isinstance(raw, list):
        return [str(x) for x in raw if isinstance(x, str)]
    try:
        v = _json.loads(raw) if raw else []
    except (TypeError, ValueError):
        return []
    return [str(x) for x in v if isinstance(x, str)] if isinstance(v, list) else []


def cache_from_clip(body: Mapping[str, Any]) -> Dict[str, Any]:
    """Pola pamięci podręcznej z odczytu klipu (kształt `clip_view` albo surowy portalu). Wykładnia tylko z odczytu
    po rozwiązaniu - przed nim portal jej nie wysyła."""
    subs = [s.get("text") for s in (body.get("subanswers") or []) if isinstance(s, Mapping) and _s(s.get("text"))]
    if not subs:
        subs = [r.get("text") for r in (body.get("results") or []) if isinstance(r, Mapping) and _s(r.get("text"))]
    out: Dict[str, Any] = {"clip_code": _s(body.get("clip_code"), 40), "question": _s(body.get("question"), 600),
                           "options": _json.dumps([_s(x, 600) for x in subs][:12], ensure_ascii=False)}
    reveal = body.get("reveal") if isinstance(body.get("reveal"), Mapping) else None
    if reveal:
        g = reveal.get("game") if isinstance(reveal.get("game"), Mapping) else {}
        out.update(has_reveal=True, description=_s(reveal.get("description"), 8000),
                   interpretation=_s(reveal.get("interpretation"), 8000),
                   correct_decision=_s(reveal.get("correct_decision"), 2000),
                   video_tags=_json.dumps(_keys(reveal.get("video_tags"))),
                   educational_level=_s(reveal.get("educational_level"), 40),
                   game_code=_s(g.get("game_code"), 40), date=_s(g.get("date"), 40),
                   home_team=_s(g.get("home_team"), 120), away_team=_s(g.get("away_team"), 120))
    return out


def tile(row: Mapping[str, Any], cache: Optional[Mapping[str, Any]], solved: bool,
         thumb_url: Optional[str]) -> Dict[str, Any]:
    """Dodatki kafla: pytanie, skrót odpowiedzi, tematy, miniatura; przy rozwiązanym zajawka prawidłowej decyzji."""
    cache = cache or {}
    options = json_list(cache.get("options"))
    question = _s(cache.get("question"), 600)
    out: Dict[str, Any] = {
        "question": question, "question_generic": is_generic(question),
        "options": [o[:140] for o in options[:6]], "topics": topics(options, question),
        "thumb_url": thumb_url, "info_pending": cache.get("info_status") in (None, "pending"),
    }
    if solved and cache.get("has_reveal"):
        out["correct_decision"] = _s(cache.get("correct_decision"), 280)
    return out


def _snippet(text: str, at: int, width: int = 90) -> str:
    start = max(0, at - width // 3)
    end = min(len(text), start + width)
    return ("…" if start else "") + text[start:end].strip() + ("…" if end < len(text) else "")


def search_match(q: str, row: Mapping[str, Any], cache: Optional[Mapping[str, Any]], solved: bool) -> Optional[Dict[str, str]]:
    """Czy wiersz pasuje do frazy (wszystkie słowa, bez polskich znaków). Szuka w kodach i drużynach, w pytaniu
    i odpowiedziach, a w rozwiązanych także w opisie, wykładni i prawidłowej decyzji. Zwraca, gdzie trafiło."""
    words = [w for w in fold(q).split() if w]
    if not words:
        return {"field": "all", "snippet": ""}
    cache = cache or {}
    fields: List[tuple] = [
        ("code", " ".join(str(x or "") for x in (row.get("clip_code"), row.get("game_code"), row.get("home_team"),
                                                   row.get("away_team"), row.get("nominees")))),
        ("question", str(cache.get("question") or "")),
        ("options", " · ".join(json_list(cache.get("options")))),
    ]
    if solved and cache.get("has_reveal"):
        fields += [("correct_decision", str(cache.get("correct_decision") or "")),
                   ("interpretation", str(cache.get("interpretation") or "")),
                   ("description", str(cache.get("description") or "")),
                   ("tags", " ".join(json_list(cache.get("video_tags")) + list(row.get("video_tags") or [])))]
    whole = fold(" ".join(t for _, t in fields))
    if not all(w in whole for w in words):
        return None
    for name, text in fields:
        ft = fold(text)
        at = ft.find(words[0])
        if at >= 0:
            return {"field": name, "snippet": "" if name in ("code", "tags") else _snippet(text, at)}
    return {"field": "all", "snippet": ""}


def activity_plan(known: Mapping[int, Any], solved: List[Mapping[str, Any]], today: _dt.date) -> List[Dict[str, Any]]:
    """Nowe wpisy dziennika: pierwszy odczyt w historii osoby = linia bazowa bez dnia (stare rozwiązania nie zasilają
    mapy), każdy kolejny nowy rozwiązany klip = dziś. Klipy już znane pomija."""
    base = not known
    out = []
    for r in solved:
        cid = r.get("clip_id")
        res = r.get("result") or {}
        if cid is None or cid in known or not res:
            continue
        out.append({"clip_id": int(cid), "day": None if base else today, "hits": res.get("right"), "marks": res.get("total"),
                    "source": "baseline" if base else "sync"})
    return out


def all_done(body: Mapping[str, Any]) -> bool:
    """Wszystko rozwiązane (27.12.2026, zamrożenie serii): portal podał liczniki `counts.todo == 0` i `counts.solved > 0`.
    Brak licznika = nie wiemy (nigdy nie zgadujemy z długości listy ani z `list_view`, który brak zamienia na 0)."""
    counts = body.get("counts") if isinstance(body, Mapping) and isinstance(body.get("counts"), Mapping) else {}
    todo, solved = _i(counts.get("todo")), _i(counts.get("solved"))
    return todo == 0 and solved is not None and solved > 0


def heatmap(entries: List[Mapping[str, Any]], today: _dt.date, weeks: int = 53,
            frozen: Iterable[_dt.date] = ()) -> Dict[str, Any]:
    """Mapa jak w GitHubie: dni od poniedziałku sprzed `weeks` tygodni do dziś, z liczbą rozwiązań i pełnych wyników.
    Seria = kolejne dni z rozwiązaniem kończące się dziś albo wczoraj. `frozen` = dni, w których osoba miała wszystko
    rozwiązane (`mentor_vl_done_days`): taki dzień bez rozwiązania jest zamrożony (`frozen: true`) - nie przerywa serii
    i jej nie wydłuża."""
    ice = {d for d in frozen if isinstance(d, _dt.date)}
    start = today - _dt.timedelta(days=today.weekday() + 7 * (weeks - 1))
    per: Dict[_dt.date, Dict[str, int]] = {}
    for e in entries:
        d = e.get("day")
        if isinstance(d, _dt.datetime):
            d = d.date()
        if not isinstance(d, _dt.date) or d < start or d > today:
            continue
        cell = per.setdefault(d, {"n": 0, "full": 0})
        cell["n"] += 1
        if e.get("marks") and e.get("hits") == e.get("marks"):
            cell["full"] += 1
    days: List[Dict[str, Any]] = []
    d = start
    while d <= today:
        c = per.get(d, {"n": 0, "full": 0})
        day: Dict[str, Any] = {"d": d.isoformat(), "n": c["n"], "full": c["full"]}
        if not c["n"] and d in ice:
            day["frozen"] = True
        days.append(day)
        d += _dt.timedelta(days=1)
    best = run = 0
    for x in days:
        if x["n"]:
            run += 1
        elif not x.get("frozen"):
            run = 0
        best = max(best, run)
    streak = 0
    tail = days[::-1]
    if tail and not tail[0]["n"]:
        tail = tail[1:]  # dziś jeszcze nic: seria liczy się do wczoraj
    for x in tail:
        if x["n"]:
            streak += 1
        elif not x.get("frozen"):
            break
    week = sum(x["n"] for x in days[-7:])
    return {"start": start.isoformat(), "days": days, "total": sum(x["n"] for x in days),
            "active_days": sum(1 for x in days if x["n"]), "streak": streak, "best_streak": best, "last7": week,
            "max": max((x["n"] for x in days), default=0), "frozen_days": sum(1 for x in days if x.get("frozen"))}
