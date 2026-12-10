"""
Strona wyników egzaminu (08.12.2026) - model bez bazy, wspólny dla pliku HTML, PDF, XLSX,
podglądu w aplikacji i strony publicznej bazapodreka.app/wyniki/<kod>.

Kontrakt: BAZA/docs/egzamin-api.md, sekcja „Strona wyników (08.12.2026)”.

Zasady liczb (decyzje właściciela 08.12.2026):
  - trzy grupy: `due` zobowiązani, `all` wszyscy, `voluntary` dodatkowi (`attempts[].voluntary`);
    KAŻDA liczba grupy (zdawalność, średnie, rozkład, przepisy, pytania, lista, miejsca) liczona
    tylko z jej osób. Żadna liczba nie miesza grup.
  - frekwencja „X z N” zawsze ze zobowiązanych; dodatkowi obok, osobno.
  - osoba liczy się raz: najlepsze zakończone podejście (`exam_report_rules.best_attempts`);
    przepisy i najtrudniejsze pytania też z tych podejść (punkty / maksimum pytań).
  - jawność `level`: names (nazwisko + procent) · names_nopct · initials · stats. Model jest
    budowany z JAWNEJ listy pól na poziom - czego poziom nie pozwala, tego w modelu nie ma.
  - rzetelność nigdy publicznie; w pliku tylko z sekcją `integrity`.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence

from app import exam_report_rules as R
from app.exam_rules import ExamError, number_key

AUDIENCES = ("due", "all", "voluntary")
AUDIENCE_LABELS = {"due": "Zobowiązani", "all": "Wszyscy", "voluntary": "Dodatkowi"}
LEVELS = ("names", "names_nopct", "initials", "stats")
LEVEL_LABELS = {
    "names": "imiona, nazwiska i wyniki",
    "names_nopct": "imiona i nazwiska bez wyników",
    "initials": "inicjały",
    "stats": "tylko statystyki",
}
THEMES = ("province", "elegant", "premium")
FORMATS = ("html", "pdf", "xlsx")
SECTIONS = ("attendance", "scores", "histogram", "rules", "hardest", "ranking", "missing", "integrity")
DEFAULT_SECTIONS = ("attendance", "scores", "histogram", "rules", "ranking")
SECTION_LABELS = {
    "attendance": "Frekwencja",
    "scores": "Wyniki",
    "histogram": "Rozkład wyników",
    "rules": "Przepisy",
    "hardest": "Najtrudniejsze pytania",
    "ranking": "Lista wyników",
    "missing": "Nie przystąpili",
    "integrity": "Rzetelność",
}
HARDEST_LIMIT = 5
#: Stare motywy pliku -> najbliższy nowy (stara aplikacja bez `page`).
LEGACY_THEME = {"paper": "elegant", "night": "premium", "ink": "province", "zprp": "province"}
LEGACY_SECTIONS = {
    "summary": ("attendance", "scores"), "histogram": ("histogram",), "weakest": ("rules",),
    "questions": ("hardest",), "violations": ("integrity",), "ranking": ("ranking",), "missing": ("missing",),
}


# ---------------------------------------------------------------------------
# Słowa
# ---------------------------------------------------------------------------


def plural(n: int, one: str, few: str, many: str) -> str:
    """Odmiana po liczebniku: 1 osoba, 2-4 osoby (bez 12-14), reszta osób."""
    n = abs(int(n))
    if n == 1:
        return one
    if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14:
        return few
    return many


def people_word(n: int) -> str:
    return plural(n, "osoba", "osoby", "osób")


def of_people(n: int) -> str:
    """Dopełniacz po „z”: „z 1 osoby”, „z 12 osób”."""
    return "osoby" if int(n) == 1 else "osób"


# ---------------------------------------------------------------------------
# Opcje
# ---------------------------------------------------------------------------


def _bad(message: str) -> ExamError:
    return ExamError("BAD_EXPORT", message)


def clean_page(raw: Any, *, public: bool = False) -> Dict[str, Any]:
    """`page` od komisji po sprawdzeniu. Zła wartość = 400 BAD_EXPORT ze zdaniem (zero cichych przycięć).
    Kolejność `sections` to kolejność na stronie; powtórzenia odpadają. Publicznie rzetelność odpada zawsze."""
    if raw is None:
        raw = {}
    if not isinstance(raw, Mapping):
        raise _bad("Ustawienia strony: oczekuję obiektu {audience, level, theme, sections}.")
    audience = str(raw.get("audience") or "due")
    if audience not in AUDIENCES:
        raise _bad("Grupa: zobowiązani (due), wszyscy (all) albo dodatkowi (voluntary).")
    level = str(raw.get("level") or "names")
    if level == "points":  # stare słowo aplikacji = nazwiska z wynikami
        level = "names"
    if level not in LEVELS:
        raise _bad("Jawność: names, names_nopct, initials albo stats.")
    theme = str(raw.get("theme") or "province")
    if theme not in THEMES:
        theme = LEGACY_THEME.get(theme, "")
    if theme not in THEMES:
        raise _bad("Motyw: barwy okręgu (province), jasny elegancki (elegant) albo ciemny premium (premium).")
    sections_raw = raw.get("sections")
    if sections_raw is None:
        sections = list(DEFAULT_SECTIONS)
    elif not isinstance(sections_raw, (list, tuple)):
        raise _bad("Sekcje: oczekuję listy nazw.")
    else:
        sections = [str(s) for s in sections_raw]
    unknown = [s for s in sections if s not in SECTIONS]
    if unknown:
        raise _bad(f"Nie znam sekcji strony: {', '.join(unknown)}.")
    ordered: List[str] = []
    for s in sections:
        if public and s == "integrity":
            continue
        if s not in ordered:
            ordered.append(s)
    if not ordered:
        raise _bad("Zaznacz co najmniej jedną sekcję - pusta strona nikomu się nie przyda.")
    out: Dict[str, Any] = {"audience": audience, "level": level, "theme": theme, "sections": ordered}
    # Pole opcjonalne (09.12.2026): zdjęcia osób na stronie publicznej i w podglądzie. Brak = domyślnie tak
    # (o ile poziom jawności pokazuje osoby); pole trafia do `page` tylko, gdy komisja je wysłała.
    if raw.get("photos") is not None:
        if not isinstance(raw.get("photos"), bool):
            raise _bad("Zdjęcia: tak albo nie (true/false).")
        out["photos"] = raw["photos"]
    return out


def legacy_page(raw: Mapping[str, Any]) -> Dict[str, Any]:
    """Stara aplikacja (bez `page`): anonimizacja -> inicjały, stare sekcje i motywy -> nowe."""
    sections: List[str] = []
    for s in raw.get("sections") or ["summary", "histogram", "weakest", "ranking", "missing"]:
        for new in LEGACY_SECTIONS.get(str(s), ()):
            if new not in sections:
                sections.append(new)
    return clean_page({"audience": "due", "level": "initials" if raw.get("anonymize") else "names",
                       "theme": raw.get("theme") or "province", "sections": sections or list(DEFAULT_SECTIONS)})


def clean_export(raw: Mapping[str, Any]) -> Dict[str, Any]:
    """Opcje eksportu strony wyników (`kind: exam`). `page` brak = mapowanie starych pól."""
    fmt = str(raw.get("format") or "pdf").lower()
    if fmt not in FORMATS:
        raise _bad(f"Format pliku: dozwolone są {', '.join(FORMATS)}.")
    page = clean_page(raw["page"]) if raw.get("page") is not None else legacy_page(raw)
    return {"kind": "exam", "format": fmt, "page": page}


# ---------------------------------------------------------------------------
# Model
# ---------------------------------------------------------------------------


def _in_group(a: Mapping[str, Any], audience: str) -> bool:
    if audience == "all":
        return True
    return bool(a.get("voluntary")) == (audience == "voluntary")


def initials(name: Any) -> str:
    from app.exam_public_rules import initials as _ini

    return _ini(name)


def _r(v: Any, digits: int = 2) -> Optional[float]:
    return None if v is None else round(float(v), digits)


def _question_rates(best: Sequence[Mapping[str, Any]], qmeta: Mapping[str, Mapping[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """qid -> {points, max, total, picks} z wierszy pytań najlepszych podejść (bez unieważnionych).
    `total` = ile osób grupy miało to pytanie w arkuszu (pytania losowane z puli), `picks` = klucz -> ile osób
    wybrało tę odpowiedź (z `selected`, gdy raport je niesie)."""
    out: Dict[str, Dict[str, Any]] = {}
    for a in best:
        for row in a.get("questions") or []:
            qid = row.get("qid")
            meta = qmeta.get(qid)
            if not meta or row.get("voided") or meta.get("voided"):
                continue
            g = out.setdefault(qid, {"points": 0.0, "max": 0.0, "total": 0, "picks": {}, "seen": 0})
            mx = row.get("max")
            mx = 1.0 if mx is None else float(mx)
            pts = row.get("points")
            if pts is None:
                pts = 1.0 if row.get("correct") else 0.0
            g["points"] += float(pts)
            g["max"] += mx
            g["total"] += 1
            if "selected" in row:
                g["seen"] += 1
                for key in dict.fromkeys(str(k) for k in row.get("selected") or []):
                    g["picks"][key] = g["picks"].get(key, 0) + 1
    return out


def _rules(rates: Mapping[str, Mapping[str, Any]], qmeta: Mapping[str, Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Wiersz na przepis: pytania z puli (bez unieważnionych), odpowiedzi grupy, skuteczność, najtrudniejsze pytanie."""
    titles = R.rule_titles()
    agg: Dict[Any, Dict[str, Any]] = {}
    for qid, q in qmeta.items():
        if q.get("voided"):
            continue
        rule = q.get("rule")
        g = agg.setdefault(rule, {"rule": rule, "title": None, "questions": 0, "answers": 0, "_p": 0.0, "_m": 0.0, "worst": None})
        g["questions"] += 1
        r = rates.get(qid)
        if not r or not r["max"]:
            continue
        g["answers"] += r["total"]
        g["_p"] += r["points"]
        g["_m"] += r["max"]
        rate = r["points"] / r["max"]
        if g["worst"] is None or rate < g["worst"]["rate"] - 1e-9 or (
                abs(rate - g["worst"]["rate"]) < 1e-9 and number_key(q.get("number")) < number_key(g["worst"]["number"])):
            g["worst"] = {"number": q.get("number"), "rate": round(rate, 4)}
    out = []
    for g in agg.values():
        p, m = g.pop("_p"), g.pop("_m")
        try:
            g["title"] = titles.get(int(g["rule"]))
        except (TypeError, ValueError):
            g["title"] = None
        g["rate"] = round(p / m, 4) if m else None
        g["points"], g["max"] = round(p, 2), round(m, 2)
        out.append(g)

    def key(g: Mapping[str, Any]):
        try:
            return (0, int(g["rule"]))
        except (TypeError, ValueError):
            return (1, 0)

    out.sort(key=key)
    return out


LETTERS = "ABCDEFGHIJ"


def _answers(q: Mapping[str, Any], picks: Optional[Mapping[str, int]], seen: int) -> Optional[List[Dict[str, Any]]]:
    """Odpowiedzi pytania po zakończeniu egzaminu: litera wg kolejności w banku, treść, czy poprawna,
    jaka część osób z tym pytaniem ją wybrała (`share`, None = nie wiemy). Bez treści odpowiedzi = None."""
    answers = q.get("answers") or []
    if not answers:
        return None
    correct = {str(k) for k in q.get("correct_keys") or []}
    out = []
    for i, a in enumerate(answers):
        key = str(a.get("key"))
        share = None
        if picks is not None and seen:
            share = round(picks.get(key, 0) / seen, 4)
        out.append({"key": key, "letter": LETTERS[i] if i < len(LETTERS) else str(i + 1), "text": a.get("text"),
                    "correct": key in correct, "share": share})
    return out


def _hardest(rates: Mapping[str, Mapping[str, Any]], qmeta: Mapping[str, Mapping[str, Any]], reveal: bool) -> List[Dict[str, Any]]:
    """Najtrudniejsze pytania grupy: treść, przepis, skuteczność, ile osób miało pytanie (`total`).
    Klucz i rozkład wyborów (`answers`) TYLKO po zakończeniu egzaminu (`reveal`); wcześniej pola nie ma."""
    rows = []
    for qid, r in rates.items():
        if not r["max"]:
            continue
        q = qmeta[qid]
        row = {"number": q.get("number"), "rule": q.get("rule"), "rule_label": R.rule_label(q.get("rule")),
               "text": q.get("text"), "multi": bool(q.get("multi")), "rate": round(r["points"] / r["max"], 4),
               "total": r["total"]}
        if reveal:
            row["answers"] = _answers(q, r.get("picks") if r.get("seen") else None, r.get("seen") or 0)
        rows.append(row)
    rows.sort(key=lambda q: (q["rate"], number_key(q["number"])))
    return rows[:HARDEST_LIMIT]


def _swarm(best: Sequence[Mapping[str, Any]], level: str, photos: Mapping[str, str]) -> List[List[Dict[str, Any]]]:
    """Rozkład „każda kropka to osoba”: 10 przedziałów po 10%, w każdym osoby od najniższego wyniku.
    Pola z jawnej listy poziomu: `names` osoba z wynikiem; `stats` sam wynik bez osoby; `names_nopct`
    i `initials` tylko znak zaliczenia (nazwisko lub inicjały przy przedziale zdradziłyby wynik)."""
    bins: List[List[Dict[str, Any]]] = [[] for _ in range(10)]
    for a in sorted(best, key=lambda a: (float(a.get("percent") or 0), str(a.get("judge_name") or "").lower())):
        p = float(a.get("percent") or 0)
        tok: Dict[str, Any] = {"passed": bool(a.get("passed"))}
        if level == "names":
            name = str(a.get("judge_name") or "").strip() or "?"
            tok.update(name=name, initials=initials(name), percent=_r(p), points=_r(a.get("points")), max=_r(a.get("max")))
            photo = photos.get(str(a.get("judge_id")))
            if photo:
                tok["photo"] = photo
            if a.get("source") == "discord":
                tok["discord"] = True
        elif level == "stats":
            tok["percent"] = _r(p)
        bins[min(9, max(0, int(p // 10)))].append(tok)
    return bins


def _person(r: Mapping[str, Any], level: str, *, show_province: bool, photo: Optional[str]) -> Dict[str, Any]:
    """Wiersz listy z JAWNEJ listy pól poziomu."""
    name = str(r.get("judge_name") or "").strip() or "?"
    row: Dict[str, Any] = {"place": r.get("place"), "passed": bool(r.get("passed")), "voluntary": bool(r.get("voluntary")),
                           "initials": initials(name)}
    if r.get("source") == "discord":
        row["discord"] = True
    if level in ("names", "names_nopct"):
        row["name"] = name
        if show_province:
            row["province"] = r.get("province")
        if photo:
            row["photo"] = photo
    if level == "names":
        row["percent"] = _r(r.get("percent"))
        row["points"] = _r(r.get("points"))
        row["max"] = _r(r.get("max"))
    return row


def _group(report: Mapping[str, Any], audience: str, page: Mapping[str, Any], qmeta: Mapping[str, Mapping[str, Any]], *,
           public: bool, photos: Mapping[str, str], show_province: bool, reveal: bool = False) -> Dict[str, Any]:
    level = page["level"]
    sections = page["sections"]
    exact = level in ("names", "stats")
    pass_percent = float((report.get("summary") or {}).get("pass_percent") or (report.get("exam") or {}).get("pass_percent") or 0)
    attempts = [a for a in report.get("attempts") or [] if _in_group(a, audience)]
    s = R.summary(attempts, 0, pass_percent)
    best = R.best_attempts(attempts)
    scored = any("questions" in a for a in attempts)
    group: Dict[str, Any] = {
        "key": audience, "label": AUDIENCE_LABELS[audience],
        "people": len({str(a.get("judge_id")) for a in attempts}),
        "finished": s["finished_people"], "in_progress": s["in_progress"],
        "passed": s["passed"], "failed": s["failed"], "pass_rate": s["pass_rate"],
        "avg_percent": s["avg_percent"], "median_percent": s["median_percent"],
        # Najlepszy wynik obok listy bez procentów zdradziłby wynik zwycięzcy.
        "best_percent": s["best_percent"] if exact else None,
        "avg_duration_s": s["avg_duration_s"],
        "min_duration_s": min((d for d in (R._duration(a) for a in best) if d is not None), default=None),
        "histogram": list(s["histogram_10pct"]),
        "dots": sorted((_r(a["percent"]) for a in best), reverse=True) if exact else None,
        "swarm": _swarm(best, level, photos if level in ("names", "names_nopct") else {}),
        # Ilu osobom grupy liczy się wynik z Discorda (BAZA zna tylko ich wynik i czas, bez arkusza).
        "discord": sum(1 for a in best if a.get("source") == "discord"),
        "rules": None, "hardest": None, "ranking": None, "missing": None, "missing_count": None, "integrity": None,
    }
    if scored:
        rates = _question_rates(best, qmeta)
        if "rules" in sections:
            group["rules"] = _rules(rates, qmeta)
        if "hardest" in sections:
            group["hardest"] = _hardest(rates, qmeta, reveal)
    elif audience == "all":
        # Raport bez wierszy pytań (stary serwer, testy): liczby z całego raportu - tylko dla „Wszyscy”.
        if "rules" in sections:
            group["rules"] = [{"rule": w["rule"], "title": R.rule_titles().get(w["rule"]) if isinstance(w["rule"], int) else None,
                               "questions": w["questions"], "answers": w["answers"], "rate": w["correct_rate"],
                               "worst": {"number": w["worst"]["number"], "rate": w["worst"]["correct_rate"]} if w.get("worst") else None}
                              for w in R.weakest_rules(report.get("questions") or [], limit=0)]
        if "hardest" in sections:
            group["hardest"] = []
            for q in R.hardest_questions(report.get("questions") or []):
                row = {"number": q.get("number"), "rule": q.get("rule"), "rule_label": R.rule_label(q.get("rule")),
                       "text": q.get("text"), "multi": bool(q.get("multi")), "rate": _r(q.get("correct_rate"), 4),
                       "total": int(q.get("total") or 0)}
                if reveal:
                    dist = q.get("distribution") or {}
                    seen = int(q.get("total") or 0)
                    row["answers"] = _answers(q, {str(k): int(v or 0) for k, v in dist.items()} if dist else None, seen)
                group["hardest"].append(row)
    if "ranking" in sections and level != "stats":
        # Wspólne miejsce: kolejność wg czasu pisania, potem wg chwili oddania (podium bierze pierwszych).
        ranked = sorted(R.ranking(attempts), key=lambda r: (
            r.get("place") or 0, R._duration(r) if R._duration(r) is not None else float("inf"),
            str(r.get("finished_at") or "~"), str(r.get("judge_name") or "").lower()))
        durs = [d for d in (R._duration(r) for r in ranked) if d is not None]
        fastest = min(durs) if durs else None
        rows_out = []
        for r in ranked:
            row = _person(r, level, show_province=show_province,
                          photo=photos.get(str(r.get("judge_id"))) if level != "initials" else None)
            if fastest is not None and level != "initials" and R._duration(r) == fastest:
                row["fastest_s"] = _r(fastest)
            rows_out.append(row)
        group["ranking"] = rows_out
    if "missing" in sections and audience != "voluntary":
        missing = sorted(report.get("missing") or [], key=lambda m: (str(m.get("name") or "").lower(), str(m.get("judge_id"))))
        group["missing_count"] = len(missing)
        if level != "stats":
            rows = []
            for m in missing:
                name = str(m.get("name") or "").strip() or "?"
                row: Dict[str, Any] = {"initials": initials(name)}
                if level != "initials":
                    row["name"] = name
                    if show_province:
                        row["province"] = m.get("province")
                    photo = photos.get(str(m.get("judge_id")))
                    if photo:
                        row["photo"] = photo
                rows.append(row)
            group["missing"] = rows
    if "integrity" in sections and not public:
        vm = R.violation_map(attempts)
        group["integrity"] = {"levels": vm["levels"], "kinds": [{"label": k["label"], "people": k["people"], "events": k["events"]}
                                                                for k in vm["kinds"]], "clean": vm["clean"]}
    return group


def _display_province(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if text.isupper():
        text = "-".join(part.capitalize() for part in text.lower().split("-"))
    return text


def build_model(report: Mapping[str, Any], page: Mapping[str, Any], *, public: bool = False,
                photos: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:
    """Model strony z raportu komisji (`exam_report_service.build_report`, najlepiej `with_scores=True`).

    `photos` (numer -> adres) tylko dla strony publicznej z włączonymi zdjęciami; plik ma monogramy."""
    exam = report.get("exam") or {}
    s = report.get("summary") or {}
    attempts = list(report.get("attempts") or [])
    has_voluntary = any(a.get("voluntary") for a in attempts)
    provinces = {R.province_key(a.get("province")) for a in attempts if a.get("province")}
    provinces |= {R.province_key(m.get("province")) for m in report.get("missing") or [] if m.get("province")}
    # Okręg przy osobie tylko, gdy na liście jest więcej niż jeden (egzamin krajowy bez wycinka).
    show_province = len(provinces) > 1
    qmeta = {q["qid"]: q for q in report.get("questions") or [] if q.get("qid")}
    reveal = answers_open(report)
    audiences = list(AUDIENCES) if has_voluntary else ["due"]
    default = page["audience"] if has_voluntary else "due"
    groups = {aud: _group(report, aud, page, qmeta, public=public, photos=photos or {}, show_province=show_province,
                          reveal=reveal)
              for aud in audiences}
    if not has_voluntary:
        groups["due"]["label"] = "Wszyscy"
    national = exam.get("scope") == "national"
    province = exam.get("cut_province") or exam.get("province")
    return {
        "public": public,
        "page": dict(page),
        "generated_at": report.get("generated_at"),
        "exam": {
            "name": exam.get("name") or "Egzamin z przepisów",
            "scope": exam.get("scope"), "national": national, "cut": bool(exam.get("cut_province")),
            "province": province, "province_label": _display_province(province),
            "window_start": exam.get("window_start"), "window_end": exam.get("window_end"),
            "state": exam.get("state"), "question_count": exam.get("question_count"),
            "time_total_min": exam.get("time_total_min"),
            "pass_percent": s.get("pass_percent") if s.get("pass_percent") is not None else exam.get("pass_percent"),
            #: Klucz i rozkład wyborów najtrudniejszych pytań są na stronie dopiero po zakończeniu egzaminu.
            "answers_open": reveal,
        },
        "attendance": {
            "invited": int(s.get("invited") or 0), "attended": int(s.get("people") or 0),
            "missing": int(s.get("missing") or 0), "rate": s.get("attendance_rate"),
            "in_progress_due": sum(1 for a in attempts if not a.get("voluntary") and a.get("status") == "in_progress"
                                   and not any(b.get("judge_id") == a.get("judge_id") and b.get("status") in R.FINISHED
                                               for b in attempts)),
            "voluntary_people": int(s.get("voluntary_people") or 0),
            "voluntary_invited": int(s.get("voluntary_invited") or 0),
        },
        "has_voluntary": has_voluntary,
        "show_province": show_province,
        "audiences": audiences,
        "default": default,
        "groups": groups,
    }


def answers_open(report: Mapping[str, Any]) -> bool:
    """Egzamin zakończony: okno zamknięte i nikt już nie pisze (decyzja właściciela 09.12.2026).
    Dopiero wtedy strona niesie poprawne odpowiedzi i rozkład wyborów."""
    if (report.get("exam") or {}).get("state") != "closed":
        return False
    return not any(a.get("status") == "in_progress" for a in report.get("attempts") or [])


def public_photos(page: Mapping[str, Any], link_photos: Optional[bool] = None, *, from_page: bool = True) -> bool:
    """Czy pokazać zdjęcia osób: poziom z nazwiskami i `page.photos` (brak = tak). Link bez `page`
    (stara aplikacja) decyduje starym polem `photos`."""
    if page.get("level") not in ("names", "names_nopct"):
        return False
    if "photos" in page:
        return bool(page["photos"])
    return True if from_page else bool(link_photos)


def ranking_names(model: Mapping[str, Any]) -> Iterable[str]:
    """Napisy do postępu zadania (już na poziomie jawności strony)."""
    group = model["groups"][model["default"]]
    for row in group.get("ranking") or []:
        yield row.get("name") or row.get("initials") or ""
