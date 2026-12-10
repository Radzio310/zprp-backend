"""Strona wyników egzaminu (08.12.2026): grupy bez mieszania, jawność, sekcje, HTML/XLSX, strona publiczna."""

import io
import re
from datetime import timedelta

import pytest
from sqlalchemy import MetaData
from sqlalchemy.schema import CreateTable

from app import exam_export as E
from app import exam_public_rules as P
from app import exam_public_service as EP
from app import exam_report_rules as R
from app import exam_results_page_html as PH
from app import exam_results_page_rules as PR
from app import exam_results_page_xlsx as PX
from app import exam_service as S
from app.exam_public_tables import define_tables
from app.exam_rules import ExamError
from test_exam_service import COMMISSION, CORRECT, DELEGATE, OPEN, PLAIN, answer_all, make, st, who  # noqa: F401

ALL_SECTIONS = list(PR.SECTIONS)


def _q(qid, rule):
    return {"qid": qid, "number": qid.replace("q", ""), "rule": rule, "text": f"Treść {qid}", "multi": False,
            "voided": None, "total": 0, "correct_rate": None}


def _att(jid, name, pct, *, voluntary=False, status="submitted", rows=None, level="ok"):
    return {"voluntary": voluntary, "attempt_id": f"a{jid}", "judge_id": jid, "judge_name": name, "province": "ŚLĄSKIE",
            "attempt_no": 1, "status": status, "real_s": 600, "points": None if pct is None else pct / 10, "max": 10,
            "percent": pct, "passed": None if pct is None else pct >= 60,
            "integrity": {"score": 100, "level": level, "breakdown": []}, "questions": rows or []}


def _rows(ok1, ok2):
    return [{"qid": "q1", "points": 1.0 if ok1 else 0.0, "max": 1.0, "correct": ok1, "voided": None},
            {"qid": "q2", "points": 1.0 if ok2 else 0.0, "max": 1.0, "correct": ok2, "voided": None}]


def _report(attempts=None, missing=None, scope="province"):
    attempts = attempts if attempts is not None else [
        _att("1", "Jan Zwykły", 90.0, rows=_rows(True, True)),
        _att("2", "Ola Delegat", 50.0, rows=_rows(True, False), level="warning"),
        _att("3", "Piotr Cichy", 80.0, voluntary=True, rows=_rows(False, True)),
        _att("4", "Ewa Gość", 70.0, voluntary=True, rows=_rows(False, False)),
        _att("5", "Adam Pisze", None, status="in_progress"),
    ]
    missing = missing if missing is not None else [{"judge_id": "9", "name": "Zenon Nieobecny", "province": "ŚLĄSKIE"}]
    return {"exam": {"name": "Egzamin jesienny", "scope": scope, "province": "ŚLĄSKIE", "cut_province": None,
                     "window_start": "2026-12-01T17:00:00+00:00", "window_end": "2026-12-01T19:00:00+00:00",
                     "state": "closed", "question_count": 2, "time_total_min": 30, "pass_percent": 60},
            "generated_at": "2026-12-08T10:00:00+00:00", "summary": R.summary(attempts, len(missing), 60.0, 2),
            "questions": [_q("q1", 8), _q("q2", 16)], "attempts": attempts, "missing": missing, "photos": {}}


def _page(**kw):
    return PR.clean_page({"audience": "due", "level": "names", "theme": "province", "sections": ALL_SECTIONS, **kw})


def test_opcje_zla_wartosc_to_zdanie():
    assert _page()["sections"] == ALL_SECTIONS
    for bad in ({"audience": "goscie"}, {"level": "wszystko"}, {"theme": "neon"}, {"sections": ["kratownica"]}, {"sections": []}):
        with pytest.raises(ExamError) as e:
            PR.clean_page(bad)
        assert e.value.code == "BAD_EXPORT" and e.value.message
    assert PR.clean_page({"level": "points"})["level"] == "names"
    assert "integrity" not in PR.clean_page({"sections": ALL_SECTIONS}, public=True)["sections"]
    legacy = PR.clean_export({"format": "html", "anonymize": True, "theme": "night", "sections": ["summary", "weakest"]})
    assert legacy["page"] == {"audience": "due", "level": "initials", "theme": "premium",
                              "sections": ["attendance", "scores", "rules"]}
    with pytest.raises(ExamError):
        PR.clean_export({"format": "docx"})


def test_grupy_nie_mieszaja_liczb():
    m = PR.build_model(_report(), _page())
    due, every, vol = m["groups"]["due"], m["groups"]["all"], m["groups"]["voluntary"]
    # Frekwencja zawsze ze zobowiązanych: 3 z 4 (Jan, Ola, Adam w trakcie; Zenon nieobecny), dodatkowi osobno.
    a = m["attendance"]
    assert (a["attended"], a["invited"], a["missing"], a["voluntary_people"], a["in_progress_due"]) == (3, 4, 1, 2, 1)
    assert (due["finished"], due["passed"], due["in_progress"]) == (2, 1, 1)
    assert (vol["finished"], vol["passed"]) == (2, 2)
    assert (every["finished"], every["passed"]) == (4, 3)
    assert due["histogram"][9] == 1 and sum(due["histogram"]) == 2 and sum(vol["histogram"]) == 2
    # Miejsca liczone w grupie: Piotr jest pierwszy wśród dodatkowych, drugi wśród wszystkich.
    assert [r["name"] for r in vol["ranking"]] == ["Piotr Cichy", "Ewa Gość"] and vol["ranking"][0]["place"] == 1
    assert [r["place"] for r in every["ranking"]] == [1, 2, 3, 4]
    assert {r["name"] for r in due["ranking"]} == {"Jan Zwykły", "Ola Delegat"}
    # Przepisy z najlepszych podejść grupy.
    rules = {r["rule"]: r["rate"] for r in due["rules"]}
    assert rules == {8: 1.0, 16: 0.5}
    assert {r["rule"]: r["rate"] for r in vol["rules"]} == {8: 0.0, 16: 0.5}
    assert due["missing_count"] == 1 and vol["missing_count"] is None
    assert due["integrity"]["levels"]["warning"] == 1 and vol["integrity"]["levels"]["warning"] == 0
    # Okręgowy z jednym okręgiem: bez okręgu przy osobie.
    assert not m["show_province"] and all("province" not in r for r in every["ranking"])


def test_bez_dodatkowych_jedna_grupa_bez_przelacznika():
    rep = _report(attempts=[_att("1", "Jan Zwykły", 90.0, rows=_rows(True, True))])
    m = PR.build_model(rep, _page(audience="voluntary"))
    assert m["audiences"] == ["due"] and m["default"] == "due"
    html = PH.render(m)
    assert 'class="switch"' not in html and "aud-due" in html


def test_jawnosc_poziomy_nie_wyciekaja():
    rep = _report()
    names = ("Jan Zwykły", "Ola Delegat", "Piotr Cichy", "Zenon Nieobecny")
    stats = PH.render(PR.build_model(rep, _page(level="stats")))
    assert not any(n in stats for n in names) and 'class="list"' not in stats
    ini = PR.build_model(rep, _page(level="initials"))
    html = PH.render(ini)
    assert not any(n in html for n in names) and "J. Z." in html
    for g in ini["groups"].values():
        assert all(set(r) <= {"place", "passed", "voluntary", "initials"} for r in g["ranking"])
        assert g["best_percent"] is None and g["dots"] is None
    nopct = PR.build_model(rep, _page(level="names_nopct"))
    assert all("percent" not in r and "points" not in r for g in nopct["groups"].values() for r in g["ranking"])
    assert "90%" not in PH.render(nopct).split('class="list"')[1]
    full = PH.render(PR.build_model(rep, _page()))
    assert "Jan Zwykły" in full and "90%" in full and "Zenon Nieobecny" in full


def test_rzetelnosc_nigdy_publicznie():
    rep = _report()
    pub = PR.build_model(rep, PR.clean_page({"sections": ALL_SECTIONS}, public=True), public=True)
    assert all(g["integrity"] is None for g in pub["groups"].values())
    assert "Rzetelność" not in PH.render(pub)
    assert "Rzetelność" in PH.render(PR.build_model(rep, _page()))
    assert "Rzetelność" not in PH.render(PR.build_model(rep, _page(sections=["scores"])))


def test_html_samowystarczalny_trzy_panele_i_tekst():
    html = PH.render(PR.build_model(_report(), _page(audience="all", theme="elegant")))
    assert html.startswith("<!doctype html>") and 'class="t-elegant aud-all"' in html
    for aud in ("due", "all", "voluntary"):
        assert f'id="panel-{aud}"' in html
    # Zero zewnętrznych zasobów (bez zdjęć z linku).
    assert not re.search(r'(src|href)="https?://', html) and "@import" not in html
    assert "—" not in html and "–" not in re.sub(r"data:[^)\"]+", "", html)
    assert "@media print" in html and "prefers-reduced-motion" in html
    assert "dodatkowo" in html and "Nie przystąpili" in html
    # Kolejność sekcji z listy.
    html2 = PH.render(PR.build_model(_report(), _page(sections=["ranking", "attendance"])))
    panel = html2.split('id="panel-due"')[1]
    assert panel.index('id="lista"') < panel.index('id="frekwencja"')


def test_odmiana_i_pusty_stan():
    assert [PR.plural(n, "osoba", "osoby", "osób") for n in (1, 2, 5, 12, 22, 25)] == \
        ["osoba", "osoby", "osób", "osób", "osoby", "osób"]
    rep = _report(attempts=[_att("5", "Adam Pisze", None, status="in_progress")])
    html = PH.render(PR.build_model(rep, _page()))
    assert "Wyniki jeszcze się nie pojawiły" in html and "1 osoba właśnie pisze" in html
    assert "zobowiązanych przystąpiło" in html


def test_xlsx_arkusze_wg_jawnosci():
    from openpyxl import load_workbook

    wb = load_workbook(io.BytesIO(PX.render(PR.build_model(_report(), _page(audience="all")))))
    assert wb.sheetnames == ["Podsumowanie", "Wyniki", "Przepisy", "Najtrudniejsze", "Nie przystąpili", "Rzetelność"]
    heads = [c.value for c in wb["Wyniki"][4]]
    assert heads == ["Miejsce", "Imię i nazwisko", "Grupa", "Wynik", "Punkty", "Zaliczenie"]
    wb2 = load_workbook(io.BytesIO(PX.render(PR.build_model(_report(), _page(level="stats")))))
    assert "Wyniki" not in wb2.sheetnames
    text = " ".join(str(c.value) for ws in wb2.worksheets for row in ws.iter_rows() for c in row if c.value)
    assert "Jan Zwykły" not in text and "Zenon" not in text


# ---------------------------------------------------------------------------
# Z bazą: eksport przez zadanie i strona publiczna
# ---------------------------------------------------------------------------


@pytest.fixture
async def links(st):
    (table,) = define_tables(MetaData())
    await st.database.execute(str(CreateTable(table).compile(dialect=st.database._backend._dialect)))
    EP._CACHE.clear()
    EP._PAGE_CACHE.clear()
    return table


async def _done(st):
    exam, _ = await make(st, result_release="immediate", pass_percent=60)
    t = OPEN + timedelta(minutes=5)
    for w, chooser in ((PLAIN, lambda q: [CORRECT[q]]), (DELEGATE, lambda q: ["a"])):
        state = await S.start_attempt(st, w, exam["id"], {}, now=t)
        await answer_all(st, w, state["attempt"]["id"], t, choose=chooser, state=state)
    return exam, t + timedelta(minutes=10)


async def test_eksport_html_i_xlsx_przez_zadanie(st, tmp_path, monkeypatch):
    from app import exam_report_service as RS

    monkeypatch.setattr(E, "EXPORT_DIR", str(tmp_path))
    exam, _ = await _done(st)
    for fmt in ("html", "xlsx"):
        options = PR.clean_export({"format": fmt, "page": {"level": "names", "sections": ALL_SECTIONS}})
        job = E.new_job("2", exam["id"], fmt)
        await E.run(job, RS.compose_page(st, COMMISSION, exam["id"], options))
        view = job.view()
        assert view["status"] == "ready", view
        path, name, media = E.file_for(view["file"]["token"])
        assert name.endswith("." + fmt) and media == E.MEDIA[fmt]
        data = open(path, "rb").read()
        if fmt == "html":
            assert b"Jan Zwyk" in data and b"Lista wynik" in data
        else:
            assert data[:2] == b"PK"
    E._JOBS.clear()


async def test_strona_publiczna_html_wg_linku(st, links):
    exam, now = await _done(st)
    # Stara aplikacja: stare słowa. „names” = bez procentów (znaczenie się nie zmienia).
    out = await EP.set_link(st, links, COMMISSION, exam["id"], {"level": "initials", "hardest": True}, now=now)
    assert out["level"] == "initials" and out["page"]["level"] == "initials" and "hardest" in out["page"]["sections"]
    html = await EP.public_page(st, links, out["code"], now=now)
    assert "Jan Zwykły" not in html and "J. Z." in html and "Najtrudniejsze pytania" in html
    assert 'id="rzetelnosc"' not in html and 'id="nieobecni"' not in html
    old = await EP.set_link(st, links, COMMISSION, exam["id"], {"level": "names"}, now=now)
    assert old["level"] == "names" and old["page"]["level"] == "names_nopct"
    html = await EP.public_page(st, links, old["code"], now=now)
    assert "Jan Zwykły" in html and "100%" not in html.split('class="list"')[1]
    # Nowa aplikacja: `page` z generatora - grupa, sekcje (z nieobecnymi), rzetelność odrzucona.
    page = {"audience": "all", "level": "names", "theme": "elegant",
            "sections": ["ranking", "missing", "integrity", "attendance"]}
    new = await EP.set_link(st, links, COMMISSION, exam["id"], {"page": page, "photos": False}, now=now)
    assert new["code"] == old["code"] and new["level"] == "points" and new["theme"] == "elegant"
    assert new["page"]["sections"] == ["ranking", "missing", "attendance"] and new["page"]["audience"] == "all"
    html = await EP.public_page(st, links, new["code"], now=now)
    assert 'id="nieobecni"' in html and 'id="rzetelnosc"' not in html and "100%" in html
    assert html.index('id="lista"') < html.index('id="frekwencja"')
    # Stary JSON widzi odpowiednik w starym słowniku.
    assert (await EP.public_results(st, links, new["code"], now=now))["level"] == "points"
    # Stara aplikacja zapisuje znowu stare pola: `page` znika, strona wraca do tłumaczenia.
    back = await EP.set_link(st, links, COMMISSION, exam["id"], {"level": "names"}, now=now)
    assert back["page"]["level"] == "names_nopct" and "missing" not in back["page"]["sections"]
    with pytest.raises(ExamError) as e:
        await EP.set_link(st, links, COMMISSION, exam["id"], {"page": {"sections": ["integrity"]}}, now=now)
    assert e.value.status == 400 and e.value.code == "BAD_PUBLIC_LINK"
    await EP.disable_link(st, links, COMMISSION, exam["id"], now=now)
    with pytest.raises(ExamError) as e:
        await EP.public_page(st, links, new["code"], now=now)
    assert e.value.status == 410
    assert "Tej strony już nie ma" in PH.error_page(410, e.value.message)


def test_stare_slowo_poziomu_nie_zmienia_znaczenia():
    assert P.page_level("names") == "names_nopct" and P.page_level("points") == "names"
    assert P.clean_settings({"level": "names"}) == {"level": "names", "theme": "province", "page_json": None,
                                                    "photos": False, "hardest": False}
    assert P.page_settings({"level": "stats", "hardest": False})["sections"] == ["attendance", "scores", "histogram", "rules"]
    # Zepsuty JSON nie odsłania więcej niż stare pole.
    assert P.page_settings({"level": "names", "page_json": "{zepsute"})["level"] == "names_nopct"
    assert "integrity" not in P.page_settings({"level": "points", "page_json": '{"sections": ["integrity", "scores"]}'})["sections"]


def test_trasy_strony_podpiete():
    import pathlib

    root = pathlib.Path(__file__).resolve().parents[1]
    src = (root / "app" / "exam_results.py").read_text(encoding="utf-8")
    assert '"/exams/{exam_id}/exports/preview"' in src
    pub = (root / "app" / "exam_public.py").read_text(encoding="utf-8")
    assert '"/public/exam-results/{code}/page"' in pub
    vercel = (root.parent / "BAZA_web" / "vercel.json").read_text(encoding="utf-8")
    assert "/public/exam-results/:kod/page" in vercel


# ---------------------------------------------------------------------------
# Druga runda (09.12.2026): klucz po zakończeniu, liczba osób z pytaniem, jawność dymków, zdjęcia
# ---------------------------------------------------------------------------


def _keyed_report(state="closed", writing=False):
    """Pytanie q1 (poprawna `b`), q2 (wielokrotnego wyboru, poprawne `a` i `c`) z wyborami osób."""
    def rows(sel1, sel2):
        ok1, ok2 = sel1 == ["b"], sorted(sel2) == ["a", "c"]
        return [{"qid": "q1", "points": float(ok1), "max": 1.0, "correct": ok1, "voided": None, "selected": sel1},
                {"qid": "q2", "points": float(ok2), "max": 1.0, "correct": ok2, "voided": None, "selected": sel2}]

    attempts = [
        _att("1", "Jan Zwykły", 100.0, rows=rows(["b"], ["a", "c"])),
        _att("2", "Ola Delegat", 0.0, rows=rows(["a"], ["a"])),
        _att("3", "Piotr Cichy", 50.0, voluntary=True, rows=rows(["b"], ["b"])),
    ]
    if writing:
        attempts.append(_att("5", "Adam Pisze", None, status="in_progress"))
    rep = _report(attempts=attempts)
    rep["exam"]["state"] = state
    q1, q2 = _q("q1", 8), _q("q2", 16)
    q1.update(text="Kiedy sędzia przerywa grę?", answers=[{"key": "a", "text": "Zawsze po faulu"},
                                                          {"key": "b", "text": "Gdy przewinienie odbiera szansę"}],
              correct_keys=["b"])
    q2.update(text="Które sygnały kończą mecz?", multi=True,
              answers=[{"key": "a", "text": "Sygnał mierzącego czas"}, {"key": "b", "text": "Gwizdek trenera"},
                       {"key": "c", "text": "Automatyczny sygnał zegara"}], correct_keys=["a", "c"])
    rep["questions"] = [q1, q2]
    return rep


def test_klucz_dopiero_po_zakonczeniu_egzaminu():
    page = _page(sections=["hardest"])
    secret = ("Gdy przewinienie odbiera szansę", "Automatyczny sygnał zegara", "Gwizdek trenera")
    for rep in (_keyed_report(state="open"), _keyed_report(state="closed", writing=True)):
        m = PR.build_model(rep, page)
        assert not m["exam"]["answers_open"]
        assert all("answers" not in q for g in m["groups"].values() for q in g["hardest"] or [])
        html = PH.render(m)
        assert "Kiedy sędzia przerywa grę?" in html  # treść i skuteczność są
        assert not any(t in html for t in secret) and 'class="opts"' not in html and "data-c=" not in html
        assert 'class="lock"' in html
    m = PR.build_model(_keyed_report(), page)
    assert m["exam"]["answers_open"]
    due = {q["number"]: q for q in m["groups"]["due"]["hardest"]}
    # Rozkład wyborów liczony w grupie: zobowiązani Jan (b) i Ola (a) -> po 50%.
    assert [(a["letter"], a["correct"], a["share"]) for a in due["1"]["answers"]] == [("A", False, 0.5), ("B", True, 0.5)]
    assert [a["correct"] for a in due["2"]["answers"]] == [True, False, True]
    vol = {q["number"]: q for q in m["groups"]["voluntary"]["hardest"]}
    assert [a["share"] for a in vol["1"]["answers"]] == [0.0, 1.0]
    html = PH.render(m)
    assert all(t in html for t in secret) and 'class="opts"' in html and "Sprawdź się" in html
    assert 'data-multi="1"' in html and 'class="lock"' not in html


def test_ilu_osobom_wypadlo_pytanie_w_grupie():
    m = PR.build_model(_keyed_report(state="open"), _page(sections=["hardest"]))
    assert [q["total"] for q in m["groups"]["due"]["hardest"]] == [2, 2]
    assert [q["total"] for q in m["groups"]["voluntary"]["hardest"]] == [1, 1]
    html = PH.render(m)
    assert "miały je 2 osoby" in html and "miała je 1 osoba" in html
    assert [PH.had_it(n) for n in (1, 3, 5, 22)] == ["miała je 1 osoba", "miały je 3 osoby", "miało je 5 osób",
                                                     "miały je 22 osoby"]


def _swarm_html(html):
    return html.split('id="rozklad"')[1].split("</section>")[0]


def test_dymki_rozkladu_wg_jawnosci():
    rep = _report()
    names = ("Jan Zwykły", "Ola Delegat")
    full = PR.build_model(rep, _page(sections=["histogram"]))
    toks = [t for b in full["groups"]["due"]["swarm"] for t in b]
    assert {t["name"] for t in toks} == set(names) and all("percent" in t for t in toks)
    sw = _swarm_html(PH.render(full))
    assert 'data-h="Jan Zwykły"' in sw and "9 z 10 poprawnych · 90%" in sw
    for level in ("names_nopct", "initials"):
        m = PR.build_model(rep, _page(level=level, sections=["histogram", "ranking"]))
        toks = [t for g in m["groups"].values() for b in g["swarm"] for t in b]
        assert toks and all(set(t) == {"passed"} for t in toks)
        sw = _swarm_html(PH.render(m))
        assert not any(n in sw for n in names) and "J. Z." not in sw and "JZ" not in sw
        assert "90%" not in sw and "poprawnych" not in sw and "Przedział 90-100%" in sw
    st_ = PR.build_model(rep, _page(level="stats", sections=["histogram"]))
    sw = _swarm_html(PH.render(st_))
    assert not any(n in sw for n in names) and "Wynik 90%" in sw and "poprawnych" not in sw


def test_zdjecia_opcjonalne_w_page():
    assert "photos" not in _page() and PR.clean_page({"photos": False})["photos"] is False
    with pytest.raises(ExamError):
        PR.clean_page({"photos": "tak"})
    assert PR.public_photos({"level": "names"}) and PR.public_photos({"level": "names_nopct"})
    assert not PR.public_photos({"level": "initials"}) and not PR.public_photos({"level": "names", "photos": False})
    assert not PR.public_photos({"level": "names"}, False, from_page=False)
    rep = _report()
    m = PR.build_model(rep, _page(sections=["histogram", "ranking"]), public=True, photos={"1": "https://foto.example/1.jpg"})
    html = PH.render(m)
    assert html.count("https://foto.example/1.jpg") >= 2  # lista i kropka rozkładu
    ini = PR.build_model(rep, _page(level="initials", sections=["histogram", "ranking"]), public=True,
                         photos={"1": "https://foto.example/1.jpg"})
    assert "foto.example" not in PH.render(ini)
