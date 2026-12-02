"""Adresaci egzaminu (decyzje 02.12.2026): tylko aktywni, wyjątki z obowiązku widzą egzamin dobrowolnie."""

from datetime import timedelta

from app import exam_service as S
from test_exam_service import (  # noqa: F401 - fixture `st` i pomocnicze
    COMMISSION, DELEGATE, OPEN, PLAIN, ROSTER, TEACH, answer_all, make, st,
)


def j(jid, badges=(), inactive=False):
    return {"judge_id": jid, "full_name": jid, "badges": list(badges), "inactive": inactive}


JUDGES = [j("1"), j("2", ["Ligowcy"]), j("3", ["Młodzi sędziowie okręgowi"]), j("4", inactive=True), j("5"), j("6", ["Delegaci"])]


def cfg(**kw):
    base = {"mandatory": True, "target": {"include_all": True, "include_badges": [], "exclude_badges": []},
            "include_ids": [], "exclude_ids": []}
    base.update(kw)
    return base


def test_nieaktywny_nie_jest_oczekiwany_ale_widzi_egzamin():
    a = S.audience(JUDGES, cfg())
    assert a["expected"] == ["1", "2", "3", "5", "6"]
    assert a["visible"] == ["1", "2", "3", "4", "5", "6"]


def test_wyjatki_po_odznakach_i_osobach_sa_widoczne_ale_nieoczekiwane():
    c = cfg(target={"include_all": True, "include_badges": [], "exclude_badges": ["Ligowcy", "Młodzi sędziowie okręgowi"]},
            exclude_ids=["5"])
    a = S.audience(JUDGES, c)
    assert a["expected"] == ["1", "6"]
    assert {"2", "3", "5"} <= set(a["visible"])


def test_egzamin_nieobowiazkowy_wylaczenie_nadal_chowa():
    c = cfg(mandatory=False, target={"include_all": True, "include_badges": [], "exclude_badges": ["Ligowcy"]})
    a = S.audience(JUDGES, c)
    assert "2" not in a["visible"] and "2" not in a["expected"]


async def test_lista_i_wejscie_wylaczonego(st):
    async def judges(province):
        return [j("3"), j("5", inactive=True), j("4", ["Delegaci"]), j("2", ["Komisja sędziowska"])]
    st.judges = judges
    exam, _ = await make(st, mandatory=True, target={"include_all": True, "include_badges": [], "exclude_badges": ["Delegaci"]})
    now = OPEN + timedelta(minutes=1)
    mine = await S.list_for_judge(st, PLAIN, now=now)
    assert [e["voluntary"] for e in mine["exams"]] == [False]
    out = await S.list_for_judge(st, DELEGATE, now=now)
    assert [e["voluntary"] for e in out["exams"]] == [True]
    # wyłączony wchodzi i oddaje wynik; jest w wynikach jako dobrowolny, w mianowniku
    state = await S.start_attempt(st, DELEGATE, exam["id"], {}, now=now)
    await answer_all(st, DELEGATE, state["attempt"]["id"], now, state=state)
    res = await S.attempts_list(st, COMMISSION, exam["id"])
    assert [a["voluntary"] for a in res["attempts"]] == [True]
    miss = await S.missing(st, COMMISSION, exam["id"])
    assert [m["judge_id"] for m in miss["missing"]] == ["2", "3"]


def test_zdanie_o_adresatach():
    from app import exam_rules as X
    ex = {"include_all": True, "include_badges": [], "exclude_badges": ["Ligowcy", "Delegaci"]}
    assert X.audience_label(cfg(target=ex, exclude_ids=["1", "2"])) == "Obowiązkowy dla wszystkich oprócz: Ligowcy, Delegaci i 2 osób"
    assert X.audience_label(cfg(target={**ex, "exclude_badges": []}, exclude_ids=["1"])) == "Obowiązkowy dla wszystkich oprócz 1 osoby"
    assert X.audience_label(cfg(target={**ex, "exclude_badges": []})) == "Obowiązkowy dla wszystkich"
    assert X.audience_label(cfg(target={"include_all": False, "include_badges": ["Ligowcy"], "exclude_badges": []})) == "Obowiązkowy dla: Ligowcy"
    assert X.audience_label(cfg(mandatory=False)) is None


EXCL = {"include_all": True, "include_badges": [], "exclude_badges": ["Ligowcy"]}


def test_dobrowolni_to_aktywni_wylaczeni_bez_nieaktywnych():
    a = S.audience(JUDGES, cfg(target=EXCL))
    assert a["voluntary"] == ["2"]            # nieaktywny "4" nie jest zaproszony dobrowolnie
    assert "4" in a["visible"]                 # ale dostęp zostaje
    assert S.audience(JUDGES, cfg(mandatory=False, target=EXCL))["voluntary"] == []


def test_powiadamianie_dobrowolnych_zalezy_od_pola_a_stare_egzaminy_milcza():
    quiet = S.audience(JUDGES, cfg(target=EXCL))                       # brak pola = cisza jak dotąd
    loud = S.audience(JUDGES, cfg(target=EXCL, voluntary_notify=True))
    assert "2" not in quiet["notify"] and quiet["notify"] == quiet["expected"]
    assert "2" in loud["notify"] and "4" not in loud["notify"]
    assert loud["expected"] == quiet["expected"]                       # frekwencja bez zmian


def test_wydarzenie_nie_niesie_wylaczen_gdy_powiadamiamy_dobrowolnych():
    from app import exam_rules as X
    base = {**cfg(target=EXCL, exclude_ids=["5"]), "window_start": "2026-12-01T10:00:00+00:00", "window_end": "2026-12-08T10:00:00+00:00"}
    quiet = X.exam_event_fields("E", None, base, "x")["data_json"]
    loud = X.exam_event_fields("E", None, {**base, "voluntary_notify": True}, "x")["data_json"]
    assert quiet["target"]["exclude_badges"] == ["Ligowcy"] and quiet["exclude_ids"] == ["5"]
    assert loud["target"]["exclude_badges"] == [] and loud["exclude_ids"] == []


def test_pole_domyslnie_wylaczone_a_szablony_wlaczone():
    from app import exam_rules as X
    win = {"window_start": "2026-12-01T10:00:00+00:00", "window_end": "2026-12-08T10:00:00+00:00"}
    assert X.clean_config(win)["voluntary_notify"] is False
    assert X.clean_config(win, template="exam25")["voluntary_notify"] is True


def test_podsumowanie_raportu_rozdziela_zobowiazanych_i_dobrowolnych():
    from app import exam_report_rules as R
    att = [{"judge_id": "1", "status": "submitted", "percent": 80.0, "passed": True, "attempt_no": 1},
           {"judge_id": "2", "status": "submitted", "percent": 100.0, "passed": True, "attempt_no": 1, "voluntary": True}]
    s = R.summary(att, 3, 75, 14)
    assert (s["people"], s["invited"], s["missing"], s["finished_due"]) == (1, 4, 3, 1)
    assert (s["voluntary_people"], s["voluntary_invited"], s["voluntary_finished"]) == (1, 14, 1)
    assert s["pass_rate"] == 1.0 and s["finished_people"] == 2        # zdawalność liczona razem
