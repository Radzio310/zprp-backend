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
