"""Konwerter katalogu pytań (oba formaty, dziedziczenie, normalizacja, raport) i trasy wersji banku."""

import copy
import json
import sys
from pathlib import Path

import pytest

from app import exam_bank_convert as C
from app import exam_service as S
from app.exam_rules import ExamError

sys.path.insert(0, str(Path(__file__).parent))
from test_exam_service import ADMIN, PLAIN, st  # noqa: E402,F401

SEED = json.loads(S.SEED_PATH.read_text(encoding="utf-8"))
DOWNLOAD = Path(r"C:/Users/radek/Downloads/catalogue-pl-20261212.json")


def simple(number="1.1", text="Pytanie?", rules="1:1", answers=((1, "tak"), (0, "nie"))):
    return {"orig_id": number, "text": text, "rules": rules,
            "subanswers": [{"orig_id": f"{chr(97 + i)})", "correctness": c, "text": t} for i, (c, t) in enumerate(answers)]}


def current():
    return {"meta": {"published": "2026-07", "count": 2}, "rules": [{"number": 1, "title": "Boisko"}],
            "topics": [{"id": "boisko", "label": "Boisko", "hint": ""}], "objasnienia": [],
            "questions": [
                {"id": "q1-1", "number": "1.1", "rule": 1, "text": "Pytanie?", "kind": "wiedza", "multi": False, "topics": ["boisko"],
                 "answers": [{"key": "a", "text": "tak", "correct": True}, {"key": "b", "text": "nie", "correct": False}],
                 "refs": [{"kind": "rule", "raw": "1:1", "chapter": 1, "sub": "1"}]},
                {"id": "q1-2", "number": "1.2", "rule": 1, "text": "Stare?", "kind": "wiedza", "multi": False, "topics": ["boisko"],
                 "answers": [{"key": "a", "text": "x", "correct": True}, {"key": "b", "text": "y", "correct": False}], "refs": []}]}


def test_uproszczony_uzupelnia_pola_i_dziedziczy_po_numerze():
    cur = current()
    cur["questions"][0]["topics"] = ["wlasny"]
    full, rep = C.convert({"all_questions": [simple(answers=((1, "tak"), (1, "nie"), (0, "c")))]}, cur)
    q = full["questions"][0]
    assert q["id"] == "q1-1" and q["rule"] == 1 and q["multi"] is True
    assert [a["key"] for a in q["answers"]] == ["a", "b", "c"]
    assert q["topics"] == ["wlasny"] and q["kind"] == "wiedza"
    assert q["refs"][0]["kind"] == "rule" and q["refs"][0]["chapter"] == 1
    assert full["rules"] == cur["rules"] and full["meta"]["count"] == 1 and "version" not in full["meta"]
    assert rep["removed"]["numbers"] == ["1.2"] and rep["key_changed"]["numbers"] == ["1.1"] and rep["answers_changed"]["count"] == 1


def test_nowe_pytanie_rsz_liczone_automatycznie_i_do_przegladu():
    q = simple("RSZ.1", "BIALI 5 dostał upomnienie. Prawidłowa decyzja?", "16:3e; Objaśnienie 3")
    full, rep = C.convert({"all_questions": [q]}, current())
    out = full["questions"][0]
    assert out["id"] == "qRSZ-1" and out["rule"] == 19 and out["kind"] == "scenariusz"
    assert "kary" in out["topics"] and "team_time_out" in out["topics"]
    assert {r["kind"] for r in out["refs"]} == {"rule", "objasnienie"}
    assert rep["new"]["numbers"] == ["RSZ.1"] and rep["review"]["numbers"] == ["RSZ.1"]


def test_normalizacja_tresci_i_nic_wiecej():
    assert C.normalize_text("  2- minutowym  kara \n") == "2-minutowym kara"
    assert C.normalize_text("wynik 2- A") == "wynik 2- A"
    assert C.normalize_text("Ala ,ma") == "Ala ,ma"
    full, rep = C.convert({"all_questions": [simple(text="Po  2- minutowym   wykluczeniu?")]}, current())
    assert full["questions"][0]["text"] == "Po 2-minutowym wykluczeniu?"
    assert rep["text_changed"]["count"] == 1 and rep["text_changed"]["numbers"] == ["1.1"]


def test_odsylacz_nierozpoznany_to_ostrzezenie_i_zmiana_refs():
    full, rep = C.convert({"all_questions": [simple(rules="1:1; NOTE")]}, current())
    assert rep["warnings"]["count"] == 1 and "NOTE" in rep["warnings"]["items"][0]
    assert rep["refs_changed"]["numbers"] == ["1.1"]
    _, rep2 = C.convert({"all_questions": [simple(rules="1:2")]}, current())
    assert rep2["refs_changed"]["numbers"] == ["1.1"]
    assert rep2["samples"]["refs"][0]["after"] == ["1:2"]


def test_pelny_format_przechodzi_i_bez_zmian_daje_zerowy_raport():
    cur = current()
    full, rep = C.convert(copy.deepcopy(cur), cur)
    assert rep["format"] == "pełny" and full["questions"] == cur["questions"]
    for key in ("new", "removed", "text_changed", "answers_changed", "key_changed", "refs_changed", "review"):
        assert rep[key]["count"] == 0, key


@pytest.mark.parametrize("bad", [
    {"all_questions": [simple(answers=((0, "a"), (0, "b")))]},
    {"all_questions": [simple(answers=((1, "a"),))]},
    {"all_questions": [simple(text="  ")]},
    {"all_questions": [simple("zle")]},
    {"all_questions": [simple(), simple()]},
    {"nic": 1},
])
def test_walidacja_odrzuca_bledne_dane(bad):
    with pytest.raises(ExamError) as e:
        C.convert(bad, current())
    assert e.value.code == "BAD_BANK"


def test_limit_list_w_raporcie():
    qs = [simple(f"3.{i}", f"P{i}", "3") for i in range(1, 101)]
    _, rep = C.convert({"all_questions": qs}, None)
    assert rep["new"]["count"] == 100 and len(rep["new"]["numbers"]) == C.LIST_CAP and rep["new"]["truncated"] is True
    assert rep["has_current"] is False


@pytest.mark.skipif(not DOWNLOAD.exists(), reason="brak pliku z Downloads")
def test_prawdziwy_plik_zgadza_sie_z_biezacym_bankiem():
    _, rep = C.convert(json.loads(DOWNLOAD.read_text(encoding="utf-8")), SEED)
    for key in ("new", "removed", "key_changed", "text_changed", "answers_changed", "refs_changed", "review"):
        assert rep[key]["count"] == 0, key


# --- serwis i trasy ---------------------------------------------------------------------------


def seed_simple():
    return {"all_questions": [simple(q["number"], q["text"], "1", tuple((int(a["correct"]), a["text"]) for a in q["answers"]))
                              for q in SEED["questions"][:3]]}


@pytest.mark.asyncio
async def test_import_wersje_katalog_i_przywrocenie(st):
    v0 = await S.ensure_bank(st)
    data = {"all_questions": [simple(q["number"], q["text"], "1", tuple((int(a["correct"]), a["text"]) for a in q["answers"]))
                              for q in SEED["questions"][:4]]}
    prev = await S.bank_preview(st, data)
    assert prev["current_version"] == v0 and prev["report"]["removed"]["count"] == len(SEED["questions"]) - 4
    assert (await S.bank_versions(st))["versions"][0]["version"] == v0  # preview nic nie zapisał
    assert len((await S.bank_versions(st))["versions"]) == 1
    res = await S.bank_import_converted(st, data, note="test 13.12")
    assert res["previous_version"] == v0 and res["count"] == 4 and res["created"] is True
    versions = (await S.bank_versions(st))["versions"]
    assert len(versions) == 2
    cur = [v for v in versions if v["is_current"]]
    assert len(cur) == 1 and cur[0]["version"] == res["version"] and cur[0]["note"] == "test 13.12" and cur[0]["question_count"] == 4
    new = await S.catalog_public(st)
    assert new["unchanged"] is False and new["meta"]["version"] == res["version"] and len(new["questions"]) == 4
    assert "correct" in new["questions"][0]["answers"][0] and new["rules"] and new["topics"]
    assert await S.catalog_public(st, since=res["version"]) == {"unchanged": True, "version": res["version"]}
    old = await S.catalog_public(st, version=v0)
    assert old["version"] == v0 and len(old["questions"]) == len(SEED["questions"])
    assert (await S.catalog_public(st, since=res["version"], version=v0))["unchanged"] is False
    await S.bank_restore(st, v0)
    assert await S.ensure_bank(st) == v0
    with pytest.raises(ExamError) as e:
        await S.bank_restore(st, "nie-ma")
    assert e.value.status == 404


@pytest.fixture
def client(st, monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    import importlib
    import types

    # app.match_market i app.deps ciągną app.db, który łączy się z Postgresem przy imporcie - podstawiamy atrapy.
    mm = types.ModuleType("app.match_market")
    mm.Actor = object
    mm.market_actor = lambda: None
    deps = types.ModuleType("app.deps")
    deps.get_jwt_payload = lambda: {}
    monkeypatch.setitem(sys.modules, "app.match_market", mm)
    monkeypatch.setitem(sys.modules, "app.deps", deps)
    monkeypatch.delitem(sys.modules, "app.exams", raising=False)
    E = importlib.import_module("app.exams")
    monkeypatch.delitem(sys.modules, "app.exams", raising=False)

    app = FastAPI()
    app.include_router(E.router)
    monkeypatch.setattr(E, "_store", lambda: st)
    state = {"who": ADMIN}

    async def who():
        return state["who"]

    app.dependency_overrides[E._who] = who
    c = TestClient(app)
    c.state = state
    return c


def test_trasy_bank_tylko_admin_i_ksztalty(client, st):
    payload = {"data": seed_simple(), "note": "n"}
    r = client.post("/exams/bank/preview", json={"data": seed_simple()})
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True and set(body["report"]) >= {"new", "removed", "key_changed", "review", "warnings", "samples"}
    r = client.post("/exams/bank/import", json=payload)
    assert r.status_code == 200 and {"version", "created", "count", "previous_version", "report"} <= set(r.json())
    version = r.json()["version"]
    assert client.get("/exams/bank/versions").json()["versions"][0].keys() >= {"version", "created_at", "note", "question_count", "is_current"}
    assert client.get(f"/exams/catalog?since={version}").json() == {"unchanged": True, "version": version}
    full = client.get("/exams/catalog").json()
    assert full["unchanged"] is False and full["meta"]["version"] == version and len(full["questions"]) == 3
    assert client.post("/exams/bank/restore", json={"version": "x"}).status_code == 404
    bad = client.post("/exams/bank/preview", json={"data": {"all_questions": [simple(answers=((0, "a"), (0, "b")))]}})
    assert bad.status_code == 400 and bad.json()["code"] == "BAD_BANK" if "code" in bad.json() else bad.status_code == 400
    client.state["who"] = PLAIN
    for call in (lambda: client.post("/exams/bank/preview", json={"data": seed_simple()}), lambda: client.get("/exams/bank/versions"),
                 lambda: client.post("/exams/bank/restore", json={"version": version}),
                 lambda: client.post("/exams/bank/import", json=payload)):
        assert call().status_code == 403
    assert client.get("/exams/catalog").status_code == 200
