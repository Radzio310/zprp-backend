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


# --- wersje, różnice, poprawki bez pliku, ostrzeżenia (14.12) ---------------------------------------


def _q0():
    return SEED["questions"][0]["number"]


@pytest.mark.asyncio
async def test_poprawki_zmiana_nowe_usuniecie_wersje_seq_nazwa_diff(st):
    v0 = await S.ensure_bank(st)
    n0 = _q0()
    topic = SEED["topics"][0]["id"]
    patches = [
        {"number": n0, "text": "Nowa treść pytania?", "answers": [{"text": "tak", "correct": False}, {"text": "nie", "correct": True}]},
        {"number": "RSZ.99", "text": "BIALI 5 dostał upomnienie. Prawidłowa decyzja?", "rules_text": "16:3e; Objaśnienie 3; NOTE",
         "answers": [{"text": "a", "correct": True}, {"text": "b", "correct": False}]},
        {"number": SEED["questions"][1]["number"], "remove": True},
    ]
    prev = await S.bank_preview(st, patches=patches)
    assert prev["ok"] and prev["current_version"] == v0 and not prev["unchanged"]
    assert prev["counts"] == {"new": 1, "removed": 1, "changed": 1, "key_changed": 1} or prev["counts"]["new"] == 1
    kinds = {i["number"]: i for i in prev["items"]}
    assert kinds[n0]["kind"] == "changed" and {"text", "answers"} <= set(kinds[n0]["fields"])
    assert kinds["RSZ.99"]["kind"] == "new" and kinds["RSZ.99"]["before"] is None and kinds["RSZ.99"]["after"]["rules_text"]
    assert prev["items"][-1]["number"] == "RSZ.99"  # RSZ na końcu
    codes = {w["id"]: w for w in prev["warnings"]}
    assert "RSZ.99:REF_UNKNOWN" in codes and "NOTE" in codes["RSZ.99:REF_UNKNOWN"]["message"]
    assert codes["RSZ.99:REF_UNKNOWN"]["fixable"] == "rules_text" and "RSZ.99:REVIEW_TOPICS" in codes
    assert len((await S.bank_versions(st))["versions"]) == 1  # podgląd nic nie zapisał

    res = await S.bank_import_converted(st, patches=patches, name="Moja poprawka", ack=["RSZ.99:REF_UNKNOWN"])
    assert res["created"] is True and res["unchanged"] is False and res["seq"] == 2 and res["name"] == "Moja poprawka"
    assert res["previous_version"] == v0
    vs = (await S.bank_versions(st))["versions"]
    assert [v["seq"] for v in vs] == [2, 1] and vs[0]["is_current"] and vs[0]["name"] == "Moja poprawka"
    assert vs[0]["summary"]["new"] == 1 and vs[0]["summary"]["removed"] == 1 and vs[0]["summary"]["changed"] == 1
    assert vs[0]["warnings_open"] == 4 and vs[1]["warnings_open"] == 3  # 3 stare REF_UNKNOWN z katalogu + REVIEW_TOPICS

    # rename nie zmienia wersji (hasha)
    r = await S.bank_rename(st, res["version"], "Inna nazwa")
    assert r["name"] == "Inna nazwa"
    assert (await S.bank_versions(st))["versions"][0]["version"] == res["version"]
    assert (await S.bank_versions(st))["versions"][0]["name"] == "Inna nazwa"

    d = await S.bank_diff(st, v0, res["version"])
    assert d["from"] == v0 and d["counts"]["new"] == 1 and len(d["items"]) == 3
    assert [i["number"] for i in d["items"]][-1] == "RSZ.99"
    with pytest.raises(ExamError) as e:
        await S.bank_diff(st, v0, "nie-ma")
    assert e.value.status == 404
    assert topic  # lista tematów jest w katalogu


@pytest.mark.asyncio
async def test_bez_zmian_nie_tworzy_wersji_i_bledne_poprawki(st):
    await S.ensure_bank(st)
    n0 = SEED["questions"][0]
    same = {"number": n0["number"], "text": n0["text"]}
    res = await S.bank_import_converted(st, patches=[same])
    assert res["created"] is False and res["unchanged"] is True and res["items"] == []
    assert len((await S.bank_versions(st))["versions"]) == 1
    for bad in ([{"number": n0["number"], "topics": ["nie_ma_takiego"]}], [{"number": "9.999"}], [{"number": "zle"}],
                [{"number": n0["number"], "kind": "x"}], [{"number": n0["number"], "foo": 1}], [{"number": "9.998", "remove": True}]):
        with pytest.raises(ExamError) as e:
            await S.bank_preview(st, patches=bad)
        assert e.value.code == "BAD_BANK"
    with pytest.raises(ExamError):
        await S.bank_preview(st)


@pytest.mark.asyncio
async def test_ostrzezenia_ack_dziedziczenie_i_zmiana_tresci(st):
    await S.ensure_bank(st)
    p1 = {"number": "RSZ.98", "text": "Pytanie?", "rules_text": "1:1; NOTE",
          "answers": [{"text": "x", "correct": True}, {"text": "x", "correct": True}]}
    res = await S.bank_import_converted(st, patches=[p1])
    ids = {w["id"] for w in res["warnings"]}
    assert {"RSZ.98:REF_UNKNOWN", "RSZ.98:ALL_CORRECT", "RSZ.98:DUP_ANSWERS", "RSZ.98:REVIEW_TOPICS"} <= ids
    w = await S.bank_warnings(st)
    assert w["open"] == len(w["warnings"]) and w["open"] >= 4
    after = await S.bank_ack(st, ["RSZ.98:ALL_CORRECT", "RSZ.98:DUP_ANSWERS"])
    assert after["open"] == w["open"] - 2
    with pytest.raises(ExamError) as e:
        await S.bank_ack(st, ["1.1:NIE_MA"])
    assert e.value.code == "WARNING_UNKNOWN"
    # nowa wersja (zmiana innego pytania): potwierdzenia dziedziczą
    n0 = SEED["questions"][0]["number"]
    res2 = await S.bank_import_converted(st, patches=[{"number": n0, "text": "Zmieniona treść?"}])
    acked = {w["id"] for w in res2["warnings"] if w["acknowledged"]}
    assert acked == {"RSZ.98:ALL_CORRECT", "RSZ.98:DUP_ANSWERS"}
    assert (await S.bank_versions(st))["versions"][0]["warnings_open"] == w["open"] - 2
    # zmiana treści, której dotyczy ostrzeżenie, unieważnia potwierdzenie
    res3 = await S.bank_import_converted(st, patches=[{"number": "RSZ.98", "answers": [
        {"text": "x", "correct": True}, {"text": "y", "correct": True}, {"text": "x", "correct": False}]}])
    st3 = {w["id"]: w["acknowledged"] for w in res3["warnings"]}
    assert "RSZ.98:ALL_CORRECT" not in st3 and st3["RSZ.98:DUP_ANSWERS"] is False
    # cofnięcie
    await S.bank_ack(st, ["RSZ.98:REF_UNKNOWN"])
    assert {x["id"]: x["acknowledged"] for x in (await S.bank_warnings(st))["warnings"]}["RSZ.98:REF_UNKNOWN"] is True
    undone = await S.bank_ack(st, ["RSZ.98:REF_UNKNOWN"], undo=True)
    assert {x["id"]: x["acknowledged"] for x in undone["warnings"]}["RSZ.98:REF_UNKNOWN"] is False


@pytest.mark.asyncio
async def test_baza_wersja_bazowa_bez_pliku(st):
    v0 = await S.ensure_bank(st)
    n0 = SEED["questions"][0]["number"]
    r1 = await S.bank_import_converted(st, patches=[{"number": n0, "text": "Wersja druga?"}])
    r2 = await S.bank_import_converted(st, patches=[{"number": SEED["questions"][2]["number"], "remove": True}], base_version=v0)
    assert r2["created"] and r2["previous_version"] == r1["version"]
    full = await S.bank_full(st)
    texts = {q["number"]: q["text"] for q in full["questions"]}
    assert texts[n0] == SEED["questions"][0]["text"]  # baza = v0, nie wersja druga
    assert SEED["questions"][2]["number"] not in texts


def test_trasy_wersje_diff_patch_i_ack(client, st):
    n0 = SEED["questions"][0]["number"]
    r = client.post("/exams/bank/import", json={"patches": [{"number": n0, "text": "Z trasy?"}], "name": "Trasa"})
    assert r.status_code == 200 and r.json()["seq"] == 2 and r.json()["name"] == "Trasa"
    v1 = r.json()["version"]
    assert client.post("/exams/bank/import", json={"patches": [{"number": n0, "text": "Z trasy?"}]}).json()["unchanged"] is True
    bad = client.post("/exams/bank/preview", json={"patches": [{"number": n0, "topics": ["zly"]}]})
    assert bad.status_code == 400 and bad.json()["detail"]["code"] == "BAD_BANK"
    v = client.get("/exams/bank/versions").json()["versions"][0]
    assert v.keys() >= {"version", "seq", "name", "created_at", "question_count", "is_current", "summary", "warnings_open"}
    assert client.patch(f"/exams/bank/versions/{v1}", json={"name": "Nowa"}).json()["name"] == "Nowa"
    prev = client.get("/exams/bank/versions").json()["versions"][1]["version"]
    d = client.get("/exams/bank/diff", params={"from": prev, "to": v1}).json()
    assert d["counts"]["changed"] == 1 and d["items"][0]["fields"] == ["text"]
    w = client.get("/exams/bank/warnings").json()
    assert w["version"] == v1 and "warnings" in w
    assert client.post("/exams/bank/warnings/ack", json={"ids": ["x:Y"]}).status_code == 400
    client.state["who"] = PLAIN
    for call in (lambda: client.get("/exams/bank/diff", params={"from": prev, "to": v1}),
                 lambda: client.patch(f"/exams/bank/versions/{v1}", json={"name": "z"}),
                 lambda: client.get("/exams/bank/warnings"),
                 lambda: client.post("/exams/bank/warnings/ack", json={"ids": []})):
        assert call().status_code == 403
