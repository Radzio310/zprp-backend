"""Wyniki egzaminu z Discorda (09.12.2026): odczyt pliku z bota, dopasowanie nazwisk, podgląd bez zapisu,
zatwierdzenie z decyzjami komisji, lepszy wynik z dwóch miejsc w raporcie, znaczki na stronie publicznej,
kartoteka, ponowny import z zapamiętanymi decyzjami i cofnięcie."""

import io
import json
from datetime import datetime, timedelta

import pytest
from sqlalchemy.schema import CreateTable

from app import exam_discord as DC
from app import exam_discord_rules as R
from app import exam_public_rules as P
from app import exam_report_service as RS
from app import exam_service as S
from app.exam_rules import ExamError
from test_exam_service import (  # noqa: F401 - fixture `st` i pomocnicze
    COMMISSION, OPEN, PLAIN, answer_all, make, st,
)

WRONG = {"q1-1": "b", "q1-2": "a", "q1-3": "a"}

HEAD = ["No.", "Name", "Role", "TotalCorrect", "TotalPool", "Avg. %", "QuizCount", "Result", "Correct", "Pool",
        "Success%", "PresenceTime%", "MicOnTime%", "CameraOnTime%", "MicToggleCount", "CameraToggleCount",
        "Start Time", "Duration", "Slot name"]


def sheet(rows):
    """Plik w kształcie eksportu bota: cztery wiersze opisu, wiersz kolumn, wyniki."""
    from openpyxl import Workbook

    wb = Workbook()
    ws = wb.active
    ws.title = "ŚLZPR-EGZAMIN_202612"
    ws.append(["Exam: ŚLZPR-EGZAMIN_202612  —  managed by: ŚLZPR-KOMISJA"])
    ws.append(["description: Egzamin Okręgowy grudzień 2026"])
    ws.append(["filter_type: filter_13", None, None, None, "question_count: 25"])
    ws.append(["Generated: 2026-12-08 14:55:57   |   Total: 6"])
    ws.append(HEAD)
    for i, (name, result, correct, pool, start, dur) in enumerate(rows, start=1):
        ws.append([i, name, "SĘDZIA", 0, None, None, 0, result, correct, pool, round(correct / pool * 100) if pool else 0,
                   None, None, None, None, None, start, dur, "Egzamin Grudzień 2026"])
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


ROWS = [
    ("BLOCH Wojciech", "MISSED", 0, 0, None, None),
    ("ZWYKŁY Jan", "PASS", 20, 25, datetime(2026, 12, 7, 9, 11, 37), "27m44s"),   # pisał też w BAZA (0%)
    ("CICHY Piotr", "PASS", 24, 25, datetime(2026, 12, 6, 19, 3, 57), "18m17s"),  # tylko Discord
    ("KOWALSKI Adam", "FAIL", 10, 25, datetime(2026, 12, 5, 20, 11, 4), "20m09s"),  # gość
    ("KOMISJA Kaśka", "PASS", 22, 25, datetime(2026, 12, 6, 10, 0, 0), "10m18s"),  # podobny zapis -> wybór
]


@pytest.fixture
async def ext(st):
    await st.database.execute(str(CreateTable(DC._T).compile(dialect=st.database._backend._dialect)))
    return DC._T


# --- reguły ------------------------------------------------------------------


def test_odczyt_pliku_bota_liczy_egzamin_i_pomija_missed():
    out = R.parse_sheet(sheet(ROWS), "wyniki.xlsx")
    assert out["exam"] == "ŚLZPR-EGZAMIN_202612" and out["question_count"] == 25
    assert out["skipped"]["missed"] == 1 and len(out["rows"]) == 4
    jan = next(r for r in out["rows"] if r["source_name"] == "ZWYKŁY Jan")
    assert jan["percent"] == 80.0 and jan["duration_s"] == 27 * 60 + 44 and jan["display_name"] == "Jan Zwykły"
    # 09:11 czasu polskiego w grudniu = 08:11 UTC
    assert jan["started_at"].startswith("2026-12-07T08:11:37")


def test_zly_plik_to_zdanie_po_polsku():
    with pytest.raises(R.DiscordSheetError, match="Excela"):
        R.parse_sheet(b"to nie excel")
    from openpyxl import Workbook

    wb = Workbook()
    wb.active.append(["coś", "innego"])
    buf = io.BytesIO()
    wb.save(buf)
    with pytest.raises(R.DiscordSheetError, match="kolumn"):
        R.parse_sheet(buf.getvalue())


@pytest.mark.parametrize("raw,sec", [("27m44s", 1664), ("1h02m03s", 3723), ("44s", 44), ("00:27:44", 1664), ("", None), (90, 90)])
def test_czas_trwania(raw, sec):
    assert R.parse_duration(raw) == sec


def test_nazwisko_do_wyswietlenia():
    assert R.display_name("ŁUSZCZYKIEWICZ Maksymilian") == "Maksymilian Łuszczykiewicz"
    assert R.display_name("NOWAK-KOWALSKA Anna Maria") == "Anna Maria Nowak-Kowalska"
    assert R.display_name("Jan Nowak") == "Jan Nowak"


def test_dopasowanie_pewne_wybor_gosc_i_duplikat():
    judges = [{"judge_id": "3", "full_name": "Jan Zwykły"}, {"judge_id": "6", "full_name": "Anna Nowak"},
              {"judge_id": "7", "full_name": "Anna Nowak"}, {"judge_id": "8", "full_name": "Karol Wiśniewski"}]
    rows = [{"row": i, "source_name": n, "display_name": R.display_name(n), "name_key": R.person_name_key(n),
             "correct": 20, "pool": 25, "percent": 80.0} for i, n in enumerate(
                 ["ZWYKLY Jan", "NOWAK Anna", "WISNIEWSKI Karl", "OBCY Ktoś", "Jan Zwykły"], start=6)]
    out = {r["row"]: r for r in R.match_rows(rows, judges, pass_percent=75, baza_best={"3": {"percent": 50.0, "passed": False}})}
    # Dwa wiersze na Jana Zwykłego: oba do rozstrzygnięcia, z nim jako pierwszą podpowiedzią.
    assert out[6]["status"] == out[10]["status"] == "choose" and out[6]["candidates"][0]["judge_id"] == "3"
    assert out[6]["baza"] == {"percent": 50.0, "passed": False}
    assert out[7]["status"] == "choose" and {c["judge_id"] for c in out[7]["candidates"]} == {"6", "7"}
    assert out[8]["status"] == "choose" and out[8]["candidates"][0]["judge_id"] == "8"
    assert out[9]["status"] == "guest" and out[9]["passed"] is True


# --- serwis ------------------------------------------------------------------


async def _baza_zero(st):
    """Jan Zwykły pisze w BAZA i dostaje 0%."""
    exam, _ = await make(st)
    now = OPEN + timedelta(minutes=1)
    state = await S.start_attempt(st, PLAIN, exam["id"], {}, now=now)
    await answer_all(st, PLAIN, state["attempt"]["id"], now, choose=lambda q: [WRONG[q]], state=state)
    return exam


async def test_podglad_nic_nie_zapisuje_i_pokazuje_baze_obok(st, ext):
    exam = await _baza_zero(st)
    out = await DC.preview(st, COMMISSION, exam["id"], sheet(ROWS), "wyniki.xlsx")
    by = {r["source_name"]: r for r in out["rows"]}
    assert by["ZWYKŁY Jan"]["status"] == "sure" and by["ZWYKŁY Jan"]["baza"]["percent"] == 0
    assert by["CICHY Piotr"]["judge"]["judge_id"] == "5"
    assert by["KOWALSKI Adam"]["status"] == "guest"
    assert by["KOMISJA Kaśka"]["status"] == "choose" and by["KOMISJA Kaśka"]["candidates"][0]["judge_id"] == "2"
    assert out["counts"]["both"] == 1 and out["skipped"]["missed"] == 1
    assert "25 pytań" in out["warnings"][0]  # w BAZA egzamin ma 3 pytania
    assert (await DC.status(st, COMMISSION, exam["id"]))["imported"] is False


async def test_zatwierdzenie_wymaga_decyzji_i_tylko_komisji(st, ext):
    exam = await _baza_zero(st)
    with pytest.raises(ExamError) as e:
        await DC.confirm(st, COMMISSION, exam["id"], sheet(ROWS), "w.xlsx", "{}")
    assert e.value.code == "DISCORD_UNRESOLVED" and "Kaśka Komisja" in e.value.message
    with pytest.raises(ExamError):
        await DC.preview(st, PLAIN, exam["id"], sheet(ROWS), "w.xlsx")
    with pytest.raises(ExamError) as e:
        await DC.confirm(st, COMMISSION, exam["id"], sheet(ROWS), "w.xlsx", json.dumps({"8": "999"}))
    assert e.value.code == "DISCORD_UNKNOWN_JUDGE"


async def test_raport_lepszy_wynik_znaczki_i_kartoteka(st, ext):
    exam = await _baza_zero(st)
    out = await DC.confirm(st, COMMISSION, exam["id"], sheet(ROWS), "w.xlsx", json.dumps({"10": "2"}))
    assert out["count"] == 4 and out["guests"] == 1 and out["split"] == {"baza": 0, "discord": 3, "both": 1}

    report = await RS.build_report(st, COMMISSION, exam["id"], now=OPEN + timedelta(days=1))
    rank = {r["judge_name"]: r for r in report["ranking"]}
    jan = rank["Jan Zwykły"]
    assert jan["source"] == "discord" and jan["percent"] == 80.0 and jan["sources"] == ["baza", "discord"]
    assert jan["by_source"]["baza"]["percent"] == 0.0
    assert rank["Adam Kowalski"]["sources"] == ["discord"] and rank["Adam Kowalski"]["passed"] is False
    assert [r["judge_name"] for r in report["ranking"]][0] == "Piotr Cichy"
    # Nieobecni: kto pisał na Discordzie, nie wisi na liście nieobecnych.
    assert {m["judge_id"] for m in report["missing"]} & {"2", "3", "5"} == set()
    s = report["summary"]
    assert s["sources"]["both"] == 1 and s["sources"]["discord"] == 3 and s["sources"]["guests"] == 1
    assert report["discord"]["count"] == 4

    pub = P.public_payload(report, {"code": "ABC", "level": "names"})
    rows = {r["name"]: r for r in pub["ranking"]}
    assert rows["Jan Zwykły"]["source"] == "both" and rows["Jan Zwykły"]["counted"] == "discord"
    assert rows["Piotr Cichy"]["source"] == "discord"
    assert pub["summary"]["sources"] == {"baza": 0, "discord": 3, "both": 1, "guests": 1}

    from app import exam_record as RC

    attempts = await RC._attempts_of(st, "5")
    assert len(attempts) == 1 and attempts[0]["source"] == "discord" and attempts[0]["percent"] == 96.0


async def test_ponowny_import_pamieta_decyzje_a_cofniecie_czysci(st, ext):
    exam = await _baza_zero(st)
    await DC.confirm(st, COMMISSION, exam["id"], sheet(ROWS), "w.xlsx", json.dumps({"10": "2"}))
    again = await DC.preview(st, COMMISSION, exam["id"], sheet(ROWS), "w.xlsx")
    kaska = next(r for r in again["rows"] if r["source_name"] == "KOMISJA Kaśka")
    assert kaska["status"] == "sure" and kaska["judge"]["judge_id"] == "2" and again["replaces"]["count"] == 4
    # Bez decyzji - przechodzi, bo pamięta poprzednią; zastępuje, nie dubluje.
    out = await DC.confirm(st, COMMISSION, exam["id"], sheet(ROWS), "w.xlsx", "{}")
    assert out["count"] == 4
    assert (await DC.remove(st, COMMISSION, exam["id"]))["imported"] is False
    report = await RS.build_report(st, COMMISSION, exam["id"], now=OPEN + timedelta(days=1))
    assert report["summary"]["sources"] is None and all("sources" not in r for r in report["ranking"])


async def test_brak_tabeli_nie_kladzie_raportu(st):
    exam = await _baza_zero(st)
    report = await RS.build_report(st, COMMISSION, exam["id"], now=OPEN + timedelta(days=1))
    assert report["discord"]["imported"] is False and len(report["ranking"]) == 1
