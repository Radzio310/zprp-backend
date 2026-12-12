"""Protokół z dogrywką (Scorekeeper mode): osobna kartka na każdy etap, jak rzuty karne."""
import asyncio
import os
import shutil

import pytest

from app.results import (
    _extract_timeline_events,
    _overtime_events,
    _render_protocol_pdf,
)
from app.scorekeeper_protocol import protocol_blob

M = 60_000


def _goal(team, minute_ms, half=2, ot=None, player=7):
    ev = {"type": "goal", "team": team, "time": minute_ms, "half": half, "player": player}
    if ot:
        ev["ot"] = ot
    return ev


def _blob(**extra):
    protocol = [
        _goal("host", 5 * M, half=1),
        _goal("guest", 40 * M),
        # 60:00 ze znacznikiem I dogrywki - już dogrywka, 61. minuta.
        _goal("host", 60 * M, ot=1),
        _goal("guest", 64 * M),
        _goal("guest", 66 * M + 5_000),
        # 70:00 ze znacznikiem II dogrywki.
        _goal("host", 70 * M, ot=2),
        _goal("guest", 79 * M),
    ]
    blob = {
        "matchConfig": {
            "matchNumber": "EHF 049",
            "hostTeamName": "Polska",
            "guestTeamName": "Norwegia",
            "halfTime": 30,
            "hostPlayers": [7, 9],
            "guestPlayers": [7, 11],
        },
        "protocol": protocol,
        "scoreHost": 3,
        "scoreGuest": 4,
        "halfScore": {"host": 1, "guest": 0},
        "otStage": 2,
    }
    blob.update(extra)
    return blob


def test_regulation_timeline_skips_overtime():
    evs1, evs2 = _extract_timeline_events(_blob())
    assert [e["time"] for e in evs1] == [5 * M]
    assert [e["time"] for e in evs2] == [40 * M]


def test_overtime_events_split_by_stage_and_half():
    ot = _overtime_events(_blob())
    assert list(ot) == [1, 2]
    first, second = ot[1]
    assert [e["time"] for e in first] == [60 * M, 64 * M]
    assert [e["time"] for e in second] == [66 * M + 5_000]
    first, second = ot[2]
    assert [e["time"] for e in first] == [70 * M]
    assert [e["time"] for e in second] == [79 * M]


def test_stage_reached_without_goals_still_gets_a_page():
    blob = _blob(protocol=[_goal("host", 10 * M, half=1)], otStage=1)
    assert _overtime_events(blob) == {1: ([], [])}


def test_ordinary_match_has_no_overtime():
    blob = _blob(protocol=[_goal("host", 59 * M)], otStage=0)
    assert _overtime_events(blob) == {}


def test_protocol_blob_takes_ehf_officials_without_signatures():
    detail = {
        "referees": [{"name": "Anna Nowak", "nation": "POL"}, {"name": "Ewa Lis", "nation": "POL"}],
        "delegates": [{"name": "Jan Berg", "nation": "NOR"}],
        "report": {"table": {"secretary": {"name": "Ola Kot", "nation": None}, "timekeeper": None}},
    }
    blob = _blob()
    blob["matchConfig"]["extras"] = {"hostTeamSignature": "/static/a.png", "officials": {"referee1": {"signature": "/x"}}}
    out = protocol_blob(blob, detail)
    mc = out["matchConfig"]
    assert mc["referee1"] == "Anna Nowak (POL)"
    assert mc["delegate"] == "Jan Berg (NOR)"
    assert mc["delegate2"]  # zawsze wzór z dwoma delegatami
    assert mc["secretary"] == "Ola Kot"
    assert mc["timekeeper"] == ""
    assert mc["extras"]["officials"] == {}
    assert mc["extras"]["hostTeamSignature"] == ""
    # oryginał nietknięty
    assert blob["matchConfig"]["extras"]["hostTeamSignature"] == "/static/a.png"


@pytest.mark.skipif(not shutil.which("soffice"), reason="Brak LibreOffice")
def test_pdf_has_page_per_overtime_stage():
    pypdf = pytest.importorskip("pypdf")
    out = os.environ.get("PROTOCOL_OT_PREVIEW")
    td, pdf_path, _core = asyncio.run(
        _render_protocol_pdf(_blob(), generated_by="test", generated_at="12.12.2026 12:00", footer="ProEl | Scorekeeper mode")
    )
    try:
        reader = pypdf.PdfReader(pdf_path)
        assert len(reader.pages) == 3
        texts = [p.extract_text() for p in reader.pages]
        assert "STRONA 2/3 (I DOGRYWKA)" in texts[1]
        assert "STRONA 3/3 (II DOGRYWKA)" in texts[2]
        assert "Przebieg zawodów – I dogrywka" in texts[1]
        if out:
            shutil.copyfile(pdf_path, out)
    finally:
        shutil.rmtree(td, ignore_errors=True)
