"""Powiadomienie o ocenie delegata: pierwsza synchronizacja, jedno na mecz.

Baza jest atrapą (schemat wymaga Postgresa). Moduły ładują się z atrapą
`app.db`, a po teście znikają z `sys.modules`, żeby nie zatruć innych testów.
"""
from __future__ import annotations

import asyncio
import sys
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest


class _Chain:
    """Dowolny łańcuch wywołań SQLAlchemy; `values(**kw)` zapamiętuje argumenty."""

    def __init__(self, sink=None):
        self.sink = sink if sink is not None else []

    def __getattr__(self, name):
        if name == "values":
            return lambda **kw: (self.sink.append(kw) or self)
        return lambda *a, **k: self


@pytest.fixture
def mods():
    snapshot = set(sys.modules)
    sys.modules["app.db"] = MagicMock()
    try:
        import app.delegate_evaluation_notice as notice
        import app.delegate_evaluations as evals
        import app.province_match_monitor as monitor

        yield notice, evals, monitor
    finally:
        for name in list(sys.modules):
            if name not in snapshot:
                sys.modules.pop(name, None)
        sys.modules.pop("app.db", None) if "app.db" not in snapshot else None


NOW = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)
URL = "?a=zawody&b=ocena2&IdZawody=206764"
STATE = {
    "RozgrywkiCode": "IIM4/1",
    "NrSedzia_pierwszy": "101", "NrSedzia_pierwszy_nazwisko": "Kowalski Jan",
    "NrSedzia_drugi": "102", "NrSedzia_drugi_nazwisko": "Nowak Adam",
    "NrSedzia_sekretarz": "103", "NrSedzia_sekretarz_nazwisko": "Stolik Piotr",
    "NrSedzia_delegat": "104", "NrSedzia_delegat_nazwisko": "Delegat Ewa",
}


def _row(days_ago=2, province="śląskie", active=True, state=STATE):
    return {"province": province, "match_id": "206764", "active": active, "state_json": dict(state),
            "match_at": NOW - timedelta(days=days_ago)}


def _item(evals, evaluation=None, grade="B"):
    return evals.EvaluationIn(
        match_id="206764", season="2026/2027", province="śląskie", referee_ids=["101", "102"],
        source_url=URL,
        evaluation={"sections": [{"key": "I", "mainGrade": grade, "items": []}]} if evaluation is None else evaluation,
    )


def _wire(mods, monkeypatch, rows):
    notice, evals, monitor = mods
    created = []
    stored = {}  # source_key -> content_hash, jak wiersz w delegate_evaluations

    async def find(zawody_id):
        return [r for r in rows if r["match_id"] == zawody_id]

    async def create(**kw):
        created.append(kw)
        return 1

    class Db:
        async def fetch_one(self, query):
            return stored.get("row")

        async def execute(self, query):
            return 1

    monkeypatch.setattr(notice, "_find_matches", find)
    monkeypatch.setattr(notice, "_create_event", create)
    monkeypatch.setattr(evals, "database", Db())
    monkeypatch.setattr(evals, "select", lambda *a, **k: _Chain())
    monkeypatch.setattr(evals, "pg_insert", lambda *a, **k: _Chain())
    monkeypatch.setattr(evals, "allowed_season", lambda season: True)
    monkeypatch.setattr(notice, "datetime", type("D", (datetime,), {"now": staticmethod(lambda tz=None: NOW)}))
    return created, stored


def _sync(evals, item, stored):
    async def run():
        result = await evals.upsert_evaluation(item, "101")
        stored["row"] = {"id": 1, "content_hash": evals.canonical_hash(item.evaluation)}
        return result

    return asyncio.run(run())


def test_pierwsza_synchronizacja_tworzy_jedno_zdarzenie_dla_pary(mods, monkeypatch):
    _, evals, _ = mods
    created, stored = _wire(mods, monkeypatch, [_row()])
    assert _sync(evals, _item(evals), stored) == "inserted"
    assert len(created) == 1
    event = created[0]
    assert event["event_type"] == "delegate_evaluation_available"
    assert event["judge_ids"] == ["101", "102"]  # bez stolika (103) i delegata (104)
    assert event["province"] == "śląskie" and event["match_id"] == "206764"
    assert event["preference_keys"] == ["delegateEvaluation"]
    assert event["body"] == "Pojawiła się ocena delegata dla meczu IIM4/1"


def test_druga_synchronizacja_i_nowa_wersja_nie_tworza_kolejnego(mods, monkeypatch):
    _, evals, _ = mods
    created, stored = _wire(mods, monkeypatch, [_row()])
    item = _item(evals)
    assert _sync(evals, item, stored) == "inserted"
    assert _sync(evals, item, stored) == "unchanged"
    assert _sync(evals, _item(evals, grade="E"), stored) == "updated"
    assert len(created) == 1


def test_mecz_starszy_niz_31_dni_nie_tworzy_niczego(mods, monkeypatch):
    _, evals, _ = mods
    created, stored = _wire(mods, monkeypatch, [_row(days_ago=40)])
    assert _sync(evals, _item(evals), stored) == "inserted"
    assert created == []


def test_dopasowanie_po_idzawody_bierze_wiersz_aktywny_z_obsada(mods, monkeypatch):
    _, evals, _ = mods
    pusty = _row(province="małopolskie", state={"RozgrywkiCode": "X"})
    nieaktywny = _row(province="opolskie", active=False)
    created, stored = _wire(mods, monkeypatch, [pusty, nieaktywny, _row()])
    _sync(evals, _item(evals), stored)
    assert [e["province"] for e in created] == ["śląskie"]


def test_brak_dopasowania_albo_pusty_arkusz_nic_nie_wysyla(mods, monkeypatch):
    _, evals, _ = mods
    created, stored = _wire(mods, monkeypatch, [])
    assert _sync(evals, _item(evals), stored) == "inserted"
    created2, stored2 = _wire(mods, monkeypatch, [_row()])
    assert _sync(evals, _item(evals, evaluation={}), stored2) == "inserted"
    assert created == [] and created2 == []


def test_create_event_zaweza_do_pary_klucz_jest_na_mecz_i_blokada_udostepniania(mods, monkeypatch):
    _, _, monitor = mods
    sink = []
    existing = {"on": False}

    class Db:
        async def fetch_val(self, query):
            return None if existing["on"] else 7

        async def fetch_all(self, query):
            return []

        async def execute(self, query):
            return 1

    monkeypatch.setattr(monitor, "database", Db())
    monkeypatch.setattr(monitor, "pg_insert", lambda *a, **k: _Chain(sink))
    monkeypatch.setattr(monitor, "select", lambda *a, **k: _Chain())
    monkeypatch.setattr(monitor, "or_", lambda *a, **k: None)
    blocked = MagicMock()

    async def opted_out():
        return {"102"}

    blocked.opted_out_judges = opted_out
    monkeypatch.setitem(sys.modules, "app.delegate_sharing", blocked)
    mentoring = MagicMock()

    async def enqueue(*a, **k):
        return None

    mentoring.enqueue = enqueue
    monkeypatch.setitem(sys.modules, "app.mentoring_notifications", mentoring)

    def make(fp):
        return monitor._create_event(
            "śląskie", "206764", "IIM4/1", "delegate_evaluation_available",
            monitor.delegate_evaluation_body("IIM4/1"), ["101", "102", "103", "104"], fp,
            only_judge_ids=["101", "102"],
        )

    assert asyncio.run(make("a")) == 1
    assert sink[0]["target_judge_ids"] == ["101"]  # 102 wyłączył udostępnianie
    key = sink[0]["event_key"]
    existing["on"] = True
    assert asyncio.run(make("zupelnie-inny-odcisk")) == 0  # ta sama ocena drugą drogą
    assert sink[1]["event_key"] == key


def test_monitorowa_galaz_tez_zaweza_do_pary(mods):
    _, _, monitor = mods
    old = {**STATE, "RozgrywkiCode": "IIM4/1", "delegate_note": "", "data_fakt": "2026-12-05 10:00"}
    new = {**old, "delegate_note": "https://zprp/index.php?b=ocena2&IdZawody=206764"}
    events = monitor.build_change_events(old, new, now=NOW)
    assert events[0]["event_type"] == "delegate_evaluation_available"
    assert events[0]["only_judge_ids"] == ["101", "102"]
