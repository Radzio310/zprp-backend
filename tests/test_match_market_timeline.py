# Historia giełdy: cykl życia oferty i stan giełdy na chwilę X.
#
# Liść liczy fazy z wpisów dziennika i pól oferty. Te testy pilnują pytań, na
# które administrator szuka odpowiedzi: „czemu oferta zniknęła z giełdy",
# „kto był zgłoszony w sobotę o 15:00", „czy ten wpis to zapis, czy wniosek".

import ast
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app import match_market_timeline as TL

NOW = datetime(2026, 12, 16, 20, 0, tzinfo=timezone.utc)


def H(hours: float) -> datetime:
    return NOW + timedelta(hours=hours)


def ev(kind, at, actor=None, subject=None, *, backfilled=False, eid=None, ok=None, payload=None):
    return {
        "id": eid,
        "kind": kind,
        "created_at": at,
        "actor_judge_id": actor,
        "actor_name": None,
        "subject_judge_id": subject,
        "subject_name": None,
        "match_code": "S/JmK/62",
        "ok": ok,
        "message": TL.BACKFILL_MESSAGE if backfilled else None,
        "payload": {"backfilled": True} if backfilled else (payload or {}),
    }


def offer(**kw):
    base = {
        "id": 1, "status": "open", "created_at": H(-30), "deadline_at": H(-2),
        "match_at": H(20), "match_code": "S/JmK/62", "from_judge_id": "5493",
        "decided_at": None, "updated_at": H(-30),
    }
    base.update(kw)
    return base


def phases_of(o, events):
    return [p["phase"] for p in TL.offer_phases(o, events, NOW)]


def test_oferta_po_terminie_znika_z_gieldy_ale_zostaje_otwarta():
    o = offer()
    phases = TL.offer_phases(o, [ev("offer_created", H(-30), "5493")], NOW)
    assert [p["phase"] for p in phases] == ["open", "overdue"]
    assert phases[1]["from"] == H(-2) and phases[1]["derived"] is True
    assert TL.phase_at(phases, H(-3)) == "open"
    assert TL.phase_at(phases, H(-1)) == "overdue"
    assert TL.phase_at(phases, H(-31)) is None
    assert "overdue" not in TL.ON_MARKET


def test_pilna_prosba_nie_dostaje_falszywego_wystawienia_z_migracji():
    o = offer(status="approval_pending", deadline_at=H(20))
    events = [
        ev("late_offer_requested", H(-3), "5493", eid=1),
        ev("offer_created", H(-3), "5493", backfilled=True, eid=2),
    ]
    assert phases_of(o, events) == ["approval_pending"]
    steps = TL.lifecycle_steps(o, events, TL.offer_phases(o, events, NOW))
    assert [s["kind"] for s in steps] == ["late_offer_requested"]


def test_odtworzone_zatwierdzenie_przy_odrzuconej_ofercie_nie_liczy_sie():
    o = offer(status="rejected", decided_at=H(-5), updated_at=H(-5))
    events = [
        ev("offer_created", H(-30), "5493", eid=1),
        ev("decision_rejected", H(-5), "7000", "5493", eid=2, ok=False),
        ev("decision_approved", H(-5), "7000", backfilled=True, eid=3),
    ]
    assert phases_of(o, events)[-1] == "rejected"
    kinds = [s["kind"] for s in TL.lifecycle_steps(o, events, TL.offer_phases(o, events, NOW))]
    assert "decision_approved" not in kinds


def test_pilna_zatwierdzona_trafia_na_gielde_a_bez_decyzji_wygasa_z_gwizdkiem():
    approved = offer(status="open", deadline_at=H(10))
    events = [
        ev("late_offer_requested", H(-6), "5493"),
        ev("late_offer_approved", H(-4), "7000"),
    ]
    assert phases_of(approved, events) == ["approval_pending", "open"]

    silent = offer(status="approval_pending", match_at=H(-1), deadline_at=H(-1))
    phases = TL.offer_phases(silent, [ev("late_offer_requested", H(-6), "5493")], NOW)
    assert [p["phase"] for p in phases] == ["approval_pending", "expired"]
    assert phases[-1]["from"] == H(-1)
    kinds = [s["kind"] for s in TL.lifecycle_steps(silent, [ev("late_offer_requested", H(-6), "5493")], phases)]
    assert kinds[-1] == "late_offer_expired"


def test_domkniecie_bez_reki_czlowieka_stoi_w_chwili_gwizdka():
    o = offer(status="expired", match_at=H(-2), deadline_at=H(-2), decided_at=H(0))
    events = [ev("late_offer_requested", H(-6), "5493"), ev("late_offer_expired", H(0), None, "5493")]
    phases = TL.offer_phases(o, events, NOW)
    assert phases[-1]["phase"] == "expired" and phases[-1]["from"] == H(-2)


def test_pelny_cykl_przekazania_z_nieudanym_zapisem():
    o = offer(status="done", deadline_at=H(-2), decided_at=H(-4), updated_at=H(-3))
    events = [
        ev("offer_created", H(-30), "5493"),
        ev("claim_created", H(-20), "6001"),
        ev("claim_created", H(-10), "6002"),
        ev("decision_approved", H(-5), "7000", "6001"),
        ev("zprp_failed", H(-4.9), "7000", "6001", ok=False),
        ev("decision_approved", H(-4), "7000", "6001"),
        ev("zprp_applied", H(-3.9), "7000", "6001", ok=True),
    ]
    phases = TL.offer_phases(o, events, NOW)
    assert [p["phase"] for p in phases] == ["open", "applying", "open", "applying", "done"]
    assert TL.offer_outcome(phases)["closed"] is True
    intervals = TL.claim_intervals([], events, TL.closed_at(phases))
    assert intervals["6001"][-1]["end"] == "accepted"
    assert intervals["6002"][-1]["end"] == "dropped"
    at = TL.claims_at(intervals, H(-6))
    assert [(c["judgeId"], c["state"]) for c in at] == [("6001", "pending"), ("6002", "pending")]


def test_zgloszenie_wycofane_i_ponowione_ma_dwa_przedzialy():
    events = [
        ev("claim_created", H(-20), "6001"),
        ev("claim_withdrawn", H(-15), "6001"),
        ev("claim_created", H(-10), "6001"),
    ]
    intervals = TL.claim_intervals([], events, None)
    assert [(i["state"], i.get("end")) for i in intervals["6001"]] == [
        ("pending", "withdrawn"), ("pending", None),
    ]
    assert TL.claims_at(intervals, H(-12)) == []


def test_zgloszenie_zdjete_przez_obsadowego_liczy_sie_osobie_ktorej_dotyczy():
    events = [
        ev("claim_created", H(-20), "6001"),
        ev("claim_withdrawn", H(-5), "7000", "6001"),
    ]
    intervals = TL.claim_intervals([], events, None)
    assert set(intervals) == {"6001"}
    assert intervals["6001"][0]["end"] == "withdrawn"


def test_oferta_sprzed_dziennika_zamknieta_ze_stanu_wiersza():
    o = offer(status="cancelled", updated_at=H(-8), deadline_at=H(-2))
    phases = TL.offer_phases(o, [], NOW)
    assert [p["phase"] for p in phases] == ["open", "cancelled"]
    assert phases[-1]["derived"] is True
    steps = TL.lifecycle_steps(o, [], phases)
    assert [s["kind"] for s in steps] == ["offer_created", "status_cancelled"]
    assert all(s["derived"] for s in steps)


def test_stan_gieldy_na_chwile():
    o = offer()
    events = [ev("offer_created", H(-30), "5493"), ev("claim_created", H(-20), "6001")]
    phases = TL.offer_phases(o, events, NOW)
    intervals = TL.claim_intervals([], events, TL.closed_at(phases))
    before = TL.market_snapshot_row(o, phases, intervals, H(-25))
    assert before["onMarket"] and before["claims"] == []
    later = TL.market_snapshot_row(o, phases, intervals, H(-1))
    assert later["phase"] == "overdue" and not later["onMarket"]
    assert [c["judgeId"] for c in later["claims"]] == ["6001"]
    assert TL.market_snapshot_row(o, phases, intervals, H(-31)) is None
    counts = TL.snapshot_counts([later])
    assert counts["overdue"] == 1 and counts["claims"] == 1


def test_termin_na_osi_stoi_w_chwili_znikniecia_nie_odczytu():
    o = offer()
    events = [
        ev("offer_created", H(-30), "5493", eid=1),
        ev("offer_expired", H(0), payload={"deadlineAt": H(-2).isoformat()}, eid=2),
    ]
    steps = TL.lifecycle_steps(o, events, TL.offer_phases(o, events, NOW))
    expired = [s for s in steps if s["kind"] == "offer_expired"]
    assert len(expired) == 1 and expired[0]["at"] == H(-2) and not expired[0]["derived"]


def test_opis_wpisu_z_serwera_zna_pilne_rodzaje():
    described = TL.describe_event(ev("late_offer_requested", H(-1), "5493"))
    assert described["label"] == "Poprosił o pilne wystawienie"
    assert "late_offer_requested" not in described["sentence"]
    backfilled = TL.describe_event(ev("offer_created", H(-1), "5493", backfilled=True))
    assert backfilled["backfilled"] is True
    assert TL.BACKFILL_MESSAGE not in backfilled["sentence"]


SOURCE = (Path(__file__).resolve().parents[1] / "app" / "match_market.py").read_text(
    encoding="utf-8"
)
FUNCS = {
    node.name: ast.unparse(node)
    for node in ast.parse(SOURCE).body
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
}


def test_nowe_trasy_historii_sa_tylko_dla_administratora():
    assert "may_manage_config(is_admin=actor.is_admin)" in FUNCS["_admin_province_key"]
    for name, path in (
        ("admin_offer_lifecycle", "/admin/provinces/{province}/offers/{offer_id}/lifecycle"),
        ("admin_market_at", "/admin/provinces/{province}/market-at"),
    ):
        code = FUNCS[name]
        assert f"@router.get('{path}'" in code
        assert "_admin_province_key(province, actor)" in code
        assert "match_market_offers.c.province == key" in code


def test_domkniecia_trafiaja_do_dziennika_przy_odczycie():
    assert "late_offer_expired" in FUNCS["_expire_late_listing_requests"]
    assert "offer_expired" in FUNCS["_note_overdue_offers"]
    assert "OVERDUE_LOOKBACK" in FUNCS["_note_overdue_offers"]
    for name in ("list_offers", "admin_journal", "admin_market_at", "admin_offer_lifecycle"):
        assert "_note_overdue_offers(" in FUNCS[name], name


def test_migracja_nie_odtwarza_wpisow_z_czasow_dziennika():
    db = (Path(__file__).resolve().parents[1] / "app" / "db.py").read_text(encoding="utf-8")
    start = db.index("_journal_backfill_msg =")
    block = db[start:db.index("national_distance_tables import", start)]
    assert "DELETE FROM match_market_events" in block
    assert "late_offer_requested" in block
    assert "o.applied_at IS NOT NULL OR o.status IN ('done', 'applying')" in block
    assert "< {_journal_start}" in block


def test_obsadowy_widzi_oferty_do_decyzji_po_terminie():
    code = FUNCS["list_offers"]
    assert "DECISION_GRACE" in code
    assert "match_market_claims.c.status.in_(('pending', 'chosen'))" in code


def test_nowa_oferta_przyjmuje_zgloszenia_do_gwizdka():
    code = FUNCS["create_offer"] if "create_offer" in FUNCS else SOURCE
    assert "deadline_at=data.get('match_at')" in code or "deadline_at=data.get(\"match_at\")" in code
