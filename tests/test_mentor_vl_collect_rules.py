"""Zbieracz liczb Wideoteki - czyste reguły (bez bazy i sieci)."""

import ast
import datetime as dt
from pathlib import Path

import pytest

from app import mentor_vl_collect_rules as CR

NOW = dt.datetime(2026, 12, 26, 12, 0, tzinfo=dt.timezone.utc)
CFG = CR.Config(interval_s=600, batch=3, stale_s=6 * 3600, stagger_s=0)


def ago(**kw):
    return NOW - dt.timedelta(**kw)


def test_config_z_env_i_wylacznik():
    assert CR.load_config({}) == CR.Config(CR.SWEEP_S, CR.BATCH, CR.STALE_S, CR.STAGGER_S)
    assert CR.load_config({"BASTION_VL_COLLECT_SECONDS": "0"}).interval_s == 0
    assert CR.load_config({"BASTION_VL_COLLECT_SECONDS": "5"}).interval_s == 60  # nie częściej niż co minutę
    c = CR.load_config({"BASTION_VL_COLLECT_BATCH": "999", "BASTION_VL_COLLECT_STALE_SECONDS": "10"})
    assert c.batch == 50 and c.stale_s == 1800
    assert CR.load_config({"BASTION_VL_COLLECT_SECONDS": "zle"}).interval_s == CR.SWEEP_S


def test_pick_due_kolejnosc_stany_swiezosc_i_limit():
    cands = [
        {"judge_id": "fresh", "status": "ready", "has_stats": True, "synced_at": ago(hours=1)},
        {"judge_id": "old", "status": "ready", "has_stats": True, "synced_at": ago(hours=7)},
        {"judge_id": "older", "status": "unavailable", "has_stats": True, "synced_at": ago(hours=30)},
        {"judge_id": "list_only", "status": "checking", "has_stats": True, "synced_at": None},
        {"judge_id": "never", "status": "ready", "has_stats": False, "synced_at": None},
        {"judge_id": "expired", "status": "reauth_required", "has_stats": False, "synced_at": None},
        {"judge_id": "revoked", "status": "revoked", "has_stats": False, "synced_at": None},
    ]
    assert CR.pick_due(cands, NOW, CFG) == ["never", "list_only", "older"]
    big = CR.Config(600, 10, 6 * 3600, 0)
    assert CR.pick_due(cands, NOW, big) == ["never", "list_only", "older", "old"]


def test_pick_due_pomija_osoby_w_przerwie_i_naiwne_daty():
    cands = [{"judge_id": "a", "status": "ready", "has_stats": False, "synced_at": None},
             {"judge_id": "b", "status": "ready", "has_stats": True, "synced_at": ago(hours=8).replace(tzinfo=None)}]
    assert CR.pick_due(cands, NOW, CFG, {"a": NOW + dt.timedelta(minutes=5)}) == ["b"]
    assert CR.pick_due(cands, NOW, CFG, {"a": ago(minutes=1)}) == ["a", "b"]  # przerwa minęła


def test_classify_odpowiedzi_connectora():
    assert CR.classify(200, {"items": []}) == "ok"
    assert CR.classify(429, {}) == "rate_limited"
    assert CR.classify(409, {"error": "BASTION_RATE_LIMITED"}) == "rate_limited"
    assert CR.classify(409, {"error": "BASTION_AUTH_REQUIRED"}) == "auth_required"
    assert CR.classify(409, {"code": "BASTION_NOT_CONNECTED"}) == "not_connected"
    assert CR.classify(403, {"error": "BASTION_RESOURCE_FORBIDDEN"}) == "forbidden"
    assert CR.classify(503, {"error": "BASTION_UNAVAILABLE"}) == "unavailable"
    assert CR.classify(422, {"error": "VL_INVALID"}) == "error"
    assert CR.classify(418, None) == "error"


def test_przerwanie_przebiegu_i_przerwy():
    assert CR.stops_sweep("rate_limited", 0) == "rate_limited"
    assert CR.stops_sweep("unavailable", 0) == "unavailable"
    assert CR.stops_sweep("error", CR.ERRORS_STOP - 1) is None and CR.stops_sweep("error", CR.ERRORS_STOP) == "errors"
    assert CR.stops_sweep("ok", 0) is None and CR.stops_sweep("auth_required", 0) is None
    assert CR.person_cooldown("ok", 0) is None and CR.person_cooldown("rate_limited", 1) is None
    assert CR.person_cooldown("error", 1) == CR.PERSON_COOLDOWN_S
    assert CR.person_cooldown("not_connected", 2) == CR.PERSON_COOLDOWN_S * 2
    assert CR.person_cooldown("error", 30) == CR.PERSON_COOLDOWN_MAX_S
    assert CR.person_cooldown("forbidden", 1) == CR.PERSON_COOLDOWN_MAX_S
    assert CR.person_cooldown("auth_required", 1) == CR.PERSON_COOLDOWN_S


def test_next_delay_po_limicie_rosnie_z_granica():
    assert CR.next_delay(CFG, None, 0) == 600 and CR.next_delay(CFG, "connector", 0) == 600
    assert CR.next_delay(CFG, "rate_limited", 1) == CR.RATE_BACKOFF_S
    assert CR.next_delay(CFG, "rate_limited", 2) == CR.RATE_BACKOFF_S * 2
    assert CR.next_delay(CFG, "rate_limited", 20) == CR.RATE_BACKOFF_MAX_S


def test_data_status():
    assert CR.data_status("ready", True) == "ok"
    assert CR.data_status("ready", False) == "pending"
    assert CR.data_status("unavailable", False) == "pending"
    assert CR.data_status("reauth_required", True) == "auth_required"  # ostatnie liczby zostają
    assert CR.data_status("reauth_required", False) == "auth_required"
    assert CR.data_status(None, False) == "not_connected"
    assert CR.data_status("revoked", False) == "not_connected"
    assert CR.data_status(None, True) == "ok"  # liczby z dawnego połączenia nadal widać


def test_filtr_danych():
    assert CR.data_filter("with_data") == "with_data" and CR.data_filter("") == "all" and CR.data_filter(object()) == "all"
    with pytest.raises(ValueError):
        CR.data_filter("wszyscy")
    known, unknown = {"known": True}, {"known": False}
    assert CR.matches_data(known, "with_data") and not CR.matches_data(unknown, "with_data")
    assert CR.matches_data(unknown, "no_data") and not CR.matches_data(known, "no_data")
    assert CR.matches_data(unknown, "all")


def test_liczby_przed_apka_i_w_apce():
    t0, t1 = ago(days=10), ago(days=2)
    out = CR.numbers([{"source": "baseline", "n": 40, "first": t1}, {"source": "sync", "n": 5, "first": t1},
                      {"source": "baza", "n": 3, "first": t0.replace(tzinfo=None)}])
    assert out == {"before_app": 40, "in_app": 8, "in_app_baza": 3, "data_since": t0}
    assert CR.numbers([]) == {"before_app": 0, "in_app": 0, "in_app_baza": 0, "data_since": None}


def test_podsumowanie_danych():
    items = [{"known": True, "data_status": "ok", "before_app": 10, "in_app": 2},
             {"known": True, "data_status": "auth_required", "before_app": 5, "in_app": 0},
             {"known": False, "data_status": "pending", "before_app": 0, "in_app": 0},
             {"known": False, "data_status": "not_connected"}]
    assert CR.data_summary(items) == {"before_app_sum": 15, "in_app_sum": 2, "with_data": 2, "pending": 1,
                                      "auth_required": 1, "not_connected": 1}


def test_trasy_admina_maja_pola_danych_i_filtr():
    src = Path("app/mentor_race.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    fn = next(n for n in tree.body if isinstance(n, ast.AsyncFunctionDef) and n.name == "race_admin_stats")
    deco = ast.unparse(fn.decorator_list[0])
    assert "/bastion/race/admin/stats" in deco and "router.get" in deco
    body = ast.unparse(fn)
    assert "data: str=Query('all'" in body and "CR.data_filter(data)" in body
    assert "'in_app'" in body and "CR.data_summary(items)" in body and "_data_fields(" in body
    assert "i['data_status'] == 'not_connected'" in body, "bez połączenia zawsze na końcu"
    person = ast.unparse(next(n for n in tree.body if isinstance(n, ast.AsyncFunctionDef) and n.name == "race_admin_person"))
    assert "_data_fields(" in person and "'connection'" in person
    helper = ast.unparse(next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_data_fields"))
    for key in ("data_status", "before_app", "in_app", "in_app_baza", "data_since", "synced_at"):
        assert f"'{key}'" in helper


def test_zbieracz_nie_zapisuje_ruchu_w_wyscigu():
    src = Path("app/mentor_vl_collect.py").read_text(encoding="utf-8")
    assert "_race_open" not in src and "record_open" not in src and "record_event" not in src
    assert "store_summary" in src and "pg_try_advisory_lock" in src
    main = Path("main.py").read_text(encoding="utf-8")
    assert "run_vl_collector" in main


def test_reconcile_before_plus_in_app_equals_solved_counter():
    from app import mentor_vl_collect_rules as R
    nums = {"before_app": 4, "in_app": 0, "in_app_baza": 0, "data_since": None}
    assert R.reconcile(nums, 10, True)["before_app"] == 10
    assert R.reconcile({**nums, "in_app": 3}, 10, True)["before_app"] == 7
    assert R.reconcile({**nums, "in_app": 12}, 10, True)["before_app"] == 0
    assert R.reconcile(nums, 0, False)["before_app"] == 4
