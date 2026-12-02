"""
Osoby ręczne (bez numeru ZPRP), turniej jako jedna pozycja i płatnik „okręg"
(02.12.2026): tryby podatku, wycena turnieju, płatnik okręg nie obciąża klubu,
osoba ręczna w zestawieniu i w danych PDF.
"""

import ast
import io
import json
from datetime import date, datetime, timezone
from pathlib import Path

from app import district_payer as DP
from app import manual_charge_rules as M
from app import manual_people_rules as MP
from app import settlement_accounting_rules as A
from app import settlement_engine as E
from app import settlement_rates as R
from app import settlement_split_rules as S

ROOT = Path(__file__).resolve().parent.parent
SEED = json.loads(io.open(ROOT / "app" / "data" / "central_rates_seed.json", encoding="utf-8").read())
CENTRAL = [{"id": 2, "valid_from": "2026-09-01", "valid_to": None, "enabled": True, "content": SEED["versions"][1]["content"]}]
NOW = datetime(2026, 12, 20, tzinfo=timezone.utc)
PERSON = MP.person_id(7)


def _settle(assignments):
    return E.settle_judges(assignments, province="SLASKIE", central_versions=CENTRAL, province_versions=[], now=NOW)


def _fixed(judge_id, gross, *, key="manual:1", mode="judge", day=date(2026, 12, 5)):
    return E.Assignment(
        match_key=key,
        judge_id=judge_id,
        judge_name="Jan Kowalski",
        match_at=M.match_instant(day),
        match_code="SPARING",
        origin="manual",
        city="Gliwice",
        fixed_gross=gross,
        fixed_travel=0,
        tax_mode=mode,
    )


# ------------------------------------------------------------- kartoteka

def test_person_id_never_collides_with_zprp_numbers():
    assert PERSON == "mp:7" and MP.is_person_id(PERSON) and not MP.is_person_id("465")
    assert MP.person_pk(PERSON) == 7 and MP.person_pk("465") is None
    assert MP.tax_mode_of("465", {"465": "gross"}) == "judge"
    assert MP.tax_mode_of(PERSON, {PERSON: "net"}) == "net"


def test_clean_person_requires_name_and_valid_mode():
    ok, problems = MP.clean_person({"name": "  Jan   Kowalski ", "home_city": "Zabrze", "tax_mode": "netto"})
    assert not problems and ok["name"] == "Jan Kowalski" and ok["tax_mode"] == "net"
    assert MP.clean_person({"name": ""})[1]
    assert MP.clean_person({"name": "Jan Kowalski", "tax_mode": "xx"})[1]
    assert MP.clean_person({"name": "Jan Kowalski"})[0]["tax_mode"] == "judge"


# ------------------------------------------------------------- tryby podatku

def test_judge_mode_withholds_like_a_referee():
    entry = _settle([_fixed(PERSON, 500)])[0]
    assert entry.manual_person and entry.tax_mode == "judge"
    assert entry.costs == 100 and entry.tax == 48 and entry.net == 452


def test_gross_and_net_modes_have_no_deductions():
    for mode in ("gross", "net"):
        entry = _settle([_fixed(PERSON, 500, mode=mode), _fixed(PERSON, 100, key="manual:2", mode=mode)])[0]
        assert entry.tax_mode == mode and entry.manual_person
        assert (entry.gross, entry.costs, entry.tax, entry.net, entry.total) == (600, 0, 0, 600, 600)


def test_zprp_judge_keeps_judge_mode_even_if_tagged_otherwise():
    entry = _settle([_fixed("465", 500, mode="gross")])[0]
    assert not entry.manual_person and entry.tax_mode == "judge" and entry.tax == 48


def test_official_fee_flat_person_takes_amount_as_is():
    flat = M.official_fee({"judge_id": PERSON, "tax_mode": "net", "fee_amount": 300, "fee_mode": "net"}, role_gross=117)
    assert flat["fee_gross"] == 300 and flat["fee_net"] == 300
    # sędzia: kwota netto jest przeliczana na brutto jak dotąd
    judge = M.official_fee({"judge_id": "465", "fee_amount": 300, "fee_mode": "net"}, role_gross=117)
    assert judge["fee_gross"] > 300


def test_split_lists_respect_flat_mode():
    matches = [{"match_key": "manual:1", "gross": 600, "travel": 0, "tax_mode": "gross"}]
    lists = [{"letter": "A", "match_keys": ["manual:1"], "manual_shift": 0}]
    calc = S.compute(lists, matches)
    assert calc["lists"][0]["tax"] == 0 and calc["lists"][0]["net"] == 600
    judge = S.compute(lists, [{**matches[0], "tax_mode": "judge"}])
    assert judge["lists"][0]["tax"] > 0


# ------------------------------------------------------------- turniej

def _tournament_record(officials, **extra):
    return {
        "id": 5,
        "club_id": "OKREG",
        "kind": "tournament",
        "name": "Turniej Mikołajkowy",
        "day": date(2026, 12, 5),
        "day_to": date(2026, 12, 7),
        "hall": "Hala MOSiR",
        "city": "Gliwice",
        "travel_enabled": True,
        "totals": {"km_rate": 0.7},
        "officials": officials,
        **extra,
    }


def _price(officials, **kwargs):
    base = dict(day_from=date(2026, 12, 5), day_to=date(2026, 12, 7), rate=0.7, travel_enabled=True)
    return M.price_tournament_officials(officials, **{**base, **kwargs})


def test_tournament_lump_and_rate_times_matches():
    lump, per_match = _price([
        {"judge_id": "465", "name": "A", "fee_amount": 300, "km_one_way": 20},
        {"judge_id": PERSON, "name": "B", "tax_mode": "gross", "pay_mode": "rate", "rate": 80, "matches": 4, "km_one_way": 10},
    ])
    assert lump["fee_gross"] == 300 and lump["pay_mode"] == "lump"
    assert per_match["fee_gross"] == 320 and per_match["fee_net"] == 320 and per_match["matches"] == 4


def test_tournament_travel_is_once_per_present_day():
    all_days, two_days, none = _price([
        {"judge_id": "1", "fee_amount": 100, "km_one_way": 20},
        {"judge_id": "2", "fee_amount": 100, "km_one_way": 20, "days": ["2026-12-05", "2026-12-07", "2026-12-09"]},
        {"judge_id": "3", "fee_amount": 100, "km_one_way": 20, "travel_on": False},
    ])
    one_day = R.travel_pln(20, 0.7)  # 28,00 zł
    assert one_day == 28.0
    assert all_days["travel_days"] == 3 and all_days["travel"] == 84.0
    assert two_days["days"] == ["2026-12-05", "2026-12-07"] and two_days["travel"] == 56.0
    assert none["travel"] == 0
    assert M.totals_of([all_days, two_days])["km"] == (20 * 3 + 20 * 2) * 2


def test_tournament_net_basis_for_judge_but_not_for_flat_person():
    judge, flat = _price(
        [
            {"judge_id": "1", "fee_amount": 226, "fee_mode": "net"},
            {"judge_id": PERSON, "tax_mode": "net", "fee_amount": 226, "fee_mode": "net"},
        ]
    )
    assert judge["fee_gross"] == 250 and flat["fee_gross"] == 226


def test_tournament_problems_name_each_gap():
    priced = _price([{"judge_id": PERSON, "name": "B", "fee_amount": None, "km_one_way": None, "days": []}])
    text = " ".join(
        M.tournament_problems(name="", day_from=date(2026, 12, 7), day_to=date(2026, 12, 5), city="", officials=priced, travel_enabled=True)
    )
    for part in ("nazwę turnieju", "nie może być przed pierwszym", "miasto", "dzień obecności", "kwotę za turniej", "Brak kilometrów"):
        assert part in text
    good = _price([{"judge_id": "1", "name": "A", "fee_amount": 300, "km_one_way": 5}])
    assert not M.tournament_problems(
        name="T", day_from=date(2026, 12, 5), day_to=date(2026, 12, 7), city="Gliwice", officials=good, travel_enabled=True
    )


def test_tournament_is_one_row_per_person_in_settlement():
    priced = _price([
        {"judge_id": "465", "name": "Jan Kowalski", "fee_amount": 300, "km_one_way": 20, "home_city": "Zabrze"},
        {"judge_id": PERSON, "name": "Ola Nowak", "tax_mode": "gross", "fee_amount": 250, "km_one_way": 10, "days": ["2026-12-06"]},
    ])
    record = _tournament_record(priced)
    assignments = M.assignments_of(record, club_name="ŚlZPR")
    assert len(assignments) == 2 and {a.match_key for a in assignments} == {"manual:5"}
    entries = {e.judge_id: e for e in _settle(assignments)}
    assert all(e.match_count == 1 for e in entries.values())
    mine = entries[PERSON]
    row = mine.matches[0]
    assert mine.manual_person and (mine.tax, mine.net) == (0, 250)
    assert row.manual_info["kind"] == "tournament" and row.manual_info["name"] == "Turniej Mikołajkowy"
    assert row.hall == "Hala MOSiR" and row.travel_days == 1 and row.travel == 14.0
    jan = entries["465"]
    assert jan.matches[0].travel == 84.0 and jan.tax > 0
    # lista przejazdów: jeden wiersz, kilometry za wszystkie dni
    trip = E.travel_rows([jan])
    assert len(trip) == 1 and trip[0].total_km == 120 and trip[0].days == 3 and trip[0].amount == 84.0


def test_old_records_without_kind_are_plain_matches():
    record = {"id": 1, "club_id": "12", "day": date(2026, 12, 5), "city": "Gliwice", "officials": [], "totals": {}}
    assert M.kind_of(record) == "match" and M.record_json(record)["payer"] == "club"
    assert M.record_json(record)["kind"] == "match"


# ------------------------------------------------------------- płatnik

def test_payer_district_maps_to_reserved_id_and_charges_no_club():
    assert M.payer_club_id("district", "12") == DP.DISTRICT_PAYER_ID
    assert M.payer_club_id(None, "12") == "12"
    assert M.payer_club_id(None, "okreg") == DP.DISTRICT_PAYER_ID
    priced = _price([{"judge_id": "465", "name": "A", "fee_amount": 300}], travel_enabled=False)
    record = _tournament_record(priced)
    assert M.record_json(record)["payer"] == "district"
    settled = [m for e in _settle(M.assignments_of(record)) for m in e.matches]
    rows = M.charge_rows([record], settled, judge_names={"465": "A"}, club_names={"OKREG": "ŚlZPR"})
    assert len(rows) == 1 and DP.is_district_payer(rows[0].club_id) and rows[0].category == "Turniej ręczny"
    assert rows[0].amount == 300 and rows[0].host_name == "ŚlZPR"
    # konto okręgu nie wchodzi do „klubów": `without_district` odsiewa numer płatnika
    assert DP.without_district([rows[0].club_id, "12"]) == ["12"]


def test_club_payer_row_is_charged_to_that_club():
    priced = _price([{"judge_id": "465", "name": "A", "fee_amount": 300}], travel_enabled=False)
    record = _tournament_record(priced, club_id="12")
    settled = [m for e in _settle(M.assignments_of(record)) for m in e.matches]
    rows = M.charge_rows([record], settled, club_names={"12": "MKS"})
    assert rows[0].club_id == "12" and M.record_json(record)["payer"] == "club"


# ------------------------------------------------------------- wyjścia

def test_summary_entry_json_flags_manual_person():
    source = (ROOT / "app" / "province_settlements.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    func = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_entry_json")
    namespace = {"E": E, "Optional": None}
    exec(compile(ast.Module([func], []), "entry_json", "exec"), namespace)
    entry = _settle([_fixed(PERSON, 400, mode="net")])[0]
    payload = namespace["_entry_json"](entry, with_matches=False)
    assert payload["manual_person"] is True and payload["tax_mode"] == "net"
    assert payload["gross"] == payload["net"] == 400 and payload["judge_id"] == PERSON
    zprp = namespace["_entry_json"](_settle([_fixed("465", 400)])[0], with_matches=False)
    assert zprp["manual_person"] is False and zprp["tax_mode"] == "judge"


def _pdf_functions():
    source = (ROOT / "app" / "province_settlement_pdf.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    wanted = {"_zestawienie_candidates", "apply_formula"}
    funcs = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in wanted]
    from app import settlement_home_lock, settlement_register_rules as G

    namespace = {
        "Optional": None,
        "display_judge_name": E.display_judge_name,
        "lock_keys_of": settlement_home_lock.lock_keys_of,
        "G": G,
        "A": A,
        "MP": MP,
        "WHOLE_POOL_LETTER": "A",
    }
    exec(compile(ast.Module(funcs, []), "pdf", "exec"), namespace)
    return namespace


def test_pdf_rows_carry_manual_person_and_skip_accounting_formula():
    ns = _pdf_functions()
    entries = _settle([_fixed(PERSON, 500, mode="gross"), _fixed("465", 500, key="manual:2")])
    rows = ns["_zestawienie_candidates"](entries, {})
    by_id = {r["judge_id"]: r for r in rows}
    assert by_id[PERSON]["manual_person"] is True and by_id[PERSON]["tax_mode"] == "gross"
    assert by_id[PERSON]["tax"] == 0 and by_id[PERSON]["net"] == 500
    assert by_id["465"]["manual_person"] is False and by_id["465"]["tax"] == 48
    # formuła księgowej (arkusz) przelicza sędziów, ale nie osobę bez potrąceń
    out = {r["judge_id"]: r for r in ns["apply_formula"](rows, A.FORMULA_SHEET)}
    assert out[PERSON]["tax"] == 0 and out[PERSON]["net"] == 500
    assert out["465"]["tax"] != 0


def test_accounting_sheet_row_for_flat_person_has_no_tax_and_no_difference():
    items = [{"judge_id": PERSON, "name": "Nowak Ola", "gross": 500, "tax_mode": "net"}]
    row = A.sheet_rows(items, {}, A.FORMULA_SHEET)[0]
    assert (row.costs, row.tax, row.net, row.other_tax) == (0, 0, 500, 0) and not row.differs
