"""Podzial tabeli ZPRP na grupy fazy koncowej (zgloszenie 02.12.2026:
Slaska Liga Juniorow Mlodszych - jedna tabela na 12 zamiast dwoch po 6)."""
from app.zprp_public import table_groups_rules as TG

A = ["a1", "a2", "a3", "a4", "a5", "a6"]
B = ["b1", "b2", "b3", "b4", "b5", "b6"]


def m(rid, h, a, when="2026-10-01T18:00:00"):
    return {"round_id": rid, "home_team_id": h, "away_team_id": a, "scheduled_at": when}


def rr(rid, teams, when, spread=True):
    """Kazdy z kazdym; `spread` = kolejne mecze w kolejnych dniach (mini-liga)."""
    pairs = [(x, y) for i, x in enumerate(teams) for y in teams[i + 1:]]
    day = int(when[8:10])
    return [m(rid, x, y, f"{when[:8]}{(day + k * spread) % 28 + 1:02d}{when[10:]}") for k, (x, y) in enumerate(pairs)]


# Faza zasadnicza: grupy A/B mieszaja przyszle grupy koncowe.
EARLY_A = ["a1", "a2", "a3", "b1", "b2", "b3"]
EARLY_B = ["a4", "a5", "a6", "b4", "b5", "b6"]
MATCHES = (rr("gA", EARLY_A, "2026-10-01T18:00:00") + rr("gB", EARLY_B, "2026-10-02T18:00:00")
           + rr("top", A, "2027-02-15T18:00:00") + rr("low", B, "2027-02-17T18:00:00"))


def rows(ids):
    return [{"ID_zespoly": t} for t in ids]


def test_tabela_fazy_koncowej_dzieli_sie_na_dwie_grupy():
    order = ["b1", "a1", "a2", "b2", "a3", "a4", "b3", "a5", "b4", "a6", "b5", "b6"]
    out = TG.group_rows(rows(order), TG.round_teams(MATCHES))
    by = {r["ID_zespoly"]: (g, p) for g, p, r in out}
    assert by["a1"] == ("top", 1) and by["a6"] == ("top", 6)
    assert by["b1"] == ("low", 1) and by["b6"] == ("low", 6)


def test_tabela_fazy_zasadniczej_zostaje_jedna():
    out = TG.group_rows(rows(EARLY_A), TG.round_teams(MATCHES))
    assert [(g, p) for g, p, _ in out] == [("", i) for i in range(1, 7)]


def test_bez_meczow_bez_podzialu():
    out = TG.group_rows(rows(A + B), {})
    assert {g for g, _, _ in out} == {""}
    assert [p for _, p, _ in out] == list(range(1, 13))


def test_niepelne_pokrycie_nie_dzieli():
    partial = rr("top", A, "2027-02-15T18:00:00") + rr("low", B[:4], "2027-02-17T18:00:00")
    assert TG.split_groups(A + B, TG.round_teams(partial)) == {}


def test_liga_turniejowa_nie_dzieli_sie():
    # Kazdy turniej to jeden dzien z czescia druzyn - tabela ZPRP jest zbiorcza.
    t1 = rr("t1", A[:3] + B[:1], "2026-11-01T10:00:00", spread=False)
    t2 = rr("t2", A[3:] + B[1:], "2026-11-08T10:00:00", spread=False)
    assert TG.split_groups(A + B, TG.round_teams(t1 + t2)) == {}


def test_para_pucharowa_nie_jest_grupa():
    cup = [m("m1", "a1", "a2", "2026-11-01T18:00:00"), m("m2", "a3", "a4", "2026-11-02T18:00:00")]
    assert TG.split_groups(["a1", "a2", "a3", "a4"], TG.round_teams(cup)) == {}


def test_podpis_tabeli_z_nazw_rund():
    names = {"gA": "Grupa A - Runda I", "gA2": "Grupa A - Runda II", "top": "Miejsca 1-6"}
    rounds = TG.round_teams(rr("gA", EARLY_A, "2026-10-01T18:00:00") + rr("gA2", EARLY_A, "2026-11-01T18:00:00"))
    assert TG.table_label(EARLY_A, rounds, names) == "Grupa A"
    assert TG.table_label(A, rounds, names) is None


def test_tabela_do_meczu_z_grupy_tej_rundy():
    rows = [
        {"table_id": "6", "group_id": "", "team_id": "a1"}, {"table_id": "6", "group_id": "", "team_id": "a2"},
        {"table_id": "10", "group_id": "top", "team_id": "a1"}, {"table_id": "10", "group_id": "top", "team_id": "a2"},
        {"table_id": "10", "group_id": "low", "team_id": "b1"},
    ]
    assert {r["group_id"] for r in TG.rows_for_match(rows, "top", ["a1", "a2"])} == {"top"}
    # Mecz fazy zasadniczej: grupa rundy nie istnieje - tabela z obiema druzynami, najnowsza.
    assert {r["table_id"] for r in TG.rows_for_match(rows, "gA", ["a1", "a2"])} == {"10"}
    assert TG.rows_for_match(rows[:2], "gA", ["a1", "a2"]) == rows[:2]
