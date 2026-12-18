from app.scorekeeper_officials import remap_officials, remap_ticker, slot_map

GER = [{"letter": "A", "name": "Frederick Griesbach"}, {"letter": "B", "name": "Markus Gaugisch"},
       {"letter": "C", "name": "Jasmina Rebmann-Jankovic"}, {"letter": "E", "name": "Diana Wöhrmann"},
       {"letter": "F", "name": "Anna Burghardt"}]


def test_f_idzie_na_wolne_d_reszta_zostaje():
    assert slot_map(GER) == {"F": "D"}
    letters = {o["name"]: o["letter"] for o in remap_officials(GER)}
    assert letters["Anna Burghardt"] == "D"
    assert letters["Diana Wöhrmann"] == "E"
    assert letters["Frederick Griesbach"] == "A"


def test_komplet_a_h_bez_wolnych_miejsc_nic_nie_przenosi():
    full = [{"letter": x, "name": f"Osoba {x}"} for x in "ABCDEFGH"]
    assert slot_map(full) == {}
    assert [o["letter"] for o in remap_officials(full)] == list("ABCDEFGH")


def test_relacja_ehf_przeliczona_tylko_dla_oficjeli():
    ticker = {"events": [
        {"type": "yellow", "side": "away", "player": {"letter": "F", "name": "Anna Burghardt"}},
        {"type": "goal", "side": "away", "player": {"number": 18, "name": "Ida Petzold"}},
        {"type": "yellow", "side": "home", "player": {"letter": "F", "name": "Ktoś"}},
    ]}
    out = remap_ticker(ticker, {"home": {}, "away": {"F": "D"}})
    assert out["events"][0]["player"]["letter"] == "D"
    assert out["events"][1]["player"]["number"] == 18
    assert out["events"][2]["player"]["letter"] == "F"
    assert ticker["events"][0]["player"]["letter"] == "F"  # oryginał nietknięty (pamięć podręczna relacji)
