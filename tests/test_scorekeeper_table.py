from app.scorekeeper_table import table_from


def test_ehf_report_first_then_duty():
    rep = {"secretary": {"name": "Anna KOWALSKA", "nation": "pol"}, "timekeeper": {"name": "", "nation": None}}
    duty = [{"function": "scorekeeper", "name": "Ignored"}, {"function": "timekeeper", "name": " Jan Nowak "}]
    out = table_from(rep, duty)
    assert out[0]["role"] == "secretary" and out[0]["source"] == "ehf" and out[0]["nation"] == "POL"
    assert out[1] == {"role": "timekeeper", "name": "Jan Nowak", "nation": None, "iso2": None, "source": "duty"}


def test_nothing_known_gives_empty():
    assert table_from(None, None) == []
    assert table_from({}, [{"function": "other", "name": "X"}]) == []
