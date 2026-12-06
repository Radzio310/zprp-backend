"""Klipoteka portalu (clip_library): parametry listy, ksztalt ocen, odmowy portalu, zapisy tylko kontem osobistym."""
import asyncio

import pytest

from connector import clip_library as cl
from connector.service import ConnectorError


def test_list_params_section_rows_only_on_their_tab():
    multi = {"scope": ["mine"], "situation_type": [], "video_tags": ["PENALTY"], "done_state": ["club"], "my_task": ["write"]}
    p = cl.list_params("my_action", 4, " LCK ", 0, 50, multi)
    assert ("section", "my_action") in p and ("my_task", "write") in p and ("done_state", "club") not in p
    assert ("q", "LCK") in p and ("scope", "mine") in p and p[-2:] == [("limit", "50"), ("offset", "0")]
    p = cl.list_params("done", None, "", 50, 50, multi)
    assert ("done_state", "club") in p and ("my_task", "write") not in p


@pytest.mark.parametrize("bad", [dict(section="secret"), dict(q="x" * 81), dict(q="a\nb"), dict(offset=-1),
                                 dict(limit=0), dict(limit=500), dict(season_id=0),
                                 dict(multi={"video_tags": ["x y"]})])
def test_list_params_rejects(bad):
    args = dict(section="", season_id=None, q="", offset=0, limit=50, multi={})
    args.update(bad)
    with pytest.raises(cl.ClError):
        cl.list_params(**args)


def test_review_body_yes_full():
    b = cl.review_body({"clip_id": 7, "evaluability": "YES", "description": " Faul ", "decisionEvaluation": "GOOD",
                        "criteriaMet": "Atak na ramię", "reclip": "NO", "situationType": "TRAINING", "comment": "",
                        "finalize": True, "inReplyToSeq": 3, "extra": "x"})
    assert b == {"clip_id": 7, "evaluability": "YES", "description": "Faul", "decisionEvaluation": "GOOD",
                 "criteriaMet": "Atak na ramię", "reclip": "NO", "situationType": "TRAINING", "finalize": True,
                 "inReplyToSeq": 3}


def test_review_body_impossible_drops_yes_fields_and_needs_reason():
    b = cl.review_body({"clip_id": 7, "evaluability": "IMPOSSIBLE_OFFCAM", "description": "x", "finalize": False})
    assert b == {"clip_id": 7, "evaluability": "IMPOSSIBLE_OFFCAM", "finalize": False}
    with pytest.raises(cl.ClError):
        cl.review_body({"clip_id": 7, "evaluability": "IMPOSSIBLE_OTHER"})
    assert cl.review_body({"clip_id": 7, "evaluability": "IMPOSSIBLE_OTHER", "comment": "brak obrazu"})["comment"] == "brak obrazu"


@pytest.mark.parametrize("bad", [{"evaluability": "MAYBE"}, {"evaluability": "YES", "decisionEvaluation": "OK"},
                                 {"clip_id": 0, "evaluability": "YES"}, {"clip_id": True, "evaluability": "YES"},
                                 {"evaluability": "YES", "decisionEvaluation": "BAD", "description": "x" * 5000},
                                 {"evaluability": "YES", "decisionEvaluation": "BAD", "finalize": True, "propose": True}])
def test_review_body_rejects(bad):
    raw = {"clip_id": 7, **bad}
    with pytest.raises(cl.ClError):
        cl.review_body(raw)


def test_agree_body():
    assert cl.agree_body({"clip_id": 7, "concurs_with_user_id": 12, "seq": 2}) == {"clip_id": 7, "concurs_with_user_id": 12, "seq": 2}
    assert cl.agree_body({"clip_id": 7, "concurs_with_user_id": "u_1"})["seq"] is None
    with pytest.raises(cl.ClError):
        cl.agree_body({"clip_id": 7, "concurs_with_user_id": "a b"})


def test_refusal_and_classify():
    assert cl.refusal({"error": "partner_proposed", "message": " Ocena z pary ", "x": 1}) == ("partner_proposed", "Ocena z pary")
    assert cl.refusal({"error": "Bad Key!"}) == (None, None)
    assert cl.refusal("x") == (None, None)
    assert cl.classify(200, {}) == "OK" and cl.classify(200, []) == "BASTION_BAD_RESPONSE"
    assert cl.classify(409, {}) == "CL_CONFLICT" and cl.classify(401, {}) == "BASTION_AUTH_REQUIRED"
    assert cl.HTTP["BASTION_AUTH_REQUIRED"] == 409


def test_sanitize_context_drops_foreign_embed():
    out = cl.sanitize_context({"video": {"embed_url": "https://evil.example/embed/1"}, "clip_id": 1}, ["mediadelivery.net"])
    assert out["video"]["embed_url"] is None and out["video"]["embed_host_rejected"] == "evil.example"
    ok = cl.sanitize_context({"video": {"embed_url": "https://iframe.mediadelivery.net/embed/1/a"}}, ["mediadelivery.net"])
    assert ok["video"]["embed_url"].startswith("https://iframe.mediadelivery.net/")


def test_writes_refuse_default_scope():
    from connector.service import Service

    svc = Service.__new__(Service)
    with pytest.raises(ConnectorError) as e:
        asyncio.run(svc.cl_write("default", None, "review", {"clip_id": 1}))
    assert e.value.code == "CL_PERSONAL_ONLY"


def test_reclip_body_range_only():
    b = cl.reclip_body({"clip_id": 812, "bunny_item_id": 4401, "start_s": 3600, "end_s": 3725, "comment": "x"})
    assert b["clips"] == [{"clipNumber": 1, "startTime": "1:00:00", "endTime": "1:02:05"}]
    b = cl.reclip_body({"clip_id": 812, "bunny_item_id": 4401, "start_s": 61, "end_s": 75})
    assert b == {"bunny_item_id": 4401, "supersedes_clip_id": 812, "clips": [{"clipNumber": 1, "startTime": "1:01", "endTime": "1:15"}]}


@pytest.mark.parametrize("bad", [dict(start_s=10, end_s=11), dict(start_s=10, end_s=400), dict(start_s=1.5, end_s=9),
                                 dict(start_s=-1, end_s=9), dict(clip_id=0), dict(bunny_item_id="x")])
def test_reclip_body_rejects(bad):
    raw = {"clip_id": 812, "bunny_item_id": 4401, "start_s": 61, "end_s": 75, **bad}
    with pytest.raises(cl.ClError):
        cl.reclip_body(raw)
