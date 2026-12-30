"""Hasło konta ZPRP plażówki nie może trafić do logów w żadnej postaci."""
import asyncio
import logging
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from app.beach import teams as T


def test_password_never_logged(monkeypatch, caplog):
    secret = "Zażółć_Tajne99"

    class Client:
        cookies = {}

        def __init__(self, **_):
            pass

        async def request(self, *_args, **_kw):
            return SimpleNamespace(
                content="Nieznany użytkownik lub hasło".encode("iso-8859-2"),
                url=SimpleNamespace(path="/login.php"), status_code=200, cookies={})

        async def aclose(self):
            pass

    monkeypatch.setattr(T, "AsyncClient", Client)
    settings = SimpleNamespace(ZPRP_BASE_URL="http://x", ZPRP_BEACH_USERNAME="konto", ZPRP_BEACH_PASSWORD=secret)
    with caplog.at_level(logging.DEBUG), pytest.raises(HTTPException) as err:
        asyncio.run(T._login_beach_client(settings))
    text = caplog.text + str(err.value.detail)
    assert "BEACH login request payload" in text
    for part in (secret, "Tajne", "e99", "Za%BF", "haslo="):
        assert part not in text
