"""Przedrostki okręgu z terminarza: numer wyciąga baza, bez wczytywania całych meczów do pamięci."""
import json

import pytest
from sqlalchemy import delete, insert

from app.db import database, province_matches
from app.province_settlement_sync import _own_prefixes
from tests.conftest import requires_db

pytestmark = [pytest.mark.asyncio, requires_db]


async def test_prefixes_from_every_shape_of_state():
    mine = not database.is_connected
    if mine:
        await database.connect()
    T, P = province_matches, "TESTOWE-PRZEDROSTKI"
    wipe = delete(T).where(T.c.province == P)
    await database.execute(wipe)
    try:
        for i in range(12):
            code = f"S/JmK/{i}"
            state = [{"RozgrywkiCode": code}, json.dumps({"RozgrywkiCode": code}), {}][i % 3]
            await database.execute(insert(T).values(province=P, match_id=str(i), fingerprint="t", match_code=code if i % 3 == 2 else "x", state_json=state))
        assert await _own_prefixes(P) == {"S"}
    finally:
        await database.execute(wipe)
        if mine:  # połączenie należy do pętli tego testu
            await database.disconnect()
