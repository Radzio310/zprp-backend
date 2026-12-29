"""
Malowanie tła certyfikatu przez OpenAI Images (surowy httpx).

Wybór modelu i komunikaty wspólne z grafikami turniejów (`openai_image_errors`,
`beach/tournaments`): model z `OPENAI_IMAGE_MODEL`, a gdy konto go nie ma - najnowszy
dostępny. Jakość z `COURSE_CERT_AI_QUALITY` (domyślnie high, bo tło idzie do druku).
"""
from __future__ import annotations

import asyncio
import base64
import logging
import os
from typing import Optional

import httpx

from app import course_cert_rules as R
from app.openai_image_errors import classify, is_retryable

logger = logging.getLogger("app.course_cert_ai")

URL_NEW = "https://api.openai.com/v1/images/generations"
URL_EDIT = "https://api.openai.com/v1/images/edits"
TIMEOUT_S = 300.0


class PaintError(Exception):
    """Komunikat dla człowieka."""


async def _send(model: str, prompt: str, shape: str, base: Optional[bytes]) -> httpx.Response:
    body = R.image_request(model, prompt, shape, os.getenv("COURSE_CERT_AI_QUALITY", "high"))
    headers = {"Authorization": f"Bearer {os.getenv('OPENAI_API_KEY')}"}
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT_S) as client:
            if base is not None:
                mime = "image/png" if base[:4] == b"\x89PNG" else "image/jpeg"
                files = [("image[]", ("tlo.png" if mime.endswith("png") else "tlo.jpg", base, mime))]
                return await client.post(URL_EDIT, headers=headers, data={k: str(v) for k, v in body.items()}, files=files)
            return await client.post(URL_NEW, headers=headers, json=body)
    except httpx.HTTPError as exc:
        logger.warning("OpenAI (certyfikat) nieosiągalne: %s", type(exc).__name__)
        raise PaintError("Nie udało się połączyć z malarzem. Spróbuj za chwilę.") from exc


async def paint_image(prompt: str, shape: str, base: Optional[bytes] = None) -> bytes:
    from app.beach.tournaments import _current_image_model, _discover_image_model

    model = _current_image_model()
    if base is not None and model.startswith("dall-e"):
        raise PaintError("Ten model nie umie poprawiać gotowego tła. Namaluj nowe.")
    resp = await _send(model, prompt, shape, base)
    if resp.status_code >= 400:
        kind, code, message = classify(resp.status_code, resp.text, "tła")
        logger.error("OpenAI certyfikat %s [%s] %s: %s", resp.status_code, code, kind, resp.text[:500])
        again = None
        if kind == "model":
            again = await _discover_image_model(model)
        elif is_retryable(kind):
            await asyncio.sleep(3)
            again = model
        if again:
            resp = await _send(again, prompt, shape, base)
            if resp.status_code >= 400:
                kind, code, message = classify(resp.status_code, resp.text, "tła")
                logger.error("OpenAI certyfikat ponowienie %s [%s] %s", resp.status_code, code, kind)
        if resp.status_code >= 400:
            raise PaintError(message)
    try:
        return base64.b64decode(resp.json()["data"][0]["b64_json"])
    except Exception as exc:  # noqa: BLE001
        raise PaintError("Malarz oddał puste płótno. Spróbuj jeszcze raz.") from exc
