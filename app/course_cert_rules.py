"""
Certyfikaty kursu sędziowskiego - reguły bez bazy i sieci.

Scena należy do edytora (`app/course_cert_page/`): serwer pilnuje tylko, żeby była
obiektem JSON w rozsądnym rozmiarze i żeby obrazy pochodziły z tego serwera
(obcy adres zdradzałby otwarcie projektu i psuł eksport pliku).
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Mapping, Optional, Tuple

MAX_SCENE_BYTES = 512 * 1024
MAX_THUMB_BYTES = 90 * 1024
MAX_UPLOAD_BYTES = 15 * 1024 * 1024
NAME_MAX = 120
KINDS = ("project", "template")
ASSET_KINDS = ("background", "image", "signature")
LINK_TTL = {"share": timedelta(days=7), "app": timedelta(hours=12)}

#: Ile teł okręg może namalować na dobę (`COURSE_CERT_AI_DAILY` nadpisuje).
AI_DAILY = 15
AI_PARALLEL = 2
AI_STALE = timedelta(minutes=12)
#: Typowy czas malowania - skala paska postępu (OpenAI nie podaje postępu).
AI_TYPICAL_S = 60.0


class Invalid(ValueError):
    pass


def clean_name(value: Any, default: str = "Certyfikat") -> str:
    return " ".join(str(value or "").split())[:NAME_MAX] or default


def clean_season(value: Any) -> Optional[str]:
    return " ".join(str(value or "").split())[:24] or None


def new_token() -> str:
    return secrets.token_urlsafe(24)


def token_hash(token: str) -> str:
    return hashlib.sha256(("course-cert:" + str(token or "")).encode("utf-8")).hexdigest()


def link_alive(row: Mapping[str, Any], now: Optional[datetime] = None) -> bool:
    now = now or datetime.now(timezone.utc)
    expires = row["expires_at"]
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    return not row["revoked"] and expires > now


_OWN_IMAGE = re.compile(r"^/(static/course-cert/[0-9a-f-]{36}\.(?:jpg|png)|certyfikat/(?:a|herb)/[\w./-]+)$")


def _check_images(node: Any, depth: int = 0) -> None:
    if depth > 12:
        raise Invalid("Projekt jest zbyt zagnieżdżony")
    if isinstance(node, Mapping):
        src = node.get("src")
        if src not in (None, "", "herb") and (not isinstance(src, str) or ".." in src or not _OWN_IMAGE.match(src)):
            raise Invalid("Obraz w projekcie musi być wgrany do edytora")
        for value in node.values():
            _check_images(value, depth + 1)
    elif isinstance(node, list):
        for value in node:
            _check_images(value, depth + 1)


def clean_scene(raw: Any) -> str:
    if not isinstance(raw, Mapping) or not isinstance(raw.get("elements"), list):
        raise Invalid("To nie jest projekt certyfikatu")
    _check_images(raw)
    text = json.dumps(raw, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    if len(text.encode("utf-8")) > MAX_SCENE_BYTES:
        raise Invalid("Projekt jest za duży")
    return text


def clean_thumb(raw: Any) -> Optional[str]:
    text = str(raw or "")
    if not re.match(r"^data:image/jpeg;base64,[A-Za-z0-9+/=]+$", text) or len(text) > MAX_THUMB_BYTES:
        return None
    return text


def progress(created_at: datetime, now: Optional[datetime] = None) -> float:
    now = now or datetime.now(timezone.utc)
    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=timezone.utc)
    elapsed = max(0.0, (now - created_at).total_seconds())
    return round(min(0.95, 0.04 + 0.92 * (1 - math.exp(-elapsed / (AI_TYPICAL_S * 0.7)))), 3)


# ── malowanie tła ───────────────────────────────────────────────────────────

SIZES = {"landscape": "1536x1024", "portrait": "1024x1536", "square": "1024x1024"}

STYLES: Dict[str, str] = {
    "paper_gold": (
        "Luxurious warm cream handmade cotton paper with subtle fibre texture, antique gold foil accents, "
        "refined watercolour and gold ink illustration, premium printed stationery"
    ),
    "engraving": (
        "Bright cream paper with fine-line guilloche engraving in antique gold, like a banknote or a diploma, "
        "symmetrical, crisp, flat frontal view"
    ),
    "relief": (
        "Layered cut-paper relief in cream, ivory and champagne with soft realistic shadows, edges kissed with gold foil, "
        "photorealistic paper craft, studio light"
    ),
    "watercolour": "Airy hand-painted watercolour on white cotton paper, soft washes, delicate pencil contours",
    "photo_luxury": (
        "Photorealistic cinematic scene, dark elegant handball arena, warm golden rim light, shallow depth of field, "
        "high-end advertising photography"
    ),
    "modern": "Clean modern geometric composition, large calm shapes, subtle grain, contemporary poster design",
}

#: Gdzie zostaje spokojne miejsce na napisy.
SPACES: Dict[str, str] = {
    "center": "The entire central 70 percent of the image is calm, even, low-detail empty space for text; decoration lives only near the edges and corners.",
    "top": "The decoration sits in the bottom quarter; the upper three quarters are calm, even, low-detail empty space for text.",
    "right": "The decoration sits in the left third; the right two thirds are calm, even, low-detail empty space for text.",
    "left": "The decoration sits in the right third; the left two thirds are calm, even, low-detail empty space for text.",
}

NO_TEXT = "Absolutely no text, letters, numbers, words, logos, crests, seals, signatures or watermarks anywhere."
SUBJECT = "indoor handball (a small hand-sized ball, goal with net, six metre line, referee whistle)"


def _hex(value: Any) -> Optional[str]:
    text = str(value or "").strip()
    return text.upper() if re.match(r"^#[0-9a-fA-F]{6}$", text) else None


def clean_paint(raw: Mapping[str, Any]) -> Dict[str, Any]:
    shape = str(raw.get("shape") or "")
    style = str(raw.get("style") or "")
    space = str(raw.get("space") or "")
    return {
        "prompt": " ".join(str(raw.get("prompt") or "").split())[:600],
        "shape": shape if shape in SIZES else "landscape",
        "style": style if style in STYLES else "paper_gold",
        "space": space if space in SPACES else "center",
        "colors": [c for c in (_hex(x) for x in (raw.get("colors") or [])[:3]) if c],
        #: Tło do poprawienia (identyfikator zasobu) - wtedy `prompt` mówi, co zmienić.
        "base": str(raw.get("base") or "")[:40] or None,
    }


def paint_prompt(req: Mapping[str, Any]) -> str:
    wish = req["prompt"]
    if req.get("base"):
        return (
            f"Edit this certificate background. Requested change, make it clearly visible: {wish or 'refine the details'}. "
            f"Keep the rest of the composition and the paper. {SPACES[req['space']]} {NO_TEXT}"
        )
    parts = [f"Background artwork for a printed handball referee course certificate, {req['shape']} orientation, full bleed."]
    if wish:
        parts.append(f"MOST IMPORTANT, the author's wish (may be in Polish): {wish}.")
    parts.append(f"Style: {STYLES[req['style']]}.")
    if not wish:
        parts.append(f"Motif: {SUBJECT}.")
    else:
        parts.append(f"If sport appears, it is {SUBJECT}, never football or basketball.")
    if req["colors"]:
        parts.append(f"Colour accents: {', '.join(req['colors'])}.")
    parts += [SPACES[req["space"]], "Print quality, no mockup, no table, no frame around the sheet.", NO_TEXT]
    return " ".join(parts)


def image_request(model: str, prompt: str, shape: str, quality: str) -> Dict[str, Any]:
    if model.startswith("dall-e-3"):
        size = {"landscape": "1792x1024", "portrait": "1024x1792", "square": "1024x1024"}[shape]
        return {"model": model, "prompt": prompt, "size": size, "quality": "hd", "response_format": "b64_json", "n": 1}
    return {"model": model, "prompt": prompt, "size": SIZES[shape], "quality": quality, "n": 1}


#: Popularne imiona: rozstrzygają kolejność, gdy zapis nie wyróżnia nazwiska wersalikami.
FIRST_NAMES = frozenset("""
adam adrian aleksander aleksy alan albert alfred amadeusz andrzej antoni arkadiusz artur bartłomiej bartosz benedykt
błażej bogdan bogumił bogusław borys bronisław bruno cezary cyprian cyryl czesław damian daniel dariusz dawid denis
dominik edmund edward emil eryk eugeniusz fabian feliks filip franciszek fryderyk gabriel grzegorz gustaw henryk hubert
ignacy igor ireneusz iwo jacek jakub jan janusz jarosław jerzy jeremi jędrzej joachim józef julian juliusz kacper kajetan
kamil karol kazimierz konrad konstanty kornel krystian krzysztof ksawery leon leonard leszek lech lucjan ludwik łukasz
maciej maksym maksymilian marceli marcel marcin marek marian mariusz mateusz michał mieczysław mikołaj miłosz mirosław
nataniel nikodem norbert olaf olgierd oliwier oskar patryk paweł piotr przemysław radosław rafał remigiusz robert roman
rudolf ryszard sebastian seweryn sławomir stanisław stefan szymon sylwester tadeusz teodor tobiasz tomasz tymon tymoteusz
wacław waldemar walenty wiesław wiktor wincenty wit witold władysław włodzimierz wojciech zbigniew zdzisław zenon zygmunt
ada adrianna agata agnieszka alicja aleksandra amelia anastazja aneta angelika aniela anita anna antonina barbara beata
blanka bogna bogumiła bożena celina cecylia dagmara danuta daria diana dominika dorota edyta eliza elżbieta emilia emma
ewa ewelina gabriela grażyna halina hanna helena honorata iga ilona inga irena iwona iza izabela jadwiga jagoda janina
joanna jolanta judyta julia julianna justyna kaja kalina kamila karina karolina katarzyna kinga klaudia klara kornelia
krystyna laura lena lidia liliana liwia lucyna łucja magda magdalena maja malwina małgorzata maria marianna marika
marlena marta martyna martina matylda michalina milena monika nadia natalia natasza nela nicole nikola nina oktawia ola
olga oliwia otylia patrycja paula paulina pola renata róża roksana rozalia sandra sara sonia stanisława stefania sylwia
teresa urszula wanda weronika wiesława wiktoria wioletta zofia zuzanna żaneta
""".split())


def split_name(full_name: Any) -> Tuple[str, str]:
    """„KOWALSKI-NOWAK Jan Piotr" -> („Jan Piotr", „Kowalski-Nowak"). Wersaliki = nazwisko, bez nich rozstrzyga imię."""
    words = " ".join(str(full_name or "").split()).split(" ")
    words = [w for w in words if w]
    if not words:
        return "", ""
    upper = [w for w in words if len(w) > 1 and w == w.upper()]
    if not upper or len(upper) == len(words):
        # „Adam Gawor": pierwsze słowo jest imieniem, a ostatnie nie. Inaczej nazwisko stoi z przodu.
        ahead = words[0].lower() in FIRST_NAMES and words[-1].lower() not in FIRST_NAMES
        upper = [words[-1] if ahead else words[0]]
    first = [w for w in words if w not in upper]
    # Aplikacja zapisuje pierwsze wpisane słowo wersalikami, więc „Adam Gawor" bywa w bazie jako „ADAM Gawor".
    if first and all(w.lower() in FIRST_NAMES for w in upper) and not any(w.lower() in FIRST_NAMES for w in first):
        first, upper = upper, first

    def nice(word: str) -> str:
        return "-".join(p[:1].upper() + p[1:].lower() for p in word.split("-"))

    return " ".join(nice(w) for w in first), " ".join(nice(w) for w in upper)


#: To Whisper wymyśla na ciszy i szumie.
_GHOSTS = re.compile(r"amara\.org|^(napisy|dziękuję za (oglądanie|uwagę)|dzięki za oglądanie|zapraszam do subskrybowania)", re.I)


def clean_speech(text: Any) -> str:
    out = " ".join(str(text or "").split())[:1200]
    return "" if _GHOSTS.search(out) else out
