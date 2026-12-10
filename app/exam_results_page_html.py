"""
Strona wyników egzaminu (08.12.2026) - jeden HTML dla pliku, PDF (weasyprint), podglądu
w aplikacji (WebView) i strony publicznej bazapodreka.app/wyniki/<kod>.

Wejście: model z `exam_results_page_rules.build_model` (już przycięty do jawności).
Wyjście: samowystarczalny napis HTML - czcionki (Fontastique PL głos, Geist treść, podzbiór
polskich znaków), herb i logo jako data URI, wykresy inline SVG, zero CDN.

Układ (09.12.2026, druga runda): najpierw telefon, od 900 px szerzej. Nagłówek w barwach okręgu
(gradient z herbu, herb, chipy z ikonami), kafle liczb z pierścieniami, rozkład „każda kropka to osoba”
z dymkiem, najtrudniejsze pytania jako slajdy z „Sprawdź się” (klucz tylko po zakończeniu egzaminu).
Trzy grupy (zobowiązani / wszyscy / dodatkowi) są wyrenderowane na serwerze jako osobne panele; lekki
JS przełącza panel, liczy w górę, odsłania wykresy, prowadzi slajdy i listę.
Bez JS i w druku (weasyprint, @media print) widać panel `page.audience`, pytania jedno pod drugim.

Ruch: tylko transform i opacity (wyjątek: łuki pierścieni kafli - stroke-dashoffset, rysowania
łuku nie da się zrobić transformem). Krzywe bez przestrzału, nic w pętli: życie w spoczynku to rzadkie,
losowe pojedyncze ruchy. `prefers-reduced-motion` = zero ruchu.
"""

from __future__ import annotations

import base64
import io
import logging
from datetime import datetime
from functools import lru_cache
from html import escape
from math import ceil, cos, pi, sin, sqrt
from pathlib import Path
from string import Template
from typing import Any, Dict, Mapping, Optional, Sequence

from app import exam_report_rules as R
from app.exam_results_page_rules import AUDIENCE_LABELS, SECTION_LABELS, of_people, people_word, plural

FONT_DIR = Path(__file__).resolve().parent / "fonts"
FONT_CHARS = "".join(chr(c) for c in range(32, 127)) + "ąćęłńóśźżĄĆĘŁŃÓŚŹŻéüöäÉÜÖÄ·×%„”…’°"
MONTHS = ("stycznia", "lutego", "marca", "kwietnia", "maja", "czerwca", "lipca", "sierpnia", "września",
          "października", "listopada", "grudnia")


# ---------------------------------------------------------------------------
# Drobne
# ---------------------------------------------------------------------------


def _e(v: Any) -> str:
    return escape("" if v is None else str(v), quote=True)


def _num(v: float, digits: int = 1) -> str:
    v = float(v)
    if abs(v - round(v)) < 1e-9:
        return str(int(round(v)))
    return f"{v:.{digits}f}".replace(".", ",")


def _pct(v: Any, digits: int = 1) -> str:
    return "-" if v is None else _num(v, digits) + "%"


def _rate(v: Any) -> str:
    return "-" if v is None else f"{round(float(v) * 100)}%"


def _dur(seconds: Any) -> str:
    if seconds is None:
        return "-"
    s = int(round(float(seconds)))
    if s >= 3600:
        return f"{s // 3600} h {(s % 3600) // 60:02d} min"
    return f"{s // 60} min {s % 60:02d} s" if s >= 60 else f"{s} s"


def _local(iso: Any) -> Optional[datetime]:
    dt = R._ts(iso)
    if not dt:
        return None
    try:
        from zoneinfo import ZoneInfo

        if dt.tzinfo is None:
            return dt
        return dt.astimezone(ZoneInfo("Europe/Warsaw"))
    except Exception:  # noqa: BLE001 - brak bazy stref: czas jak jest
        return dt


def date_range(start: Any, end: Any) -> str:
    """„12 listopada 2026, 18:00-20:00” · „12-14 listopada 2026” · „30 listopada - 2 grudnia 2026”."""
    a, b = _local(start), _local(end)
    if not a and not b:
        return ""
    if not a or not b:
        d = a or b
        return f"{d.day} {MONTHS[d.month - 1]} {d.year}"
    if a.date() == b.date():
        return f"{a.day} {MONTHS[a.month - 1]} {a.year}, {a:%H:%M}-{b:%H:%M}"
    if (a.year, a.month) == (b.year, b.month):
        return f"{a.day}-{b.day} {MONTHS[a.month - 1]} {a.year}"
    if a.year == b.year:
        return f"{a.day} {MONTHS[a.month - 1]} - {b.day} {MONTHS[b.month - 1]} {a.year}"
    return f"{a.day} {MONTHS[a.month - 1]} {a.year} - {b.day} {MONTHS[b.month - 1]} {b.year}"


def _stamp(iso: Any) -> str:
    d = _local(iso)
    return f"{d.day} {MONTHS[d.month - 1]} {d.year}, {d:%H:%M}" if d else ""


# ---------------------------------------------------------------------------
# Czcionki, herb, logo
# ---------------------------------------------------------------------------


@lru_cache(maxsize=8)
def font_uri(file: str) -> str:
    """Czcionka jako data URI: podzbiór polskich znaków w WOFF (~20-27 KB). Bez fontTools - cały plik."""
    path = FONT_DIR / file
    if not path.exists():
        return ""
    try:
        logging.getLogger("fontTools").setLevel(logging.ERROR)
        from fontTools import subset
        from fontTools.ttLib import TTFont

        font = TTFont(str(path))
        opts = subset.Options()
        opts.flavor = "woff"
        opts.name_IDs = ["*"]
        opts.notdef_outline = True
        sub = subset.Subsetter(opts)
        sub.populate(text=FONT_CHARS)
        sub.subset(font)
        buf = io.BytesIO()
        font.save(buf)
        return "data:font/woff;base64," + base64.b64encode(buf.getvalue()).decode("ascii")
    except Exception:  # noqa: BLE001 - czcionka jest ozdobą, nie warunkiem strony
        return "data:font/ttf;base64," + base64.b64encode(path.read_bytes()).decode("ascii")


def _fonts_css() -> str:
    out = []
    for family, file, weight in (("BazaVoice", "FontastiquePL.ttf", 400), ("Geist", "Geist-Regular.ttf", 400),
                                 ("Geist", "Geist-Medium.ttf", 500), ("Geist", "Geist-Bold.ttf", 700)):
        uri = font_uri(file)
        if uri:
            fmt = "woff" if uri.startswith("data:font/woff") else "truetype"
            out.append(f"@font-face{{font-family:'{family}';src:url({uri}) format('{fmt}');font-weight:{weight};"
                       "font-style:normal;font-display:swap}")
    return "\n".join(out)


@lru_cache(maxsize=32)
def _favicon_from(crest: str, dark: bool = True) -> str:
    """Ikona karty: znak BAZA Pod Ręką z herbem okręgu na krążku w rogu (PNG 96 px). Bez Pillow: pusty napis."""
    try:
        import base64
        import io

        from PIL import Image, ImageDraw

        from app import exam_live_brand as BR

        mark = Image.open(BR.IMG_DIR / "baza-pod-reka-192.png").convert("RGBA")
        # Piłka biała z granatowymi szwami (ciemna ginęła na ciemnej karcie): zamiana ciemnych i jasnych pikseli znaku.
        px = mark.load()
        for y in range(mark.height if dark else 0):
            for x in range(mark.width):
                r, g, b, a = px[x, y]
                if a < 40:
                    continue
                if max(r, g, b) < 95:
                    px[x, y] = (255, 255, 255, a)
                elif min(r, g, b) > 215:
                    px[x, y] = (27, 36, 64, a)
        if not crest.startswith("data:image/png;base64,"):
            base = mark.resize((96, 96), Image.LANCZOS)
        else:
            # Znak BAZY u góry po lewej, herb okręgu duży na białym krążku u dołu po prawej (czytelny w 16 px).
            base = Image.new("RGBA", (96, 96), (0, 0, 0, 0))
            base.alpha_composite(mark.resize((68, 68), Image.LANCZOS), (0, 0))
            herb = Image.open(io.BytesIO(base64.b64decode(crest.split(",", 1)[1]))).convert("RGBA")
            box = herb.getbbox()
            herb = herb.crop(box) if box else herb
            herb.thumbnail((46, 46), Image.LANCZOS)
            plate = Image.new("RGBA", (96 * 4, 96 * 4), (0, 0, 0, 0))
            ImageDraw.Draw(plate).ellipse((34 * 4, 34 * 4, 96 * 4 - 1, 96 * 4 - 1), fill=(255, 255, 255, 255),
                                           outline=(120, 130, 150, 255), width=5)
            base = Image.alpha_composite(base, plate.resize((96, 96), Image.LANCZOS))
            base.alpha_composite(herb, (65 - herb.width // 2, 65 - herb.height // 2))
        buf = io.BytesIO()
        base.save(buf, "PNG", optimize=True)
        return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")
    except Exception:  # noqa: BLE001
        return ""


def crest_uri(exam: Mapping[str, Any]) -> str:
    try:
        from app import exam_live_brand as BR

        return BR.crest_data_uri(BR.palette_for(exam.get("scope"), exam.get("province")))
    except Exception:  # noqa: BLE001
        return ""


# ---------------------------------------------------------------------------
# Barwy
# ---------------------------------------------------------------------------


def _rgba(hex_: str, a: float) -> str:
    h = hex_.lstrip("#")
    return f"rgba({int(h[0:2], 16)},{int(h[2:4], 16)},{int(h[4:6], 16)},{a})"


def _ink_on(colors: Sequence[str]) -> str:
    """Biel albo czerń - ta, która ma lepszy NAJGORSZY kontrast ze wszystkimi barwami (ikona na gradiencie)."""
    from app.exam_print_theme import contrast

    white = min(contrast("#FFFFFF", c) for c in colors)
    black = min(contrast("#111111", c) for c in colors)
    return "#FFFFFF" if white >= black else "#111111"


def _toward(color: str, ink: str, surface: str, minimum: float) -> str:
    """`color` przesuwany ku bieli/czerni (przeciwnie do `ink`), aż `ink` ma na nim kontrast `minimum`."""
    from app.exam_print_theme import contrast, luminance, mix

    target = "#000000" if luminance(ink) > 0.4 else "#FFFFFF"
    for t in (0.0, 0.15, 0.3, 0.45, 0.6, 0.75):
        c = mix(color, target, t)
        if contrast(ink, c) >= minimum:
            return c
    return mix(color, target, 0.9)


def _title_tint(bright: str, surface: str) -> str:
    """Koniec gradientu tytułu: jasna barwa herbu rozbielona tak, by na tle bohatera miała co najmniej 3,4:1."""
    from app.exam_print_theme import contrast, mix

    for t in (0.38, 0.5, 0.62, 0.74, 0.86):
        c = mix(bright, "#FFFFFF", t)
        if contrast(c, surface) >= 3.4:
            return c
    return "#FFFFFF"


def palette(theme: str, exam: Mapping[str, Any]) -> Dict[str, Any]:
    """Barwy strony: `light` (zawsze), `dark` (tylko barwy okręgu - ciemny tryb telefonu na ekranie).

    Klucze: tło i karty, tusz, akcent (`accent`, `accent2`), gradient liczb na karcie (`g1` -> `g2`),
    bohater (tło `hero1/hero2`, światła `hglow1/hglow2`, gradient tytułu `ht1` -> `ht2`), chipy nagłówka
    (`chip_bg`, `chip_line`, `chip_ink`, ikona `ic1/ic2` z tuszem `on_ic`)."""
    from app import exam_live_brand as BR
    from app.exam_print_theme import luminance, mix, readable

    if theme == "elegant":
        light = {"bg": "#FBF6EC", "bg2": "#F3E7CF", "card": "#FFFDF8", "ink": "#2B2118", "soft": "#6F604B", "line": "#E8DCC4",
                 "accent": "#8A6626", "accent2": "#A0452E", "g1": "#8A6626", "g2": "#A0452E",
                 "pass": "#2E7D57", "fail": "#9A7B66", "warn": "#B9781A", "track": "#F1E7D4",
                 "hero1": "#FFF9EE", "hero2": "#EBD9B4", "hglow1": "rgba(212,170,92,.55)", "hglow2": "rgba(160,69,46,.16)",
                 "hero_ink": "#2B2118", "hero_soft": "#5E4F3C", "ht1": "#2B2118", "ht2": "#8A5A1E",
                 "chip_bg": "rgba(255,253,248,.72)", "chip_line": "rgba(43,33,24,.14)", "chip_ink": "#2B2118",
                 "ic1": "#B8924A", "ic2": "#8A6626", "on_ic": "#FFFFFF", "on_accent": "#FFFFFF",
                 "glow": "rgba(138,102,38,.16)"}
        return {"light": light, "dark": None, "serif": True, "dark_only": False}
    if theme == "premium":
        light = {"bg": "#0B0D11", "bg2": "#10151F", "card": "#14171D", "ink": "#EEF1F6", "soft": "#A3ACBA", "line": "#262B36",
                 "accent": "#7FB2E8", "accent2": "#69E6AA", "g1": "#8EC1F5", "g2": "#69E6AA",
                 "pass": "#69E6AA", "fail": "#C2AC9E", "warn": "#F2C14E", "track": "#1F2430",
                 "hero1": "#0D1119", "hero2": "#141C2B", "hglow1": "rgba(127,178,232,.38)", "hglow2": "rgba(105,230,170,.22)",
                 "hero_ink": "#EEF1F6", "hero_soft": "#B4BCC9", "ht1": "#FFFFFF", "ht2": "#9CC8F5",
                 "chip_bg": "rgba(8,10,14,.45)", "chip_line": "rgba(255,255,255,.16)", "chip_ink": "#EEF1F6",
                 "ic1": "#7FB2E8", "ic2": "#69E6AA", "on_ic": "#0B0D11", "on_accent": "#0B0D11",
                 "glow": "rgba(0,0,0,.45)"}
        return {"light": light, "dark": None, "serif": False, "dark_only": True}
    pal = BR.palette_for(exam.get("scope"), exam.get("province"))
    p1, p2 = pal["primary"], pal["secondary"]
    if p1 == p2:
        p2 = mix(p1, "#000000", 0.35)
    accent = readable(p1, "#FFFFFF", "#B8322A", 4.2)
    accent2 = readable(p2, "#FFFFFF", accent, 3.4)
    deep, bright = (p1, p2) if luminance(p1) <= luminance(p2) else (p2, p1)
    g2 = accent2 if accent2 != accent else mix(accent, "#000000", 0.3)
    light = {"bg": mix(p1, "#F7F6F4", 0.92), "bg2": mix(p1, "#F7F6F4", 0.78), "card": "#FFFFFF", "ink": "#16171B",
             "soft": "#565961", "line": mix(p1, "#E4E4E7", 0.84), "accent": accent, "accent2": accent2,
             "g1": accent, "g2": g2, "pass": "#1F8A55", "fail": "#8C8580", "warn": "#B97714",
             "track": mix(p1, "#FFFFFF", 0.86),
             # Tło bohatera z ciemniejszej barwy herbu (biel na niej czytelna), światło z jaśniejszej.
             "hero1": mix(deep, "#06070A", 0.38), "hero2": mix(deep, "#06070A", 0.72),
             "hglow1": _rgba(bright, 0.5), "hglow2": _rgba(mix(deep, "#FFFFFF", 0.2), 0.55), "hero_ink": "#FFFFFF",
             "hero_soft": "rgba(255,255,255,.86)", "ht1": "#FFFFFF",
             "ht2": _title_tint(bright, mix(mix(deep, "#06070A", 0.38), mix(deep, "#FFFFFF", 0.2), 0.55)),
             "chip_bg": "rgba(6,7,10,.36)", "chip_line": "rgba(255,255,255,.2)", "chip_ink": "#FFFFFF",
             "ic1": _toward(p1, _ink_on([p1, p2]), p1, 3.2), "ic2": _toward(p2, _ink_on([p1, p2]), p2, 3.2),
             "on_ic": _ink_on([p1, p2]),
             "on_accent": "#FFFFFF" if luminance(accent) < 0.4 else "#111111", "glow": "rgba(0,0,0,.10)"}
    dcard = "#17191E"
    daccent = readable(p1, dcard, "#FFFFFF", 4.2)
    daccent2 = readable(p2, dcard, daccent, 3.4)
    dark = {"bg": "#0E0F12", "bg2": mix(p1, "#0E0F12", 0.86), "card": dcard, "ink": "#EEF0F3", "soft": "#A4A9B2",
            "line": "#2A2D33", "accent": daccent, "accent2": daccent2, "g1": readable(mix(p1, "#FFFFFF", 0.15), dcard, "#FFFFFF", 4.5),
            "g2": daccent2 if daccent2 != daccent else mix(daccent, "#FFFFFF", 0.35),
            "pass": "#5DD39B", "fail": "#A39C96", "warn": "#F2C14E", "track": "#25282E",
            "on_accent": "#111111" if luminance(daccent) > 0.35 else "#FFFFFF", "glow": "rgba(0,0,0,.4)"}
    return {"light": light, "dark": dark, "serif": False, "dark_only": False}


def _vars(c: Mapping[str, Any]) -> str:
    return ";".join(f"--{k.replace('_', '-')}:{v}" for k, v in c.items())


# ---------------------------------------------------------------------------
# Grafika
# ---------------------------------------------------------------------------

ICONS = {
    "date": '<rect x="3" y="4.5" width="14" height="12.5" rx="3"/><path d="M3 8.5h14M7 2.5v4M13 2.5v4"/>',
    "questions": '<rect x="4" y="2.5" width="12" height="15" rx="2.5"/><path d="M7 7h6M7 10.5h6M7 14h3.5"/>',
    "time": '<circle cx="10" cy="10" r="7.2"/><path d="M10 6v4.3l2.8 1.8"/>',
    "pass": '<circle cx="10" cy="10" r="7.2"/><circle cx="10" cy="10" r="3.4"/><circle cx="10" cy="10" r=".8" class="f"/>',
    "lock": '<rect x="4" y="9" width="12" height="8.5" rx="2.5"/><path d="M7 9V6.6a3 3 0 0 1 6 0V9"/>',
    "arrow": '<path d="M4 10h11M11 5.5l4.5 4.5-4.5 4.5"/>',
    "back": '<path d="M16 10H5M9 5.5L4.5 10 9 14.5"/>',
    "eye": '<path d="M2.5 10s2.8-5 7.5-5 7.5 5 7.5 5-2.8 5-7.5 5-7.5-5-7.5-5z"/><circle cx="10" cy="10" r="2.3"/>',
    "check": '<path d="M5 10.5l3.2 3.2L15 7"/>',
    "cross": '<path d="M6.5 6.5l7 7M13.5 6.5l-7 7"/>',
}


def _icon(name: str, cls: str = "i") -> str:
    return f'<svg class="{cls}" viewBox="0 0 20 20" aria-hidden="true">{ICONS[name]}</svg>'


class _Ids:
    """Unikalne identyfikatory gradientów SVG w obrębie jednej strony (trzy panele = trzy komplety)."""

    def __init__(self) -> None:
        self.n = 0

    def __call__(self) -> str:
        self.n += 1
        return f"g{self.n}"


def _grad(uid: str, a: str = "g1", b: str = "g2") -> str:
    return (f'<defs><linearGradient id="{uid}" x1="0" y1="0" x2="1" y2="1">'
            f'<stop offset="0" class="s-{a}"/><stop offset="1" class="s-{b}"/></linearGradient></defs>')


def ring_svg(rate: Optional[float], uid: str, *, tone: str = "acc", ticks: int = 0) -> str:
    """Mały pierścień kafla (48 px). Łuk rysuje stroke-dashoffset (atrybut SVG): transform nie umie „dorysować” łuku."""
    r = 19.0
    circ = 2 * pi * r
    value = 0.0 if rate is None else max(0.0, min(1.0, float(rate)))
    off = circ * (1 - value)
    marks = ""
    if ticks:
        marks = "".join(
            f'<line x1="24" y1="9.5" x2="24" y2="12" class="tick" transform="rotate({i * 360 / ticks:.1f} 24 24)"/>'
            for i in range(ticks))
    stroke = f'url(#{uid})' if tone == "acc" else ""
    sattr = f' stroke="{stroke}"' if stroke else ""
    return (f'<svg class="tg {tone}" viewBox="0 0 48 48" aria-hidden="true">{_grad(uid) if tone == "acc" else ""}'
            f'<circle cx="24" cy="24" r="{r}" class="trk"/>'
            f'<circle cx="24" cy="24" r="{r}" class="arc"{sattr} stroke-dasharray="{circ:.2f}" stroke-dashoffset="{off:.2f}" '
            f'style="--circ:{circ:.2f};--off:{off:.2f}" transform="rotate(-90 24 24)"/>{marks}</svg>')


def gauge_svg(value_pct: Optional[float], pass_pct: Optional[float], uid: str) -> str:
    """Półkole średniego wyniku z kreską progu (łuk: stroke-dashoffset, jak wyżej)."""
    r = 19.0
    length = pi * r
    v = 0.0 if value_pct is None else max(0.0, min(100.0, float(value_pct))) / 100
    off = length * (1 - v)
    tick = ""
    if pass_pct is not None:
        a = pi * (1 - max(0.0, min(100.0, float(pass_pct))) / 100)
        x1, y1 = 24 + (r - 6) * cos(a), 31 - (r - 6) * sin(a)
        x2, y2 = 24 + (r + 5) * cos(a), 31 - (r + 5) * sin(a)
        tick = f'<line x1="{x1:.2f}" y1="{y1:.2f}" x2="{x2:.2f}" y2="{y2:.2f}" class="thr"/>'
    d = f"M{24 - r} 31 A{r} {r} 0 0 1 {24 + r} 31"
    return (f'<svg class="tg acc" viewBox="0 0 48 48" aria-hidden="true">{_grad(uid)}'
            f'<path d="{d}" class="trk"/><path d="{d}" class="arc" stroke="url(#{uid})" stroke-dasharray="{length:.2f}" '
            f'stroke-dashoffset="{off:.2f}" style="--circ:{length:.2f};--off:{off:.2f}"/>{tick}</svg>')


DISCORD_SVG = ('<svg class="dc" viewBox="0 0 20 20" aria-hidden="true"><path fill="#5865F2" d="M5.2 4.9c1-.5 2-.8 3.1-1l.4.8'
               'c.9-.1 1.8-.1 2.7 0l.4-.8c1.1.2 2.1.5 3.1 1 1.7 2.5 2.4 5.2 2.1 8.1-1.1.8-2.3 1.4-3.5 1.7l-.7-1.2c.4-.2.8-.4 1.2-.6'
               'l-.3-.2c-2.3 1.1-4.9 1.1-7.300 0l-.3.2c.4.3.8.5 1.2.6l-.7 1.2c-1.2-.4-2.4-.9-3.5-1.700-.4-2.900.4-5.600 2.100-8.100z"/>'
               '<ellipse cx="7.6" cy="10.300" rx="1.300" ry="1.500" fill="#fff"/><ellipse cx="12.400" cy="10.300" rx="1.300" ry="1.500" fill="#fff"/></svg>')


def _clamp01(v: Any) -> float:
    return 0.0 if v is None else max(0.0, min(1.0, float(v)))


def seats_svg(att: int, inv: int, uid: str) -> str:
    """Frekwencja jako widownia: jedno miejsce na zobowiązanego, zajęte = przystąpił (do 72 miejsc, dalej pierścień)."""
    if inv <= 0 or inv > 72:
        return pass_svg(att / inv if inv else None, uid, tone="acc", mark=False)
    cols = max(1, ceil(sqrt(inv * 64 / 48)))
    rows = ceil(inv / cols)
    cell = min(64 / cols, 48 / rows)
    x0, y0, r = (64 - cols * cell) / 2, (48 - rows * cell) / 2, cell * 0.37
    dots = []
    for k in range(inv):
        cx, cy = x0 + (k % cols + .5) * cell, y0 + (k // cols + .5) * cell
        on = k < att
        fill = f' fill="url(#{uid})"' if on else ""
        dots.append(f'<circle cx="{cx:.2f}" cy="{cy:.2f}" r="{r:.2f}" class="sd{" on" if on else ""}"{fill} style="--k:{k}"/>')
    return f'<svg class="tg seats" viewBox="0 0 64 48" aria-hidden="true">{_grad(uid)}{"".join(dots)}</svg>'


def dial_svg(value_pct: Optional[float], pass_pct: Optional[float], uid: str) -> str:
    """Średni wynik jako zegar tarczowy: łuk z barw okręgu, wskazówka, kreska progu."""
    cx, cy, r = 32.0, 41.0, 26.0
    length = pi * r
    v = _clamp01(None if value_pct is None else float(value_pct) / 100)
    off = length * (1 - v)
    tick = ""
    if pass_pct is not None:
        a = pi * (1 - _clamp01(float(pass_pct) / 100))
        tick = (f'<line x1="{cx + (r - 6) * cos(a):.2f}" y1="{cy - (r - 6) * sin(a):.2f}" x2="{cx + (r + 5) * cos(a):.2f}" '
                f'y2="{cy - (r + 5) * sin(a):.2f}" class="thr"/>')
    a = pi * (1 - v)
    needle = (f'<line x1="{cx}" y1="{cy}" x2="{cx + 17 * cos(a):.2f}" y2="{cy - 17 * sin(a):.2f}" class="ndl"/>'
              f'<circle cx="{cx}" cy="{cy}" r="3.2" class="hub"/>') if value_pct is not None else ""
    d = f"M{cx - r} {cy} A{r} {r} 0 0 1 {cx + r} {cy}"
    return (f'<svg class="tg acc" viewBox="0 0 64 48" aria-hidden="true">{_grad(uid)}'
            f'<path d="{d}" class="trk"/><path d="{d}" class="arc" stroke="url(#{uid})" stroke-dasharray="{length:.2f}" '
            f'stroke-dashoffset="{off:.2f}" style="--circ:{length:.2f};--off:{off:.2f}"/>{tick}{needle}</svg>')


def pass_svg(rate: Optional[float], uid: str, *, tone: str = "pass", mark: bool = True) -> str:
    """Zaliczenia: pierścień z ptaszkiem w środku."""
    cx, cy, r = 32.0, 24.0, 19.0
    circ = 2 * pi * r
    off = circ * (1 - _clamp01(rate))
    sattr = f' stroke="url(#{uid})"' if tone == "acc" else ""
    chk = '<path d="M24.5 24.5l5 5 10-10.5" class="chk"/>' if mark else ""
    return (f'<svg class="tg {tone}" viewBox="0 0 64 48" aria-hidden="true">{_grad(uid) if tone == "acc" else ""}'
            f'<circle cx="{cx}" cy="{cy}" r="{r}" class="trk"/>'
            f'<circle cx="{cx}" cy="{cy}" r="{r}" class="arc"{sattr} stroke-dasharray="{circ:.2f}" stroke-dashoffset="{off:.2f}" '
            f'style="--circ:{circ:.2f};--off:{off:.2f}" transform="rotate(-90 {cx} {cy})"/>{chk}</svg>')


def watch_svg(frac: Optional[float], uid: str) -> str:
    """Średni czas jako stoper: koronka, podziałka, łuk zużytego czasu i wskazówka."""
    cx, cy, r = 32.0, 28.0, 17.0
    circ = 2 * pi * r
    v = _clamp01(frac)
    off = circ * (1 - v)
    ticks = "".join(f'<line x1="{cx}" y1="{cy - 12.5}" x2="{cx}" y2="{cy - 10.5}" class="tick2" transform="rotate({i * 30} {cx} {cy})"/>'
                    for i in range(12))
    hand = (f'<line x1="{cx}" y1="{cy}" x2="{cx}" y2="{cy - 10.5}" class="ndl" transform="rotate({v * 360:.1f} {cx} {cy})"/>'
            f'<circle cx="{cx}" cy="{cy}" r="2.6" class="hub"/>')
    return (f'<svg class="tg acc" viewBox="0 0 64 48" aria-hidden="true">{_grad(uid)}'
            f'<rect x="{cx - 3}" y="2.5" width="6" height="5" rx="1.6" class="btnk"/><path d="M45 13l3-3" class="tick2"/>'
            f'<circle cx="{cx}" cy="{cy}" r="{r}" class="trk"/>'
            f'<circle cx="{cx}" cy="{cy}" r="{r}" class="arc" stroke="url(#{uid})" stroke-dasharray="{circ:.2f}" stroke-dashoffset="{off:.2f}" '
            f'style="--circ:{circ:.2f};--off:{off:.2f}" transform="rotate(-90 {cx} {cy})"/>{ticks}{hand}</svg>')


# ---------------------------------------------------------------------------
# Ilustracja stanu pustego (pisze ołówek: tylko na dotknięcie i rzadko w spoczynku, bez pętli)
# ---------------------------------------------------------------------------


EMPTY_SVG = (
    '<svg class="empty-art" viewBox="0 0 160 130" aria-hidden="true">'
    '<rect x="34" y="14" width="76" height="100" rx="10" class="sheet"/>'
    '<g class="lines"><rect x="46" y="32" width="44" height="6" rx="3"/><rect x="46" y="48" width="52" height="6" rx="3"/>'
    '<rect x="46" y="64" width="36" height="6" rx="3"/><rect x="46" y="80" width="48" height="6" rx="3"/></g>'
    '<g class="pencil"><rect x="104" y="40" width="12" height="58" rx="3" transform="rotate(28 110 69)"/>'
    '<path d="M95 99 l8 13 l3 -15 z"/></g></svg>'
)


# ---------------------------------------------------------------------------
# Drobne części
# ---------------------------------------------------------------------------


def _h2(key: str, sub: str = "") -> str:
    s = f'<p class="sub">{sub}</p>' if sub else ""
    return f'<div class="sh"><h2 class="gt">{_e(SECTION_LABELS[key])}</h2>{s}</div>'


def _letters(ini: Any) -> str:
    return "".join(ch for ch in str(ini or "?") if ch.isalpha())[:2] or "?"


BOLT_SVG = ('<svg class="bolt" viewBox="0 0 12 14" aria-hidden="true"><path d="M7.2.6 1.4 8h3.5l-.9 5.4L10.6 6H6.9z" '
            'fill="currentColor"/></svg>')


def _avatar(row: Mapping[str, Any], cls: str = "") -> str:
    """Zdjęcie (jeśli wolno i jest) nad inicjałami w kółku; zepsute zdjęcie znika, inicjały zostają."""
    ini = _e(_letters(row.get("initials")))
    photo = row.get("photo")
    img = (f'<img src="{_e(photo)}" alt="" loading="lazy" decoding="async" referrerpolicy="no-referrer" onerror="this.remove()">'
           if photo else "")
    tone = " ok" if row.get("passed") else " no" if row.get("passed") is False else ""
    return f'<span class="av{(" " + cls) if cls else ""}{tone}"><b>{ini}</b>{img}</span>'


def _split_dur(seconds: Any) -> tuple:
    """Czas do kafla: (duża część, mała część) - „12 min” + „05 s”."""
    if seconds is None:
        return "-", ""
    s = int(round(float(seconds)))
    if s >= 3600:
        return f"{s // 3600} h", f"{(s % 3600) // 60:02d} min"
    if s >= 60:
        return f"{s // 60} min", f"{s % 60:02d} s"
    return f"{s} s", ""


def _count_attr(text: str) -> str:
    """Liczenie w górę tylko dla liczb całkowitych (koniec zawsze na napisie z serwera)."""
    digits = text.rstrip("%")
    return f' data-count="{digits}"' if digits.isdigit() else ""


def _tile(tid: str, cls: str, art: str, main: str, alt: str, label: str, foot: str, aria: str) -> str:
    alt_html = f'<span class="v2" aria-hidden="true">{alt}</span>' if alt else ""
    return (f'<div class="tile {cls}"{tid} role="button" tabindex="0" aria-label="{_e(aria)}"'
            f'{" data-alt=1" if alt else ""}><div class="tin">{art}<div class="tb"><div class="tv"><span class="v1">{main}</span>'
            f'{alt_html}</div><p class="tl">{label}</p>{f"<p class=tf>{foot}</p>" if foot else ""}</div></div></div>')


# ---------------------------------------------------------------------------
# Kafle liczb (frekwencja + wyniki)
# ---------------------------------------------------------------------------


def _att_tiles(m: Mapping[str, Any], ids: _Ids) -> list:
    a = m["attendance"]
    inv, att, miss, vol = a["invited"], a["attended"], a["missing"], a["voluntary_people"]
    foot = []
    if inv:
        foot.append(f'<span><i class="k m"></i>{miss} bez podejścia</span>')
    if a["in_progress_due"]:
        n = a["in_progress_due"]
        foot.append(f'<span><i class="k w"></i>{n} {plural(n, "pisze", "piszą", "pisze")}</span>')
    if vol:
        foot.append(f'<span><i class="k v"></i>{vol} dodatkowo</span>')
    if not inv:
        main = f'<b class="num gt"{_count_attr(str(vol))}>{vol}</b>'
        return [_tile(' id="frekwencja"', "t-att wide", pass_svg(None, ids(), tone="acc", mark=False), main, "",
                      "Nikt nie był zobowiązany do tego egzaminu.", "".join(foot), "Frekwencja")]
    main = f'<b class="num gt"{_count_attr(str(att))}>{att}</b><span class="of">z {inv}</span>'
    alt = f'<b class="num gt">{_rate(a["rate"])}</b>'
    return [_tile(' id="frekwencja"', "t-att", seats_svg(att, inv, ids()), main, alt,
                  "zobowiązanych przystąpiło", "".join(foot),
                  f"Frekwencja: {att} z {inv} zobowiązanych, {_rate(a['rate'])}")]


def _score_tiles(m: Mapping[str, Any], g: Mapping[str, Any], ids: _Ids) -> list:
    pp = m["exam"]["pass_percent"]
    fin, passed = g["finished"], g["passed"]
    tiles = []
    avg = _pct(g["avg_percent"], 0) if g["avg_percent"] is not None else "-"
    foot = [f'mediana {_pct(g["median_percent"], 0)}']
    if g.get("best_percent") is not None:
        foot.append(f'najlepszy {_pct(g["best_percent"], 0)}')
    tiles.append(_tile(' id="wyniki"', "t-avg", dial_svg(g["avg_percent"], pp, ids()),
                       f'<b class="num gt"{_count_attr(avg)}>{avg}</b>', "", "średni wynik", " · ".join(foot),
                       f"Średni wynik {avg}"))
    main = f'<b class="num gt"{_count_attr(str(passed))}>{passed}</b><span class="of">z {fin}</span>'
    alt = f'<b class="num gt">{_rate(g["pass_rate"])}</b>'
    pfoot = f"próg {_pct(pp)}" if pp is not None else ""
    if g["in_progress"]:
        n = g["in_progress"]
        pfoot += f'{" · " if pfoot else ""}{n} {plural(n, "pisze", "piszą", "pisze")}'
    tiles.append(_tile("", "t-pass", pass_svg(g["pass_rate"], ids()), main, alt,
                       "z zaliczeniem", pfoot,
                       f"Zdało {passed} z {fin}, {_rate(g['pass_rate'])}"))
    big, small = _split_dur(g["avg_duration_s"])
    limit = m["exam"].get("time_total_min")
    frac = None
    if limit and g["avg_duration_s"] is not None:
        frac = float(g["avg_duration_s"]) / (float(limit) * 60)
    tfoot = f'<span>z {int(limit)} {plural(int(limit), "minuty", "minut", "minut")} na arkusz</span>' if limit else ""
    if g.get("min_duration_s") is not None:
        tfoot = f'<span class="fast"><i>{BOLT_SVG}najszybciej</i><b>{_dur(g["min_duration_s"])}</b></span>' + tfoot
    if frac is None and g["avg_duration_s"] is not None:
        frac = float(g["avg_duration_s"]) / 3600  # bez limitu: wskazówka jak minutowa na tarczy godziny
    tiles.append(_tile("", "t-time", watch_svg(frac, ids()), f'<b class="num gt">{_e(big)}</b>'
                       + (f'<span class="of">{_e(small)}</span>' if small else ""), "", "średni czas", tfoot,
                       f"Średni czas {_dur(g['avg_duration_s'])}"))
    return tiles


def _band(tiles: Sequence[str]) -> str:
    return f'<section class="band rv n{len(tiles)}" aria-label="Najważniejsze liczby">{"".join(tiles)}</section>'


# ---------------------------------------------------------------------------
# Rozkład: każda kropka to osoba
# ---------------------------------------------------------------------------


def _token(t: Mapping[str, Any], level: str, label: str, big: bool, d: int) -> str:
    ok = bool(t.get("passed"))
    status = "Zaliczone" if ok else "Bez zaliczenia"
    if level == "names":
        head = t.get("name") or t.get("initials") or "?"
        pts = (f'{_num(t["points"])} z {_num(t["max"])} poprawnych · ' if t.get("points") is not None and t.get("max") else "")
        sub = f'{pts}{_pct(t.get("percent"))}'
        if t.get("discord"):
            sub += " · wynik z Discorda"
    elif level == "stats":
        head = f'Wynik {_pct(t.get("percent"))}'
        sub = ""
    else:
        head = f"Przedział {label}"
        sub = ""
    inner = ""
    if level == "names":
        inner = f'<b>{_e(_letters(t.get("initials")))}</b>'
        if t.get("photo"):
            inner += (f'<img src="{_e(t["photo"])}" alt="" loading="lazy" decoding="async" referrerpolicy="no-referrer" '
                      'onerror="this.remove()">')
    title = " · ".join(x for x in (head, sub, status) if x)
    av = ""
    if level == "names":
        av = f' data-i="{_e(_letters(t.get("initials")))}"' + (f' data-ph="{_e(t["photo"])}"' if t.get("photo") else "")
    return (f'<button type="button" class="tk {"ok" if ok else "lo"}" style="--d:{d}" data-h="{_e(head)}" data-s="{_e(sub)}" '
            f'data-ok="{1 if ok else 0}"{av} aria-label="{_e(title)}">{inner}</button>')


def _histogram(m: Mapping[str, Any], g: Mapping[str, Any]) -> str:
    level = m["page"]["level"]
    bins = g.get("swarm") or [[] for _ in range(10)]
    hist = g["histogram"]
    pp = m["exam"]["pass_percent"]
    peak = max([len(b) for b in bins] + [1])
    c = max(1, ceil(sqrt(peak / 7)))
    big = c == 1
    clickable = level == "names" and g.get("ranking") is not None
    cols = []
    for i, b in enumerate(bins):
        lo, hi = i * 10, i * 10 + 10
        label = f"{lo}-{hi if i == 9 else hi - 1}%"
        tone = "ok" if pp is not None and lo >= float(pp) else "lo" if pp is not None and hi <= float(pp) else "mid"
        rows = [b[k:k + c] for k in range(0, len(b), c)]
        rhtml = []
        for ri, row in enumerate(reversed(rows)):
            rr = len(rows) - 1 - ri
            toks = "".join(_token(t, level, label, big, (i * 7 + rr * 3 + j * 5) % 23) for j, t in enumerate(row))
            rhtml.append(f'<div class="sw-r">{toks}</div>')
        n = hist[i] if i < len(hist) else len(b)
        word = people_word(n)
        cnt = (f'<button type="button" class="sw-n" data-b="{i}" data-l="{label}" aria-label="{label}: {n} {word}">{n}</button>'
               if clickable and n else f'<span class="sw-n">{n if n else ""}</span>')
        cols.append(f'<div class="sw-bin {tone}" data-b="{i}">{cnt}<div class="sw-col">{"".join(rhtml)}</div></div>')
    thr = ""
    if pp is not None:
        thr = f'<div class="sw-thr" style="left:{float(pp):.2f}%"><span>próg {_num(pp)}%</span></div>'
    axis = "".join(f'<span style="left:{i * 10}%">{i * 10}</span>' for i in range(0, 11, 2))
    if level == "names":
        hint = "Każda kropka to jedna osoba. Dotknij jej albo najedź, by zobaczyć wynik."
    elif level == "stats":
        hint = "Każda kropka to jedna osoba, bez nazwisk. Dotknij jej, by zobaczyć wynik."
    else:
        hint = "Każda kropka to jedna osoba, bez nazwisk i wyników. Dotknij jej, by zobaczyć przedział."
    if clickable:
        hint += " Liczba nad kolumną pokazuje te osoby na liście."
    legend = ('<div class="sw-leg"><span><i class="k ok"></i>zaliczone</span><span><i class="k lo"></i>bez zaliczenia</span></div>')
    return (f'<section class="sec hist rv" id="rozklad">{_h2("histogram")}'
            f'<div class="sw{" multi" if c > 1 else ""}" style="--c:{c};--pc:{min(14, max(4, 60 // c))}px">{thr}<div class="sw-plot">{"".join(cols)}</div>'
            f'<div class="sw-ax" aria-hidden="true">{axis}</div></div>{legend}'
            f'<p class="hist-cap" aria-live="polite">{_e(hint)}</p></section>')


# ---------------------------------------------------------------------------
# Przepisy
# ---------------------------------------------------------------------------


def _rules(m: Mapping[str, Any], g: Mapping[str, Any]) -> str:
    rows = g.get("rules") or []
    if not rows:
        return (f'<section class="sec rules rv" id="przepisy">{_h2("rules")}'
                f'<p class="none">Brak odpowiedzi, z których dałoby się policzyć skuteczność przepisów.</p></section>')
    ordered = sorted(rows, key=lambda r: (r["rate"] if r["rate"] is not None else 2.0, -r["answers"]))
    items = []
    for i, r in enumerate(ordered):
        rate = r["rate"]
        title = r.get("title") or ("Przepis " + str(r["rule"]) if r["rule"] is not None else "Bez przepisu")
        q = r["questions"]
        n_ans = r["answers"]
        if r.get("max"):
            meta = f'poprawnie {_num(r.get("points") or 0)} z {_num(r["max"])} {plural(n_ans, "odpowiedzi", "odpowiedzi", "odpowiedzi")}'
        elif n_ans:
            meta = f'{n_ans} {plural(n_ans, "odpowiedź", "odpowiedzi", "odpowiedzi")}'
        else:
            meta = "nikt nie dostał pytania z tego przepisu"
        pool = f'{q} {plural(q, "pytanie", "pytania", "pytań")} w puli'
        worst = r.get("worst")
        more = (f'Najtrudniejsze pytanie przepisu: nr {_e(worst["number"])}, {_rate(worst["rate"])} poprawnych.'
                if worst else "Nikt z tej grupy nie odpowiadał na pytania tego przepisu.")
        tone = "ok" if rate is not None and rate >= 0.8 else "lo" if rate is not None and rate < 0.5 else "mid"
        try:
            rk = int(r["rule"])
        except (TypeError, ValueError):
            rk = 999
        items.append(
            f'<li class="rrow {tone}" style="--i:{i % 12}" data-rule="{rk}" data-rate="{-1 if rate is None else rate}" data-q="{q}">'
            f'<button type="button" class="rbtn" aria-expanded="false">'
            f'<span class="rno">{_e(r["rule"] if r["rule"] is not None else "-")}</span>'
            f'<span class="rtxt"><b>{_e(title)}</b><small><span>{_e(meta)}</span><span class="rpool" data-tip="Tyle pytań z tego przepisu jest w puli egzaminu. Każdy dostał z niej inne, wylosowane pytania.">{_e(pool)}</span></small></span>'
            f'<span class="rpct">{_rate(rate)}</span>'
            f'<span class="rbar"><i style="width:{0 if rate is None else rate * 100:.1f}%"></i></span></button>'
            f'<p class="rmore">{more}</p></li>')
    tools = ('<div class="seg rsort" role="group" aria-label="Sortowanie przepisów">'
             '<button type="button" data-k="rate" class="on">Od najsłabszego</button>'
             '<button type="button" data-k="rule">Numer</button>'
             '<button type="button" data-k="q">Pytań w puli</button></div>')
    return (f'<section class="sec rules rv" id="przepisy">{_h2("rules", "Ile odpowiedzi na pytania z danego przepisu było poprawnych. Pytania są losowane z puli, więc każdy dostał inne. Dotknij wiersza, by zobaczyć najtrudniejsze pytanie.")}'
            f'{tools}<ol class="rlist">{"".join(items)}</ol></section>')


# ---------------------------------------------------------------------------
# Najtrudniejsze pytania: slajdy, „Sprawdź się” i „Pokaż odpowiedzi” (po zakończeniu egzaminu)
# ---------------------------------------------------------------------------


def had_it(n: int) -> str:
    """„miała je 1 osoba” · „miały je 3 osoby” · „miało je 5 osób”."""
    return f'{plural(n, "miała", "miały", "miało")} je {n} {people_word(n)}'


def _lock_text(m: Mapping[str, Any]) -> str:
    ex = m["exam"]
    if ex.get("state") == "closed":
        return "Odpowiedzi i „Sprawdź się” pojawią się, gdy ostatnia osoba odda arkusz."
    when = _stamp(ex.get("window_end"))
    tail = f" ({when})" if when else ""
    return f"Odpowiedzi i „Sprawdź się” pojawią się po zakończeniu egzaminu{tail}. Teraz widać tylko treść i skuteczność."


def _options(q: Mapping[str, Any]) -> str:
    answers = q.get("answers") or []
    if not answers:
        return '<p class="none">Treść odpowiedzi tego pytania nie jest dostępna.</p>'
    items = []
    for i, a in enumerate(answers):
        share = a.get("share")
        bar = shp = ""
        if share is not None:
            bar = f'<span class="shr" aria-hidden="true"><i style="width:{float(share) * 100:.1f}%"></i></span>'
            shp = f'<em class="shp" data-tip="Tylu zdających wybrało tę odpowiedź">{round(float(share) * 100)}%</em>'
        items.append(
            f'<li class="opt{" c" if a.get("correct") else ""}" style="--i:{i}" data-c="{1 if a.get("correct") else 0}">'
            f'<button type="button" class="ob" aria-pressed="false"><span class="lt">{_e(a.get("letter"))}</span>'
            f'<span class="ot">{_e(a.get("text") or "")}</span>{shp}'
            f'<span class="om" aria-hidden="true">{_icon("check", "mk-ok")}{_icon("cross", "mk-no")}</span></button>{bar}</li>')
    hint = ("Kilka odpowiedzi jest poprawnych. Zaznacz wszystkie, które pasują." if q.get("multi") else
            "Jedna odpowiedź jest poprawna.")
    return (f'<p class="hq-hint">{hint}</p><ol class="opts">{"".join(items)}</ol>'
            f'<div class="hq-act"><button type="button" class="btn pri chk" disabled>Sprawdź się</button>'
            f'<button type="button" class="btn ghost shw">{_icon("eye")}Pokaż odpowiedzi</button></div>'
            f'<p class="hq-res" aria-live="polite"></p>'
            f'<button type="button" class="btn nxt" hidden>Następne pytanie{_icon("arrow")}</button>')


def _hardest(m: Mapping[str, Any], g: Mapping[str, Any]) -> str:
    rows = g.get("hardest") or []
    if not rows:
        return ""
    open_ = bool(m["exam"].get("answers_open"))
    n = len(rows)
    slides = []
    for i, q in enumerate(rows):
        meta = [f'Pytanie {_e(q["number"])}', _e(q["rule_label"])]
        tags = f'<span class="tag">kilka poprawnych</span>' if q.get("multi") else ""
        body = _options(q) if open_ and "answers" in q else ""
        slides.append(
            f'<li class="hq" id="hq-{g["key"]}-{i}" data-multi="{1 if q.get("multi") else 0}" aria-roledescription="slajd" '
            f'aria-label="Pytanie {i + 1} z {n}">'
            f'<div class="hq-top"><div class="hq-rate"><b class="gt">{_rate(q["rate"])}</b><small>poprawnie</small></div>'
            f'<div class="hq-meta"><p>{" · ".join(meta)}</p><p class="had">{had_it(int(q.get("total") or 0))}{tags}</p></div></div>'
            f'<p class="hq-text">{_e(q.get("text") or "")}</p>{body}</li>')
    if open_:
        sub = (f'{_e(n)} {plural(n, "pytanie", "pytania", "pytań")} z najniższą skutecznością w tej grupie.'
               '<span class="jsonly"> Zaznacz odpowiedź i sprawdź się albo od razu odsłoń poprawne.</span>'
               '<span class="nojs"> Poprawne odpowiedzi są zaznaczone, przy każdej odsetek zdających, którzy ją wybrali.</span>')
        foot = '<p class="qs-score" hidden aria-live="polite"></p>'
    else:
        sub = f'{n} {plural(n, "pytanie", "pytania", "pytań")} z najniższą skutecznością w tej grupie.'
        foot = f'<p class="lock">{_icon("lock")}<span>{_e(_lock_text(m))}</span></p>'
    dots = "".join(f'<button type="button" class="qd{" on" if i == 0 else ""}" data-i="{i}" aria-label="Pytanie {i + 1}"></button>'
                   for i in range(n))
    nav = (f'<button type="button" class="qs-nav prev" aria-label="Poprzednie pytanie">{_icon("back")}</button>'
           f'<button type="button" class="qs-nav next" aria-label="Następne pytanie">{_icon("arrow")}</button>')
    return (f'<section class="sec hard rv{" open" if open_ else " shut"}" id="pytania">{_h2("hardest", sub)}'
            f'<div class="qs-wrap"><ol class="qs" tabindex="0" aria-label="Najtrudniejsze pytania">{"".join(slides)}</ol>{nav}</div>'
            f'<div class="qs-dots" role="group" aria-label="Postęp">{dots}</div>{foot}</section>')


# ---------------------------------------------------------------------------
# Lista wyników, podium, nieobecni, rzetelność
# ---------------------------------------------------------------------------


def _podium(m: Mapping[str, Any], rows: Sequence[Mapping[str, Any]]) -> str:
    level = m["page"]["level"]
    steps = []
    for place in (2, 1, 3):
        who = [r for r in rows if r.get("place") == place]
        if not who:
            steps.append(f'<div class="step s{place} empty"><div class="block"><span>{place}</span></div></div>')
            continue
        names = []
        shown = who if len(who) <= 5 else who[:4]
        for r in shown:
            label = r.get("name") or r.get("initials")
            bolt = f'<i class="fz">{BOLT_SVG}</i>' if r.get("fastest_s") is not None else ""
            tipv = str(label)
            if level == "names" and r.get("percent") is not None:
                if r.get("points") is not None and r.get("max"):
                    tipv += f' · {_num(r["points"])} z {_num(r["max"])}'
                tipv += f' · {_pct(r["percent"])}'
            if bolt:
                tipv += f' · najszybciej, {_dur(r["fastest_s"])}'
            tip_attr = f' data-tip="{_e(tipv)}"' if len(who) > 1 else ""
            names.append(f'<button type="button" class="pname{" fst" if bolt else ""}" data-jump="{_e(label)}"{tip_attr}>'
                         f'<span class="avw">{_avatar(r, "lg")}{bolt}</span><span>{_e(label)}</span></button>')
        extra = ""
        if len(who) > len(shown):
            rest = who[len(shown):]
            tipn = ", ".join(str(r.get("name") or r.get("initials")) for r in rest)
            extra = (f'<button type="button" class="pmore" data-tip="{_e(tipn)}" '
                     f'aria-label="Jeszcze {len(rest)} {plural(len(rest), "osoba", "osoby", "osób")}">+{len(rest)}</button>')
        pct = f'<b class="ppct gt">{_pct(who[0]["percent"])}</b>' if level == "names" and who[0].get("percent") is not None else ""
        steps.append(f'<div class="step s{place}{" many" if len(who) > 1 else ""}{" faces" if len(who) > 2 else ""}"><div class="who"><div class="heads">{"".join(names)}{extra}</div>{pct}</div>'
                     f'<div class="block"><span>{place}</span></div></div>')
    return f'<div class="podium" aria-label="Podium">{"".join(steps)}</div>'


def _ranking(m: Mapping[str, Any], g: Mapping[str, Any]) -> str:
    rows = g.get("ranking")
    if rows is None:
        return ""
    level = m["page"]["level"]
    if not rows:
        return (f'<section class="sec rank rv" id="lista">{_h2("ranking")}'
                f'<p class="none">Na liście nie ma jeszcze nikogo z ukończonym egzaminem.</p></section>')
    show_vol = g["key"] == "all"
    items = []
    for r in rows:
        name = r.get("name") or r.get("initials") or "?"
        sub = []
        if r.get("province"):
            sub.append(f'<span>{_e(r["province"])}</span>')
        if show_vol and r.get("voluntary"):
            sub.append('<span class="tag">dodatkowo</span>')
        if r.get("discord"):
            sub.append(f'<span class="dtag" data-tip="Egzamin napisany na Discordzie. Znamy tylko wynik i czas, bez odpowiedzi na pytania.">{DISCORD_SVG}Discord</span>')
        if r.get("fastest_s") is not None:
            sub.append(f'<span class="fast" data-tip="Najkrótszy czas pisania w tej grupie: {_dur(r["fastest_s"])}.">'
                       f'{BOLT_SVG}najszybciej · {_dur(r["fastest_s"])}</span>')
        pct = r.get("percent")
        if level == "names" and pct is not None:
            pts = (f'<small>{_num(r["points"])} z {_num(r["max"])}</small>' if r.get("points") is not None and r.get("max") else "")
            right = (f'<span class="res"><b>{_pct(pct)}</b>{pts}<span class="mbar"><i style="width:{float(pct):.1f}%"></i></span></span>')
        else:
            right = (f'<span class="pill {"ok" if r["passed"] else "no"}">{"Zaliczenie" if r["passed"] else "Bez zaliczenia"}</span>')
        mark = (f'<svg class="mk" viewBox="0 0 20 20" aria-label="zaliczenie">{ICONS["check"]}</svg>' if r["passed"] else
                f'<svg class="mk no" viewBox="0 0 20 20" aria-label="bez zaliczenia">{ICONS["cross"]}</svg>')
        bucket = min(9, int(float(pct) // 10)) if pct is not None else -1
        items.append(
            f'<li class="row{" pass" if r["passed"] else " fail"}{" p%d" % r["place"] if r.get("place") in (1, 2, 3) else ""}" data-n="{_e(name.lower())}" data-p="{r.get("place") or 0}" '
            f'data-v="{"" if pct is None else pct}" data-ok="{1 if r["passed"] else 0}" data-b="{bucket}">'
            f'<span class="place">{_e(r.get("place") or "-")}</span>{_avatar(r)}'
            f'<span class="who"><b>{_e(name)}</b>{"<small>" + "".join(sub) + "</small>" if sub else ""}</span>'
            f'{right}{mark}</li>')
    passed = sum(1 for r in rows if r["passed"])
    failed = len(rows) - passed
    sort_opts = '<option value="place">Miejsce</option><option value="name">Nazwisko</option>'
    if level == "names":
        sort_opts += '<option value="low">Wynik rosnąco</option>'
    search_ph = "Szukaj osoby" if level != "initials" else "Szukaj po inicjałach"
    tools = (f'<div class="tools"><label class="search"><svg viewBox="0 0 20 20" aria-hidden="true"><circle cx="9" cy="9" r="5.5"/>'
             f'<path d="M13.2 13.2l3.6 3.6"/></svg><input type="search" placeholder="{search_ph}" aria-label="{search_ph}"></label>'
             f'<select class="sort" aria-label="Sortowanie">{sort_opts}</select>'
             f'<div class="seg filt" role="group" aria-label="Filtr"><button type="button" data-f="all" class="on">Wszyscy <em>{len(rows)}</em></button>'
             f'<button type="button" data-f="ok">Zaliczeni <em>{passed}</em></button>'
             f'<button type="button" data-f="no">Niezaliczeni <em>{failed}</em></button></div>'
             f'<p class="bucket-chip" hidden><span></span><button type="button" aria-label="Wyczyść przedział">Pokaż wszystkich</button></p></div>')
    sub = "Najlepsze podejście każdej osoby. Równy wynik to wspólne miejsce (1, 2, 2, 3)."
    return (f'<section class="sec rank rv" id="lista">{_h2("ranking", sub)}{_podium(m, rows)}{tools}'
            f'<ol class="list">{"".join(items)}</ol><p class="none nores" hidden>Nikt nie pasuje do wyszukiwania.</p></section>')


def _missing(m: Mapping[str, Any], g: Mapping[str, Any]) -> str:
    count = g.get("missing_count")
    if count is None:
        return ""
    if not count:
        return (f'<section class="sec miss rv" id="nieobecni">{_h2("missing")}'
                f'<p class="none good">Wszyscy zobowiązani przystąpili do egzaminu.</p></section>')
    rows = g.get("missing")
    head = _h2("missing", f'{count} {plural(count, "zobowiązana osoba", "zobowiązane osoby", "zobowiązanych osób")} bez podejścia.')
    if rows is None:
        return f'<section class="sec miss rv" id="nieobecni">{head}</section>'
    chips = "".join(f'<li>{_avatar(r, "sm")}<span>{_e(r.get("name") or r.get("initials"))}'
                    f'{"<small>" + _e(r["province"]) + "</small>" if r.get("province") else ""}</span></li>'
                    for r in rows)
    more = f'<button type="button" class="miss-more">Pokaż wszystkich ({count})</button>' if count > 12 else ""
    return f'<section class="sec miss rv" id="nieobecni">{head}<ul class="chips{" long" if count > 12 else ""}">{chips}</ul>{more}</section>'


def _integrity(m: Mapping[str, Any], g: Mapping[str, Any]) -> str:
    it = g.get("integrity")
    if not it:
        return ""
    lv = it["levels"]
    total = max(1, sum(lv.values()))
    seg = "".join(f'<i class="{k}" style="width:{lv[k] / total * 100:.1f}%"></i>' for k in ("ok", "warning", "suspicious") if lv[k])
    legend = (f'<li><i class="k ok"></i><b>{lv["ok"]}</b> bez uwag</li><li><i class="k warning"></i><b>{lv["warning"]}</b> z ostrzeżeniem</li>'
              f'<li><i class="k suspicious"></i><b>{lv["suspicious"]}</b> podejrzanych</li>')
    kinds = "".join(f'<tr><td>{_e(k["label"])}</td><td>{k["people"]}</td><td>{k["events"]}</td></tr>' for k in it["kinds"])
    table = (f'<table class="itab"><thead><tr><th>Sygnał</th><th>Osoby</th><th>Zdarzenia</th></tr></thead><tbody>{kinds}</tbody></table>'
             if kinds else '<p class="none good">Żadnych sygnałów naruszeń.</p>')
    return (f'<section class="sec integ rv" id="rzetelnosc">{_h2("integrity", "Wskaźnik rzetelności podejść tej grupy. Tylko w pliku komisji.")}'
            f'<div class="stack">{seg}</div><ul class="facts">{legend}</ul>{table}</section>')


def _empty(g: Mapping[str, Any]) -> str:
    text = ("Jeszcze nikt z tej grupy nie ukończył egzaminu." if not g["in_progress"] else
            f'{g["in_progress"]} {people_word(g["in_progress"])} właśnie {plural(g["in_progress"], "pisze", "piszą", "pisze")}. '
            "Wyniki pojawią się po oddaniu arkuszy.")
    return (f'<section class="sec empty rv"><button type="button" class="art" aria-label="Ołówek">{EMPTY_SVG}</button>'
            f'<h3 class="gt">Wyniki jeszcze się nie pojawiły</h3><p>{_e(text)}</p></section>')


RENDER = {"histogram": _histogram, "rules": _rules, "hardest": _hardest, "ranking": _ranking,
          "missing": _missing, "integrity": _integrity}
NEEDS_RESULTS = ("scores", "histogram", "rules", "hardest", "ranking")


def _panel(m: Mapping[str, Any], aud: str, ids: _Ids) -> str:
    g = m["groups"][aud]
    parts = []
    note = (f'<p class="grp-note">Grupa: <b>{_e(g["label"])}</b> · {g["people"]} {people_word(g["people"])} z podejściem</p>'
            if m["has_voluntary"] else "")
    empty_done = False
    tiles: list = []

    def flush() -> None:
        if tiles:
            parts.append(_band(tiles))
            tiles.clear()
            n = int(g.get("discord") or 0)
            if n and not any("dnote" in x for x in parts):
                parts.append(
                    f'<p class="dnote rv">{DISCORD_SVG}<span><b>{n} {people_word(n)} {plural(n, "pisała", "pisały", "pisało")} na Discordzie.</b> '
                    f'Dla {plural(n, "niej", "nich", "nich")} znamy tylko wynik i czas, dlatego sekcje o pytaniach i przepisach '
                    f'liczą wyłącznie arkusze z BAZA.</span></p>')

    for key in m["page"]["sections"]:
        if key in NEEDS_RESULTS and not g["finished"]:
            if key == "scores":
                continue  # kafle wyników bez wyników nie mają sensu; stan pusty wyżej albo niżej
            flush()
            if not empty_done:
                parts.append(_empty(g))
                empty_done = True
            continue
        if key == "attendance":
            tiles.extend(_att_tiles(m, ids))
            continue
        if key == "scores":
            tiles.extend(_score_tiles(m, g, ids))
            continue
        flush()
        html = RENDER[key](m, g)
        if html:
            parts.append(html)
    flush()
    if "scores" in m["page"]["sections"] and not g["finished"] and not empty_done:
        parts.append(_empty(g))
    return f'<main class="panel panel-{aud}" data-aud="{aud}" id="panel-{aud}">{note}{"".join(parts)}</main>'


def _switch(m: Mapping[str, Any]) -> str:
    if not m["has_voluntary"]:
        return ""
    btns = []
    for i, aud in enumerate(m["audiences"]):
        g = m["groups"][aud]
        on = aud == m["default"]
        btns.append(f'<button type="button" role="tab" data-aud="{aud}" data-i="{i}" aria-selected="{"true" if on else "false"}"'
                    f'{" class=on" if on else ""}>{_e(AUDIENCE_LABELS[aud])}<em>{g["people"]}</em></button>')
    return (f'<div class="switch-wrap"><nav class="switch" role="tablist" aria-label="Grupa zdających">'
            f'<span class="thumb" aria-hidden="true"></span>{"".join(btns)}</nav></div>')


def _hero(m: Mapping[str, Any], crest: str) -> str:
    ex = m["exam"]
    sub = ["Egzamin krajowy" if ex["national"] else "Egzamin okręgowy"]
    if ex["province_label"] and not (ex["national"] and not ex["cut"]):
        sub.append(ex["province_label"])
    chips = []
    if ex.get("state") == "open":
        chips.append('<li class="chip live"><span class="ic dot" aria-hidden="true"><i></i></span><span>Egzamin trwa, wyniki cząstkowe</span></li>')
    elif ex.get("state") == "upcoming":
        chips.append(f'<li class="chip live"><span class="ic">{_icon("time")}</span><span>Egzamin jeszcze się nie zaczął</span></li>')
    when = date_range(ex["window_start"], ex["window_end"])
    if when:
        chips.append(f'<li class="chip"><span class="ic">{_icon("date")}</span><span>{_e(when)}</span></li>')
    if ex.get("question_count"):
        n = int(ex["question_count"])
        chips.append(f'<li class="chip"><span class="ic">{_icon("questions")}</span><span><b>{n}</b> {plural(n, "pytanie", "pytania", "pytań")}</span></li>')
    if ex.get("time_total_min"):
        n = int(ex["time_total_min"])
        chips.append(f'<li class="chip"><span class="ic">{_icon("time")}</span><span><b>{n}</b> {plural(n, "minuta", "minuty", "minut")}</span></li>')
    if ex.get("pass_percent") is not None:
        chips.append(f'<li class="chip"><span class="ic">{_icon("pass")}</span><span>próg <b>{_pct(ex["pass_percent"])}</b></span></li>')
    img = (f'<button type="button" class="crest-btn" aria-label="Herb"><img class="crest" src="{crest}" alt=""></button>'
           if crest else "")
    return (f'<header class="hero"><div class="hero-in"><div class="hrow">{img}<div class="htxt"><h1 class="ht">{_e(ex["name"])}</h1>'
            f'<p class="scope">{_e(" · ".join(sub))}</p></div></div>'
            f'<ul class="meta">{"".join(chips)}</ul></div></header>')


def _footer(m: Mapping[str, Any]) -> str:
    from app.exam_print_theme import brand_logo_uri

    logo = brand_logo_uri(160)
    img = f'<img src="{logo}" alt="BAZA" class="logo">' if logo else ""
    when = _stamp(m.get("generated_at"))
    return (f'<footer class="foot">{img}<p>Stan na {_e(when)}. Każda osoba liczy się raz, najlepszym zakończonym podejściem.'
            f'{" Frekwencja dotyczy zobowiązanych." if m["has_voluntary"] else ""}</p>'
            f'<p class="tiny">Strona wyników z aplikacji BAZA · bazapodreka.app</p></footer>')


# ---------------------------------------------------------------------------
# CSS i JS
# ---------------------------------------------------------------------------


CSS = Template(r"""
$fonts
:root{$light;--voice:'BazaVoice','Geist',system-ui,sans-serif;--title:$title;--text:'Geist',system-ui,-apple-system,'Segoe UI',Roboto,'DejaVu Sans',sans-serif;--ease:cubic-bezier(.2,.8,.2,1);--out:cubic-bezier(.16,1,.3,1)}
$dark
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%;scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--ink);font-family:var(--text);font-size:16px;line-height:1.5;-webkit-font-smoothing:antialiased}
@media screen{body{background:linear-gradient(180deg,var(--bg2) 0,var(--bg) 720px) no-repeat,var(--bg)}}
button{font:inherit;color:inherit;background:none;border:0;padding:0;cursor:pointer;-webkit-tap-highlight-color:transparent}
button:focus-visible,input:focus-visible,select:focus-visible,[tabindex]:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
h1,h2,h3{font-weight:400;margin:0}
.wrap{max-width:1080px;margin:0 auto;padding:0 16px 40px}
.i{width:16px;height:16px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round;flex:0 0 auto}
.i .f{fill:currentColor;stroke:none}
.gt{color:var(--accent)}
@media screen{
  .gt{background:linear-gradient(100deg,var(--g1) 0%,var(--g2) 100%);-webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent;color:transparent}
  .ht{background:linear-gradient(100deg,var(--ht1) 10%,var(--ht2) 100%);-webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent;color:transparent}
}

/* Nagłówek: barwy okręgu, herb, chipy z ikonami */
.hero{position:relative;background:radial-gradient(85% 75% at 100% 100%,var(--hglow1) 0%,transparent 70%),radial-gradient(90% 90% at 0% 0%,var(--hglow2) 0%,transparent 70%),linear-gradient(160deg,var(--hero1) 0%,var(--hero2) 100%);color:var(--hero-ink);border-radius:0 0 30px 30px;padding:30px 20px 58px;margin:0 -16px}
.hero-in{position:relative;max-width:1080px;margin:0 auto}
.hrow{display:flex;align-items:center;gap:14px}
.crest-btn{flex:0 0 auto;display:block;border-radius:18px}
.crest{display:block;width:62px;height:62px;object-fit:contain;filter:drop-shadow(0 4px 10px rgba(0,0,0,.3));transform-origin:50% 90%}
.t-elegant .crest{filter:drop-shadow(0 3px 8px rgba(80,55,20,.22))}
.htxt{min-width:0}
h1{font-family:var(--title);font-size:31px;line-height:1.22;letter-spacing:.005em;overflow-wrap:anywhere;color:var(--hero-ink)}
.scope{margin:6px 0 0;color:var(--hero-soft);font-size:15px;font-weight:500}
.meta{list-style:none;margin:20px 0 0;padding:0;display:flex;flex-wrap:wrap;gap:8px}
.chip{display:inline-flex;align-items:center;gap:8px;background:var(--chip-bg);border:1px solid var(--chip-line);color:var(--chip-ink);border-radius:999px;padding:4px 13px 4px 4px;font-size:14px;font-weight:500;line-height:1.3}
@media screen{.chip{-webkit-backdrop-filter:blur(10px) saturate(1.3);backdrop-filter:blur(10px) saturate(1.3)}}
.chip b{font-weight:700}
.chip .ic{width:28px;height:28px;border-radius:50%;display:inline-flex;align-items:center;justify-content:center;background:linear-gradient(135deg,var(--ic1),var(--ic2));color:var(--on-ic);flex:0 0 auto}
.chip.live .ic{background:var(--warn);color:#111}
.chip .ic.dot i{width:9px;height:9px;border-radius:50%;background:#111;display:block}
.js .chip.live .ic.dot i.ping{animation:ping 1.2s var(--out)}
@keyframes ping{0%{transform:scale(1)}40%{transform:scale(1.7);opacity:.5}100%{transform:scale(1);opacity:1}}
.js .hero .ht,.js .hero .scope,.js .hero .chip,.js .hero .crest{animation:rise .7s var(--out) both}
.js .hero .scope{animation-delay:.08s}
.js .hero .chip:nth-child(1){animation-delay:.14s}.js .hero .chip:nth-child(2){animation-delay:.2s}.js .hero .chip:nth-child(3){animation-delay:.25s}
.js .hero .chip:nth-child(4){animation-delay:.31s}.js .hero .chip:nth-child(5){animation-delay:.36s}
@keyframes rise{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}
.crest.nod{animation:nod 1s var(--out)!important}
@keyframes nod{0%{transform:none}30%{transform:rotate(-7deg) scale(1.04)}100%{transform:none}}

/* Przełącznik grup */
.switch-wrap{position:sticky;top:0;z-index:5;padding:10px 0 8px;margin:-26px -16px 0;padding-left:16px;padding-right:16px}
.switch{position:relative;display:flex;background:var(--card);border:1px solid var(--line);border-radius:18px;padding:4px;max-width:560px;margin:0 auto;box-shadow:0 10px 30px var(--glow)}
.switch button{position:relative;z-index:1;flex:1 1 0;min-width:0;padding:10px 6px;border-radius:14px;font-family:var(--voice);font-size:15px;line-height:1.3;color:var(--soft);transition:color .25s var(--ease)}
.switch button em{font-style:normal;font-family:var(--text);font-weight:700;font-size:12px;margin-left:6px;opacity:.85}
.switch button.on{color:var(--on-accent)}
.switch .thumb{position:absolute;z-index:0;top:4px;bottom:4px;left:4px;width:calc((100% - 8px)/3);border-radius:14px;background:linear-gradient(120deg,var(--accent),var(--accent2));transition:transform .42s var(--out)}
.switch[data-i="1"] .thumb{transform:translateX(100%)}
.switch[data-i="2"] .thumb{transform:translateX(200%)}
.switch:not([data-i]) .thumb{display:none}
.switch:not([data-i]) button.on{background:var(--accent)}
.grp-note{display:none;margin:18px 0 0;color:var(--soft);font-size:14px}
.no-js .grp-note{display:block}
.no-js .switch-wrap{display:none}
.hero+.panel{margin-top:-30px}

/* Panele grup: bez JS i w druku widać grupę z ustawień */
.panel{display:none;position:relative}
.aud-due .panel-due,.aud-all .panel-all,.aud-voluntary .panel-voluntary{display:block}
.js .panel.enter{animation:pin .45s var(--out) both}
@keyframes pin{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}

/* Sekcje */
.sec{background:var(--card);border:1px solid var(--line);border-radius:24px;padding:22px 18px;margin-top:14px;box-shadow:0 12px 34px -18px var(--glow)}
.sh{margin-bottom:16px}
h2{font-family:var(--voice);font-size:25px;line-height:1.3}
.sub{margin:4px 0 0;color:var(--soft);font-size:14.5px;line-height:1.45}
.none{color:var(--soft);margin:0}
.none.good{color:var(--pass);font-weight:500}
.js .rv{opacity:0;transform:translateY(16px)}
.js .rv.in{opacity:1;transform:none;transition:opacity .6s var(--out),transform .6s var(--out)}
.k{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:6px;vertical-align:0}
.k.m{box-shadow:inset 0 0 0 1.5px var(--soft)}
.k.w{background:var(--warn)}
.k.v{background:var(--accent2)}
.k.ok{background:var(--pass)}.k.lo{background:var(--fail)}.k.warning{background:var(--warn)}.k.suspicious{background:#C2412D}

/* Kafle liczb */
.band{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:14px}
.band.n1 .tile,.band .tile.wide{grid-column:1 / -1}
.band.n3 .tile:first-child{grid-column:1 / -1}
.tile{container-type:inline-size;position:relative;background:var(--card);border:1px solid var(--line);border-radius:22px;padding:14px 14px 13px;min-width:0;cursor:pointer;box-shadow:0 12px 30px -20px var(--glow);-webkit-tap-highlight-color:transparent;transition:transform .2s var(--ease)}
.tile:active{transform:scale(.97)}
.tg{display:block;width:56px;height:42px;margin-bottom:6px;fill:none;flex:0 0 auto}
.tin{display:flex;flex-direction:column;min-width:0}
.tb{min-width:0}
@container (min-width:186px){.tin{flex-direction:row;align-items:center;gap:13px}.tin .tg{margin-bottom:0;width:68px;height:51px}.tin .tb{flex:1 1 auto}.tin .tv .num{font-size:min(32px,11.5cqi)}.tin .tv{min-height:0}}
.tg .ndl{stroke:var(--ink);stroke-width:2.2;stroke-linecap:round}
.tg .hub{fill:var(--ink)}
.tg .chk{stroke:var(--pass);stroke-width:3.4;stroke-linecap:round;stroke-linejoin:round;fill:none}
.tg .tick2{stroke:var(--soft);stroke-width:1.3;stroke-linecap:round;opacity:.75;fill:none}
.tg .btnk{fill:var(--soft)}
.tg .sd:not(.on){fill:var(--track)}
.js .band:not(.in) .sd.on{opacity:.12}
.js .band.in .sd.on{transition:opacity .45s var(--out);transition-delay:calc(var(--k) * 22ms + .15s)}
.dc{width:16px;height:16px;flex:0 0 auto}
.dtag{display:inline-flex;align-items:center;gap:4px;font-weight:600;cursor:help}
.dnote{display:flex;align-items:flex-start;gap:10px;margin:12px 0 0;padding:11px 14px;border-radius:16px;background:var(--card);border:1px solid var(--line);color:var(--soft);font-size:13.5px;line-height:1.45}
.dnote .dc{width:20px;height:20px;margin-top:1px}
.dnote b{color:var(--ink);font-weight:600}
.rtxt small{display:flex;flex-wrap:wrap;align-items:center;gap:4px 8px;margin-top:2px}
.rpool{padding:1px 9px;border-radius:999px;background:var(--track);font-size:12px;cursor:help}
[data-tip]{cursor:help}
.sw.multi .tk b{font-size:11px;letter-spacing:-.02em}
@media (max-width:699px){.sw.multi .tk b{font-size:9px;letter-spacing:-.04em}}
.tg .trk{stroke:var(--track);stroke-width:5;fill:none}
.tg .arc{stroke-width:5;stroke-linecap:round;fill:none}
.tg.pass .arc{stroke:var(--pass)}
.tg .tick{stroke:var(--card);stroke-width:1.6}
.tg .thr{stroke:var(--ink);stroke-width:1.8;stroke-linecap:round}
.tg stop.s-g1{stop-color:var(--g1)}.tg stop.s-g2{stop-color:var(--g2)}
.js .band:not(.in) .arc{stroke-dashoffset:var(--circ)}
.js .band.in .arc{transition:stroke-dashoffset 1.2s var(--out) .15s}
.js .band.in .tile:nth-child(2) .arc{transition-delay:.27s}.js .band.in .tile:nth-child(3) .arc{transition-delay:.36s}.js .band.in .tile:nth-child(4) .arc{transition-delay:.44s}
.tv{position:relative;font-family:var(--voice);line-height:1.2;min-height:40px}
.tv .v1,.tv .v2{display:flex;align-items:baseline;gap:5px;transition:opacity .3s var(--ease),transform .3s var(--out)}
.tv .v2{position:absolute;left:0;top:0;opacity:0;transform:translateY(8px)}
.tile.alt .v1{opacity:0;transform:translateY(-8px)}
.tile.alt .v2{opacity:1;transform:none}
.tv .v1,.tv .v2{flex-wrap:nowrap;white-space:nowrap}
.tv .num{font-size:34px;font-size:min(34px,20cqi);font-weight:400;line-height:1.18;white-space:nowrap}
.tv .of{font-size:17px;font-size:min(17px,10cqi);color:var(--soft);white-space:nowrap}
.tl{margin:1px 0 0;font-size:14px;font-weight:500;line-height:1.3;color:var(--ink)}
.tf{margin:6px 0 0;font-size:12.5px;color:var(--soft);line-height:1.35;display:flex;flex-wrap:wrap;gap:2px 10px}
.t-att .tf span{white-space:nowrap}
.js .tile.pop{animation:tpop .5s var(--out)}
@keyframes tpop{0%{transform:scale(1)}35%{transform:scale(1.035)}100%{transform:scale(1)}}

/* Rozkład: każda kropka to osoba */
.sw{position:relative;padding-top:26px}
.sw-plot{position:relative;display:flex;align-items:flex-end;gap:4px;min-height:150px;border-bottom:1.5px solid var(--line)}
.sw-bin{flex:1 1 0;min-width:0;display:flex;flex-direction:column;justify-content:flex-end;align-items:stretch;padding-bottom:4px;border-radius:10px 10px 0 0;transition:opacity .3s var(--ease)}
.sw-bin.dim{opacity:.28}
.sw-n{display:block;text-align:center;font:700 13px var(--text);color:var(--ink);min-height:18px;margin-bottom:3px}
button.sw-n{text-decoration:underline;text-decoration-color:var(--line);text-underline-offset:3px;width:100%}
.sw-r{display:flex;justify-content:center;gap:2px;margin-top:2px}
.tk{position:relative;display:flex;align-items:center;justify-content:center;width:calc((100% - (var(--c) - 1) * 2px) / var(--c));max-width:30px;aspect-ratio:1/1;border-radius:50%;background:var(--fail);color:#fff;overflow:hidden;font:700 10.5px/1 var(--text);flex:0 0 auto;transform-origin:50% 100%}
.tk.ok{background:var(--pass)}
.tk.lo{opacity:.72}
.tk b{font-weight:800;letter-spacing:0;color:var(--card);font-size:12.5px}
.tk img{position:absolute;inset:0;width:100%;height:100%;object-fit:cover}
.tk.ok img{box-shadow:inset 0 0 0 2px var(--pass)}
.tk.on{outline:2.5px solid var(--ink);outline-offset:1.5px;z-index:2}
.js .hist:not(.in) .tk{opacity:0;transform:translateY(14px) scale(.4)}
.js .hist.in .tk{transition:opacity .5s var(--out),transform .6s var(--out);transition-delay:calc(var(--d) * 28ms + .1s)}
.js .hist.in .tk.lo{opacity:.72}
.tk.blink{animation:blink .9s var(--out)}
@keyframes blink{0%{transform:none}35%{transform:scale(1.28)}100%{transform:none}}
.sw-thr{position:absolute;top:0;bottom:0;width:0;border-left:2px dashed var(--ink);opacity:.75;pointer-events:none;z-index:1}
.sw-thr span{position:absolute;top:0;left:6px;white-space:nowrap;font:700 12px var(--text);color:var(--ink);background:var(--card);padding:0 4px;border-radius:6px}
.sw-ax{position:relative;height:20px;margin-top:4px}
.sw-ax span{position:absolute;transform:translateX(-50%);font:500 12px var(--text);color:var(--soft)}
.sw-ax span:first-child{transform:none}.sw-ax span:last-child{transform:translateX(-100%)}
.sw-leg{display:flex;gap:16px;margin-top:10px;font-size:13px;color:var(--soft)}
.hist-cap{margin:6px 0 0;color:var(--soft);font-size:13.5px;min-height:1.5em}
.tip{position:fixed;z-index:20;left:0;top:0;max-width:240px;display:flex;align-items:center;gap:10px;background:var(--ink);color:var(--card);border-radius:16px;padding:9px 13px 9px 9px;box-shadow:0 14px 34px rgba(0,0,0,.28);pointer-events:none;opacity:0;transform:translateY(6px) scale(.96);transition:opacity .18s var(--ease),transform .22s var(--out)}
.tip.on{opacity:1;transform:none}
.tip .av{flex:0 0 36px;width:36px;height:36px}
.tip b{display:block;font-size:14px;line-height:1.3}
.tip small{display:block;font-size:12.5px;opacity:.82;line-height:1.35}
.tip .st{font-weight:700;opacity:1}
.tip .nt{font-size:13px;line-height:1.4;padding-left:4px}
.tip .st.ok{color:#7EE2AE}.tip .st.lo{color:#F3C4A8}

/* Przepisy */
.seg{display:inline-flex;flex-wrap:wrap;gap:6px;margin:0 0 12px}
.seg button{padding:7px 12px;border-radius:999px;background:var(--track);font-size:13.5px;font-weight:500;color:var(--ink);transition:background .2s var(--ease)}
.seg button.on{background:linear-gradient(120deg,var(--accent),var(--accent2));color:var(--on-accent)}
.seg button em{font-style:normal;font-weight:700;opacity:.8;margin-left:3px}
.no-js .seg.rsort{display:none}
.rlist{list-style:none;margin:0;padding:0}
.rrow{border-top:1px solid var(--line)}
.rbtn{display:grid;grid-template-columns:40px 1fr auto;grid-template-areas:"n t p" "n b b";column-gap:12px;row-gap:8px;width:100%;text-align:left;padding:14px 0}
.rno{grid-area:n;align-self:start;width:40px;height:40px;border-radius:13px;background:var(--track);color:var(--accent);display:flex;align-items:center;justify-content:center;font-family:var(--voice);font-size:18px;line-height:1.3}
.rtxt{grid-area:t;min-width:0}
.rtxt b{display:block;font-weight:500;font-size:15.5px;line-height:1.35}
.rtxt small{color:var(--soft);font-size:13px}
.rpct{grid-area:p;font-family:var(--voice);font-size:22px;line-height:1.3}
.rbar{grid-area:b;height:8px;border-radius:999px;background:var(--track);overflow:hidden}
.rbar i{display:block;height:100%;border-radius:999px;background:linear-gradient(90deg,var(--accent),var(--accent2));transform-origin:0 50%}
.rrow.ok .rbar i{background:var(--pass)}
.rrow.lo .rbar i{background:var(--fail)}
.js .rules:not(.in) .rbar i{transform:scaleX(0)}
.js .rules.in .rbar i{transition:transform .9s var(--out);transition-delay:calc(var(--i) * 40ms + .1s)}
.rmore{display:none;margin:-4px 0 14px 52px;color:var(--soft);font-size:14px}
.rrow.open .rmore{display:block}

/* Najtrudniejsze pytania: slajdy */
.qs-wrap{position:relative}
.qs{list-style:none;margin:0 -18px;padding:2px 18px 6px;display:flex;gap:12px;overflow-x:auto;scroll-snap-type:x mandatory;scroll-padding:0 18px;-webkit-overflow-scrolling:touch;scrollbar-width:none;outline:none}
.qs::-webkit-scrollbar{display:none}
.hq{flex:0 0 88%;scroll-snap-align:start;scroll-snap-stop:always;display:flex;flex-direction:column;gap:10px;padding:14px 12px;border-radius:20px;background:var(--bg);border:1px solid var(--line);min-width:0}
.hq-top{display:flex;align-items:center;gap:14px}
.hq-rate{flex:0 0 auto;text-align:center;min-width:64px}
.hq-rate b{display:block;font-family:var(--voice);font-weight:400;font-size:34px;line-height:1.15}
.hq-rate small{color:var(--soft);font-size:12px;font-weight:500}
.hq-meta{min-width:0}
.hq-meta p{margin:0;font-size:13px;color:var(--soft);line-height:1.4}
.hq-meta .had{color:var(--ink);font-weight:500;display:flex;flex-wrap:wrap;gap:4px 8px;align-items:center}
.tag{background:var(--track);color:var(--accent);border-radius:999px;padding:1px 8px;font-weight:700;font-size:12px}
.hq-text{margin:0;font-size:15.5px;line-height:1.5}
.hq-hint{margin:2px 0 0;font-size:13px;color:var(--soft)}
.opts{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:8px}
.opt{position:relative;border-radius:14px;background:var(--card);border:1.5px solid var(--line);overflow:hidden;transition:border-color .25s var(--ease)}
.ob{position:relative;z-index:1;display:flex;align-items:flex-start;gap:9px;width:100%;text-align:left;padding:10px 10px;font-size:14.5px;line-height:1.4}
.lt{flex:0 0 26px;height:26px;border-radius:9px;background:var(--track);color:var(--ink);display:flex;align-items:center;justify-content:center;font:700 13px var(--text);transition:background .2s var(--ease),color .2s var(--ease)}
.ot{flex:1 1 auto;min-width:0;padding-top:2px}
.om{flex:0 0 22px;height:22px;position:relative;margin-top:2px}
.js .hq:not(.done) .om,.js .hq:not(.done) .shp{display:none}
.om svg{position:absolute;inset:0;width:22px;height:22px;fill:none;stroke-width:2.6;stroke-linecap:round;stroke-linejoin:round;opacity:0;transform:scale(.5)}
.mk-ok{stroke:var(--pass)}.mk-no{stroke:#C2412D}
.shr{position:absolute;left:0;top:0;bottom:0;width:100%;z-index:0;pointer-events:none}
.shr i{display:block;height:100%;background:var(--track);transform-origin:0 50%}
.opt.c .shr i{background:color-mix(in srgb,var(--pass) 18%,var(--card))}
.shp{flex:0 0 auto;font:700 12.5px/22px var(--text);font-style:normal;color:var(--soft);margin-top:2px}
.opt.c .shp{color:var(--pass)}
.opt.sel{border-color:var(--accent)}
.opt.sel .lt{background:linear-gradient(135deg,var(--accent),var(--accent2));color:var(--on-accent)}
.hq-act{display:flex;flex-wrap:wrap;gap:8px;margin-top:2px}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:7px;border-radius:999px;padding:10px 16px;font-weight:700;font-size:14.5px;line-height:1.2;white-space:nowrap;transition:opacity .2s var(--ease),transform .15s var(--ease)}
.btn:active{transform:scale(.97)}
.btn.pri{background:linear-gradient(120deg,var(--accent),var(--accent2));color:var(--on-accent)}
.btn.pri[disabled]{opacity:.38;cursor:default}
.btn.ghost{background:var(--track);color:var(--ink)}
.btn.nxt{align-self:flex-start;background:var(--ink);color:var(--card)}
.btn.nxt .i{transition:transform .3s var(--out)}
.btn.nxt[hidden]{display:none}
.hq-res{margin:0;font-weight:500;font-size:14.5px;min-height:0}
.hq-res:empty{display:none}
.hq-res.ok{color:var(--pass)}.hq-res.bad{color:#C2412D}
/* Bez JS i w druku (po zakończeniu egzaminu): od razu klucz i rozkład */
.no-js .hq-act,.no-js .hq-hint,.no-js .jsonly,.js .nojs,.no-js .hist-cap{display:none}
.no-js .opt.c,.hq.done .opt.c{border-color:var(--pass)}
.no-js .opt.c .om .mk-ok,.hq.done .opt.c .om .mk-ok{opacity:1;transform:none}
.hq.done .opt.miss .om .mk-no{opacity:1;transform:none}
.hq.done .opt.miss{border-color:#C2412D}
.hq.done .opt.skip{border-style:dashed}
.js .hq:not(.done) .shr i{transform:scaleX(0)}
.js .hq:not(.done) .shp{opacity:0}
.hq.done .shr i{transition:transform .8s var(--out);transition-delay:calc(var(--i) * 70ms + .1s)}
.hq.done .shp{transition:opacity .4s var(--ease);transition-delay:calc(var(--i) * 70ms + .4s)}
.hq.done .om svg{transition:opacity .3s var(--ease),transform .45s var(--out);transition-delay:calc(var(--i) * 70ms)}
.hq.done .ob{cursor:default}
.hq.done .hq-act{display:none}
.qs-nav{display:none;position:absolute;top:50%;width:44px;height:44px;margin-top:-22px;border-radius:50%;background:var(--card);border:1px solid var(--line);color:var(--ink);align-items:center;justify-content:center;box-shadow:0 8px 22px var(--glow);z-index:2;transition:opacity .2s var(--ease)}
.qs-nav .i{width:20px;height:20px}
.qs-nav[disabled]{opacity:0;pointer-events:none}
.qs-nav.prev{left:-12px}.qs-nav.next{right:-12px}
.qs-dots{display:flex;justify-content:center;gap:7px;margin-top:12px}
.qd{width:8px;height:8px;border-radius:999px;background:var(--line);transition:transform .3s var(--out),background .3s var(--ease)}
.qd.on{background:var(--accent);transform:scale(1.35)}
.qd.ok{background:var(--pass)}.qd.bad{background:#C2412D}
.qd.on.ok,.qd.on.bad{outline:2px solid var(--accent);outline-offset:2px}
.no-js .qs-dots,.no-js .qs-nav{display:none!important}
.no-js .qs{display:block;overflow:visible;margin:0;padding:0}
.no-js .hq{margin-top:10px}
.qs-score{margin:12px 0 0;text-align:center;font-weight:700;font-size:15px}
.qs-score[hidden]{display:none}
.lock{display:flex;gap:10px;align-items:flex-start;margin:14px 0 0;padding:12px 14px;border-radius:16px;background:var(--track);font-size:14px;line-height:1.45}
.lock .i{width:20px;height:20px;color:var(--accent);margin-top:1px}

/* Podium */
.podium{display:flex;align-items:flex-end;justify-content:center;gap:8px;margin:4px 0 22px}
.step{flex:1 1 0;max-width:220px;display:flex;flex-direction:column;align-items:stretch;min-width:0}
.step .who{display:flex;flex-direction:column;align-items:center;gap:4px;margin-bottom:8px;min-height:40px;text-align:center}
.pname{display:flex;flex-direction:column;align-items:center;gap:5px;max-width:100%}
.pname span{font-weight:500;font-size:14px;line-height:1.3;overflow-wrap:anywhere}
.ppct{font-family:var(--voice);font-weight:400;font-size:21px;line-height:1.3}
.heads{display:flex;flex-wrap:wrap;justify-content:center;gap:8px 6px;width:100%}
.avw{position:relative;display:block}
.fz{position:absolute;right:-3px;bottom:-3px;width:20px;height:20px;border-radius:50%;background:linear-gradient(135deg,#ffd75e,#f0a32a);color:#3a2500;display:flex;align-items:center;justify-content:center;box-shadow:0 0 0 2px var(--card)}
.fz .bolt{width:9px;height:11px}
.bolt{width:9px;height:11px;flex:0 0 auto}
.tf .fast{background:none;padding:0;font-size:inherit;display:flex;flex-direction:column;align-items:flex-start;gap:1px;flex:1 0 100%;margin-top:2px}
.tf .fast i{display:inline-flex;align-items:center;gap:4px;font-style:normal;font-weight:600;font-size:11.5px;opacity:.85}
.tf .fast b{font-family:var(--voice);font-weight:400;font-size:15px;line-height:1.25;white-space:nowrap}
.fast{display:inline-flex;align-items:center;gap:4px;border-radius:999px;padding:1px 8px 1px 6px;font-weight:700;font-size:12px;white-space:nowrap;color:#e9b23a;background:color-mix(in srgb,#f0a32a 15%,transparent)}
.step.many .pname{flex:0 1 72px;min-width:0}
.step.many .av.lg,.step.many.s1 .av.lg{width:44px;height:44px;flex-basis:44px;font-size:14px}
.step.many .pname>span:last-child{font-size:11.5px;line-height:1.25;overflow-wrap:normal}
.step.faces .pname{flex:0 0 auto}
.step.faces .pname>span:last-child{display:none}
.pmore{width:44px;height:44px;border-radius:50%;background:var(--track);color:var(--ink);font-weight:700;font-size:14px;cursor:pointer}
@media (max-width:560px){.step.many .pname{flex-basis:46px}.step.many .av.lg,.step.many.s1 .av.lg,.pmore{width:36px;height:36px;flex-basis:36px;font-size:12px}.step.many .pname>span:last-child{display:none}}
.block{border-radius:16px 16px 6px 6px;background:linear-gradient(180deg,var(--accent) 0%,var(--accent2) 140%);color:var(--on-accent);display:flex;justify-content:center;padding-top:10px;transform-origin:50% 100%}
.block span{font-family:var(--voice);font-size:30px;line-height:1.26}
.s1 .block{height:118px}.s2 .block{height:88px;opacity:.88}.s3 .block{height:66px;opacity:.76}
.step.empty .block{background:var(--track);color:var(--soft);opacity:1}
.js .rank:not(.in) .block{transform:scaleY(0)}
.js .rank:not(.in) .step .who{opacity:0;transform:translateY(8px)}
.js .rank.in .block{transition:transform .7s var(--out)}
.js .rank.in .s2 .block{transition-delay:.12s}.js .rank.in .s3 .block{transition-delay:.22s}
.js .rank.in .step .who{transition:opacity .5s var(--out) .45s,transform .5s var(--out) .45s}
.js .rank.in .s1 .who{transition-delay:.6s}

/* Awatary: zdjęcie albo inicjały w kółku, obwódka = zaliczenie */
.av{position:relative;flex:0 0 40px;width:40px;height:40px;border-radius:50%;background:linear-gradient(135deg,var(--track),var(--bg2));color:var(--accent);display:flex;align-items:center;justify-content:center;font-size:13px;font-weight:700;overflow:hidden;box-shadow:0 0 0 2px var(--card),0 0 0 3.5px var(--line)}
.av.ok{box-shadow:0 0 0 2px var(--card),0 0 0 3.5px var(--pass)}
.av img{position:absolute;inset:0;width:100%;height:100%;object-fit:cover}
.av.lg{width:58px;height:58px;flex-basis:58px;font-size:18px}
.s1 .av.lg{width:70px;height:70px;flex-basis:70px;font-size:21px}
.av.sm{width:28px;height:28px;flex-basis:28px;font-size:10.5px;box-shadow:none}

/* Lista */
.tools{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:6px}
.no-js .tools{display:none}
.search{flex:1 1 180px;min-width:0;display:flex;align-items:center;gap:8px;background:var(--bg);border:1px solid var(--line);border-radius:14px;padding:0 12px}
.search svg{width:18px;height:18px;fill:none;stroke:var(--soft);stroke-width:2;stroke-linecap:round}
.search input{flex:1;min-width:0;border:0;background:transparent;color:var(--ink);font:inherit;padding:11px 0;outline:none}
.sort{background:var(--bg);color:var(--ink);border:1px solid var(--line);border-radius:14px;padding:10px 12px;font:inherit}
.tools .seg{margin:0}
.bucket-chip{display:flex;align-items:center;gap:10px;margin:0;width:100%;font-size:14px;color:var(--ink);background:var(--track);border-radius:12px;padding:8px 12px}
.bucket-chip[hidden]{display:none}
.bucket-chip button{margin-left:auto;color:var(--accent);font-weight:700}
.list{list-style:none;margin:0;padding:0}
.row{display:flex;align-items:center;gap:12px;padding:11px 2px;border-top:1px solid var(--line)}
.row[hidden]{display:none}
.row.flash{animation:flash 1.6s var(--out)}
@keyframes flash{0%,40%{transform:scale(1.02)}100%{transform:none}}
.place{flex:0 0 30px;text-align:center;font-family:var(--voice);font-size:19px;line-height:1.3;color:var(--soft)}
.row.pass .place{color:var(--ink)}
.row.p1 .place,.row.p2 .place,.row.p3 .place{flex-basis:30px;height:30px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:16px}
.row.p1 .place{color:#e9b23a;background:color-mix(in srgb,#e9b23a 16%,transparent);box-shadow:inset 0 0 0 1px color-mix(in srgb,#e9b23a 45%,transparent)}
.row.p2 .place{color:#aeb7c4;background:color-mix(in srgb,#aeb7c4 15%,transparent);box-shadow:inset 0 0 0 1px color-mix(in srgb,#aeb7c4 42%,transparent)}
.row.p3 .place{color:#cd8a56;background:color-mix(in srgb,#cd8a56 16%,transparent);box-shadow:inset 0 0 0 1px color-mix(in srgb,#cd8a56 45%,transparent)}
.res small{font-size:11.5px;color:var(--soft);white-space:nowrap;margin-top:-4px}
.who{min-width:0;flex:1 1 auto}
.row .who b{display:block;font-weight:500;font-size:15.5px;line-height:1.35;overflow-wrap:anywhere}
.row .who small{display:flex;flex-wrap:wrap;gap:6px;color:var(--soft);font-size:12.5px;margin-top:2px}
.res{display:flex;flex-direction:column;align-items:flex-end;gap:5px;flex:0 0 70px}
.res b{font-family:var(--voice);font-weight:400;font-size:19px;line-height:1.3}
.mbar{width:62px;height:5px;border-radius:999px;background:var(--track);overflow:hidden}
.mbar i{display:block;height:100%;background:linear-gradient(90deg,var(--accent),var(--accent2));border-radius:999px}
.row.fail .mbar i{background:var(--fail)}
.pill{flex:0 0 auto;border-radius:999px;padding:4px 10px;font-size:12.5px;font-weight:700}
.pill.ok{background:var(--track);color:var(--pass)}
.pill.no{background:var(--track);color:var(--fail)}
.mk{flex:0 0 22px;width:22px;height:22px;fill:none;stroke:var(--pass);stroke-width:2.4;stroke-linecap:round;stroke-linejoin:round}
.mk.no{stroke:var(--fail)}

/* Nie przystąpili */
.chips{list-style:none;margin:0;padding:0;display:flex;flex-wrap:wrap;gap:8px}
.chips li{display:flex;align-items:center;gap:8px;background:var(--bg);border:1px solid var(--line);border-radius:999px;padding:4px 12px 4px 4px;font-size:14px}
.chips li small{display:block;color:var(--soft);font-size:12px}
.js .chips.long:not(.open) li:nth-child(n+13){display:none}
.miss-more{display:none;margin-top:12px;color:var(--accent);font-weight:700}
.js .miss-more{display:inline-block}
.js .chips.open + .miss-more{display:none}

/* Rzetelność */
.facts{list-style:none;margin:14px 0 0;padding:0;display:flex;flex-wrap:wrap;gap:8px 18px;font-size:14.5px;color:var(--soft)}
.facts b{color:var(--ink);font-weight:700;margin-right:3px}
.stack{display:flex;height:14px;border-radius:999px;overflow:hidden;background:var(--track)}
.stack i{display:block;height:100%}
.stack .ok{background:var(--pass)}.stack .warning{background:var(--warn)}.stack .suspicious{background:#C2412D}
.itab{width:100%;border-collapse:collapse;margin-top:16px;font-size:14.5px}
.itab th{text-align:left;color:var(--soft);font-weight:500;font-size:13px;padding:6px 4px;border-bottom:1px solid var(--line)}
.itab td{padding:9px 4px;border-bottom:1px solid var(--line)}
.itab td+td,.itab th+th{text-align:right;width:80px}

/* Pusto */
.empty{text-align:center;padding:28px 18px}
.empty .art{display:inline-block;border-radius:20px}
.empty h3{font-family:var(--voice);font-size:23px;line-height:1.3;margin-top:6px}
.empty p{color:var(--soft);margin:6px auto 0;max-width:420px}
.empty-art{display:block;width:150px;height:122px}
.empty-art .sheet{fill:var(--bg);stroke:var(--line);stroke-width:2}
.empty-art .lines rect{fill:var(--track)}
.empty-art .pencil{fill:var(--accent);transform-box:view-box;transform-origin:110px 100px}
.empty-art.write .pencil{animation:write 2.2s var(--out)}
@keyframes write{0%{transform:none}35%{transform:translate(-14px,-6px) rotate(-6deg)}70%{transform:translate(-30px,4px)}100%{transform:none}}

/* Stopka */
.foot{margin:34px auto 10px;text-align:center;color:var(--soft);font-size:13.5px;max-width:560px}
.foot .logo{width:54px;height:54px;object-fit:contain;opacity:.9}
.foot p{margin:6px 0 0}
.foot .tiny{font-size:12px;opacity:.85}

@media (max-width:380px){.switch button{font-size:13.5px;padding:10px 2px}.switch button em{margin-left:3px;font-size:11px}.tv .num{font-size:30px}.hero{padding-left:16px;padding-right:16px}h1{font-size:27px}}
/* Szerzej */
@media (min-width:900px){
  .wrap{padding:0 28px 60px}
  .hero{margin:0 -28px;padding:52px 44px 76px;border-radius:0 0 44px 44px}
  .hrow{flex-direction:row-reverse;justify-content:space-between;align-items:center;gap:32px}
  .crest{width:132px;height:132px}
  h1{font-size:54px;line-height:1.14}
  .scope{font-size:18px;margin-top:10px}
  .meta{margin-top:26px;gap:10px}
  .chip{font-size:15px;padding:5px 16px 5px 5px}
  .chip .ic{width:30px;height:30px}
  .switch-wrap{margin:-30px -28px 0;padding-left:28px;padding-right:28px}
  .band{grid-template-columns:repeat(4,1fr);gap:14px}
  .band.n3 .tile:first-child{grid-column:auto}
  .band.n3{grid-template-columns:repeat(3,1fr)}
  .band.n1{grid-template-columns:1fr}
  .tile{padding:16px 18px 15px}
  .tk{max-width:38px}
  .tk b{font-size:14.5px}
  .sw.multi .tk b{font-size:14px}
  .tv .num{font-size:38px;font-size:min(38px,19cqi)}
  .sec{padding:28px 32px;margin-top:18px}
  .hist .sw,.hist .sw-leg,.hist .hist-cap{max-width:820px;margin-left:auto;margin-right:auto}
  .sw-plot{min-height:200px;gap:8px}
  .rlist{display:grid;grid-template-columns:1fr 1fr;column-gap:36px}
  .rank .list,.rank .tools,.podium{max-width:760px;margin-left:auto;margin-right:auto}
  .qs{margin:0;padding:2px 2px 6px;scroll-padding:0;gap:16px}
  .hq{flex-basis:calc(50% - 8px);padding:22px}
  .qs-nav{display:flex}
  .qs-nav.prev{left:-22px}.qs-nav.next{right:-22px}
  .hq-text{font-size:16.5px}
  .grp-note{grid-column:1 / -1}
}
@media (hover:hover){.tk:hover{outline:2.5px solid var(--ink);outline-offset:1.5px;z-index:2}.opt:not(.done) .ob:hover .lt{background:var(--line)}}

@media (prefers-reduced-motion:reduce){
  *,*::before,*::after{animation:none!important;transition:none!important;scroll-behavior:auto!important}
  .js .rv,.js .rv.in{opacity:1!important;transform:none!important}
  .js .rules .rbar i,.js .rank .block{transform:none!important}
  .js .rank .step .who,.js .hist .tk{opacity:1!important;transform:none!important}
  .js .hist .tk.lo{opacity:.72!important}
  .js .band .arc{stroke-dashoffset:var(--off)!important}
}

@page{size:A4;margin:14mm 12mm 16mm}
@media print{
  body{font-size:11.5pt;background:var(--bg)}
  .wrap{max-width:none;padding:0}
  .hero{margin:0;border-radius:18px;padding:24px 24px 26px}
  .crest{width:70px;height:70px}
  .hero+.panel,.hero+.switch-wrap+.panel{margin-top:0}
  .jsonly{display:none!important}.nojs{display:inline!important}
  .switch-wrap,.tools,.seg,.miss-more,.hist-cap,.hq-act,.hq-hint,.qs-nav,.qs-dots,.qs-score,.btn{display:none!important}
  .grp-note{display:block}
  .js .rv,.rv{opacity:1!important;transform:none!important}
  .rbar i,.block,.step .who,.tk,.shr i{transform:none!important;opacity:1!important}
  .tk.lo{opacity:.72!important}
  .arc{stroke-dashoffset:var(--off)!important}
  .tk{width:var(--pc);height:var(--pc);max-width:none}
  .band{display:block}
  .tile{display:inline-block;vertical-align:top;width:23.5%;margin:0 1% 0 0;padding:12px}
  .band.n1 .tile{width:100%}
  .chips li{display:inline-flex!important}
  .qs{display:block!important;overflow:visible!important;margin:0!important;padding:0!important}
  .hq{margin-top:10px;break-inside:avoid;page-break-inside:avoid}
  .opt.c{border-color:var(--pass)}
  .opt.c .om .mk-ok{opacity:1!important;transform:none!important}
  .shp{opacity:1!important}
  .sec{break-inside:avoid;page-break-inside:avoid;border-radius:16px;box-shadow:none}
  .rank,.miss,.rules,.hard{break-inside:auto;page-break-inside:auto}
  .row,.rrow{break-inside:avoid;page-break-inside:avoid}
  .rmore{display:block}
  .list .row[hidden]{display:flex!important}
}
""")

JS = r"""
(function(){
  var d=document,root=d.documentElement,body=d.body;
  root.classList.remove('no-js');root.classList.add('js');
  var still=window.matchMedia&&matchMedia('(prefers-reduced-motion: reduce)').matches;
  function $(s,el){return (el||d).querySelector(s)}
  function $$(s,el){return Array.prototype.slice.call((el||d).querySelectorAll(s))}
  function word(n,a,b,c){n=Math.abs(n);return n===1?a:(n%10>=2&&n%10<=4&&(n%100<12||n%100>14))?b:c}
  function replay(el,cls){if(still||!el)return;el.classList.remove(cls);void el.offsetWidth;el.classList.add(cls)}

  /* dymek kropek rozkładu (jeden na stronę) */
  var tip=d.createElement('div');tip.className='tip';tip.setAttribute('role','tooltip');body.appendChild(tip);var cur=null;

  /* odsłanianie */
  var io=('IntersectionObserver' in window)?new IntersectionObserver(function(es){es.forEach(function(e){if(e.isIntersecting){show(e.target);io.unobserve(e.target)}})},{rootMargin:'0px 0px -8% 0px'}):null;
  function show(el){el.classList.add('in');$$('[data-count]',el).forEach(count)}
  function watch(scope){$$('.rv',scope).forEach(function(el){if(el.classList.contains('in'))return;if(io&&!still)io.observe(el);else show(el)})}

  /* liczenie w górę - kończy dokładnie na napisie z serwera */
  function count(el){
    if(still||el._done)return;el._done=1;var end=parseFloat(el.getAttribute('data-count'))||0,txt=el.textContent,pct=/%$/.test(txt),t0=null;
    if(end<2)return;
    function step(t){if(!t0)t0=t;var k=Math.min(1,(t-t0)/950),e=1-Math.pow(1-k,3);el.textContent=Math.round(end*e)+(pct?'%':'');if(k<1)requestAnimationFrame(step);else el.textContent=txt}
    requestAnimationFrame(step);
  }

  /* grupy */
  var sw=$('.switch');
  function setAud(aud,push){
    var btn=sw&&$('button[data-aud="'+aud+'"]',sw);if(!btn)return;
    body.className=body.className.replace(/\baud-\w+/,'aud-'+aud);
    $$('button',sw).forEach(function(b){var on=b===btn;b.classList.toggle('on',on);b.setAttribute('aria-selected',on?'true':'false')});
    sw.setAttribute('data-i',btn.getAttribute('data-i'));
    var p=$('#panel-'+aud);if(p&&!still){p.classList.remove('enter');void p.offsetWidth;p.classList.add('enter')}
    hideTip();watch(p);if(p)p.dispatchEvent(new CustomEvent('shown'));
    if(push&&history.replaceState)history.replaceState(null,'','#'+aud);
  }
  if(sw){
    $$('button',sw).forEach(function(b){b.addEventListener('click',function(){setAud(b.getAttribute('data-aud'),1)})});
    var h=(location.hash||'').slice(1);
    setAud(/^(due|all|voluntary)$/.test(h)?h:$('button.on',sw).getAttribute('data-aud'),0);
  }
  watch(d);

  /* herb: dotknięcie = skinienie */
  var crest=$('.crest');
  $$('.crest-btn').forEach(function(b){b.addEventListener('click',function(){replay(crest,'nod')})});

  /* kafle: dotknięcie przełącza liczbę („3 z 4” <-> „75%”) */
  $$('.tile').forEach(function(t){
    function flip(){if(t.hasAttribute('data-alt'))t.classList.toggle('alt');replay(t,'pop')}
    t.addEventListener('click',flip);t.addEventListener('keydown',function(e){if(e.key==='Enter'||e.key===' '){e.preventDefault();flip()}});
  });

  /* przepisy */
  $$('.rules').forEach(function(sec){
    var list=$('.rlist',sec);if(!list)return;
    $$('.rbtn',sec).forEach(function(b){b.addEventListener('click',function(){var li=b.parentNode,o=!li.classList.contains('open');li.classList.toggle('open',o);b.setAttribute('aria-expanded',o?'true':'false')})});
    $$('.rsort button',sec).forEach(function(b){b.addEventListener('click',function(){
      $$('.rsort button',sec).forEach(function(x){x.classList.toggle('on',x===b)});
      var k=b.getAttribute('data-k'),rows=$$('.rrow',list);
      rows.sort(function(x,y){
        if(k==='rule')return x.dataset.rule-y.dataset.rule;
        if(k==='q')return (y.dataset.q-x.dataset.q)||(x.dataset.rule-y.dataset.rule);
        var a=parseFloat(x.dataset.rate),c=parseFloat(y.dataset.rate);if(a<0)a=2;if(c<0)c=2;return a-c});
      rows.forEach(function(r){list.appendChild(r)});
    })});
  });

  /* dymek kropki rozkładu: tylko to, co serwer włożył do atrybutów (jawność) */
  function hideTip(){tip.classList.remove('on');if(cur)cur.classList.remove('on');cur=null}
  function showTip(tk){
    if(cur)cur.classList.remove('on');cur=tk;tk.classList.add('on');
    var ok=tk.dataset.ok==='1',av='';
    if(tk.dataset.i!==undefined){av='<span class="av'+(ok?' ok':'')+'"><b></b></span>'}
    tip.innerHTML=av+'<span><b class="nm"></b><small class="s"></small><small class="st '+(ok?'ok':'lo')+'"></small></span>';
    var b=$('.nm',tip);b.textContent=tk.dataset.h||'';
    $('.s',tip).textContent=tk.dataset.s||'';if(!tk.dataset.s)$('.s',tip).remove();
    $('.st',tip).textContent=ok?'Zaliczone':'Bez zaliczenia';
    if(av){$('.av b',tip).textContent=tk.dataset.i;if(tk.dataset.ph){var im=d.createElement('img');im.alt='';im.referrerPolicy='no-referrer';im.onerror=function(){im.remove()};im.src=tk.dataset.ph;$('.av',tip).appendChild(im)}}
    var r=tk.getBoundingClientRect(),w=tip.offsetWidth,hh=tip.offsetHeight,vw=root.clientWidth;
    var x=Math.max(8,Math.min(vw-w-8,r.left+r.width/2-w/2)),y=r.top-hh-10;if(y<8)y=r.bottom+10;
    tip.style.left=x+'px';tip.style.top=y+'px';tip.classList.add('on');
  }
  var fine=window.matchMedia&&matchMedia('(hover: hover)').matches;
  $$('.tk').forEach(function(tk){
    tk.addEventListener('click',function(e){e.stopPropagation();if(cur===tk){hideTip()}else showTip(tk)});
    if(fine){tk.addEventListener('mouseenter',function(){showTip(tk)});tk.addEventListener('mouseleave',hideTip)}
    tk.addEventListener('focus',function(){showTip(tk)});tk.addEventListener('blur',hideTip);
  });
  function showNote(el){
    if(cur)cur.classList.remove('on');cur=el;
    tip.innerHTML='<span class="nt"></span>';$('.nt',tip).textContent=el.getAttribute('data-tip');
    var r=el.getBoundingClientRect(),w=tip.offsetWidth,hh=tip.offsetHeight,vw=root.clientWidth;
    var x=Math.max(8,Math.min(vw-w-8,r.left+r.width/2-w/2)),y=r.top-hh-10;if(y<8)y=r.bottom+10;
    tip.style.left=x+'px';tip.style.top=y+'px';tip.classList.add('on');
  }
  $$('[data-tip]').forEach(function(el){
    if(fine){el.addEventListener('mouseenter',function(){showNote(el)});el.addEventListener('mouseleave',hideTip)}
    el.addEventListener('click',function(){if(cur===el){hideTip()}else showNote(el)});
  });
  d.addEventListener('click',function(e){if(cur&&!e.target.closest('.tk,[data-tip]'))hideTip()});
  window.addEventListener('scroll',function(){if(cur)hideTip()},{passive:true});
  d.addEventListener('keydown',function(e){if(e.key==='Escape')hideTip()});

  /* najtrudniejsze pytania: slajdy, sprawdź się, pokaż odpowiedzi */
  $$('.hard').forEach(function(sec){
    var track=$('.qs',sec),slides=$$('.hq',sec),dots=$$('.qd',sec),prev=$('.qs-nav.prev',sec),next=$('.qs-nav.next',sec),score=$('.qs-score',sec);
    var tally={checked:0,hit:0};
    function idx(){var best=0,bd=1e9,L=track.getBoundingClientRect().left;slides.forEach(function(s,i){var dd=Math.abs(s.getBoundingClientRect().left-L-(window.innerWidth>=900?0:18));if(dd<bd){bd=dd;best=i}});return best}
    function go(i){i=Math.max(0,Math.min(slides.length-1,i));var s=slides[i];track.scrollTo({left:s.offsetLeft-track.offsetLeft-(window.innerWidth>=900?0:18),behavior:still?'auto':'smooth'})}
    function sync(){var i=idx(),atEnd=track.scrollLeft+track.clientWidth>=track.scrollWidth-4;dots.forEach(function(dt,k){dt.classList.toggle('on',k===i)});if(prev)prev.disabled=i===0&&track.scrollLeft<4;if(next)next.disabled=atEnd}
    var raf=0;track.addEventListener('scroll',function(){if(!raf)raf=requestAnimationFrame(function(){raf=0;sync()})},{passive:true});
    dots.forEach(function(dt){dt.addEventListener('click',function(){go(+dt.dataset.i)})});
    prev&&prev.addEventListener('click',function(){go(idx()-1)});next&&next.addEventListener('click',function(){go(idx()+1)});
    track.addEventListener('keydown',function(e){if(e.target!==track)return;if(e.key==='ArrowRight'){e.preventDefault();go(idx()+1)}if(e.key==='ArrowLeft'){e.preventDefault();go(idx()-1)}});
    sec.closest('.panel').addEventListener('shown',sync);setTimeout(sync,60);
    slides.forEach(function(q,qi){
      var opts=$$('.opt',q),chk=$('.chk',q),shw=$('.shw',q),res=$('.hq-res',q),nx=$('.nxt',q),multi=q.dataset.multi==='1';
      if(!opts.length)return;
      opts.forEach(function(o){var b=$('.ob',o);b.addEventListener('click',function(){if(q.classList.contains('done'))return;
        var on=!o.classList.contains('sel');if(!multi)opts.forEach(function(x){x.classList.remove('sel');$('.ob',x).setAttribute('aria-pressed','false')});
        o.classList.toggle('sel',on);b.setAttribute('aria-pressed',on?'true':'false');chk.disabled=!opts.some(function(x){return x.classList.contains('sel')})})});
      function letters(list){return list.map(function(o){return $('.lt',o).textContent}).join(', ')}
      function finish(mode){
        q.classList.add('done');var good=opts.filter(function(o){return o.dataset.c==='1'});
        opts.forEach(function(o){var c=o.dataset.c==='1',s=o.classList.contains('sel');if(mode==='check'){if(s&&!c)o.classList.add('miss');if(c&&!s)o.classList.add('skip')}});
        if(mode==='check'){
          var hit=opts.every(function(o){return (o.dataset.c==='1')===o.classList.contains('sel')});
          tally.checked++;if(hit)tally.hit++;
          res.className='hq-res '+(hit?'ok':'bad');
          res.textContent=hit?'Dobrze! To pytanie sprawiło kłopot większości zdających.':(multi?'Nie wszystko się zgadza. Poprawne: ':'Pudło. Poprawna odpowiedź: ')+(hit?'':letters(good)+'.');
          if(dots[qi])dots[qi].classList.add(hit?'ok':'bad');
          if(score){score.hidden=false;score.textContent='Sprawdzone: '+tally.checked+' z '+slides.length+' · trafione: '+tally.hit}
        }else{res.className='hq-res';res.textContent=(good.length>1?'Poprawne odpowiedzi: ':'Poprawna odpowiedź: ')+letters(good)+'. Paski pokazują, ile zdających wybrało każdą.'}
        if(nx&&qi<slides.length-1){nx.hidden=false}
      }
      chk&&chk.addEventListener('click',function(){finish('check')});
      shw&&shw.addEventListener('click',function(){finish('show')});
      nx&&nx.addEventListener('click',function(){go(qi+1)});
    });
  });

  /* nie przystąpili */
  $$('.miss-more').forEach(function(b){b.addEventListener('click',function(){b.previousElementSibling.classList.add('open')})});

  /* lista wyników */
  $$('.panel').forEach(function(panel){
    var sec=$('.rank',panel);if(!sec)return;
    var list=$('.list',sec),rows=$$('.row',list),q=$('.search input',sec),sort=$('.sort',sec),chip=$('.bucket-chip',sec),nores=$('.nores',sec);
    var st={q:'',f:'all',b:-1};
    function apply(){var n=0;rows.forEach(function(r){var ok=(!st.q||r.dataset.n.indexOf(st.q)>=0)&&(st.f==='all'||(st.f==='ok')===(r.dataset.ok==='1'))&&(st.b<0||+r.dataset.b===st.b);r.hidden=!ok;if(ok)n++});if(nores)nores.hidden=n>0}
    q&&q.addEventListener('input',function(){st.q=q.value.trim().toLowerCase();apply()});
    $$('.filt button',sec).forEach(function(b){b.addEventListener('click',function(){$$('.filt button',sec).forEach(function(x){x.classList.toggle('on',x===b)});st.f=b.getAttribute('data-f');apply()})});
    sort&&sort.addEventListener('change',function(){var k=sort.value;rows.sort(function(x,y){
      if(k==='name')return x.dataset.n.localeCompare(y.dataset.n,'pl');
      if(k==='low')return (parseFloat(x.dataset.v)||0)-(parseFloat(y.dataset.v)||0)||x.dataset.n.localeCompare(y.dataset.n,'pl');
      return (x.dataset.p-y.dataset.p)||x.dataset.n.localeCompare(y.dataset.n,'pl')});rows.forEach(function(r){list.appendChild(r)})});
    function bucket(i,label){st.b=i;if(chip){chip.hidden=i<0;$('span',chip).textContent=i<0?'':'Przedział '+label}apply();
      $$('.sw-bin',panel).forEach(function(g){g.classList.toggle('dim',i>=0&&+g.dataset.b!==i)})}
    chip&&$('button',chip).addEventListener('click',function(){bucket(-1,'')});
    panel._bucket=bucket;
    $$('.pname',sec).forEach(function(p){p.addEventListener('click',function(){var key=(p.getAttribute('data-jump')||'').toLowerCase();
      var r=rows.filter(function(x){return x.dataset.n===key})[0];if(!r)return;r.hidden=false;r.scrollIntoView({behavior:still?'auto':'smooth',block:'center'});
      if(!still){r.classList.remove('flash');void r.offsetWidth;r.classList.add('flash')}})});
  });

  /* liczba nad kolumną rozkładu: przy jawnych wynikach filtruje listę */
  $$('button.sw-n').forEach(function(b){b.addEventListener('click',function(){var panel=b.closest('.panel');if(!panel||!panel._bucket)return;
    panel._bucket(+b.dataset.b,b.dataset.l);var s=$('.rank',panel);s&&s.scrollIntoView({behavior:still?'auto':'smooth',block:'start'})})});

  /* stan pusty: ołówek pisze na dotknięcie */
  $$('.empty .art').forEach(function(a){a.addEventListener('click',function(){replay($('.empty-art',a),'write')})});

  /* życie w spoczynku: rzadkie, losowe drobiazgi widocznego panelu; nic synchronicznie, nic w pętli */
  if(!still){
    function vis(sel){return $$(sel).filter(function(el){return el.offsetParent!==null})}
    function idle(){
      if(!d.hidden){
        var r=Math.random(),live=$('.chip.live .dot i');
        if(live&&r<0.3)replay(live,'ping');
        else if(r<0.5&&crest)replay(crest,'nod');
        else if(r<0.62){var e=vis('.empty-art')[0];e&&replay(e,'write')}
        else{var tks=vis('.hist.in .tk');if(tks.length)replay(tks[Math.floor(Math.random()*tks.length)],'blink')}
      }
      setTimeout(idle,5200+Math.random()*7800);
    }
    setTimeout(idle,3600+Math.random()*2400);
  }
})();
"""


def _strip(css: str) -> str:
    """Bez komentarzy i pustych linii (mniejszy plik; komentarze nie trafiają na stronę)."""
    import re

    css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    return "\n".join(line.strip() for line in css.splitlines() if line.strip())


def _css(pal: Mapping[str, Any]) -> str:
    dark = ""
    if pal["dark"]:
        dark = f"@media screen and (prefers-color-scheme:dark){{:root{{{_vars(pal['dark'])}}}}}"
    title_font = "'Iowan Old Style','Palatino Linotype',Georgia,'DejaVu Serif',serif" if pal["serif"] else "var(--voice)"
    return _strip(CSS.substitute(fonts=_fonts_css(), light=_vars(pal["light"]), dark=dark, title=title_font))


def render(model: Mapping[str, Any], *, crest: Optional[str] = None) -> str:
    """Pełna strona. `crest` = data URI herbu (None = policz z egzaminu)."""
    page = model["page"]
    pal = palette(page["theme"], model["exam"])
    css = _css(pal)
    crest = crest_uri(model["exam"]) if crest is None else crest
    ids = _Ids()
    panels = "".join(_panel(model, aud, ids) for aud in model["audiences"])
    ex = model["exam"]
    title = f'Wyniki: {ex["name"]}'
    scheme = "dark" if pal["dark_only"] else ("light dark" if pal["dark"] else "light")
    desc = f'Wyniki egzaminu z przepisów {ex["name"]}' + (f', {ex["province_label"]}' if ex["province_label"] and not ex["national"] else "")
    theme_color = pal["light"]["hero1"]
    return (
        '<!doctype html><html lang="pl" class="no-js"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">'
        f'<meta name="color-scheme" content="{scheme}"><meta name="theme-color" content="{theme_color}"><meta name="robots" content="noindex">'
        f'<title>{_e(title)}</title><meta name="description" content="{_e(desc)}">'
        f'<meta property="og:title" content="{_e(title)}"><meta property="og:description" content="{_e(desc)}">'
        + (f'<link rel="icon" type="image/png" href="{_favicon_from(crest, False)}">'
           f'<link rel="icon" type="image/png" media="(prefers-color-scheme: dark)" href="{_favicon_from(crest, True)}">'
           if _favicon_from(crest) else "")
        + f'<style>{css}</style></head>'
        f'<body class="t-{page["theme"]} aud-{model["default"]}"><div class="wrap">{_hero(model, crest)}{_switch(model)}{panels}'
        f'{_footer(model)}</div><script>{JS}</script></body></html>'
    )


def error_page(status: int, message: str) -> str:
    """Strona błędu linku (nieznany / wyłączony) w tym samym stylu, bez danych egzaminu."""
    pal = palette("province", {"scope": "national", "province": None})
    head = "Tej strony już nie ma" if status == 410 else "Nie znaleźliśmy wyników"
    return ('<!doctype html><html lang="pl" class="no-js"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">'
            f'<title>{_e(head)}</title><style>{_css(pal)}</style></head><body class="aud-due"><div class="wrap">'
            f'<header class="hero"><div class="hero-in"><h1 class="ht">{_e(head)}</h1></div></header>'
            f'<main class="panel panel-due"><section class="sec empty">{EMPTY_SVG}<p>{_e(message)}</p></section></main>'
            '<footer class="foot"><p class="tiny">BAZA · bazapodreka.app</p></footer></div></body></html>')
