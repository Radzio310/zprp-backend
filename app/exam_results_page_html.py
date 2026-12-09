"""
Strona wyników egzaminu (08.12.2026) - jeden HTML dla pliku, PDF (weasyprint), podglądu
w aplikacji (WebView) i strony publicznej bazapodreka.app/wyniki/<kod>.

Wejście: model z `exam_results_page_rules.build_model` (już przycięty do jawności).
Wyjście: samowystarczalny napis HTML - czcionki (Fontastique PL głos, Geist treść, podzbiór
polskich znaków), herb i logo jako data URI, wykresy inline SVG, zero CDN.

Układ: najpierw telefon (jedna kolumna), od 900 px szerzej. Trzy grupy (zobowiązani /
wszyscy / dodatkowi) są wyrenderowane po stronie serwera jako osobne panele; lekki JS tylko
przełącza panel, liczy w górę, odsłania wykresy i obsługuje listę (szukaj, sortuj, filtruj).
Bez JS i w druku (weasyprint, @media print) widać panel `page.audience`.

Ruch: tylko transform i opacity (wyjątek: łuk pierścienia - stroke-dashoffset, rysowania
łuku nie da się zrobić transformem). Krzywe bez przestrzału. `prefers-reduced-motion` = zero ruchu.
"""

from __future__ import annotations

import base64
import io
import logging
from datetime import datetime
from functools import lru_cache
from html import escape
from math import pi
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


def crest_uri(exam: Mapping[str, Any]) -> str:
    try:
        from app import exam_live_brand as BR

        return BR.crest_data_uri(BR.palette_for(exam.get("scope"), exam.get("province")))
    except Exception:  # noqa: BLE001
        return ""


# ---------------------------------------------------------------------------
# Barwy
# ---------------------------------------------------------------------------


def palette(theme: str, exam: Mapping[str, Any]) -> Dict[str, Any]:
    """Barwy strony: `light` (zawsze), `dark` (tylko barwy okręgu - ciemny tryb telefonu na ekranie)."""
    from app import exam_live_brand as BR
    from app.exam_print_theme import mix, readable, luminance

    if theme == "elegant":
        light = {"bg": "#FBF6EC", "card": "#FFFDF8", "ink": "#2B2118", "soft": "#76664F", "line": "#E8DCC4",
                 "accent": "#94702C", "accent2": "#B8924A", "pass": "#2E7D57", "fail": "#9A7B66", "warn": "#B9781A",
                 "track": "#F1E7D4", "hero1": "#F4EBDA", "hero2": "#E6D3AE", "hero_ink": "#2B2118",
                 "hero_soft": "#6F5F4C", "sash1": "#A8823A", "sash2": "#D9BE84", "on_accent": "#FFFFFF",
                 "glow": "rgba(168,130,58,.18)"}
        return {"light": light, "dark": None, "serif": True, "dark_only": False}
    if theme == "premium":
        light = {"bg": "#0B0D11", "card": "#14171D", "ink": "#EEF1F6", "soft": "#98A1AF", "line": "#242934",
                 "accent": "#7FB2E8", "accent2": "#69E6AA", "pass": "#69E6AA", "fail": "#B9A193", "warn": "#F2C14E",
                 "track": "#1D212A", "hero1": "#0E1118", "hero2": "#1A2230", "hero_ink": "#EEF1F6",
                 "hero_soft": "#A3ACBA", "sash1": "#7FB2E8", "sash2": "#69E6AA", "on_accent": "#0B0D11",
                 "glow": "rgba(127,178,232,.28)"}
        return {"light": light, "dark": None, "serif": False, "dark_only": True}
    pal = BR.palette_for(exam.get("scope"), exam.get("province"))
    p1, p2 = pal["primary"], pal["secondary"]
    if p1 == p2:
        p2 = mix(p1, "#000000", 0.35)
    accent = readable(p1, "#FFFFFF", "#B8322A", 4.2)
    light = {"bg": mix(p1, "#F7F6F4", 0.93), "card": "#FFFFFF", "ink": "#16171B", "soft": "#5E616A",
             "line": mix(p1, "#E4E4E7", 0.86), "accent": accent, "accent2": readable(p2, "#FFFFFF", accent, 3.0),
             "pass": "#1F8A55", "fail": "#8C8580", "warn": "#B97714", "track": mix(p1, "#FFFFFF", 0.87),
             "hero1": mix(p1, "#07080B", 0.80), "hero2": mix(p2, "#07080B", 0.84), "hero_ink": "#FFFFFF",
             "hero_soft": "rgba(255,255,255,.76)", "sash1": p1, "sash2": p2,
             "on_accent": "#FFFFFF" if luminance(accent) < 0.4 else "#111111",
             "glow": "rgba(0,0,0,.10)"}
    dcard = "#17191E"
    daccent = readable(p1, dcard, "#FFFFFF", 4.2)
    dark = {"bg": "#0E0F12", "card": dcard, "ink": "#EEF0F3", "soft": "#9CA1AA", "line": "#282B31",
            "accent": daccent, "accent2": readable(p2, dcard, daccent, 3.0), "pass": "#5DD39B", "fail": "#A39C96",
            "warn": "#F2C14E", "track": "#24272D", "on_accent": "#111111" if luminance(daccent) > 0.35 else "#FFFFFF",
            "glow": "rgba(0,0,0,.4)"}
    return {"light": light, "dark": dark, "serif": False, "dark_only": False}


def _vars(c: Mapping[str, Any]) -> str:
    return ";".join(f"--{k.replace('_', '-')}:{v}" for k, v in c.items())


# ---------------------------------------------------------------------------
# Wykresy
# ---------------------------------------------------------------------------


def ring_svg(rate: Optional[float], size: int = 168) -> str:
    c = size / 2
    r = size * 0.41
    w = size * 0.085
    circ = 2 * pi * r
    value = 0.0 if rate is None else max(0.0, min(1.0, float(rate)))
    off = circ * (1 - value)
    # Łuk rysuje stroke-dashoffset (atrybut SVG) - transform nie umie „dorysować” łuku.
    return (f'<svg class="ring-svg" viewBox="0 0 {size} {size}" width="{size}" height="{size}" aria-hidden="true">'
            f'<circle cx="{c}" cy="{c}" r="{r:.2f}" class="ring-track" stroke-width="{w:.2f}" fill="none"/>'
            f'<circle cx="{c}" cy="{c}" r="{r:.2f}" class="ring-arc" stroke-width="{w:.2f}" fill="none" '
            f'stroke-linecap="round" stroke-dasharray="{circ:.2f}" stroke-dashoffset="{off:.2f}" '
            f'data-off="{off:.2f}" data-circ="{circ:.2f}" transform="rotate(-90 {c} {c})"/></svg>')


def histogram_svg(hist: Sequence[int], pass_percent: Optional[float], clickable: bool) -> str:
    W, H, top, bottom = 600, 210, 26, 30
    inner = H - top - bottom
    peak = max(1, max(hist or [0]))
    bw = W / 10
    parts = [f'<svg class="hist-svg" viewBox="0 0 {W} {H}" role="img" '
             f'aria-label="Rozkład wyników w przedziałach co 10 punktów procentowych">']
    for i in range(1, 4):
        y = top + inner * i / 4
        parts.append(f'<line x1="0" x2="{W}" y1="{y:.1f}" y2="{y:.1f}" class="grid"/>')
    pp = float(pass_percent) if pass_percent is not None else None
    for i, n in enumerate(hist):
        lo, hi = i * 10, i * 10 + 10
        tone = "ok" if pp is not None and lo >= pp else "lo" if pp is not None and hi <= pp else "mid"
        h = inner * n / peak
        x = i * bw + bw * 0.14
        y = top + inner - h
        label = f"{lo}-{hi if i == 9 else hi - 1}%"
        attrs = f' data-b="{i}" data-n="{n}" data-l="{label}" tabindex="0" role="button"' if clickable else f' data-b="{i}" data-n="{n}" data-l="{label}"'
        parts.append(f'<g class="bar {tone}"{attrs}><rect class="hit" x="{i * bw:.1f}" y="{top}" width="{bw:.1f}" height="{inner}"/>'
                     f'<rect class="col" x="{x:.1f}" y="{y:.1f}" width="{bw * 0.72:.1f}" height="{max(h, 0.0):.1f}" rx="6"/>'
                     f'<text x="{i * bw + bw / 2:.1f}" y="{y - 7:.1f}" class="cnt">{n if n else ""}</text></g>')
    for i in range(0, 11, 2):
        parts.append(f'<text x="{min(max(i * bw, 10), W - 12):.1f}" y="{H - 8}" class="ax">{i * 10}</text>')
    if pp is not None:
        x = W * pp / 100
        parts.append(f'<line x1="{x:.1f}" x2="{x:.1f}" y1="{top - 14}" y2="{top + inner}" class="thr"/>'
                     f'<text x="{min(max(x, 40), W - 40):.1f}" y="{top - 16}" class="thr-l">próg {_num(pp)}%</text>')
    parts.append("</svg>")
    return "".join(parts)


def dots_svg(dots: Sequence[float], pass_percent: Optional[float]) -> str:
    """Każda osoba jako kropka na osi 0-100% (dokładne wyniki, tylko przy jawnych procentach)."""
    if not dots:
        return ""
    W, r = 600, 5.2
    cols: Dict[int, int] = {}
    pts = []
    for p in sorted(dots):
        col = int(round(float(p) / 100 * (W - 2 * r) / (2 * r)))
        k = cols.get(col, 0)
        cols[col] = k + 1
        pts.append((r + col * 2 * r, k, p))
    rows = max(cols.values())
    H = int(rows * 2 * r + 2 * r + 4)
    pp = float(pass_percent) if pass_percent is not None else None
    out = [f'<svg class="dots-svg" viewBox="0 0 {W} {H}" preserveAspectRatio="xMidYMax meet" aria-hidden="true">']
    for i, (x, k, p) in enumerate(pts):
        y = H - r - 2 - k * 2 * r
        tone = "ok" if pp is not None and p + 1e-9 >= pp else "lo"
        out.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{r - 0.9:.1f}" class="dot {tone}" style="--i:{i % 40}"/>')
    out.append("</svg>")
    return "".join(out)


# ---------------------------------------------------------------------------
# Ilustracja stanu pustego
# ---------------------------------------------------------------------------


EMPTY_SVG = (
    '<svg class="empty-art" viewBox="0 0 160 130" aria-hidden="true">'
    '<rect x="34" y="14" width="76" height="100" rx="10" class="sheet"/>'
    '<g class="lines"><rect x="46" y="32" width="44" height="6" rx="3"/><rect x="46" y="48" width="52" height="6" rx="3"/>'
    '<rect x="46" y="64" width="36" height="6" rx="3"/><rect x="46" y="80" width="48" height="6" rx="3"/></g>'
    '<g class="pencil"><rect x="104" y="40" width="12" height="58" rx="3" transform="rotate(28 110 69)"/>'
    '<path d="M95 99 l8 13 l3 -15 z" transform="rotate(0)"/></g></svg>'
)


# ---------------------------------------------------------------------------
# Sekcje
# ---------------------------------------------------------------------------


def _h2(key: str, sub: str = "") -> str:
    s = f'<p class="sub">{sub}</p>' if sub else ""
    return f'<div class="sh"><h2>{_e(SECTION_LABELS[key])}</h2>{s}</div>'


def _attendance(m: Mapping[str, Any], g: Mapping[str, Any]) -> str:
    a = m["attendance"]
    inv, att, miss, vol = a["invited"], a["attended"], a["missing"], a["voluntary_people"]
    if inv:
        dots = []
        if inv <= 240:
            fin = max(0, att - a["in_progress_due"])
            for i in range(inv):
                cls = "p" if i < fin else "w" if i < att else "m"
                dots.append(f'<i class="{cls}" style="--i:{i % 60}"></i>')
            for i in range(min(vol, 120)):
                dots.append(f'<i class="v" style="--i:{(inv + i) % 60}"></i>')
            field = f'<div class="field" aria-hidden="true">{"".join(dots)}</div>'
        else:
            field = (f'<div class="meter" aria-hidden="true"><i style="width:{att / inv * 100:.1f}%"></i></div>')
        big = (f'<div class="big"><span class="num" data-count="{att}">{att}</span><span class="of"> z {inv}</span></div>'
               f'<p class="cap">zobowiązanych przystąpiło do egzaminu · frekwencja {_rate(a["rate"])}</p>')
    else:
        field = ""
        big = '<p class="cap lead">Nikt nie był zobowiązany do tego egzaminu.</p>'
    facts = []
    if inv:
        facts.append(f'<li><i class="k m"></i><b>{miss}</b> {people_word(miss)} bez podejścia</li>')
    if a["in_progress_due"]:
        n = a["in_progress_due"]
        facts.append(f'<li><i class="k w"></i><b>{n}</b> {people_word(n)} jeszcze {plural(n, "pisze", "piszą", "pisze")}</li>')
    if vol:
        facts.append(f'<li><i class="k v"></i><b>{vol}</b> {people_word(vol)} dodatkowo, spoza obowiązku</li>')
    return (f'<section class="sec att rv" id="frekwencja">{_h2("attendance")}<div class="att-top">{big}</div>{field}'
            f'<ul class="facts">{"".join(facts)}</ul></section>')


def _scores(m: Mapping[str, Any], g: Mapping[str, Any]) -> str:
    fin, passed = g["finished"], g["passed"]
    pp = m["exam"]["pass_percent"]
    below = g["failed"]
    lead = f'<b>{passed} z {fin} {of_people(fin)}</b> {plural(passed, "zaliczyła", "zaliczyły", "zaliczyło")} egzamin.' if fin else ""
    sub = f'Próg zaliczenia {_pct(pp)}.' if pp is not None else ""
    if below:
        sub += f' {below} {people_word(below)} poniżej progu.'
    if g["in_progress"]:
        n = g["in_progress"]
        sub += f' {n} {people_word(n)} jeszcze {plural(n, "pisze", "piszą", "pisze")}.'
    kpis = [("średnia", _pct(g["avg_percent"])), ("mediana", _pct(g["median_percent"]))]
    if g["best_percent"] is not None:
        kpis.append(("najlepszy wynik", _pct(g["best_percent"])))
    kpis.append(("średni czas", _dur(g["avg_duration_s"])))
    kp = "".join(f'<div class="kpi"><dd>{_e(v)}</dd><dt>{_e(k)}</dt></div>' for k, v in kpis)
    alt = f"{passed} z {fin}"
    return (f'<section class="sec scores rv" id="wyniki">{_h2("scores")}<div class="score-hero">'
            f'<button type="button" class="ring" data-alt="{_e(alt)}" aria-label="Zdawalność {_rate(g["pass_rate"])}, {alt}">'
            f'{ring_svg(g["pass_rate"])}<span class="ring-in"><b class="ring-v">{_rate(g["pass_rate"])}</b>'
            f'<small>zdawalność</small></span></button>'
            f'<div class="score-side"><p class="lead">{lead}</p><p class="sub">{_e(sub.strip())}</p></div></div>'
            f'<dl class="kpis">{kp}</dl></section>')


def _histogram(m: Mapping[str, Any], g: Mapping[str, Any]) -> str:
    level = m["page"]["level"]
    clickable = level == "names" and g.get("ranking") is not None
    hint = "Dotknij słupka, by zobaczyć osoby z tego przedziału." if clickable else "Dotknij słupka, by zobaczyć liczbę osób."
    dots = dots_svg(g["dots"], m["exam"]["pass_percent"]) if g.get("dots") else ""
    dots_block = f'<div class="dots-wrap"><p class="mini">Każda kropka to jedna osoba.</p>{dots}</div>' if dots else ""
    return (f'<section class="sec hist rv" id="rozklad">{_h2("histogram", "Ile osób uzyskało wynik w danym przedziale. Pionowa linia to próg zaliczenia.")}'
            f'<div class="hist-box" data-click="{1 if clickable else 0}">{histogram_svg(g["histogram"], m["exam"]["pass_percent"], True)}'
            f'<p class="hist-cap" aria-live="polite">{_e(hint)}</p></div>{dots_block}</section>')


def _rules(m: Mapping[str, Any], g: Mapping[str, Any]) -> str:
    rows = g.get("rules") or []
    if not rows:
        return (f'<section class="sec rules rv" id="przepisy">{_h2("rules")}'
                f'<p class="none">Brak odpowiedzi, z których dałoby się policzyć skuteczność przepisów.</p></section>')
    ordered = sorted(rows, key=lambda r: (r["rate"] if r["rate"] is not None else 2.0, -r["answers"]))
    items = []
    for r in ordered:
        rate = r["rate"]
        title = r.get("title") or ("Przepis " + str(r["rule"]) if r["rule"] is not None else "Bez przepisu")
        q = r["questions"]
        meta = f'{q} {plural(q, "pytanie", "pytania", "pytań")} · {r["answers"]} {plural(r["answers"], "odpowiedź", "odpowiedzi", "odpowiedzi")}'
        worst = r.get("worst")
        more = (f'Najtrudniejsze pytanie przepisu: nr {_e(worst["number"])}, {_rate(worst["rate"])} poprawnych.'
                if worst else "Nikt z tej grupy nie odpowiadał na pytania tego przepisu.")
        tone = "ok" if rate is not None and rate >= 0.8 else "lo" if rate is not None and rate < 0.5 else "mid"
        try:
            rk = int(r["rule"])
        except (TypeError, ValueError):
            rk = 999
        items.append(
            f'<li class="rrow {tone}" data-rule="{rk}" data-rate="{-1 if rate is None else rate}" data-q="{q}">'
            f'<button type="button" class="rbtn" aria-expanded="false">'
            f'<span class="rno">{_e(r["rule"] if r["rule"] is not None else "-")}</span>'
            f'<span class="rtxt"><b>{_e(title)}</b><small>{_e(meta)}</small></span>'
            f'<span class="rpct">{_rate(rate)}</span>'
            f'<span class="rbar"><i style="width:{0 if rate is None else rate * 100:.1f}%"></i></span></button>'
            f'<p class="rmore">{more}</p></li>')
    tools = ('<div class="seg rsort" role="group" aria-label="Sortowanie przepisów">'
             '<button type="button" data-k="rate" class="on">Od najsłabszego</button>'
             '<button type="button" data-k="rule">Numer</button>'
             '<button type="button" data-k="q">Liczba pytań</button></div>')
    return (f'<section class="sec rules rv" id="przepisy">{_h2("rules", "Skuteczność odpowiedzi w pytaniach z każdego przepisu. Dotknij wiersza, by zobaczyć najtrudniejsze pytanie.")}'
            f'{tools}<ol class="rlist">{"".join(items)}</ol></section>')


def _hardest(m: Mapping[str, Any], g: Mapping[str, Any]) -> str:
    rows = g.get("hardest") or []
    if not rows:
        return ""
    cards = []
    for i, q in enumerate(rows):
        cards.append(
            f'<li class="hq rv" style="--d:{i}"><div class="hq-rate"><b>{_rate(q["rate"])}</b><small>poprawnych</small></div>'
            f'<div class="hq-body"><p class="hq-meta">Pytanie {_e(q["number"])} · {_e(q["rule_label"])}'
            f'{" · wielokrotnego wyboru" if q.get("multi") else ""}</p>'
            f'<p class="hq-text">{_e(q.get("text") or "")}</p>'
            f'<button type="button" class="hq-more">Pokaż całe pytanie</button></div></li>')
    return (f'<section class="sec hard rv" id="pytania">{_h2("hardest", "Pytania z najniższą skutecznością w tej grupie. Bez klucza odpowiedzi.")}'
            f'<ol class="hqs">{"".join(cards)}</ol></section>')


def _avatar(row: Mapping[str, Any]) -> str:
    ini = _e("".join(ch for ch in str(row.get("initials") or "?") if ch.isalpha())[:2] or "?")
    photo = row.get("photo")
    img = (f'<img src="{_e(photo)}" alt="" loading="lazy" referrerpolicy="no-referrer" onerror="this.remove()">'
           if photo else "")
    return f'<span class="av"><b>{ini}</b>{img}</span>'


def _podium(m: Mapping[str, Any], rows: Sequence[Mapping[str, Any]]) -> str:
    level = m["page"]["level"]
    steps = []
    for place in (2, 1, 3):
        who = [r for r in rows if r.get("place") == place]
        if not who:
            steps.append(f'<div class="step s{place} empty"><div class="block"><span>{place}</span></div></div>')
            continue
        names = []
        for r in who[:3]:
            label = r.get("name") or r.get("initials")
            names.append(f'<button type="button" class="pname" data-jump="{_e(label)}">{_avatar(r)}<span>{_e(label)}</span></button>')
        extra = f'<small class="more">i {len(who) - 3} {plural(len(who) - 3, "osoba", "osoby", "osób")} więcej</small>' if len(who) > 3 else ""
        pct = f'<b class="ppct">{_pct(who[0]["percent"])}</b>' if level == "names" and who[0].get("percent") is not None else ""
        steps.append(f'<div class="step s{place}"><div class="who">{"".join(names)}{extra}{pct}</div>'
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
        pct = r.get("percent")
        if level == "names" and pct is not None:
            right = (f'<span class="res"><b>{_pct(pct)}</b><span class="mbar"><i style="width:{float(pct):.1f}%"></i></span></span>')
        else:
            right = (f'<span class="pill {"ok" if r["passed"] else "no"}">{"Zaliczenie" if r["passed"] else "Bez zaliczenia"}</span>')
        mark = ('<svg class="mk" viewBox="0 0 20 20" aria-label="zaliczenie"><path d="M5 10.5l3.2 3.2L15 7"/></svg>' if r["passed"] else
                '<svg class="mk no" viewBox="0 0 20 20" aria-label="bez zaliczenia"><path d="M6.5 6.5l7 7M13.5 6.5l-7 7"/></svg>')
        bucket = min(9, int(float(pct) // 10)) if pct is not None else -1
        items.append(
            f'<li class="row{" pass" if r["passed"] else " fail"}" data-n="{_e(name.lower())}" data-p="{r.get("place") or 0}" '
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
    chips = "".join(f'<li>{_e(r.get("name") or r.get("initials"))}{"<small>" + _e(r["province"]) + "</small>" if r.get("province") else ""}</li>'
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
    return (f'<section class="sec empty rv">{EMPTY_SVG}<h3>Wyniki jeszcze się nie pojawiły</h3>'
            f'<p>{_e(text)}</p></section>')


RENDER = {"attendance": _attendance, "scores": _scores, "histogram": _histogram, "rules": _rules,
          "hardest": _hardest, "ranking": _ranking, "missing": _missing, "integrity": _integrity}
NEEDS_RESULTS = ("scores", "histogram", "rules", "hardest", "ranking")


def _panel(m: Mapping[str, Any], aud: str) -> str:
    g = m["groups"][aud]
    parts = []
    note = (f'<p class="grp-note">Grupa: <b>{_e(g["label"])}</b> · {g["people"]} {people_word(g["people"])} z podejściem</p>'
            if m["has_voluntary"] else "")
    empty_done = False
    for key in m["page"]["sections"]:
        if key in NEEDS_RESULTS and not g["finished"]:
            if not empty_done:
                parts.append(_empty(g))
                empty_done = True
            continue
        html = RENDER[key](m, g)
        if html:
            parts.append(html)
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
    meta = []
    when = date_range(ex["window_start"], ex["window_end"])
    if when:
        meta.append(when)
    if ex.get("question_count"):
        n = int(ex["question_count"])
        meta.append(f'{n} {plural(n, "pytanie", "pytania", "pytań")}')
    if ex.get("time_total_min"):
        n = int(ex["time_total_min"])
        meta.append(f'{n} {plural(n, "minuta", "minuty", "minut")}')
    if ex.get("pass_percent") is not None:
        meta.append(f'próg {_pct(ex["pass_percent"])}')
    live = ""
    if ex.get("state") == "open":
        live = '<p class="live"><span class="pulse" aria-hidden="true"></span>Egzamin trwa. To wyniki cząstkowe.</p>'
    elif ex.get("state") == "upcoming":
        live = '<p class="live">Egzamin jeszcze się nie zaczął.</p>'
    img = f'<img class="crest" src="{crest}" alt="">' if crest else ""
    return (f'<header class="hero"><div class="sash" aria-hidden="true"><i class="s1"></i><i class="s2"></i><i class="sheen"></i></div>'
            f'<div class="hero-in"><div class="hrow">{img}<div><h1>{_e(ex["name"])}</h1>'
            f'<p class="scope">{_e(" · ".join(sub))}</p></div></div>'
            f'<ul class="meta">{"".join(f"<li>{_e(x)}</li>" for x in meta)}</ul>{live}</div></header>')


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
:root{$light;--voice:'BazaVoice','Geist',system-ui,sans-serif;--title:$title;--text:'Geist',system-ui,-apple-system,'Segoe UI',Roboto,'DejaVu Sans',sans-serif;--ease:cubic-bezier(.2,.8,.2,1)}
$dark
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%;scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--ink);font-family:var(--text);font-size:16px;line-height:1.5;-webkit-font-smoothing:antialiased}
button{font:inherit;color:inherit;background:none;border:0;padding:0;cursor:pointer;-webkit-tap-highlight-color:transparent}
button:focus-visible,input:focus-visible,select:focus-visible,[tabindex]:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
h1,h2,h3{font-weight:400;margin:0}
.wrap{max-width:1080px;margin:0 auto;padding:0 16px 40px}

/* Bohater */
.hero{position:relative;overflow:hidden;background:linear-gradient(135deg,var(--hero1) 0%,var(--hero2) 100%);color:var(--hero-ink);border-radius:0 0 28px 28px;padding:34px 20px 84px;margin:0 -16px 0}
.hero-in{position:relative;max-width:1080px;margin:0 auto}
.sash{position:absolute;inset:0;pointer-events:none}
.sash i{position:absolute;display:block;height:22px;width:130%;left:-15%;bottom:34px;transform:rotate(-6deg);transform-origin:50% 50%}
.sash .s1{background:var(--sash1);opacity:.92}
.sash .s2{background:var(--sash2);bottom:12px;opacity:.92}
.sash .sheen{background:linear-gradient(90deg,transparent 0%,rgba(255,255,255,.55) 50%,transparent 100%);height:56px;width:28%;left:0;bottom:6px;opacity:0;transform:rotate(-6deg) translateX(-120%)}
.hrow{display:flex;align-items:center;gap:14px}
.crest{width:54px;height:54px;object-fit:contain;flex:0 0 auto;filter:drop-shadow(0 2px 6px rgba(0,0,0,.25))}
h1{font-family:var(--title);font-size:30px;line-height:1.28;letter-spacing:.01em;overflow-wrap:anywhere}
.scope{margin:4px 0 0;color:var(--hero-soft);font-size:15px;font-weight:500}
.meta{list-style:none;margin:18px 0 0;padding:0;display:flex;flex-wrap:wrap;gap:8px;position:relative}
.meta li{background:rgba(255,255,255,.14);border:1px solid rgba(255,255,255,.22);border-radius:999px;padding:5px 12px;font-size:14px;font-weight:500;backdrop-filter:blur(8px);-webkit-backdrop-filter:blur(8px)}
.t-elegant .meta li{background:rgba(255,255,255,.55);border-color:rgba(43,33,24,.12)}
.live{display:inline-flex;align-items:center;gap:8px;margin:14px 0 0;font-weight:700;font-size:14px;background:rgba(0,0,0,.28);padding:6px 12px;border-radius:999px;position:relative}
.t-elegant .live{background:rgba(43,33,24,.08)}
.pulse{width:9px;height:9px;border-radius:50%;background:var(--warn);display:inline-block}

/* Przełącznik grup */
.switch-wrap{position:sticky;top:0;z-index:5;padding:12px 0 8px;margin:0 -16px;padding-left:16px;padding-right:16px;background:linear-gradient(var(--bg) 70%,transparent)}
.switch{position:relative;display:flex;background:var(--card);border:1px solid var(--line);border-radius:16px;padding:4px;max-width:560px;margin:0 auto;box-shadow:0 6px 22px var(--glow)}
.switch button{position:relative;z-index:1;flex:1 1 0;min-width:0;padding:10px 6px;border-radius:12px;font-family:var(--voice);font-size:15px;line-height:1.3;color:var(--soft);transition:color .25s var(--ease)}
.switch button em{font-style:normal;font-family:var(--text);font-weight:700;font-size:12px;margin-left:6px;opacity:.8}
.switch button.on{color:var(--on-accent)}
.switch .thumb{position:absolute;z-index:0;top:4px;bottom:4px;left:4px;width:calc((100% - 8px)/3);border-radius:12px;background:var(--accent);transition:transform .42s var(--ease)}
.switch[data-i="1"] .thumb{transform:translateX(100%)}
.switch[data-i="2"] .thumb{transform:translateX(200%)}
.switch:not([data-i]) .thumb{display:none}
.switch:not([data-i]) button.on{background:var(--accent)}
.grp-note{display:none;margin:18px 0 0;color:var(--soft);font-size:14px}
.no-js .grp-note{display:block}
.no-js .switch-wrap{display:none}

/* Panele grup: bez JS i w druku widać grupę z ustawień */
.panel{display:none}
.aud-due .panel-due,.aud-all .panel-all,.aud-voluntary .panel-voluntary{display:block}
.js .panel.enter{animation:pin .45s var(--ease) both}
@keyframes pin{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}

/* Sekcje */
.sec{background:var(--card);border:1px solid var(--line);border-radius:24px;padding:22px 18px;margin-top:16px}
.sh{margin-bottom:16px}
h2{font-family:var(--voice);font-size:24px;line-height:1.3}
.sub{margin:4px 0 0;color:var(--soft);font-size:14.5px;line-height:1.45}
.none{color:var(--soft);margin:0}
.none.good{color:var(--pass);font-weight:500}
.mini{margin:0 0 6px;color:var(--soft);font-size:13px}
.js .rv{opacity:0;transform:translateY(16px)}
.js .rv.in{opacity:1;transform:none;transition:opacity .6s var(--ease),transform .6s var(--ease)}

/* Frekwencja */
.big{font-family:var(--voice);line-height:1.26;display:flex;align-items:baseline;gap:4px}
.big .num{font-size:64px;color:var(--accent)}
.big .of{font-size:30px;color:var(--ink)}
.cap{margin:2px 0 0;color:var(--soft);font-size:15px}
.cap.lead{color:var(--ink)}
.field{display:flex;flex-wrap:wrap;gap:5px;margin:18px 0 4px}
.field i{width:14px;height:14px;border-radius:4px;display:block;background:var(--accent)}
.field i.w{background:var(--warn)}
.field i.m{background:transparent;box-shadow:inset 0 0 0 1.5px var(--line)}
.field i.v{background:var(--accent2);border-radius:50%}
.js .att.in .field i{animation:pop .5s var(--ease) both;animation-delay:calc(var(--i) * 12ms)}
.field i.tw{animation:tw 1.4s var(--ease) both!important}
@keyframes pop{from{opacity:0;transform:scale(.3)}to{opacity:1;transform:none}}
@keyframes tw{0%{transform:none}35%{transform:scale(1.45)}100%{transform:none}}
.meter{height:14px;border-radius:999px;background:var(--track);margin:18px 0 4px;overflow:hidden}
.meter i{display:block;height:100%;background:var(--accent);border-radius:999px}
.facts{list-style:none;margin:14px 0 0;padding:0;display:flex;flex-wrap:wrap;gap:8px 18px;font-size:14.5px;color:var(--soft)}
.facts b{color:var(--ink);font-weight:700;margin-right:3px}
.k{display:inline-block;width:10px;height:10px;border-radius:3px;margin-right:7px;vertical-align:0}
.k.m{box-shadow:inset 0 0 0 1.5px var(--soft)}
.k.w{background:var(--warn)}
.k.v{background:var(--accent2);border-radius:50%}
.k.ok{background:var(--pass)}.k.warning{background:var(--warn)}.k.suspicious{background:#C2412D}

/* Wyniki */
.score-hero{display:flex;align-items:center;gap:18px;flex-wrap:wrap}
.ring{position:relative;width:168px;height:168px;flex:0 0 auto;border-radius:50%}
.ring-svg{display:block;width:168px;height:168px}
.ring-track{stroke:var(--track)}
.ring-arc{stroke:var(--pass)}
.js .scores:not(.in) .ring-arc{stroke-dashoffset:var(--circ)}
.js .scores.in .ring-arc{transition:stroke-dashoffset 1.1s var(--ease) .15s}
.ring-in{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center}
.ring-v{font-family:var(--voice);font-weight:400;font-size:40px;line-height:1.26}
.ring-in small{color:var(--soft);font-size:13px;font-weight:500}
.ring.alt .ring-v{font-size:30px}
.score-side{flex:1 1 200px;min-width:0}
.lead{font-size:19px;line-height:1.4;margin:0}
.lead b{font-weight:700}
.kpis{display:flex;flex-wrap:wrap;margin:20px 0 0;border-top:1px solid var(--line)}
.kpi{flex:1 1 45%;padding:14px 4px 2px}
.kpi dd{margin:0;font-family:var(--voice);font-size:28px;line-height:1.26}
.kpi dt{color:var(--soft);font-size:13.5px}

/* Rozkład */
.hist-svg{display:block;width:100%;height:auto;overflow:visible}
.hist-svg .grid{stroke:var(--line);stroke-width:1}
.hist-svg .col{fill:var(--accent);transform-box:fill-box;transform-origin:50% 100%}
.hist-svg .bar.lo .col{fill:var(--fail);opacity:.55}
.hist-svg .bar.ok .col{fill:var(--pass)}
.hist-svg .hit{fill:transparent}
.hist-svg .cnt{fill:var(--ink);font:700 15px var(--text);text-anchor:middle}
.hist-svg .ax{fill:var(--soft);font:500 13px var(--text);text-anchor:middle}
.hist-svg .thr{stroke:var(--ink);stroke-width:2;stroke-dasharray:4 4}
.hist-svg .thr-l{fill:var(--ink);font:700 13px var(--text);text-anchor:middle}
.hist-svg .bar{cursor:pointer}
.hist-svg .bar.sel .col{opacity:1;fill:var(--accent)}
.hist-svg .bar.dim .col{opacity:.25}
.js .hist:not(.in) .col{transform:scaleY(0)}
.js .hist.in .col{transition:transform .8s var(--ease)}
.js .hist.in .bar:nth-child(odd) .col{transition-delay:.08s}
.js .hist.in .bar:nth-child(3n) .col{transition-delay:.16s}
.hist-cap{margin:8px 0 0;color:var(--soft);font-size:14px;min-height:1.5em}
.dots-wrap{margin-top:16px;border-top:1px solid var(--line);padding-top:12px}
.dots-svg{display:block;width:100%;height:auto;max-height:180px}
.dots-svg .dot{fill:var(--pass)}
.dots-svg .dot.lo{fill:var(--fail)}
.js .hist:not(.in) .dot{opacity:0}
.js .hist.in .dot{transition:opacity .5s var(--ease);transition-delay:calc(var(--i) * 15ms + .3s)}

/* Przepisy */
.seg{display:inline-flex;flex-wrap:wrap;gap:6px;margin:0 0 12px}
.seg button{padding:7px 12px;border-radius:999px;background:var(--track);font-size:13.5px;font-weight:500;color:var(--ink)}
.seg button.on{background:var(--accent);color:var(--on-accent)}
.seg button em{font-style:normal;font-weight:700;opacity:.75;margin-left:3px}
.no-js .seg.rsort{display:none}
.rlist{list-style:none;margin:0;padding:0}
.rrow{border-top:1px solid var(--line)}
.rbtn{display:grid;grid-template-columns:40px 1fr auto;grid-template-areas:"n t p" "n b b";column-gap:12px;row-gap:8px;width:100%;text-align:left;padding:14px 0}
.rno{grid-area:n;align-self:start;width:40px;height:40px;border-radius:12px;background:var(--track);display:flex;align-items:center;justify-content:center;font-family:var(--voice);font-size:18px;line-height:1.3}
.rtxt{grid-area:t;min-width:0}
.rtxt b{display:block;font-weight:500;font-size:15.5px;line-height:1.35}
.rtxt small{color:var(--soft);font-size:13px}
.rpct{grid-area:p;font-family:var(--voice);font-size:22px;line-height:1.3}
.rbar{grid-area:b;height:8px;border-radius:999px;background:var(--track);overflow:hidden}
.rbar i{display:block;height:100%;border-radius:999px;background:var(--accent);transform-origin:0 50%}
.rrow.ok .rbar i{background:var(--pass)}
.rrow.lo .rbar i{background:var(--fail)}
.js .rules:not(.in) .rbar i{transform:scaleX(0)}
.js .rules.in .rbar i{transition:transform .9s var(--ease) .1s}
.rmore{display:none;margin:-4px 0 14px 52px;color:var(--soft);font-size:14px}
.rrow.open .rmore{display:block}

/* Najtrudniejsze */
.hqs{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:10px}
.hq{display:flex;gap:14px;padding:14px;border-radius:18px;background:var(--bg);border:1px solid var(--line)}
.hq-rate{flex:0 0 72px;text-align:center}
.hq-rate b{display:block;font-family:var(--voice);font-weight:400;font-size:28px;line-height:1.26;color:var(--fail)}
.hq-rate small{color:var(--soft);font-size:12px}
.hq-body{min-width:0}
.hq-meta{margin:0;color:var(--soft);font-size:13px}
.hq-text{margin:4px 0 0;font-size:15px;line-height:1.45}
.js .hq:not(.open) .hq-text{display:-webkit-box;-webkit-line-clamp:4;-webkit-box-orient:vertical;overflow:hidden}
.hq-more{display:none;margin-top:6px;color:var(--accent);font-weight:500;font-size:14px}
.js .hq.long .hq-more{display:inline-block}
.js .hq.in{transition-delay:calc(var(--d) * 70ms)}

/* Podium */
.podium{display:flex;align-items:flex-end;justify-content:center;gap:8px;margin:4px 0 22px}
.step{flex:1 1 0;max-width:220px;display:flex;flex-direction:column;align-items:stretch;min-width:0}
.step .who{display:flex;flex-direction:column;align-items:center;gap:4px;margin-bottom:8px;min-height:40px;text-align:center}
.pname{display:flex;flex-direction:column;align-items:center;gap:4px;max-width:100%}
.pname span{font-weight:500;font-size:14px;line-height:1.3;overflow-wrap:anywhere}
.ppct{font-family:var(--voice);font-weight:400;font-size:20px;line-height:1.3;color:var(--accent)}
.step .more{color:var(--soft);font-size:12px}
.block{border-radius:16px 16px 6px 6px;background:linear-gradient(180deg,var(--accent) 0%,var(--accent2) 140%);color:var(--on-accent);display:flex;justify-content:center;padding-top:10px;transform-origin:50% 100%}
.block span{font-family:var(--voice);font-size:30px;line-height:1.26}
.s1 .block{height:118px}.s2 .block{height:88px;opacity:.86}.s3 .block{height:66px;opacity:.72}
.step.empty .block{background:var(--track);color:var(--soft);opacity:1}
.js .rank:not(.in) .block{transform:scaleY(0)}
.js .rank:not(.in) .step .who{opacity:0;transform:translateY(8px)}
.js .rank.in .block{transition:transform .7s var(--ease)}
.js .rank.in .s2 .block{transition-delay:.12s}.js .rank.in .s3 .block{transition-delay:.22s}
.js .rank.in .step .who{transition:opacity .5s var(--ease) .45s,transform .5s var(--ease) .45s}
.js .rank.in .s1 .who{transition-delay:.6s}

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
.row.flash{animation:flash 1.6s var(--ease)}
@keyframes flash{0%,40%{transform:scale(1.02)}100%{transform:none}}
.place{flex:0 0 34px;text-align:center;font-family:var(--voice);font-size:19px;line-height:1.3;color:var(--soft)}
.row.pass .place{color:var(--ink)}
.av{position:relative;flex:0 0 38px;width:38px;height:38px;border-radius:50%;background:var(--track);color:var(--accent);display:flex;align-items:center;justify-content:center;font-size:13px;font-weight:700;overflow:hidden}
.av img{position:absolute;inset:0;width:100%;height:100%;object-fit:cover}
.who{min-width:0;flex:1 1 auto}
.row .who b{display:block;font-weight:500;font-size:15.5px;line-height:1.35;overflow-wrap:anywhere}
.row .who small{display:flex;flex-wrap:wrap;gap:6px;color:var(--soft);font-size:12.5px;margin-top:2px}
.tag{background:var(--track);color:var(--accent);border-radius:999px;padding:1px 8px;font-weight:700}
.res{display:flex;flex-direction:column;align-items:flex-end;gap:5px;flex:0 0 74px}
.res b{font-family:var(--voice);font-weight:400;font-size:19px;line-height:1.3}
.mbar{width:64px;height:5px;border-radius:999px;background:var(--track);overflow:hidden}
.mbar i{display:block;height:100%;background:var(--accent);border-radius:999px}
.row.fail .mbar i{background:var(--fail)}
.pill{flex:0 0 auto;border-radius:999px;padding:4px 10px;font-size:12.5px;font-weight:700}
.pill.ok{background:var(--track);color:var(--pass)}
.pill.no{background:var(--track);color:var(--fail)}
.mk{flex:0 0 22px;width:22px;height:22px;fill:none;stroke:var(--pass);stroke-width:2.4;stroke-linecap:round;stroke-linejoin:round}
.mk.no{stroke:var(--fail)}

/* Nie przystąpili */
.chips{list-style:none;margin:0;padding:0;display:flex;flex-wrap:wrap;gap:8px}
.chips li{background:var(--bg);border:1px solid var(--line);border-radius:12px;padding:6px 11px;font-size:14px}
.chips li small{display:block;color:var(--soft);font-size:12px}
.js .chips.long:not(.open) li:nth-child(n+13){display:none}
.miss-more{display:none;margin-top:12px;color:var(--accent);font-weight:700}
.js .miss-more{display:inline-block}
.js .chips.open + .miss-more{display:none}

/* Rzetelność */
.stack{display:flex;height:14px;border-radius:999px;overflow:hidden;background:var(--track)}
.stack i{display:block;height:100%}
.stack .ok{background:var(--pass)}.stack .warning{background:var(--warn)}.stack .suspicious{background:#C2412D}
.itab{width:100%;border-collapse:collapse;margin-top:16px;font-size:14.5px}
.itab th{text-align:left;color:var(--soft);font-weight:500;font-size:13px;padding:6px 4px;border-bottom:1px solid var(--line)}
.itab td{padding:9px 4px;border-bottom:1px solid var(--line)}
.itab td+td,.itab th+th{text-align:right;width:80px}

/* Pusto */
.empty{text-align:center;padding:30px 18px}
.empty h3{font-family:var(--voice);font-size:22px;line-height:1.3;margin-top:8px}
.empty p{color:var(--soft);margin:6px auto 0;max-width:420px}
.empty-art{width:150px;height:122px}
.empty-art .sheet{fill:var(--bg);stroke:var(--line);stroke-width:2}
.empty-art .lines rect{fill:var(--track)}
.empty-art .pencil{fill:var(--accent);transform-box:view-box;transform-origin:110px 100px}
.js .empty-art .pencil{animation:write 4.6s var(--ease) infinite}
@keyframes write{0%,100%{transform:none}30%{transform:translate(-14px,-6px) rotate(-6deg)}55%{transform:translate(-30px,4px)}}

/* Stopka */
.foot{margin:34px auto 10px;text-align:center;color:var(--soft);font-size:13.5px;max-width:560px}
.foot .logo{width:54px;height:54px;object-fit:contain;opacity:.9}
.foot p{margin:6px 0 0}
.foot .tiny{font-size:12px;opacity:.8}

/* Wąski telefon: napisy wykresu nie maleją razem z SVG, przełącznik mieści trzy grupy */
@media (max-width:620px){.hist-svg .cnt{font-size:26px}.hist-svg .ax,.hist-svg .thr-l{font-size:22px}}
@media (max-width:380px){.switch button{font-size:13.5px;padding:10px 2px}.switch button em{margin-left:3px;font-size:11px}}
/* Szerzej */
@media (min-width:900px){
  .wrap{padding:0 28px 60px}
  .hero{margin:0 -28px;padding:56px 40px 52px;border-radius:0 0 40px 40px}
  .hero-in>*{max-width:64%}
  .crest{width:84px;height:84px}
  h1{font-size:52px}
  .scope{font-size:17px}
  .switch-wrap{margin:0 -28px;padding-left:28px;padding-right:28px}
  .panel{grid-template-columns:1fr 1fr;column-gap:18px}
  .aud-due .panel-due,.aud-all .panel-all,.aud-voluntary .panel-voluntary{display:grid}
  .panel>.sec{grid-column:1 / -1}
  .panel>.att,.panel>.scores{grid-column:auto}
  .sec{padding:28px 30px}
  .big .num{font-size:84px}
  .hist-box,.dots-wrap{max-width:760px;margin-left:auto;margin-right:auto}
  .rlist{display:grid;grid-template-columns:1fr 1fr;column-gap:36px}
  .rank .list,.rank .tools,.podium{max-width:760px;margin-left:auto;margin-right:auto}
  .hq-text{font-size:16px}
  .sash i{bottom:auto;top:46%;height:34px;width:70%;left:58%;transform:rotate(-24deg)}
  .sash .s2{bottom:auto;top:calc(46% + 44px)}
  .sash .sheen{bottom:auto;left:58%;top:40%;height:90px;transform:rotate(-24deg) translateX(-120%)}
  .grp-note{grid-column:1 / -1}
}
.js .sash .sheen.go{animation:sheen 1.8s var(--ease)}
@keyframes sheen{from{opacity:0;transform:rotate(-6deg) translateX(-120%)}20%{opacity:1}to{opacity:0;transform:rotate(-6deg) translateX(420%)}}
@media (min-width:900px){@keyframes sheen{from{opacity:0;transform:rotate(-24deg) translateX(-120%)}20%{opacity:1}to{opacity:0;transform:rotate(-24deg) translateX(420%)}}}

@media (prefers-reduced-motion:reduce){
  *,*::before,*::after{animation:none!important;transition:none!important;scroll-behavior:auto!important}
  .js .rv,.js .rv.in{opacity:1;transform:none}
  .js .hist .col,.js .rules .rbar i,.js .rank .block{transform:none}
  .js .rank .step .who,.js .hist .dot{opacity:1;transform:none}
  .js .scores .ring-arc{stroke-dashoffset:var(--off)}
}

@page{size:A4;margin:14mm 12mm 16mm}
@media print{
  body{font-size:11.5pt;background:var(--bg)}
  .wrap{max-width:none;padding:0}
  .hero{margin:0;border-radius:18px;padding:26px 24px 70px}
  .switch-wrap,.tools,.seg,.hq-more,.miss-more,.hist-cap{display:none!important}
  .grp-note{display:block}
  .js .rv,.rv{opacity:1!important;transform:none!important}
  .col,.rbar i,.block,.step .who,.dot{transform:none!important;opacity:1!important}
  .ring-arc{stroke-dashoffset:var(--off)!important}
  .chips li{display:inline-block!important}
  .hq-text{display:block!important;-webkit-line-clamp:none!important;overflow:visible!important}
  .sec{break-inside:avoid;page-break-inside:avoid;border-radius:16px}
  .rank,.miss,.rules{break-inside:auto;page-break-inside:auto}
  .row,.rrow,.hq{break-inside:avoid;page-break-inside:avoid}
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

  /* odsłanianie */
  var io=('IntersectionObserver' in window)?new IntersectionObserver(function(es){es.forEach(function(e){if(e.isIntersecting){show(e.target);io.unobserve(e.target)}})},{rootMargin:'0px 0px -8% 0px'}):null;
  function show(el){el.classList.add('in');$$('[data-count]',el).forEach(count)}
  function watch(scope){$$('.rv',scope).forEach(function(el){if(el.classList.contains('in'))return;if(io&&!still)io.observe(el);else show(el)})}
  $$('.ring-arc').forEach(function(a){a.style.setProperty('--circ',a.getAttribute('data-circ'));a.style.setProperty('--off',a.getAttribute('data-off'))});

  /* liczenie w górę - kończy dokładnie na napisie z serwera */
  function count(el){
    if(still||el._done)return;el._done=1;var end=parseFloat(el.getAttribute('data-count'))||0,txt=el.textContent,t0=null;
    if(end<2)return;
    function step(t){if(!t0)t0=t;var k=Math.min(1,(t-t0)/900),e=1-Math.pow(1-k,3);el.textContent=Math.round(end*e);if(k<1)requestAnimationFrame(step);else el.textContent=txt}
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
    watch(p);
    if(push&&history.replaceState)history.replaceState(null,'','#'+aud);
  }
  if(sw){
    $$('button',sw).forEach(function(b){b.addEventListener('click',function(){setAud(b.getAttribute('data-aud'),1)})});
    var h=(location.hash||'').slice(1);
    setAud(/^(due|all|voluntary)$/.test(h)?h:$('button.on',sw).getAttribute('data-aud'),0);
  }
  watch(d);

  /* pierścień: procent albo liczba osób */
  $$('.ring').forEach(function(r){var v=$('.ring-v',r),a=v.textContent,b=r.getAttribute('data-alt');
    r.addEventListener('click',function(){var alt=!r.classList.contains('alt');r.classList.toggle('alt',alt);v.textContent=alt?b:a})});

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

  /* najtrudniejsze: rozwiń długie */
  $$('.hq').forEach(function(q){var t=$('.hq-text',q);if(t&&t.scrollHeight>t.clientHeight+4)q.classList.add('long');
    var b=$('.hq-more',q);b&&b.addEventListener('click',function(){var o=!q.classList.contains('open');q.classList.toggle('open',o);b.textContent=o?'Zwiń':'Pokaż całe pytanie'})});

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
      $$('.hist .bar',panel).forEach(function(g){g.classList.toggle('sel',i>=0&&+g.dataset.b===i);g.classList.toggle('dim',i>=0&&+g.dataset.b!==i)})}
    chip&&$('button',chip).addEventListener('click',function(){bucket(-1,'')});
    panel._bucket=bucket;
    $$('.pname',sec).forEach(function(p){p.addEventListener('click',function(){var key=(p.getAttribute('data-jump')||'').toLowerCase();
      var r=rows.filter(function(x){return x.dataset.n===key})[0];if(!r)return;r.hidden=false;r.scrollIntoView({behavior:still?'auto':'smooth',block:'center'});
      if(!still){r.classList.remove('flash');void r.offsetWidth;r.classList.add('flash')}})});
  });

  /* rozkład: słupek mówi, ile osób; przy jawnych wynikach filtruje listę */
  $$('.hist-box').forEach(function(box){
    var cap=$('.hist-cap',box),panel=box.closest('.panel'),click=box.getAttribute('data-click')==='1';
    function pick(g){var n=+g.dataset.n,word=n===1?'osoba':(n%10>=2&&n%10<=4&&(n%100<12||n%100>14))?'osoby':'osób';
      cap.textContent=g.dataset.l+': '+n+' '+word+'.';
      if(click&&panel&&panel._bucket){panel._bucket(+g.dataset.b,g.dataset.l);if(n){var s=$('.rank',panel);s&&s.scrollIntoView({behavior:still?'auto':'smooth',block:'start'})}}}
    $$('.bar',box).forEach(function(g){g.addEventListener('click',function(){pick(g)});g.addEventListener('keydown',function(e){if(e.key==='Enter'||e.key===' '){e.preventDefault();pick(g)}})});
  });

  /* życie w spoczynku: rzadkie, losowe drobiazgi; nic synchronicznie */
  if(!still){
    var sheen=$('.sash .sheen');
    function idle(){
      if(!d.hidden){
        var r=Math.random();
        if(r<0.4&&sheen){sheen.classList.remove('go');void sheen.offsetWidth;sheen.classList.add('go')}
        else{var dots=$$('.aud-due .panel-due .field i, .aud-all .panel-all .field i, .aud-voluntary .panel-voluntary .field i').filter(function(i){return !i.classList.contains('m')});
          if(dots.length){var k=dots[Math.floor(Math.random()*dots.length)];k.classList.remove('tw');void k.offsetWidth;k.classList.add('tw')}}
      }
      setTimeout(idle,3200+Math.random()*6200);
    }
    setTimeout(idle,2400+Math.random()*2000);
  }
})();
"""


def _strip(css: str) -> str:
    """Bez komentarzy i pustych linii (mniejszy plik; komentarze nie trafiają na stronę)."""
    import re

    css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    return "\n".join(line.strip() for line in css.splitlines() if line.strip())


def render(model: Mapping[str, Any], *, crest: Optional[str] = None) -> str:
    """Pełna strona. `crest` = data URI herbu (None = policz z egzaminu)."""
    page = model["page"]
    pal = palette(page["theme"], model["exam"])
    dark = ""
    if pal["dark"]:
        dark = f"@media screen and (prefers-color-scheme:dark){{:root{{{_vars(pal['dark'])}}}}}"
    title_font = "'Iowan Old Style','Palatino Linotype',Georgia,'DejaVu Serif',serif" if pal["serif"] else "var(--voice)"
    css = _strip(CSS.substitute(fonts=_fonts_css(), light=_vars(pal["light"]), dark=dark, title=title_font))
    crest = crest_uri(model["exam"]) if crest is None else crest
    panels = "".join(_panel(model, aud) for aud in model["audiences"])
    ex = model["exam"]
    title = f'Wyniki: {ex["name"]}'
    scheme = "dark" if pal["dark_only"] else ("light dark" if pal["dark"] else "light")
    desc = f'Wyniki egzaminu z przepisów {ex["name"]}' + (f', {ex["province_label"]}' if ex["province_label"] and not ex["national"] else "")
    return (
        '<!doctype html><html lang="pl" class="no-js"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">'
        f'<meta name="color-scheme" content="{scheme}"><meta name="robots" content="noindex">'
        f'<title>{_e(title)}</title><meta name="description" content="{_e(desc)}">'
        f'<meta property="og:title" content="{_e(title)}"><meta property="og:description" content="{_e(desc)}">'
        f'<style>{css}</style></head>'
        f'<body class="t-{page["theme"]} aud-{model["default"]}"><div class="wrap">{_hero(model, crest)}{_switch(model)}{panels}'
        f'{_footer(model)}</div><script>{JS}</script></body></html>'
    )


def error_page(status: int, message: str) -> str:
    """Strona błędu linku (nieznany / wyłączony) w tym samym stylu, bez danych egzaminu."""
    pal = palette("province", {"scope": "national", "province": None})
    css = _strip(CSS.substitute(fonts=_fonts_css(), light=_vars(pal["light"]),
                         dark=f"@media screen and (prefers-color-scheme:dark){{:root{{{_vars(pal['dark'])}}}}}", title="var(--voice)"))
    head = "Tej strony już nie ma" if status == 410 else "Nie znaleźliśmy wyników"
    return ('<!doctype html><html lang="pl" class="no-js"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">'
            f'<title>{_e(head)}</title><style>{css}</style></head><body class="aud-due"><div class="wrap">'
            f'<header class="hero"><div class="sash" aria-hidden="true"><i class="s1"></i><i class="s2"></i></div>'
            f'<div class="hero-in"><h1>{_e(head)}</h1></div></header>'
            f'<section class="sec empty">{EMPTY_SVG}<p>{_e(message)}</p></section>'
            '<footer class="foot"><p class="tiny">BAZA · bazapodreka.app</p></footer></div></body></html>')
