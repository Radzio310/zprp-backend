"""Szturchnij partnera (07.12.2026) - reguły bez bazy: podpowiedzi treści, sprzątanie tekstu, limity.

Podpowiedzi biorą się ze stanu, który para i tak widzi na ekranie:
- Wideoteka: wyścig w parze (`/pairs/{p}/video-library/race`) - kto prowadzi, o ile, czy ktoś stoi w miejscu,
- Klipoteka: stan klipów z ostatniego odczytu (`/pairs/{p}/bastion/clips-status`) - ile czeka na adresata,
  ile moich ocen czeka na jego zgodę.
Najpierw zdania o konkretnym stanie (z liczbami), potem ogólne zaczepki; `seed` losuje inny zestaw („Losuj”).
Treści bezosobowe co do płci (bez „zrobiłeś/zrobiłaś”).
"""

from __future__ import annotations

import random
import re
from collections.abc import Iterable, Mapping
from datetime import datetime, timedelta
from typing import Any

AREAS = ("vl", "klip")
AREA_LABEL = {"vl": "Wideoteka", "klip": "Klipoteka"}
#: Ikony podsuwane przy własnej treści.
EMOJIS = ["👀", "⏰", "🔥", "🐢", "🏃", "🚀", "💪", "🎯", "🧠", "📣", "🏆", "😴", "☕", "🙏", "🤝", "😅", "🤓", "🫡"]
TEXT_MAX = 160
#: Ten sam adresat i dział: najwyżej raz na tyle minut.
COOLDOWN = timedelta(minutes=10)
#: Najwięcej szturchnięć od jednej osoby w parze na dobę.
DAY_MAX = 12
SUGGESTIONS = 4


class NudgeError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def plural(n: int, one: str, few: str, many: str) -> str:
    n = abs(int(n))
    if n == 1:
        return one
    if n % 10 in (2, 3, 4) and n % 100 not in (12, 13, 14):
        return few
    return many


def clips(n: int) -> str:
    return f"{n} {plural(n, 'klip', 'klipy', 'klipów')}"


def first_name(full: str | None) -> str:
    """„Jan KOWALSKI” -> „Jan”; puste -> „Partner”."""
    parts = [p for p in str(full or "").split() if p]
    return parts[0].capitalize() if parts else "Partner"


def clean_text(raw: Any) -> str:
    """Jedna linia, bez skrajnych spacji, najwyżej `TEXT_MAX` znaków. Pusty tekst = odmowa."""
    text = re.sub(r"\s+", " ", str(raw or "")).strip()
    if not text:
        raise NudgeError(422, "EMPTY", "Napisz, czym szturchnąć - albo wybierz podpowiedź.")
    if len(text) > TEXT_MAX:
        raise NudgeError(422, "TOO_LONG", f"Szturchnięcie ma najwyżej {TEXT_MAX} znaków.")
    return text


def _s(e: str, text: str, key: str) -> dict[str, str]:
    return {"id": key, "emoji": e, "text": text}


def vl_suggestions(me: Mapping[str, Any] | None, them: Mapping[str, Any] | None) -> list[dict[str, str]]:
    """Zdania o stanie wyścigu Wideoteki (od nadawcy do adresata), najtrafniejsze najpierw."""
    out: list[dict[str, str]] = []
    them = them or {}
    me = me or {}
    if not them.get("known"):
        out += [_s("👀", "Wideoteka czeka 👀 Wpadnij rozwiązać pierwszy klip!", "vl_new"),
                _s("📣", "Halo, halo! 📣 Wideoteka sama się nie rozwiąże.", "vl_new2"),
                _s("😴", "Twój licznik w Wideotece stoi na zero 😴 Startujemy?", "vl_new3")]
        if me.get("known") and int(me.get("solved") or 0):
            out.insert(0, _s("🏃", f"Mam już {clips(int(me['solved']))} w Wideotece 🏃 Dołączysz do wyścigu?", "vl_new_me"))
        return out
    a, b = int(me.get("solved") or 0), int(them.get("solved") or 0)
    if me.get("known") and a > b:
        d = a - b
        out += [_s("🐢", f"Zostajesz w tyle 🐢 Mam już {clips(a)}, Ty {b}. Gonisz?", "vl_behind"),
                _s("🏃", f"{d} {plural(d, 'klip', 'klipy', 'klipów')} przewagi 🏃💨 Dogonisz mnie?", "vl_gap"),
                _s("🏆", f"Prowadzę {a}:{b} 🏆 Twój ruch!", "vl_lead")]
    elif me.get("known") and b > a:
        out += [_s("🚀", f"Uciekasz mi! 🚀 {b}:{a}… ale już gonię!", "vl_ahead"),
                _s("💪", f"Szacun za {clips(b)} 💪 Zrobimy dziś po jednym?", "vl_respect")]
    elif me.get("known"):
        out.append(_s("🤝", f"Remis {a}:{b} 🤝 Kto pierwszy dorzuci klip?", "vl_tie"))
    if int(them.get("last7") or 0) == 0:
        out.append(_s("😴", "Tydzień bez Wideoteki 😴 Jeden klip do kawy? ☕", "vl_idle"))
    acc_me, acc_them = me.get("accuracy"), them.get("accuracy")
    if isinstance(acc_them, (int, float)) and isinstance(acc_me, (int, float)) and acc_them > acc_me:
        out.append(_s("🎯", f"Twoja skuteczność {round(acc_them * 100) if acc_them <= 1 else round(acc_them)}% 🎯 Zdradź sekret!", "vl_acc"))
    todo = int(them.get("todo") or 0)
    if todo:
        out.append(_s("🧠", f"Czeka na Ciebie {clips(todo)} do rozwiązania 🧠", "vl_todo"))
    return out


def klip_suggestions(me_id: str, them_id: str, board: Mapping[str, Any]) -> list[dict[str, str]]:
    """Zdania o Klipotece: ile ma do zrobienia adresat, ile moich ocen czeka na jego zgodę."""
    people = {str(p.get("judge_id")): p for p in board.get("people") or []}
    them_seen = (people.get(them_id) or {}).get("seen_at")
    todo = with_me = 0
    for it in board.get("items") or []:
        by = it.get("by") or {}
        mine, theirs = by.get(me_id) or {}, by.get(them_id) or {}
        if theirs.get("my_status") == "todo":
            todo += 1
        if mine.get("my_status") == "with_pair":
            with_me += 1
    out: list[dict[str, str]] = []
    if with_me:
        out.append(_s("🤝", f"Czekam na Twoją zgodę przy {with_me} {plural(with_me, 'klipie', 'klipach', 'klipach')} 🤝", "kl_agree"))
    if todo:
        out += [_s("⏰", f"Masz {clips(todo)} do oceny w Klipotece ⏰", "kl_todo"),
                _s("📣", f"Delegat czeka, a u Ciebie {clips(todo)} 📣 Ogarniemy dziś?", "kl_todo2")]
    if not them_seen:
        out.append(_s("👀", "Klipoteka czeka 👀 Zajrzyj, czy coś nie wpadło.", "kl_new"))
    return out


GENERIC = {
    "vl": [_s("🎯", "Lekcja dnia czeka 🎯 Robimy razem?", "g_lesson"),
           _s("☕", "Kawa i jeden klip z Wideoteki? ☕", "g_coffee"),
           _s("🧠", "Pięć minut dla głowy: Wideoteka 🧠", "g_brain"),
           _s("🔥", "Rozgrzewka przed weekendem? 🔥 Wideoteka czeka.", "g_warm"),
           _s("🤓", "Sprawdźmy, kto lepiej zna przepisy 🤓", "g_rules")],
    "klip": [_s("⏰", "Zerkniesz dziś do Klipoteki? ⏰", "g_look"),
             _s("🙏", "Domknijmy oceny klipów, zanim termin minie 🙏", "g_close"),
             _s("🫡", "Klipoteka melduje: coś czeka na nas 🫡", "g_report"),
             _s("☕", "Szybka ocena klipu i wolne ☕", "g_quick")],
}


def pick(specific: list[dict[str, str]], area: str, seed: int = 0, k: int = SUGGESTIONS) -> list[dict[str, str]]:
    """Najpierw zdania o stanie (przy `seed` przetasowane), resztę dopełniają ogólne (losowane po `seed`)."""
    rng = random.Random(f"{area}:{seed}")
    spec = list(specific)
    if seed:
        rng.shuffle(spec)
    head = spec[: max(1, k - 1)] if spec else []
    rest = [g for g in GENERIC.get(area, []) if g["id"] not in {h["id"] for h in head}]
    rng.shuffle(rest)
    return (head + rest)[:k]


def cooldown_left(last: datetime | None, now: datetime) -> int:
    """Ile sekund do następnego szturchnięcia tej osoby w tym dziale (0 = można)."""
    if not last:
        return 0
    left = (last + COOLDOWN - now).total_seconds()
    return max(0, int(left + 0.999))


def check_send(me: str, to: str, members: Iterable[str], area: str, last: datetime | None, sent_today: int,
               now: datetime) -> None:
    if area not in AREAS:
        raise NudgeError(422, "BAD_AREA", "Szturchać można z Wideoteki albo z Klipoteki.")
    if to == me:
        raise NudgeError(422, "SELF", "Siebie nie da się szturchnąć.")
    if to not in set(members):
        raise NudgeError(403, "NOT_IN_PAIR", "Szturchać można tylko osoby z tej pary.")
    left = cooldown_left(last, now)
    if left:
        mins = max(1, (left + 59) // 60)
        raise NudgeError(429, "COOLDOWN", f"Dopiero co szturchnięte - kolejne za {mins} min.")
    if sent_today >= DAY_MAX:
        raise NudgeError(429, "DAY_LIMIT", f"Na dziś wystarczy - najwyżej {DAY_MAX} szturchnięć na dobę.")


def push_title(sender_name: str | None, area: str) -> str:
    return f"👉 {first_name(sender_name)} szturcha Cię · {AREA_LABEL.get(area, 'Bastion')}"
