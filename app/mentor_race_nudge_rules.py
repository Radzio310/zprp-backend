"""Szturchnij w Wyścigu po wiedzę (11.12.2026) - czyste reguły: grupy odbiorców, ton i tekst dla każdej osoby, limity.

Wysyła tylko administrator. Każdy odbiorca dostaje własne zdanie złożone z jego stanu (seria, etap, sprint, zaległe
klipy); ton wybiera nadawca, a gdy do osoby nie pasuje, zdanie dobiera ton „auto”. Limity: nadawca raz na dobę
(dzień polski), odbiorca najwyżej jedno szturchnięcie wyścigu na dobę od kogokolwiek.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from app import mentor_race_rules as RR

GROUPS = ("all", "not_full", "inactive", "manual")
TONES = ("auto", "stage", "streak", "sprint", "comeback")
GROUP_LABELS = {"all": "Wszyscy w wyścigu", "not_full": "Bez tych ze 100%", "inactive": "Nieaktywni w tym tygodniu",
                "manual": "Wybrane osoby"}
TONE_LABELS = {"auto": "Najlepsze dla każdego", "stage": "Najbliższy etap", "streak": "Seria dni", "sprint": "Sprint tygodnia",
               "comeback": "Powrót do Wideoteki"}
MANUAL_MAX = 500
KIND = "admin_nudge"
SENT_EVENT = "race_nudge"

MSG_BAD_GROUP = "Nieznana grupa odbiorców."
MSG_BAD_TONE = "Nieznany ton szturchnięcia."
MSG_EMPTY = "Wybierz przynajmniej jedną osobę."
MSG_DAY_LIMIT = "Dziś szturchnięcie wyścigu już poszło. Następne jutro."


class NudgeRuleError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def check_group(group: str) -> str:
    if group not in GROUPS:
        raise NudgeRuleError(422, "BAD_GROUP", MSG_BAD_GROUP)
    return group


def check_tone(tone: str) -> str:
    if tone not in TONES:
        raise NudgeRuleError(422, "BAD_TONE", MSG_BAD_TONE)
    return tone


def is_full(p: Mapping[str, Any]) -> bool:
    """100% wypełnienia: znany stan i nic do rozwiązania."""
    return bool(p.get("known")) and int(p.get("todo") or 0) <= 0 and int(p.get("solved") or 0) > 0


def is_inactive(p: Mapping[str, Any]) -> bool:
    """Bez żadnego rozwiązanego klipu w bieżącym tygodniu."""
    return int(p.get("week") or 0) <= 0


def in_group(p: Mapping[str, Any], group: str) -> bool:
    if group == "not_full":
        return not is_full(p)
    if group == "inactive":
        return is_inactive(p)
    return True


def recipients(people: Sequence[Mapping[str, Any]], group: str, picked: Iterable[str] | None, sender: str) -> list[str]:
    """Odbiorcy wysyłki: osoby z grupy (bez nadawcy); `manual` = wybrane id, ale tylko spośród uczestników."""
    check_group(group)
    known = {str(p["judge_id"]): p for p in people if str(p["judge_id"]) != sender}
    if group == "manual":
        ids = [str(i) for i in (picked or []) if str(i) in known]
        out = list(dict.fromkeys(ids))[:MANUAL_MAX]
    else:
        out = [j for j, p in known.items() if in_group(p, group)]
    if not out:
        raise NudgeRuleError(422, "NO_RECIPIENTS", MSG_EMPTY)
    return out


def counts(people: Sequence[Mapping[str, Any]], sender: str) -> dict[str, int]:
    rest = [p for p in people if str(p["judge_id"]) != sender]
    return {g: sum(1 for p in rest if in_group(p, g)) for g in GROUPS if g != "manual"}


def _stage(p: Mapping[str, Any]) -> dict[str, str] | None:
    miss, label = p.get("next_missing"), p.get("next_label")
    if not isinstance(miss, int) or miss <= 0:
        return None
    where = f"do etapu „{label}”" if label else "do następnego etapu"
    return {"kind": "stage", "title": f"Brakuje Ci {miss} {RR.clips_gen(miss)} {where}",
            "body": "Każdy rozwiązany klip to krok po parkiecie. Wideoteka czeka."}


def _streak(p: Mapping[str, Any]) -> dict[str, str] | None:
    n = int(p.get("streak") or 0)
    if n >= 1 and not p.get("active_today"):
        return {"kind": "streak", "title": f"Seria {n} {RR.days_word(n)} czeka na dziś",
                "body": "Jeden klip dzisiaj i seria trwa dalej."}
    if n <= 0 and int(p.get("todo") or 0) > 0:
        return {"kind": "streak", "title": "Zacznij serię dziś", "body": "Jeden klip dziennie i seria rośnie z każdym dniem."}
    return None


def _sprint(p: Mapping[str, Any], days_left: int) -> dict[str, str] | None:
    week, place = int(p.get("week") or 0), p.get("week_place")
    gap = p.get("week_gap")
    left = f"Sprint trwa jeszcze {days_left} {RR.days_word(days_left)}." if days_left > 0 else "Sprint kończy się dziś."
    if week > 0 and isinstance(place, int) and place <= 3:
        return {"kind": "sprint", "title": f"Jesteś na {place}. miejscu sprintu tygodnia", "body": f"W tym tygodniu: {week} {RR.clips_word(week)}. {left}"}
    if isinstance(gap, int) and gap > 0:
        return {"kind": "sprint", "title": f"Brakuje Ci {gap} {RR.clips_gen(gap)} do podium tygodnia", "body": left}
    if week <= 0:
        return {"kind": "sprint", "title": "Sprint tygodnia trwa", "body": f"Nie masz jeszcze klipu w tym tygodniu. {left}"}
    return None


def _comeback(p: Mapping[str, Any]) -> dict[str, str] | None:
    todo = int(p.get("todo") or 0)
    if todo <= 0:
        return None
    return {"kind": "comeback", "title": "Wideoteka na Ciebie czeka",
            "body": f"Do rozwiązania: {todo} {RR.clips_word(todo)}. Wystarczy jeden, żeby wrócić na trasę."}


def _full(p: Mapping[str, Any]) -> dict[str, str]:
    return {"kind": "full", "title": "Cała Wideoteka rozwiązana",
            "body": "Gdy przyjdą nowe klipy, trasa ruszy dalej. Zajrzyj do swoich rekordów."}


def text_for(p: Mapping[str, Any], tone: str, days_left: int) -> dict[str, str]:
    """Zdanie dla jednej osoby: `{kind, title, body}`. Ton, który nie pasuje do stanu, ustępuje tonowi „auto”."""
    check_tone(tone)
    if is_full(p):
        return _full(p)
    by_tone = {"stage": lambda: _stage(p), "streak": lambda: _streak(p), "sprint": lambda: _sprint(p, days_left),
               "comeback": lambda: _comeback(p)}
    if tone in by_tone:
        got = by_tone[tone]()
        if got:
            return got
    n = int(p.get("streak") or 0)
    if n >= 2 and not p.get("active_today"):
        return _streak(p) or _comeback(p) or _full(p)
    miss = p.get("next_missing")
    if isinstance(miss, int) and 0 < miss <= 5:
        return _stage(p) or _comeback(p) or _full(p)
    gap = p.get("week_gap")
    if isinstance(gap, int) and 0 < gap <= 3:
        return _sprint(p, days_left) or _comeback(p) or _full(p)
    return _comeback(p) or _stage(p) or _full(p)


def days_left(today: dt.date) -> int:
    """Dni sprintu po dzisiejszym (niedziela = 0)."""
    return 6 - today.weekday()


def push_data() -> dict[str, str]:
    """Ładunek push jak przypomnienia wyścigu: dotknięcie otwiera trasę."""
    return RR.push_data({"target": "race", "kind": KIND})
