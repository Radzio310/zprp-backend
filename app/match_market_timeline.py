# app/match_market_timeline.py
#
# Historia giełdy w dwóch przekrojach - liść bez bazy, bez sieci, bez FastAPI.
#
# 1. CYKL ŻYCIA OFERTY: od wystawienia (albo pilnej prośby), przez zgłoszenia,
#    po decyzję, wycofanie, zdjęcie albo wygaśnięcie. Oś składa się z wpisów
#    dziennika, a tam, gdzie dziennika jeszcze nie było albo nikt nie zapisał
#    zdarzenia (termin zgłoszeń mija sam, bez niczyjej ręki), z pól samej
#    oferty - i takie kroki są oznaczone jako WYWIEDZIONE, żeby administrator
#    wiedział, co jest zapisem, a co wnioskiem.
#
# 2. STAN GIEŁDY NA CHWILĘ X: które oferty wisiały wtedy na giełdzie, które
#    czekały na zgodę, które były po terminie, kto był zgłoszony. Liczone z tej
#    samej osi co cykl życia, więc oba widoki nie mogą sobie przeczyć.
#
# ZASADA: oferta ZNIKA z giełdy po `deadline_at`, choć jej stan w bazie zostaje
# `open` (czeka na decyzję obsadowego). Dlatego „na giełdzie" i „otwarta" to
# dwie różne rzeczy - i to właśnie rozróżnienie odpowiada na pytanie „były trzy
# oferty, a widać jedną".

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from app.match_market_journal import event_sentence, kind_group, kind_icon, kind_label

#: Wpis odtworzony wstecz przez migrację startową - nie jest zapisem z chwili
#: zdarzenia, tylko wnioskiem ze stempli oferty.
BACKFILL_MESSAGE = "Wpis odtworzony ze stanu oferty - dziennik zaczął działać później."

# ── fazy oferty ─────────────────────────────────────────────────────────────

#: Faza → podpis dla człowieka. „overdue" nie jest stanem w bazie: to `open`
#: po terminie zgłoszeń, czyli oferta zniknięta z giełdy, a wciąż otwarta.
PHASE_LABELS: Dict[str, str] = {
    "approval_pending": "Czeka na zgodę na pilne wystawienie",
    "open": "Na giełdzie",
    "overdue": "Zamknięta dla zgłoszeń - czeka na decyzję",
    "applying": "Zatwierdzona - zapis w ZPRP",
    "done": "Przekazana - zapisana w ZPRP",
    "rejected": "Wymiana odrzucona",
    "approval_rejected": "Pilne wystawienie odrzucone",
    "cancelled": "Wycofana przez oddającego",
    "removed": "Zdjęta przez administratora",
    "expired": "Wygasła",
}

#: Fazy, w których oferta wisi na liście giełdy u innych sędziów.
ON_MARKET = frozenset({"open"})
#: Fazy, po których sprawa jest zamknięta.
CLOSED = frozenset({"done", "rejected", "approval_rejected", "cancelled", "removed", "expired"})

#: Rodzaj zdarzenia → faza, w którą wprowadza ofertę. Brak klucza = zdarzenie
#: nie zmienia fazy (zgłoszenia, wysyłki, sam upływ terminu).
_EVENT_PHASE: Dict[str, str] = {
    "late_offer_requested": "approval_pending",
    "offer_created": "open",
    "late_offer_approved": "open",
    "late_offer_rejected": "approval_rejected",
    "late_offer_expired": "expired",
    "offer_withdrawn": "cancelled",
    "offer_removed_admin": "removed",
    "decision_approved": "applying",
    "decision_rejected": "rejected",
    "zprp_failed": "open",
    "zprp_applied": "done",
}

#: Stan oferty w bazie → faza końcowa, gdy dziennik nie ma zdarzenia zamykającego.
_STATUS_PHASE: Dict[str, str] = {
    "done": "done",
    "rejected": "rejected",
    "approval_rejected": "approval_rejected",
    "cancelled": "cancelled",
    "expired": "expired",
}

#: Ton kroku na osi - barwa węzła w aplikacji.
_TONE: Dict[str, str] = {
    "offer_created": "plain",
    "late_offer_requested": "warn",
    "late_offer_approved": "ok",
    "late_offer_rejected": "bad",
    "late_offer_expired": "warn",
    "offer_withdrawn": "warn",
    "offer_removed_admin": "bad",
    "offer_expired": "warn",
    "claim_created": "plain",
    "claim_withdrawn": "warn",
    "decision_approved": "ok",
    "decision_rejected": "bad",
    "zprp_applied": "ok",
    "zprp_failed": "bad",
    "notification_dispatch": "plain",
    "config_changed": "plain",
}


def _s(value: object) -> str:
    return str(value or "").strip()


def as_utc(value: Any) -> Optional[datetime]:
    """Stempel z bazy albo z ISO jako świadomy UTC; śmieci → None."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        stamp = value
    else:
        try:
            stamp = datetime.fromisoformat(_s(value).replace("Z", "+00:00"))
        except ValueError:
            return None
    return stamp if stamp.tzinfo else stamp.replace(tzinfo=timezone.utc)


def iso(value: Any) -> Optional[str]:
    stamp = as_utc(value)
    return stamp.isoformat() if stamp else None


def kind_tone(kind: object) -> str:
    return _TONE.get(_s(kind), "plain")


def is_backfilled(event: Mapping[str, Any]) -> bool:
    payload = event.get("payload")
    if isinstance(payload, Mapping) and payload.get("backfilled"):
        return True
    return _s(event.get("message")) == BACKFILL_MESSAGE


def claim_person(event: Mapping[str, Any]) -> str:
    """Czyje zgłoszenie opisuje wpis: osoba, której dotyczy, inaczej sprawca."""
    return _s(event.get("subject_judge_id")) or _s(event.get("actor_judge_id"))


def describe_event(event: Mapping[str, Any]) -> Dict[str, Any]:
    """Opis wpisu z serwera - aplikacja nie musi znać katalogu rodzajów.

    Starsza aplikacja nie znała `late_offer_*` i pokazywała surowy klucz; nowe
    rodzaje mają odtąd przychodzić już nazwane.
    """
    kind = _s(event.get("kind"))
    backfilled = is_backfilled(event)
    tone = kind_tone(kind)
    if event.get("ok") is False and tone == "plain":
        tone = "bad"
    return {
        "label": kind_label(kind),
        "group": kind_group(kind),
        "icon": kind_icon(kind),
        "tone": tone,
        # Notka o odtworzeniu stoi osobno (`backfilled`), nie w zdaniu.
        "sentence": event_sentence({**event, "message": None} if backfilled else event),
        "backfilled": backfilled,
    }


def _sorted_events(events: Iterable[Mapping[str, Any]]) -> List[Mapping[str, Any]]:
    def key(e: Mapping[str, Any]) -> Tuple[datetime, int]:
        return (as_utc(e.get("created_at")) or datetime.min.replace(tzinfo=timezone.utc),
                int(e.get("id") or 0))

    return sorted(events, key=key)


# ── fazy oferty w czasie ───────────────────────────────────────────────────


def offer_phases(
    offer: Mapping[str, Any],
    events: Iterable[Mapping[str, Any]],
    now: datetime,
) -> List[Dict[str, Any]]:
    """Kolejne fazy oferty jako przedziały [od, do). Ostatnia może mieć `to=None`.

    Faza `open` jest dzielona na „na giełdzie" i „po terminie" w chwili
    `deadline_at` - tego nie zapisuje nikt, bo termin mija sam.

    Wpisy odtworzone (`backfilled`) liczą się tylko wtedy, gdy oferta nie ma
    prawdziwego wpisu tego samego rodzaju - stara migracja dopisywała
    „Wystawił mecz" także ofertom pilnym, a „Zatwierdził" ofertom odrzuconym.
    """
    created = as_utc(offer.get("created_at"))
    if created is None:
        return []
    deadline = as_utc(offer.get("deadline_at"))
    match_at = as_utc(offer.get("match_at"))
    ordered = _sorted_events(events)
    real_kinds = {_s(e.get("kind")) for e in ordered if not is_backfilled(e)}
    late = "late_offer_requested" in real_kinds or (
        _s(offer.get("status")) in ("approval_pending", "approval_rejected")
    )

    changes: List[Tuple[datetime, str]] = []
    for e in ordered:
        kind = _s(e.get("kind"))
        phase = _EVENT_PHASE.get(kind)
        if not phase:
            continue
        if is_backfilled(e):
            if kind in real_kinds:
                continue
            # Odtworzone „Wystawił" przy prośbie pilnej i odtworzone
            # „Zatwierdził" przy ofercie bez zapisu to fałsz starej migracji.
            if kind == "offer_created" and late:
                continue
            if kind == "decision_approved" and _s(offer.get("status")) not in ("done", "applying"):
                continue
        stamp = as_utc(e.get("created_at"))
        if stamp is None:
            continue
        if kind == "late_offer_expired" and not _s(e.get("actor_judge_id")) and match_at:
            # Domknięcie bez ręki człowieka zapisuje się przy pierwszym odczycie;
            # prośba wygasła naprawdę z pierwszym gwizdkiem.
            stamp = min(stamp, match_at)
        changes.append((max(stamp, created), phase))

    start_phase = "approval_pending" if late else "open"
    phases: List[Dict[str, Any]] = [{"phase": start_phase, "from": created, "to": None,
                                     "derived": False}]

    def push(at: datetime, phase: str, derived: bool) -> None:
        last = phases[-1]
        if last["phase"] == phase:
            return
        last["to"] = at
        phases.append({"phase": phase, "from": at, "to": None, "derived": derived})

    for at, phase in changes:
        if phases[-1]["phase"] in CLOSED:
            break
        if phase == "open" and phases[-1]["phase"] == "approval_pending":
            push(at, "open", False)
        elif phase == "open" and start_phase == "open" and len(phases) == 1:
            # „Wystawił" na początku osi - faza już trwa od `created_at`.
            continue
        else:
            push(at, phase, False)

    # Pilna prośba bez decyzji do pierwszego gwizdka - zamykana po cichu.
    if phases[-1]["phase"] == "approval_pending" and match_at and match_at <= now:
        push(match_at, "expired", True)

    # Oferta zamknięta w bazie, a dziennik o tym milczy (sprzed dziennika).
    status = _s(offer.get("status"))
    if phases[-1]["phase"] not in CLOSED and status in _STATUS_PHASE:
        when = as_utc(offer.get("decided_at")) or as_utc(offer.get("updated_at")) or now
        push(max(when, phases[-1]["from"]), _STATUS_PHASE[status], True)

    # Podział „na giełdzie" / „po terminie" w chwili `deadline_at`.
    if deadline is not None:
        split: List[Dict[str, Any]] = []
        for item in phases:
            end = item["to"]
            if (
                item["phase"] == "open"
                and deadline > item["from"]
                and (end is None or deadline < end)
                and deadline <= now
            ):
                split.append({**item, "to": deadline})
                split.append({"phase": "overdue", "from": deadline, "to": end, "derived": True})
            elif item["phase"] == "open" and deadline <= item["from"]:
                # Otwarta ponownie (np. po nieudanym zapisie) już po terminie.
                split.append({**item, "phase": "overdue"})
            else:
                split.append(item)
        phases = split
    return phases


def phase_at(phases: List[Dict[str, Any]], at: datetime) -> Optional[str]:
    """Faza oferty w chwili `at`; None = oferty jeszcze nie było."""
    for item in phases:
        if item["from"] <= at and (item["to"] is None or at < item["to"]):
            return item["phase"]
    if phases and at >= phases[-1]["from"]:
        return phases[-1]["phase"]
    return None


def closed_at(phases: List[Dict[str, Any]]) -> Optional[datetime]:
    for item in phases:
        if item["phase"] in CLOSED:
            return item["from"]
    return None


# ── zgłoszenia w czasie ─────────────────────────────────────────────────────


def claim_intervals(
    claims: Iterable[Mapping[str, Any]],
    events: Iterable[Mapping[str, Any]],
    offer_closed: Optional[datetime],
) -> Dict[str, List[Dict[str, Any]]]:
    """Kiedy kto był zgłoszony: sędzia → lista przedziałów ze stanem.

    Zgłoszenie bywa wycofane i ponowione (ten sam wiersz w bazie), więc jeden
    sędzia może mieć kilka przedziałów. Zamknięcie oferty kończy wszystkie
    wiszące zgłoszenia.
    """
    out: Dict[str, List[Dict[str, Any]]] = {}

    def last(judge: str) -> Optional[Dict[str, Any]]:
        items = out.get(judge)
        return items[-1] if items else None

    def open_interval(judge: str, at: datetime, state: str, derived: bool) -> None:
        current = last(judge)
        if current and current["to"] is None:
            if current["state"] == state:
                return
            current["to"] = at
        out.setdefault(judge, []).append(
            {"state": state, "from": at, "to": None, "derived": derived}
        )

    def close_interval(judge: str, at: datetime, end_state: str) -> None:
        current = last(judge)
        if current and current["to"] is None:
            current["to"] = at
            current["end"] = end_state

    for e in _sorted_events(events):
        kind = _s(e.get("kind"))
        at = as_utc(e.get("created_at"))
        judge = claim_person(e)
        if at is None or not judge or is_backfilled(e):
            continue
        if kind == "claim_created":
            open_interval(judge, at, "pending", False)
        elif kind == "claim_withdrawn":
            close_interval(judge, at, "withdrawn")
        elif kind == "decision_approved":
            open_interval(_s(e.get("subject_judge_id")) or judge, at, "chosen", False)
        elif kind == "zprp_failed":
            open_interval(_s(e.get("subject_judge_id")) or judge, at, "pending", False)

    # Zgłoszenia sprzed dziennika (albo bez wpisu) - z wiersza zgłoszenia.
    for claim in claims:
        judge = _s(claim.get("judge_id"))
        created = as_utc(claim.get("created_at"))
        if not judge or created is None:
            continue
        if judge not in out:
            out[judge] = [{"state": "pending", "from": created, "to": None, "derived": True}]
            status = _s(claim.get("status"))
            if status in ("withdrawn", "declined"):
                close_interval(judge, as_utc(claim.get("updated_at")) or created, status)
            elif status == "chosen":
                open_interval(judge, as_utc(claim.get("updated_at")) or created, "chosen", True)

    if offer_closed is not None:
        for judge, items in out.items():
            current = items[-1]
            if current["to"] is None and current["from"] <= offer_closed:
                current["to"] = offer_closed
                current["end"] = "accepted" if current["state"] == "chosen" else "dropped"
    return out


def claims_at(
    intervals: Mapping[str, List[Dict[str, Any]]], at: datetime
) -> List[Dict[str, Any]]:
    """Kto był zgłoszony w chwili `at` (oczekujący i wybrany), od najwcześniejszego."""
    out: List[Dict[str, Any]] = []
    for judge, items in intervals.items():
        first = items[0]["from"] if items else None
        for item in items:
            if item["from"] <= at and (item["to"] is None or at < item["to"]):
                out.append({"judgeId": judge, "state": item["state"], "since": item["from"],
                            "firstAt": first})
                break
    return sorted(out, key=lambda c: c["since"])


# ── cykl życia oferty ───────────────────────────────────────────────────────


def offer_outcome(phases: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Jak się skończyło (albo gdzie stoi): faza, podpis, chwila, czy zamknięta."""
    if not phases:
        return {"phase": None, "label": "", "at": None, "closed": False}
    current = phases[-1]
    return {
        "phase": current["phase"],
        "label": PHASE_LABELS.get(current["phase"], current["phase"]),
        "at": current["from"],
        "closed": current["phase"] in CLOSED,
    }


def lifecycle_steps(
    offer: Mapping[str, Any],
    events: Iterable[Mapping[str, Any]],
    phases: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Kroki osi cyklu życia: wpisy dziennika + kroki wywiedzione z oferty.

    Wysyłki powiadomień zostają na osi (administrator chce widzieć, kto dostał
    push o ofercie), ale jako drobne kroki - `minor: True`.
    """
    ordered = _sorted_events(events)
    real_kinds = {_s(e.get("kind")) for e in ordered if not is_backfilled(e)}
    status = _s(offer.get("status"))
    late = "late_offer_requested" in real_kinds or status in (
        "approval_pending", "approval_rejected"
    )
    steps: List[Dict[str, Any]] = []
    for e in ordered:
        kind = _s(e.get("kind"))
        if is_backfilled(e):
            if kind in real_kinds:
                continue
            if kind == "offer_created" and late:
                continue
            if kind == "decision_approved" and status not in ("done", "applying"):
                continue
        at = as_utc(e.get("created_at"))
        payload = e.get("payload") if isinstance(e.get("payload"), Mapping) else {}
        if kind == "late_offer_expired" and not _s(e.get("actor_judge_id")):
            match_at = as_utc(offer.get("match_at"))
            if match_at and at and match_at < at:
                at = match_at
        if kind == "offer_expired":
            # Wpis powstaje przy pierwszym odczycie po terminie; na osi stoi
            # w chwili, w której oferta naprawdę zniknęła z giełdy.
            at = as_utc(payload.get("deadlineAt")) or as_utc(offer.get("deadline_at")) or at
        steps.append({
            "eventId": int(e["id"]) if e.get("id") is not None else None,
            "kind": kind,
            "at": at,
            "actorId": _s(e.get("actor_judge_id")) or None,
            "actorName": _s(e.get("actor_name")) or None,
            "subjectId": _s(e.get("subject_judge_id")) or None,
            "subjectName": _s(e.get("subject_name")) or None,
            "message": None if is_backfilled(e) else (_s(e.get("message")) or None),
            "ok": e.get("ok"),
            "payload": payload,
            "minor": kind == "notification_dispatch",
            "derived": False,
            **describe_event(e),
        })

    have = {s["kind"] for s in steps}
    code = _s(offer.get("match_code"))
    where = f" {code}" if code else ""

    def derived(kind: str, at: Optional[datetime], label: str, sentence: str, tone: str,
                icon: str) -> None:
        if at is None:
            return
        steps.append({
            "eventId": None, "kind": kind, "at": at, "actorId": None, "actorName": None,
            "subjectId": None, "subjectName": None, "message": None, "ok": None,
            "payload": {}, "minor": False, "derived": True, "label": label,
            "group": kind_group(kind), "icon": icon, "tone": tone, "sentence": sentence,
            "backfilled": False,
        })

    giver = _s(offer.get("from_judge_id"))
    if "offer_created" not in have and "late_offer_requested" not in have:
        derived(
            "offer_created", as_utc(offer.get("created_at")),
            kind_label("offer_created"),
            f"Mecz{where} trafił na giełdę (wystawił sędzia {giver}).",
            "plain", kind_icon("offer_created"),
        )
    for item in phases:
        if item["phase"] == "overdue" and "offer_expired" not in have:
            derived(
                "offer_expired", item["from"], "Minął termin zgłoszeń",
                f"Mecz{where} zniknął z giełdy - minął termin zgłoszeń. "
                "Oferta czeka na decyzję obsadowego albo wycofanie.",
                "warn", kind_icon("offer_expired"),
            )
            have.add("offer_expired")
        if item["derived"] and item["phase"] in CLOSED:
            if item["phase"] == "expired" and late:
                if "late_offer_expired" not in have:
                    derived(
                        "late_offer_expired", item["from"], kind_label("late_offer_expired"),
                        f"Pilna prośba o wystawienie meczu{where} wygasła - nikt nie "
                        "zdecydował przed pierwszym gwizdkiem.",
                        "warn", kind_icon("late_offer_expired"),
                    )
            else:
                label = PHASE_LABELS.get(item["phase"], item["phase"])
                derived(
                    f"status_{item['phase']}", item["from"], label,
                    f"Stan oferty: {label.lower()} (z zapisu oferty - dziennik nie ma "
                    "tego zdarzenia).",
                    "ok" if item["phase"] == "done" else "warn", "flag-outline",
                )

    steps.sort(key=lambda s: (s["at"], 0 if s["eventId"] is None else 1, s["eventId"] or 0))
    return steps


# ── stan giełdy na chwilę X ─────────────────────────────────────────────────


def market_snapshot_row(
    offer: Mapping[str, Any],
    phases: List[Dict[str, Any]],
    intervals: Mapping[str, List[Dict[str, Any]]],
    at: datetime,
) -> Optional[Dict[str, Any]]:
    """Wiersz oferty w stanie giełdy na `at`; None = oferta wtedy nie żyła."""
    phase = phase_at(phases, at)
    if phase is None or phase in CLOSED:
        return None
    present = claims_at(intervals, at)
    ever = sorted(intervals.keys())
    return {
        "phase": phase,
        "phaseLabel": PHASE_LABELS.get(phase, phase),
        "onMarket": phase in ON_MARKET,
        "claims": present,
        "claimsEver": len(ever),
        "closesAt": closed_at(phases),
    }


#: Kolejność grup w widoku stanu giełdy - od tego, co widzą sędziowie.
SNAPSHOT_ORDER: Tuple[str, ...] = ("open", "approval_pending", "overdue", "applying")


def snapshot_counts(rows: Iterable[Mapping[str, Any]]) -> Dict[str, int]:
    counts = {phase: 0 for phase in SNAPSHOT_ORDER}
    for row in rows:
        phase = _s(row.get("phase"))
        if phase in counts:
            counts[phase] += 1
    counts["claims"] = sum(len(row.get("claims") or []) for row in rows)
    return counts
