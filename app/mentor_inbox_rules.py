"""Reakcje, zbiorcze powiadomienia i przestrzeń powiadomień panelu Mentor (18.12.2026) - same reguły, bez bazy.

Kontrakt dla klientów: `docs/mentor-reakcje-odczyty-powiadomienia.md`.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

#: Dokładnie siedem reakcji (decyzja właściciela); kolejność = kolejność w palecie klienta.
REACTION_KEYS = ("like", "ok", "dislike", "haha", "heart", "clap", "fire")
#: Źródła przestrzeni powiadomień: Wideoteka (dyskusje vl), Klipoteka (Bastion: klipy i szturchnięcia), Panel mentora (wątki).
SOURCES = ("wideoteka", "klipoteka", "panel")
SOURCE_TITLE = {"wideoteka": "Wideoteka", "klipoteka": "Klipoteka", "panel": "Panel mentora"}
SNIPPET_MAX = 120


def clean_reaction(value: Any) -> Optional[str]:
    key = str(value or "").strip().lower()
    return key if key in REACTION_KEYS else None


def source_of_kind(target_kind: Any) -> str:
    """Źródło wątku: dyskusje klipów Wideoteki (`vl`) osobno, wszystko inne to Panel mentora."""
    return "wideoteka" if target_kind == "vl" else "panel"


def inbox_tag(source: str, pair_id: Any) -> str:
    """Stały tag powiadomienia na źródło i parę (FCM: tag Androida, collapse key i apns-collapse-id; ucina do 64 znaków)."""
    return f"mentor-inbox-{source}-{pair_id}"[:64]


def plural(n: int, one: str, few: str, many: str) -> str:
    """Polska odmiana liczebnika: 1 -> one, 2-4 (poza 12-14) -> few, reszta -> many."""
    n = abs(int(n))
    if n == 1:
        return one
    if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14:
        return few
    return many


def counts_text(messages: int, threads: int) -> str:
    """„3 nieprzeczytane wiadomości w 2 rozmowach”."""
    msg = f"{messages} {plural(messages, 'nieprzeczytana wiadomość', 'nieprzeczytane wiadomości', 'nieprzeczytanych wiadomości')}"
    thr = f"{threads} {plural(threads, 'rozmowie', 'rozmowach', 'rozmowach')}"
    return f"{msg} w {thr}"


def snippet(text: Any, limit: int = SNIPPET_MAX) -> str:
    flat = " ".join(str(text or "").split())
    return flat if len(flat) <= limit else flat[: limit - 3].rstrip() + "..."


def first_name(full_name: Any) -> str:
    parts = str(full_name or "").split()
    return parts[0] if parts else "Ktoś"


def digest_body(source: str, messages: int, threads: int, last_author: str, last_text: str = "", last_code: str = "") -> str:
    """Treść zbiorczego powiadomienia: liczby + ostatnia linijka. Wideoteka nie niesie treści wiadomości (zdradza odpowiedź)."""
    head = counts_text(messages, threads)
    who = first_name(last_author)
    if source == "wideoteka":
        tail = f"{who} pisze o klipie {last_code}." if last_code else f"{who} pisze w dyskusji Wideoteki."
    else:
        text = snippet(last_text)
        tail = f"{who}: {text}" if text else f"{who} pisze."
    return f"{head}. {tail}"


def digest_title(source: str) -> str:
    return SOURCE_TITLE.get(source, "Mentor")


def message_position(order: List[str], comment_id: Any) -> int:
    try:
        return order.index(str(comment_id))
    except ValueError:
        return -1


def effective_pointer(order: List[str], created: Dict[str, Any], read_row: Optional[Dict[str, Any]]) -> int:
    """Pozycja (indeks w kolejności wiadomości) ostatniej przeczytanej przez osobę; -1 = nic.

    Jawny `last_read_id` wygrywa; stare odczyty bez niego (tylko `seen_at`) przelicza się na ostatnią wiadomość
    napisaną do chwili odczytu.
    """
    if not read_row:
        return -1
    pos = message_position(order, read_row.get("last_read_id"))
    if pos >= 0:
        return pos
    seen = read_row.get("seen_at")
    if seen is None:
        return -1
    best = -1
    for i, cid in enumerate(order):
        at = created.get(cid)
        if at is not None and at <= seen:
            best = i
    return best


def people_ids(items: Iterable[Any]) -> List[str]:
    return [str(i) for i in items if str(i or "")]
