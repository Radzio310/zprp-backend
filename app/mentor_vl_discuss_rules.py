"""Dyskusje Wideoteki - czyste reguły (bez bazy). Kontrakt: `docs/mentor-panel.md` §21."""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional

#: Rodzaj wątku pary dla rozmowy o klipie Wideoteki (`mentor_threads.target_kind`).
KIND = "vl"
#: Odwołanie do innego klipu w treści wiadomości: `#R3E7M`, `#E3691_4a` (kod klipu z Wideoteki).
REF = re.compile(r"(?<![\w#])#([A-Za-z0-9][A-Za-z0-9_]{2,23})\b")
MAX_NOTE = 500
MAX_REFS = 20


def s(value: Any) -> str:
    return "" if value is None else str(value).strip()


def clean_code(code: Any) -> str:
    """Kod klipu z klienta: litery, cyfry i podkreślnik (jak w portalu), najwyżej 40 znaków."""
    out = re.sub(r"[^A-Za-z0-9_]", "", s(code))[:40]
    return out


def title_for(code: str) -> str:
    return f"Wideoteka · {code}" if code else "Wideoteka"


def ref_codes(bodies: Iterable[Any]) -> List[str]:
    """Kody klipów wspomniane w treściach (`#KOD`), bez powtórzeń, w kolejności pojawienia się."""
    out: List[str] = []
    for body in bodies:
        for code in REF.findall(s(body)):
            if code not in out:
                out.append(code)
            if len(out) >= MAX_REFS:
                return out
    return out


def clean_note(note: Any) -> Optional[str]:
    text = s(note)
    return text[:MAX_NOTE] if text else None


def share_text(code: str, note: Optional[str]) -> str:
    """Pierwsza wiadomość dyskusji przeniesionej z dawnego „Poleć parze” (albo z dawnego klienta)."""
    return note.strip() if note and note.strip() else f"Klip #{code} do wspólnego omówienia."


def push_body(author: str, code: str) -> str:
    """Treść powiadomienia bez treści wiadomości - rozmowa może zdradzić rozwiązanie klipu."""
    return f"{author} pisze o klipie {code}." if code else f"{author} pisze w dyskusji Wideoteki."


def space_label(judges: List[Dict[str, Any]]) -> str:
    """„Kowalski · Nowak” - podpis pary w przełączniku przestrzeni dyskusji."""
    names = []
    for j in judges:
        parts = s(j.get("full_name") or j.get("name")).split()
        names.append(parts[-1] if parts else f"Sędzia {s(j.get('judge_id'))}")
    return " · ".join(names) or "Para"


#: Podgląd cytowanej wiadomości (czat dyskusji klipu).
PREVIEW_LEN = 140
MAX_CLIENT_ID = 64


def clean_client_id(value: Any) -> Optional[str]:
    """Klucz idempotencji wysyłki z aplikacji: znaki bezpieczne, najwyżej 64. Pusty = brak."""
    out = re.sub(r"[^A-Za-z0-9_.:-]", "", s(value))[:MAX_CLIENT_ID]
    return out or None


def preview_text(body: Any, deleted: bool = False) -> str:
    """Pierwsze 140 znaków wiadomości w jednej linii (usunięta: pusto)."""
    if deleted:
        return ""
    return " ".join(s(body).split())[:PREVIEW_LEN]
