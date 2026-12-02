"""
Kilka numerów telefonu i adresów e-mail na kontakcie z pliku „kontakty".

Kształt (zgodny z aplikacją, BAZA/utils/contactChannels.ts):
- `phone` / `email` - ciąg „A;B;C". Czytają go stare wersje aplikacji i reszta
  backendu, więc zawsze zostaje i zawsze jest zsynchronizowany.
- `phones` / `emails` - opcjonalna lista `{"value", "label"}` z podpisami
  („prywatny", „klub"). Zapisywana tylko wtedy, gdy niesie coś ponad ciąg.

Odczyt: lista wygrywa, gdy zgadza się z ciągiem; inaczej prawdą jest ciąg,
a z listy bierzemy tylko podpisy pasujących wartości (stary edytor zmienia sam
ciąg i przepisuje listę bez zmian).
"""

import re
from typing import Any, Dict, List, Optional

PHONE = "phone"
EMAIL = "email"
_LIST_KEY = {PHONE: "phones", EMAIL: "emails"}


def split_multi(raw: Any) -> List[str]:
    return [x.strip() for x in str(raw or "").split(";") if x.strip()]


def normalize_value(kind: str, raw: Any) -> str:
    value = str(raw or "").strip()
    if kind == EMAIL:
        return value.lower()
    return re.sub(r"\s+", " ", value)


def channel_key(kind: str, raw: Any) -> str:
    value = str(raw or "").strip()
    if kind == EMAIL:
        return value.lower()
    digits = re.sub(r"\D", "", value)
    if len(digits) == 11 and digits.startswith("48"):
        return digits[2:]
    return digits or value.lower()


def _clean_label(raw: Any) -> Optional[str]:
    label = raw.strip() if isinstance(raw, str) else ""
    return label or None


def clean_channels(kind: str, items: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    seen = set()
    out: List[Dict[str, str]] = []
    for item in items:
        value = normalize_value(kind, item.get("value"))
        if not value:
            continue
        key = channel_key(kind, value)
        if key in seen:
            continue
        seen.add(key)
        label = _clean_label(item.get("label"))
        out.append({"value": value, "label": label} if label else {"value": value})
    return out


def _list_from_raw(kind: str, raw: Any) -> List[Dict[str, str]]:
    if not isinstance(raw, list):
        return []
    items: List[Dict[str, Any]] = []
    for item in raw:
        if isinstance(item, str):
            items.append({"value": item})
        elif isinstance(item, dict):
            value = item.get("value", item.get("number", item.get("address")))
            if isinstance(value, str):
                items.append({"value": value, "label": item.get("label")})
    return clean_channels(kind, items)


def read_channels(kind: str, contact: Dict[str, Any]) -> List[Dict[str, str]]:
    from_list = _list_from_raw(kind, contact.get(_LIST_KEY[kind]))
    from_string = clean_channels(kind, [{"value": v} for v in split_multi(contact.get(kind))])
    if not from_string:
        return from_list
    if not from_list:
        return from_string
    list_keys = {channel_key(kind, x["value"]): x for x in from_list}
    if len(from_list) == len(from_string) and all(channel_key(kind, x["value"]) in list_keys for x in from_string):
        return from_list
    out = []
    for x in from_string:
        hit = list_keys.get(channel_key(kind, x["value"]))
        out.append({"value": x["value"], "label": hit["label"]} if hit and hit.get("label") else x)
    return out


def values_of(kind: str, contact: Dict[str, Any]) -> List[str]:
    return [x["value"] for x in read_channels(kind, contact)]


def write_channels(contact: Dict[str, Any], kind: str, items: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Nowy rekord: ciąg zawsze, lista tylko przy kilku pozycjach albo podpisie."""
    clean = clean_channels(kind, items)
    out = dict(contact)
    out[kind] = ";".join(x["value"] for x in clean)
    if len(clean) > 1 or any(x.get("label") for x in clean):
        out[_LIST_KEY[kind]] = clean
    else:
        out.pop(_LIST_KEY[kind], None)
    return out


def merge_primary(contact: Dict[str, Any], kind: str, value: Optional[str], *, overwrite: bool = False) -> Dict[str, Any]:
    """
    Wartość z profilu logowania (jedna) do kontaktu, który może mieć kilka.

    - pusta: bez zmian (przy `overwrite` - kasuje wszystkie pozycje, jak dawniej);
    - już jest na liście: bez zmian;
    - nie ma jej: zastępuje pozycję GŁÓWNĄ (pierwszą, z jej podpisem), reszta
      pozycji i podpisów zostaje.
    """
    if value is None:
        return contact
    incoming = [x["value"] for x in clean_channels(kind, [{"value": v} for v in split_multi(value)])]
    if not incoming:
        if overwrite:
            out = dict(contact)
            out[kind] = ""
            out.pop(_LIST_KEY[kind], None)
            return out
        return contact
    current = read_channels(kind, contact)
    known = {channel_key(kind, x["value"]): x for x in current}
    if all(channel_key(kind, v) in known for v in incoming):
        return contact
    if not current:
        return write_channels(contact, kind, [{"value": v} for v in incoming])
    if len(incoming) == 1:
        head = dict(current[0])
        head["value"] = incoming[0]
        return write_channels(contact, kind, [head, *current[1:]])
    # Kilka wartości naraz (kontakt klubu z terminarza ZPRP, „A;B"): to one są
    # aktualne. Zostają z nimi tylko pozycje z podpisem - te dopisał admin.
    fresh = [
        {"value": v, "label": known[channel_key(kind, v)].get("label")} if channel_key(kind, v) in known else {"value": v}
        for v in incoming
    ]
    fresh_keys = {channel_key(kind, v) for v in incoming}
    kept = [x for x in current if x.get("label") and channel_key(kind, x["value"]) not in fresh_keys]
    return write_channels(contact, kind, [*fresh, *kept])
