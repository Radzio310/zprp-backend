# app/scorekeeper_protocol.py
#
# Stan przebiegu Scorekeepera przygotowany do druku protokołu (czyste - testy bez bazy i sieci).

from __future__ import annotations

import copy
from typing import Any, Dict


def _ehf_person(p: Any) -> str:
    if not isinstance(p, dict):
        return ""
    name = str(p.get("name") or "").strip()
    nation = str(p.get("nation") or "").strip().upper()
    return f"{name} ({nation})" if name and nation else name


def protocol_blob(blob: Dict[str, Any], detail: Dict[str, Any]) -> Dict[str, Any]:
    """Stan przebiegu do druku: obsada z EHF, bez podpisów (czyste - test bez sieci)."""
    from app.results import OFFICIAL_NAME_FALLBACK

    out = copy.deepcopy(blob if isinstance(blob, dict) else {})
    mc = dict(out.get("matchConfig") or {})
    refs = [_ehf_person(p) for p in detail.get("referees") or []]
    dels = [_ehf_person(p) for p in detail.get("delegates") or []]
    table = (detail.get("report") or {}).get("table") or {}
    pick = lambda xs, i: xs[i] if len(xs) > i and xs[i] else ""
    mc["referee1"] = pick(refs, 0) or mc.get("referee1") or ""
    mc["referee2"] = pick(refs, 1) or mc.get("referee2") or ""
    mc["delegate"] = pick(dels, 0) or mc.get("delegate") or ""
    # Mecz EHF ma dwóch delegatów - zawsze wzór z drugim wierszem, pusty gdy EHF go nie podał.
    mc["delegate2"] = pick(dels, 1) or mc.get("delegate2") or OFFICIAL_NAME_FALLBACK
    mc["secretary"] = _ehf_person(table.get("secretary")) or ""
    mc["timekeeper"] = _ehf_person(table.get("timekeeper")) or ""
    extras = dict(mc.get("extras") or {})
    extras["officials"] = {}
    extras["hostTeamSignature"] = ""
    extras["guestTeamSignature"] = ""
    medic = dict(extras.get("medic") or {})
    medic["signature"] = ""
    extras["medic"] = medic
    extras["detailedRefereeNotes"] = False
    mc["extras"] = extras
    out["matchConfig"] = mc
    return out
