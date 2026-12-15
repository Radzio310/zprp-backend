# app/scorekeeper_table.py
#
# Sedziowie stolikowi meczu Scorekeepera (czyste, bez bazy).

from __future__ import annotations

from typing import Any, Dict, List, Optional


TABLE_ROLES = (("secretary", "scorekeeper"), ("timekeeper", "timekeeper"))


def table_from(report_table: Any, duty_people: Optional[List[Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
    """Sędziowie stolikowi meczu: sekretarz i mierzący czas (czyste - test bez sieci).

    Najpierw podpisy z protokołu EHF (po meczu), potem obsada stolikowa z arkusza
    koordynatora (przed meczem). Brak osoby = brak wiersza, nic nie zgadujemy."""
    from app.zprp_public import event_catalog as CAT

    rep = report_table if isinstance(report_table, dict) else {}
    duty = {str(p.get("function") or ""): str(p.get("name") or "").strip() for p in duty_people or [] if isinstance(p, dict)}
    out: List[Dict[str, Any]] = []
    for role, duty_fn in TABLE_ROLES:
        p = rep.get(role)
        if isinstance(p, dict) and str(p.get("name") or "").strip():
            code = str(p.get("nation") or "").strip().upper() or None
            out.append({"role": role, "name": str(p["name"]).strip(), "nation": code,
                        "iso2": CAT.nation(code)[1] if code else None, "source": "ehf"})
        elif duty.get(duty_fn):
            out.append({"role": role, "name": duty[duty_fn], "nation": None, "iso2": None, "source": "duty"})
    return out
