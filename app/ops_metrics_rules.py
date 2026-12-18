"""Metryki ruchu serwera (czysta logika, bez bazy i bez FastAPI).

Liczniki żyją w pamięci procesu (jedna instancja na Railway), a raz na minutę
``drain()`` oddaje gotowy wiersz do zapisu w ``ops_metrics_minute``. Żądanie
nigdy nie dotyka bazy: tu jest tylko podbicie kilku liczb w słownikach.

Bez danych osobowych: zapisujemy szablon trasy (``/matches/{id}``), klasę klienta
i czas. Żadnych adresów IP, nagłówków autoryzacji ani parametrów zapytania.
"""

from __future__ import annotations

import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Sequence

#: Górne granice kubełków histogramu opóźnień (ms); ostatni kubełek = powyżej ostatniej granicy.
BOUNDS_MS: Sequence[int] = (5, 10, 25, 50, 100, 150, 250, 400, 600, 1000, 1500, 2500, 4000, 8000)
CLIENTS = ("baza", "beach", "web", "other")
RETENTION_DAYS = 35
MAX_ROUTES_PER_MINUTE = 40
#: Ścieżki, których nie liczymy (sam pomiar i sondy uptime).
SKIP_PATHS = frozenset({"/health", "/healthz", "/favicon.ico"})
OVERFLOW_ROUTE = "(inne)"

_WEB_ORIGINS = ("bazapodreka.app", "bazaapp.online", "vercel.app", "localhost", "127.0.0.1")
_NATIVE_UA = ("okhttp", "cfnetwork", "expo", "dalvik", "reactnative", "react-native")


def empty_hist() -> List[int]:
    return [0] * (len(BOUNDS_MS) + 1)


def bucket_index(ms: float) -> int:
    for i, bound in enumerate(BOUNDS_MS):
        if ms <= bound:
            return i
    return len(BOUNDS_MS)


def quantile_ms(hist: Sequence[int], q: float, max_ms: Optional[float] = None) -> Optional[float]:
    """Górna granica kubełka, w którym leży kwantyl ``q`` (0..1). ``None`` dla pustego histogramu."""
    total = sum(hist)
    if total <= 0:
        return None
    target = max(1, int(q * total + 0.9999))
    seen = 0
    for i, n in enumerate(hist):
        seen += n
        if seen >= target:
            if i < len(BOUNDS_MS):
                return float(BOUNDS_MS[i])
            return float(max_ms) if max_ms else float(BOUNDS_MS[-1])
    return float(BOUNDS_MS[-1])


def merge_hist(a: List[int], b: Sequence[int]) -> List[int]:
    for i, n in enumerate(b[: len(a)]):
        a[i] += int(n)
    return a


def classify_client(path: str, headers: Mapping[str, str]) -> str:
    """BAZA / Beach / web / other z trasy i nagłówków (klucze nagłówków małymi literami)."""
    if path.startswith("/beach"):
        return "beach"
    origin = (headers.get("origin") or headers.get("referer") or "").lower()
    if origin and any(host in origin for host in _WEB_ORIGINS):
        return "web"
    ua = (headers.get("user-agent") or "").lower()
    if any(token in ua for token in _NATIVE_UA) or headers.get("x-baza-key") or headers.get("x-app-version"):
        return "baza"
    if ua.startswith("mozilla"):
        return "web"
    return "other"


def minute_floor(moment: datetime) -> datetime:
    moment = moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).replace(second=0, microsecond=0)


class Collector:
    """Liczniki bieżącej minuty. Bezpieczny wątkowo (zwykły ``Lock``, sekcje są bardzo krótkie)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._reset()

    def _reset(self) -> None:
        self.requests = 0
        self.s2xx = 0
        self.s3xx = 0
        self.s4xx = 0
        self.s5xx = 0
        self.sum_ms = 0.0
        self.max_ms = 0.0
        self.hist = empty_hist()
        self.clients: Dict[str, int] = {c: 0 for c in CLIENTS}
        #: szablon -> [liczba, błędy 4xx+5xx, suma_ms, max_ms, histogram]
        self.routes: Dict[str, List[Any]] = {}

    def record(self, route: str, status: int, ms: float, client: str) -> None:
        idx = bucket_index(ms)
        with self._lock:
            self.requests += 1
            if status >= 500:
                self.s5xx += 1
            elif status >= 400:
                self.s4xx += 1
            elif status >= 300:
                self.s3xx += 1
            else:
                self.s2xx += 1
            self.sum_ms += ms
            self.max_ms = max(self.max_ms, ms)
            self.hist[idx] += 1
            self.clients[client if client in self.clients else "other"] += 1
            row = self.routes.get(route)
            if row is None:
                row = self.routes[route] = [0, 0, 0.0, 0.0, empty_hist()]
            row[0] += 1
            if status >= 400:
                row[1] += 1
            row[2] += ms
            row[3] = max(row[3], ms)
            row[4][idx] += 1

    def drain(self) -> Optional[Dict[str, Any]]:
        """Oddaje wiersz minuty i zeruje liczniki. ``None``, gdy nic nie przyszło."""
        with self._lock:
            if not self.requests:
                return None
            routes = self.routes
            row: Dict[str, Any] = {
                "requests": self.requests, "s2xx": self.s2xx, "s3xx": self.s3xx, "s4xx": self.s4xx, "s5xx": self.s5xx,
                "sum_ms": round(self.sum_ms, 1), "max_ms": round(self.max_ms, 1),
                "hist": self.hist, "clients": self.clients,
            }
            self._reset()
        row["routes"] = cap_routes(routes)
        return row


def cap_routes(routes: Mapping[str, List[Any]], limit: int = MAX_ROUTES_PER_MINUTE) -> Dict[str, List[Any]]:
    """Zostawia ``limit`` najbardziej obciążonych tras, resztę zlewa do ``(inne)``."""
    ordered = sorted(routes.items(), key=lambda kv: kv[1][0], reverse=True)
    kept = {k: _round_route(v) for k, v in ordered[:limit]}
    rest = ordered[limit:]
    if rest:
        agg: List[Any] = [0, 0, 0.0, 0.0, empty_hist()]
        for _, v in rest:
            agg[0] += v[0]
            agg[1] += v[1]
            agg[2] += v[2]
            agg[3] = max(agg[3], v[3])
            merge_hist(agg[4], v[4])
        kept[OVERFLOW_ROUTE] = _round_route(agg)
    return kept


def _round_route(v: Sequence[Any]) -> List[Any]:
    return [int(v[0]), int(v[1]), round(float(v[2]), 1), round(float(v[3]), 1), list(v[4])]


# ─── Odczyt: zbiorczo z wierszy minut ───────────────────────────────────────

RANGES: Dict[str, Dict[str, int]] = {
    #: zakres -> {godziny wstecz, szerokość kubełka w minutach}
    "24h": {"hours": 24, "bucket_min": 15},
    "7d": {"hours": 24 * 7, "bucket_min": 60},
    "30d": {"hours": 24 * 30, "bucket_min": 360},
}


def bucket_start(ts: datetime, bucket_min: int) -> datetime:
    ts = minute_floor(ts)
    epoch_min = int(ts.timestamp() // 60)
    return datetime.fromtimestamp((epoch_min // bucket_min) * bucket_min * 60, tz=timezone.utc)


def _client_counts(raw: Any) -> Dict[str, int]:
    out = {c: 0 for c in CLIENTS}
    if isinstance(raw, Mapping):
        for c in CLIENTS:
            out[c] = int(raw.get(c) or 0)
    return out


def aggregate(rows: Sequence[Mapping[str, Any]], range_key: str, now: Optional[datetime] = None,
              top_n: int = 15) -> Dict[str, Any]:
    """Z wierszy ``ops_metrics_minute`` robi {range, buckets, totals, top_routes}."""
    spec = RANGES[range_key]
    now = minute_floor(now or datetime.now(timezone.utc))
    width = spec["bucket_min"]
    first = bucket_start(now - _hours(spec["hours"]), width)
    slots: Dict[datetime, Dict[str, Any]] = {}
    cursor = first
    while cursor <= now:
        slots[cursor] = {"requests": 0, "e4": 0, "e5": 0, "hist": empty_hist(), "max": 0.0, "clients": {c: 0 for c in CLIENTS}}
        cursor += _minutes(width)
    total_hist = empty_hist()
    totals = {"requests": 0, "errors_4xx": 0, "errors_5xx": 0, "max_ms": 0.0, "sum_ms": 0.0}
    routes: Dict[str, List[Any]] = {}
    for r in rows:
        ts = r["ts"]
        slot = slots.get(bucket_start(ts, width))
        if slot is None:
            continue
        hist = _hist(r.get("hist_json"))
        slot["requests"] += int(r.get("requests") or 0)
        slot["e4"] += int(r.get("s4xx") or 0)
        slot["e5"] += int(r.get("s5xx") or 0)
        slot["max"] = max(slot["max"], float(r.get("max_ms") or 0))
        merge_hist(slot["hist"], hist)
        for c, n in _client_counts(r.get("clients_json")).items():
            slot["clients"][c] += n
        merge_hist(total_hist, hist)
        totals["requests"] += int(r.get("requests") or 0)
        totals["errors_4xx"] += int(r.get("s4xx") or 0)
        totals["errors_5xx"] += int(r.get("s5xx") or 0)
        totals["sum_ms"] += float(r.get("sum_ms") or 0)
        totals["max_ms"] = max(totals["max_ms"], float(r.get("max_ms") or 0))
        rj = r.get("routes_json")
        if isinstance(rj, Mapping):
            for name, v in rj.items():
                if not isinstance(v, (list, tuple)) or len(v) < 5:
                    continue
                cur = routes.setdefault(name, [0, 0, 0.0, 0.0, empty_hist()])
                cur[0] += int(v[0])
                cur[1] += int(v[1])
                cur[2] += float(v[2])
                cur[3] = max(cur[3], float(v[3]))
                merge_hist(cur[4], _hist(v[4]))
    buckets = []
    for start in sorted(slots):
        s = slots[start]
        buckets.append({
            "ts": start.isoformat().replace("+00:00", "Z"), "requests": s["requests"],
            "errors_4xx": s["e4"], "errors_5xx": s["e5"],
            "p50_ms": quantile_ms(s["hist"], 0.5, s["max"]), "p95_ms": quantile_ms(s["hist"], 0.95, s["max"]),
            "by_client": s["clients"],
        })
    n = totals["requests"]
    totals_out = {
        "requests": n, "errors_4xx": totals["errors_4xx"], "errors_5xx": totals["errors_5xx"],
        "p50_ms": quantile_ms(total_hist, 0.5, totals["max_ms"]), "p95_ms": quantile_ms(total_hist, 0.95, totals["max_ms"]),
        "avg_ms": round(totals["sum_ms"] / n, 1) if n else None,
        "error_rate": round((totals["errors_5xx"]) / n, 5) if n else None,
    }
    top = sorted(routes.items(), key=lambda kv: kv[1][0], reverse=True)[:top_n]
    top_routes = [{"route": k, "count": v[0], "p95_ms": quantile_ms(v[4], 0.95, v[3]), "errors": v[1]} for k, v in top]
    return {"range": range_key, "buckets": buckets, "totals": totals_out, "top_routes": top_routes}


def _hours(h: int):
    from datetime import timedelta
    return timedelta(hours=h)


def _minutes(m: int):
    from datetime import timedelta
    return timedelta(minutes=m)


def _hist(raw: Any) -> List[int]:
    out = empty_hist()
    if isinstance(raw, (list, tuple)):
        for i, n in enumerate(raw[: len(out)]):
            out[i] = int(n or 0)
    return out
