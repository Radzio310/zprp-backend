"""Pobieranie z YouTube (yt-dlp) w OSOBNYM procesie (16.12.2026).

Dotąd yt-dlp pracował w wątku procesu serwera (`asyncio.to_thread`). yt-dlp to czysty Python (fragmenty HLS/DASH,
4 równoległe pobierania, przy transmisji `live_from_start`) i przez całą kopię trzymał GIL - pętla zdarzeń dostawała
go co kilka milisekund, więc KAŻDE żądanie do BAZY (nawet `/health`) czekało od setek milisekund do kilku sekund,
a część aplikacji kończyła się „Połączenie trwa zbyt długo”. W wieczory meczowe (automatyczne kopie transmisji)
serwer był wolny godzinami.

Teraz serwer uruchamia `python -m app.yt_fetch` (niski priorytet, `nice`), podaje zadanie przez stdin (JSON), a dziecko
odsyła na stdout wiersze `@@yt {json}`: postęp (`live`), wpisy logu (`log`), wynik (`done`) albo błąd (`error`).
Rodzic tylko czyta potok (bez GIL-a w pętli) i przekłada postęp na stan kopii. Anulowanie = zakończenie procesu.
Moduł importuje wyłącznie lekkie reguły (`mentor_youtube_copy_rules`), żeby dziecko nie ładowało aplikacji ani bazy.
"""

from __future__ import annotations

import json
import logging
import os
import select
import subprocess
import sys
import time
from typing import Any, Callable, Dict, List, Optional

from app import mentor_youtube_copy_rules as Y

logger = logging.getLogger("app.mentor_youtube_copy")
MARK = "@@yt "
#: Dziecko ustępuje serwerowi procesor (ffmpeg uruchamiany przez yt-dlp dziedziczy priorytet).
NICE = 10
#: Co ile najczęściej dziecko odsyła postęp (hook yt-dlp woła się przy każdym kawałku fragmentu).
LIVE_EVERY_S = 0.5
CANCEL_GRACE_S = 10.0


def _s(value: Any) -> str:
    return "" if value is None else str(value).strip()


# ─── Dziecko (osobny proces) ────────────────────────────────────────────────


def js_runtimes() -> Optional[Dict[str, Dict[str, str]]]:
    """yt-dlp potrzebuje silnika JS do podpisów YouTube: deno z paczki PyPI (`yt-dlp[deno]`), inaczej domyślne szukanie w PATH."""
    try:
        import deno  # type: ignore

        path = deno.find_deno_bin()
        if path and os.path.exists(path):
            return {"deno": {"path": path}}
    except Exception:  # noqa: BLE001
        pass
    return None


def until_head(info: Dict[str, Any]) -> None:
    """Trwająca transmisja: fragmenty od początku do tego, który YouTube ma teraz, i koniec (bez czekania, aż
    transmisja się skończy). yt-dlp z `live_from_start` daje generator fragmentów odświeżany do końca transmisji."""

    def cut(gen: Any) -> Any:
        def run(ctx: Any) -> Any:
            for fragment in gen(ctx):
                yield fragment
                if Y.at_head(fragment):
                    return

        return run

    for fmt in info.get("formats") or []:
        if callable(fmt.get("fragments")):
            fmt["fragments"] = cut(fmt["fragments"])


def result_path(info: Dict[str, Any], folder: str) -> Optional[str]:
    for item in info.get("requested_downloads") or []:
        path = item.get("filepath") or item.get("_filename")
        if path and os.path.exists(path):
            return path
    found = [os.path.join(folder, n) for n in os.listdir(folder) if n.startswith("source.") and not n.endswith((".part", ".ytdl"))]
    found = [p for p in found if os.path.isfile(p)]
    return max(found, key=os.path.getsize) if found else None


def fetch(url: str, folder: str, proxy: Optional[str], cookiefile: Optional[str], *,
          on_live: Callable[[str, Optional[float], Dict[str, Any]], None], on_log: Callable[[str, str], None]) -> Dict[str, Any]:
    """Pobiera film (1080p) do `folder`. Zwraca {path, title}. Błędy jako `Y.CopyError`. Woła się w dziecku."""
    import yt_dlp  # type: ignore
    from yt_dlp.utils import DownloadError  # type: ignore

    parts: Dict[str, Any] = {}
    expected: List[Any] = []
    via = bool(proxy)

    def hook(d: Dict[str, Any]) -> None:
        fid = _s((d.get("info_dict") or {}).get("format_id")) or _s(d.get("filename"))
        got = float(d.get("downloaded_bytes") or 0)
        total = float(d.get("total_bytes") or d.get("total_bytes_estimate") or 0)
        parts[fid] = (got, total)
        fraction = Y.download_fraction(parts, expected)
        whole = sum(size for _fid, size in expected) or sum(t for _g, t in parts.values()) or None
        done = sum(g for g, _t in parts.values())
        speed = d.get("speed")
        eta = d.get("eta")
        if fraction is not None and speed and whole:
            eta = max(0, int((whole - done) / max(1.0, float(speed))))
        on_live("downloading", fraction, {"speed_bps": int(speed) if speed else None, "eta_s": int(eta) if eta is not None else None,
                                          "downloaded_bytes": int(done), "total_bytes": int(whole) if whole else None, "via_proxy": via})

    def post_hook(d: Dict[str, Any]) -> None:
        if d.get("status") == "started" and d.get("postprocessor") in ("Merger", "FFmpegMerger", "MoveFiles"):
            on_live("finishing", 0.0, {"speed_bps": None, "eta_s": None, "via_proxy": via})

    class YtLogger:
        def debug(self, msg: str) -> None:
            pass

        def info(self, msg: str) -> None:
            pass

        def warning(self, msg: str) -> None:
            on_log("info", f"yt-dlp: {msg}")

        def error(self, msg: str) -> None:
            on_log("warning", f"yt-dlp: {msg}")

    opts: Dict[str, Any] = {
        "format": Y.FORMAT, "merge_output_format": "mp4", "outtmpl": os.path.join(folder, "source.%(ext)s"),
        "noplaylist": True, "quiet": True, "no_warnings": True, "noprogress": True, "logger": YtLogger(),
        "progress_hooks": [hook], "postprocessor_hooks": [post_hook], "concurrent_fragment_downloads": 4,
        "retries": 5, "fragment_retries": 10, "socket_timeout": 30, "continuedl": False, "overwrites": True,
        "cachedir": os.path.join(folder, ".cache"),
        # 28.11.2026: trwająca transmisja kopiuje się od początku do teraz (`until_head`), nie od chwili pobrania.
        "live_from_start": True,
    }
    if proxy:
        opts["proxy"] = proxy
    if cookiefile:
        opts["cookiefile"] = cookiefile
    runtimes = js_runtimes()
    if runtimes:
        opts["js_runtimes"] = runtimes
    on_live("connecting", 0.0, {"via_proxy": via})
    with yt_dlp.YoutubeDL(opts) as ydl:
        try:
            info = ydl.extract_info(url, download=False)
        except DownloadError as exc:
            raise Y.CopyError(*Y.classify(exc, via_proxy=via)) from exc
        Y.check_info(info, time.time())
        if Y.is_live(info):
            until_head(info)
        expected.extend((_s(f.get("format_id")), float(f.get("filesize") or f.get("filesize_approx") or 0))
                        for f in Y.chosen_formats(info))
        on_live("downloading", 0.0, {"total_bytes": Y.expected_bytes(info) or None, "via_proxy": via})
        try:
            done = ydl.process_ie_result(info, download=True)
        except DownloadError as exc:
            raise Y.CopyError(*Y.classify(exc, via_proxy=via)) from exc
    path = result_path(done or info, folder)
    if not path:
        raise Y.CopyError("FAILED", Y.MESSAGES["FAILED"])
    return {"path": path, "title": (done or info).get("title") or info.get("title")}


def _child_main() -> int:
    out = sys.stdout
    sys.stdout = sys.stderr  # cokolwiek innego wypisze yt-dlp, nie miesza się z protokołem

    def emit(item: Dict[str, Any]) -> None:
        out.write(MARK + json.dumps(item, ensure_ascii=False, default=str) + "\n")
        out.flush()

    try:
        os.nice(NICE)
    except Exception:  # noqa: BLE001 - brak uprawnień: pracujemy z bieżącym priorytetem
        pass
    job = json.loads(sys.stdin.readline() or "{}")
    last = {"t": 0.0, "phase": None}

    def on_live(phase: str, fraction: Optional[float], extra: Dict[str, Any]) -> None:
        now = time.monotonic()
        if phase == last["phase"] and now - last["t"] < LIVE_EVERY_S:
            return
        last.update(t=now, phase=phase)
        emit({"t": "live", "phase": phase, "fraction": fraction, "extra": extra})

    try:
        result = fetch(job["url"], job["folder"], job.get("proxy"), job.get("cookiefile"), on_live=on_live,
                       on_log=lambda level, msg: emit({"t": "log", "level": level, "msg": msg}))
        emit({"t": "done", **result})
        return 0
    except Y.CopyError as exc:
        emit({"t": "error", "code": exc.code, "message": exc.message})
        return 0
    except Exception as exc:  # noqa: BLE001
        emit({"t": "error", "code": "FAILED", "message": Y.MESSAGES["FAILED"], "detail": repr(exc)[:400]})
        return 1


# ─── Rodzic (proces serwera, wątek z `asyncio.to_thread`) ───────────────────


def _repo_root() -> str:
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run_isolated(url: str, folder: str, proxy: Optional[str], cookiefile: Optional[str], *,
                 on_live: Callable[[str, Optional[float], Dict[str, Any]], None],
                 cancelled: Callable[[], bool], label: str = "") -> Dict[str, Any]:
    """Uruchamia pobieranie w osobnym procesie i czeka (blokująco - wołać przez `asyncio.to_thread`).
    Zwraca {path, info:{title}} jak dawne `_download`; błędy jako `Y.CopyError`."""
    stderr_path = os.path.join(folder, ".yt-fetch.log")
    with open(stderr_path, "wb") as err:
        proc = subprocess.Popen([sys.executable, "-m", "app.yt_fetch"], cwd=_repo_root(), stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=err, close_fds=True)
    try:
        assert proc.stdin is not None and proc.stdout is not None
        proc.stdin.write((json.dumps({"url": url, "folder": folder, "proxy": proxy, "cookiefile": cookiefile}) + "\n").encode())
        proc.stdin.close()
        fd = proc.stdout.fileno()
        buf = b""
        outcome: Optional[Dict[str, Any]] = None
        while True:
            if cancelled():
                _stop(proc)
                raise Y.CopyError("CANCELLED", Y.MESSAGES["CANCELLED"])
            ready, _w, _x = select.select([fd], [], [], 0.5)
            if not ready:
                continue
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                item = _parse(line)
                if item is None:
                    continue
                if item.get("t") == "live":
                    on_live(_s(item.get("phase")) or "downloading", item.get("fraction"), dict(item.get("extra") or {}))
                elif item.get("t") == "log":
                    (logger.warning if item.get("level") == "warning" else logger.info)("%s %s", label, _s(item.get("msg"))[:500])
                elif item.get("t") in ("done", "error"):
                    outcome = item
        proc.wait(timeout=30)
        if outcome and outcome.get("t") == "done" and outcome.get("path"):
            return {"path": outcome["path"], "info": {"title": outcome.get("title")}}
        if outcome and outcome.get("t") == "error":
            if outcome.get("detail"):
                logger.warning("kopia YouTube %s: proces pobierania: %s", label, outcome["detail"])
            raise Y.CopyError(_s(outcome.get("code")) or "FAILED", _s(outcome.get("message")) or Y.MESSAGES["FAILED"])
        logger.warning("kopia YouTube %s: proces pobierania zakończył się bez wyniku (kod %s): %s", label, proc.returncode,
                       _tail(stderr_path))
        raise Y.CopyError("FAILED", Y.MESSAGES["FAILED"])
    finally:
        if proc.poll() is None:
            _stop(proc)


def _parse(line: bytes) -> Optional[Dict[str, Any]]:
    text = line.decode("utf-8", "replace").strip()
    if not text.startswith(MARK):
        return None
    try:
        item = json.loads(text[len(MARK):])
    except ValueError:
        return None
    return item if isinstance(item, dict) else None


def _stop(proc: "subprocess.Popen[bytes]") -> None:
    proc.terminate()
    try:
        proc.wait(timeout=CANCEL_GRACE_S)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=10)


def _tail(path: str, size: int = 800) -> str:
    try:
        with open(path, "rb") as handle:
            handle.seek(max(0, os.path.getsize(path) - size))
            return handle.read().decode("utf-8", "replace")
    except OSError:
        return ""


if __name__ == "__main__":
    sys.exit(_child_main())
