#!/usr/bin/env python3
"""
External backup: PostgreSQL (pg_dump) + uploads directory → Cloudflare R2 (S3-compatible).

Usage:
  python scripts/backup_external.py

Required env vars:
  DATABASE_URL, BACKUP_S3_ENDPOINT, BACKUP_S3_BUCKET,
  BACKUP_S3_ACCESS_KEY_ID, BACKUP_S3_SECRET_ACCESS_KEY

Optional env vars:
  BACKUP_S3_REGION          (default: auto)
  BACKUP_S3_PREFIX          (default: backups)
  BACKUP_FILES_DIR          (default: $RAILWAY_VOLUME_MOUNT_PATH - cały volume: static/, private/ ...)
  BACKUP_UPLOADS_DIR        (stara zmienna; katalog poza volume jest dokładany do archiwum,
                             a bez volume to jedyny katalog plików)
  BACKUP_RETENTION_DAYS     (default: 14, kopie dzienne)
  BACKUP_RETENTION_WEEKS    (default: 8, kopie niedzielne w weekly/)
  BACKUP_RETENTION_MONTHS   (default: 12, kopie z 1. dnia miesiąca w monthly/)
  BACKUP_NOTIFY_WEBHOOK_URL (Discord or Slack webhook URL)
"""

from __future__ import annotations

import gzip
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

# Uruchomiony jako skrypt (`python scripts/backup_external.py`) nie widzi pakietu `app`,
# a status kopii zapisuje przez app.backup_status_tables. Dokładamy katalog projektu.
_ROOT = str(Path(__file__).resolve().parents[1])
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

logger = logging.getLogger("backup_external")

REQUIRED_ENVS = [
    "DATABASE_URL",
    "BACKUP_S3_ENDPOINT",
    "BACKUP_S3_BUCKET",
    "BACKUP_S3_ACCESS_KEY_ID",
    "BACKUP_S3_SECRET_ACCESS_KEY",
]

TMP_DIR = "/tmp/backups"


# ─── helpers ────────────────────────────────────────────────────────────────

def _human_size(path: str) -> str:
    size = os.path.getsize(path)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def _normalize_db_url(url: str) -> str:
    """Strip async driver prefixes — pg_dump needs plain postgresql://."""
    return (
        url.replace("postgresql+asyncpg://", "postgresql://")
           .replace("postgres://", "postgresql://")
    )


def _validate_envs() -> None:
    missing = [k for k in REQUIRED_ENVS if not os.getenv(k)]
    if missing:
        logger.error("Missing required env vars: %s", ", ".join(missing))
        sys.exit(1)


def _send_webhook(url: str, message: str, success: bool) -> None:
    try:
        color = 3066993 if success else 15158332  # green / red
        if "hooks.slack.com" in url:
            payload = {"text": message}
        else:
            title = "✅ Backup — sukces" if success else "❌ Backup — błąd"
            payload = {"embeds": [{"title": title, "description": message, "color": color}]}
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url, data=data, headers={
                "Content-Type": "application/json",
                "User-Agent": "BAZA-Backup/1.0 (zprp-backend)",
            }
        )
        urllib.request.urlopen(req, timeout=10)
    except Exception as exc:
        logger.warning("Webhook send failed: %s", exc)


# ─── weryfikacja i narzędzia ─────────────────────────────────────────────────

#: Katalogi pomijane w archiwum plików (tymczasowe/cache), po nazwie katalogu na dowolnej głębokości.
EXCLUDED_DIR_NAMES = frozenset({"lost+found", "tmp", "temp", ".tmp", "cache", ".cache", "__pycache__"})

CHUNK = 1024 * 1024


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def _major(version: str) -> Optional[int]:
    m = re.search(r"(\d+)(?:\.\d+)?", version or "")
    return int(m.group(1)) if m else None


def _pg_dump_version() -> str:
    try:
        out = subprocess.run(["pg_dump", "--version"], capture_output=True, timeout=30).stdout
        return out.decode(errors="replace").strip()  # "pg_dump (PostgreSQL) 16.4 (Debian ...)"
    except Exception as exc:  # noqa: BLE001
        logger.warning("Nie udało się odczytać wersji pg_dump: %s", exc)
        return ""


def _server_version(database_url: str) -> str:
    try:
        import psycopg2
        conn = psycopg2.connect(_normalize_db_url(database_url), connect_timeout=15)
        try:
            with conn.cursor() as cur:
                cur.execute("SHOW server_version")
                return str(cur.fetchone()[0])
        finally:
            conn.close()
    except Exception as exc:  # noqa: BLE001
        logger.warning("Nie udało się odczytać SHOW server_version: %s", exc)
        return ""


def _version_warning(client_version: str, server_version: str) -> Optional[str]:
    m = re.search(r"\)\s*(\d+)", client_version or "") or re.search(r"(\d+)", client_version or "")
    cm = int(m.group(1)) if m else None
    sm = _major(server_version)
    # Nowszy pg_dump poprawnie zrzuca starszy serwer; problemem jest tylko starszy klient.
    if cm is not None and sm is not None and cm < sm:
        return f"UWAGA: pg_dump ({cm}) jest starszy od serwera ({sm}), kopia może się nie udać"
    return None


def verify_dump(dump_path: str) -> int:
    """`pg_restore --list` na dumpie: zwraca liczbę wpisów TABLE DATA (musi być > 0)."""
    result = subprocess.run(
        ["pg_restore", "--list", dump_path], capture_output=True, timeout=300
    )
    if result.returncode != 0:
        err = result.stderr.decode(errors="replace").strip()
        raise RuntimeError(f"weryfikacja dumpa: pg_restore --list zwrócił {result.returncode}: {err}")
    text = result.stdout.decode(errors="replace")
    n = sum(1 for line in text.splitlines() if not line.startswith(";") and " TABLE DATA " in line)
    if n <= 0:
        raise RuntimeError("weryfikacja dumpa: brak wpisów TABLE DATA (pusty dump)")
    return n


def verify_tar(tar_path: str) -> int:
    """Test integralności tar.gz: czyta cały strumień (CRC gzip) i każdy plik. Zwraca liczbę plików."""
    files = 0
    with tarfile.open(tar_path, "r:gz") as tar:
        for member in tar:
            if member.isfile():
                fh = tar.extractfile(member)
                if fh is not None:
                    while fh.read(CHUNK):
                        pass
                files += 1
    return files


# ─── backup steps ────────────────────────────────────────────────────────────

def _backup_postgres(tmp_dir: str, database_url: str) -> tuple[str, int]:
    """pg_dump → weryfikacja (`pg_restore --list`) → gzip. Zwraca (ścieżka .dump.gz, wpisy TABLE DATA)."""
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d_%H-%M-%S")
    dump_path = os.path.join(tmp_dir, f"postgres_{ts}.dump")
    gz_path = dump_path + ".gz"
    pg_url = _normalize_db_url(database_url)

    logger.info("pg_dump → %s", dump_path)
    with open(dump_path, "wb") as dump_fh:
        result = subprocess.run(
            ["pg_dump", "--format=custom", "--no-owner", "--no-acl", pg_url],
            stdout=dump_fh,
            stderr=subprocess.PIPE,
            timeout=600,
        )
    if result.returncode != 0:
        err = result.stderr.decode(errors="replace").strip()
        raise RuntimeError(f"pg_dump exited {result.returncode}: {err}")

    table_data = verify_dump(dump_path)
    logger.info("Dump zweryfikowany: %d wpisów TABLE DATA", table_data)

    logger.info("Compressing dump → %s", gz_path)
    with open(dump_path, "rb") as f_in, gzip.open(gz_path, "wb", compresslevel=6) as f_out:
        shutil.copyfileobj(f_in, f_out)
    os.remove(dump_path)

    logger.info("DB backup ready: %s  (%s)", gz_path, _human_size(gz_path))
    return gz_path, table_data


def collect_roots(volume: str, files_dir: str, uploads_dir: str) -> list[tuple[str, str]]:
    """Katalogi do archiwum jako (ścieżka, nazwa w archiwum).

    Cały volume jako `volume/`. Stara zmienna BACKUP_UPLOADS_DIR: gdy leży poza volume, dochodzi
    jako `uploads/`, a bez volume jest jedynym katalogiem (tak jak przed zmianą)."""
    roots: list[tuple[str, str]] = []
    main_dir = files_dir or volume
    if main_dir and os.path.isdir(main_dir):
        roots.append((main_dir, "volume"))
    if uploads_dir and os.path.isdir(uploads_dir):
        up = os.path.realpath(uploads_dir)
        inside = any(os.path.commonpath([up, os.path.realpath(r)]) == os.path.realpath(r) for r, _ in roots)
        if not inside:
            roots.append((uploads_dir, "uploads"))
    return roots


def _add_tree(tar: tarfile.TarFile, root: str, arcname: str) -> tuple[int, int, int]:
    """Dodaje drzewo plik po pliku (zniknięty w trakcie plik nie przerywa kopii).
    Zwraca (pliki, bajty, pominięte)."""
    files = size = skipped = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDED_DIR_NAMES]
        rel = os.path.relpath(dirpath, root)
        base = arcname if rel == "." else f"{arcname}/{rel.replace(os.sep, '/')}"
        try:
            tar.add(dirpath, arcname=base, recursive=False)
        except OSError as exc:
            logger.warning("Pominięto katalog %s: %s", dirpath, exc)
            skipped += 1
            continue
        for name in filenames:
            full = os.path.join(dirpath, name)
            try:
                if os.path.islink(full):
                    continue
                st = os.stat(full)
                tar.add(full, arcname=f"{base}/{name}", recursive=False)
                files += 1
                size += st.st_size
            except (OSError, tarfile.TarError) as exc:
                logger.warning("Pominięto plik %s: %s", full, exc)
                skipped += 1
    return files, size, skipped


def _backup_files(tmp_dir: str, roots: list[tuple[str, str]]) -> Optional[tuple[str, int, int]]:
    """Tworzy .tar.gz katalogów z `roots`, weryfikuje. Zwraca (ścieżka, pliki, bajty) lub None."""
    if not roots:
        logger.warning("Brak katalogu plików do kopii (volume/BACKUP_UPLOADS_DIR) - pomijam archiwum")
        return None

    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d_%H-%M-%S")
    tar_path = os.path.join(tmp_dir, f"uploads_{ts}.tar.gz")

    logger.info("Creating files archive → %s  (source: %s)", tar_path, ", ".join(r for r, _ in roots))
    total_files = total_bytes = total_skipped = 0
    with tarfile.open(tar_path, "w:gz", compresslevel=6) as tar:
        for root, arc in roots:
            f, b, sk = _add_tree(tar, root, arc)
            total_files += f
            total_bytes += b
            total_skipped += sk
    if total_skipped:
        logger.warning("Archiwum plików: pominięto %d pozycji (zniknęły lub nieczytelne)", total_skipped)

    verified_files = verify_tar(tar_path)
    if verified_files < 1 and total_files > 0:
        raise RuntimeError("weryfikacja archiwum plików: tar.gz bez plików")
    logger.info("Files backup ready: %s  (%s, %d plików)", tar_path, _human_size(tar_path), verified_files)
    return tar_path, verified_files, total_bytes


def _upload_to_s3(file_path: str, s3_key: str, s3_client: object, bucket: str,
                  metadata: Optional[dict] = None) -> str:
    """Wysyła plik z sha256 w metadanych obiektu. Zwraca sha256."""
    digest = _sha256(file_path)
    meta = {"sha256": digest, **(metadata or {})}
    logger.info("Uploading %s → s3://%s/%s (sha256 %s…)", os.path.basename(file_path), bucket, s3_key, digest[:12])
    s3_client.upload_file(  # type: ignore[attr-defined]
        file_path, bucket, s3_key, ExtraArgs={"Metadata": {k: str(v) for k, v in meta.items()}}
    )
    logger.info("Upload OK: %s", s3_key)
    return digest


def gfs_targets(now: datetime) -> list[str]:
    """Dodatkowe prefiksy GFS dla kopii z danego dnia (UTC): niedziela → weekly, 1. dzień → monthly."""
    out = []
    if now.weekday() == 6:
        out.append("weekly")
    if now.day == 1:
        out.append("monthly")
    return out


def _copy_gfs(s3_client: object, bucket: str, src_key: str, tiers: list[str]) -> list[str]:
    """Kopia serwerowa (copy) z daily/ do weekly/ i monthly/ - bez drugiego dumpa."""
    made: list[str] = []
    for tier in tiers:
        dst = src_key.replace("/daily/", f"/{tier}/", 1)
        try:
            s3_client.copy({"Bucket": bucket, "Key": src_key}, bucket, dst)  # type: ignore[attr-defined]
            logger.info("GFS: %s → %s", src_key, dst)
            made.append(dst)
        except Exception as exc:  # noqa: BLE001
            logger.warning("GFS: kopia %s → %s nieudana: %s", src_key, dst, exc)
    return made


def _is_locked_error(exc: Exception) -> bool:
    text = str(exc)
    return any(w in text for w in ("AccessDenied", "ObjectLocked", "Retention", "locked", "Locked", "403"))


def _apply_retention(
    s3_client: object, bucket: str, prefix: str, retention_days: int
) -> tuple[int, int]:
    """Usuwa obiekty starsze niż `retention_days`. Odmowa (Bucket Lock) nie przerywa:
    obiekt zostaje i będzie ponowiony następnej doby. Zwraca (usunięte, zablokowane)."""
    logger.info("Retention check (%d days) for prefix: %s", retention_days, prefix)
    cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
    deleted = locked = 0
    paginator = s3_client.get_paginator("list_objects_v2")  # type: ignore[attr-defined]
    for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            if obj["LastModified"] < cutoff:
                try:
                    s3_client.delete_object(Bucket=bucket, Key=obj["Key"])  # type: ignore[attr-defined]
                    logger.info("Deleted expired: %s", obj["Key"])
                    deleted += 1
                except Exception as exc:  # noqa: BLE001
                    if _is_locked_error(exc):
                        logger.info("Retention: %s zablokowany (Bucket Lock), zostaje", obj["Key"])
                        locked += 1
                    else:
                        logger.warning("Retention: nie usunięto %s: %s", obj["Key"], exc)
    if deleted:
        logger.info("Retention: deleted %d expired object(s)", deleted)
    return deleted, locked


# ─── status ostatniej kopii ──────────────────────────────────────────────────

def _scrub(text: str, secrets: list[str]) -> str:
    """Skraca błąd do postaci bezpiecznej publicznie: bez adresów, haseł i kluczy."""
    for sec in secrets:
        if sec and len(sec) >= 4:
            text = text.replace(sec, "***")
    text = re.sub(r"[a-zA-Z][a-zA-Z0-9+.-]*://\S+", "<url>", text)
    return " ".join(text.split())[:200]


def record_status(database_url: str, **fields: object) -> None:
    """Zapis wyniku do tabeli `backup_status` (wiersz id=1). Błąd zapisu nie psuje kopii."""
    try:
        from sqlalchemy import MetaData, create_engine, insert, select, update
        from app.backup_status_tables import define_tables

        engine = create_engine(_normalize_db_url(database_url))
        try:
            md = MetaData()
            table = define_tables(md)
            md.create_all(engine, checkfirst=True)
            with engine.begin() as conn:
                exists = conn.execute(select(table.c.id).where(table.c.id == 1)).first()
                if exists:
                    conn.execute(update(table).where(table.c.id == 1).values(**fields))
                else:
                    conn.execute(insert(table).values(id=1, **fields))
        finally:
            engine.dispose()
    except Exception as exc:  # noqa: BLE001
        logger.warning("Nie udało się zapisać statusu kopii: %s", exc)


# ─── main entry point ────────────────────────────────────────────────────────

def _todays_backup_exists(s3_client: object, bucket: str, prefix: str) -> bool:
    """Czy w R2 jest już dzisiejsza (UTC) kopia bazy.

    Znacznik „raz na dobę” w main.py żyje w pamięci procesu, więc przed tą zmianą kopia
    szła przy każdym starcie, czyli przy każdym wdrożeniu (86 w listopadzie 2026, zamiast 30).
    Każda to pg_dump całej bazy i skoki pamięci. Gdy listowanie się nie uda, robimy kopię
    jak dawniej: lepiej mieć dwie kopie niż żadnej.
    """
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    try:
        resp = s3_client.list_objects_v2(  # type: ignore[attr-defined]
            Bucket=bucket, Prefix=f"{prefix}/postgres/daily/postgres_{today}", MaxKeys=1
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("Nie udało się sprawdzić dzisiejszej kopii (%s) — robię kopię.", exc)
        return False
    return int(resp.get("KeyCount") or 0) > 0


def run_backup(force: bool = False) -> None:
    """
    Main entry point — called from main.py scheduler or directly as a script.
    Raises on failure (caller should handle and alert).
    Bez `force` pomija pracę, gdy dzisiejsza kopia bazy już jest w R2 (restart, wdrożenie).
    """
    t_start = time.monotonic()
    logger.info("=" * 60)
    logger.info("External backup starting (UTC: %s)", datetime.now(timezone.utc).isoformat())

    _validate_envs()

    database_url = os.environ["DATABASE_URL"]
    endpoint     = os.environ["BACKUP_S3_ENDPOINT"]
    region       = os.getenv("BACKUP_S3_REGION", "auto")
    bucket       = os.environ["BACKUP_S3_BUCKET"]
    access_key   = os.environ["BACKUP_S3_ACCESS_KEY_ID"]
    secret_key   = os.environ["BACKUP_S3_SECRET_ACCESS_KEY"]
    prefix       = os.getenv("BACKUP_S3_PREFIX", "backups").rstrip("/")
    retention    = int(os.getenv("BACKUP_RETENTION_DAYS", "14"))
    # Warstwy GFS: wiek graniczny nieco ponad nominał, żeby reguły Bucket Lock (60/370 dni)
    # nie kłóciły się z kodem: kod usuwa dopiero po upływie blokady.
    weeks        = int(os.getenv("BACKUP_RETENTION_WEEKS", "8"))
    months       = int(os.getenv("BACKUP_RETENTION_MONTHS", "12"))
    webhook_url  = os.getenv("BACKUP_NOTIFY_WEBHOOK_URL")
    secrets      = [database_url, access_key, secret_key, _normalize_db_url(database_url)]

    volume       = os.getenv("RAILWAY_VOLUME_MOUNT_PATH", "")
    roots = collect_roots(
        volume, os.getenv("BACKUP_FILES_DIR", ""), os.getenv("BACKUP_UPLOADS_DIR", "")
    )

    os.makedirs(TMP_DIR, exist_ok=True)

    import boto3  # imported here so the module loads even without boto3 installed
    s3 = boto3.client(
        "s3",
        endpoint_url=endpoint,
        region_name=region,
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
    )

    if not force and _todays_backup_exists(s3, bucket, prefix):
        logger.info("External backup: dzisiejsza kopia już jest w R2 — pomijam.")
        return

    now = datetime.now(timezone.utc)
    record_status(database_url, last_attempt_at=now)
    uploaded: list[str] = []
    notes: list[str] = []

    try:
        pg_dump_ver = _pg_dump_version()
        server_ver = _server_version(database_url)
        logger.info("Wersje: %s | serwer PostgreSQL %s", pg_dump_ver or "?", server_ver or "?")
        warn = _version_warning(pg_dump_ver, server_ver)
        if warn:
            logger.warning(warn)
            notes.append(warn)
        meta = {"pg_dump_version": pg_dump_ver[:80], "server_version": server_ver[:40]}
        gfs = gfs_targets(now)

        # ── 1. PostgreSQL dump (zweryfikowany przed wysyłką) ─────────────────
        gz_path, table_data = _backup_postgres(TMP_DIR, database_url)
        db_bytes = os.path.getsize(gz_path)
        db_key = f"{prefix}/postgres/daily/{os.path.basename(gz_path)}"
        _upload_to_s3(gz_path, db_key, s3, bucket, {**meta, "table_data": table_data})
        uploaded.append(db_key)
        uploaded += _copy_gfs(s3, bucket, db_key, gfs)
        os.remove(gz_path)

        # ── 2. Archiwum plików: cały volume (static/, private/ ...) ──────────
        files_bytes = 0
        files_info = _backup_files(TMP_DIR, roots)
        if files_info:
            tar_path, n_files, _src_bytes = files_info
            files_bytes = os.path.getsize(tar_path)
            up_key = f"{prefix}/uploads/daily/{os.path.basename(tar_path)}"
            _upload_to_s3(tar_path, up_key, s3, bucket, {"files": n_files})
            uploaded.append(up_key)
            uploaded += _copy_gfs(s3, bucket, up_key, gfs)
            os.remove(tar_path)
        else:
            notes.append("UWAGA: brak katalogu plików, archiwum plików pominięte")

        # ── 3. Retencja GFS (odmowa Bucket Lock nie jest błędem) ─────────────
        locked = 0
        for kind in ("postgres", "uploads"):
            for tier, days in (("daily", retention), ("weekly", weeks * 7 + 5), ("monthly", months * 31 + 1)):
                _d, lk = _apply_retention(s3, bucket, f"{prefix}/{kind}/{tier}/", days)
                locked += lk
        if locked:
            notes.append(f"{locked} obiekt(ów) chroni Bucket Lock - usunę po upływie blokady")

        elapsed = time.monotonic() - t_start
        record_status(
            database_url, last_ok_at=datetime.now(timezone.utc), ok=True, verified=True,
            db_bytes=db_bytes, files_bytes=files_bytes, error=None,
            pg_dump_version=pg_dump_ver[:40], server_version=server_ver[:40],
        )
        summary = (
            f"Completed in {elapsed:.1f}s, zweryfikowana: tak\n"
            f"Baza: {db_bytes / 1048576:.1f} MB, pliki: {files_bytes / 1048576:.1f} MB\n"
            + ("\n".join(notes) + "\n" if notes else "")
            + "Files:\n" + "\n".join(f"  {f}" for f in uploaded)
        )
        logger.info("=" * 60)
        logger.info("External backup DONE  (%s)", f"{elapsed:.1f}s")
        logger.info("Uploaded: %s", ", ".join(uploaded))

        if webhook_url:
            _send_webhook(webhook_url, summary, success=True)

    except Exception as exc:
        elapsed = time.monotonic() - t_start
        logger.error("External backup FAILED after %.1fs: %s", elapsed, exc, exc_info=True)
        record_status(database_url, ok=False, verified=False, error=_scrub(str(exc), secrets))
        if webhook_url:
            _send_webhook(webhook_url, f"Backup FAILED after {elapsed:.1f}s:\n{_scrub(str(exc), secrets)}", success=False)
        # Clean up any partial temp files
        for pattern in ("*.gz", "*.dump"):
            for f in Path(TMP_DIR).glob(pattern):
                try:
                    f.unlink()
                except OSError:
                    pass
        raise


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    try:
        run_backup(force=True)  # ręczne uruchomienie zawsze robi kopię
    except Exception:
        sys.exit(1)
