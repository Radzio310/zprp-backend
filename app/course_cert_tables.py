"""Certyfikaty kursu sędziowskiego (29.12.2026) - sam schemat. Reguły: `course_cert_rules.py`."""

from sqlalchemy import JSON, Boolean, Column, DateTime, Float, Integer, String, Table, Text, func


def define_tables(metadata):
    projects = Table(
        "course_cert_projects",
        metadata,
        Column("id", String, primary_key=True),
        Column("province", String, nullable=False, index=True),  # klucz bez ogonków ("SLASKIE")
        #: project | template
        Column("kind", String, nullable=False, server_default="project"),
        Column("name", String, nullable=False),
        #: Rok albo edycja szablonu („2027") - do grupowania na liście.
        Column("season", String, nullable=True),
        #: Scena edytora (JSON jako tekst - oddawana bez zmian).
        Column("scene", Text, nullable=False),
        #: Mała miniatura JPEG (data:) rysowana przez edytor.
        Column("thumb", Text, nullable=True),
        Column("rev", Integer, nullable=False, server_default="1"),
        Column("created_by", String, nullable=True),
        Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        Column("deleted_at", DateTime(timezone=True), nullable=True),
    )
    assets = Table(
        "course_cert_assets",
        metadata,
        Column("id", String, primary_key=True),
        Column("province", String, nullable=False, index=True),
        #: background | image | signature
        Column("kind", String, nullable=False),
        #: upload | ai
        Column("source", String, nullable=False),
        Column("url", String, nullable=False),
        Column("thumb_url", String, nullable=True),
        Column("width", Integer, nullable=False),
        Column("height", Integer, nullable=False),
        #: Opis człowieka przy malowaniu.
        Column("prompt", Text, nullable=True),
        Column("created_by", String, nullable=True),
        Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        Column("deleted_at", DateTime(timezone=True), nullable=True),
    )
    links = Table(
        "course_cert_links",
        metadata,
        Column("id", String, primary_key=True),
        #: SHA-256 tokenu; sam token zna tylko ten, kto dostał link.
        Column("token_hash", String, nullable=False, unique=True),
        Column("province", String, nullable=False, index=True),
        Column("project_id", String, nullable=True),
        #: share (link na komputer) | app (edytor otwarty w aplikacji)
        Column("kind", String, nullable=False),
        Column("created_by", String, nullable=False),
        Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        Column("expires_at", DateTime(timezone=True), nullable=False),
        Column("revoked", Boolean, nullable=False, server_default="false"),
        Column("last_used_at", DateTime(timezone=True), nullable=True),
    )
    jobs = Table(
        "course_cert_jobs",
        metadata,
        Column("id", String, primary_key=True),
        Column("province", String, nullable=False, index=True),
        #: painting | done | failed
        Column("status", String, nullable=False),
        Column("request", JSON, nullable=False),
        Column("asset_id", String, nullable=True),
        Column("error", String, nullable=True),
        #: Czy próba liczy się do dziennego limitu (awaria dostawcy się nie liczy).
        Column("counts", Boolean, nullable=False, server_default="true"),
        Column("seconds", Float, nullable=True),
        Column("created_by", String, nullable=True),
        Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        Column("finished_at", DateTime(timezone=True), nullable=True),
    )
    return projects, assets, links, jobs
