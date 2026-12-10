"""Tabele „Handball Bastion na komputerze" (bazapodreka.app/bastion) - same schematy, bez ALTER.

Sesja komputera jest OSOBNA od sesji panelu Mentor (`mentor_web_sessions`): otwiera wyłącznie
`/mentor-panel/bastion/*`. Kody, tokeny i sesje trzymamy jako skróty - surowe wartości zna tylko
użytkownik (ekran komputera, aplikacja, ciasteczko).
"""

from sqlalchemy import Column, DateTime, Index, Integer, String, Table, func


def define_tables(metadata):
    pairings = Table(
        "bastion_pairings",
        metadata,
        Column("code", String, primary_key=True),
        Column("poll_hash", String, nullable=False),
        Column("user_agent", String, nullable=True),
        Column("label", String, nullable=True),
        Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        Column("expires_at", DateTime(timezone=True), nullable=False),
        Column("approved_by", String, nullable=True),
        Column("approved_at", DateTime(timezone=True), nullable=True),
        Column("denied_at", DateTime(timezone=True), nullable=True),
        Column("consumed_at", DateTime(timezone=True), nullable=True),
    )
    app_codes = Table(
        "bastion_app_codes",
        metadata,
        Column("id", String, primary_key=True),
        Column("judge_id", String, nullable=False),
        Column("code_hash", String, nullable=False),
        Column("kind", String, nullable=False),
        Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        Column("expires_at", DateTime(timezone=True), nullable=False),
        Column("used_at", DateTime(timezone=True), nullable=True),
        Column("fail_count", Integer, nullable=False, server_default="0"),
        Index("ix_bastion_app_codes_hash", "code_hash"),
        Index("ix_bastion_app_codes_judge", "judge_id"),
    )
    devices = Table(
        "bastion_devices",
        metadata,
        Column("id", String, primary_key=True),
        Column("judge_id", String, nullable=False, index=True),
        Column("session_hash", String, nullable=False, unique=True),
        Column("csrf_hash", String, nullable=False),
        Column("label", String, nullable=True),
        Column("user_agent", String, nullable=True),
        Column("ip_hint", String, nullable=True),
        Column("paired_via", String, nullable=False),
        Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        Column("expires_at", DateTime(timezone=True), nullable=False),
        Column("last_seen_at", DateTime(timezone=True), nullable=True),
        Column("revoked_at", DateTime(timezone=True), nullable=True),
    )
    return pairings, app_codes, devices
