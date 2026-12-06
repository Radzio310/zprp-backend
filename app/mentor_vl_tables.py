"""Wideoteka Bastionu w Mentorze (06.12.2026): polecenia klipów parze. Same schematy, bez połączenia z bazą.

Klip Wideoteki żyje w Bastionie i każdy rozwiązuje go swoim kontem; tu trzymamy tylko to, że ktoś polecił
parze klip o danym id i kodzie (bez treści quizu, odpowiedzi ani wykładni).
"""

from sqlalchemy import Column, DateTime, Index, Integer, String, Table, Text, UniqueConstraint, func


def define_tables(metadata):
    shares = Table(
        "mentor_vl_shares",
        metadata,
        Column("id", String, primary_key=True),
        Column("pair_id", String, nullable=False),
        #: id klipu w Wideotece portalu i jego kod (np. R3E7M) - kod jest jawny na liście „Do rozwiązania”.
        Column("clip_id", Integer, nullable=False),
        Column("clip_code", String, nullable=False),
        Column("note", Text, nullable=True),
        Column("shared_by", String, nullable=False),
        Column("acted_by", String, nullable=True),
        Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        UniqueConstraint("pair_id", "clip_id", name="uq_mentor_vl_shares_pair_clip"),
    )
    Index("ix_mentor_vl_shares_pair_created", shares.c.pair_id, shares.c.created_at)
    return (shares,)
