"""`ops_metrics_minute`: jeden wiersz na minutę z ruchem (`app/ops_metrics.py`).

Zrzut z liczników w pamięci raz na minutę, zero zapisów na żądanie. Minuty bez
żądań nie tworzą wiersza. Retencja 35 dni (czyszczenie w pętli zrzutu).
Bez danych osobowych: szablony tras, klasy klientów, histogram opóźnień.
Nowa tabela (create_all), bez zmian w istniejących.
"""

from __future__ import annotations

from sqlalchemy import JSON, Column, DateTime, Float, Integer, MetaData, Table


def define_tables(metadata: MetaData) -> Table:
    return Table(
        "ops_metrics_minute",
        metadata,
        Column("ts", DateTime(timezone=True), primary_key=True),
        Column("requests", Integer, nullable=False, server_default="0"),
        Column("s2xx", Integer, nullable=False, server_default="0"),
        Column("s3xx", Integer, nullable=False, server_default="0"),
        Column("s4xx", Integer, nullable=False, server_default="0"),
        Column("s5xx", Integer, nullable=False, server_default="0"),
        Column("sum_ms", Float, nullable=False, server_default="0"),
        Column("max_ms", Float, nullable=False, server_default="0"),
        Column("hist_json", JSON, nullable=False),
        Column("clients_json", JSON, nullable=False),
        Column("routes_json", JSON, nullable=False),
    )
