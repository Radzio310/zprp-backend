"""Katalog wydarzeń portalu BAZA pod Ręką (turnieje spoza ZPRP, np. EHF EURO).

Czysta konfiguracja, bez bazy i bez sieci. Wydarzenie to osobne źródło meczów:
mecze dostają identyfikator `ev-<slug>-<id źródła>` i NIE wchodzą do tabel,
rankingów ani statystyk ZPRP. Nowe wydarzenie = nowy wpis w `EVENTS`
(i, jeśli źródło jest inne niż EHF, nowy parser w `event_rules`).

Adresy i współrzędne hal tylko tam, gdzie są pewne; reszta zostaje pusta
(bez zgadywania). Nazwy krajów po polsku, kody ISO-2 do flag.
"""
from __future__ import annotations

from typing import Any, Dict, Optional

# Kod EHF/IOC -> (nazwa po polsku, ISO-2 do flagi).
NATIONS: Dict[str, tuple] = {
    "ALB": ("Albania", "al"), "AND": ("Andora", "ad"), "ARM": ("Armenia", "am"), "AUT": ("Austria", "at"),
    "AZE": ("Azerbejdżan", "az"), "BEL": ("Belgia", "be"), "BIH": ("Bośnia i Hercegowina", "ba"),
    "BLR": ("Białoruś", "by"), "BUL": ("Bułgaria", "bg"), "CRO": ("Chorwacja", "hr"), "CYP": ("Cypr", "cy"),
    "CZE": ("Czechy", "cz"), "DEN": ("Dania", "dk"), "ESP": ("Hiszpania", "es"), "EST": ("Estonia", "ee"),
    "FAR": ("Wyspy Owcze", "fo"), "FIN": ("Finlandia", "fi"), "FRA": ("Francja", "fr"), "GBR": ("Wielka Brytania", "gb"),
    "GEO": ("Gruzja", "ge"), "GER": ("Niemcy", "de"), "GRE": ("Grecja", "gr"), "HUN": ("Węgry", "hu"),
    "IRL": ("Irlandia", "ie"), "ISL": ("Islandia", "is"), "ISR": ("Izrael", "il"), "ITA": ("Włochy", "it"),
    "KOS": ("Kosowo", "xk"), "LAT": ("Łotwa", "lv"), "LIE": ("Liechtenstein", "li"), "LTU": ("Litwa", "lt"),
    "LUX": ("Luksemburg", "lu"), "MDA": ("Mołdawia", "md"), "MKD": ("Macedonia Północna", "mk"),
    "MLT": ("Malta", "mt"), "MNE": ("Czarnogóra", "me"), "MON": ("Monako", "mc"), "NED": ("Holandia", "nl"),
    "NOR": ("Norwegia", "no"), "POL": ("Polska", "pl"), "POR": ("Portugalia", "pt"), "ROU": ("Rumunia", "ro"),
    "RUS": ("Rosja", "ru"), "SLO": ("Słowenia", "si"), "SMR": ("San Marino", "sm"), "SRB": ("Serbia", "rs"),
    "SUI": ("Szwajcaria", "ch"), "SVK": ("Słowacja", "sk"), "SWE": ("Szwecja", "se"), "TUR": ("Turcja", "tr"),
    "UKR": ("Ukraina", "ua"),
}

EHF_EURO_W26 = "https://ehfeuro.eurohandball.com/women/2026"
TICKETS_W26 = "https://tickets.eurohandball.com/women2026"

EVENTS: Dict[str, Dict[str, Any]] = {
    "euro2026k": {
        "slug": "euro2026k",
        "name": "Mistrzostwa Europy Kobiet EHF EURO 2026",
        "short_name": "EHF EURO 2026",
        "description": (
            "Mistrzostwa Europy piłkarek ręcznych: 24 reprezentacje, pięciu gospodarzy "
            "(Polska, Rumunia, Czechy, Słowacja, Turcja). W katowickim Spodku grupa E z Polską, "
            "runda główna II i cały weekend finałowy. Mistrzynie Europy jadą na igrzyska LA28."
        ),
        "starts_on": "2026-12-03",
        "ends_on": "2026-12-20",
        "accent": "#14234F",
        "accent2": "#FFC52E",
        "hosts": ["PL", "RO", "CZ", "SK", "TR"],
        "home_city": "Katowice",
        "focus_team": "POL",
        "source": {
            "kind": "ehf",
            "name": "EHF",
            "url": f"{EHF_EURO_W26}/matches/",
            "base": "https://ehfeuro.eurohandball.com",
            "competition_id": "geUe4-8vreQ-I8HeX-A38w",
            "round_id": "Xg2Ubz1_S9dxy0p0unxCBg",
            "standings_content_id": "117763",
            "match_content_id": "117759",
        },
        # Para wyróżniana w obsadach (polskie sędziny turnieju).
        "highlight_referees": [["Urszula Lesiak", "Małgorzata Lidacka"]],
        # Piaskownica (szacunek szans na stronie): rozstawienie EHF z losowania (koszyki 1-4 w kolejności
        # EHF: wyniki eliminacji i EURO 2024), gospodarz każdej hali i pary weekendu finałowego.
        "sandbox": {
            "seeding": ["NOR", "DEN", "HUN", "FRA", "SWE", "NED",
                        "GER", "MNE", "POL", "ROU", "ESP", "CZE",
                        "TUR", "SVK", "SLO", "SUI", "AUT", "FAR",
                        "CRO", "SRB", "ISL", "MKD", "UKR", "GRE"],
            "seeding_source": "https://ehfeuro.eurohandball.com/news/en/all-you-need-to-know-about-women-s-ehf-euro-2026-draw-on-16-april/",
            "venue_host": {"katowice": "POL", "cluj": "ROU", "oradea": "ROU", "antalya": "TUR", "brno": "CZE", "bratislava": "SVK"},
            # półfinał 1: 1. gr. I - 2. gr. II, półfinał 2: 1. gr. II - 2. gr. I; mecz o 5. miejsce: 3. gr. I - 3. gr. II
            "semis": [[["I", 1], ["II", 2]], [["II", 1], ["I", 2]]],
            "fifth": [["I", 3], ["II", 3]],
            "final_venue": "katowice",
        },
        "links": [
            {"key": "official", "label": "Oficjalna strona turnieju", "url": f"{EHF_EURO_W26}/", "kind": "official"},
            {"key": "matches", "label": "Terminarz i wyniki EHF", "url": f"{EHF_EURO_W26}/matches/", "kind": "official"},
            {"key": "standings", "label": "Tabele EHF", "url": f"{EHF_EURO_W26}/standings/Xg2Ubz1_S9dxy0p0unxCBg/FinalTournament/", "kind": "stats"},
            {"key": "teams", "label": "Drużyny i składy", "url": f"{EHF_EURO_W26}/teams/", "kind": "official"},
            {"key": "player_stats", "label": "Statystyki zawodniczek", "url": f"{EHF_EURO_W26}/player-stats/", "kind": "stats"},
            {"key": "tickets", "label": "Bilety (oficjalna sprzedaż EHF)", "url": TICKETS_W26, "kind": "tickets"},
            {"key": "tv_guide", "label": "Przewodnik TV EHF", "url": f"{EHF_EURO_W26}/tv-guide/", "kind": "tv"},
            {"key": "tvp", "label": "TVP Sport", "url": "https://sport.tvp.pl", "kind": "tv"},
            {"key": "ehftv", "label": "EHFTV", "url": "https://ehftv.com", "kind": "stream"},
            {"key": "zprp", "label": "ZPRP", "url": "https://zprp.pl", "kind": "federation"},
            {"key": "spodek", "label": "Spodek Katowice", "url": "https://www.spodekkatowice.pl", "kind": "venue"},
        ],
        "venues": [
            {
                "key": "katowice", "city": "Katowice", "hall": "Spodek",
                "address": "al. Wojciecha Korfantego 35, 40-005 Katowice", "lat": 50.2662, "lon": 19.0253,
                "groups": ["E", "II", "final"], "tickets_url": TICKETS_W26,
                "info_url": f"{EHF_EURO_W26}/about/cities-venues/poland/katowice/",
                "note": "Grupa E z Polską, runda główna II, półfinały i finał.",
            },
            {
                "key": "cluj", "city": "Kluż-Napoka", "hall": "BT Arena",
                "address": None, "lat": None, "lon": None,
                "groups": ["B", "I"], "tickets_url": TICKETS_W26,
                "info_url": f"{EHF_EURO_W26}/about/cities-venues/romania/cluj-napoca/",
                "note": "Grupa B i runda główna I.",
            },
            {
                "key": "oradea", "city": "Oradea", "hall": "Oradea Arena",
                "address": None, "lat": None, "lon": None,
                "groups": ["A"], "tickets_url": TICKETS_W26,
                "info_url": f"{EHF_EURO_W26}/about/cities-venues/romania/oradea/",
                "note": "Grupa A.",
            },
            {
                "key": "antalya", "city": "Antalya", "hall": "Antalya Sports Hall",
                "address": None, "lat": None, "lon": None,
                "groups": ["C"], "tickets_url": TICKETS_W26,
                "info_url": f"{EHF_EURO_W26}/about/cities-venues/tuerkiye/antalya/",
                "note": "Grupa C.",
            },
            {
                "key": "brno", "city": "Brno", "hall": "T-Mobile Arena",
                "address": None, "lat": None, "lon": None,
                "groups": ["D"], "tickets_url": TICKETS_W26,
                "info_url": f"{EHF_EURO_W26}/about/cities-venues/czechia/brno/",
                "note": "Grupa D.",
            },
            {
                "key": "bratislava", "city": "Bratysława", "hall": "Tipos aréna (Ondrej Nepela Arena)",
                "address": None, "lat": None, "lon": None,
                "groups": ["F"], "tickets_url": TICKETS_W26,
                "info_url": f"{EHF_EURO_W26}/about/cities-venues/slovakia/bratislava/",
                "note": "Grupa F.",
            },
        ],
        # Miasto ze źródła (EHF, po angielsku) -> klucz hali.
        "city_venue": {
            "Katowice": "katowice", "Cluj-Napoca": "cluj", "Oradea": "oradea",
            "Antalya": "antalya", "Brno": "brno", "Bratislava": "bratislava",
        },
        "tv": [
            {"name": "TVP Sport", "url": "https://sport.tvp.pl", "note": "Transmisje w Polsce: kanał TVP Sport i serwis sport.tvp.pl."},
            {"name": "EHFTV", "url": "https://ehftv.com", "note": "Serwis EHF; w krajach z prawami telewizji (także w Polsce) dostępność ograniczona."},
        ],
    },
}


def get(slug: str) -> Optional[Dict[str, Any]]:
    return EVENTS.get(str(slug or "").strip())


def nation(code: Any) -> tuple:
    """(nazwa PL, iso2) albo (None, None) dla nieznanego kodu."""
    found = NATIONS.get(str(code or "").strip().upper())
    return found if found else (None, None)
