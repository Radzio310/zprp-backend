"""
Konwerter katalogu pytań z przepisów (13.12.2026) - czysta logika, bez bazy.

Przyjmuje DWA formaty:
  * pełny   {meta, rules, topics, objasnienia, questions[id, number, rule, text, answers[key,text,correct], refs, topics, kind, multi]},
  * uproszczony {"all_questions": [{orig_id: "1.1" | "RSZ.1", text, rules: "2:7; Objaśnienie 3", subanswers: [{orig_id, correctness, text}]}]}.

Braki uzupełnia sam (id, rule, multi, klucze a, b, c..., refs z napisu `rules`, topics i kind
z bieżącej wersji banku po numerze; dla pytań nowych liczy je tą samą logiką co
BAZA/scripts/convert_questions.py i oznacza „do przeglądu"). Zwraca katalog w formacie pełnym
i raport różnic względem bieżącej wersji. Parser odsyłaczy, tematy i frazy pochodzą z tamtego skryptu.
"""

from __future__ import annotations

import copy
import re
from typing import Any, Dict, List, Mapping, Optional, Tuple

from app.exam_rules import ExamError

LIST_CAP = 40
SAMPLE_CAP = 5
RSZ_RULE = 19

RULE_TITLES = {
    1: "Boisko do gry",
    2: "Czas gry, sygnał końcowy, zatrzymanie czasu gry",
    3: "Piłka",
    4: "Drużyna, zmiany, wyposażenie, kontuzje zawodnika",
    5: "Bramkarz",
    6: "Pole bramkowe",
    7: "Gra piłką, gra pasywna",
    8: "Faule i niesportowe zachowania",
    9: "Zdobycie bramki",
    10: "Rzut rozpoczynający grę",
    11: "Rzut z linii bocznej",
    12: "Rzut od bramki",
    13: "Rzut wolny",
    14: "Rzut karny",
    15: "Ogólne zasady wykonywania rzutów",
    16: "Kary",
    17: "Sędziowie",
    18: "Mierzący czas i sekretarz",
}

# Ostatni dział katalogu nie jest przepisem gry, tylko osobnym regulaminem.
# Dostaje własny numer, bo na nim opiera się filtr zakresu i losowanie
# egzaminu, ale ekran ma go podpisywać SAMYM tytułem - nie ma „Przepisu 19".
DOC_SECTIONS = {
    19: "Regulamin strefy zmian",
}

OBJASNIENIA = {
    1: "Wykonanie rzutu wolnego po sygnale kończącym grę",
    2: "Zatrzymanie czasu gry (time-out)",
    3: "Przerwa dla drużyny (team time-out)",
    4: "Gra pasywna",
    5: "Rzut rozpoczynający grę",
    6: "Sytuacja pewnej bramki",
    7: "Interwencja mierzącego czas lub delegata",
    8: "Kontuzjowany zawodnik",
}

# id -> (etykieta, krotki opis dla sedziego)
TOPICS = {
    "boisko": ("Boisko i bramki", "Wymiary, linie, strefy zmian, pole wznowienia"),
    "czas_gry": ("Czas gry i sygnał końcowy", "Długość gry, przerwa, dogrywka, sygnał kończący"),
    "time_out": ("Time-out", "Zatrzymanie czasu gry - kiedy obowiązkowe, sygnalizacja"),
    "team_time_out": ("Team time-out", "Przerwa dla drużyny, zielona kartka, TTO"),
    "pilka": ("Piłka", "Rozmiary, kategorie, piłka zapasowa"),
    "druzyna": ("Drużyna i zmiany", "Liczba zawodników, zmiany, zawodnik uprawniony"),
    "dodatkowy_zawodnik": ("Dodatkowy zawodnik", "Nieprawidłowa zmiana, zawodnik bez uprawnień"),
    "wyposazenie": ("Wyposażenie", "Stroje, ochraniacze, akcesoria, biżuteria"),
    "kontuzje": ("Kontuzje", "Zawodnik kontuzjowany, krwawienie, zasada trzech ataków"),
    "bramkarz": ("Bramkarz", "Uprawnienia bramkarza, lotny bramkarz, pusta bramka"),
    "pole_bramkowe": ("Pole bramkowe", "Wejście do pola bramkowego, piłka w polu bramkowym"),
    "gra_pilka": ("Gra piłką", "Kroki, kozłowanie, 3 sekundy, piłka na ziemi"),
    "gra_pasywna": ("Gra pasywna", "Sygnał ostrzegawczy, 4 podania, kryteria"),
    "faule": ("Faule", "Dozwolone akcje, kryteria oceny faulu, faul w ataku"),
    "niesportowe": ("Niesportowe zachowanie", "Prowokacje, protesty, symulowanie, wulgaryzmy"),
    "zdobycie_bramki": ("Zdobycie bramki", "Kiedy bramka jest uznana, bramka samobójcza"),
    "rzut_rozpoczynajacy": ("Rzut rozpoczynający", "Wykonanie, pozycje zawodników, szybki rzut"),
    "rzut_z_linii_bocznej": ("Rzut z linii bocznej", "Zarządzenie i wykonanie"),
    "rzut_od_bramki": ("Rzut od bramki", "Zarządzenie i wykonanie"),
    "rzut_wolny": ("Rzut wolny", "Zarządzenie, miejsce, odległość 3 m"),
    "rzut_karny": ("Rzut karny", "Sytuacja pewnej bramki, zarządzenie i wykonanie"),
    "wykonanie_rzutow": ("Wykonanie rzutów", "Ogólne zasady: gwizdek, pozycja, sankcje"),
    "kary": ("Kary", "Upomnienie, wykluczenie, dyskwalifikacja"),
    "kara_progresywna": ("Kara progresywna", "Stopniowanie kar osobistych"),
    "dyskwalifikacja_raport": ("Dyskwalifikacja z raportem", "Niebieska kartka, pisemny raport"),
    "ostatnie_30s": ("Ostatnie 30 sekund", "Szczególne sankcje w końcówce meczu"),
    "sedziowie": ("Sędziowie", "Uprawnienia, decyzje, współpraca pary"),
    "stolik": ("Stolik sędziowski", "Mierzący czas, sekretarz, interwencje"),
    "delegat": ("Delegat", "Uprawnienia i interwencje delegata"),
    "strefa_zmian": ("Strefa zmian", "Osoby towarzyszące, zachowanie na ławce"),
    "sygnalizacja": ("Sygnalizacja", "Gesty sędziów"),
    "seria_karnych": ("Seria rzutów karnych", "Rozstrzygnięcie meczu rzutami karnymi"),
    "przywilej_korzysci": ("Przywilej korzyści", "Gra bez przerwania mimo przewinienia"),
    "vr_tto": ("VR i elektroniczne żądanie czasu", "Powtórki wideo, system żądania TTO"),
}

# Odsylacz "X:Y" -> tematy. Klucz: "X" (caly przepis) albo "X:Y" (podpunkt);
# podpunkt wygrywa z przepisem, jesli jest wpisany.
REF_TOPICS: Dict[str, List[str]] = {
    "1": ["boisko"],
    "2": ["czas_gry"],
    "2:2": ["czas_gry", "seria_karnych"],
    "2:8": ["time_out"],
    "2:9": ["time_out"],
    "2:10": ["team_time_out"],
    "3": ["pilka"],
    "4": ["druzyna"],
    "4:4": ["druzyna", "strefa_zmian"],
    "4:5": ["dodatkowy_zawodnik"],
    "4:6": ["dodatkowy_zawodnik"],
    "4:7": ["wyposazenie"],
    "4:8": ["wyposazenie"],
    "4:9": ["wyposazenie"],
    "4:10": ["kontuzje"],
    "4:11": ["kontuzje"],
    "5": ["bramkarz"],
    "6": ["pole_bramkowe"],
    "7": ["gra_pilka"],
    "7:11": ["gra_pasywna"],
    "7:12": ["gra_pasywna"],
    "8": ["faule"],
    "8:1": ["faule"],
    "8:2": ["faule"],
    "8:3": ["faule", "kara_progresywna"],
    "8:4": ["faule", "kara_progresywna"],
    "8:5": ["faule", "kary"],
    "8:6": ["faule", "kary"],
    "8:7": ["niesportowe", "kara_progresywna"],
    "8:8": ["niesportowe", "kary"],
    "8:9": ["niesportowe", "kary"],
    "8:10": ["niesportowe", "dyskwalifikacja_raport"],
    "9": ["zdobycie_bramki"],
    "10": ["rzut_rozpoczynajacy"],
    "11": ["rzut_z_linii_bocznej"],
    "12": ["rzut_od_bramki"],
    "13": ["rzut_wolny"],
    "14": ["rzut_karny"],
    "15": ["wykonanie_rzutow"],
    "16": ["kary"],
    "16:1": ["kary", "kara_progresywna"],
    "16:2": ["kary", "kara_progresywna"],
    "16:3": ["kary"],
    "16:6": ["kary", "dyskwalifikacja_raport"],
    "16:9": ["kary", "kara_progresywna"],
    "17": ["sedziowie"],
    "18": ["stolik"],
}

OBJASNIENIE_TOPICS = {
    1: ["rzut_wolny", "czas_gry"],
    2: ["time_out"],
    3: ["team_time_out"],
    4: ["gra_pasywna"],
    5: ["rzut_rozpoczynajacy"],
    6: ["rzut_karny"],
    7: ["stolik", "delegat"],
    8: ["kontuzje"],
}

# Slownik fraz w tresci -> temat. Frazy sa rdzeniami (bez koncowek), bo polska
# odmiana daje "wykluczenie / wykluczeniem / wykluczony".
TEXT_TOPICS: List[Tuple[str, str]] = [
    (r"gr[aęy]?\s+pasywn|sygna[łl]\w* ostrzegawcz|ostrzeże\w* o grze pasywnej", "gra_pasywna"),
    (r"team[\s-]*time[\s-]*out|przerw\w* dla dru[żz]yny|zielon\w* kart", "team_time_out"),
    (r"time[\s-]*out|zatrzyman\w* czas", "time_out"),
    (r"rzut\w* karn\w*(?!ych\s+po)|siedmiometr|7\s*-?\s*metr|sytuacj\w* pewn|pewn\w* sytuacj", "rzut_karny"),
    (r"seri\w* rzut\w* karn|rozstrzygni\w* rzutami", "seria_karnych"),
    (r"rzut\w* woln", "rzut_wolny"),
    (r"rzut\w* od bramki", "rzut_od_bramki"),
    (r"rzut\w* z linii bocznej|rzut\w* z autu", "rzut_z_linii_bocznej"),
    (r"rzut\w* rozpoczynaj", "rzut_rozpoczynajacy"),
    (r"bramkarz|bramkark|lotn\w* bramkarz|pust\w* bramk", "bramkarz"),
    (r"pol\w* bramkow", "pole_bramkowe"),
    (r"dyskwalifikacj\w* z raportem|niebiesk\w* kart|pisemn\w* raport", "dyskwalifikacja_raport"),
    (r"dyskwalifik|czerwon\w* kart", "kary"),
    (r"wyklucz|2[\s-]*minut|dwuminut", "kary"),
    (r"upomni|[żz][óo][łl]t\w* kart", "kary"),
    (r"kar\w* progresywn|progresj", "kara_progresywna"),
    (r"ostatni\w* 30 sekund|ostatnich 30 s|30 sekund", "ostatnie_30s"),
    (r"stref\w* zmian|osob\w* towarzysz|[łl]awk", "strefa_zmian"),
    (r"mierz\w* czas|sekretarz|stolik", "stolik"),
    (r"delegat", "delegat"),
    (r"sygnalizacj|gest", "sygnalizacja"),
    (r"dodatkow\w* zawodnik|nieprawid[łl]ow\w* zmian|bez uprawnie", "dodatkowy_zawodnik"),
    (r"\bzmian\w* zawodnik|\bzmiana\b|\bzmiany\b", "druzyna"),
    (r"kontuzj|krwaw|krew\b|uraz", "kontuzje"),
    (r"koz[łl]ow|krok|3 sekund|trzy sekund|pi[łl]k\w* le[żz]", "gra_pilka"),
    (r"strój|stroj|koszulk|ochraniacz|bi[żz]uteri|akcesori|wyposa[żz]", "wyposazenie"),
    (r"przywilej korzy|korzy[śs]ci", "przywilej_korzysci"),
    (r"\bVR\b|powt[óo]rk\w* wideo|wideo", "vr_tto"),
    (r"niesportow|prowokac|symulow|protest", "niesportowe"),
    (r"faul", "faule"),
    (r"zdoby\w* bramk|bramk\w* samob", "zdobycie_bramki"),
    (r"sygna[łl]\w* ko[ńn]cz|sygna[łl]\w* ko[ńn]cow|koniec gry|dogrywk", "czas_gry"),
    # "boisko" pada w co drugim scenariuszu ("opuszcza boisko") - temat tylko,
    # gdy pytanie jest o samo boisko; resztę załatwia odsyłacz do Przepisu 1.
    (r"wymiar\w* boisk|linia [śs]rodkow|pole wznowienia|linie boiska|boisko do gry", "boisko"),
    (r"\bpi[łl]k[aęi]\b.*(rozmiar|obw[óo]d|wag)", "pilka"),
    # Samo słowo "sędziowie" jest w każdym scenariuszu - temat daje Przepis 17.
    (r"uprawnie\w* s[ęe]dzi|decyzj\w* s[ęe]dzi\w* (jest|są) ostateczn|s[ęe]dzia g[łl][óo]wn|para s[ęe]dzi|dwaj s[ęe]dzi|s[ęe]dziowie nie zgadzaj", "sedziowie"),
]

# Dokumenty Kolegium Sedziow, do ktorych odsyla "Na podstawie" poza przepisami.
# `chapter` to numer rozdzialu w przepisach W APLIKACJI (constants/rulesDefault.json),
# wiec ekran pytan potrafi tam skoczyc tak samo jak do "Przepisu X:Y".
DOC_REFS = [
    (r"Za[łl]\.?\s*1\s*Wsparcie\s*[\"„]4 podania[\"”]",
     "Załącznik 1: Wsparcie treningowe „4 podania”", 23, "gra_pasywna"),
    (r"Reg(?:ulamin|\.)\s*strefy zmian(?:\s*[\d\s+]+)?",
     "Regulamin strefy zmian", 21, "strefa_zmian"),
    (r"Regulamin\w*\s*elektroniczn\w*\s*[żz][ąa]dani\w*\s*(?:czasu|TTO)",
     "Elektroniczny system żądania czasu (TTO)", 27, "team_time_out"),
    (r"Regulamin\w*\s*VR(?:\s*odtwarzania wideo)?",
     "Regulamin VR odtwarzania wideo", 28, "vr_tto"),
    (r"Regulamin\w*\s*wyposa[żz]eni\w*\s*ochronn\w*(?:\s*i\s*akcesori\w*)?",
     "Regulamin dotyczący wyposażenia ochronnego i akcesoriów", None, "wyposazenie"),
    (r"(?:Nowe\s+)?Wytyczne(?:\s+do\s+\d{1,2}:\d{1,2}[a-z]?|\s+\d{1,2}:\d{1,2}[a-z]?)?",
     "Wytyczne IHF do przepisów gry", 22, None),
]


# ---------------------------------------------------------------------------
# Odsylacze "Na podstawie"
# ---------------------------------------------------------------------------

RE_RULE_REF = re.compile(r"(\d{1,2}):(\d{1,2}[a-z]?)(?:\s*-\s*(\d{1,2}[a-z]?|[a-z]))?")
RE_OBJ = re.compile(r"Obja[śs]nieni\w*\s*(?:nr\s*)?(\d+)", re.I)
RE_SYG = re.compile(r"Sygnalizacj\w*\s*(?:nr\s*)?(\d+)", re.I)


def parse_basis(raw: str) -> List[Dict[str, Any]]:
    """
    Kazdy odsylacz dostaje `kind`:
      rule       - przepis X:Y (chapter, sub, opcjonalnie to/ note)
      chapter    - caly przepis X
      objasnienie / sygnalizacja - numer
      document   - dokument Kolegium Sedziow (title)
      text       - nic z powyzszych, zostaje jak jest
    """
    out: List[Dict[str, Any]] = []
    if not raw:
        return out
    text = raw.strip().rstrip(".")

    # Najpierw dokumenty - ich nazwy zawieraja " i " oraz cyfry, na ktorych
    # potem dzielimy. Wycinamy je z tekstu, zanim pojda w ruch pozostale reguly.
    for pattern, title, chapter, topic in DOC_REFS:
        for m in list(re.finditer(pattern, text, re.I)):
            span = m.group(0)
            ref = {"kind": "document", "raw": span.strip(), "title": title}
            if chapter:
                ref["chapter"] = chapter
            if topic:
                ref["topic"] = topic
            pts = re.findall(r"\d+", span) if title == "Regulamin strefy zmian" else []
            if pts:
                ref["points"] = [int(x) for x in pts]
            hint = re.search(r"(\d{1,2}):(\d{1,2}[a-z]?)", span)
            if hint and title.startswith("Wytyczne"):
                ref["ruleHint"] = {"chapter": int(hint.group(1)), "sub": hint.group(2)}
            out.append(ref)
        text = re.sub(pattern, " , ", text, flags=re.I)

    for part in re.split(r"[,;]|\s+i\s+|\s+oraz\s+|\s+lub\s+", text):
        t = part.strip().strip(".").strip()
        if not t:
            continue
        low = t.lower()
        note = None
        if "komentarz" in low:
            note = "komentarz"
        elif "akapit" in low:
            note = re.sub(r".*?(\S+\s+akapit).*", r"\1", low)
        elif low.startswith("wytyczne do"):
            note = "wytyczne"
        elif "w połączeniu z" in low or "w polaczeniu z" in low:
            note = "w połączeniu"

        m = RE_OBJ.search(t)
        if m:
            out.append({"kind": "objasnienie", "raw": t, "num": int(m.group(1))})
            continue
        m = RE_SYG.search(t)
        if m:
            out.append({"kind": "sygnalizacja", "raw": t, "num": int(m.group(1))})
            continue
        m = RE_RULE_REF.search(t)
        if m:
            ref = {"kind": "rule", "raw": t, "chapter": int(m.group(1)), "sub": m.group(2)}
            if m.group(3):
                ref["to"] = m.group(3)
            if note:
                ref["note"] = note
            out.append(ref)
            continue
        if re.fullmatch(r"\d{1,2}", t):
            out.append({"kind": "chapter", "raw": t, "chapter": int(t)})
            continue
        out.append({"kind": "text", "raw": t})
    return out



def topics_for(q: Dict[str, Any]) -> List[str]:
    found: List[str] = []

    def add(ids: List[str]) -> None:
        for t in ids:
            if t in TOPICS and t not in found:
                found.append(t)

    # 1) odsylacze - najpewniejsze zrodlo
    for ref in q["refs"]:
        if ref["kind"] == "rule":
            sub_num = re.sub(r"[a-z]$", "", ref["sub"])
            key = f"{ref['chapter']}:{sub_num}"
            add(REF_TOPICS.get(key, REF_TOPICS.get(str(ref["chapter"]), [])))
        elif ref["kind"] == "chapter":
            add(REF_TOPICS.get(str(ref["chapter"]), []))
        elif ref["kind"] == "objasnienie":
            add(OBJASNIENIE_TOPICS.get(ref["num"], []))
        elif ref["kind"] == "sygnalizacja":
            add(["sygnalizacja"])
        elif ref["kind"] == "document" and ref.get("topic"):
            add([ref["topic"]])

    # 2) tresc pytania i odpowiedzi
    # Tylko TRESC PYTANIA. Odpowiedzi to zwykle lista mozliwych rozstrzygniec
    # ("rzut wolny dla BIALI", "rzut karny dla CZARNI"), wiec liczone razem z
    # nimi kazde pytanie o cokolwiek wychodzilo jako "rzut wolny".
    corpus = q["text"].lower()
    for pattern, topic in TEXT_TOPICS:
        if re.search(pattern, corpus, re.I):
            add([topic])

    # 3) sam rozdzial, gdyby nic nie zlapalo
    add(REF_TOPICS.get(str(q["rule"]), []))
    return found[:5]


RE_SCENARIO = re.compile(
    r"\b(BIALI|CZARNI|BIAŁYCH|CZARNYCH|BIAŁYMI|CZARNYMI)\b|prawid[łl]ow\w* decyzj|jak nale[żz]y (post[ąa]pi|wznowi|zareagowa)|co powinni",
    re.I,
)


def kind_for(q: Dict[str, Any]) -> str:
    return "scenariusz" if RE_SCENARIO.search(q["text"]) else "wiedza"




# ---------------------------------------------------------------------------
# Normalizacja, konwersja, walidacja
# ---------------------------------------------------------------------------

_RE_DASH_SPACE = re.compile(r"(?<=\d)- (?=[a-ząćęłńóśźż])")
_RE_SPACES = re.compile(r"\s{2,}")


def normalize_text(value: Any) -> str:
    """Jedyne poprawki treści: podwójne spacje, „2- minutowym" -> „2-minutowym", obcięte końce."""
    text = _RE_SPACES.sub(" ", str(value if value is not None else ""))
    return _RE_DASH_SPACE.sub("-", text).strip()


def is_simplified(data: Mapping[str, Any]) -> bool:
    return isinstance(data.get("all_questions"), list)


def number_of(orig_id: Any) -> str:
    return str(orig_id or "").strip()


def id_of(number: str) -> str:
    return "q" + number.replace(".", "-")


def rule_of(number: str) -> Optional[int]:
    if number.upper().startswith("RSZ."):
        return RSZ_RULE
    m = re.match(r"^(\d{1,2})\.\d+$", number)
    return int(m.group(1)) if m else None


def _bad(message: str, extra: Optional[Dict[str, Any]] = None) -> ExamError:
    return ExamError("BAD_BANK", message, 400, extra)


def _simple_to_questions(data: Mapping[str, Any], problems: List[str]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for i, raw in enumerate(data["all_questions"]):
        if not isinstance(raw, Mapping):
            problems.append(f"pozycja {i + 1}: to nie jest obiekt")
            continue
        number = number_of(raw.get("orig_id"))
        if not number or rule_of(number) is None:
            problems.append(f"pozycja {i + 1}: niepoprawny orig_id {raw.get('orig_id')!r} (oczekiwane „1.1” albo „RSZ.1”)")
            continue
        subs = raw.get("subanswers") or []
        answers = [{"key": chr(ord("a") + k), "text": normalize_text(s.get("text")), "correct": bool(s.get("correctness"))}
                   for k, s in enumerate(subs) if isinstance(s, Mapping)]
        out.append({"number": number, "text": normalize_text(raw.get("text")), "answers": answers,
                    "rules_raw": str(raw.get("rules") or "").strip()})
    return out


def _full_to_questions(data: Mapping[str, Any], problems: List[str]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for i, raw in enumerate(data.get("questions") or []):
        if not isinstance(raw, Mapping):
            problems.append(f"pozycja {i + 1}: to nie jest obiekt")
            continue
        number = number_of(raw.get("number"))
        if not number:
            problems.append(f"pozycja {i + 1}: brak numeru")
            continue
        answers = []
        for k, a in enumerate(raw.get("answers") or []):
            answers.append({"key": str(a.get("key") or chr(ord("a") + k)).strip(), "text": str(a.get("text") or "").strip(),
                            "correct": bool(a.get("correct"))})
        item = {"number": number, "text": str(raw.get("text") or "").strip(), "answers": answers, "given": dict(raw)}
        out.append(item)
    return out


def convert(data: Mapping[str, Any], current: Optional[Mapping[str, Any]] = None) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """(katalog w formacie pełnym, raport). `current` = bieżący katalog w formacie pełnym (albo None)."""
    if not isinstance(data, Mapping):
        raise _bad("Dane katalogu muszą być obiektem JSON.")
    simplified = is_simplified(data)
    if not simplified and not isinstance(data.get("questions"), list):
        raise _bad("Plik nie ma ani listy „all_questions”, ani „questions”.")
    problems: List[str] = []
    items = _simple_to_questions(data, problems) if simplified else _full_to_questions(data, problems)
    cur_q: Dict[str, Dict[str, Any]] = {str(q["number"]): q for q in (current or {}).get("questions") or []}
    cur_meta = (current or {}).get("meta") or {}

    seen: Dict[str, int] = {}
    warnings: List[str] = []
    review: List[str] = []
    questions: List[Dict[str, Any]] = []
    for it in items:
        n = it["number"]
        seen[n] = seen.get(n, 0) + 1
        if not it["text"]:
            problems.append(f"{n}: pusta treść pytania")
        answers = it["answers"]
        if len(answers) < 2:
            problems.append(f"{n}: mniej niż dwie odpowiedzi")
        elif not any(a["correct"] for a in answers):
            problems.append(f"{n}: żadna odpowiedź nie jest poprawna")
        elif all(a["correct"] for a in answers):
            warnings.append(f"{n}: wszystkie odpowiedzi oznaczone jako poprawne")
        if any(not a["text"] for a in answers):
            problems.append(f"{n}: pusta treść odpowiedzi")
        if len({a["key"] for a in answers}) != len(answers):
            problems.append(f"{n}: powtórzony klucz odpowiedzi")
        if len({a["text"] for a in answers}) != len(answers):
            warnings.append(f"{n}: dwie odpowiedzi mają identyczną treść")
        prev = cur_q.get(n)
        given = it.get("given") or {}
        rule = given.get("rule") if given.get("rule") is not None else (prev or {}).get("rule", rule_of(n))
        if rule is None:
            rule = rule_of(n)
        if simplified:
            refs = parse_basis(it["rules_raw"])
        else:
            refs = given.get("refs") if given.get("refs") is not None else (prev or {}).get("refs") or []
        for ref in refs:
            if ref.get("kind") == "text":
                warnings.append(f"{n}: odsyłacz nierozpoznany: {ref.get('raw')!r}")
        q: Dict[str, Any] = {
            "id": given.get("id") or (prev or {}).get("id") or id_of(n), "number": n, "rule": rule, "text": it["text"],
            "answers": answers, "refs": refs,
        }
        probe = {"refs": refs, "text": it["text"], "rule": rule}
        if given.get("topics") is not None:
            q["topics"] = list(given["topics"])
        elif prev is not None:
            q["topics"] = list(prev.get("topics") or [])
        else:
            q["topics"] = topics_for(probe)
        if given.get("kind"):
            q["kind"] = given["kind"]
        elif prev is not None and prev.get("kind"):
            q["kind"] = prev["kind"]
        else:
            q["kind"] = kind_for(probe)
        if prev is None and not (given.get("topics") is not None and given.get("kind")):
            review.append(n)
        q["multi"] = sum(1 for a in answers if a["correct"]) > 1
        questions.append(q)

    dup = sorted(n for n, c in seen.items() if c > 1)
    if dup:
        problems.append("powtórzone numery pytań: " + ", ".join(dup[:LIST_CAP]))
    if not questions and not problems:
        problems.append("katalog nie zawiera żadnego pytania")
    if problems:
        raise _bad("Katalog nie przeszedł walidacji: " + "; ".join(problems[:10]) + (f" (… i {len(problems) - 10} więcej)" if len(problems) > 10 else ""),
                   {"problems": problems[:LIST_CAP], "problems_count": len(problems)})

    questions.sort(key=lambda q: _num_key(q["number"]))
    meta = dict(data.get("meta") or cur_meta or {})
    meta.pop("version", None)
    meta["count"] = len(questions)
    full = {
        "meta": meta,
        "rules": data.get("rules") or (current or {}).get("rules") or default_rules(),
        "topics": data.get("topics") or (current or {}).get("topics") or default_topics(),
        "objasnienia": data.get("objasnienia") or (current or {}).get("objasnienia") or default_objasnienia(),
        "questions": questions,
    }
    return full, diff_report(current, full, review, warnings, simplified)


def _num_key(number: str) -> Tuple[int, int, int]:
    m = re.match(r"^(\d+)\.(\d+)$", number)
    if m:
        return (0, int(m.group(1)), int(m.group(2)))
    m = re.match(r"^RSZ\.(\d+)$", number, re.I)
    return (1, RSZ_RULE, int(m.group(1))) if m else (2, 0, 0)


def default_rules() -> List[Dict[str, Any]]:
    return [{"number": n, "title": t} for n, t in RULE_TITLES.items()] + [
        {"number": n, "title": t, "document": True} for n, t in DOC_SECTIONS.items()]


def default_topics() -> List[Dict[str, Any]]:
    return [{"id": tid, "label": label, "hint": hint} for tid, (label, hint) in TOPICS.items()]


def default_objasnienia() -> List[Dict[str, Any]]:
    return [{"num": n, "title": t} for n, t in OBJASNIENIA.items()]


# ---------------------------------------------------------------------------
# Raport różnic
# ---------------------------------------------------------------------------


def _cap(numbers: List[str]) -> Dict[str, Any]:
    return {"count": len(numbers), "numbers": numbers[:LIST_CAP], "truncated": len(numbers) > LIST_CAP}


def _short(text: Any, n: int = 160) -> str:
    text = str(text or "")
    return text if len(text) <= n else text[: n - 1] + "…"


def _correct(q: Mapping[str, Any]) -> List[str]:
    return sorted(a["key"] for a in q.get("answers") or [] if a.get("correct"))


def _refs_raw(q: Mapping[str, Any]) -> List[Any]:
    return [(r.get("kind"), r.get("raw"), r.get("chapter"), r.get("sub"), r.get("num"), r.get("title"), r.get("to")) for r in q.get("refs") or []]


def diff_report(current: Optional[Mapping[str, Any]], new: Mapping[str, Any], review: List[str], warnings: List[str], simplified: bool) -> Dict[str, Any]:
    old = {str(q["number"]): q for q in (current or {}).get("questions") or []}
    fresh = {q["number"]: q for q in new["questions"]}
    added = sorted((n for n in fresh if n not in old), key=_num_key)
    removed = sorted((n for n in old if n not in fresh), key=_num_key)
    text_ch: List[str] = []
    ans_ch: List[str] = []
    key_ch: List[str] = []
    refs_ch: List[str] = []
    samples: Dict[str, List[Dict[str, Any]]] = {"text": [], "answers": [], "key": [], "refs": []}
    for n in sorted((n for n in fresh if n in old), key=_num_key):
        a, b = old[n], fresh[n]
        if a.get("text") != b["text"]:
            text_ch.append(n)
            if len(samples["text"]) < SAMPLE_CAP:
                samples["text"].append({"number": n, "before": _short(a.get("text")), "after": _short(b["text"])})
        at = [(x.get("key"), x.get("text")) for x in a.get("answers") or []]
        bt = [(x["key"], x["text"]) for x in b["answers"]]
        if at != bt:
            ans_ch.append(n)
            if len(samples["answers"]) < SAMPLE_CAP:
                diffs = [{"key": k, "before": _short(dict(at).get(k)), "after": _short(dict(bt).get(k))}
                         for k in sorted({k for k, _ in at} | {k for k, _ in bt}) if dict(at).get(k) != dict(bt).get(k)]
                samples["answers"].append({"number": n, "diff": diffs[:4]})
        if _correct(a) != _correct(b):
            key_ch.append(n)
            if len(samples["key"]) < SAMPLE_CAP:
                samples["key"].append({"number": n, "before": _correct(a), "after": _correct(b)})
        if _refs_raw(a) != _refs_raw(b):
            refs_ch.append(n)
            if len(samples["refs"]) < SAMPLE_CAP:
                samples["refs"].append({"number": n, "before": [r.get("raw") for r in a.get("refs") or []],
                                        "after": [r.get("raw") for r in b["refs"]]})
    return {
        "format": "uproszczony" if simplified else "pełny",
        "has_current": bool(old),
        "total": len(fresh),
        "current_total": len(old),
        "new": _cap(added),
        "removed": _cap(removed),
        "text_changed": _cap(text_ch),
        "answers_changed": _cap(ans_ch),
        "key_changed": _cap(key_ch),
        "refs_changed": _cap(refs_ch),
        "review": {**_cap(sorted(review, key=_num_key)), "all": sorted(review, key=_num_key)},
        "warnings": {"count": len(warnings), "items": warnings[:LIST_CAP], "truncated": len(warnings) > LIST_CAP},
        "samples": samples,
    }


# ---------------------------------------------------------------------------
# Różnice pytanie po pytaniu, poprawki bez pliku, ostrzeżenia (14.12.2026)
# ---------------------------------------------------------------------------

import hashlib
import json

KINDS = ("wiedza", "scenariusz")
PATCH_KEYS = {"number", "text", "answers", "rules_text", "topics", "kind", "remove"}
DIFF_FIELDS = ("text", "answers", "key", "refs", "topics", "kind")


def rules_text_of(refs: Any) -> str:
    return "; ".join(str(r.get("raw")) for r in refs or [] if r.get("raw"))


def question_view(q: Mapping[str, Any]) -> Dict[str, Any]:
    """Pełne pytanie dla aplikacji (jak w katalogu + rules_text do edycji odsyłaczy)."""
    return {"id": q.get("id"), "number": q["number"], "rule": q.get("rule"), "text": q.get("text"),
            "answers": [{"key": a.get("key"), "text": a.get("text"), "correct": bool(a.get("correct"))} for a in q.get("answers") or []],
            "refs": list(q.get("refs") or []), "topics": list(q.get("topics") or []), "kind": q.get("kind"),
            "multi": bool(q.get("multi")), "rules_text": rules_text_of(q.get("refs"))}


def changed_fields(a: Mapping[str, Any], b: Mapping[str, Any]) -> List[str]:
    out: List[str] = []
    if a.get("text") != b.get("text"):
        out.append("text")
    if [(x.get("key"), x.get("text")) for x in a.get("answers") or []] != [(x.get("key"), x.get("text")) for x in b.get("answers") or []]:
        out.append("answers")
    if _correct(a) != _correct(b):
        out.append("key")
    if _refs_raw(a) != _refs_raw(b):
        out.append("refs")
    if list(a.get("topics") or []) != list(b.get("topics") or []):
        out.append("topics")
    if (a.get("kind") or None) != (b.get("kind") or None):
        out.append("kind")
    return out


def diff_items(old: List[Mapping[str, Any]], new: List[Mapping[str, Any]]) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    """Różnice dwóch list pytań (format pełny) posortowane po numerze. changed liczy też key_changed."""
    o = {str(q["number"]): q for q in old}
    n = {str(q["number"]): q for q in new}
    items: List[Dict[str, Any]] = []
    counts = {"new": 0, "removed": 0, "changed": 0, "key_changed": 0}
    for number in sorted(set(o) | set(n), key=lambda x: (_num_key(x), x)):
        a, b = o.get(number), n.get(number)
        if a is None:
            items.append({"number": number, "kind": "new", "fields": [], "before": None, "after": question_view(b)})
            counts["new"] += 1
        elif b is None:
            items.append({"number": number, "kind": "removed", "fields": [], "before": question_view(a), "after": None})
            counts["removed"] += 1
        else:
            fields = changed_fields(a, b)
            if fields:
                items.append({"number": number, "kind": "changed", "fields": fields, "before": question_view(a), "after": question_view(b)})
                counts["changed"] += 1
                if "key" in fields:
                    counts["key_changed"] += 1
    return items, counts


def apply_patches(questions: List[Dict[str, Any]], patches: Any, topic_ids: List[str]) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Nakłada poprawki (kolejno) na listę pytań w formacie pełnym. Zwraca (pytania, numery nowych pytań z tematami
    wyliczonymi automatycznie)."""
    if not isinstance(patches, list):
        raise _bad("Poprawki muszą być listą.")
    by: Dict[str, Dict[str, Any]] = {str(q["number"]): copy.deepcopy(q) for q in questions}
    review: List[str] = []
    known = set(topic_ids)
    for i, p in enumerate(patches):
        if not isinstance(p, Mapping):
            raise _bad(f"Poprawka {i + 1}: to nie jest obiekt.")
        number = number_of(p.get("number"))
        if not number or rule_of(number) is None:
            raise _bad(f"Poprawka {i + 1}: niepoprawny numer {p.get('number')!r} (oczekiwane „1.1” albo „RSZ.1”).")
        unknown = sorted(set(p) - PATCH_KEYS)
        if unknown:
            raise _bad(f"Poprawka {number}: nieznane pola: {', '.join(unknown)}.")
        if p.get("remove"):
            if number not in by:
                raise _bad(f"Poprawka {number}: nie ma takiego pytania do usunięcia.")
            del by[number]
            if number in review:
                review.remove(number)
            continue
        if p.get("topics") is not None:
            if not isinstance(p["topics"], list) or any(not isinstance(t, str) for t in p["topics"]):
                raise _bad(f"Poprawka {number}: tematy muszą być listą identyfikatorów.")
            bad = [t for t in p["topics"] if t not in known]
            if bad:
                raise _bad(f"Poprawka {number}: nieznany temat: {', '.join(bad)}. Wybierz z listy tematów katalogu.")
        if p.get("kind") is not None and p["kind"] not in KINDS:
            raise _bad(f"Poprawka {number}: rodzaj pytania „{p['kind']}” jest nieznany (dozwolone: {', '.join(KINDS)}).")
        answers = None
        if p.get("answers") is not None:
            if not isinstance(p["answers"], list) or any(not isinstance(a, Mapping) for a in p["answers"]):
                raise _bad(f"Poprawka {number}: odpowiedzi muszą być listą obiektów {{text, correct}}.")
            answers = [{"key": chr(ord("a") + k), "text": normalize_text(a.get("text")), "correct": bool(a.get("correct"))}
                       for k, a in enumerate(p["answers"])]
        q = by.get(number)
        if q is None:
            if not normalize_text(p.get("text")) or answers is None:
                raise _bad(f"Poprawka {number}: nowe pytanie wymaga pól „text” i „answers”.")
            q = {"id": id_of(number), "number": number, "rule": rule_of(number), "text": "", "answers": [], "refs": [],
                 "topics": [], "kind": None, "multi": False}
            by[number] = q
            q["_new"] = True
        if p.get("text") is not None:
            q["text"] = normalize_text(p["text"])
        if answers is not None:
            q["answers"] = answers
        if p.get("rules_text") is not None:
            q["refs"] = parse_basis(str(p["rules_text"]).strip())
        if p.get("topics") is not None:
            q["topics"] = list(p["topics"])
            q["_topics_given"] = True
        if p.get("kind") is not None:
            q["kind"] = p["kind"]
            q["_kind_given"] = True
        q["multi"] = sum(1 for a in q["answers"] if a.get("correct")) > 1
    out = []
    for q in by.values():
        if q.pop("_new", False):
            probe = {"refs": q["refs"], "text": q["text"], "rule": q["rule"]}
            if not q.pop("_topics_given", False):
                q["topics"] = topics_for(probe)
                review.append(q["number"])
            if not q.pop("_kind_given", False):
                q["kind"] = kind_for(probe)
        q.pop("_topics_given", None)
        q.pop("_kind_given", None)
        out.append(q)
    out.sort(key=lambda q: _num_key(q["number"]))
    return out, [n for n in review if n in by]


WARNING_FIXABLE = {"REF_UNKNOWN": "rules_text", "ALL_CORRECT": "answers", "DUP_ANSWERS": "answers",
                   "REVIEW_TOPICS": "topics", "NO_TOPICS": "topics"}


def _fp(value: Any) -> str:
    return hashlib.sha1(json.dumps(value, ensure_ascii=False, sort_keys=True, default=str).encode()).hexdigest()[:12]


def compute_warnings(questions: List[Mapping[str, Any]], review: Optional[List[str]] = None,
                     topic_labels: Optional[Mapping[str, str]] = None) -> List[Dict[str, Any]]:
    """Ostrzeżenia ze stabilnym id `numer:KOD` i odciskiem treści (`fp`), której dotyczą."""
    out: List[Dict[str, Any]] = []
    rv = set(review or [])
    labels = topic_labels or {}
    for q in sorted(questions, key=lambda x: _num_key(str(x["number"]))):
        n = str(q["number"])
        answers = q.get("answers") or []

        def add(code: str, message: str, fp: Any) -> None:
            out.append({"id": f"{n}:{code}", "code": code, "number": n, "message": message,
                        "fixable": WARNING_FIXABLE[code], "fp": _fp(fp)})

        unknown = [str(r.get("raw")) for r in q.get("refs") or [] if r.get("kind") == "text"]
        if unknown:
            add("REF_UNKNOWN", f"Pytanie {n}: w polu „Na podstawie” nie rozpoznano odsyłacza: "
                + ", ".join(f"„{u}”" for u in unknown) + ". Zapisz go np. jako „2:7” albo „Objaśnienie 3”.", unknown)
        if answers and all(a.get("correct") for a in answers):
            add("ALL_CORRECT", f"Pytanie {n}: wszystkie odpowiedzi są oznaczone jako poprawne.",
                [(a.get("text"), True) for a in answers])
        texts: Dict[str, List[str]] = {}
        for a in answers:
            texts.setdefault(str(a.get("text")), []).append(str(a.get("key")))
        dups = [keys for keys in texts.values() if len(keys) > 1]
        if dups:
            add("DUP_ANSWERS", f"Pytanie {n}: odpowiedzi o identycznej treści: "
                + "; ".join(" i ".join(f"{k})" for k in keys) for keys in dups) + ".", sorted(texts))
        topics = list(q.get("topics") or [])
        if not topics:
            add("NO_TOPICS", f"Pytanie {n} nie ma przypisanego żadnego tematu.", "")
        elif n in rv:
            names = ", ".join(labels.get(t, t) for t in topics)
            add("REVIEW_TOPICS", f"Nowe pytanie {n} ma tematy wyliczone automatycznie ({names}). Sprawdź, czy pasują.", topics)
    return out


def mark_acks(warnings: List[Dict[str, Any]], acks: Mapping[str, str], extra: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    """Dopisuje `acknowledged`: potwierdzenie liczy się, gdy odcisk treści jest ten sam; `extra` = świeże potwierdzenia."""
    fresh = set(extra or [])
    return [{**{k: v for k, v in w.items() if k != "fp"}, "acknowledged": w["id"] in fresh or acks.get(w["id"]) == w["fp"]}
            for w in warnings]
