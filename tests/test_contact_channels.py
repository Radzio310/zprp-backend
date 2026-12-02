"""
Kilka numerów i maili na kontakcie: logowanie (upsert w app/admin.py) wnosi
JEDNĄ wartość z profilu i nie może zjadać pozostałych ani podpisów.
"""

from app import contact_channels as CC


def _multi():
    return {
        "name": "Jan",
        "surname": "Nowak",
        "phone": "600500600;511222333",
        "phones": [
            {"value": "600500600", "label": "prywatny"},
            {"value": "511222333", "label": "klub"},
        ],
        "email": "jan@x.pl;nowak@klub.pl",
        "emails": [{"value": "jan@x.pl"}, {"value": "nowak@klub.pl", "label": "służbowy"}],
    }


def test_wartosc_juz_na_liscie_zostawia_kontakt_bez_zmian():
    rec = _multi()
    assert CC.merge_primary(rec, "phone", "+48 511 222 333") == rec
    assert CC.merge_primary(rec, "email", "Nowak@Klub.pl") == rec


def test_nowa_wartosc_zastepuje_glowna_a_reszta_i_podpisy_zostaja():
    out = CC.merge_primary(_multi(), "phone", "700800900")
    assert out["phone"] == "700800900;511222333"
    assert out["phones"] == [
        {"value": "700800900", "label": "prywatny"},
        {"value": "511222333", "label": "klub"},
    ]
    out = CC.merge_primary(out, "email", "nowy@x.pl")
    assert out["email"] == "nowy@x.pl;nowak@klub.pl"
    assert out["emails"][1] == {"value": "nowak@klub.pl", "label": "służbowy"}


def test_stary_kontakt_z_jedna_wartoscia_dziala_jak_dawniej():
    rec = {"name": "A", "surname": "B", "phone": "600500600", "email": ""}
    out = CC.merge_primary(rec, "phone", "700800900")
    assert out["phone"] == "700800900"
    assert "phones" not in out
    out = CC.merge_primary(out, "email", "a@b.pl")
    assert out["email"] == "a@b.pl" and "emails" not in out


def test_pusta_wartosc_nic_nie_kasuje_chyba_ze_overwrite():
    rec = _multi()
    assert CC.merge_primary(rec, "phone", "") == rec
    assert CC.merge_primary(rec, "phone", None, overwrite=True) == rec
    wiped = CC.merge_primary(rec, "phone", "", overwrite=True)
    assert wiped["phone"] == "" and "phones" not in wiped


def test_klub_wnosi_kilka_wartosci_naraz_i_nie_gubi_podpisanych():
    rec = {"phone": "111222333;600500600", "phones": [{"value": "111222333"}, {"value": "600500600", "label": "WhatsApp"}]}
    assert CC.merge_primary(rec, "phone", "600500600;111222333") == rec
    out = CC.merge_primary(rec, "phone", "999888777;444555666")
    assert out["phone"] == "999888777;444555666;600500600"
    assert out["phones"][-1] == {"value": "600500600", "label": "WhatsApp"}


def test_lista_przeterminowana_przez_stary_edytor_ustepuje_ciagowi():
    rec = {"phone": "511222333;700800900", "phones": [{"value": "600500600", "label": "prywatny"}, {"value": "511222333", "label": "klub"}]}
    assert CC.read_channels("phone", rec) == [{"value": "511222333", "label": "klub"}, {"value": "700800900"}]


def test_sama_lista_bez_ciagu_tez_daje_numery():
    # Tak czyta kontakty app/mentor_evaluations.py (telefon mentora).
    rec = {"phones": [{"value": "600 500 600", "label": "prywatny"}, "511222333", {"value": ""}]}
    assert CC.values_of("phone", rec) == ["600 500 600", "511222333"]
