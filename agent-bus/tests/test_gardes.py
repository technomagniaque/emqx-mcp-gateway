"""Un appareil volé reste bloqué quand celui qui l'a bloqué est volé à son tour : les textes cités par une déclaration de vol, chez de vrais ``Etat``, dans tous les ordres."""
from __future__ import annotations

import itertools
import json

import pytest
from test_bloquer import GROUPE, bloquer
from test_demandes import lieu, modele  # noqa: F401
from test_documents_admin import regler, zone  # noqa: F401
from test_droits_admin import droits, regle, z  # noqa: F401
from test_voler import attente, confirme, declarer, lire, neuf, prouver, renouveler, titulaire_unique, v, voler  # noqa: F401

from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import releve as rv
from mqtt_agent_bus.federation import vues
from mqtt_agent_bus.federation.cles_ordres import signer_cles_ordres, verifier_cles_ordres
from mqtt_agent_bus.federation.confiance import Confiance
from mqtt_agent_bus.federation.configuration import signer_configuration, verifier_configuration
from mqtt_agent_bus.federation.droits import signer_droits, verifier_droits
from mqtt_agent_bus.federation.erreurs import ErreurFederation
from mqtt_agent_bus.federation.etat import Etat
from mqtt_agent_bus.federation.identifiants import signer_identifiants, verifier_identifiants
from mqtt_agent_bus.federation.nominations import signer_nominations, verifier_nominations
from mqtt_agent_bus.federation.reseau import maintenant_utc


def poser(v, version, par, *noms, mandat=1):  # noqa: F811
    """Blocages signés par l'identité ``par`` ; rend l'empreinte du texte."""
    texte = l.ecrire_json({"v": 1, "organisation": "organisation-a", "zone": "zone-a", "groupe": None, "mandat": mandat, "version": version, "emis": l.ecrire_date(maintenant_utc()),
                           "brules": dict.fromkeys(noms, 1), "preuves": [], "suspendus": []})
    (v.z / "documents" / f"identifiants-{version}.json").write_text(signer_identifiants(texte, vues.controleur(v.racine / par, "zone-a")))
    return vues.sha(texte)


def bloques(e, c, t, *noms):
    i = e.identifiants(c, t)
    return [bool(i.brule("zone-a", GROUPE, n)) for n in noms]


def tous_les_ordres(v, noms, *machines):  # noqa: F811
    """Chaque ordre d'arrivée, réessais compris comme en service : même résultat partout."""
    vus = set()
    for ordre in itertools.permutations(noms):
        e, restent = neuf(v, "reglages-1")[0], list(ordre)
        for _ in noms:
            for n in list(restent):
                try:
                    neuf(v, n, e=e)
                    restent.remove(n)
                except ErreurFederation:
                    pass
        t = maintenant_utc()
        c = e.confiance(Confiance.charger(v.z / "confiance.json"), t)
        vus.add(tuple(bloques(e, c, t, *machines)))
    return vus


def test_ancien_certificat_garde_d_office(v, capsys):  # noqa: F811
    poser(v, 1, "c", "mobile-k")
    crt = renouveler(v)
    capsys.readouterr()
    voler(v, "--certificat", crt, qui=("--cle", v.cle[0], "--certificat", crt))
    dit = capsys.readouterr().out
    assert "restent bloqués mobile-k" in dit and "PAS le certificat accusé" in dit
    assert tous_les_ordres(v, ["vol-1", "identifiants-1"], "mobile-k") == {(True,)}


@pytest.mark.parametrize("d_abord_le_neuf", [True, False])
@pytest.mark.parametrize("signe_par", ["c", "c2"])
def test_les_deux_certificats_accuses_l_un_apres_l_autre(v, d_abord_le_neuf, signe_par):  # noqa: F811
    crts = [renouveler(v), v.racine / "c" / "controleur-zone-a.crt"]
    poser(v, 1, signe_par, "mobile-k")
    for crt in crts if d_abord_le_neuf else crts[::-1]:
        voler(v, "--certificat", crt, qui=("--cle", v.cle[0], "--certificat", crt))
    assert tous_les_ordres(v, ["vol-1", "vol-2", "identifiants-1"], "mobile-k") == {(True,)}


def interim(v, capsys, *noms):  # noqa: F811
    """Le principal est volé, le primaire bloque ces machines sous son mandat."""
    voler(v)
    v.terminal = False
    capsys.readouterr()
    assert bloquer(v, *noms, "--voir") == 0 and bloquer(v, "--confirmer", confirme(capsys)[1], "--identite", v.racine / "g") == 0
    v.terminal = True


def accuser_g(v):  # noqa: F811
    assert declarer(v, accuse="serveur-g") == 0 and prouver(v, "--secours", v.racine / "s1") == 0 and prouver(v, "--cle", v.cle[0]) == 0


def test_primaire_devenu_principal_puis_vole(v, capsys):  # noqa: F811
    interim(v, capsys, "mobile-m")
    accuser_g(v)
    assert "restent bloqués mobile-m" in capsys.readouterr().out
    assert tous_les_ordres(v, ["vol-1", "vol-2", "identifiants-1"], "mobile-m") == {(True,)}


def test_le_primaire_vole_apres_le_retour_du_principal(v, capsys):  # noqa: F811
    interim(v, capsys, "mobile-m")
    crt = renouveler(v)
    garde = rv.empreinte_du_corps(lire(v, "identifiants-1"))
    certificat = rv.signataires(json.dumps({"cert_pem": crt.read_text()}))[0][1]
    texte = l.ecrire_json({"v": 1, "organisation": "organisation-a", "zone": "zone-a", "version": 1, "emis": l.ecrire_date(maintenant_utc()), "certificat": certificat,
                           "documents_gardes": [garde]})
    (v.z / "documents" / "retour-1.json").write_text(rv.signer_retour(texte, [vues.controleur(v.racine / "g", "zone-a")]))
    e, c, t = neuf(v, "reglages-1", "vol-1", "identifiants-1", "retour-1")
    assert bloques(e, c, t, "mobile-m") == [True]
    accuser_g(v)
    cites = json.loads(json.loads(lire(v, "vol-2"))["corps"])["documents_gardes"]
    assert garde in cites
    for avec_retour in (["retour-1"], []):
        e, c, t = neuf(v, "reglages-1", "vol-1", "identifiants-1", *avec_retour, "vol-2")
        assert bloques(e, c, t, "mobile-m") == [True]


def test_un_secondaire_jamais_titulaire_n_a_rien_a_garder(v, capsys):  # noqa: F811
    e = poser(v, 1, "h", "mobile-x")
    crt = v.racine / "h" / "souscontroleur-serveur-h.crt"
    capsys.readouterr()
    assert declarer(v, "--certificat", crt, "--garder", e, accuse="serveur-h") == 78
    t = maintenant_utc()
    corps = {"v": 1, "organisation": "organisation-a", "zone": "zone-a", "version": 1, "emis": l.ecrire_date(t), "secours": [], "documents_gardes": [e],
             "accuse": {"cn": "souscontroleur-serveur-h", "certificat": rv.signataires(lire(v, "identifiants-1"))[0][1]}}
    vol = rv.lire_succession(lire(v, "succession-1"))
    texte = rv.signer_vol(l.ecrire_json({**corps, "succession": vol.empreinte}), lire(v, "succession-1"))
    c = Etat(":memory:").confiance(Confiance.charger(v.z / "confiance.json"), t, plus=[(rv.JUGES, rv.lire_vol(texte))])
    with pytest.raises(ErreurFederation):
        neuf_ = Etat(":memory:")
        neuf_.recevoir_identifiants(lire(v, "identifiants-1"), c, t)


def test_un_texte_cite_ne_remplace_jamais_celui_du_successeur(v, capsys):  # noqa: F811
    """Même avec un numéro et un mandat plus grands : il était connu du dossier seulement, et arrive en dernier."""
    futur = int(maintenant_utc().timestamp())
    poser(v, 9, "c", "mobile-k", mandat=futur)
    voler(v)
    cite = lire(v, "identifiants-9")
    v.terminal = False
    capsys.readouterr()
    (v.z / "documents" / "identifiants-9.json").rename(v.racine / "de-cote.json")
    assert bloquer(v, "mobile-m", "--voir") == 0 and bloquer(v, "--confirmer", confirme(capsys)[1], "--identite", v.racine / "g") == 0
    e, c, t = neuf(v, "reglages-1", "vol-1", "identifiants-1")
    with pytest.raises(ErreurFederation, match="document_ancien|mandat_depasse|identifiant_oublie"):
        e.recevoir_identifiants(cite, c, t)
    assert bloques(e, e.confiance(Confiance.charger(v.z / "confiance.json"), t), t, "mobile-m") == [True]


def test_un_vieux_texte_cite_n_efface_aucun_blocage(v, capsys):  # noqa: F811
    """Un préparateur malhonnête cite l'avant-dernier texte de l'ancien certificat ; une passerelle qui a le dernier le garde comme base."""
    vieux = poser(v, 1, "c", "mobile-k")
    crt = renouveler(v)
    assert declarer(v, "--certificat", crt) == 0
    p = attente(v)
    assert vieux in p.read_text()
    poser(v, 2, "c", "mobile-k", "mobile-m")
    capsys.readouterr()
    assert prouver(v, "--cle", v.cle[0], "--certificat", crt) == 78 and "garde_inconnue" in capsys.readouterr().err         # l'outil le voit
    d = v.z / "documents"
    autre = d / "identifiants-2.json"
    autre.rename(v.racine / "de-cote.json")
    assert prouver(v, "--cle", v.cle[0], "--certificat", crt) == 0
    (v.racine / "de-cote.json").rename(autre)
    e, c, t = neuf(v, "reglages-1", "identifiants-1", "identifiants-2", "vol-1")
    with pytest.raises(ErreurFederation, match="document_ancien|identifiant_oublie"):
        neuf(v, "identifiants-1", e=e)
    assert titulaire_unique(c) == "serveur-g"


@pytest.mark.parametrize(("noms", "refus"), [(("mobile-k", "mobile-m"), None), (("mobile-m",), "identifiant_oublie")])
def test_un_texte_cite_remplace_celui_tombe_avec_le_role(v, noms, refus):  # noqa: F811
    """Le texte en place vient de l'ancien certificat, que personne n'accuse. Le voleur a fait monter le mandat avec le neuf."""
    poser(v, 2, "c", *noms)
    crt, t = renouveler(v), maintenant_utc()
    droits_du_voleur = signer_droits(l.ecrire_json({"v": 1, "zone": "zone-a", "avec": "zone-b", "mandats": {"organisation-a": int(t.timestamp())}, "version": 1,
                                                    "emis": l.ecrire_date(t), "sortie": [], "entree": [], "ouvertures": []}),
                                     [("organisation-a", vues.controleur(v.racine / "c2", "zone-a"))])
    voler(v, "--certificat", crt, qui=("--cle", v.cle[0], "--certificat", crt))
    poser(v, 1, "c", "mobile-k")                                          # connu de la passerelle, pas du dossier qui a servi à déclarer
    e, c, t = neuf(v, "reglages-1", "identifiants-1")
    e.recevoir_droits(droits_du_voleur, c, t)
    neuf(v, "vol-1", e=e)
    if refus:
        with pytest.raises(ErreurFederation, match=refus):
            neuf(v, "identifiants-2", e=e)
        return
    _, c, t = neuf(v, "identifiants-2", e=e)
    assert bloques(e, c, t, *noms) == [True, True]


def test_un_certificat_revoque_par_une_liste_reste_refuse(v):  # noqa: F811
    garde = poser(v, 1, "c", "mobile-k")
    crt = renouveler(v)
    voler(v, "--certificat", crt, qui=("--cle", v.cle[0], "--certificat", crt))
    c = neuf(v, "reglages-1", "vol-1")[1]
    vieux = rv.signataires(lire(v, "identifiants-1"))[0][1]
    pem = (v.racine / "c" / "controleur-zone-a.crt").read_text()
    assert c.verifier(pem, "organisation-a", maintenant_utc(), garde)
    with pytest.raises(ErreurFederation, match="certificat_revoque"):
        c.avec_revocations("organisation-a", "admin-organisation-a-1", [vieux]).verifier(pem, "organisation-a", maintenant_utc(), garde)


def test_au_niveau_limite_seuls_les_blocages_tiennent(v, capsys):  # noqa: F811
    """Un blocage n'ouvre rien : le primaire seul peut le garder. Droits, table et clés d'ordres cités de la même façon tombent."""
    assert regler(v, "--regler", "vol=2") == 0
    blocage = poser(v, 1, "c", "mobile-k")
    ancien, crt, t = vues.controleur(v.racine / "c", "zone-a"), renouveler(v), maintenant_utc()
    commun = {"v": 1, "version": 1, "emis": l.ecrire_date(t)}
    du_controleur = {**commun, "organisation": "organisation-a", "zone": "zone-a", "mandat": 1}
    autres = [(verifier_droits, signer_droits(l.ecrire_json({**commun, "zone": "zone-a", "avec": "zone-b", "mandats": {"organisation-a": 1}, "sortie": [], "entree": [],
                                                            "ouvertures": []}), [("organisation-a", ancien)])),
              (verifier_configuration, signer_configuration(l.ecrire_json({**du_controleur, "passerelle": "passerelle-1", "membres": [], "coupures": [], "limites": {"reserve": 1000, "par_seconde": 30}}), ancien)),
              (verifier_cles_ordres, signer_cles_ordres(l.ecrire_json({**du_controleur, "groupe": None, "cles": {}}), ancien)),
              (verifier_nominations, signer_nominations(l.ecrire_json({**du_controleur, "nominations": []}), ancien))]
    assert declarer(v, "--certificat", crt) == 0
    corps = json.loads(json.loads(attente(v).read_text())["corps"])
    assert corps["documents_gardes"] == [blocage]
    corps["documents_gardes"] = sorted([blocage, *(rv.empreinte_du_corps(b) for _, b in autres)])
    vol = rv.lire_vol(rv.signer_vol(l.ecrire_json(corps), lire(v, "succession-1")))
    locale = Confiance.charger(v.z / "confiance.json")

    def tiennent(*plus):
        c, vus = Etat(":memory:").confiance(locale, t, plus=plus), []
        for verifier, brut in [(verifier_identifiants, lire(v, "identifiants-1")), *autres]:
            try:
                verifier(brut, c, t)
                vus.append(True)
            except ErreurFederation as exc:
                assert exc.code in {"droits_non_signes", "configuration_non_signee", "cles_ordres_non_signees", "nominations_non_signees"}, exc
                vus.append(False)
        return vus
    assert tiennent() == [True] * 5 and tiennent((rv.JUGES, vol)) == [True, True, False, True, True]     # une table ne se garde jamais : celle en place reste (§ 5)
    assert tiennent((rv.PRIMAIRE_LIMITE, vol)) == [True, False, False, False, False]
    capsys.readouterr()
    assert prouver(v, "--identite", v.racine / "g", "--certificat", crt) == 0 and "SEUL à signer" not in capsys.readouterr().out
    e, c, t = neuf(v, "reglages-1", "reglages-2", "vol-1", "identifiants-1")
    assert bloques(e, c, t, "mobile-k") == [True]
    assert tous_les_ordres(v, ["reglages-2", "vol-1", "identifiants-1"], "mobile-k") == {(True,)}


def test_l_outil_dit_ce_que_le_primaire_seul_ne_garde_pas(v, z, capsys):  # noqa: F811
    assert regler(v, "--regler", "vol=2") == 0
    v.terminal = False
    capsys.readouterr()
    assert droits(v, "--voir", sortie=[regle()]) == 0 and droits(v, "--confirmer", confirme(capsys)[1], "--identite", v.racine / "c") == 0
    v.terminal = True
    [texte] = (v.z / "documents").glob("droits-*.json")
    crt = renouveler(v)
    capsys.readouterr()
    assert declarer(v, "--certificat", crt, "--garder", rv.empreinte_du_corps(texte.read_text())) == 0
    assert "TOMBE si le primaire est SEUL à signer : droits, version 1" in capsys.readouterr().out
