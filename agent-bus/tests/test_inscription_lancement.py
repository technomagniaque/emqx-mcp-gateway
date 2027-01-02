"""Programme ``mqtt-agent-bus inscription`` : fichier jugé en entier, documents déposés par la passerelle, liste de Google, redémarrage."""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace as NS

import pytest
from cryptography.hazmat.primitives import serialization as se

import attestation_outils as o
import inscription_outils
from federation_outils import Autorite, pem_cle
from inscription_outils import JOUR, ORG, ZONE, Essai
from test_inscription_serveur import CREER, INSCRIRE, OUVRIR, RENOUVELER, appeler, client_tls, corps_ouvrir, horloge_reelle  # noqa: F401
from test_reseau import attendre, port_libre

from mqtt_agent_bus.federation import attributions as at
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import partage
from mqtt_agent_bus.federation.certificats import empreinte, lire_certificat
from mqtt_agent_bus.federation.entree import POSEE, lire_listes, series
from mqtt_agent_bus.federation.erreurs import ErreurFederation
from mqtt_agent_bus.federation.etat import Etat
from mqtt_agent_bus.federation.mosquitto import AC_APPAREILS, TELEPHONES
from mqtt_agent_bus.federation.revocations import signer_revocations
from mqtt_agent_bus.inscription import google as go
from mqtt_agent_bus.inscription.autorite import AutoriteAppareils
from mqtt_agent_bus.inscription import lancement as la
from mqtt_agent_bus.inscription.serveur import Indisponible


def ICI():
    return inscription_outils.MAINTENANT


def code_de(faire):
    with pytest.raises(ErreurFederation) as refus:
        faire()
    return refus.value.code


class Banc:
    """Une organisation d'essai, ses fichiers, et la base de la passerelle qui dépose."""

    def __init__(self, tmp):
        self.e, self.tmp, self.passerelle, self.services = Essai(), tmp, Etat(":memory:"), []
        self.heure, self.port, self.processus = NS(plus=timedelta(0)), port_libre(), []
        for nom, texte in (("confiance.json", self.e.texte_confiance), ("ac.crt", self.e.appareils.pem), ("ac.cle", pem_cle(self.e.appareils.cle)),
                           ("racines.pem", o.en_pem(self.e.telephone.racine))):
            self.ecrire(nom, texte)
        self.google(ICI())
        self.attribuer(1, ["mobile-g1", "mobile-g2"])

    def horloge(self):
        return ICI() + self.heure.plus

    def ecrire(self, nom, texte, mode=0o600):
        (self.tmp / nom).touch(mode)
        (self.tmp / nom).write_text(texte)
        (self.tmp / nom).chmod(mode)
        return nom

    def google(self, lue, entrees=None):
        self.ecrire("google.json", l.ecrire_json({"v": 1, "lue": l.ecrire_date(lue), "liste": {"entries": entrees or {}}}))

    def attribuer(self, version, telephones):
        texte = l.ecrire_json({"v": 1, "zone": ZONE, "souscontroleur": f"{ORG}/serveur-g", "mandats": {ORG: 1}, "version": version,
                               "emis": l.ecrire_date(ICI()), "telephones": telephones, "agents": []})
        self.passerelle.recevoir_attribution(at.signer_attribution(texte, [(ORG, self.e.controleur)]), self.e.confiance, ICI())
        self.deposer()

    def revoquer(self, *marques, version=1):
        texte = l.ecrire_json({"v": 1, "organisation": ORG, "mandat": 1, "version": version, "emis": l.ecrire_date(ICI()), "revoques": sorted(marques), "groupes": [],
                               "pour_zone": None, "documents_gardes": []})
        self.passerelle.recevoir_revocations(signer_revocations(texte, self.e.secours), self.e.confiance, ICI())
        self.deposer()

    def deposer(self, quand=None):
        partage.deposer(self.tmp / "documents.json", self.passerelle, ORG, self.e.confiance, quand or self.horloge())

    def fichier(self, **change):
        return self.tmp / self.ecrire("inscription.json", json.dumps({
            "v": 1, "organisation": ORG, "nom_organisation": "Organisation A", "noms_zones": {ZONE: "Zone A"}, "confiance": "confiance.json", "base": "inscription.db",
            "documents": "documents.json", "autorite": {"certificat": "ac.crt", "cle": "ac.cle"}, "ecoute": {"hote": "::", "port": self.port},
            "noms": ["127.0.0.1", "::1", "passerelle.example"], "acces": [{"hote": "passerelle.example", "port": 8883, "chemin": "WAN_SANS_VPN", "priorite": 1}],
            "android": {"applications": {o.PAQUET: [o.EMPREINTE]}, "niveaux": ["strongbox", "tee"], "racines": "racines.pem", "liste": "google.json"}, **change}))

    def service(self, **change):
        s = la.preparer(self.fichier(**change), horloge=self.horloge)
        self.services.append(s)
        s._google._telecharger = self._absent            # aucun essai ne sort de la machine
        s.demarrer()
        self.e.service = s._inscription
        return s

    @staticmethod
    def _absent():
        raise OSError("pas de réseau")

    def lancer(self, *options):
        journal = open(self.tmp / "journal", "a")
        self.processus.append(subprocess.Popen([sys.executable, "-m", "mqtt_agent_bus", "inscription", "--fichier", str(self.tmp / "inscription.json"), *options],
                                               stderr=journal, stdout=journal))
        return self.processus[-1]

    def appeler(self, chemin, corps, cert=None, hote="127.0.0.1"):
        return appeler(NS(server_address=(None, self.port)), client_tls(self.e, cert, self.tmp), chemin, corps, hote)[:2]

    def journal(self):
        return (self.tmp / "journal").read_text()

    def repond(self):
        try:
            return self.appeler(OUVRIR, corps_ouvrir())[0] == 404
        except OSError:
            return False

    def fermer(self):
        for p in self.processus:
            if p.poll() is None:
                p.kill()
                p.wait()
        for s in self.services:
            if not s._arret.is_set():
                s.arreter()


@pytest.fixture
def b(tmp_path):
    x = Banc(tmp_path)
    yield x
    x.fermer()


def test_le_vrai_programme_de_l_invitation_au_renouvellement(b):
    """Un appareil entre ; tué net puis relancé, le service rend la même réponse, et le code ne sert plus à personne d'autre."""
    b.fichier()
    b.lancer()
    assert attendre(b.repond, 20), b.journal()
    demande = b.e.demande(quand=ICI())
    assert b.appeler(CREER, demande, hote="::1")[0] == 200
    assert b.appeler(CREER, demande) == (403, {"erreur": "demande_refusee", "message": "demande déjà reçue"})
    b.e.service.ouvrir = lambda brut, _: b.appeler(OUVRIR, brut)[1]
    requete = b.e.requete(b.e.code, b.e.corps_telephone(b.e.ouvrir(b.e.code, ICI())))
    statut, r = b.appeler(INSCRIRE, requete)
    assert statut == 200 and r["machine"] == "mobile-a1"
    cert = (r["certificats"]["tls"], pem_cle(b.e.cle_tls))
    autre = b.e.requete(b.e.code, b.e.corps_telephone(b.e.ouvrir(b.e.code, ICI())))
    b.processus[-1].kill()
    b.processus[-1].wait()
    b.lancer()
    assert attendre(b.repond, 20), b.journal()
    assert b.appeler(INSCRIRE, requete) == (200, r)
    assert b.appeler(INSCRIRE, autre)[1]["erreur"] == "invitation_inconnue"
    assert b.appeler(RENOUVELER, '{"roles":["tls","ordres"]}', cert)[1]["certificats"] == r["certificats"]
    b.revoquer(empreinte(lire_certificat(cert[0])))
    assert attendre(lambda: b.appeler(RENOUVELER, '{"roles":["tls"]}', cert)[1].get("erreur") == "appareil_revoque", 15), b.journal()
    b.processus[-1].send_signal(signal.SIGTERM)
    assert b.processus[-1].wait(20) == 0
    assert all(oct((b.tmp / nom).stat().st_mode)[-3:] == "600" for nom in ("inscription.db", "inscription.db.documents"))
    assert b.e.code[4:] not in b.journal() and "Traceback" not in b.journal()


def test_verifier_ne_touche_a_rien(b):
    b.fichier()
    avant = sorted(p.name for p in b.tmp.iterdir())
    assert b.lancer("--verifier").wait(20) == 0, b.journal()
    assert sorted(p.name for p in b.tmp.iterdir()) == sorted([*avant, "journal"])
    b.fichier(v=2)
    assert b.lancer().wait(20) == 78 and b.lancer("--launchd").wait(20) == 0


@pytest.mark.parametrize("change", [
    {"v": 2}, {"inconnu": 1}, {"noms": []}, {"noms": ["*.example"]}, {"noms": ["a b"]}, {"acces": []}, {"acces": [{"hote": "h", "port": 0, "chemin": "VPN", "priorite": 1}]},
    {"acces": [{"hote": "h", "port": 1, "chemin": "ailleurs", "priorite": 1}]}, {"ecoute": {"hote": "::", "port": 70000}}, {"ecoute": {"hote": "::"}}, {"base": ":memory:"},
    {"documents": None}, {"nom_organisation": ""}, {"noms_zones": ["zone-a"]}, {"android": None},
    {"android": {"applications": {}, "niveaux": ["tee"], "racines": "racines.pem", "liste": "g"}},
    {"android": {"applications": {o.PAQUET: []}, "niveaux": ["tee"], "racines": "racines.pem", "liste": "g"}},
    {"android": {"applications": {o.PAQUET: [o.EMPREINTE]}, "niveaux": [], "racines": "racines.pem", "liste": "g"}},
    {"android": {"applications": {o.PAQUET: [o.EMPREINTE]}, "niveaux": ["logiciel"], "racines": "racines.pem", "liste": "g"}}])
def test_fichier_mal_ecrit(b, change):
    assert code_de(lambda: la.preparer(b.fichier(**change), essai=True)) in ("champ_invalide", "version_inconnue")


def test_zone_ou_organisation_d_ailleurs(b):
    assert code_de(lambda: la.preparer(b.fichier(noms_zones={"zone-b": "B"}), essai=True)) == "organisation_hors_zone"
    assert code_de(lambda: la.preparer(b.fichier(noms_zones={"zone-x": "X"}), essai=True)) == "zone_inconnue"


@pytest.mark.parametrize("nom, mode", [("ac.cle", 0o640), ("ac.crt", 0o622), ("confiance.json", 0o666), ("racines.pem", 0o664), ("inscription.json", 0o620)])
def test_droits_des_fichiers(b, nom, mode):
    f = b.fichier()
    (b.tmp / nom).chmod(mode)
    assert code_de(lambda: la.preparer(f, essai=True)) == "fichier_expose"


def test_autorite_refusee(b):
    """Hors ligne, inconnue, sans sa clé, encore fermée ou expirée."""
    def essai(ac, cle=None):
        b.ecrire("ac.crt", ac.pem)
        b.ecrire("ac.cle", cle or pem_cle(ac.cle))
        return code_de(lambda: la.preparer(b.fichier(), essai=True))
    ferme = b.e.appareils.cle.private_bytes(se.Encoding.PEM, se.PrivateFormat.PKCS8, se.BestAvailableEncryption(b"phrase")).decode()
    assert essai(b.e.racine) == essai(b.e.autre) == "autorite_non_permise"
    assert essai(b.e.appareils, pem_cle(b.e.racine.cle)) == essai(b.e.appareils, ferme) == essai(b.e.appareils, "rien") == "cle_refusee"
    b.ecrire("ac.cle", pem_cle(b.e.appareils.cle))
    assert code_de(lambda: la.preparer(b.fichier(), essai=True, horloge=lambda: ICI() + 4000 * JOUR)) == "certificat_expire"


def test_un_seul_programme_par_base(b):
    b.service()
    assert code_de(lambda: la.preparer(b.fichier(), horloge=b.horloge)) == "deja_lance"


def test_racines_google_avec_mldsa87_dans_service_inscription(b):
    from test_inscription_attestation import _racine_mldsa87_pem

    pem_mldsa = _racine_mldsa87_pem().decode("ascii")
    pem_origine = (b.tmp / "racines.pem").read_text()

    # Lot mixte (racine classique + racine ML-DSA-87) : démarrable sous cryptography 43.
    b.ecrire("racines.pem", pem_origine + pem_mldsa)
    s = la.preparer(b.fichier(), essai=True, horloge=b.horloge)
    s.arreter()

    # Racine ML-DSA-87 seule (aucune racine utilisable par la bibliothèque locale) : refus net au chargement.
    b.ecrire("racines.pem", pem_mldsa)
    assert code_de(lambda: la.preparer(b.fichier(), essai=True, horloge=b.horloge)) == "certificat_invalide"

    # Dépassement du plafond MAX_RACINES : refus champ_invalide.
    b.ecrire("racines.pem", pem_origine + pem_mldsa * la.MAX_RACINES)
    assert code_de(lambda: la.preparer(b.fichier(), essai=True, horloge=b.horloge)) == "champ_invalide"


# --- documents de la passerelle -----------------------------------------------------------------------------------------------------
def test_sans_documents_recents_personne_n_entre(b):
    """Une révocation a pu se perdre. Rien n'est brûlé : la même demande passe quand la passerelle dépose de nouveau."""
    s = b.service()
    i = b.e.inviter(quand=ICI())
    corps = corps_ouvrir(i["code"])
    assert b.appeler(OUVRIR, corps)[0] == 200
    b.heure.plus = timedelta(minutes=10, seconds=1)
    s.actualiser()
    assert b.appeler(OUVRIR, corps) == (500, {"erreur": "erreur_interne", "message": "le service n'est pas prêt ; réessayer plus tard"})
    b.deposer()
    s.actualiser()
    assert b.appeler(OUVRIR, corps)[0] == 200


def test_depot_absent_au_demarrage(b):
    (b.tmp / "documents.json").rename(b.tmp / "ailleurs")
    s = b.service()
    assert b.appeler(OUVRIR, corps_ouvrir())[0] == 500
    b.deposer()
    s.actualiser()
    assert b.appeler(OUVRIR, corps_ouvrir())[0] == 404


@pytest.mark.parametrize("faire", ["futur", "tuyau", "lien", "vide", "abime", "champ", "dossier"])
def test_depot_qui_ne_sert_pas(b, faire):
    """Jamais bloqué, jamais cru ; ce qui était en vigueur le reste, puis se ferme avec le temps."""
    s, f = b.service(), b.tmp / "documents.json"
    bon = f.read_text()
    f.rename(b.tmp / "vrai.json")
    if faire == "futur":
        b.deposer(b.horloge() + timedelta(hours=1))
    elif faire == "tuyau":
        os.mkfifo(f)
    elif faire == "lien":
        f.symlink_to(b.tmp / "vrai.json")
    elif faire == "dossier":
        f.mkdir()
    else:
        f.write_text({"vide": "", "abime": bon[:-9], "champ": bon.replace('"lots"', '"lot"')}[faire])
    s.actualiser()
    assert s._panne and b.appeler(OUVRIR, corps_ouvrir())[0] == 404
    b.heure.plus = timedelta(minutes=11)
    s.actualiser()
    assert b.appeler(OUVRIR, corps_ouvrir())[0] == 500


def test_un_ancien_depot_ne_ramene_rien(b):
    """La passerelle peut retenir un document, pas revenir sur un numéro déjà vu ; même après un redémarrage du service."""
    s, ancien = b.service(), (b.tmp / "documents.json").read_text()
    assert b.e.inviter_g(quand=ICI())["machine"] == "mobile-g1"
    b.attribuer(2, ["mobile-g9"])
    s.actualiser()
    assert b.e.inviter_g(quand=ICI())["machine"] == "mobile-g9"
    s.arreter()
    (b.tmp / "documents.json").write_text(ancien)
    s = b.service()
    assert code_de(lambda: b.e.inviter_g(quand=ICI())) == "aucun_identifiant_libre"           # mobile-g9 est pris, mobile-g1 et g2 ne sont plus à ce groupe


def test_document_falsifie_ignore(b):
    s = b.service()
    vrai = json.loads((b.tmp / "documents.json").read_text())
    lot = json.loads(vrai["lots"][0])
    lot["documents"][0]["texte"] = lot["documents"][0]["texte"].replace("mobile-g2", "mobile-x9").replace('\\"version\\":1', '\\"version\\":7')
    (b.tmp / "documents.json").write_text(l.ecrire_json({**vrai, "lots": [l.ecrire_json(lot)]}))
    s.actualiser()
    b.e.inviter_g(quand=ICI())
    assert b.e.inviter_g(quand=ICI())["machine"] == "mobile-g2"


def test_une_revocation_deposee_annule_l_invitation_de_son_signataire(b):
    s = b.service()
    i = b.e.inviter(quand=ICI())
    b.revoquer(empreinte(lire_certificat(b.e.controleur.cert_pem)))
    s.actualiser()
    assert b.appeler(OUVRIR, corps_ouvrir(i["code"]))[1]["erreur"] == "invitation_inconnue"
    assert [x for x, _ in s._registre.journal()] == ["invitation", "invitation_annulee"]


def test_un_nom_revoque_ne_se_redonne_qu_une_fois_la_porte_fermee(b):
    """L'ancien téléphone a encore un certificat valable : sous le même nom, il lirait le courrier du nouveau."""
    s = b.service()
    vide = (b.tmp / TELEPHONES).read_text()
    assert lire_listes(vide, [b.e.appareils.cert], ICI()) and not series(vide)
    i = b.e.inviter(quand=ICI())
    pems = b.e.inscrire(i["code"], b.e.corps_telephone(b.e.ouvrir(i["code"], ICI())), ICI())["certificats"]
    numeros = {lire_certificat(p).serial_number for p in pems.values()}
    agent = b.e.inviter(type="agent", identifiant="ia-a1", quand=ICI())
    a = b.e.inscrire(agent["code"], b.e.corps_agent(b.e.ouvrir(agent["code"], ICI())), ICI())["certificats"]["tls"]
    b.revoquer(empreinte(lire_certificat(pems["tls"])), empreinte(lire_certificat(a)))
    s.actualiser()
    deposee = (b.tmp / TELEPHONES).read_text()
    assert series(deposee) == numeros and (b.tmp / TELEPHONES).stat().st_mode & 0o777 == 0o640

    def redonner(**plus):
        return b.e.inviter(quand=ICI(), **plus)["machine"]
    fausse = AutoriteAppareils(b.e.autre.pem, pem_cle(b.e.autre.cle)).signer_liste(dict.fromkeys(numeros, ICI()), ICI())
    for posee in (None, vide, fausse, "abîmée"):                                # pas encore, ancienne, ou pas de notre autorité
        if posee is not None:
            b.ecrire(POSEE, posee)
        assert code_de(redonner) == "nom_a_liberer"
    assert redonner(identifiant="mobile-a2") == "mobile-a2"
    b.ecrire(POSEE, deposee)
    assert redonner() == "mobile-a1"
    assert code_de(lambda: redonner(type="agent", identifiant="ia-a1")) == "nom_a_liberer"      # le serveur de la zone ne connaît pas cette liste


def test_base_restauree(b):
    """Rien n'entre avant un dépôt plus récent que la restauration ; un appareil que la base a oublié reste refusé."""
    s = b.service()
    i = b.e.inviter(quand=ICI())
    pems = b.e.inscrire(i["code"], b.e.corps_telephone(b.e.ouvrir(i["code"], ICI())), ICI())["certificats"]
    b.revoquer(empreinte(lire_certificat(pems["tls"])))
    s.actualiser()
    refuses = series((b.tmp / TELEPHONES).read_text())
    s.arreter()
    (b.tmp / "inscription.db").rename(b.tmp / "perdue.db")               # sauvegarde d'avant l'inscription
    marqueur = b.tmp / "inscription.db.reprise_requise"
    marqueur.write_bytes(b"\xff illisible")
    b.heure.plus = timedelta(minutes=1)
    s = b.service()
    assert b.appeler(OUVRIR, corps_ouvrir())[0] == 500 and marqueur.exists()
    assert len(refuses) == 2 and series((b.tmp / TELEPHONES).read_text()) == refuses
    s.arreter()
    s = b.service()                                                      # arrêté au milieu : il reprend où il en était
    assert b.appeler(OUVRIR, corps_ouvrir())[0] == 500
    b.deposer(datetime.now(timezone.utc) + timedelta(seconds=2))
    s.actualiser()
    assert not marqueur.exists() and b.appeler(OUVRIR, corps_ouvrir())[0] == 404
    b.heure.plus = 92 * JOUR
    s._refaire_liste(b.horloge())
    assert not series((b.tmp / TELEPHONES).read_text())                  # aucun certificat d'alors ne peut plus servir


def test_la_liste_se_refait_chaque_jour(b):
    s, f = b.service(), b.tmp / TELEPHONES
    def date():
        return next(iter(lire_listes(f.read_text(), [b.e.appareils.cert], b.horloge()).values()))[0].last_update_utc
    premiere = date()
    b.heure.plus = timedelta(hours=23)
    s.actualiser(tout=True)
    assert date() == premiere
    b.heure.plus = timedelta(hours=25)
    s.actualiser(tout=True)
    assert date() == premiere + timedelta(hours=25)
    f.rename(b.tmp / "perdue")
    s.actualiser(tout=True)
    assert f.exists()


def test_une_autorite_revoquee_n_est_plus_deposee(b):
    une = (b.tmp / AC_APPAREILS).read_text()
    b.revoquer(empreinte(b.e.appareils.cert))
    assert une == b.e.appareils.pem and (b.tmp / AC_APPAREILS).read_text() == b.e.appareils.pem       # la confiance donnée au dépôt est celle d'avant
    confiance = b.passerelle.confiance(b.e.confiance, ICI())
    partage.deposer(b.tmp / "documents.json", b.passerelle, ORG, confiance, ICI())
    assert (b.tmp / AC_APPAREILS).read_text() == ""


def test_ce_qui_est_depose(b):
    """Ni droits ni configuration, rien d'une autre organisation ; lisible par le groupe du dossier, jamais par tous."""
    d = json.loads((b.tmp / "documents.json").read_text())
    assert {x["genre"] for lot in d["lots"] for x in json.loads(lot)["documents"]} == {"attributions"}
    assert (b.tmp / "documents.json").stat().st_mode & 0o777 == 0o640 and not list(b.tmp.glob(".documents*"))
    partage.deposer(b.tmp / "autre.json", b.passerelle, "organisation-b", b.e.confiance, ICI())
    assert json.loads((b.tmp / "autre.json").read_text())["lots"] == []


# --- liste de Google ----------------------------------------------------------------------------------------------------------------
def test_sans_liste_de_google_les_telephones_attendent(b):
    """Refuser pour de bon ferait croire à un téléphone douteux. Le code n'est pas brûlé, et un agent n'en a pas besoin."""
    b.google(ICI() - 8 * JOUR)
    s = b.service()
    i = b.e.inviter(quand=ICI())
    requete = b.e.requete(i["code"], b.e.corps_telephone(b.e.ouvrir(i["code"], ICI())))
    assert b.appeler(INSCRIRE, requete)[0] == 500
    agent = b.e.inviter(type="agent", identifiant="ia-a1", quand=ICI())
    assert b.appeler(INSCRIRE, b.e.requete(agent["code"], b.e.corps_agent(b.e.ouvrir(agent["code"], ICI()))))[0] == 200
    s._google._telecharger = lambda: b'{"entries":{}}'
    assert s._google.relire() and b.appeler(INSCRIRE, requete)[0] == 200


def test_liste_de_google_gardee_et_relue(b):
    def liste():
        return go.Liste([], b.tmp / "google.json", b.horloge, lambda: reponse[0])
    reponse = [b'{"entries":{"abc":{"status":"REVOKED"}}}']
    assert liste()()[1] == {"entries": {}}
    x = liste()
    assert x.relire() and "abc" in x()[1]["entries"] and "abc" in liste()()[1]["entries"]
    for mauvaise in (b"", b"[]", b"{}", b'{"entries":[]}', b"<html>", b'{"entries":{}}' + b" " * go.MAX_LISTE):
        reponse[0] = mauvaise
        assert not x.relire() and "abc" in x()[1]["entries"]                 # la dernière bonne reste
    b.heure.plus = 7 * JOUR + timedelta(seconds=1)
    with pytest.raises(Indisponible):
        x()
    for texte in ("", "{}", '{"v":1,"lue":"hier","liste":{}}'):
        b.ecrire("google.json", texte)
        with pytest.raises(Indisponible):
            liste()()
    (b.tmp / "google.json").rename(b.tmp / "x")
    with pytest.raises(Indisponible):
        liste()()


def test_liste_de_google_d_un_autre_site(monkeypatch):
    class Reponse:
        url = "https://ailleurs.example/attestation/status"
        __enter__, __exit__ = (lambda s: s), (lambda s, *a: None)
        read = staticmethod(lambda n: b'{"entries":{}}')
    monkeypatch.setattr(go.urllib.request, "urlopen", lambda *a, **k: Reponse())
    with pytest.raises(OSError):
        go.telecharger()
    Reponse.url = go.ADRESSE
    assert go.telecharger()


# --- certificat HTTPS ---------------------------------------------------------------------------------------------------------------
def test_certificat_https_refait_en_marche(b):
    """À mi-vie, sans arrêt ; une connexion neuve voit le nouveau."""
    import socket
    s = b.service()

    def vu():
        with client_tls(b.e).wrap_socket(socket.create_connection(("127.0.0.1", b.port)), server_hostname="127.0.0.1") as c:
            return c.getpeercert(True)
    premier = vu()
    s.actualiser()
    assert vu() == premier
    assert 44 * JOUR < s._tls_fin - ICI() < 46 * JOUR
    s._tls_fin = ICI()
    s.actualiser()
    assert vu() != premier and s._tls_fin > ICI() + 44 * JOUR


def test_autorites_du_client_tls(b):
    """Un certificat d'une autre autorité, même au bon nom, n'ouvre pas de connexion."""
    b.service()
    intrus = Autorite("fausse").signataire("telephone-mobile-a1")
    with pytest.raises(OSError):
        b.appeler(RENOUVELER, '{"roles":["tls"]}', (intrus.cert_pem, intrus.cle_pem))
