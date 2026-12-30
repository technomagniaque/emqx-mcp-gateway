"""Suite de ``test_blocages_admis`` : des histoires tirées au sort, jugées par deux passerelles qui reçoivent les mêmes textes, l'une avec mémoire, l'autre sans."""
from __future__ import annotations

import random
import time
from datetime import timedelta

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from test_blocages_admis import p  # noqa: F401
from test_blocages_admis_suite import LIEU, bloques_par_le_controleur, lever, reposer
from test_bloquer import publier
from test_bloquer_groupe import document, g, numero, principal, signer  # noqa: F401
from test_bloquer_reprise import revoquer_le_chef
from test_demandes import PHRASE, lieu, modele  # noqa: F401
from test_documents_admin import regler, zone  # noqa: F401
from test_droits_admin import z  # noqa: F401
from test_revoquer import revoquer
from test_voler import identite

from mqtt_agent_bus.federation import documents as do
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import phrase as ph
from mqtt_agent_bus.federation import releve as rv
from mqtt_agent_bus.federation import vues
from mqtt_agent_bus.federation.certificats import empreinte, lire_certificat
from mqtt_agent_bus.federation.confiance import Confiance
from mqtt_agent_bus.federation.erreurs import ErreurFederation
from mqtt_agent_bus.federation.etat import Etat
from mqtt_agent_bus.federation.identifiants import octets_autorisation, signer_identifiants
from mqtt_agent_bus.federation.preuves import preuve
from mqtt_agent_bus.federation.rejeu import DE_CONFIANCE, RECEVOIR
from mqtt_agent_bus.federation.reseau import maintenant_utc
from mqtt_agent_bus.federation.revocations import lire_revocations, signer_revocations

MACHINES = ("mobile-g", "ia-g")


def accordees(g, *voulues):  # noqa: F811
    """Preuves (machine, brule, valable) signées par l'administrateur."""
    cle, faites = ph.ouvrir(g.cle[0].read_text(), PHRASE), []
    for machine, brule, valable in voulues:
        t = l.ecrire_json({"v": 1, "organisation": "organisation-a", "zone": "zone-a", "machine": machine, "brule": brule, "valable": valable})
        faites.append(preuve(t, cle.public_key(), cle.sign(octets_autorisation(t), ec.ECDSA(hashes.SHA256()))))
    return faites


# --- cas précis -----------------------------------------------------------------------------------
def test_une_levee_d_un_numero_plus_grand_ne_defait_pas_le_blocage_du_controleur(g, p, capsys):  # noqa: F811
    document(g, 1, {"mobile-g": 2}, preuves=accordees(g, ("mobile-g", 2, 1)))
    assert p.lire().numero("mobile-g") == 1
    revoquer_le_chef(g, capsys)
    assert p.lire().numero("mobile-g") == 1
    publier(g, 1, {"mobile-g": 1})
    assert numero(g, "mobile-g", refuses=None) is None
    assert p.lire().numero("mobile-g") is None


@pytest.mark.parametrize("premier", ["revoque", "en_regle"])
def test_un_texte_garde_puis_remplace_n_efface_plus_rien(g, p, premier):  # noqa: F811
    """La version 1, gardée une fois, a été remplacée par la 3. Le signataire de la 3 est révoqué à son tour, et la 1 arrive de nouveau."""
    for d in ("g3", "g4"):
        identite(g, "souscontroleur", "serveur-g", d)
    crt = {d: g.racine / d / "souscontroleur-serveur-g.crt" for d in ("g", "g3", "g4")}
    document(g, 1, {})
    p.lire()
    un = g.z / "documents" / "identifiants-serveur-g-1.json"
    document(g, 2, {"ia-g": 1}, identite="g3")
    assert p.lire().numero("ia-g") is None
    assert revoquer(g, crt["g3"], *([crt["g"]] if premier == "revoque" else []), "--garder", rv.empreinte_du_corps(un.read_text())) == 0
    assert reposer(p, un).numero("ia-g") == 1
    document(g, 3, {"mobile-g": 1}, identite="g4")
    assert p.lire().numero("mobile-g") is None
    assert revoquer(g, crt["g4"]) == 0
    assert p.lire().numero("mobile-g") is None
    try:
        reposer(p, un)
    except ErreurFederation:
        pass                                     # la refuser est permis aussi
    assert p.numero("mobile-g") is None and p.numero("ia-g") == 1


def test_un_autre_nom_de_chef_ne_defait_pas_la_trace_du_premier(g, p, capsys):  # noqa: F811
    """serveur-g.r2 a sa propre suite de versions, qui repart de 1 : elle ne se compare pas à celle de serveur-g."""
    document(g, 9, {"mobile-g": 1})
    p.lire()
    revoquer_le_chef(g, capsys)
    identite(g, "souscontroleur", "serveur-g.r2", "g2")
    document(g, 1, {}, identite="g2")
    assert p.lire().numero("mobile-g") is None                               # admis sans être gardé : il n'efface rien
    document(g, 2, {"ia-g": 1}, identite="g2")
    assert p.lire().numero("ia-g") is None
    un = g.z / "documents" / "identifiants-serveur-g-1.json"
    assert revoquer(g, g.racine / "g2" / "souscontroleur-serveur-g.r2.crt", "--garder", rv.empreinte_du_corps(un.read_text())) == 0
    assert reposer(p, un).numero("ia-g") == 1
    assert p.numero("mobile-g") is None


def test_garder_efface_aussi_un_mandat_plus_grand(g, p):  # noqa: F811
    identite(g, "souscontroleur", "serveur-g", "g3")
    document(g, 1, {"mobile-g": 1})
    p.lire()
    un, neuf = g.z / "documents" / "identifiants-serveur-g-1.json", g.racine / "g3" / "souscontroleur-serveur-g.crt"
    document(g, 2, {"mobile-g": 1, "ia-g": 1}, identite="g3", mandat=2)
    assert p.lire().numero("ia-g") is None
    assert revoquer(g, neuf, "--garder", rv.empreinte_du_corps(un.read_text())) == 0
    assert reposer(p, un).numero("ia-g") == 1 and p.numero("mobile-g") is None
    p.redemarrer()
    assert p.numero("ia-g") == 1 and p.numero("mobile-g") is None


@pytest.mark.parametrize("listes, admise", [
    ({"s1": False}, False), ({"s1": True}, True), ({"c": True}, True), ({"c": False}, False), ({"s1": True, "c": False}, True), ({"s1": False, "c": True}, False),
    ({"s1": True, "s2": False}, False), ({"s1": True, "s2": True}, True)])
def test_qui_peut_garder_un_texte_de_l_ancien_certificat(g, p, listes, admise):  # noqa: F811
    """Listes qui révoquent le certificat neuf : signataire -> cite la version 1, signée par l'ancien, en règle. Le secours passe avant le contrôleur ; deux secours doivent s'accorder."""
    identite(g, "souscontroleur", "serveur-g", "g3")
    document(g, 1, {"mobile-g": 1})
    p.lire()
    document(g, 2, {"mobile-g": 1, "ia-g": 1}, identite="g3")
    assert p.lire().numero("ia-g") is None
    un, neuf = g.z / "documents" / "identifiants-serveur-g-1.json", g.racine / "g3" / "souscontroleur-serveur-g.crt"
    g.terminal = True
    for qui, cite in listes.items():
        texte = l.ecrire_json({"v": 1, "organisation": "organisation-a", "mandat": 1, "version": 1, "emis": l.ecrire_date(maintenant_utc()), "pour_zone": "zone-a" if qui == "c" else None,
                               "revoques": [empreinte(lire_certificat(neuf.read_text()))], "groupes": [], "documents_gardes": [rv.empreinte_du_corps(un.read_text())] if cite else []})
        signataire = vues.controleur(g.racine / "c", "zone-a") if qui == "c" else do._signataire(g.racine / qui)
        (g.z / "documents" / f"revocations-{qui}-1.json").write_text(signer_revocations(texte, signataire))
    if admise:
        assert reposer(p, un).numero("ia-g") == 1
    else:
        with pytest.raises(ErreurFederation, match="plus ancien"):
            reposer(p, un)
        assert p.numero("ia-g") is None
    assert p.numero("mobile-g") is None


@pytest.mark.parametrize("qui", ["chef", "controleur", "controleur_apres"])
def test_une_levee_dont_l_administrateur_est_parti_ne_retient_pas_l_outil(g, p, capsys, qui):  # noqa: F811
    """Admise avant son départ, elle compte encore : le blocage suivant doit passer au-dessus."""
    lever(g, capsys)
    assert p.lire().numero("mobile-g") == 1
    avant = l.ecrire_date(maintenant_utc())
    while l.ecrire_date(maintenant_utc()) == avant:                          # l'outil rejoue le dossier dans l'ordre des dates, à la seconde
        time.sleep(.05)
    g.terminal = True
    assert regler(g, "--retirer-administrateur", "admin-1", "--administrateur", g.fiche[1]) == 0
    g.terminal = False
    assert p.lire().numero("mobile-g") == 1
    if qui == "controleur_apres":
        revoquer_le_chef(g, capsys)
        assert p.lire().numero("mobile-g") == 1
    if qui == "chef":
        signer(g, capsys, "mobile-g")
    else:
        principal(g, capsys, "mobile-g")
    assert p.lire().numero("mobile-g") is None


def test_l_outil_retient_le_plus_grand_numero_de_toutes_les_versions(g, capsys):  # noqa: F811
    """La version 2, d'un nouveau certificat, dit moins que la 1 ; les deux sont tombées, et le contrôleur avait déjà signé le numéro 1."""
    document(g, 1, {"mobile-g": 5})
    revoquer_le_chef(g, capsys)
    identite(g, "souscontroleur", "serveur-g", "g3")
    document(g, 2, {"mobile-g": 2}, identite="g3")
    assert revoquer(g, g.racine / "g3" / "souscontroleur-serveur-g.crt") == 0
    g.terminal = False
    publier(g, 1, {"mobile-g": 1})
    principal(g, capsys, "mobile-g")
    assert bloques_par_le_controleur(g) == {"mobile-g": 5}


def garder_puis_remplacer(g, p, premier, lue=True):  # noqa: F811
    """La version 1 bloque mobile-g ; la 2, fausse, est écartée en gardant la 1 ; la 3 la remplace, puis son signataire est révoqué. ``lue`` : la passerelle reçoit la 3 à temps."""
    for d in ("g3", "g4"):
        identite(g, "souscontroleur", "serveur-g", d)
    crt = {d: g.racine / d / "souscontroleur-serveur-g.crt" for d in ("g", "g3", "g4")}
    document(g, 1, {"mobile-g": 1}, preuves=accordees(g, ("mobile-g", 1, 2)))
    p.lire()
    un = g.z / "documents" / "identifiants-serveur-g-1.json"
    document(g, 2, {"mobile-g": 1, "ia-g": 1}, identite="g3")
    p.lire()
    assert revoquer(g, crt["g3"], *([crt["g"]] if premier == "revoque" else []), "--garder", rv.empreinte_du_corps(un.read_text())) == 0
    assert reposer(p, un).numero("ia-g") == 1 and p.numero("mobile-g") == 2
    avant = l.ecrire_date(maintenant_utc())
    while l.ecrire_date(maintenant_utc()) == avant:
        time.sleep(.05)
    document(g, 3, {"mobile-g": 2}, identite="g4")
    if lue:
        assert p.lire().numero("mobile-g") is None
    else:
        p.vus.add("identifiants-serveur-g-3.json")
    assert revoquer(g, crt["g4"]) == 0
    return un


@pytest.mark.parametrize("premier", ["revoque", "en_regle"])
def test_une_passerelle_qui_n_a_pas_la_suite_ne_rouvre_rien(g, p, premier):  # noqa: F811
    """Elle en est restée à la version 1 quand arrive la liste qui révoque le signataire de la 3 : ce que la 1 bloquait reste bloqué, sa remplaçante reste admise."""
    un = garder_puis_remplacer(g, p, premier, lue=False)
    for _ in range(2):
        assert p.lire().numero("mobile-g") == 2 and p.numero("ia-g") == 1
        p.redemarrer()
    p.vus.discard("identifiants-serveur-g-3.json")
    with pytest.raises(ErreurFederation, match="révoqué"):
        p.lire()
    p.vus.add("identifiants-serveur-g-3.json")
    try:
        reposer(p, un)
    except ErreurFederation:
        pass
    assert p.numero("mobile-g") == 2 and p.numero("ia-g") == 1


@pytest.mark.parametrize("remplacee_", [True, False])
def test_la_liste_suivante_ne_redit_que_les_textes_encore_en_place(g, p, remplacee_):  # noqa: F811
    """Un texte gardé et pas encore remplacé se redit toujours, sinon il tomberait."""
    if remplacee_:
        un = garder_puis_remplacer(g, p, "revoque")
    else:
        document(g, 1, {"mobile-g": 1})
        un = g.z / "documents" / "identifiants-serveur-g-1.json"
        assert revoquer(g, g.racine / "g" / "souscontroleur-serveur-g.crt", "--garder", rv.empreinte_du_corps(un.read_text())) == 0
        assert revoquer(g, "ab" * 32) == 0
    derniere = lire_revocations((g.z / "documents" / "revocations-admin-organisation-a-1-2.json").read_text())
    assert (rv.empreinte_du_corps(un.read_text()) in derniere.documents_gardes) == (not remplacee_)


@pytest.mark.parametrize("abime", [b"", b"[]", b"{}", b'{"corps":1}', b"\xff\xfe", b"null", b'{"corps":"{}","cert_pem":"","sig":""}', "dossier", "lien"])
def test_un_fichier_abime_n_empeche_pas_de_bloquer(g, capsys, abime):  # noqa: F811
    document(g, 1, {"mobile-g": 3})
    f = g.z / "documents" / "identifiants-serveur-g-2.json"
    if abime == "dossier":
        f.mkdir()
    elif abime == "lien":
        f.symlink_to(g.racine / "rien")
    else:
        f.write_bytes(abime)
    principal(g, capsys, "mobile-g")
    assert bloques_par_le_controleur(g) == {"mobile-g": 3}


# --- tirage au sort -------------------------------------------------------------------------------
class Histoire:
    """Quatre certificats de chef (trois du même nom, un ``.r2``), le contrôleur, des listes de révocation, le temps, des redémarrages."""

    def __init__(self, g, outils, chemin, graine):  # noqa: F811
        self.g, self.o, self.r, self.chemin, self.dit = g, outils, random.Random(graine), chemin, [graine]
        self.avec, self.sans = self.ouvrir(), Etat(":memory:", memoire_blocages=False)
        self.quand, self.textes, self.dernier, self.admises = outils.debut, [], {}, set()
        self.revoques, self.groupes, self.listes, self.version, self.du_controleur, self.v_controleur = set(), set(), 0, 0, {}, 0
        for genre, brut in outils.initiaux:
            assert self.donner(genre, brut) == "admis"

    def ouvrir(self):
        e = Etat(self.chemin)
        e._base.execute("PRAGMA synchronous=OFF")
        return e

    def donner(self, genre, brut):
        codes = []
        for e in (self.avec, self.sans):
            try:
                RECEVOIR[genre](e, brut, self.o.locale if genre in DE_CONFIANCE else e.confiance(self.o.locale, self.quand), self.quand)
                codes.append("admis")
            except ErreurFederation as exc:
                codes.append(exc.code)
        assert codes[0] == codes[1], self.dit
        return codes[0]

    def signer(self, qui, version, brules):
        siennes = [k for k in self.o.preuves if brules.get(k[0]) == k[1] and self.r.random() < .35]
        corps = {"v": 1, "organisation": "organisation-a", "zone": "zone-a", "groupe": None if qui == "c" else "serveur-g", "mandat": 1, "version": version,
                 "emis": l.ecrire_date(self.quand), "brules": brules, "preuves": [self.o.preuves[k] for k in siennes], "suspendus": [m for m in MACHINES if self.r.random() < .1]}
        brut = signer_identifiants(l.ecrire_json(corps), self.o.signataires[qui])
        code = self.donner("identifiants", brut)
        self.dit.append((qui, version, brules, siennes, code))
        return code == "admis" and (brut, siennes)

    def chef(self):
        qui = self.r.choice(["g", "g2", "g3", "g4"])
        self.version = max(1, self.version + self.r.choice([0, 1, 1, 1, 2]))
        brules = self.tirer()
        if fait := self.signer(qui, self.version, brules):
            self.textes.append(fait[0])
            self.admises |= set(fait[1])
            self.dernier[qui] = brules

    def controleur(self):
        nouveaux = self.tirer()
        brules = {m: max(nouveaux.get(m, 0), self.du_controleur.get(m, 0)) for m in {**nouveaux, **self.du_controleur}}
        if self.signer("c", self.v_controleur + 1, brules):
            self.v_controleur, self.du_controleur = self.v_controleur + 1, brules

    def tirer(self):
        return {m: self.r.randint(1, 3) for m in MACHINES if self.r.random() < .6}

    def revoquer(self):
        if self.r.random() < .2:
            self.groupes.add("serveur-g")
        else:
            self.revoques.add(self.r.choice(["g", "g2", "g3", "g4"]))
        self.listes += 1
        texte = l.ecrire_json({"v": 1, "organisation": "organisation-a", "mandat": 1, "version": self.listes, "emis": l.ecrire_date(self.quand), "pour_zone": None,
                               "revoques": sorted(self.o.marques[d] for d in self.revoques), "groupes": sorted(self.groupes), "documents_gardes": []})
        self.dit.append(("liste", sorted(self.revoques), sorted(self.groupes), self.donner("revocations", signer_revocations(texte, self.o.secours))))

    def attendre(self):
        self.quand += timedelta(days=self.r.choice([10, 400, 740]))
        self.dit.append(("attendre", (self.quand - self.o.debut).days))

    def rejouer(self):
        if self.textes:
            self.dit.append(("rejouer", self.donner("identifiants", self.r.choice(self.textes))))

    def redemarrer(self):
        avant = self.numeros(self.avec)
        self.avec.fermer()
        self.avec = self.ouvrir()
        self.dit.append("redemarrer")
        assert self.numeros(self.avec) == avant, self.dit

    def juge(self, etat):
        return etat.identifiants(etat.confiance(self.o.locale, self.quand), self.quand)

    def numeros(self, etat):
        j = self.juge(etat)
        return [(j.numero(*LIEU, m), j.suspendu(*LIEU, m)) for m in MACHINES]

    def controler(self):
        a, b, confiance = self.juge(self.avec), self.juge(self.sans), self.avec.confiance(self.o.locale, self.quand)
        for m in MACHINES:
            numero_, sans = a.numero(*LIEU, m), b.numero(*LIEU, m)
            assert a.suspendu(*LIEU, m) == b.suspendu(*LIEU, m), self.dit
            # Seule ouverture permise : une remplaçante qu'un administrateur a accordée, dans un document déjà admis.
            assert numero_ in (None, sans) or numero_ > 1 and (m, numero_ - 1, numero_) in self.admises, (m, sans, numero_, self.dit)
            for qui, brules in self.dernier.items():
                try:
                    confiance.verifier(self.o.signataires[qui].cert_pem, "organisation-a", self.quand)
                except ErreurFederation:
                    assert a.brule(*LIEU, m) >= brules.get(m, 0), (m, qui, self.dit)

    def jouer(self):
        gestes = {self.chef: 8, self.controleur: 4, self.revoquer: 3, self.attendre: .5, self.rejouer: 1.5, self.redemarrer: 1}
        try:
            for _ in range(self.r.randint(4, 11)):
                self.r.choices(list(gestes), list(gestes.values()))[0]()
                self.controler()
        finally:
            self.avec.fermer()
            self.sans.fermer()


class Outils:
    def __init__(self, g):  # noqa: F811
        for d, nom in (("g3", "serveur-g"), ("g4", "serveur-g"), ("g2", "serveur-g.r2")):
            identite(g, "souscontroleur", nom, d)
        self.signataires = {d: vues.controleur(g.racine / d, "zone-a") for d in ("c", "g", "g2", "g3", "g4")}
        self.marques = {d: empreinte(lire_certificat(s.cert_pem)) for d, s in self.signataires.items()}
        g.terminal = True
        self.secours = do._signataire(g.racine / "s1")
        cles = [(m, b, v) for m in MACHINES for b in (1, 2, 3) for v in (1, b + 1)]
        self.preuves = dict(zip(cles, accordees(g, *cles), strict=True))
        self.locale, self.debut = Confiance.charger(g.z / "confiance.json"), maintenant_utc()
        self.initiaux = [(k, x.read_text()) for k in ("reglages", "attributions") for x in sorted((g.z / "documents").glob(f"{k}-*.json"))]


@pytest.mark.parametrize("graines", [range(30, 70)])
def test_la_memoire_ne_fait_que_fermer(g, graines, tmp_path):  # noqa: F811
    outils = Outils(g)
    for graine in graines:
        Histoire(g, outils, tmp_path / f"{graine}.sqlite", graine).jouer()
