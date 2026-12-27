"""Vol du contrôleur principal : succession, déclaration, retour. Un petit monde à part, avec de vraies signatures."""
from __future__ import annotations

import base64
import json
from datetime import timedelta

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from federation_outils import Autorite
from test_federation import MAINTENANT, code_de

from mqtt_agent_bus.federation import identifiants as idf
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import nominations as nm
from mqtt_agent_bus.federation import reglages as rg
from mqtt_agent_bus.federation import releve as rl
from mqtt_agent_bus.federation import revocations as r
from mqtt_agent_bus.federation.adresses import lire_adresse
from mqtt_agent_bus.federation.certificats import empreinte, lire_certificat
from mqtt_agent_bus.federation.confiance import Confiance
from mqtt_agent_bus.federation.erreurs import ErreurFederation
from mqtt_agent_bus.federation.etat import Etat
from mqtt_agent_bus.federation.preuves import empreinte_cle, preuve

O, Z = "organisation-a", "zone-a"
MAITRE, PRIMAIRE, SECONDAIRE = f"controleur-{Z}", "souscontroleur-machine-b", "souscontroleur-machine-c"
S1, S2, S3 = (f"admin-{O}-{n}" for n in (1, 2, 3))
DATE = l.ecrire_date(MAINTENANT)
AC, AC_APPAREILS = Autorite("hors ligne a"), Autorite("appareils a")
CERTS = {cn: AC.signataire(cn)
         for cn in (MAITRE, PRIMAIRE, SECONDAIRE, S1, S2, S3, "souscontroleur-machine-d")}
NEUF, COMPLICE = AC.signataire(MAITRE), AC.signataire(MAITRE)
ADMIN, ADMIN_2 = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())


def marque(s):
    return empreinte(lire_certificat(s.cert_pem))


def signe(cle, octets):
    return cle.public_key(), cle.sign(octets, ec.ECDSA(hashes.SHA256()))


class Monde:
    def __init__(self, vol=1, successeur="principal_et_administrateur", secondaire=True, chemin=":memory:", succession=True):
        self.locale = Confiance.lire(l.ecrire_json({
            "v": 1, "organisations": {O: {"ac_pem": AC.pem, "ac_appareils_pem": AC_APPAREILS.pem, "revoquee": False}},
            "zones": {Z: {"organisations": [O], "criticite": "standard", "controleurs": {O: "claude@machine-a/principal"}}},
            "certificats_revoques": []}))
        self.etat, self.n = Etat(chemin), 0
        self.conf = self.locale
        self.reglages = self.regler(vol=vol, successeur=successeur)
        if succession:
            self.succession = self.succeder(secondaire="machine-c" if secondaire else None, accord=successeur != "principal")

    def suite(self):
        self.n += 1
        return self.n

    def regler(self, qui=(S1,), accords=(), **champs):
        c = {"v": 1, "organisation": O, "zone": Z, "version": self.suite(), "emis": DATE, "levee": True, "ouverture": "sensible",
             "nomination": "secours", "seuil": 1, "successeur": "principal_et_administrateur", "vol": 1,
             "secours_partage": "deux_juges",
             "genres": ["telephone", "cle_materielle"], "decisions": [], "administrateurs": {
                 "mobile-a1": {"genre": "telephone", "groupe": None, "cle": empreinte_cle(ADMIN.public_key())},
                 "mobile-a2": {"genre": "telephone", "groupe": "machine-b", "cle": empreinte_cle(ADMIN_2.public_key())}}, **champs}
        corps = l.ecrire_json(c)
        self.etat.recevoir_reglages(rg.signer_reglages(corps, [CERTS[q] for q in qui],
                                                      [signe(a, rg.octets_accord(corps)) for a in accords]), self.conf, MAINTENANT)
        return rg._lire_corps(corps).empreinte

    def texte_succession(self, qui=None, primaire="machine-b", secondaire="machine-c", accord=True, cle=ADMIN, panne=None):
        def place(m):
            return m and {"nom": m, "adresse": f"claude@{m}/principal"}
        corps = l.ecrire_json({"v": 1, "organisation": O, "zone": Z, "version": self.suite(), "emis": DATE,
                               "primaire": place(primaire), "secondaire": place(secondaire), "panne": panne})
        return rl.signer_succession(corps, qui or CERTS[MAITRE], [signe(cle, rl.octets_succession(corps, accord=True))] if accord else [])

    def succeder(self, **kw):
        brut = self.texte_succession(**kw)
        self.etat.recevoir_succession(brut, self.conf, MAINTENANT)
        return brut

    def texte_vol(self, qui=(), admin=None, accuse=None, secours=(), gardes=None, succession=None, version=None):
        succession = succession or self.succession
        accuse = accuse or (MAITRE, CERTS[MAITRE])
        corps = l.ecrire_json({
            "v": 1, "organisation": O, "zone": Z, "version": version or self.suite(), "emis": DATE,
            "succession": rl.empreinte_du_corps(succession),
            "accuse": {"cn": accuse[0], "certificat": marque(accuse[1])}, "secours": [marque(CERTS[s]) for s in secours],
            "documents_gardes": [self.reglages] if gardes is None else list(gardes)})
        return rl.signer_vol(corps, succession, [CERTS[q] for q in qui],
                             [signe(admin, rl.octets_vol(corps, accord=True))] if admin else [])

    def voler(self, *a, **kw):
        self.conf = self.etat.recevoir_vol(self.texte_vol(*a, **kw), self.locale, MAINTENANT)
        return self.conf

    def rendre(self, qui, neuf=NEUF, admin=None, gardes=()):
        corps = l.ecrire_json({"v": 1, "organisation": O, "zone": Z, "version": self.suite(), "emis": DATE,
                               "certificat": marque(neuf), "documents_gardes": list(gardes)})
        brut = rl.signer_retour(corps, [q if not isinstance(q, str) else CERTS[q] for q in qui],
                                [signe(admin, rl.octets_retour(corps, accord=True))] if admin else [])
        self.conf = self.etat.recevoir_retour(brut, self.locale, MAINTENANT)
        return rl.empreinte_du_corps(brut)

    def bloquer(self, qui, brules=None, quand=1):
        corps = l.ecrire_json({"v": 1, "organisation": O, "zone": Z, "groupe": None, "mandat": quand, "version": self.suite(), "emis": DATE,
                               "brules": brules or {"mobile-a1": 1}, "suspendus": [], "preuves": []})
        self.etat.recevoir_identifiants(idf.signer_identifiants(corps, CERTS[qui]), self.conf, MAINTENANT)

    def revoquer(self, qui, *certs, groupes=(), zone=None, gardes=()):
        corps = l.ecrire_json({"v": 1, "organisation": O, "mandat": 1, "version": self.suite(), "emis": DATE,
                               "revoques": [marque(c) for c in certs], "groupes": list(groupes), "pour_zone": zone,
                               "documents_gardes": list(gardes)})
        self.conf = self.etat.recevoir_revocations(r.signer_revocations(corps, CERTS[qui]), self.locale, MAINTENANT)

    def role(self, qui):
        s = CERTS[qui] if isinstance(qui, str) else qui
        try:
            return self.conf.role(self.conf.verifier(s.cert_pem, O, MAINTENANT), Z)
        except Exception as exc:
            return getattr(exc, "code", exc)

    def vivant(self, qui):
        return self.role(qui) != "certificat_revoque"


# --- succession -------------------------------------------------------------------------------------------------------------

def test_succession_acceptee_sans_effet_tant_que_le_principal_va_bien():
    m = Monde()
    assert (m.role(MAITRE), m.role(PRIMAIRE), m.role(SECONDAIRE)) == ("complet", None, None)


@pytest.mark.parametrize("qui", [S1, PRIMAIRE])
def test_seul_le_principal_nomme(qui):
    m = Monde(succession=False)
    assert code_de(lambda: m.succeder(qui=CERTS[qui])) == "succession_non_signee"


def test_succession_confirmee_par_un_administrateur_de_toute_la_zone():
    m = Monde(succession=False)
    assert code_de(lambda: m.succeder(accord=False)) == "accord_manquant"
    assert code_de(lambda: m.succeder(cle=ADMIN_2)) == "accord_manquant"            # responsable d'un groupe
    assert code_de(lambda: m.succeder(cle=ec.generate_private_key(ec.SECP256R1()))) == "accord_manquant"
    m.succeder()


@pytest.mark.parametrize("mode,role", [(2, "limite"), (3, "complet")])
def test_succession_du_principal_seul_designe_encore_le_primaire(mode, role):
    """Le risque que décrit l'avertissement : c'est la seule chose signée par l'accusé seul qui compte."""
    m = Monde(vol=mode, successeur="principal")
    m.succession = m.succeder(primaire="machine-d", secondaire=None, accord=False)
    m.voler(["souscontroleur-machine-d"])
    assert (m.role(MAITRE), m.role("souscontroleur-machine-d"), m.role(PRIMAIRE)) == ("certificat_revoque", role, None)
    m = Monde(vol=mode)                              # au départ, le complice n'est jamais nommé
    assert code_de(lambda: m.succeder(primaire="machine-d", accord=False)) == "accord_manquant"


def test_retirer_le_primaire_demande_la_meme_confirmation():
    m = Monde()
    assert code_de(lambda: m.succeder(primaire=None, secondaire=None, accord=False)) == "accord_manquant"
    m.succeder(primaire=None, secondaire=None)


def test_principal_seul_si_le_reglage_le_permet():
    Monde(successeur="principal")


@pytest.mark.parametrize("primaire,secondaire", [(None, "machine-c"), ("machine-b", "machine-b"), ("machine-a", None)])
def test_successeurs_incoherents(primaire, secondaire):
    m = Monde(succession=False)
    assert code_de(lambda: m.succeder(primaire=primaire, secondaire=secondaire)) == "champ_invalide"


def test_panne_incomplete_refusee():
    m = Monde(succession=False)
    objet = json.loads(json.loads(m.texte_succession())["corps"])
    corps = l.ecrire_json({**objet, "panne": {"delai": 15}})
    assert code_de(lambda: rl.signer_succession(corps, CERTS[MAITRE], [])) == "champ_invalide"


# --- déclaration de vol -----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("mode", [1, 2, 3])
def test_un_administrateur_suffit_et_le_primaire_prend_tout(mode, tmp_path):
    m = Monde(vol=mode, chemin=tmp_path / "e.db")
    m.voler(admin=ADMIN, secours=[S1])
    attendu = ("certificat_revoque", "complet", None)
    assert (m.role(MAITRE), m.role(PRIMAIRE), m.role(SECONDAIRE)) == attendu
    assert m.role(S1) == "certificat_revoque" and m.vivant(S2)
    m.etat.fermer()
    m.etat = Etat(tmp_path / "e.db")
    m.conf = m.etat.confiance(m.locale, MAINTENANT)
    assert (m.role(MAITRE), m.role(PRIMAIRE), m.role(SECONDAIRE)) == attendu


def test_autre_certificat_du_principal_ne_vaut_rien():
    m = Monde()
    m.voler(admin=ADMIN)
    assert m.role(COMPLICE) is None


def test_primaire_seul_selon_le_mode():
    assert code_de(lambda: Monde(vol=1).voler([PRIMAIRE])) == "vol_non_prouve"
    m = Monde(vol=2)
    assert code_de(lambda: m.voler([PRIMAIRE], secours=[S1])) == "vol_non_prouve"      # n'écarte pas le secours
    m.voler([PRIMAIRE])
    assert (m.role(MAITRE), m.role(PRIMAIRE)) == ("certificat_revoque", "limite")
    m = Monde(vol=3)
    m.voler([PRIMAIRE], secours=[S1])
    assert (m.role(MAITRE), m.role(PRIMAIRE), m.role(S1)) == ("certificat_revoque", "complet", "certificat_revoque")


@pytest.mark.parametrize("qui", [[S1], [S2], [SECONDAIRE], ["souscontroleur-machine-d"], []])
@pytest.mark.parametrize("mode", [1, 3])
def test_ne_suffisent_pas(qui, mode):
    m = Monde(vol=mode)
    assert code_de(lambda: m.voler(qui)) == "vol_non_prouve"
    assert m.role(MAITRE) == "complet"


def test_administrateur_d_un_groupe_ne_juge_pas():
    assert code_de(lambda: Monde().voler(admin=ADMIN_2)) == "vol_non_prouve"


def test_deux_secours_suffisent_mais_pas_ceux_qu_ils_visent():
    Monde().voler([S2, S3])
    assert code_de(lambda: Monde().voler([S1, S2], secours=[S1])) == "vol_non_prouve"


def test_preuve_d_un_administrateur_complete_celle_du_primaire():
    m = Monde(vol=2)
    m.voler([PRIMAIRE])
    m.voler(admin=ADMIN, secours=[S1])
    assert (m.role(PRIMAIRE), m.role(S1)) == ("complet", "certificat_revoque")
    m.voler([PRIMAIRE])                    # le primaire seul n'écrase pas la déclaration prouvée
    assert (m.role(PRIMAIRE), m.role(S1)) == ("complet", "certificat_revoque")


def test_blocage_par_l_accuse_seul_ne_compte_pas():
    m = Monde()
    m.bloquer(MAITRE)
    m.voler(admin=ADMIN)
    assert m.role(PRIMAIRE) == "complet"


def test_blocage_signe_par_un_secours_compte_meme_si_l_accuse_republie():
    m = Monde()
    m.bloquer(S2)
    m.bloquer(MAITRE, {"mobile-a1": 1, "agent-machine-x": 1})
    assert code_de(lambda: m.voler(admin=ADMIN)) == "vol_non_prouve"


def test_liste_du_principal_contre_le_primaire_ne_compte_pas():
    m = Monde(vol=3)
    m.revoquer(MAITRE, groupes=["machine-b"], zone=Z)
    assert m.role(PRIMAIRE) == "groupe_revoque"
    m.voler([PRIMAIRE])
    assert m.role(PRIMAIRE) == "complet"


def test_primaire_revoque_par_un_secours_le_secondaire_prend_la_suite():
    m = Monde(vol=3)
    m.revoquer(S2, groupes=["machine-b"])
    assert code_de(lambda: m.voler([PRIMAIRE])) == "groupe_revoque"
    m.voler(admin=ADMIN)
    assert (m.role(PRIMAIRE), m.role(SECONDAIRE)) == ("groupe_revoque", "complet")


def test_declaration_vieille_succession_refusee():
    m = Monde(vol=3)
    vieille = m.succession
    m.succession = m.succeder(primaire="machine-d", secondaire=None)
    assert code_de(lambda: m.voler([PRIMAIRE], succession=vieille)) == "succession_depassee"


def test_succession_apportee_par_la_declaration():
    """Un partenaire qui n'a jamais vu la succession la reçoit avec la déclaration, jugée aussi sans l'accusé."""
    m = Monde(succession=False)
    m.succession = m.texte_succession()
    m.bloquer(MAITRE)
    m.voler(admin=ADMIN)
    assert m.role(PRIMAIRE) == "complet"
    m = Monde(vol=3, succession=False)
    m.succession = m.texte_succession(primaire="machine-d", accord=False)            # inventée par le voleur
    assert code_de(lambda: m.voler(["souscontroleur-machine-d"])) == "accord_manquant"


def test_le_voleur_ne_signe_plus_rien():
    m = Monde(successeur="principal")
    m.voler(admin=ADMIN)
    assert code_de(lambda: m.succeder(primaire="machine-d", secondaire=None)) == "certificat_revoque"
    assert code_de(lambda: m.revoquer(MAITRE, groupes=["machine-b"], zone=Z)) == "certificat_revoque"


def test_reglages_du_secours_vise_a_garder():
    m = Monde()
    assert code_de(lambda: m.voler(admin=ADMIN, secours=[S1], gardes=[])) == "reglages_a_garder"
    m.voler(admin=ADMIN, secours=[S1])
    assert (O, Z) in m.etat.identifiants(m.conf, MAINTENANT).reglages


def test_seul_le_secours_du_principal_part_avec_lui():
    m = Monde()
    m.voler(admin=ADMIN, secours=[S1, S2])
    assert m.role(S1) == "certificat_revoque" and m.vivant(S2)


def test_interim_limite_ne_revoque_ni_controleur_ni_groupe():
    m = Monde(vol=2)
    m.voler([PRIMAIRE])
    assert code_de(lambda: m.revoquer(PRIMAIRE, groupes=["machine-c"], zone=Z)) == "revocations_non_signees"
    m.revoquer(PRIMAIRE, CERTS[SECONDAIRE], zone=Z)
    assert m.vivant(SECONDAIRE)


# --- primaire volé ----------------------------------------------------------------------------------------------------------

def accuser_primaire(m, **kw):
    return m.voler(accuse=(PRIMAIRE, CERTS[PRIMAIRE]), **kw)


@pytest.mark.parametrize("juges", [{"admin": ADMIN}, {"qui": [S2]}])
def test_contre_un_successeur_un_seul_juge_ne_suffit_pas(juges):
    m = Monde(vol=3)
    m.voler([PRIMAIRE], secours=[S1])
    assert code_de(lambda: accuser_primaire(m, **juges)) == "vol_non_prouve"


@pytest.mark.parametrize("juges", [{"qui": [S1], "admin": ADMIN}, {"qui": [S1, S2]}, {"qui": [S2], "admin": ADMIN}])
def test_sa_declaration_seule_tombe_avec_lui(juges):
    """Le secours qu'il a écarté seul, et l'administrateur qu'il a bloqué seul, retrouvent leur voix."""
    m = Monde(vol=3)
    m.voler([PRIMAIRE], secours=[S1])
    m.bloquer(PRIMAIRE)
    accuser_primaire(m, **juges)
    assert (m.role(MAITRE), m.role(PRIMAIRE), m.role(SECONDAIRE)) == ("complet", "certificat_revoque", None)
    assert m.vivant(S1)


def test_declaration_prouvee_reste_et_le_secondaire_suit():
    m = Monde()
    m.voler(admin=ADMIN, secours=[S1])
    assert code_de(lambda: accuser_primaire(m, qui=[S1], admin=ADMIN)) == "certificat_revoque"       # écarté avec preuve : il le reste
    accuser_primaire(m, qui=[S2], admin=ADMIN)
    assert (m.role(MAITRE), m.role(PRIMAIRE), m.role(SECONDAIRE)) == ("certificat_revoque", "certificat_revoque", "complet")


def test_sans_secondaire_plus_personne_ne_tient_le_role():
    m = Monde(secondaire=False)
    m.voler(admin=ADMIN)
    accuser_primaire(m, qui=[S2], admin=ADMIN)
    assert (m.role(MAITRE), m.role(PRIMAIRE), m.role(SECONDAIRE)) == ("certificat_revoque", "certificat_revoque", None)
    m.rendre([S2, S3])
    assert m.role(NEUF) == "complet"


# --- retour -----------------------------------------------------------------------------------------------------------------

def test_retour_par_le_primaire():
    m = Monde()
    m.voler(admin=ADMIN)
    assert m.role(NEUF) is None
    m.rendre([PRIMAIRE])
    assert (m.role(NEUF), m.role(PRIMAIRE), m.role(MAITRE), m.role(COMPLICE)) == ("complet", None, "certificat_revoque", None)
    m.rendre([NEUF], neuf=COMPLICE)               # le principal rétabli renouvelle son certificat
    assert (m.role(COMPLICE), m.role(NEUF)) == ("complet", None)


def test_interimaire_limite_ne_rend_pas_seul():
    m = Monde(vol=2)
    m.voler([PRIMAIRE])
    assert code_de(lambda: m.rendre([PRIMAIRE])) == "retour_non_signe"
    m.rendre([PRIMAIRE], admin=ADMIN)
    assert m.role(NEUF) == "complet"


@pytest.mark.parametrize("qui,admin", [([S2, S3], None), ([S2], ADMIN)])
def test_retour_a_la_main(qui, admin):
    m = Monde()
    m.voler(admin=ADMIN)
    m.rendre(qui, admin=admin)
    assert m.role(NEUF) == "complet"


@pytest.mark.parametrize("qui,admin", [([S2], None), ([SECONDAIRE], None), ([SECONDAIRE], ADMIN), ([], ADMIN), ([NEUF], None)])
def test_retour_refuse(qui, admin):
    m = Monde()
    m.voler(admin=ADMIN)
    assert code_de(lambda: m.rendre(qui, admin=admin)) == "retour_non_signe"


def test_jamais_de_retour_a_un_certificat_vole_ni_sans_vol():
    m = Monde()
    assert code_de(lambda: m.rendre([S2, S3])) == "retour_sans_vol"
    m.voler(admin=ADMIN)
    assert code_de(lambda: m.rendre([PRIMAIRE], neuf=CERTS[MAITRE])) == "certificat_revoque"


def test_retour_signe_par_un_voleur_tombe_avec_lui():
    m = Monde()
    m.voler(admin=ADMIN, secours=[S1])
    m.rendre([PRIMAIRE], neuf=COMPLICE)
    assert m.role(COMPLICE) == "complet"
    accuser_primaire(m, qui=[S2], admin=ADMIN)
    assert (m.role(COMPLICE), m.role(MAITRE), m.role(SECONDAIRE)) == (None, "certificat_revoque", "complet")


def test_ordre_d_arrivee_sans_effet():
    """Deux passerelles reçoivent les mêmes textes dans un autre ordre."""
    m = Monde(vol=2)
    seul, prouve = m.texte_vol([PRIMAIRE]), m.texte_vol(admin=ADMIN, secours=[S1])
    vus = []
    for ordre in ((seul, prouve), (prouve, seul)):
        x = Monde(vol=2, succession=False)
        x.etat.recevoir_reglages(m.etat.documents("reglages")[0], x.conf, MAINTENANT)
        for t in ordre:
            x.conf = x.etat.recevoir_vol(t, x.locale, MAINTENANT)
        vus.append([x.role(q) for q in CERTS])
    assert vus[0] == vus[1] and vus[0][:2] == ["certificat_revoque", "complet"]


def test_documents_du_principal_gardes_et_droits_du_primaire():
    """Ce que la déclaration garde reste valable ; le reste tombe, et le primaire publie à sa place."""
    m = Monde()
    m.bloquer(MAITRE, {"agent-machine-x": 1})
    garde = json.loads(m.etat.documents("identifiants")[0])["corps"]
    m.voler(admin=ADMIN, gardes=[m.reglages, rl.empreinte_du_corps(l.ecrire_json({"corps": garde}))])
    assert m.etat.identifiants(m.conf, MAINTENANT).documents
    m.bloquer(PRIMAIRE, {"agent-machine-x": 1, "agent-machine-y": 1})
    assert len(m.etat.identifiants(m.conf, MAINTENANT).documents[0].brules) == 2
    m = Monde()
    m.bloquer(MAITRE, {"agent-machine-x": 1})
    m.voler(admin=ADMIN)
    assert not m.etat.identifiants(m.conf, MAINTENANT).documents


def test_zone_geree_a_deux_l_autre_organisation_intacte():
    m = Monde()
    b = Autorite("hors ligne b")
    brut = json.loads(m.texte_vol(admin=ADMIN))
    m.locale = Confiance.lire(l.ecrire_json({
        "v": 1, "organisations": {o: {"ac_pem": a.pem, "ac_appareils_pem": "", "revoquee": False}
                                  for o, a in ((O, AC), ("organisation-b", b))},
        "zones": {Z: {"organisations": [O, "organisation-b"], "criticite": "standard", "controleurs": {
            O: "claude@machine-a/principal", "organisation-b": "claude@machine-z/principal"}}}, "certificats_revoques": []}))
    m.conf = m.etat.recevoir_vol(l.ecrire_json(brut), m.locale, MAINTENANT)
    autre = m.conf.verifier(b.signataire(MAITRE).cert_pem, "organisation-b", MAINTENANT)
    assert m.conf.role(autre, Z) == "complet" and m.role(MAITRE) == "certificat_revoque"
    assert m.conf.zone(Z).est_controleur(lire_adresse("claude@machine-b/principal", "a"), O)
    assert m.conf.zone(Z).est_controleur(lire_adresse("claude@machine-z/principal", "a"), "organisation-b")


def test_retour_honnete_garde_quand_le_primaire_est_vole_plus_tard():
    m = Monde()
    m.voler(admin=ADMIN)
    retour = m.rendre([PRIMAIRE])
    accuser_primaire(m, qui=[S2], admin=ADMIN, gardes=[m.reglages, retour])
    assert (m.role(NEUF), m.role(PRIMAIRE), m.role(SECONDAIRE)) == ("complet", "certificat_revoque", None)


def test_second_vol_apres_un_retour():
    m = Monde(vol=3)
    m.voler(admin=ADMIN)
    m.rendre([PRIMAIRE])
    m.succession = m.succeder(qui=NEUF, primaire="machine-c", secondaire=None)
    assert code_de(lambda: m.voler([PRIMAIRE], accuse=(MAITRE, NEUF))) == "vol_non_prouve"      # il n'est plus primaire
    m.voler([SECONDAIRE], accuse=(MAITRE, NEUF))
    assert (m.role(NEUF), m.role(MAITRE), m.role(PRIMAIRE), m.role(SECONDAIRE)) == (
        "certificat_revoque", "certificat_revoque", None, "complet")


# --- cas voisins, trouvés par mutation -----------------------------------------------------------------------------------------

def test_deux_souscontroleurs_ne_sont_pas_deux_secours():
    assert code_de(lambda: Monde().voler([PRIMAIRE, SECONDAIRE])) == "vol_non_prouve"


def test_un_agent_du_meme_nom_ne_tient_pas_le_role():
    m = Monde()
    m.voler(admin=ADMIN)
    agent = AC_APPAREILS.signataire("agent-machine-b")
    assert m.role(agent) is None and m.role(PRIMAIRE) == "complet"


def test_succession_vide_ou_reglages_absents():
    m = Monde(vol=3, succession=False)
    m.succession = m.succeder(primaire=None, secondaire=None)
    assert code_de(lambda: m.voler([PRIMAIRE])) == "vol_non_prouve"
    m.voler(admin=ADMIN)
    assert m.role(MAITRE) == "certificat_revoque"
    m = Monde(vol=3)
    m.etat = Etat(":memory:")                       # partenaire sans réglages : le plus sûr
    assert code_de(lambda: m.voler([PRIMAIRE])) == "vol_non_prouve"
    assert code_de(lambda: m.voler([S2, S3])) == "accord_manquant"


def test_succession_un_seul_signataire_et_pas_un_administrateur():
    m = Monde(succession=False)
    corps = json.loads(m.texte_succession())["corps"]
    deux = json.loads(rl._signer("succession", corps, [CERTS[MAITRE], CERTS[S1]], [signe(ADMIN, rl.octets_succession(corps, accord=True))]))
    assert code_de(lambda: m.etat.recevoir_succession(l.ecrire_json(deux), m.conf, MAINTENANT)) == "succession_non_signee"
    autre = AC.signataire("controleur-zone-z")
    assert code_de(lambda: m.succeder(qui=autre)) == "succession_non_signee"
    assert code_de(lambda: m.succeder(primaire="mobile-a1", secondaire=None)) == "champ_invalide"


def test_liste_d_un_secours_vise():
    """Le secours volé avec le principal révoque le primaire d'avance : en mode 3, la déclaration qui le vise l'ignore."""
    m = Monde(vol=3)
    m.revoquer(S1, groupes=["machine-b"])
    assert code_de(lambda: m.voler([PRIMAIRE])) == "groupe_revoque"
    m.voler([PRIMAIRE], secours=[S1])
    assert m.role(PRIMAIRE) == "complet"
    m = Monde(vol=2)
    m.revoquer(S1, groupes=["machine-b"])
    assert code_de(lambda: m.voler([PRIMAIRE])) == "groupe_revoque"


def test_secours_vise_qui_n_a_pas_signe_les_reglages():
    Monde().voler(admin=ADMIN, secours=[S3], gardes=[])


def test_declaration_signee_aussi_par_un_administrateur_reste():
    m = Monde(vol=3)
    m.voler([PRIMAIRE], admin=ADMIN, secours=[S1])
    assert code_de(lambda: accuser_primaire(m, qui=[S1], admin=ADMIN)) == "certificat_revoque"
    accuser_primaire(m, qui=[S2], admin=ADMIN)
    assert (m.role(MAITRE), m.role(S1), m.role(SECONDAIRE)) == ("certificat_revoque", "certificat_revoque", "complet")


def test_declaration_du_primaire_gardee_par_celle_qui_l_accuse():
    m = Monde(vol=3)
    brut = m.texte_vol([PRIMAIRE])
    m.conf = m.etat.recevoir_vol(brut, m.locale, MAINTENANT)
    accuser_primaire(m, qui=[S2], admin=ADMIN, gardes=[m.reglages, rl.empreinte_du_corps(brut)])
    assert (m.role(MAITRE), m.role(SECONDAIRE)) == ("certificat_revoque", "complet")


def test_accuser_un_successeur_n_ecarte_aucun_secours_ni_ne_permet_un_retour():
    m = Monde()
    accuser_primaire(m, qui=[S2], admin=ADMIN, secours=[S1])
    assert m.vivant(S1) and m.role(MAITRE) == "complet"
    assert code_de(lambda: m.rendre([S2, S3])) == "retour_sans_vol"


def test_interim_limite_ne_signe_pas_au_nom_de_la_zone():
    m = Monde(vol=2)
    m.voler([PRIMAIRE])
    assert code_de(lambda: m.bloquer(PRIMAIRE)) == "identifiants_non_signes"


def test_documents_de_l_interim_apres_le_retour():
    for garder in (True, False):
        m = Monde()
        m.voler(admin=ADMIN)
        m.bloquer(PRIMAIRE, {"agent-machine-x": 1})
        texte = m.etat.documents("identifiants")[0]
        m.rendre([PRIMAIRE], gardes=[rl.empreinte_du_corps(texte)] if garder else [])
        assert m.etat.identifiants(m.conf, MAINTENANT).documents            # un blocage reste, cité ou non
        assert code_de(lambda: m.bloquer(PRIMAIRE)) == "identifiant_oublie"


def test_adresse_de_l_interimaire():
    m = Monde()
    def lieu(machine, instance="principal"):
        return lire_adresse(f"claude@{machine}/{instance}", "a")
    assert m.conf.zone(Z).adresse_visee(lieu("machine-b")) is None
    m.voler(admin=ADMIN)
    z = m.conf.zone(Z)
    assert z.adresse_visee(lieu("machine-b")) == lieu("machine-a") and z.adresse_visee(lieu("machine-c")) is None
    m.rendre([PRIMAIRE])
    assert m.conf.zone(Z).adresse_visee(lieu("machine-b")) is None
    m = Monde()
    accuser_primaire(m, qui=[S2], admin=ADMIN)
    assert not m.conf.zone(Z).interims


def test_autre_zone_de_la_meme_organisation_intacte():
    m = Monde()
    objet = {"v": 1, "organisations": {O: {"ac_pem": AC.pem, "ac_appareils_pem": "", "revoquee": False}}, "certificats_revoques": [],
             "zones": {z: {"organisations": [O], "criticite": "standard", "controleurs": {O: f"claude@{x}/principal"}}
                       for z, x in ((Z, "machine-a"), ("zone-b", "machine-e"))}}
    m.locale = Confiance.lire(l.ecrire_json(objet))
    m.voler(admin=ADMIN)
    voisin = m.conf.verifier(AC.signataire("controleur-zone-b").cert_pem, O, MAINTENANT)
    assert m.conf.role(voisin, "zone-b") == "complet" and m.conf.role(voisin, Z) is None
    primaire = m.conf.verifier(CERTS[PRIMAIRE].cert_pem, O, MAINTENANT)
    assert (m.conf.role(primaire, Z), m.conf.role(primaire, "zone-b")) == ("complet", None)


ADMIN_3 = ec.generate_private_key(ec.SECP256R1())


def nommer(m, *noms, qui=MAITRE, preuve_de=None):
    """Document de nominations : les administrateurs ajoutés sans le secours, chacun accepté par ``ADMIN``."""
    c = l.ecrire_json({"v": 1, "organisation": O, "zone": Z, "mandat": 1, "version": m.suite(), "emis": DATE, "nominations": list(noms)})
    accords = [signe(preuve_de, nm.octets_retrait(c))] if preuve_de else []
    m.etat.recevoir_nominations(nm.signer_nominations(c, CERTS[qui], accords), m.conf, MAINTENANT)
    return c


def nomination(par=ADMIN, cle=ADMIN_3, nom="mobile-a3"):
    texte = l.ecrire_json({"v": 1, "organisation": O, "zone": Z, "nom": nom, "genre": "telephone", "cle": empreinte_cle(cle.public_key()),
                           "groupe": None, "emis": DATE})
    return preuve(texte, *signe(par, nm.octets_nomination(texte)))


def monde_a_nomme(tmp=":memory:", **kw):
    m = Monde(chemin=tmp, **kw)
    m.reglages = m.regler(nomination="principal_et_administrateur", vol=kw.get("vol", 1))
    nommer(m, nomination())
    return m


def test_administrateur_retire_par_le_principal_seul_garde_sa_voix(tmp_path):
    m = monde_a_nomme(tmp_path / "e.db")
    nommer(m)                                         # le voleur le retire avant la déclaration
    assert empreinte_cle(ADMIN_3.public_key()) not in m.etat.identifiants(m.conf, MAINTENANT).juges(O, Z)     # retrait immédiat
    m.bloquer(MAITRE, {"mobile-a3": 1, "mobile-a1": 1})
    m.etat.fermer()
    m.etat = Etat(tmp_path / "e.db")
    m.voler(admin=ADMIN_3)
    assert m.role(PRIMAIRE) == "complet"


def test_bloque_puis_retire_par_le_principal_seul_garde_sa_voix():
    m = monde_a_nomme()
    m.bloquer(MAITRE, {"mobile-a3": 1})               # l'ordre inverse : bloqué d'abord, il n'a déjà plus aucun droit
    nommer(m)
    m.voler(admin=ADMIN_3)
    assert m.role(PRIMAIRE) == "complet"


def test_voix_notee_avant_le_retrait(monkeypatch):
    """Arrêt brutal juste après l'enregistrement du retrait : la voix est déjà notée."""
    m = monde_a_nomme()
    vrai = m.etat._accepter

    def coupe(*a, **k):
        vrai(*a, **k)
        raise RuntimeError("arrêt")
    monkeypatch.setattr(m.etat, "_accepter", coupe)
    with pytest.raises(RuntimeError):
        nommer(m)
    monkeypatch.undo()
    m.voler(admin=ADMIN_3)
    assert m.role(PRIMAIRE) == "complet"


def test_ancien_document_du_secours_rejoue_n_enleve_pas_la_voix():
    m = Monde()
    m.reglages = m.regler(nomination="principal_et_administrateur")
    vieux = nommer(m, qui=S2)                         # avant la nomination, donc sans elle
    nommer(m, nomination())
    nommer(m)
    assert code_de(lambda: m.etat.recevoir_nominations(nm.signer_nominations(vieux, CERTS[S2]), m.conf, MAINTENANT)) is not None
    m.voler(admin=ADMIN_3)
    assert m.role(PRIMAIRE) == "complet"


def test_sa_voix_ne_vaut_que_contre_celui_qui_l_a_retire():
    m = monde_a_nomme()
    nommer(m)
    assert code_de(lambda: m.voler(admin=ADMIN_3, accuse=(MAITRE, COMPLICE))) == "vol_non_prouve"
    assert code_de(lambda: m.voler(admin=ADMIN_3, qui=[S2], accuse=(PRIMAIRE, CERTS[PRIMAIRE]))) == "vol_non_prouve"
    assert code_de(lambda: m.succeder(cle=ADMIN_3)) == "accord_manquant"


@pytest.mark.parametrize("retrait", [{"qui": S2}, {"preuve_de": ADMIN}])
def test_retrait_prouve_par_un_autre_enleve_la_voix(retrait):
    m = monde_a_nomme()
    nommer(m, **retrait)
    assert code_de(lambda: m.voler(admin=ADMIN_3)) == "vol_non_prouve"


@pytest.mark.parametrize("cle", [ADMIN_3, ADMIN_2, ec.generate_private_key(ec.SECP256R1())])
def test_retrait_mal_prouve_laisse_la_voix(cle):
    """L'intéressé lui-même, le responsable d'un groupe ou un inconnu ne prouvent pas un retrait."""
    m = monde_a_nomme()
    nommer(m, preuve_de=cle)
    m.voler(admin=ADMIN_3)
    assert m.role(PRIMAIRE) == "complet"


def test_retrait_confirme_apres_coup_par_un_secours():
    m = monde_a_nomme()
    corps = nommer(m)
    m.etat.recevoir_nominations(nm.signer_nominations(corps, CERTS[S2]), m.conf, MAINTENANT)        # le même texte, signé par un secours
    assert code_de(lambda: m.voler(admin=ADMIN_3)) == "vol_non_prouve"


def test_nomme_bloque_par_un_secours_n_a_plus_de_voix():
    m = monde_a_nomme()
    m.bloquer(S2, {"mobile-a3": 1})
    nommer(m)
    assert code_de(lambda: m.voler(admin=ADMIN_3)) == "vol_non_prouve"


def test_nomination_jamais_en_vigueur_n_a_pas_de_voix():
    m = monde_a_nomme()
    intrus = ec.generate_private_key(ec.SECP256R1())
    nommer(m, nomination(), nomination(par=intrus, cle=intrus, nom="mobile-z"))
    nommer(m)
    assert code_de(lambda: m.voler(admin=intrus)) == "vol_non_prouve"


# --- secours partagé entre plusieurs zones ----------------------------------------------------------------------------------

ADMIN_B = ec.generate_private_key(ec.SECP256R1())
UN = "un_administrateur"


def monde_a_deux_zones(ici="deux_juges", la_bas="deux_juges", admin_b=ADMIN_B, vol=1):
    m = Monde(vol=vol)
    deux_zones(m)
    m.reglages = m.regler(vol=vol, secours_partage=ici)
    b = m.regler(zone="zone-b", secours_partage=la_bas, administrateurs={
        "mobile-b1": {"genre": "telephone", "groupe": None, "cle": empreinte_cle(admin_b.public_key())}}) if la_bas else None
    return m, [m.reglages, *([b] if b else [])]


def voler_avec(m, gardes, qui=(), *cles, secours=(S1,)):
    corps = json.loads(m.texte_vol(qui, secours=secours, gardes=gardes))["corps"]
    brut = rl.signer_vol(corps, m.succession, [CERTS[q] for q in qui], [signe(c, rl.octets_vol(corps, accord=True)) for c in cles])
    m.conf = m.etat.recevoir_vol(brut, m.locale, MAINTENANT)


def test_secours_partage_un_second_juge():
    for qui, cles in (((), (ADMIN, ADMIN_B)), ((S2,), (ADMIN,)), ((S2, S3), ())):
        m, g = monde_a_deux_zones()
        voler_avec(m, g, qui, *cles)
        assert (m.role(PRIMAIRE), m.role(S1)) == ("complet", "certificat_revoque")
    for qui, cles in (((), (ADMIN,)), ((S1,), (ADMIN,)), ((PRIMAIRE,), (ADMIN,)), ((), (ADMIN, ADMIN_2))):
        m, g = monde_a_deux_zones()
        assert code_de(lambda m=m, g=g, q=qui, c=cles: voler_avec(m, g, q, *c)) == "second_juge_manquant"
        voler_avec(m, g, (), ADMIN, secours=())       # écarter le principal seul reste toujours possible
        assert (m.role(PRIMAIRE), m.vivant(S1)) == ("complet", True)


def test_secours_partage_la_meme_personne_ne_compte_qu_une_fois():
    m, g = monde_a_deux_zones(admin_b=ADMIN)
    assert code_de(lambda: voler_avec(m, g, (), ADMIN)) == "second_juge_manquant"


@pytest.mark.parametrize("ici,la_bas,permis", [(UN, UN, True), (UN, "deux_juges", False), ("deux_juges", UN, False), (UN, None, False)])
def test_secours_partage_toutes_les_zones_doivent_le_permettre(ici, la_bas, permis):
    m, g = monde_a_deux_zones(ici, la_bas)
    if permis:
        voler_avec(m, g, (), ADMIN)
        assert m.role(S1) == "certificat_revoque"
    else:
        assert code_de(lambda: voler_avec(m, g, (), ADMIN)) == "second_juge_manquant"


def test_secours_partage_primaire_seul_mode_3():
    m, g = monde_a_deux_zones(vol=3)
    assert code_de(lambda: voler_avec(m, g, (PRIMAIRE,))) == "second_juge_manquant"
    voler_avec(m, g, (PRIMAIRE,), ADMIN_B)
    assert (m.role(PRIMAIRE), m.role(S1)) == ("complet", "certificat_revoque")


def test_secours_partage_primaire_seul_mode_3_un_administrateur_des_deux_zones():
    """Le primaire est déjà le premier juge : l'administrateur, même commun aux deux zones, est bien un second."""
    m, g = monde_a_deux_zones(vol=3, admin_b=ADMIN)
    voler_avec(m, g, (PRIMAIRE,), ADMIN)
    assert m.role(S1) == "certificat_revoque"


def test_aucun_second_juge_connu_le_message_le_dit():
    m, g = monde_a_deux_zones(la_bas=None)
    with pytest.raises(Exception, match="aucun administrateur d'une autre zone n'est connu ici"):
        voler_avec(m, g, (), ADMIN)


def deux_zones(m):
    """La même organisation, les mêmes machines, une seconde zone : ses administrateurs sont les siens."""
    m.locale = m.conf = Confiance.lire(l.ecrire_json({
        "v": 1, "organisations": {O: {"ac_pem": AC.pem, "ac_appareils_pem": "", "revoquee": False}}, "certificats_revoques": [],
        "zones": {z: {"organisations": [O], "criticite": "standard", "controleurs": {O: f"claude@{x}/principal"}}
                  for z, x in ((Z, "machine-a"), ("zone-b", "machine-e"))}}))


def en_zone_b(brut, qui=(), admin=None, genre="vol", **autres):
    """Le même texte, refait pour zone-b."""
    corps = l.ecrire_json({**json.loads(json.loads(brut)["corps"]), "zone": "zone-b", **autres})
    accords = [signe(admin, rl._OCTETS[genre](corps, accord=True))] if admin else []
    if genre == "succession":
        return rl.signer_succession(corps, qui[0], accords)
    return corps, [CERTS[q] for q in qui], accords


def test_secours_ecarte_garde_les_reglages_de_toutes_les_zones():
    m = Monde()
    deux_zones(m)
    b = m.regler(zone="zone-b")
    assert code_de(lambda: m.voler([S2], admin=ADMIN, secours=[S1])) == "reglages_a_garder"
    m.voler([S2], admin=ADMIN, secours=[S1], gardes=[m.reglages, b])
    assert set(m.etat.identifiants(m.conf, MAINTENANT).reglages) == {(O, Z), (O, "zone-b")}


def test_primaire_vole_dans_une_zone_l_est_partout():
    """Accusé dans zone-b, son certificat est écarté partout : sa déclaration seule tombe aussi, et le secondaire prend la suite."""
    m = Monde(vol=3)
    deux_zones(m)
    m.regler(zone="zone-b")
    succession = en_zone_b(m.succession, [AC.signataire("controleur-zone-b")], ADMIN, "succession")
    m.voler([PRIMAIRE])
    accusation = m.texte_vol(accuse=(PRIMAIRE, CERTS[PRIMAIRE]))
    corps, qui, accords = en_zone_b(accusation, [S2], ADMIN, succession=rl.empreinte_du_corps(succession))
    accuse = rl.signer_vol(corps, succession, qui, accords)
    m.conf = m.etat.recevoir_vol(accuse, m.locale, MAINTENANT)
    assert (m.role(MAITRE), m.role(PRIMAIRE)) == ("complet", "certificat_revoque")
    m.voler(admin=ADMIN)
    assert (m.role(MAITRE), m.role(SECONDAIRE)) == ("certificat_revoque", "complet")


def test_le_primaire_seul_n_accuse_que_le_principal():
    m = Monde(vol=3)
    assert code_de(lambda: m.voler([PRIMAIRE], accuse=(SECONDAIRE, CERTS[SECONDAIRE]))) == "vol_non_prouve"


def test_ancien_certificat_du_principal_ne_nomme_personne_apres_le_vol():
    m = Monde()
    m.voler(admin=ADMIN)
    assert code_de(lambda: m.succeder(qui=COMPLICE)) == "succession_non_signee"


def test_secours_ecarte_par_un_autre_primaire_reste_sans_voix():
    """Seules tombent, pour juger, les déclarations de l'accusé lui-même."""
    m = Monde(vol=3)
    m.voler([PRIMAIRE], secours=[S1])
    assert code_de(lambda: m.voler(accuse=(SECONDAIRE, CERTS[SECONDAIRE]), qui=[S1], admin=ADMIN)) == "certificat_revoque"


def test_un_document_garde_ne_donne_aucun_droit_nouveau():
    m = Monde()
    corps = l.ecrire_json({"v": 1, "organisation": O, "zone": Z, "groupe": None, "mandat": 1, "version": 900, "emis": DATE,
                           "brules": {}, "suspendus": [], "preuves": []})
    e = rl.empreinte_du_corps(l.ecrire_json({"corps": corps}))
    m.voler(admin=ADMIN, gardes=[m.reglages, e])
    m.rendre([PRIMAIRE], gardes=[e])
    for qui in (SECONDAIRE, "souscontroleur-machine-d"):
        assert code_de(lambda qui=qui: m.etat.recevoir_identifiants(idf.signer_identifiants(corps, CERTS[qui]), m.conf, MAINTENANT)
                       ) == "identifiants_non_signes"


def test_textes_qui_ne_se_confondent_pas():
    faits = {f(c, accord=a) for f in (rl.octets_succession, rl.octets_vol, rl.octets_retour) for a in (False, True) for c in "x"}
    assert len(faits) == 6


# --- forme ------------------------------------------------------------------------------------------------------------------

def test_signatures_fausses_et_accords_d_un_autre_texte():
    m = Monde()
    brut = json.loads(m.texte_vol(admin=ADMIN))
    autre = json.loads(m.texte_vol(admin=ADMIN))
    faux = l.ecrire_json({**brut, "accords": autre["accords"]})
    assert code_de(lambda: m.etat.recevoir_vol(faux, m.locale, MAINTENANT)) == "signature_invalide"
    brut = json.loads(m.texte_vol([S2, S3]))
    brut["signatures"][0]["sig"], brut["signatures"][1]["sig"] = brut["signatures"][1]["sig"], brut["signatures"][0]["sig"]
    assert code_de(lambda: m.etat.recevoir_vol(l.ecrire_json(brut), m.locale, MAINTENANT)) == "signature_invalide"


def test_succession_citee_et_apportee_sont_la_meme():
    m = Monde()
    brut = json.loads(m.texte_vol(admin=ADMIN))
    brut["succession"] = m.texte_succession()
    assert code_de(lambda: m.etat.recevoir_vol(l.ecrire_json(brut), m.locale, MAINTENANT)) == "champ_invalide"


def test_date_future_refusee():
    m = Monde()
    brut = m.texte_vol(admin=ADMIN)
    assert code_de(lambda: m.etat.recevoir_vol(brut, m.locale, MAINTENANT - timedelta(days=1))) == "dates_incoherentes"


@pytest.mark.parametrize("cn", [S1, f"controleur-{O}", "agent-machine-b", "passerelle-machine-b"])
def test_accuse_d_un_type_impossible(cn):
    assert code_de(lambda: Monde().voler(admin=ADMIN, accuse=(cn, CERTS[S1]))) in ("champ_invalide", "type_inconnu")


@pytest.mark.parametrize("etiquette", [0x0E, 0x02, 0x1F, 0x30])
@pytest.mark.parametrize("genre", ["vol", "retour"])
def test_certificat_au_nom_mal_code(genre, etiquette):
    """Le nom est lu avant la vérification : illisible, il est refusé avec un code, jamais par une erreur inattendue."""
    m = Monde()
    corps = {"v": 1, "organisation": O, "zone": Z, "version": 9, "emis": DATE, "certificat": "ab" * 32, "documents_gardes": []}
    objet = json.loads(m.texte_vol([S2, S3]) if genre == "vol" else rl.signer_retour(l.ecrire_json(corps), [CERTS[S2], CERTS[S3]]))
    der = base64.b64decode("".join(CERTS[S2].cert_pem.strip().split("\n")[1:-1]))
    nom = bytes([0x0C, len(S2)]) + S2.encode()
    assert der.count(nom) == 1
    objet["signatures"][0]["cert_pem"] = ("-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(
        der.replace(nom, bytes([etiquette]) + nom[1:])).decode("ascii") + "-----END CERTIFICATE-----\n")
    recevoir = m.etat.recevoir_vol if genre == "vol" else m.etat.recevoir_retour
    assert code_de(lambda: recevoir(l.ecrire_json(objet), m.locale, MAINTENANT)) in ("certificat_invalide", "certificat_non_reconnu")


def test_un_signataire_ne_compte_qu_une_fois_et_vient_de_l_organisation():
    m = Monde()
    objet = json.loads(m.texte_vol([S2, S3]))
    double = {**objet, "signatures": [*objet["signatures"], objet["signatures"][0]]}
    ailleurs = {**objet, "signatures": [objet["signatures"][0], {**objet["signatures"][1], "organisation": "organisation-b"}]}
    for faux, message in ((double, "un signataire ne compte"), (ailleurs, "seule l'organisation")):
        with pytest.raises(ErreurFederation, match=message):
            m.etat.recevoir_vol(l.ecrire_json(faux), m.locale, MAINTENANT)


@pytest.mark.parametrize("voisine", ["axb", "A_B", "a_b0", "a_b-c", "a_"])
def test_une_zone_ne_lit_jamais_les_lignes_d_une_autre(voisine):
    """« _ » est permis dans un nom, et c'est un joker de LIKE, qui ignore aussi la casse."""
    etat = Etat(":memory:")
    etat._garder([(f"{genre}/{O}/{zone}/{suite}", 1, "e", f"{genre} {zone}")
                  for genre, suite in (("voix", "c/n"), ("retraits", "n"), ("vols", "c/juges")) for zone in ("a_b", voisine)])
    for genre in ("voix", "retraits", "vols"):
        assert etat.documents(f"{genre}/{O}/a_b") == [f"{genre} a_b"]
        assert etat.documents(f"{genre}/{O}/{voisine}") == [f"{genre} {voisine}"]
        assert len(etat.documents(genre)) == 2


# --- cercle du seuil et de la succession ------------------------------------------------------------------------------------

def test_secours_vole_ne_redescend_pas_le_seuil_en_revoquant_le_principal():
    m = Monde()
    m.regler(qui=(S1, S2), seuil=2)
    m.revoquer(S1, CERTS[MAITRE])
    assert not m.vivant(MAITRE)
    for seuil in (1, 2):
        assert code_de(lambda: m.regler(qui=(S1,), seuil=seuil)) == "seuil_non_atteint"
    m.regler(qui=(S2,), accords=[ADMIN], seuil=1)                 # un secours et un administrateur le peuvent


def test_principal_vole_ne_monte_pas_le_seuil_en_nommant_un_complice():
    m = Monde(successeur="principal", succession=False)
    m.succeder(primaire="machine-d", secondaire=None, accord=False)
    assert code_de(lambda: m.regler(qui=(MAITRE,), seuil=2)) == "reglages_non_signes"
    assert m.etat.identifiants(m.conf, MAINTENANT).reglages[O, Z].seuil == 1
    m.regler(qui=(S1,), seuil=1)                                  # le secours seul règle encore la zone


def test_retour_a_un_seul_secours_refuse_avec_un_seul_secours():
    m = Monde()
    m.regler(qui=(S1, S2), seuil=2)
    m.succeder(primaire=None, secondaire=None)                    # retirer le primaire ne redescend rien
    assert code_de(lambda: m.regler(qui=(S1,), seuil=1)) == "seuil_non_atteint"
    m.regler(qui=(S1, S2), seuil=1)
    m.regler(qui=(S1,), seuil=1)
