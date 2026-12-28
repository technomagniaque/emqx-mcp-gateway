"""Fabrique ``federation-v1.json`` : vecteurs partagés entre Python et Kotlin.

Les clés privées écrites dans ce fichier sont JETABLES : créées ici, pour ces essais, jamais utilisées ailleurs.
Un lancement garde celles du fichier en place ; « --neuf » les change toutes. Lancement (dans le conteneur d'essai, depuis ``agent-bus/``) :
``PYTHONPATH=src:tests python3 tests/vecteurs/generer_federation_v1.py``
"""
from __future__ import annotations

import base64
import hashlib
import json
import sys
from datetime import timedelta
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from federation_outils import DEBUT, MAINTENANT, Autorite, pem_cle

from mqtt_agent_bus.federation import attributions as at_
from mqtt_agent_bus.federation import confiance_appareil as ca
from mqtt_agent_bus.federation import cles_ordres as co
from mqtt_agent_bus.federation import droits as d
from mqtt_agent_bus.federation import enveloppe as e
from mqtt_agent_bus.federation import identifiants as idf
from mqtt_agent_bus.federation import invitation as i
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import nominations as nm
from mqtt_agent_bus.federation import reglages as rg
from mqtt_agent_bus.federation import panne as pn
from mqtt_agent_bus.federation import releve as rl
from mqtt_agent_bus.federation import revocations as r
from mqtt_agent_bus.federation.certificats import Signataire, empreinte, lire_certificat
from mqtt_agent_bus.federation.preuves import empreinte_cle, preuve

SORTIE = Path(__file__).with_name("federation-v1.json")
A, B, C = "organisation-a", "organisation-b", "organisation-c"
G = f"{A}/serveur-g"             # groupe du sous-contrôleur de zone-a
OK = {"valide": True}


def refus(code: str) -> dict:
    return {"valide": False, "code": code}


def b64(octets: bytes) -> str:
    return base64.b64encode(octets).decode()


def quand(secondes: int) -> str:
    return l.ecrire_date(MAINTENANT + timedelta(seconds=secondes))


class Atelier:
    """zone-a (A), zone-b (B), zone-ab (A et B ensemble), zone-c (C, sans aucun droit)."""

    def __init__(self, publies: dict) -> None:
        """``publies`` : vecteurs en place. Leurs autorités et leurs identités sont reprises, celui qui les a copiés les garde."""
        ac = {o: Autorite.relire(x["cert_pem"], x["cle_privee_jetable_pem"]) for o, x in publies.get("autorites_jetables", {}).items()}
        self.ac = {o: ac.get(o) or Autorite(f"AC jetable {o}") for o in (A, B, C)}
        self.appareils_a = ac.get("appareils-organisation-a") or Autorite("AC jetable appareils organisation-a", ec.SECP256R1())
        self.pirate = Autorite("AC jetable organisation-a")          # même nom, autre clé
        a, b, c = (self.ac[o] for o in (A, B, C))
        self.id: dict[str, tuple[str, Signataire]] = {
            "serveur_a": (A, a.signataire("agent-serveur-a")),
            "telephone_a": (A, self.appareils_a.signataire("telephone-mobile-a")),
            "telephone_a_ordres": (A, self.appareils_a.signataire("telephone-mobile-a-ordres")),
            "tablette_a": (A, self.appareils_a.signataire("telephone-tablette-a")),
            "agent_g": (A, a.signataire("agent-ia-g", groupes=["serveur-g"])),
            "agent_g_emis_principal": (A, a.signataire("agent-ia-g")),
            "souscontroleur_g": (A, a.signataire("souscontroleur-serveur-g")),
            "telephone_g": (A, self.appareils_a.signataire("telephone-mobile-g", groupes=["serveur-g"])),
            "telephone_g_ordres": (A, self.appareils_a.signataire("telephone-mobile-g-ordres", groupes=["serveur-g"])),
            "telephone_b": (B, b.signataire("telephone-mobile-b")),
            "telephone_b_ordres": (B, b.signataire("telephone-mobile-b-ordres")),
            "serveur_b": (B, b.signataire("agent-serveur-b")),
            "serveur_ab_de_a": (A, a.signataire("agent-serveur-ab")),
            "serveur_ab_de_b": (B, b.signataire("agent-serveur-ab")),
            "controleur_a": (A, a.signataire("controleur-zone-a", duree=timedelta(days=730))),
            "controleur_b": (B, b.signataire("controleur-zone-b", duree=timedelta(days=730))),
            "controleur_ab_de_a": (A, a.signataire("controleur-zone-ab")),
            "controleur_ab_de_b": (B, b.signataire("controleur-zone-ab")),
            "connecteur_a": (A, a.signataire("connecteur-zone-a")),
            "connecteur_b": (B, b.signataire("connecteur-zone-b")),
            "connecteur_ab": (B, b.signataire("connecteur-zone-ab")),
            "passerelle_1": (A, a.signataire("passerelle-1")),
            "passerelle_1_de_b": (B, b.signataire("passerelle-1")),
            "passerelle_2": (B, b.signataire("passerelle-2")),
            "admin_a": (A, a.signataire("admin-organisation-a", duree=timedelta(days=730))),
            "admin_b": (B, b.signataire("admin-organisation-b", duree=timedelta(days=730))),
            **{f"admin_a_{n}": (A, a.signataire(f"admin-organisation-a-{n}", duree=timedelta(days=730))) for n in (1, 2, 3, 4)},
            "telephone_g_r2": (A, self.appareils_a.signataire("telephone-mobile-g.r2", groupes=["serveur-g"])),
            "telephone_g_r3": (A, self.appareils_a.signataire("telephone-mobile-g.r3", groupes=["serveur-g"])),
            "telephone_g_r2_ordres": (A, self.appareils_a.signataire("telephone-mobile-g.r2-ordres", groupes=["serveur-g"])),
            "souscontroleur_g_r2": (A, a.signataire("souscontroleur-serveur-g.r2")),
            "serveur_a_r2": (A, a.signataire("agent-serveur-a.r2")),
            "serveur_a_r02": (A, a.signataire("agent-serveur-a.r02")),
            "serveur_ab_r2_de_a": (A, a.signataire("agent-serveur-ab.r2")),
            "groupe_numerote": (A, a.signataire("agent-ia-g", groupes=["serveur-g.r2"])),
            "souscontroleur_h": (A, a.signataire("souscontroleur-serveur-h")),
            "connecteur_a_emis_par_b": (B, b.signataire("connecteur-zone-a")),
            "agent_revoque": (A, a.signataire("agent-vole")),
            "souscontroleur_principal": (A, a.signataire("souscontroleur-principal")),
            "type_inconnu": (A, a.signataire("robot-x")),
            "serveur_c": (C, c.signataire("agent-serveur-c")),
        }
        for nom, x in publies.get("identites", {}).items():
            if nom in self.id and (x["organisation"], x["cn"]) == (self.id[nom][0], self.id[nom][1].cn):
                s = Signataire(x["cert_pem"], x["cle_privee_jetable_pem"])
                s.cle_pem = x["cle_privee_jetable_pem"]
                self.id[nom] = x["organisation"], s

    def s(self, nom: str) -> Signataire:
        return self.id[nom][1]

    def nom(self, nom: str) -> str:
        o, s = self.id[nom]
        return f"{o}/{s.cn}"

    def confiance(self, **remplace) -> dict:
        base = {
            "v": 1,
            "organisations": {A: {"ac_pem": self.ac[A].pem, "ac_appareils_pem": self.appareils_a.pem, "revoquee": False},
                              B: {"ac_pem": self.ac[B].pem, "ac_appareils_pem": "", "revoquee": False},
                              C: {"ac_pem": self.ac[C].pem, "ac_appareils_pem": "", "revoquee": False}},
            "zones": {
                "zone-a": {"organisations": [A], "criticite": "standard",
                           "controleurs": {A: "claude@serveur-a"}},
                "zone-b": {"organisations": [B], "criticite": "production_critique",
                           "controleurs": {B: "claude@serveur-b"}},
                "zone-ab": {"organisations": [A, B], "criticite": "critique",
                            "controleurs": {A: "claude@serveur-ab", B: "codex@serveur-ab"}},
                "zone-c": {"organisations": [C], "criticite": "standard", "controleurs": {}}},
            "certificats_revoques": []}
        return {**base, **remplace}

    def confiance_appareil(self) -> dict:
        """Ce qu'un téléphone de zone-a connaît : son organisation et sa zone, rien d'autre."""
        c = self.confiance()
        return {**c, "organisations": {A: c["organisations"][A]}, "zones": {"zone-a": c["zones"]["zone-a"]}}


def corps(**remplace) -> dict:
    base = {"v": 1, "id": "message-0001", "zone_origine": "zone-a", "organisation": A, "zone_destination": "zone-b",
            "nature": "donnee", "sujet": "questions/materiel", "de": "claude@serveur-a/x1", "vers": "claude@serveur-b",
            "texte": "Bonjour, « ça » marche ? 🙂\nligne 2", "fil": "fil-1", "reponse_a": None,
            "donnees": {"z": 1, "a": [True, None, 2.5]}, "emis": quand(-5), "expire": quand(295)}
    return {**base, **remplace}


def enveloppe_brute(signataire: Signataire, texte_corps: str) -> str:
    """Comme ``creer``, sans contrôler le corps : sert aux cas hostiles, pourtant bien signés."""
    return l.ecrire_json({"v": 1, "corps": texte_corps, "signature": {
        "cert_pem": signataire.cert_pem, "sig": b64(signataire.signer(e.octets_message(texte_corps)))}, "chemin": []})


class Enveloppes:
    def __init__(self, at: Atelier) -> None:
        self.at = at
        self.cas: list[dict] = []

    def signe(self, qui="serveur_a", texte_corps: str | None = None, **remplace) -> str:
        texte = texte_corps if texte_corps is not None else l.ecrire_json(corps(**remplace))
        return enveloppe_brute(self.at.s(qui), texte)

    def saut(self, env: str, qui: str, suivant: str, decalage: int = 0, organisation: str | None = None) -> str:
        o, s = self.at.id[qui]
        return e.ajouter_saut(env, s, organisation or o, self.at.nom(suivant), MAINTENANT + timedelta(seconds=decalage))

    def ajouter(self, nom, env, attendu, *, reception="chemin", moi="passerelle_1", deposant="connecteur_a",
                zone=None, telephone=None, vers_telephone=False, confiance="complete", maintenant=0, vus=(),
                revocations=None) -> None:
        cas = {"nom": nom, "reception": reception, "enveloppe": env, "confiance": confiance,
               "maintenant": quand(maintenant), "deja_vus": list(vus), "revocations": revocations, "attendu": attendu}
        if reception == "depot":
            cas |= {"zone": zone or "zone-a", "telephone": self.at.nom(telephone) if telephone else None}
        else:
            cas |= {"moi": self.at.nom(moi), "deposant": self.at.nom(deposant), "zone": zone,
                    "vers_telephone": vers_telephone}
        self.cas.append(cas)


def cas_transit(v: Enveloppes) -> None:
    at = v.at
    for nom, cn, de in (("controleur", "controleur-zone-a", "claude@serveur-a"), ("souscontroleur", "souscontroleur-serveur-g", "claude@serveur-g")):
        faux = enveloppe_brute(at.appareils_a.signataire(cn), l.ecrire_json(corps(de=de)))
        v.ajouter(f"{nom}_emis_par_l_autorite_des_appareils", v.saut(faux, "connecteur_a", "passerelle_1"), refus("autorite_non_permise"))
    simple = v.saut(v.signe(), "connecteur_a", "passerelle_1")
    v.ajouter("transit_un_saut", simple, OK)
    deux = v.saut(simple, "passerelle_1", "passerelle_2")
    trois = v.saut(deux, "passerelle_2", "connecteur_b")
    v.ajouter("transit_deux_passerelles", trois, OK, moi="connecteur_b", deposant="passerelle_2")
    homonyme = v.saut(v.saut(simple, "passerelle_1", "passerelle_1_de_b"), "passerelle_1_de_b", "connecteur_b")
    v.ajouter("transit_deux_passerelles_de_meme_nom_et_d_organisations_differentes", homonyme, OK,
              moi="connecteur_b", deposant="passerelle_1_de_b")
    v.ajouter("transit_ordre", v.saut(v.signe("controleur_a", nature="ordre"),
                                      "connecteur_a", "passerelle_1"), OK)
    v.ajouter("transit_dans_la_tolerance_d_horloge", simple, OK, maintenant=295 + 120)

    v.ajouter("rejeu", simple, refus("rejeu"), vus=[f"{A}/zone-a/message-0001"])
    v.ajouter("meme_id_d_une_autre_organisation", simple, OK, vus=[f"{B}/zone-a/message-0001"])
    v.ajouter("expire", simple, refus("expire"), maintenant=295 + 121)
    v.ajouter("chemin_vide", v.signe(), refus("premier_saut_invalide"))
    v.ajouter("mauvais_deposant", simple, refus("deposant_incoherent"), deposant="passerelle_2")
    v.ajouter("destine_a_un_autre_membre", simple, refus("mauvais_destinataire"), moi="passerelle_2")
    v.ajouter("destine_a_la_passerelle_de_meme_nom", simple, refus("mauvais_destinataire"), moi="passerelle_1_de_b")
    retour = v.saut(v.saut(simple, "passerelle_1", "passerelle_2"), "passerelle_2", "passerelle_1")
    v.ajouter("boucle", retour, refus("boucle"), deposant="passerelle_2")

    def modifier(env: str, f) -> str:
        objet = json.loads(env)
        f(objet)
        return l.ecrire_json(objet)
    v.ajouter("texte_modifie", modifier(simple, lambda o: o.update(corps=o["corps"].replace("Bonjour", "Bonsoir"))),
              refus("signature_invalide"))
    v.ajouter("saut_du_milieu_retire", modifier(trois, lambda o: o["chemin"].pop(1)), refus("signature_invalide"),
              moi="connecteur_b", deposant="passerelle_2")
    v.ajouter("sauts_inverses", modifier(deux, lambda o: o["chemin"].reverse()), refus("signature_invalide"),
              moi="passerelle_2", deposant="passerelle_1")
    autre = json.loads(v.saut(v.signe(id="message-0002"), "connecteur_a", "passerelle_1"))
    v.ajouter("saut_d_un_autre_message", modifier(simple, lambda o: o.update(chemin=autre["chemin"])),
              refus("signature_invalide"))
    v.ajouter("champ_inconnu", modifier(simple, lambda o: o.update(signature_verifiee=True)), refus("champ_invalide"))
    v.ajouter("version_booleenne", modifier(simple, lambda o: o.update(v=True)), refus("version_inconnue"))
    v.ajouter("version_2", modifier(simple, lambda o: o.update(v=2)), refus("version_inconnue"))
    v.ajouter("cle_en_double", '{"v":1,' + simple[1:], refus("cle_en_double"))
    v.ajouter("signature_sans_remplissage", modifier(
        simple, lambda o: o["signature"].update(sig=o["signature"]["sig"].rstrip("=") + "\n")), refus("champ_invalide"))
    v.ajouter("deux_certificats", modifier(simple, lambda o: o["signature"].update(
        cert_pem=o["signature"]["cert_pem"] + at.s("serveur_b").cert_pem)), refus("certificat_invalide"))
    v.ajouter("trop_gros", simple + " " * (e.MAX_ENVELOPPE + 1 - len(simple.encode())), refus("trop_gros"))
    v.ajouter("neuf_sauts", modifier(simple, lambda o: o.update(chemin=o["chemin"] * 9)), refus("trop_de_sauts"))

    def hostile(nom, code, qui="serveur_a", par="connecteur_a", texte_corps=None, **remplace):
        v.ajouter(nom, v.saut(v.signe(qui, texte_corps, **remplace), par, "passerelle_1"), refus(code), deposant=par)
    texte = l.ecrire_json(corps())
    hostile("corps_cle_en_double", "cle_en_double", texte_corps='{"nature":"ordre",' + texte[1:])
    absent = corps()
    del absent["fil"]
    hostile("corps_champ_absent", "champ_invalide", texte_corps=l.ecrire_json(absent))
    hostile("corps_champ_inconnu", "champ_invalide", texte_corps=l.ecrire_json({**corps(), "verifie": True}))
    hostile("nature_inconnue", "champ_invalide", nature="commande")
    hostile("sujet_avec_joker", "champ_invalide", sujet="questions/*")
    hostile("sujet_avec_saut_de_ligne", "champ_invalide", sujet="questions\n")
    hostile("zone_avec_barre", "champ_invalide", zone_destination="zone-b/x")
    hostile("destinataire_tous", "destinataire_joker", vers="*")
    hostile("destinataire_joker_machine", "destinataire_joker", vers="claude@*")
    hostile("destinataire_joker_ecrit_autrement", "destinataire_joker", vers="claude@tous")
    hostile("destinataire_joker_instance", "destinataire_joker", vers="claude@serveur-b/*")
    hostile("adresse_en_majuscules", "champ_invalide", vers="Claude@serveur-b")
    hostile("adresse_qui_change_apres_nettoyage", "champ_invalide", de="claude@serveur-a-/x1")
    hostile("auteur_d_une_autre_machine", "auteur_incoherent", de="claude@serveur-z/x1")
    hostile("type_inconnu", "type_inconnu", "type_inconnu", de="agent@x/1")
    hostile("connecteur_auteur", "type_inconnu", "connecteur_a")
    hostile("admin_auteur", "type_inconnu", "admin_a")
    hostile("telephone_qui_ordonne_a_une_autre_zone", "signataire_refuse", "telephone_a_ordres", nature="ordre",
            de="agent@mobile-a/app")
    hostile("agent_qui_ordonne_a_une_autre_zone", "signataire_refuse", nature="ordre")
    hostile("ordre_vers_un_autre_que_le_controleur", "pas_controleur", "controleur_a", nature="ordre",
            vers="claude@serveur-x")
    hostile("ordre_vers_une_zone_sans_controleur", "pas_controleur", "controleur_a", nature="ordre",
            zone_destination="zone-c", vers="claude@serveur-c")
    hostile("controleur_a_une_autre_adresse", "auteur_incoherent", "controleur_a", de="claude@serveur-x/1")
    hostile("controleur_d_une_autre_zone", "auteur_incoherent", "controleur_ab_de_a")
    hostile("meme_zone", "zone_identique", zone_destination="zone-a")
    hostile("zone_destination_inconnue", "zone_inconnue", zone_destination="zone-z")
    hostile("zone_origine_inconnue", "zone_inconnue", zone_origine="zone-z")
    hostile("organisation_hors_zone", "organisation_hors_zone", "serveur_b", organisation=B, de="claude@serveur-b/x")
    hostile("premier_saut_d_une_autre_zone", "premier_saut_invalide", par="connecteur_b")
    hostile("premier_saut_passerelle", "premier_saut_invalide", par="passerelle_2")
    v.ajouter("premier_saut_passerelle_de_la_meme_organisation", v.saut(v.signe(), "passerelle_1", "passerelle_2"),
              refus("premier_saut_invalide"), moi="passerelle_2", deposant="passerelle_1")
    hostile("connecteur_emis_par_une_autre_organisation", "organisation_hors_zone", par="connecteur_a_emis_par_b")
    hostile("duree_de_vie_trop_longue", "duree_excessive", emis=quand(-5), expire=quand(596))
    hostile("expiration_avant_emission", "dates_incoherentes", emis=quand(-5), expire=quand(-6))
    hostile("emis_dans_le_futur", "dates_incoherentes", emis=quand(121), expire=quand(200))
    hostile("date_avec_fuseau", "champ_invalide", emis="2026-12-22T14:59:55+00:00")
    hostile("date_impossible", "champ_invalide", emis="2026-02-30T00:00:00Z")
    hostile("nombre_infini", "json_invalide", texte_corps=texte.replace("2.5", "1e999"))
    hostile("demi_caractere_unicode", "json_invalide", texte_corps=texte.replace("ligne 2", "\\ud83d"))
    v.ajouter("saut_date_du_futur", v.saut(v.signe(), "connecteur_a", "passerelle_1", 121), refus("dates_incoherentes"))
    v.ajouter("connecteur_au_milieu", v.saut(v.saut(simple, "passerelle_1", "connecteur_ab"), "connecteur_ab",
                                             "connecteur_b"), refus("chemin_incoherent"), moi="connecteur_b",
              deposant="connecteur_ab")
    v.ajouter("sauts_qui_ne_se_suivent_pas", v.saut(v.saut(simple, "passerelle_1", "connecteur_ab"), "passerelle_2",
                                                    "connecteur_b"), refus("chemin_incoherent"), moi="connecteur_b",
              deposant="passerelle_2")
    v.ajouter("agent_qui_se_dit_connecteur", saut_usurpe(v, "serveur_a", "connecteur-zone-a"),
              refus("chemin_incoherent"))
    v.ajouter("pour_une_autre_zone_que_celle_du_connecteur", v.saut(v.signe(zone_destination="zone-ab",
              vers="claude@serveur-ab"), "connecteur_a", "connecteur_b"), refus("zone_non_representee"),
              moi="connecteur_b")
    v.ajouter("recu_par_un_agent", v.saut(simple, "passerelle_1", "connecteur_b"), refus("type_inconnu"),
              moi="serveur_b", deposant="passerelle_1")
    hostile("souscontroleur_qui_ordonne_a_une_autre_zone", "signataire_refuse", "souscontroleur_g", nature="ordre",
            de="claude@serveur-g/x")
    hostile("souscontroleur_d_une_autre_machine", "auteur_incoherent", "souscontroleur_g")
    hostile("souscontroleur_nomme_principal", "type_inconnu", "souscontroleur_principal", de="claude@principal/x")
    v.ajouter("transit_d_un_souscontroleur", v.saut(v.signe("souscontroleur_g", de="claude@serveur-g/x"),
                                                    "connecteur_a", "passerelle_1"), OK)
    hostile("id_trop_court", "champ_invalide", id="court")
    hostile("id_numerique", "champ_invalide", id=12345678)
    hostile("texte_numerique", "champ_invalide", texte=1)
    hostile("fil_trop_long", "champ_invalide", fil="x" * 129)
    hostile("adresse_sans_machine", "champ_invalide", vers="claude")
    hostile("adresse_a_instance_vide", "champ_invalide", vers="claude@serveur-b/")
    hostile("adresse_nulle", "champ_invalide", vers=None)
    v.ajouter("corps_en_objet", modifier(simple, lambda o: o.update(corps=json.loads(o["corps"]))),
              refus("champ_invalide"))
    v.ajouter("signature_en_texte", modifier(simple, lambda o: o.update(signature="x")), refus("champ_invalide"))
    v.ajouter("chemin_en_objet", modifier(simple, lambda o: o.update(chemin=o["chemin"][0])), refus("champ_invalide"))
    v.ajouter("signature_vide", modifier(simple, lambda o: o["signature"].update(sig="")), refus("champ_invalide"))
    v.ajouter("signature_trop_longue", modifier(simple, lambda o: o["signature"].update(sig=b64(b"\0" * 81))),
              refus("champ_invalide"))
    v.ajouter("signature_a_bits_de_fin_non_nuls", modifier(simple, lambda o: o["signature"].update(sig="AB==")),
              refus("champ_invalide"))
    v.ajouter("suivant_sans_organisation", saut_usurpe(v, "connecteur_a", "connecteur-zone-a", "passerelle-1"),
              refus("champ_invalide"))
    v.ajouter("saut_au_nom_d_une_autre_organisation", v.saut(v.signe(), "connecteur_a", "passerelle_1",
                                                             organisation=B), refus("certificat_non_reconnu"))

    def certificat(nom, code, autorite, cn="agent-serveur-a", **kw):
        cert, cle = autorite.emettre(cn, **kw)
        o = {"cert_pem": cert}
        texte_corps = l.ecrire_json(corps())
        if isinstance(cle, ec.EllipticCurvePrivateKey) and cle.curve.name == "secp256r1":
            sig = Signature(cle).signer(e.octets_message(texte_corps))
        else:
            sig = b"\x30\x06\x02\x01\x01\x02\x01\x01"
        env = l.ecrire_json({"v": 1, "corps": texte_corps, "signature": {**o, "sig": b64(sig)}, "chemin": []})
        v.ajouter(nom, v.saut(env, "connecteur_a", "passerelle_1"), refus(code))
    certificat("ac_de_meme_nom_et_autre_cle", "certificat_non_reconnu", at.pirate)
    certificat("ac_d_une_autre_organisation", "certificat_non_reconnu", at.ac[B])
    certificat("certificat_expire", "certificat_expire", at.ac[A], duree=timedelta(days=20))
    certificat("certificat_pas_encore_valide", "certificat_expire", at.ac[A], debut=MAINTENANT + timedelta(days=1))
    certificat("certificat_autorite", "certificat_invalide", at.ac[A], ca=True)
    certificat("certificat_serveur", "certificat_invalide", at.ac[A], eku=ExtendedKeyUsageOID.SERVER_AUTH)
    certificat("certificat_sans_usage", "certificat_invalide", at.ac[A], eku=None)
    certificat("certificat_extension_critique_inconnue", "certificat_invalide", at.ac[A], critique_inconnue=True)
    certificat("certificat_sans_droit_de_signer", "certificat_invalide", at.ac[A], signature=False)
    certificat("certificat_a_hachage_faible", "certificat_non_reconnu", at.ac[A], hachage=hashes.SHA224())
    certificat("certificat_a_deux_noms", "certificat_invalide", at.ac[A], noms=["agent-serveur-a", "agent-serveur-b"])
    for nom, groupes in (("telephone_sans_groupe", []), ("telephone_a_deux_groupes", ["principal", "serveur-g"]),
                         ("telephone_au_groupe_mal_ecrit", ["Serveur G"])):
        certificat(nom, "groupe_invalide", at.appareils_a, "telephone-mobile-a", groupes=groupes)
    certificat("agent_sans_groupe", "groupe_invalide", at.ac[A], groupes=[])
    certificat("certificat_rsa", "cle_refusee", at.ac[A], cle=rsa.generate_private_key(65537, 2048))
    certificat("certificat_p384", "cle_refusee", at.ac[A], cle=ec.generate_private_key(ec.SECP384R1()))

    vole = v.saut(v.signe("agent_revoque", de="claude@vole/x"), "connecteur_a", "passerelle_1")
    v.ajouter("avant_la_revocation", vole, OK)
    v.ajouter("certificat_revoque_localement", vole, refus("certificat_revoque"), confiance="agent_revoque")
    v.ajouter("certificat_revoque_par_sa_liste_signee", vole, refus("certificat_revoque"), revocations="valide")
    v.ajouter("revocation_par_une_autre_organisation_sans_effet", vole, OK, revocations="d_une_autre_organisation")
    tel_g = v.saut(v.signe("telephone_g", de="agent@mobile-g/app"), "passerelle_1", "connecteur_b")
    ag = v.saut(v.signe("agent_g", de="claude@ia-g/x"), "connecteur_a", "passerelle_1")
    chef = v.saut(v.signe("souscontroleur_g", de="claude@serveur-g/x"), "connecteur_a", "passerelle_1")
    par_1 = {"moi": "connecteur_b", "deposant": "passerelle_1"}
    v.ajouter("groupe_avant_la_revocation", tel_g, OK, **par_1)
    v.ajouter("telephone_d_un_souscontroleur_revoque", tel_g, refus("groupe_revoque"), revocations="groupe_revoque", **par_1)
    v.ajouter("agent_d_un_souscontroleur_revoque", ag, refus("groupe_revoque"), revocations="groupe_revoque")
    v.ajouter("souscontroleur_revoque", chef, refus("groupe_revoque"), revocations="groupe_revoque")
    v.ajouter("autre_groupe_que_celui_revoque", simple, OK, revocations="groupe_revoque")
    v.ajouter("telephone_revoque_par_son_souscontroleur", tel_g, refus("certificat_revoque"),
              revocations="d_un_souscontroleur_dans_son_groupe", **par_1)
    v.ajouter("agent_revoque_par_son_souscontroleur", ag, refus("certificat_revoque"),
              revocations="d_un_souscontroleur_dans_son_groupe")
    sans_effet = {"revocations": "d_un_souscontroleur_hors_de_son_groupe"}
    v.ajouter("souscontroleur_ne_revoque_pas_un_agent_d_un_autre_groupe", simple, OK, **sans_effet)
    v.ajouter("souscontroleur_ne_revoque_pas_un_telephone_d_un_autre_groupe", v.saut(v.signe(
        "telephone_a", de="agent@mobile-a/app"), "passerelle_1", "connecteur_b"), OK, **par_1, **sans_effet)
    v.ajouter("souscontroleur_ne_revoque_pas_le_controleur", v.saut(v.signe("controleur_a"), "connecteur_a",
                                                                   "passerelle_1"), OK, **sans_effet)
    v.ajouter("souscontroleur_ne_se_revoque_pas_lui_meme", chef, OK, **sans_effet)
    v.ajouter("organisation_revoquee", simple, refus("organisation_revoquee"), confiance="organisation_a_revoquee")
    v.ajouter("organisation_inconnue", v.saut(v.signe(organisation="organisation-z"), "connecteur_a", "passerelle_1"),
              refus("organisation_hors_zone"))


def saut_usurpe(v: Enveloppes, qui: str, passerelle: str, suivant: str | None = None) -> str:
    """Saut correctement signé par ``qui``, mais dont le texte annonce ``passerelle``."""
    o, s = v.at.id[qui]
    env = json.loads(v.signe())
    saut = l.ecrire_json({"passerelle": passerelle, "organisation": o,
                          "suivant": suivant or v.at.nom("passerelle_1"), "horodatage": quand(0)})
    sig = s.signer(e.octets_saut(env["corps"], base64.b64decode(env["signature"]["sig"]), saut))
    env["chemin"] = [{"saut": saut, "cert_pem": s.cert_pem, "sig": b64(sig)}]
    return l.ecrire_json(env)


class Signature:
    """Signe sans contrôler le certificat, pour les cas où celui-ci est volontairement mauvais."""

    def __init__(self, cle):
        self.cle = cle

    def signer(self, message: bytes) -> bytes:
        return self.cle.sign(message, ec.ECDSA(hashes.SHA256()))


def cas_telephones(v: Enveloppes) -> None:
    tel = {"de": "agent@mobile-a/app"}
    ici = {**tel, "zone_destination": "zone-a", "vers": "claude@serveur-a"}
    tel_g = {"de": "agent@mobile-g/app", "zone_destination": "zone-a", "vers": "claude@serveur-g"}
    sc = {"de": "claude@serveur-g/x", "zone_destination": "zone-a", "vers": "claude@serveur-x"}

    def depot(nom, code=None, qui="serveur_a", par=None, zone=None, **remplace):
        v.ajouter(nom, v.signe(qui, **remplace), refus(code) if code else OK, reception="depot", telephone=par,
                  zone=zone)
    a, a_ordres, g_ordres = "telephone_a", "telephone_a_ordres", "telephone_g_ordres"
    depot("depot_telephone_vers_sa_zone", None, a, a, **ici)
    depot("depot_telephone_vers_une_autre_zone", None, a, a, **tel)
    depot("depot_ordre_a_son_controleur", None, a_ordres, a, nature="ordre", **ici)
    depot("depot_ordre_a_son_souscontroleur", None, g_ordres, "telephone_g", nature="ordre", **tel_g)
    depot("depot_ordre_a_un_autre_controleur_que_le_sien", "pas_controleur", g_ordres, "telephone_g", nature="ordre",
          **{**tel_g, "vers": "claude@serveur-a"})
    depot("depot_ordre_a_un_souscontroleur_dont_il_ne_depend_pas", "pas_controleur", a_ordres, a, nature="ordre",
          **{**ici, "vers": "claude@serveur-g"})
    depot("depot_ordre_a_un_agent", "pas_controleur", a_ordres, a, nature="ordre", **{**ici, "vers": "claude@serveur-x"})
    depot("depot_ordre_signe_par_la_cle_de_transport", "signataire_refuse", a, a, nature="ordre", **ici)
    depot("depot_ordre_d_un_telephone_vers_une_autre_zone", "signataire_refuse", a_ordres, a, nature="ordre", **tel)
    depot("depot_ordre_d_un_souscontroleur_dans_sa_zone", None, "souscontroleur_g", nature="ordre", **sc)
    depot("depot_ordre_d_un_agent_dans_sa_zone", "signataire_refuse", nature="ordre", zone_destination="zone-a",
          vers="claude@serveur-x")
    # Dans une zone à deux, « son contrôleur » est celui de son organisation.
    ab = {"de": "agent@mobile-a/app", "zone_origine": "zone-ab", "zone_destination": "zone-ab", "nature": "ordre"}
    depot("depot_ordre_a_son_controleur_dans_une_zone_a_deux", None, a_ordres, a, "zone-ab", vers="claude@serveur-ab", **ab)
    depot("depot_ordre_au_controleur_de_l_autre_organisation", "pas_controleur", a_ordres, a, "zone-ab",
          vers="codex@serveur-ab", **ab)
    depot("depot_d_un_agent_a_son_connecteur")
    depot("depot_d_un_agent_par_un_telephone", "deposant_incoherent", par=a)
    depot("depot_d_un_telephone_par_un_autre", "deposant_incoherent", a, "tablette_a", **tel)
    depot("depot_d_un_telephone_au_connecteur", "deposant_incoherent", a, **tel)
    depot("depot_au_nom_d_une_autre_zone", "zone_non_representee", a, a, zone_origine="zone-ab", **tel)
    depot("depot_d_une_organisation_qui_ne_gere_pas_la_zone", "organisation_hors_zone", "serveur_c", organisation=C,
          de="claude@serveur-c/x")
    v.ajouter("depot_avec_un_chemin", v.saut(v.signe(a, **tel), "passerelle_1", "connecteur_b"),
              refus("chemin_incoherent"), reception="depot", telephone=a)

    # Du téléphone vers une zone : sa passerelle fait le premier saut.
    def monte(nom, env, moi, code=None, par="passerelle_1", **kw):
        v.ajouter(nom, v.saut(env, par, moi), refus(code) if code else OK, moi=moi, deposant=par, **kw)
    monte("telephone_vers_une_autre_zone", v.signe(a, **tel), "connecteur_b")
    monte("telephone_vers_sa_zone", v.signe(a, **ici), "connecteur_a")
    monte("ordre_d_un_telephone_vers_sa_zone", v.signe(a_ordres, nature="ordre", **ici), "connecteur_a")
    monte("premiere_etape_par_la_passerelle_d_une_autre_organisation", v.signe(a, **tel), "connecteur_b",
          "premier_saut_invalide", "passerelle_2")
    monte("premiere_etape_d_un_telephone_par_un_connecteur", v.signe(a, **tel), "passerelle_1",
          "premier_saut_invalide", "connecteur_a")
    monte("agent_vers_sa_propre_zone", v.signe(zone_destination="zone-a", vers="claude@serveur-x"), "connecteur_a",
          "zone_identique")

    # Vers un téléphone : il n'écoute que la passerelle de son organisation.
    au_tel = {"moi": a, "deposant": "passerelle_1", "zone": "zone-a"}
    vers_tel = {"zone_destination": "zone-a", "vers": "agent@mobile-a"}
    d_ici = v.saut(v.signe(**vers_tel), "connecteur_a", "passerelle_1")
    v.ajouter("de_la_zone_vers_un_telephone_vu_par_la_passerelle", d_ici, OK, vers_telephone=True)
    v.ajouter("dans_une_meme_zone_sans_telephone", d_ici, refus("zone_identique"))
    v.ajouter("de_la_zone_vers_un_telephone", v.saut(d_ici, "passerelle_1", a), OK, **au_tel)
    v.ajouter("d_un_telephone_a_un_autre", v.saut(v.signe("tablette_a", **{**vers_tel, "de": "agent@tablette-a/app"}),
                                                  "passerelle_1", a), OK, **au_tel)
    de_b = {"zone_origine": "zone-b", "organisation": B, "de": "claude@serveur-b/y", **vers_tel}
    chez_1 = v.saut(v.signe("serveur_b", **de_b), "connecteur_b", "passerelle_1")
    recu = v.saut(chez_1, "passerelle_1", a)
    inconnue = {**OK, "origine_verifiee": False}
    v.ajouter("d_une_autre_zone_origine_verifiee", recu, OK, **au_tel)
    v.ajouter("d_une_autre_zone_origine_inconnue", recu, inconnue, confiance="telephone_a", **au_tel)
    v.ajouter("d_une_autre_zone_dont_seule_la_zone_est_inconnue", recu, inconnue, confiance="sans_zone_b", **au_tel)
    v.ajouter("origine_inconnue_d_une_passerelle", chez_1, refus("zone_inconnue"), confiance="telephone_a",
              vers_telephone=True)
    tel_b = v.saut(v.saut(v.signe("telephone_b", **{**de_b, "de": "agent@mobile-b/app"}), "passerelle_2",
                          "passerelle_1"), "passerelle_1", a)
    v.ajouter("d_un_telephone_d_une_autre_zone", tel_b, OK, **au_tel)
    v.ajouter("d_un_telephone_d_une_autre_zone_origine_inconnue", tel_b, inconnue, confiance="telephone_a", **au_tel)

    def modifie(env, f):
        objet = json.loads(env)
        f(objet)
        return l.ecrire_json(objet)

    def bonsoir(o):
        o["corps"] = o["corps"].replace("Bonjour", "Bonsoir")
    v.ajouter("vers_un_telephone_modifie_origine_inconnue", modifie(recu, bonsoir), refus("signature_invalide"),
              confiance="telephone_a", **au_tel)
    v.ajouter("vers_un_telephone_premier_saut_retire", modifie(recu, lambda o: o["chemin"].pop(0)),
              refus("signature_invalide"), confiance="telephone_a", **au_tel)
    # Le connecteur atteste le faux : seule la signature d'origine peut le trahir.
    faux = v.saut(v.saut(modifie(v.signe("serveur_b", **de_b), bonsoir), "connecteur_b", "passerelle_1"),
                  "passerelle_1", a)
    v.ajouter("fausse_signature_d_une_organisation_connue", faux, refus("signature_invalide"), **au_tel)
    v.ajouter("fausse_signature_dont_la_zone_est_inconnue", faux, refus("signature_invalide"), confiance="sans_zone_b",
              **au_tel)
    v.ajouter("premier_saut_d_une_autre_zone_origine_inconnue", v.saut(v.saut(
        v.signe("serveur_b", **de_b), "connecteur_ab", "passerelle_1"), "passerelle_1", a),
        refus("premier_saut_invalide"), confiance="telephone_a", **au_tel)
    v.ajouter("premiere_etape_par_une_passerelle_etrangere_origine_inconnue", v.saut(
        v.signe("telephone_b", **{**de_b, "de": "agent@mobile-b/app"}), "passerelle_1", a),
        refus("premier_saut_invalide"), confiance="telephone_a", **au_tel)
    ordre = v.saut(v.signe("controleur_b", **{**de_b, "nature": "ordre", "de": "claude@serveur-b/y"}), "connecteur_b",
                   "passerelle_1")
    v.ajouter("ordre_a_un_telephone", v.saut(ordre, "passerelle_1", a), refus("pas_controleur"),
              confiance="telephone_a", **au_tel)
    v.ajouter("ordre_a_un_telephone_vu_par_la_passerelle", v.saut(v.signe(
        "souscontroleur_g", nature="ordre", **{**vers_tel, "de": "claude@serveur-g/x"}), "connecteur_a",
        "passerelle_1"), refus("pas_controleur"), vers_telephone=True)
    par_b = v.saut(v.saut(v.signe("serveur_b", **de_b), "connecteur_b", "passerelle_2"), "passerelle_2", a)
    v.ajouter("remis_par_la_passerelle_d_une_autre_organisation", par_b, refus("chemin_incoherent"),
              **{**au_tel, "deposant": "passerelle_2"})
    v.ajouter("remis_par_la_passerelle_d_une_organisation_inconnue", par_b, refus("organisation_inconnue"),
              confiance="telephone_a", **{**au_tel, "deposant": "passerelle_2"})
    v.ajouter("remis_par_un_connecteur", v.saut(v.signe(**vers_tel), "connecteur_a", a), refus("chemin_incoherent"),
              **{**au_tel, "deposant": "connecteur_a"})
    v.ajouter("remis_a_un_autre_telephone", v.saut(v.saut(v.signe(**{**vers_tel, "vers": "agent@tablette-a"}),
              "connecteur_a", "passerelle_1"), "passerelle_1", a), refus("mauvais_destinataire"), **au_tel)
    v.ajouter("remis_a_un_telephone_d_une_autre_zone", v.saut(v.saut(v.signe(vers="agent@mobile-a"),
              "connecteur_a", "passerelle_1"), "passerelle_1", a), refus("zone_non_representee"), **au_tel)


def regle(**remplace) -> dict:
    return {"types": ["agent", "controleur", "souscontroleur", "telephone"], "auteurs": ["*"], "groupes": ["*"],
            "donnees": True, "ordres": False, "sujets": ["questions/*"], "signataires_ordres": [],
            "destinataires": ["claude@*"], **remplace}


def mandats(zone: str) -> dict[str, int]:
    return {A: 1, B: 1} if zone == "zone-ab" else {B: 1} if zone == "zone-b" else {A: 1}


def corps_droits(zone="zone-a", avec="zone-b", version=3, sortie=(), entree=(), **plus) -> str:
    return l.ecrire_json({"v": 1, "zone": zone, "avec": avec, "mandats": mandats(zone), "version": version, "emis": quand(-3600),
                          "sortie": list(sortie), "entree": list(entree), "ouvertures": [], **plus})


def corps_interne(*regles, **plus) -> str:
    return corps_droits(avec="zone-a", sortie=regles, **plus)


def documents_groupes() -> dict[str, str]:
    chef = f"{A}/souscontroleur-serveur-g"
    tel, sc = {"types": ["telephone"]}, {"types": ["souscontroleur"], "auteurs": [chef], "groupes": []}
    ordres = {"ordres": True}
    return {
        "interne_groupe_g": corps_interne(regle(**tel, groupes=[G]), regle(**sc)),
        "interne_groupe_g_sans_son_souscontroleur": corps_interne(regle(**tel, groupes=[G])),
        "interne_souscontroleur_limite": corps_interne(regle(**tel, groupes=["*"]),
                                                       regle(**sc, destinataires=["claude@serveur-x"])),
        "interne_groupe_principal": corps_interne(regle(**tel, groupes=[f"{A}/principal"])),
        "interne_groupe_de_meme_nom_de_b": corps_interne(regle(**tel, groupes=[f"{B}/serveur-g"]), regle(**sc)),
        "interne_sans_groupe": corps_interne(regle(**tel, groupes=[])),
        "interne_ordres_des_telephones": corps_interne(regle(**tel, **ordres)),
        "interne_ordres_du_souscontroleur": corps_interne(regle(
            **sc, **ordres, signataires_ordres=[chef], destinataires=["claude@serveur-x"])),
        "interne_souscontroleur_sans_ordre": corps_interne(regle(**sc, **ordres)),
        "interne_vers_telephones_g": corps_interne(
            regle(types=["agent"], groupes=[f"{A}/principal", G], destinataires=["agent@mobile-g", "agent@serveur-g"])),
        "interne_vers_telephones_g_pas_leur_souscontroleur": corps_interne(
            regle(types=["agent"], groupes=[f"{A}/principal", G], destinataires=["agent@mobile-g"])),
        "interne_vers_telephones_g_autre_programme": corps_interne(regle(
            types=["agent"], groupes=[f"{A}/principal", G], destinataires=["agent@mobile-g", "claude@serveur-g"])),
        "interne_vers_telephones_g_autre_programme_autre_machine": corps_interne(regle(
            types=["agent"], groupes=[f"{A}/principal", G], destinataires=["agent@mobile-g", "claude@serveur-x"])),
        "interne_du_souscontroleur_a_ses_telephones": corps_interne(
            regle(types=["souscontroleur"], groupes=[G], destinataires=["agent@mobile-g"])),
        "interne_entre_telephones": corps_interne(regle(**tel, groupes=[f"{A}/principal", G],
                                                        destinataires=["*"]), regle(**{**sc, "groupes": ["*"]},
                                                                                    destinataires=["*"])),
        "interne_entre_telephones_un_seul_groupe": corps_interne(regle(**tel, groupes=[G], destinataires=["*"])),
        "interne_agents_g": corps_interne(regle(types=["agent"], groupes=[G]), regle(**sc)),
        "interne_agents_g_sans_leur_souscontroleur": corps_interne(regle(types=["agent"], groupes=[G])),
        "interne_agents_sans_groupe": corps_interne(regle(types=["agent"], groupes=[])),
        "interne_ordres_a_mon_groupe": corps_interne(regle(
            types=["souscontroleur"], **ordres, signataires_ordres=[chef], destinataires=["@mon-groupe"])),
        "interne_mon_groupe_pour_tous": corps_interne(regle(destinataires=["@mon-groupe"])),
        "a_vers_b_telephones_seulement": corps_droits(sortie=[regle(**tel)]),
        "b_depuis_a_groupes_vides": corps_droits("zone-b", "zone-a", entree=[regle(groupes=[])]),
        "b_depuis_a_telephones_seulement": corps_droits("zone-b", "zone-a", entree=[regle(**tel)]),
        "b_depuis_a_vers_telephones": corps_droits("zone-b", "zone-a", entree=[
            regle(groupes=[f"{B}/principal"], destinataires=["agent@mobile-b"])]),
    }


def documents_droits(at: Atelier) -> tuple[list[dict], dict[str, str]]:
    def signer(texte: str, *qui: str) -> str:
        return l.ecrire_json({"corps": texte, "signatures": [
            {"role": "confirmation" if at.s(q).cn.startswith("telephone") else "autorite",
             "organisation": at.id[q][0], "cert_pem": at.s(q).cert_pem,
             "sig": b64(at.s(q).signer(d.octets_droits(texte)))} for q in qui]})
    base = corps_droits(sortie=[regle()])
    ab = corps_droits("zone-ab", "zone-a", sortie=[regle()])
    cas = [
        ("controleur_de_la_zone", signer(base, "controleur_a"), OK),
        ("certificat_de_secours", signer(base, "admin_a"), OK),
        ("deux_controleurs", signer(ab, "controleur_ab_de_a", "controleur_ab_de_b"), OK),
        ("un_controleur_et_un_secours", signer(ab, "controleur_ab_de_a", "admin_b"), OK),
        ("confirmation_en_plus", signer(base, "controleur_a", "telephone_a_ordres"), refus("champ_invalide")),
        ("confirmation_seule", signer(base, "telephone_a_ordres"), refus("champ_invalide")),
        ("controleur_d_une_autre_zone", signer(corps_droits("zone-b", "zone-a"), "controleur_a"),
         refus("droits_non_signes")),
        ("controleur_d_une_autre_zone_de_la_meme_organisation", signer(base, "controleur_ab_de_a"),
         refus("droits_non_signes")),
        ("version_plus_grande_que_la_date", signer(corps_droits(version=2**62), "controleur_a"),
         refus("version_excessive")),
        ("type_inconnu", signer(corps_droits(sortie=[regle(types=["robot"])]), "admin_a"), refus("champ_invalide")),
        ("type_joker", signer(corps_droits(sortie=[regle(types=["*"])]), "admin_a"), refus("champ_invalide")),
        ("mandat_absent_pour_une_organisation", signer(corps_droits("zone-ab", "zone-a", mandats={A: 1}),
                                                       "controleur_ab_de_a", "controleur_ab_de_b"), refus("champ_invalide")),
        ("mandat_d_une_organisation_en_trop", signer(corps_droits(mandats={A: 1, B: 1}), "controleur_a"),
         refus("champ_invalide")),
        ("mandat_zero", signer(corps_droits(mandats={A: 0}), "controleur_a"), refus("champ_invalide")),
        ("mandat_booleen", signer(corps_droits(mandats={A: True}), "controleur_a"), refus("champ_invalide")),
        ("mandats_en_entier", signer(corps_droits(mandats=1), "controleur_a"), refus("champ_invalide")),
        ("mandat_plus_grand_que_la_date", signer(corps_droits(mandats={A: 2**62}), "controleur_a"),
         refus("version_excessive")),
        ("mandat_suivant", signer(corps_droits(mandats={A: 2}), "controleur_a"), OK),
        ("mandat_suivant_signe_par_un_souscontroleur", signer(corps_droits(mandats={A: 2}), "souscontroleur_g"),
         refus("droits_non_signes")),
        ("mon_groupe_entre_deux_zones", signer(corps_droits(sortie=[regle(destinataires=["@mon-groupe"])]),
                                              "controleur_a"), refus("champ_invalide")),
        ("autre_mot_apres_arobase", signer(corps_interne(regle(destinataires=["@groupe"])), "controleur_a"),
         refus("champ_invalide")),
        ("signataire_d_ordres_agent", signer(corps_droits(sortie=[regle(
            signataires_ordres=[f"{A}/agent-serveur-a"])]), "admin_a"), refus("champ_invalide")),
        ("listes_absentes_valent_vides", signer(corps_droits(sortie=[{"donnees": True, "ordres": False}]), "admin_a"), OK),
        ("zone_a_deux_signee_par_une_seule", signer(ab, "admin_a"), refus("droits_non_signes")),
        ("deux_fois_la_meme_organisation", signer(ab, "admin_a", "admin_a"), refus("droits_non_signes")),
        ("signature_d_un_tiers_en_plus", signer(base, "admin_a", "admin_b"), refus("droits_non_signes")),
        ("signee_par_l_autre_organisation", signer(base, "admin_b"), refus("droits_non_signes")),
        ("signee_par_un_agent", signer(base, "serveur_a"), refus("droits_non_signes")),
        ("sans_signature", signer(base), refus("droits_non_signes")),
        ("corps_modifie", signer(base, "admin_a").replace("questions/*", "questions-*"[:9] + "/x"),
         refus("signature_invalide")),
        ("zone_inconnue", signer(corps_droits("zone-z"), "admin_a"), refus("zone_inconnue")),
        ("interne", signer(corps_interne(regle()), "controleur_a"), OK),
        ("interne_ordres_d_un_souscontroleur", signer(corps_interne(regle(
            ordres=True, signataires_ordres=[f"{A}/souscontroleur-serveur-g"])), "controleur_a"), OK),
        ("interne_signe_par_un_souscontroleur", signer(corps_interne(regle()), "souscontroleur_g"),
         refus("droits_non_signes")),
        ("signe_par_un_souscontroleur", signer(base, "souscontroleur_g"), refus("droits_non_signes")),
        ("interne_avec_une_entree", signer(corps_interne(entree=[regle()]), "controleur_a"), refus("champ_invalide")),
        ("ordres_d_un_souscontroleur_a_une_autre_zone", signer(corps_droits(sortie=[regle(
            ordres=True, signataires_ordres=[f"{A}/souscontroleur-serveur-g"])]), "controleur_a"),
         refus("champ_invalide")),
        ("groupe_sans_organisation", signer(corps_interne(regle(groupes=["serveur-g"])), "controleur_a"),
         refus("champ_invalide")),
        ("du_futur", signer(corps_droits(emis=quand(121)), "admin_a"), refus("dates_incoherentes")),
        ("role_inconnu", signer(base, "admin_a").replace('"autorite"', '"temoin"'), refus("champ_invalide")),
        ("regle_en_texte", signer(corps_droits(sortie=["tout"]), "admin_a"), refus("champ_invalide")),
        ("liste_en_texte", signer(corps_droits(sortie=[regle(sujets="*")]), "admin_a"), refus("champ_invalide")),
        ("version_zero", signer(corps_droits(version=0), "admin_a"), refus("champ_invalide")),
        ("regle_avec_zone", signer(corps_droits(sortie=[regle(zone="zone-b")]), "admin_a"), refus("champ_invalide")),
        ("signataire_sans_organisation", signer(corps_droits(sortie=[regle(signataires_ordres=["controleur-zone-a"])]),
                                                "admin_a"), refus("champ_invalide")),
        ("signataire_joker", signer(corps_droits(sortie=[regle(signataires_ordres=["*"])]), "admin_a"),
         refus("champ_invalide")),
        ("auteur_sans_organisation", signer(corps_droits(sortie=[regle(auteurs=["agent-serveur-a"])]), "admin_a"),
         refus("champ_invalide")),
        ("motif_de_sujet_au_milieu", signer(corps_droits(sortie=[regle(sujets=["*/x"])]), "admin_a"),
         refus("champ_invalide")),
    ]
    ordres = {"ordres": True, "signataires_ordres": [f"{A}/controleur-zone-a"]}
    documents = {
        "a_vers_b": corps_droits(sortie=[regle()]),
        "a_vers_b_ordres": corps_droits(sortie=[regle(**ordres)]),
        "a_vers_b_tout": corps_droits(sortie=[regle(sujets=["*"], destinataires=["*"])]),
        "a_vers_b_telephone": corps_droits(sortie=[regle(auteurs=[f"{A}/telephone-mobile-a"], **ordres)]),
        "a_vers_b_sans_auteur": corps_droits(sortie=[regle(auteurs=[])]),
        "a_vers_b_vide": corps_droits(sortie=[regle(sujets=[], destinataires=[])]),
        "a_vers_b_sans_regle": corps_droits(),
        "a_vers_b_deux_moities": corps_droits(sortie=[regle(sujets=["questions/*"], destinataires=["codex@*"]),
                                                      regle(sujets=["autre"], destinataires=["claude@*"])]),
        "b_depuis_a": corps_droits("zone-b", "zone-a", entree=[regle()]),
        "b_depuis_a_ordres": corps_droits("zone-b", "zone-a", entree=[regle(**ordres)]),
        "b_depuis_a_sortie_seulement": corps_droits("zone-b", "zone-a", sortie=[regle()]),
        "a_avec_ab": corps_droits(avec="zone-ab", sortie=[regle(sujets=["*"], destinataires=["*"])]),
        "a_depuis_ab_auteur_de_a": corps_droits(avec="zone-ab", entree=[regle(auteurs=[f"{A}/agent-serveur-ab"])]),
        "a_depuis_ab_ordres_de_a": corps_droits(avec="zone-ab", entree=[regle(
            ordres=True, signataires_ordres=[f"{A}/controleur-zone-ab"])]),
        "a_vers_b_agents": corps_droits(sortie=[regle(types=["agent"])]),
        "a_vers_b_ordres_seulement": corps_droits(sortie=[regle(**{**ordres, "donnees": False})]),
        **documents_groupes(),
        "a_vers_b_sans_type": corps_droits(sortie=[regle(types=[])]),
    }
    return ([{"nom": n, "document": doc, "attendu": a} for n, doc, a in cas],
            {n: signer(t, "controleur_b" if t.startswith('{"v":1,"zone":"zone-b"') else "controleur_a") for n, t in documents.items()})


TEL_G = {"qui": "telephone_g", "de": "agent@mobile-g/app"}


def cas_groupes_entre_zones() -> list[tuple]:
    return [
        ("telephone_et_son_souscontroleur_permis_des_deux_cotes", TEL_G, "a_vers_b", "b_depuis_a", None, None, None),
        ("telephone_permis_mais_pas_son_souscontroleur", TEL_G, "a_vers_b_telephones_seulement", None,
         "heritage_refuse", None, None),
        ("telephone_permis_a_l_entree_mais_pas_son_souscontroleur", TEL_G, None, "b_depuis_a_telephones_seulement",
         "heritage_refuse", None, None),
        ("groupe_d_un_auteur_etranger_pas_juge_a_l_entree", TEL_G, None, "b_depuis_a_groupes_vides", None, None, None),
        ("machine_du_meme_nom_que_le_souscontroleur_dans_une_autre_zone", {**TEL_G, "vers": "claude@serveur-g"},
         "a_vers_b_telephones_seulement", None, "heritage_refuse", None, None),
        ("vers_un_telephone_d_une_autre_zone", {"vers": "agent@mobile-b"}, None, "b_depuis_a_vers_telephones", None,
         None, f"{B}/principal"),
        ("vers_un_telephone_d_un_groupe_non_permis", {"vers": "agent@mobile-b"}, None, "b_depuis_a_vers_telephones",
         "groupe_refuse", None, f"{B}/serveur-h"),
    ]


def cas_internes() -> list[tuple]:
    ici = {"zone_destination": "zone-a", "vers": "claude@serveur-x"}
    g, tel = {**TEL_G, **ici}, {**ici, "qui": "telephone_a", "de": "agent@mobile-a/app"}
    sc = {**ici, "qui": "souscontroleur_g", "de": "claude@serveur-g/x"}
    vers_g = {**ici, "vers": "agent@mobile-g"}
    ag = {**ici, "qui": "agent_g", "de": "claude@ia-g/x"}
    return [
        ("groupe_permis", g, "interne_groupe_g", None, None),
        ("groupe_principal_permis", tel, "interne_groupe_principal", None, None),
        ("groupe_non_permis", g, "interne_groupe_principal", None, "groupe_refuse"),
        ("groupes_vides", tel, "interne_sans_groupe", None, "groupe_refuse"),
        ("groupe_de_meme_nom_d_une_autre_organisation", g, "interne_groupe_de_meme_nom_de_b", None, "groupe_refuse"),
        ("groupe_permis_mais_pas_son_souscontroleur", g, "interne_groupe_g_sans_son_souscontroleur", None,
         "heritage_refuse"),
        ("destinataire_permis_au_groupe_mais_pas_au_souscontroleur", {**g, "vers": "claude@serveur-y"},
         "interne_souscontroleur_limite", None, "heritage_refuse"),
        ("telephone_vers_son_souscontroleur", {**g, "vers": "claude@serveur-g"},
         "interne_groupe_g_sans_son_souscontroleur", None, None),
        ("ordre_d_un_telephone_a_son_souscontroleur", {**g, "qui": "telephone_g_ordres", "nature": "ordre",
         "vers": "claude@serveur-g"}, "interne_ordres_des_telephones", None, None),
        ("ordre_d_un_telephone_au_controleur", {**tel, "qui": "telephone_a_ordres", "nature": "ordre",
         "vers": "claude@serveur-a"}, "interne_ordres_des_telephones", None, None),
        ("ordre_d_un_telephone_sans_droit_d_ordre", {**tel, "qui": "telephone_a_ordres", "nature": "ordre",
         "vers": "claude@serveur-a"}, "interne_groupe_principal", None, "ordres_interdits"),
        ("ordre_du_souscontroleur_a_un_agent_permis", {**sc, "nature": "ordre"}, "interne_ordres_du_souscontroleur",
         None, None),
        ("ordre_du_souscontroleur_a_un_agent_non_permis", {**sc, "nature": "ordre", "vers": "claude@serveur-y"},
         "interne_ordres_du_souscontroleur", None, "destinataire_refuse"),
        ("ordre_du_souscontroleur_non_nomme", {**sc, "nature": "ordre"}, "interne_souscontroleur_sans_ordre", None,
         "signataire_refuse"),
        ("vers_un_telephone_du_groupe", vers_g, "interne_vers_telephones_g", G, None),
        ("vers_un_telephone_d_un_autre_groupe", vers_g, "interne_vers_telephones_g", f"{A}/serveur-h",
         "groupe_refuse"),
        ("vers_un_telephone_mais_pas_son_souscontroleur", vers_g, "interne_vers_telephones_g_pas_leur_souscontroleur",
         G, "heritage_refuse"),
        ("souscontroleur_permis_sous_un_autre_programme_que_le_telephone", vers_g,
         "interne_vers_telephones_g_autre_programme", G, None),
        ("autre_programme_sur_une_autre_machine_que_le_souscontroleur", vers_g,
         "interne_vers_telephones_g_autre_programme_autre_machine", G, "heritage_refuse"),
        ("demande_directe_toujours_jugee_avec_son_programme", {**vers_g, "vers": "codex@mobile-g"},
         "interne_vers_telephones_g_autre_programme", G, "destinataire_refuse"),
        ("du_souscontroleur_a_son_telephone", {**sc, "vers": "agent@mobile-g"},
         "interne_du_souscontroleur_a_ses_telephones", G, None),
        ("entre_deux_telephones", {**tel, "vers": "agent@mobile-g"}, "interne_entre_telephones", G, None),
        ("entre_deux_telephones_dont_un_groupe_non_permis", {**tel, "vers": "agent@mobile-g"},
         "interne_entre_telephones_un_seul_groupe", G, "groupe_refuse"),
        ("agent_et_son_souscontroleur_permis", ag, "interne_agents_g", None, None),
        ("agent_permis_par_son_groupe_mais_pas_par_son_souscontroleur", ag,
         "interne_agents_g_sans_leur_souscontroleur", None, "heritage_refuse"),
        ("agent_sans_groupe_nomme", ag, "interne_agents_sans_groupe", None, "groupe_refuse"),
        ("ordre_a_un_agent_de_son_groupe", {**sc, "nature": "ordre", "vers": "claude@ia-g"},
         "interne_ordres_a_mon_groupe", G, None),
        ("ordre_a_un_agent_d_un_autre_groupe", {**sc, "nature": "ordre", "vers": "claude@ia-h"},
         "interne_ordres_a_mon_groupe", f"{A}/serveur-h", "destinataire_refuse"),
        ("ordre_a_un_agent_sans_attribution", {**sc, "nature": "ordre"}, "interne_ordres_a_mon_groupe", None,
         "destinataire_refuse"),
        ("ordre_a_un_groupe_de_meme_nom_d_une_autre_organisation", {**sc, "nature": "ordre", "vers": "claude@ia-g"},
         "interne_ordres_a_mon_groupe", f"{B}/serveur-g", "destinataire_refuse"),
        ("entre_agents_du_meme_groupe", {**ag, "vers": "claude@ia-g2"}, "interne_mon_groupe_pour_tous", G, None),
        ("agent_vers_son_souscontroleur_par_mon_groupe", {**ag, "vers": "claude@serveur-g"},
         "interne_mon_groupe_pour_tous", None, None),
        ("mon_groupe_n_existe_pas_pour_le_groupe_principal", tel, "interne_mon_groupe_pour_tous", None,
         "destinataire_refuse"),
        ("interne_sans_document", tel, "absent", None, "droits_absents"),
        ("interne_document_d_un_autre_couple", tel, "a_vers_b", None, "droits_absents"),
        ("interne_pour_un_message_vers_une_autre_zone", {}, "interne_groupe_g", None, "zone_non_representee"),
    ]


def autorisations(at: Atelier) -> list[dict]:
    ordre = {"qui": "controleur_a", "nature": "ordre"}
    tel = {"qui": "telephone_a", "de": "agent@mobile-a/app"}
    cas = [
        ("message_permis", {}, "a_vers_b", "b_depuis_a", None),
        ("ordre_permis", ordre, "a_vers_b_ordres", "b_depuis_a_ordres", None),
        ("tout_permis_explicitement", {"sujet": "x", "vers": "autre@pc"}, "a_vers_b_tout", None, None),
        ("auteur_permis", {"qui": "telephone_a", "de": "agent@mobile-a/app"}, "a_vers_b_telephone", None, None),
        ("type_permis_agent", {}, "a_vers_b_agents", None, None),
        ("type_refuse_telephone", tel, "a_vers_b_agents", None, "type_refuse"),
        ("type_refuse_controleur", {"qui": "controleur_a"}, "a_vers_b_agents", None, "type_refuse"),
        ("aucun_type", {}, "a_vers_b_sans_type", None, "type_refuse"),
        ("auteur_permis_avec_sa_cle_d_ordres", {**tel, "qui": "telephone_a_ordres"}, "a_vers_b_telephone", None, None),
        ("auteur_absent_de_la_liste", {}, "a_vers_b_telephone", None, "auteur_refuse"),
        ("liste_d_auteurs_vide", {}, "a_vers_b_sans_auteur", None, "auteur_refuse"),
        ("auteur_de_meme_nom_d_une_autre_organisation",
         {"qui": "serveur_ab_de_b", "organisation": B, "de": "claude@serveur-ab/x", "vers": "claude@serveur-a",
          "zone_origine": "zone-ab", "zone_destination": "zone-a"}, None, "a_depuis_ab_auteur_de_a", "auteur_refuse"),
        ("sans_document", {}, None, "b_depuis_a", "droits_absents"),
        ("document_d_un_autre_couple", {}, "a_avec_ab", None, "droits_absents"),
        ("aucune_regle", {}, "a_vers_b_sans_regle", None, "droits_refuses"),
        ("listes_vides", {}, "a_vers_b_vide", None, "sujet_refuse"),
        ("sens_inverse_seulement", {}, "a_vers_b", "b_depuis_a_sortie_seulement", "droits_refuses"),
        ("sujet_refuse", {"sujet": "ventes/prix"}, "a_vers_b", None, "sujet_refuse"),
        ("prefixe_du_sujet_seul", {"sujet": "questions"}, "a_vers_b", None, "sujet_refuse"),
        ("prefixe_sans_barre", {"sujet": "questions-secretes"}, "a_vers_b", None, "sujet_refuse"),
        ("destinataire_refuse", {"vers": "codex@serveur-b"}, "a_vers_b", None, "destinataire_refuse"),
        ("deux_moities_de_regles", {}, "a_vers_b_deux_moities", None, "destinataire_refuse"),
        ("donnees_interdites", {}, "a_vers_b_ordres_seulement", None, "donnees_interdites"),
        ("ordre_sans_droit_de_donnees", ordre, "a_vers_b_ordres_seulement", None, None),
        ("ordre_interdit", ordre, "a_vers_b", None, "ordres_interdits"),
        ("ordre_du_meme_nom_d_une_autre_organisation",
         {"qui": "controleur_ab_de_b", "organisation": B, "nature": "ordre", "de": "codex@serveur-ab/x",
          "vers": "claude@serveur-a", "zone_origine": "zone-ab", "zone_destination": "zone-a"}, None,
         "a_depuis_ab_ordres_de_a", "signataire_refuse"),
        ("ordre_de_la_bonne_organisation",
         {"qui": "controleur_ab_de_a", "nature": "ordre", "de": "claude@serveur-ab/x", "vers": "claude@serveur-a",
          "zone_origine": "zone-ab", "zone_destination": "zone-a"}, None, "a_depuis_ab_ordres_de_a", None),
    ]
    sorties = []
    internes = [(n, r, None, None, c, interne, g) for n, r, interne, g, c in cas_internes()]
    for nom, remplace, sortie, entree, code, interne, groupe in [
            *((*c, None, None) for c in cas), *cas_groupes_entre_zones(), *internes]:
        remplace = dict(remplace)
        qui = remplace.pop("qui", "serveur_a")
        # « null » : ce côté n'est pas vérifié ; « absent » : il l'est, et le document manque.
        sorties.append({"nom": nom, "enveloppe": enveloppe_brute(at.s(qui), l.ecrire_json(corps(**remplace))),
                        "sortie": "absent" if nom == "sans_document" else sortie, "entree": entree, "interne": interne, "groupe_destinataire": groupe,
                        "attendu": refus(code) if code else OK})
    return sorties


def listes_revocation(at: Atelier) -> list[dict]:
    vole = empreinte(lire_certificat(at.s("agent_revoque").cert_pem))

    def marque(qui: str) -> str:
        return empreinte(lire_certificat(at.s(qui).cert_pem))

    def liste(qui="admin_a", organisation=A, revoques=(vole,), emis=-3600, version=1, mandat=1, groupes=(), pour_zone="",
              gardes=()) -> str:
        if pour_zone == "":
            pour_zone = at.s(qui).cn.removeprefix("controleur-") if qui.startswith("controleur") else None
        texte = l.ecrire_json({"v": 1, "organisation": organisation, "mandat": mandat, "version": version,
                               "emis": quand(emis), "revoques": list(revoques), "groupes": list(groupes),
                               "pour_zone": pour_zone, "documents_gardes": list(gardes)})
        return l.ecrire_json({"corps": texte, "cert_pem": at.s(qui).cert_pem,
                              "sig": b64(at.s(qui).signer(r.octets_revocations(texte)))})
    valide = liste()
    return [{"nom": n, "document": doc, "silencieuse": s, "attendu": a} for n, doc, s, a in [
        ("valide", valide, False, OK),
        ("signee_par_un_controleur", liste("controleur_a"), False, OK),
        ("signee_par_le_controleur_d_une_autre_organisation", liste("controleur_b"), None,
         refus("certificat_non_reconnu")),
        ("version_plus_grande_que_la_date", liste(version=2**62), None, refus("version_excessive")),
        ("vide", liste(revoques=()), False, OK),
        ("d_une_autre_organisation", liste("admin_b", B), False, OK),
        ("pas_republiee_depuis_31_jours", liste(emis=-31 * 86400), True, OK),
        ("d_un_souscontroleur_dans_son_groupe", liste("souscontroleur_g", revoques=[
            marque("telephone_g"), marque("agent_g")]), False, OK),
        ("d_un_souscontroleur_hors_de_son_groupe", liste("souscontroleur_g", revoques=[marque(q) for q in (
            "telephone_a", "serveur_a", "controleur_a", "souscontroleur_g")]), False, OK),
        ("d_un_souscontroleur_qui_revoque_un_groupe", liste("souscontroleur_g", revoques=(), groupes=["serveur-h"]),
         None, refus("revocations_non_signees")),
        ("groupe_revoque", liste("controleur_a", revoques=(), groupes=["serveur-g"]), False, OK),
        ("groupe_principal_revoque", liste("controleur_a", groupes=["principal"]), None, refus("champ_invalide")),
        ("mandat_zero", liste(mandat=0), None, refus("champ_invalide")),
        ("mandat_plus_grand_que_la_date", liste(mandat=2**62), None, refus("version_excessive")),
        ("signee_par_un_agent", liste("serveur_a"), None, refus("revocations_non_signees")),
        ("au_nom_d_une_autre_organisation", liste("admin_b", A), None, refus("certificat_non_reconnu")),
        ("d_un_secours_numerote", liste("admin_a_3"), False, OK),
        ("d_un_secours_numero_quatre", liste("admin_a_4"), None, refus("revocations_non_signees")),
        ("d_un_controleur_en_son_nom", liste("controleur_a", pour_zone=None), None, refus("revocations_non_signees")),
        ("d_un_controleur_pour_une_autre_zone", liste("controleur_a", pour_zone="zone-ab"), None,
         refus("revocations_non_signees")),
        ("d_un_controleur_pour_une_zone_inconnue", liste("controleur_a", pour_zone="zone-x"), None,
         refus("revocations_non_signees")),
        ("du_secours_pour_une_zone", liste(pour_zone="zone-a"), None, refus("revocations_non_signees")),
        ("d_un_souscontroleur_pour_la_zone", liste("souscontroleur_g", revoques=(), pour_zone="zone-a"), None,
         refus("revocations_non_signees")),
        ("documents_gardes_par_le_secours", liste(gardes=["ab" * 32]), False, OK),
        ("documents_gardes_par_un_controleur", liste("controleur_a", gardes=["ab" * 32]), False, OK),
        ("documents_gardes_par_un_souscontroleur", liste("souscontroleur_g", revoques=(), gardes=["ab" * 32]), None,
         refus("revocations_non_signees")),
        ("modifiee", valide.replace(vole, "0" * 64), None, refus("signature_invalide")),
        ("empreinte_en_majuscules", liste(revoques=("A" * 64,)), None, refus("champ_invalide")),
        ("du_futur", liste(emis=121), None, refus("dates_incoherentes"))]]


def attributions(at: Atelier) -> tuple[list[dict], list[dict]]:
    def doc(*qui, telephones=("mobile-g",), agents=("ia-g",), zone="zone-a", chef=G, **plus) -> str:
        texte = l.ecrire_json({"v": 1, "zone": zone, "souscontroleur": chef, "mandats": mandats(zone), "version": 1,
                               "emis": quand(-3600), "telephones": list(telephones), "agents": list(agents), **plus})
        return l.ecrire_json({"corps": texte, "signatures": [
            {"role": "autorite", "organisation": at.id[q][0], "cert_pem": at.s(q).cert_pem,
             "sig": b64(at.s(q).signer(at_.octets_attribution(texte)))} for q in qui]})
    h, invalide = f"{A}/serveur-h", refus("champ_invalide")
    documents = [
        ("groupe_g", doc("controleur_a"), OK),
        ("groupe_g_par_le_secours", doc("admin_a"), OK),
        ("groupe_g_vide", doc("controleur_a", telephones=(), agents=()), OK),
        ("groupe_g_types_inverses", doc("controleur_a", telephones=["ia-g"], agents=["mobile-g"]), OK),
        ("groupe_h", doc("controleur_a", chef=h, telephones=["mobile-h"], agents=["ia-h"]), OK),
        ("groupe_h_qui_reprend_un_identifiant_de_g", doc("controleur_a", chef=h, telephones=["mobile-g"], agents=()), OK),
        ("groupe_h_qui_reprend_un_identifiant_sous_un_autre_type",
         doc("controleur_a", chef=h, telephones=(), agents=["mobile-g"]), OK),
        ("groupe_h_qui_contient_le_souscontroleur_g", doc("controleur_a", chef=h, telephones=(), agents=["serveur-g"]), OK),
        ("zone_a_deux", doc("controleur_ab_de_a", "controleur_ab_de_b", zone="zone-ab"), OK),
        ("zone_a_deux_meme_nom_chez_b", doc("controleur_ab_de_a", "controleur_ab_de_b", zone="zone-ab",
                                             chef=f"{B}/serveur-g", telephones=(), agents=()), OK),
        ("zone_a_deux_signee_par_une_seule", doc("controleur_ab_de_a", zone="zone-ab"), refus("droits_non_signes")),
        ("signee_par_le_souscontroleur", doc("souscontroleur_g"), refus("droits_non_signes")),
        ("signee_par_le_controleur_d_une_autre_zone", doc("controleur_ab_de_a"), refus("droits_non_signes")),
        ("souscontroleur_d_une_organisation_hors_de_la_zone", doc("controleur_a", chef=f"{B}/serveur-g"),
         refus("organisation_hors_zone")),
        ("modifiee", doc("controleur_a").replace("mobile-g", "mobile-x"), refus("signature_invalide")),
        ("identifiant_deux_fois", doc("controleur_a", telephones=["mobile-g", "mobile-g"]), refus("identifiant_en_double")),
        ("identifiant_telephone_et_agent", doc("controleur_a", agents=["mobile-g"]), refus("identifiant_en_double")),
        ("identifiant_principal", doc("controleur_a", agents=["principal"]), invalide),
        ("identifiant_en_ordres", doc("controleur_a", telephones=["mobile-g-ordres"]), invalide),
        ("identifiant_avec_son_type", doc("controleur_a", telephones=["Mobile G"]), invalide),
        ("souscontroleur_principal", doc("controleur_a", chef=f"{A}/principal"), invalide),
        ("souscontroleur_sans_organisation", doc("controleur_a", chef="serveur-g"), invalide),
        ("trop_d_identifiants", doc("controleur_a", telephones=[f"t{n}" for n in range(5001)],
                                    agents=[f"a{n}" for n in range(5000)]), invalide),
        ("champ_inconnu", doc("controleur_a", quota=3), invalide),
        ("du_futur", doc("controleur_a", emis=quand(121)), refus("dates_incoherentes")),
        ("version_plus_grande_que_la_date", doc("controleur_a", version=2**62), refus("version_excessive"))]
    g_tel, g_ag = {"qui": "telephone_g", "de": "agent@mobile-g/app"}, {"qui": "agent_g", "de": "claude@ia-g/x"}
    vers = {"zone_destination": "zone-a", "vers": "agent@mobile-g"}
    non, double = "identifiant_non_attribue", "identifiant_en_double"
    # nom, attributions, message, groupe inscrit du téléphone destinataire, groupe trouvé ou code du refus
    cas = [
        ("telephone_attribue", ["groupe_g"], g_tel, None, None), ("agent_attribue", ["groupe_g"], g_ag, None, None),
        ("groupe_principal_sans_attribution", [], {}, None, None),
        ("attribution_absente", [], g_tel, None, (non,)), ("identifiant_retire", ["groupe_g_vide"], g_ag, None, (non,)),
        ("identifiant_d_un_autre_type", ["groupe_g_types_inverses"], g_tel, None, (non,)),
        ("identifiant_d_un_autre_groupe", ["groupe_h_qui_reprend_un_identifiant_de_g"], g_tel, None, (non,)),
        ("certificat_principal_pour_un_identifiant_attribue", ["groupe_g"], {**g_ag, "qui": "agent_g_emis_principal"},
         None, (non,)),
        ("doublon_entre_deux_attributions", ["groupe_g", "groupe_h_qui_reprend_un_identifiant_de_g"], {}, None, (double,)),
        ("doublon_entre_deux_types", ["groupe_g", "groupe_h_qui_reprend_un_identifiant_sous_un_autre_type"], {}, None,
         (double,)),
        ("doublon_avec_un_souscontroleur", ["groupe_g_vide", "groupe_h_qui_contient_le_souscontroleur_g"], {}, None,
         (double,)),
        ("deux_souscontroleurs_de_meme_nom", ["zone_a_deux", "zone_a_deux_meme_nom_chez_b"], {}, None, (double,)),
        ("deux_attributions", ["groupe_g", "groupe_h"], g_tel, None, None),
        ("meme_identifiant_dans_une_autre_zone", ["groupe_g", "zone_a_deux"], g_tel, None, None),
        ("destinataire_telephone_attribue", ["groupe_g"], vers, G, G),
        ("destinataire_telephone_retire", ["groupe_g_vide"], vers, G, (non,)),
        ("destinataire_telephone_principal", ["groupe_h"], {**vers, "vers": "agent@mobile-a"}, f"{A}/principal",
         f"{A}/principal"),
        ("destinataire_telephone_principal_mais_attribue", ["groupe_g"], vers, f"{A}/principal", (non,)),
        ("destinataire_agent_attribue", ["groupe_g"], {**vers, "vers": "claude@ia-g"}, None, G),
        ("destinataire_agent_sans_attribution", ["groupe_g"], {**vers, "vers": "claude@serveur-x"}, None, None)]
    appartenances = []
    for nom, docs, remplace, telephone, resultat in cas:
        remplace = dict(remplace)
        qui = remplace.pop("qui", "serveur_a")
        appartenances.append({
            "nom": nom, "attributions": docs, "groupe_inscrit": telephone,
            "enveloppe": enveloppe_brute(at.s(qui), l.ecrire_json(corps(**remplace))),
            "attendu": refus(resultat[0]) if isinstance(resultat, tuple) else {**OK, "groupe_destinataire": resultat}})
    return [{"nom": n, "document": x, "attendu": a} for n, x, a in documents], appartenances


def _cle_materielle() -> ec.EllipticCurvePrivateKey:
    """YubiKey d'un administrateur : une clé nue, sans certificat."""
    return ec.derive_private_key(int.from_bytes(b"cle materielle d'essai"), ec.SECP256R1())


def autorisation(machine="mobile-g", brule=1, valable=2, organisation=A, zone="zone-a", **plus) -> str:
    return l.ecrire_json({"v": 1, "organisation": organisation, "zone": zone, "machine": machine, "brule": brule,
                          "valable": valable, **plus})


def prouver(at: Atelier, texte: str, par="telephone_a_ordres", octets=idf.octets_autorisation) -> dict:
    """``par`` : seconde clé d'un téléphone, « yubikey », ou ``None`` pour une décision du secours, sans signature."""
    if par is None:
        return preuve(texte)
    if par == "yubikey":
        cle = _cle_materielle()
        return preuve(texte, cle.public_key(), cle.sign(octets(texte), ec.ECDSA(hashes.SHA256())))
    s = at.s(par)
    return preuve(texte, lire_certificat(s.cert_pem).public_key(), s.signer(octets(texte)))


def accord(regle_, sens="sortie", organisation=A, zone="zone-a", avec="zone-b", **plus) -> str:
    return l.ecrire_json({"v": 1, "organisation": organisation, "zone": zone, "avec": avec, "emis": quand(-7200),
                          "sens": sens, "regle": regle_, **plus})


REGLE_DECIDEE = regle(sujets=["decision/*"])


def ouvertures(at: Atelier) -> list[dict]:
    """``attendu`` : pour chaque règle, dans l'ordre, si elle compte aujourd'hui."""
    ordre = regle(types=["souscontroleur"], ordres=True, signataires_ordres=[f"{A}/souscontroleur-serveur-g"])
    simple, autre = regle(), regle(destinataires=["*"])

    def p(regle_, *args, par="telephone_a_ordres", **kw):
        return prouver(at, accord(regle_, *args, **kw), par, d.octets_ouverture)

    def interne(regle_, **kw):
        return p(regle_, avec="zone-a", **kw)

    def ab(regle_, organisation, par):
        return p(regle_, organisation=organisation, zone="zone-ab", avec="zone-ab", par=par)
    bonne, mal = p(simple), refus("champ_invalide")
    oui, non = ([True], []), ([False], [])
    zone_ab = {"zone": "zone-ab", "avec": "zone-ab", "reglages": ["zone_a_deux", "zone_a_deux_b"]}
    cas = [
        ("autre_zone_sans_preuve", [simple], [], [], {}, non), ("autre_zone", [simple], [], [bonne], {}, oui),
        ("en_entree_sans_preuve", [], [simple], [bonne], {}, ([], [False])),
        ("en_entree", [], [simple], [p(simple, "entree")], {}, ([], [True])),
        ("les_deux_sens", [simple], [simple], [bonne, p(simple, "entree")], {}, ([True], [True])),
        ("une_regle_sur_deux", [simple, autre], [], [bonne], {}, ([True, False], [])),
        ("regle_elargie_apres_l_accord", [autre], [], [bonne], {}, non),
        ("accord_d_une_regle_absente", [], [], [bonne], {}, ([], [])),
        ("listes_absentes_valent_vides", [{"donnees": True, "ordres": False}], [], [p(regle(
            types=[], auteurs=[], groupes=[], sujets=[], destinataires=[]))], {}, oui),
        ("cle_materielle", [simple], [], [p(simple, par="yubikey")], {}, oui),
        ("cle_materielle_non_acceptee", [simple], [], [p(simple, par="yubikey")], {"reglages": ["telephones_seulement"]}, non),
        ("par_un_inconnu", [simple], [], [p(simple, par="telephone_g_ordres")], {}, non),
        ("par_la_cle_de_transport", [simple], [], [p(simple, par="telephone_a")], {}, non),
        ("responsable_de_groupe", [simple], [], [p(simple, par="yubikey")], {"reglages": ["responsable_du_groupe_g"]}, non),
        ("nomme_a_deux", [simple], [], [p(simple, par="yubikey")], {"reglages": ["nomination_a_deux"], "nominations": ["cle_c"]}, oui),
        ("responsable_nomme_a_deux", [simple], [], [p(simple, par="yubikey")],
         {"reglages": ["nomination_a_deux"], "nominations": ["cle_c_pour_le_groupe_g"]}, non),
        ("sans_signature_ni_decision", [simple], [], [p(simple, par=None)], {}, non),
        ("decision_du_secours", [REGLE_DECIDEE], [], [p(REGLE_DECIDEE, par=None)], {"reglages": ["decision_d_ouverture"]}, oui),
        ("administrateur_bloque", [simple], [], [bonne], {"identifiants": ["mobile_g_remplace_administrateur_bloque"]}, non),
        ("administrateur_suspendu", [simple], [], [bonne], {"identifiants": ["mobile_g_remplace_administrateur_suspendu"]}, non),
        ("sans_reglages", [simple], [], [bonne], {"reglages": []}, non),
        ("reglages_d_une_autre_zone", [simple], [], [bonne], {"reglages": ["zone_a_deux"]}, non),
        ("interne_message", [simple], [], [], {"avec": "zone-a"}, oui),
        ("interne_message_sans_reglages", [simple], [], [], {"avec": "zone-a", "reglages": []}, oui),
        ("interne_ordre_sans_preuve", [ordre], [], [], {"avec": "zone-a"}, non),
        ("interne_ordre", [ordre], [], [interne(ordre)], {"avec": "zone-a"}, oui),
        ("toujours_sans_preuve", [simple], [], [], {"avec": "zone-a", "reglages": ["ouverture_toujours"]}, non),
        ("toujours", [simple], [], [interne(simple)], {"avec": "zone-a", "reglages": ["ouverture_toujours"]}, oui),
        ("jamais", [simple], [], [], {"reglages": ["ouverture_jamais"]}, oui),
        ("zone_critique_a_deux_sans_preuve", [simple], [], [], zone_ab, non),
        ("zone_critique_a_deux_un_seul_accord", [simple], [], [ab(simple, A, "telephone_a_ordres")], zone_ab, non),
        ("zone_critique_a_deux_accord_au_nom_de_l_autre", [simple], [], [
            ab(simple, A, "telephone_a_ordres"), ab(simple, B, "telephone_a_ordres")], zone_ab, non),
        ("zone_critique_a_deux", [simple], [], [ab(simple, A, "telephone_a_ordres"), ab(simple, B, "telephone_b_ordres")], zone_ab, oui),
        ("accord_pour_une_autre_zone_partenaire", [simple], [], [p(simple, avec="zone-ab")], {}, mal),
        ("accord_d_une_autre_zone", [simple], [], [p(simple, zone="zone-ab")], {}, mal),
        ("accord_d_une_organisation_etrangere", [simple], [], [p(simple, organisation=B)], {}, mal),
        ("sens_inconnu", [simple], [], [p(simple, "partout")], {}, mal),
        ("interne_en_entree", [simple], [], [p(simple, "entree", avec="zone-a")], {"avec": "zone-a"}, mal),
        ("deux_accords_de_dates_differentes", [simple], [], [p(simple, emis=quand(-9000), par="telephone_g_ordres"), bonne], {}, oui),
        ("accord_date_dans_la_tolerance", [simple], [], [p(simple, emis=quand(-3600 + 120))], {}, oui),
        ("accord_date_apres_le_document", [simple], [], [p(simple, emis=quand(-3600 + 121))], {}, refus("dates_incoherentes")),
        ("accord_sans_date", [simple], [], [prouver(at, l.ecrire_json({k: v for k, v in json.loads(accord(simple)).items() if k != "emis"}),
                                                    octets=d.octets_ouverture)], {}, mal),
        ("accord_date_mal_ecrite", [simple], [], [p(simple, emis="2026-12-22")], {}, mal),
        ("regle_mal_ecrite", [simple], [], [p({**simple, "note": "x"})], {}, mal),
        ("champ_en_trop", [simple], [], [p(simple, message="ouvrir la maison")], {}, mal),
        ("autre_version", [simple], [], [p(simple, v=2)], {}, refus("version_inconnue")),
        ("texte_change", [autre], [], [{**bonne, "texte": accord(autre)}], {}, refus("signature_invalide")),
        ("signee_comme_un_remplacement", [simple], [], [prouver(at, accord(simple))], {}, refus("signature_invalide")),
        ("cle_sans_signature", [simple], [], [{**bonne, "sig": None}], {}, mal),
    ]
    sorties = []
    for nom, sortie, entree, accords, plus, attendu in cas:
        zone = plus.get("zone", "zone-a")
        texte = corps_droits(zone, plus.get("avec", "zone-b"), sortie=sortie, entree=entree, ouvertures=accords)
        qui = [(A, "controleur_a")] if zone == "zone-a" else [(A, "controleur_ab_de_a"), (B, "controleur_ab_de_b")]
        sorties.append({
            "nom": nom, "document": d.signer_document(texte, d.octets_droits(texte), [(o, at.s(q)) for o, q in qui]),
            "reglages": plus.get("reglages", ["complets"]), "identifiants": plus.get("identifiants", []),
            "nominations": plus.get("nominations", []),
            "attendu": attendu if isinstance(attendu, dict) else {**OK, "sortie": attendu[0], "entree": attendu[1]}})
    return sorties


def preuves(at: Atelier) -> list[tuple]:
    mal, cle, sig = refus("champ_invalide"), refus("cle_refusee"), refus("signature_invalide")
    bonne, de_yubikey = prouver(at, autorisation()), prouver(at, autorisation(), "yubikey")
    p384 = ec.generate_private_key(ec.SECP384R1())
    return [
        ("remplacement", bonne, OK), ("remplacement_par_cle_materielle", de_yubikey, OK),
        ("vol_leve", prouver(at, autorisation(valable=1)), OK), ("decision_du_secours", prouver(at, autorisation(), None), OK),
        ("deuxieme_remplacement", prouver(at, autorisation(brule=2, valable=3)), OK),
        ("dernier_remplacement", prouver(at, autorisation(brule=9998, valable=9999)), OK),
        ("au_dela_du_dernier", prouver(at, autorisation(brule=9999, valable=10000)), mal),
        ("dernier_leve", prouver(at, autorisation(brule=9999, valable=1)), OK),
        ("numero_mort", prouver(at, autorisation(brule=2, valable=2)), mal),
        ("numero_saute", prouver(at, autorisation(brule=1, valable=3)), mal),
        ("rien_de_bloque", prouver(at, autorisation(brule=0, valable=1)), mal),
        ("numero_booleen", prouver(at, autorisation(brule=True)), mal),
        ("machine_avec_numero", prouver(at, autorisation("mobile-g.r2")), mal),
        ("champ_en_trop", prouver(at, autorisation(message="autoriser la maison")), mal),
        ("champ_absent", prouver(at, l.ecrire_json({"v": 1, "organisation": A, "zone": "zone-a", "machine": "mobile-g", "brule": 1})),
         mal),
        ("autre_version", prouver(at, autorisation(v=2)), refus("version_inconnue")), ("texte_trop_long", prouver(at, autorisation("a" * 1100)), mal),
        ("cle_en_double", prouver(at, autorisation()[:-1] + ',"valable":2}'), refus("cle_en_double")),
        ("texte_change", {**bonne, "texte": autorisation(valable=1)}, sig), ("cle_d_un_autre", {**bonne, "cle": de_yubikey["cle"]}, sig),
        ("signature_sans_prefixe", {**bonne, "sig": b64(at.s("telephone_a_ordres").signer(autorisation().encode()))}, sig),
        ("cle_sans_signature", {**bonne, "sig": None}, mal), ("signature_sans_cle", {**bonne, "cle": None}, mal),
        ("cle_p384", {**preuve(autorisation(), p384.public_key()), "sig": bonne["sig"]}, cle),
        ("cle_illisible", {**bonne, "cle": b64(b"x" * 91)}, cle),
    ]


def administrateur(at: Atelier, qui: str, genre="telephone", groupe=None) -> dict:
    cle = _cle_materielle().public_key() if qui == "yubikey" else lire_certificat(at.s(qui).cert_pem).public_key()
    return {"genre": genre, "cle": empreinte_cle(cle), "groupe": groupe}


def documents_nominations(at: Atelier) -> list[tuple]:
    """Seule la forme est jugée ici ; l'effet l'est dans « numeros » et « ouvertures »."""
    def n(nom="cle-c", qui="yubikey", genre="cle_materielle", par="telephone_a_ordres", groupe=None, zone="zone-a", organisation=A,
          octets=nm.octets_nomination, **plus):
        return prouver(at, l.ecrire_json({"v": 1, "organisation": organisation, "zone": zone, "nom": nom,
                                          **administrateur(at, qui, genre, groupe), "emis": quand(-7200), **plus}), par, octets)

    def doc(*nominations, qui="controleur_a", organisation=A, zone="zone-a", version=1, mandat=1, **plus) -> str:
        texte = l.ecrire_json({"v": 1, "organisation": organisation, "zone": zone, "mandat": mandat, "version": version,
                               "emis": quand(-3600), "nominations": list(nominations), **plus})
        return l.ecrire_json({"corps": texte, "cert_pem": at.s(qui).cert_pem,
                              "sig": b64(at.s(qui).signer(nm.octets_nominations(texte)))})
    mal, non = refus("champ_invalide"), refus("nominations_non_signees")
    tablette = {"nom": "mobile-z", "qui": "telephone_g_ordres", "genre": "telephone"}
    bonne = n()
    return [
        ("vide", doc(), OK), ("cle_c", doc(bonne), OK), ("cle_c_par_le_secours", doc(bonne, qui="admin_a", version=2), OK),
        ("cle_c_par_un_inconnu", doc(n(par="telephone_g_ordres")), OK), ("cle_c_par_elle_meme", doc(n(par="yubikey")), OK),
        ("cle_c_sans_accord", doc(n(par=None)), OK), ("cle_c_pour_le_groupe_g", doc(n(groupe="serveur-g")), OK),
        ("cle_c_nommee_par_un_nomme", doc(n(**tablette), n(par="telephone_g_ordres")), OK),
        ("cle_c_par_le_responsable", doc(n(par="telephone_g_ordres")), OK),
        ("retour_de_l_administrateur", doc(n("mobile-a.r2")), OK),
        ("administrateur_sous_un_autre_nom", doc(n("mobile-z", "telephone_a_ordres", "telephone", par="yubikey")), OK),
        ("phrase", doc(n(genre="phrase")), OK),
        ("signees_par_un_souscontroleur", doc(bonne, qui="souscontroleur_g"), non),
        ("signees_par_un_administrateur", doc(bonne, qui="telephone_a_ordres"), non),
        ("controleur_d_une_autre_zone", doc(bonne, qui="controleur_ab_de_a"), non),
        ("signees_par_une_autre_organisation", doc(bonne, qui="controleur_b"), refus("certificat_non_reconnu")),
        ("organisation_hors_zone", doc(qui="controleur_b", organisation=B), refus("organisation_hors_zone")),
        ("un_nom_deux_fois", doc(bonne, n(qui="telephone_g_ordres", genre="telephone")), mal),
        ("une_cle_sous_deux_noms", doc(bonne, n("cle-d")), mal), ("autre_zone", doc(n(zone="zone-ab")), mal),
        ("autre_organisation", doc(n(organisation=B)), mal), ("groupe_principal", doc(n(groupe="principal")), mal),
        ("machine_du_controleur", doc(n("serveur-a.r2")), mal), ("genre_inconnu", doc(n(genre="carte")), mal),
        ("champ_en_trop", doc(n(message="nommer un ami")), mal), ("champ_en_trop_dans_le_document", doc(note="x"), mal),
        ("datee_apres_le_document", doc(n(emis=quand(-3600 + 121))), refus("dates_incoherentes")),
        ("datee_dans_la_tolerance", doc(n(emis=quand(-3600 + 120))), OK),
        ("signee_comme_une_preuve", doc(n(octets=idf.octets_autorisation)), refus("signature_invalide")),
        ("version_plus_grande_que_la_date", doc(version=2**62), refus("version_excessive")),
        ("modifiees", doc(bonne).replace('version\\":1', 'version\\":2'), refus("signature_invalide")),
    ]


def documents_cles_ordres(at: Atelier) -> list[tuple]:
    def cle(qui, depuis=-7200):
        return {"cle": administrateur(at, qui)["cle"], "depuis": quand(depuis)}

    def accords(machine_, x, par=("yubikey", "telephone_a_ordres"), octets=co.octets_accord_cle, emis=-5400, **change):
        """Signés par des administrateurs des réglages « complets », sauf ``change``."""
        lieu = {"organisation": A, "zone": "zone-a", "groupe": None, "machine": machine_, "cle": x["cle"], **change}
        return [prouver(at, l.ecrire_json({"v": 1, **lieu, "emis": quand(emis)}), qui, octets) for qui in par]

    def doc(cles, qui="controleur_a", organisation=A, zone="zone-a", groupe=None, version=1, mandat=1, octets=co.octets_cles_ordres,
            accordees=True, **plus) -> str:
        if accordees and isinstance(cles, dict):
            cles = {m: {**x, "accords": accords(m, x, organisation=organisation, zone=zone, groupe=groupe)} if isinstance(x, dict) and "accords" not in x else x for m, x in cles.items()}
        texte = l.ecrire_json({"v": 1, "organisation": organisation, "zone": zone, "groupe": groupe, "mandat": mandat, "version": version,
                               "emis": quand(-3600), "cles": cles, **plus})
        return l.ecrire_json({"corps": texte, "cert_pem": at.s(qui).cert_pem, "sig": b64(at.s(qui).signer(octets(texte)))})
    a, g = {"mobile-a": cle("telephone_a_ordres")}, {"mobile-g": cle("telephone_g_ordres")}
    mal, non = refus("champ_invalide"), refus("cles_ordres_non_signees")
    x = a["mobile-a"]
    preuve_nue = {**accords("mobile-a", x)[0], "cle": None, "sig": None}

    def avec(signes) -> str:
        return doc({"mobile-a": {**x, "accords": signes}})
    return [
        ("zone_a", doc(a), OK), ("groupe_g", doc({**g, "mobile-g.r2": cle("telephone_g_r2_ordres")}, "souscontroleur_g", groupe="serveur-g"), OK),
        ("zone_ab", doc(a, "controleur_ab_de_a", zone="zone-ab"), OK), ("vide", doc({}), OK),
        ("zone_a_par_le_secours", doc({**a, **g}, "admin_a", version=2), OK),
        ("groupe_g_autre_cle_par_le_controleur", doc({**a, "mobile-g": cle("telephone_a")}, version=2), OK),
        ("groupe_g_retire_par_le_controleur", doc(a, version=3), OK),
        ("ancienne_cle", doc({"mobile-a": cle("telephone_a")}), OK),
        ("nom_d_un_remplacant", doc({"mobile-g.r2": cle("telephone_g_ordres")}), OK),
        ("groupe_g_signe_par_le_controleur", doc(g, groupe="serveur-g"), non),
        ("zone_signee_par_un_souscontroleur", doc(g, "souscontroleur_g"), non),
        ("groupe_h_signe_par_le_souscontroleur_g", doc(g, "souscontroleur_g", groupe="serveur-h"), non),
        ("signees_par_le_telephone", doc(a, "telephone_a_ordres"), non), ("controleur_d_une_autre_zone", doc(a, "controleur_ab_de_a"), non),
        ("signees_par_une_autre_organisation", doc(a, "controleur_b"), refus("certificat_non_reconnu")),
        ("organisation_hors_zone", doc({}, "controleur_b", organisation=B), refus("organisation_hors_zone")),
        ("une_cle_sous_deux_noms", doc({**a, "mobile-z": cle("telephone_a_ordres")}), mal),
        ("groupe_principal", doc(a, groupe="principal"), mal), ("nom_mal_ecrit", doc({"mobile-a.r02": cle("telephone_a_ordres")}), mal),
        ("cles_en_liste", doc([]), mal),
        ("cle_sans_date", doc({"mobile-a": cle("telephone_a_ordres")["cle"]}), mal), ("champ_en_trop", doc(a, note="x"), mal),
        ("cle_datee_apres_le_document", doc({"mobile-a": cle("telephone_a_ordres", -3600 + 121)}), refus("dates_incoherentes")),
        ("version_plus_grande_que_la_date", doc(a, version=2**62), refus("version_excessive")),
        ("signees_comme_des_identifiants", doc(a, octets=idf.octets_identifiants), refus("signature_invalide")),
        ("modifiees", doc(a).replace('version\\":1', 'version\\":2'), refus("signature_invalide")),
        # Admis, mais sans effet sur les ordres : voir ``cles_accordees``.
        ("en_attente", avec([]), OK), ("accord_du_controleur", avec(accords("mobile-a", x, ("controleur_a",))), OK),
        ("accord_d_un_inconnu", avec(accords("mobile-a", x, ("telephone_b_ordres",))), OK), ("accord_d_un_seul", avec(accords("mobile-a", x, ("yubikey",))), OK),
        ("accord_du_secours", avec([preuve_nue]), OK),
        # Refusés en entier.
        ("ancienne_forme", doc(a, accordees=False), mal), ("cinq_accords", avec(accords("mobile-a", x) * 3), mal),
        *((f"accord_pour_{nom}", avec(accords("mobile-a", x, **change)), mal) for nom, change in {
            "une_autre_machine": {"machine": "mobile-b"}, "une_autre_cle": {"cle": g["mobile-g"]["cle"]}, "une_autre_zone": {"zone": "zone-ab"},
            "une_autre_organisation": {"organisation": B}, "un_autre_groupe": {"groupe": "serveur-g"}}.items()),
        ("accord_date_apres_le_document", avec(accords("mobile-a", x, emis=-3600 + 121)), refus("dates_incoherentes")),
        ("accord_signe_comme_un_droit", avec(accords("mobile-a", x, octets=d.octets_ouverture)), refus("signature_invalide")),
        ("accord_au_texte_change", avec([{**accords("mobile-a", x)[0], "texte": accords("mobile-a", x, emis=-5000)[0]["texte"]}]), refus("signature_invalide")),
    ]


def cles_accordees(at: Atelier) -> list[dict]:
    """La clé d'ordres de mobile-a compte-t-elle, avec ces réglages et ces blocages en vigueur ?"""
    cle, tous = administrateur(at, "telephone_a_ordres")["cle"], ["complets"]
    cas = [("deux_accords", "zone_a", tous, [], True), ("un_accord", "accord_d_un_seul", tous, [], True), ("sans_accord", "en_attente", tous, [], False),
           ("sans_reglages", "zone_a", [], [], False), ("accord_du_controleur", "accord_du_controleur", tous, [], False),
           ("controleur_nomme_administrateur", "accord_du_controleur", ["controleur_nomme_administrateur"], [], False),
           ("accord_d_un_inconnu", "accord_d_un_inconnu", tous, [], False), ("administrateur_au_genre_refuse", "accord_d_un_seul", ["telephones_seulement"], [], False),
           ("administrateur_plus_nomme", "accord_d_un_seul", ["decision_de_levee"], [], False), ("administrateur_bloque", "accord_d_un_seul", tous, ["bureau_bloque"], False),
           ("texte_sans_signature", "accord_du_secours", tous, [], False), ("decision_du_secours", "accord_du_secours", ["decision_de_cle_d_ordres"], [], True)]
    return [{"nom": n, "document": x, "reglages": r, "identifiants": i, "machine": "mobile-a", "groupe": f"{A}/principal", "cle": cle, "compte": oui} for n, x, r, i, oui in cas]


def documents_reglages(at: Atelier) -> list[tuple]:
    def empreinte_de(qui):
        return administrateur(at, qui)["cle"]

    def admin(qui, genre="telephone"):
        return administrateur(at, qui, genre)
    mobile, yubikey = {"mobile-a": admin("telephone_a_ordres")}, {"cle-bureau": admin("yubikey", "cle_materielle")}

    def doc(*qui, administrateurs=None, decisions=(), zone="zone-a", version=1, organisation=A, signe_pour=None, accords=(),
            octets=rg.octets_accord, **plus) -> str:
        texte = l.ecrire_json({
            "v": 1, "organisation": organisation, "zone": zone, "version": version, "emis": quand(-3600), "levee": True,
            "ouverture": "sensible", "nomination": "secours", "seuil": 1,
            "successeur": "principal_et_administrateur", "vol": 1,
            "secours_partage": "deux_juges", "genres": ["telephone", "cle_materielle"],
            "administrateurs": {**mobile, **yubikey} if administrateurs is None else administrateurs,
            "decisions": list(decisions), **plus})
        signe = d.signer_document(texte, rg.octets_reglages(texte), [
            (signe_pour or organisation, at.s(q)) for q in qui or ("admin_a",)])
        return l.ecrire_json({**json.loads(signe), "accords": [
            {c: v for c, v in prouver(at, texte, par, octets).items() if c != "texte"} for par in accords]})
    mal, non, a_deux = refus("champ_invalide"), refus("reglages_non_signes"), {"nomination": "principal_et_administrateur"}
    decide = [hashlib.sha256(autorisation(valable=v).encode()).hexdigest() for v in (1, 2)]
    return [
        ("complets", doc(), OK), ("sans_levee", doc(levee=False, version=2), OK), ("telephones_seulement", doc(genres=["telephone"]), OK),
        ("cles_seulement", doc(genres=["cle_materielle"]), OK), ("decision_de_levee", doc(administrateurs={}, decisions=decide[:1]), OK),
        ("decision_de_remplacement", doc(administrateurs={}, decisions=decide[1:]), OK), ("sans_telephone", doc(administrateurs=yubikey), OK),
        ("administrateur_remplace", doc(administrateurs={"mobile-a.r2": mobile["mobile-a"]}), OK),
        ("b", doc("admin_b", organisation=B, zone="zone-b", administrateurs={}, decisions=[hashlib.sha256(
            autorisation("serveur-b", organisation=B, zone="zone-b").encode()).hexdigest()]), OK),
        ("decision_de_cle_d_ordres", doc(administrateurs={}, decisions=[hashlib.sha256(l.ecrire_json({
            "v": 1, "organisation": A, "zone": "zone-a", "groupe": None, "machine": "mobile-a", "cle": empreinte_de("telephone_a_ordres"), "emis": quand(-5400)}).encode()).hexdigest()]), OK),
        ("controleur_nomme_administrateur", doc(administrateurs={"cle-maitre": admin("controleur_a", "cle_materielle")}), OK),
        ("deux_secours", doc("admin_a", "admin_a_2"), OK), ("zone_a_deux", doc(zone="zone-ab"), OK),
        ("phrase_acceptee", doc(genres=["phrase"], administrateurs={"phrase-bureau": admin("yubikey", "phrase")}), OK),
        ("phrase_non_acceptee", doc(administrateurs={"phrase-bureau": admin("yubikey", "phrase")}), OK),
        ("nomination_a_deux", doc(administrateurs=mobile, **a_deux), OK), ("nomination_a_deux_et_yubikey", doc(**a_deux), OK),
        ("nomination_par_le_secours", doc(administrateurs=mobile), OK),
        ("nomination_a_deux_telephones_seulement", doc(administrateurs=mobile, genres=["telephone"], **a_deux), OK),
        ("nomination_a_deux_et_responsable", doc(administrateurs={
            **mobile, "mobile-z": administrateur(at, "telephone_g_ordres", groupe="serveur-g")}, **a_deux), OK),
        ("ouverture_toujours", doc(ouverture="toujours"), OK), ("ouverture_jamais", doc(ouverture="jamais"), OK),
        ("ouverture_jamais_b", doc("admin_b", organisation=B, zone="zone-b", administrateurs={}, ouverture="jamais"), OK),
        ("zone_a_deux_b", doc("admin_b", organisation=B, zone="zone-ab", administrateurs={"mobile-b": admin("telephone_b_ordres")}), OK),
        ("decision_d_ouverture", doc(administrateurs={}, decisions=[hashlib.sha256(accord(REGLE_DECIDEE).encode()).hexdigest()]), OK),
        *((nom, doc(administrateurs={"cle-chef": administrateur(at, "yubikey", "cle_materielle", groupe)}), attendu) for nom, groupe, attendu in (
            ("responsable_du_groupe_g", "serveur-g", OK), ("responsable_du_groupe_h", "serveur-h", OK),
            ("responsable_du_groupe_principal", "principal", mal), ("responsable_d_un_groupe_numerote", "serveur-g.r2", mal))),
        ("seuil_deux_par_deux_secours", doc("admin_a", "admin_a_2", seuil=2), OK),
        ("seuil_deux_par_un_secours_et_un_administrateur", doc(seuil=2, accords=["telephone_a_ordres"]), OK),
        ("seuil_deux_par_un_secours_et_une_cle", doc(seuil=2, accords=["yubikey"]), OK), ("seuil_deux_par_un_secours", doc(seuil=2), OK),
        *((f"seuil_{nom}", doc(seuil=v), mal) for nom, v in (("zero", 0), ("trois", 3), ("vrai", True), ("en_texte", "2"))),
        ("accord_signe_comme_les_reglages", doc(accords=["yubikey"], octets=rg.octets_reglages), refus("signature_invalide")),
        ("accord_sans_signature", doc(accords=[None]), mal), ("accord_en_double", doc(accords=["yubikey", "yubikey"]), mal),
        ("accord_d_un_administrateur_sans_secours", l.ecrire_json({**json.loads(doc(accords=["yubikey"])), "signatures": []}), non),
        ("accords_absents", l.ecrire_json({c: v for c, v in json.loads(doc()).items() if c != "accords"}), mal),
        ("signes_par_le_controleur", doc("controleur_a"), non),
        ("secours_et_controleur", doc("admin_a", "controleur_a"), non), ("meme_secours_deux_fois", doc("admin_a", "admin_a"), non),
        ("signes_par_un_souscontroleur", doc("souscontroleur_g"), non),
        ("signes_par_un_administrateur", doc("telephone_a_ordres"), non),
        ("sans_signature", l.ecrire_json({**json.loads(doc()), "signatures": []}), non),
        ("au_nom_d_une_autre_organisation", doc("admin_b", signe_pour=B), non),
        ("secours_d_une_autre_organisation", doc("admin_b"), refus("certificat_non_reconnu")),
        ("organisation_hors_zone", doc("admin_b", organisation=B), refus("organisation_hors_zone")),
        ("aucun_genre", doc(genres=[]), mal), ("genre_inconnu", doc(genres=["carte"]), mal),
        ("administrateur_de_genre_inconnu", doc(administrateurs={"mobile-a": admin("telephone_a_ordres", "carte")}), mal),
        ("nomination_inconnue", doc(nomination="principal"), mal), ("ouverture_inconnue", doc(ouverture="parfois"), mal),
        ("une_cle_sous_deux_noms", doc(administrateurs={**mobile, "mobile-z": admin("telephone_a_ordres")}), mal),
        ("cle_sans_genre", doc(administrateurs={"mobile-a": empreinte_de("telephone_a_ordres")}), mal),
        ("machine_du_controleur", doc(administrateurs={"serveur-a.r2": mobile["mobile-a"]}), mal),
        ("numero_mal_ecrit", doc(administrateurs={"mobile-a.r02": mobile["mobile-a"]}), mal), ("champ_en_trop", doc(note="x"), mal),
        ("version_plus_grande_que_la_date", doc(version=2**62), refus("version_excessive")),
        ("modifies", doc(levee=False).replace('levee\\":false', 'levee\\":true'), refus("signature_invalide")),
    ]


def documents_identifiants(at: Atelier) -> list[tuple]:
    def doc(qui="controleur_a", organisation=A, zone="zone-a", groupe=None, brules=None, preuves=(), suspendus=(),
            version=1, mandat=1, **plus) -> str:
        texte = l.ecrire_json({
            "v": 1, "organisation": organisation, "zone": zone, "groupe": groupe, "mandat": mandat, "version": version,
            "emis": quand(-3600), "brules": brules or {}, "preuves": list(preuves), "suspendus": list(suspendus), **plus})
        return l.ecrire_json({"corps": texte, "cert_pem": at.s(qui).cert_pem,
                              "sig": b64(at.s(qui).signer(idf.octets_identifiants(texte)))})

    def p(machine="mobile-g", brule=1, valable=2, par="telephone_a_ordres", **plus):
        return prouver(at, autorisation(machine, brule, valable, **plus), par)
    mal, non = refus("champ_invalide"), refus("identifiants_non_signes")
    g, vole = {"groupe": "serveur-g"}, {"brules": {"mobile-g": 1}}
    valide = doc(**vole, preuves=[p()])
    fausse = {**p(), "texte": autorisation(valable=1)}
    return [
        ("vide", doc(), OK), ("mobile_g_bloque", doc(**vole), OK), ("mobile_g_remplace", valide, OK),
        ("mobile_g_remplace_par_yubikey", doc(**vole, preuves=[p(par="yubikey")]), OK),
        ("mobile_g_remplace_par_decision", doc(**vole, preuves=[p(par=None)]), OK),
        ("mobile_g_remplace_par_un_inconnu", doc(**vole, preuves=[p(par="telephone_g_ordres")]), OK),
        ("mobile_g_bloque_deux_fois", doc(brules={"mobile-g": 2}, preuves=[p()]), OK),
        ("mobile_g_remplace_deux_fois", doc(brules={"mobile-g": 2}, preuves=[p(), p(brule=2, valable=3)]), OK),
        ("mobile_g_leve", doc(**vole, preuves=[p(valable=1)]), OK),
        ("mobile_g_leve_par_decision", doc(**vole, preuves=[p(valable=1, par=None)]), OK),
        ("mobile_g_remplace_puis_leve", doc(brules={"mobile-g": 2}, preuves=[p(), p(brule=2, valable=1)]), OK),
        ("mobile_g_leve_et_remplace", doc(**vole, preuves=[p(valable=1), p()]), OK),
        ("mobile_g_remplace_administrateur_bloque", doc(brules={"mobile-g": 1, "mobile-a": 1}, preuves=[p()]), OK),
        ("mobile_g_remplace_administrateur_suspendu", doc(**vole, preuves=[p()], suspendus=["mobile-a"]), OK),
        ("preuve_sans_blocage", doc(preuves=[p()]), OK), ("preuve_d_une_autre_machine", doc(**vole, preuves=[p("mobile-h")]), OK),
        ("mobile_g_suspendu", doc(suspendus=["mobile-g"]), OK), ("signe_par_le_secours", doc("admin_a_2", version=2), OK),
        ("serveur_b_remplace", doc("controleur_b", B, "zone-b", brules={"serveur-b": 1},
                                   preuves=[p("serveur-b", organisation=B, zone="zone-b", par=None)]), OK),
        ("serveur_a_remplace", doc(brules={"serveur-a": 1}, preuves=[p("serveur-a")]), OK),
        ("serveur_g_remplace", doc(brules={"serveur-g": 1}, preuves=[p("serveur-g")]), OK),
        ("serveur_g_suspendu", doc(suspendus=["serveur-g"]), OK),
        ("ab_bloque_selon_a", doc("controleur_ab_de_a", A, "zone-ab", brules={"serveur-ab": 1, "partage": 1}), OK),
        ("ab_bloque_selon_b", doc("controleur_ab_de_b", B, "zone-ab", brules={"partage": 1}), OK),
        ("groupe_g_mobile_bloque", doc("souscontroleur_g", **g, **vole), OK),
        ("groupe_g_mobile_remplace", doc("souscontroleur_g", **g, **vole, preuves=[p()]), OK),
        ("groupe_g_mobile_remplace_par_le_groupe", doc("souscontroleur_g", **g, **vole, preuves=[p(par="telephone_g_ordres")]), OK),
        ("groupe_g_mobile_remplace_par_yubikey", doc("souscontroleur_g", **g, **vole, preuves=[p(par="yubikey")]), OK),
        ("groupe_g_bloque_son_responsable", doc("souscontroleur_g", **g, brules={"cle-chef": 1}), OK),
        ("groupe_h_bloque_un_responsable", doc("souscontroleur_h", groupe="serveur-h", brules={"cle-chef": 1}), OK),
        ("serveur_a_remplace_par_yubikey", doc(brules={"serveur-a": 1}, preuves=[p("serveur-a", par="yubikey")]), OK),
        ("mobile_g_leve_par_yubikey", doc(**vole, preuves=[p(valable=1, par="yubikey")]), OK),
        ("bureau_bloque", doc(brules={"cle-bureau": 1}), OK),
        ("mobile_g_remplace_par_yubikey_bloquee", doc(brules={"mobile-g": 1, "cle-c": 1}, preuves=[p(par="yubikey")]), OK),
        ("mobile_g_remplace_par_yubikey_administrateur_bloque",
         doc(brules={"mobile-g": 1, "mobile-a": 1}, preuves=[p(par="yubikey")]), OK),
        ("groupe_g_mobile_bloque_deux_fois", doc("souscontroleur_g", **g, brules={"mobile-g": 2}), OK),
        ("groupe_g_mobile_suspendu", doc("souscontroleur_g", **g, suspendus=["mobile-g"]), OK),
        ("groupe_g_bloque_l_administrateur", doc("souscontroleur_g", **g, brules={"mobile-a": 1}), OK),
        ("groupe_g_signe_par_le_remplacant", doc("souscontroleur_g_r2", **g, **vole), OK),
        ("groupe_h_vise_un_autre_groupe",
         doc("souscontroleur_h", groupe="serveur-h", brules={"mobile-g": 5, "serveur-a": 1}, suspendus=["serveur-b"]), OK),
        ("groupe_signe_par_un_autre_souscontroleur", doc("souscontroleur_h", **g), non),
        ("groupe_signe_par_le_controleur", doc(**g), non), ("zone_signee_par_un_souscontroleur", doc("souscontroleur_g"), non),
        ("controleur_d_une_autre_zone", doc("controleur_ab_de_a"), non), ("signe_par_un_agent", doc("serveur_a"), non),
        ("signe_par_un_administrateur", doc("telephone_a_ordres"), non),
        ("organisation_hors_zone", doc("controleur_b", B), refus("organisation_hors_zone")),
        ("signe_par_une_autre_organisation", doc("controleur_b"), refus("certificat_non_reconnu")),
        ("groupe_principal", doc("souscontroleur_g", groupe="principal"), mal),
        ("groupe_avec_numero", doc("souscontroleur_g_r2", groupe="serveur-g.r2"), mal),
        ("nom_avec_numero", doc(brules={"mobile-g.r2": 3}), mal), ("suspendu_avec_numero", doc(suspendus=["mobile-g.r2"]), mal),
        ("numero_zero", doc(brules={"mobile-g": 0}), mal), ("numero_booleen", doc(brules={"mobile-g": True}), mal),
        ("numero_dix_mille", doc(brules={"mobile-g": 10000}), mal), ("numero_maximal", doc(brules={"mobile-g": 9999}), OK),
        ("suspendu_en_double", doc(suspendus=["mobile-g", "mobile-g"]), OK), ("champ_en_trop", doc(note="x"), mal),
        ("brules_en_liste", doc(brules=["mobile-g"]), mal), ("controleur_suspendu", doc(suspendus=["serveur-a"]), mal),
        ("preuve_d_une_autre_zone", doc(**vole, preuves=[p(zone="zone-ab")]), mal),
        ("preuve_d_une_autre_organisation", doc(**vole, preuves=[p(organisation=B)]), mal),
        ("preuve_falsifiee", doc(**vole, preuves=[fausse]), refus("signature_invalide")),
        ("version_plus_grande_que_la_date", doc(version=2**62), refus("version_excessive")),
        ("modifie", valide.replace('mobile-g\\":1', 'mobile-g\\":2'), refus("signature_invalide")),
    ]


def numeros(at: Atelier) -> list[dict]:
    """Un message, jugé de bout en bout : numéro de l'auteur, attribution, groupe et numéro du destinataire, droits."""
    g1 = {"qui": "telephone_g", "de": "agent@mobile-g/app", "zone_destination": "zone-a", "vers": "claude@serveur-x"}
    g2, g3 = ({**g1, "qui": f"telephone_g_r{n}", "de": f"agent@mobile-g.r{n}/app"} for n in (2, 3))
    vers = {"zone_destination": "zone-a"}
    a1, a2 = {**vers, "vers": "claude@serveur-x"}, {**vers, "qui": "serveur_a_r2", "de": "claude@serveur-a.r2/x1",
                                                       "vers": "claude@serveur-x"}
    ab = {"qui": "serveur_ab_de_a", "de": "claude@serveur-ab/x", "zone_origine": "zone-ab"}
    ordre_g = {**g1, "qui": "telephone_g_ordres", "nature": "ordre"}
    vieux, inconnu, suspendu = "identifiant_perime", "identifiant_indetermine", "identifiant_suspendu"
    ordre_g2 = {**ordre_g, "qui": "telephone_g_r2_ordres", "de": "agent@mobile-g.r2/app"}
    admin2, yubi = {**a1, "qui": "telephone_a", "de": "agent@mobile-a/app"}, "mobile_g_remplace_par_yubikey"
    # nom, documents, message, groupe inscrit du téléphone destinataire, code du refus ; « reglages » : « complets » sinon.
    cas = [
        ("sans_document", [], g1, None, None), ("bloque", ["mobile_g_bloque"], g1, None, vieux),
        ("bloque_sans_remplacant_autorise", ["mobile_g_bloque"], g2, None, vieux),
        ("ancien_refuse", ["mobile_g_remplace"], g1, None, vieux), ("remplacant_accepte", ["mobile_g_remplace"], g2, None, None),
        ("remplacant_autorise_par_yubikey", ["mobile_g_remplace_par_yubikey"], g2, None, None),
        ("numero_trop_grand", ["mobile_g_remplace"], g3, None, vieux),
        ("ancienne_preuve_apres_un_second_vol", ["mobile_g_bloque_deux_fois"], g2, None, vieux),
        ("second_remplacant", ["mobile_g_remplace_deux_fois"], g3, None, None),
        ("preuve_sans_blocage", ["preuve_sans_blocage"], g2, None, vieux), ("preuve_en_avance", ["preuve_sans_blocage"], g1, None, None),
        ("preuve_d_une_autre_machine", ["preuve_d_une_autre_machine"], g2, None, vieux),
        ("preuve_d_un_inconnu", ["mobile_g_remplace_par_un_inconnu"], g2, None, vieux),
        ("preuve_d_un_administrateur_bloque", ["mobile_g_remplace_administrateur_bloque"], g2, None, vieux),
        ("preuve_d_un_administrateur_suspendu", ["mobile_g_remplace_administrateur_suspendu"], g2, None, vieux),
        ("preuve_d_un_administrateur_remplace", ["mobile_g_remplace_administrateur_bloque"],
         {**g2, "reglages": ["administrateur_remplace"]}, None, None),
        ("un_souscontroleur_ne_bloque_pas_un_administrateur", ["mobile_g_remplace", "groupe_g_bloque_l_administrateur"], g2, None, None),
        ("sans_reglages", ["mobile_g_remplace"], {**g2, "reglages": []}, None, vieux),
        ("sans_reglages_levee", ["mobile_g_leve"], {**g1, "reglages": []}, None, vieux),
        ("reglages_d_une_autre_zone", ["mobile_g_remplace"], {**g2, "reglages": ["zone_a_deux"]}, None, vieux),
        ("yubikey_non_acceptee", ["mobile_g_remplace_par_yubikey"], {**g2, "reglages": ["telephones_seulement"]}, None, vieux),
        ("phrase_acceptee", ["mobile_g_remplace_par_yubikey"], {**g2, "reglages": ["phrase_acceptee"]}, None, None),
        ("phrase_non_acceptee", ["mobile_g_remplace_par_yubikey"], {**g2, "reglages": ["phrase_non_acceptee"]}, None, vieux),
        ("destinataire_nomme_comme_une_phrase", [], {**a1, "reglages": ["phrase_acceptee"], "vers": "claude@phrase-bureau"}, None,
         "nom_de_cle"),
        ("telephone_non_accepte", ["mobile_g_remplace"], {**g2, "reglages": ["cles_seulement"]}, None, vieux),
        ("decision_du_secours", ["mobile_g_remplace_par_decision"], {**g2, "reglages": ["decision_de_remplacement"]}, None, None),
        ("decision_du_secours_preuve_signee", ["mobile_g_remplace"], {**g2, "reglages": ["decision_de_remplacement"]}, None, None),
        ("sans_signature_ni_decision", ["mobile_g_remplace_par_decision"], g2, None, vieux),
        ("decision_pour_autre_chose", ["mobile_g_remplace_par_decision"], {**g2, "reglages": ["decision_de_levee"]}, None, vieux),
        ("vol_leve", ["mobile_g_leve"], g1, None, None), ("vol_leve_remplacant_refuse", ["mobile_g_leve"], g2, None, vieux),
        ("vol_leve_par_decision", ["mobile_g_leve_par_decision"], {**g1, "reglages": ["decision_de_levee"]}, None, None),
        ("levee_interdite_dans_cette_zone", ["mobile_g_leve"], {**g1, "reglages": ["sans_levee"]}, None, vieux),
        ("remplacement_permis_sans_levee", ["mobile_g_remplace"], {**g2, "reglages": ["sans_levee"]}, None, None),
        ("remplace_puis_leve", ["mobile_g_remplace_puis_leve"], g1, None, None),
        ("remplace_puis_leve_remplacant_refuse", ["mobile_g_remplace_puis_leve"], g2, None, vieux),
        ("leve_et_remplace_le_remplacant_l_emporte", ["mobile_g_leve_et_remplace"], g2, None, None),
        ("leve_et_remplace_l_ancien_reste_mort", ["mobile_g_leve_et_remplace"], g1, None, vieux),
        ("vol_declare_par_le_souscontroleur", ["groupe_g_mobile_bloque"], g1, None, vieux),
        ("preuve_publiee_par_le_souscontroleur", ["groupe_g_mobile_remplace"], g2, None, None),
        ("preuve_d_un_membre_du_groupe", ["groupe_g_mobile_remplace_par_le_groupe"], g2, None, vieux),
        ("bloque_par_l_un_remplace_par_l_autre", ["groupe_g_mobile_bloque", "mobile_g_remplace"], g2, None, None),
        ("plus_grand_blocage_des_deux", ["groupe_g_mobile_bloque_deux_fois", "mobile_g_remplace"], g2, None, vieux),
        ("levee_depassee_par_le_groupe", ["groupe_g_mobile_bloque_deux_fois", "mobile_g_leve"], g1, None, vieux),
        *((f"responsable_{nom}", documents, {**message, "reglages": [reglage]}, None, code) for nom, documents, message, reglage, code in (
            ("publie_par_le_principal", [yubi], g2, "responsable_du_groupe_g", None),
            ("publie_par_son_souscontroleur", ["groupe_g_mobile_remplace_par_yubikey"], g2, "responsable_du_groupe_g", None),
            ("leve_un_vol", ["mobile_g_leve_par_yubikey"], g1, "responsable_du_groupe_g", None),
            ("d_un_autre_groupe", [yubi], g2, "responsable_du_groupe_h", vieux),
            ("d_un_autre_groupe_par_le_souscontroleur", ["groupe_g_mobile_remplace_par_yubikey"], g2, "responsable_du_groupe_h", vieux),
            ("sans_effet_sur_le_principal", ["serveur_a_remplace_par_yubikey"], a2, "responsable_du_groupe_g", vieux),
            ("bloque_par_son_souscontroleur", [yubi, "groupe_g_bloque_son_responsable"], g2, "responsable_du_groupe_g", vieux),
            ("bloque_par_un_autre_souscontroleur", [yubi, "groupe_h_bloque_un_responsable"], g2, "responsable_du_groupe_g", None))),
        ("administrateur_de_la_zone_sur_le_principal", ["serveur_a_remplace_par_yubikey"], a2, None, None),
        *((f"nomination_{nom}", [document], {**message, "reglages": [f"nomination_{reglage}"], "nominations": [nommes]}, None, code)
          for nom, document, message, reglage, nommes, code in (
            ("a_deux", yubi, g2, "a_deux", "cle_c", None), ("absente", yubi, g2, "a_deux", "vide", vieux),
            ("publiee_par_le_secours", yubi, g2, "a_deux", "cle_c_par_le_secours", None),
            ("non_permise_dans_cette_zone", yubi, g2, "par_le_secours", "cle_c", vieux),
            ("par_un_inconnu", yubi, g2, "a_deux", "cle_c_par_un_inconnu", vieux),
            ("par_elle_meme", yubi, g2, "a_deux", "cle_c_par_elle_meme", vieux),
            ("sans_accord", yubi, g2, "a_deux", "cle_c_sans_accord", vieux),
            ("par_un_nomme", yubi, g2, "a_deux", "cle_c_nommee_par_un_nomme", vieux),
            ("par_un_responsable_de_groupe", yubi, g2, "a_deux_et_responsable", "cle_c_par_le_responsable", vieux),
            ("d_un_responsable_de_groupe", yubi, g2, "a_deux", "cle_c_pour_le_groupe_g", None),
            ("d_un_responsable_hors_de_son_groupe", "serveur_a_remplace_par_yubikey", a2, "a_deux", "cle_c_pour_le_groupe_g", vieux),
            ("d_un_genre_refuse", yubi, g2, "a_deux_telephones_seulement", "cle_c", vieux),
            ("puis_blocage_du_nomme", f"{yubi}_bloquee", g2, "a_deux", "cle_c", vieux),
            ("par_un_administrateur_bloque", f"{yubi}_administrateur_bloque", g2, "a_deux", "cle_c", vieux),
            ("ne_retablit_pas_un_administrateur_du_secours", yubi, g2, "a_deux", "retour_de_l_administrateur", vieux),
            ("ne_renomme_pas_une_cle_du_secours", "mobile_g_remplace_administrateur_bloque", g2, "a_deux_et_yubikey",
             "administrateur_sous_un_autre_nom", vieux),
            ("nom_reserve_a_la_cle", "vide", {**a1, "vers": "claude@cle-c"}, "a_deux", "cle_c", "nom_de_cle"))),
        ("suspendu", ["mobile_g_suspendu"], g1, None, suspendu),
        ("suspendu_par_le_souscontroleur", ["groupe_g_mobile_suspendu", "vide"], g1, None, suspendu),
        ("souscontroleur_d_un_autre_groupe_sans_effet", ["groupe_h_vise_un_autre_groupe"], g1, None, None),
        ("souscontroleur_sans_effet_sur_le_principal", ["groupe_h_vise_un_autre_groupe"], a1, None, None),
        ("agent_vole", ["serveur_a_remplace"], a1, None, vieux), ("agent_remplace", ["serveur_a_remplace"], a2, None, None),
        ("controleur_sur_la_machine_remplacante", ["serveur_a_remplace"],
         {**a2, "qui": "controleur_a", "nature": "ordre"}, None, None),
        ("controleur_sous_l_ancien_nom_de_machine", ["serveur_a_remplace"], {**a1, "qui": "controleur_a"}, None, vieux),
        ("numero_mal_ecrit", ["serveur_a_remplace"], {**a2, "qui": "serveur_a_r02", "de": "claude@serveur-a.r02/x1"}, None,
         "champ_invalide"),
        ("groupe_avec_numero", [], {**a1, "qui": "groupe_numerote", "de": "claude@ia-g/x"}, None, "groupe_invalide"),
        ("administrateur_membre_ordinaire", [], admin2, None, None),
        ("destinataire_nomme_comme_une_cle", [], {**a1, "vers": "claude@cle-bureau"}, None, "nom_de_cle"),
        ("destinataire_nomme_comme_une_cle_numerotee", [], {**a1, "vers": "claude@cle-bureau.r2"}, None, "nom_de_cle"),
        ("machine_de_b_bloquee_par_a", ["ab_bloque_selon_a"], {**ab, "qui": "serveur_ab_de_b", "organisation": B}, None, None),
        ("machine_de_a_bloquee_par_a", ["ab_bloque_selon_a"], ab, None, vieux),
        ("bloque_dans_une_autre_zone_seulement", ["serveur_a_remplace", "ab_bloque_selon_b"], ab, None, None),
        ("groupe_garde_apres_remplacement_de_son_souscontroleur", ["serveur_g_remplace"], g1, None, None),
        ("ordre_au_souscontroleur_remplacant", ["serveur_g_remplace"], {**ordre_g, "vers": "claude@serveur-g.r2"}, None, None),
        ("ordre_a_l_ancien_souscontroleur", ["serveur_g_remplace"], {**ordre_g, "vers": "claude@serveur-g"}, None, vieux),
        ("remplacant_ordonne_avec_sa_seconde_cle", ["mobile_g_remplace"], {**ordre_g2, "vers": "claude@serveur-g"}, None, None),
        ("souscontroleur_suspendu", ["serveur_g_suspendu"], {**vers, "qui": "souscontroleur_g", "de": "claude@serveur-g/x",
                                                          "vers": "claude@ia-g"}, None, suspendu),
        ("groupe_d_un_souscontroleur_suspendu", ["serveur_g_suspendu"], g1, None, None),
        ("destinataire_vole", ["mobile_g_remplace"], {**a1, "vers": "agent@mobile-g"}, G, vieux),
        ("destinataire_remplacant", ["mobile_g_remplace"], {**a1, "vers": "agent@mobile-g.r2"}, G, None),
        ("destinataire_suspendu", ["mobile_g_suspendu"], {**a1, "vers": "agent@mobile-g"}, G, suspendu),
        ("destinataire_etranger_vole", ["serveur_b_remplace"], {"reglages": ["b"]}, None, vieux),
        ("destinataire_etranger_remplacant", ["serveur_b_remplace"], {"reglages": ["b"], "vers": "claude@serveur-b.r2"}, None, None),
        ("destinataire_vole_sans_droit_de_lui_ecrire", ["serveur_b_remplace"], {"reglages": ["b"], "sujet": "ventes/prix"}, None,
         "sujet_refuse"),
        ("destinataire_d_une_zone_a_deux_non_tranche", ["ab_bloque_selon_a"],
         {"zone_destination": "zone-ab", "vers": "claude@partage"}, None, inconnu),
        ("destinataire_d_une_zone_a_deux_meme_avis", ["ab_bloque_selon_a", "ab_bloque_selon_b"],
         {"zone_destination": "zone-ab", "vers": "claude@partage"}, None, vieux),
        ("destinataire_controleur_d_une_zone_a_deux", ["ab_bloque_selon_a"],
         {"zone_destination": "zone-ab", "vers": "codex@serveur-ab"}, None, None),
    ]
    sorties = []
    for nom, documents, remplace, telephone, code in cas:
        remplace = dict(remplace)
        qui, reglages = remplace.pop("qui", "serveur_a"), remplace.pop("reglages", ["complets"])
        nommes = remplace.pop("nominations", [])
        interne = remplace.get("zone_destination") == "zone-a" and "zone_origine" not in remplace
        sorties.append({
            "nom": nom, "identifiants": documents, "reglages": reglages, "nominations": nommes, "groupe_inscrit": telephone,
            "sens": "interne" if interne else "entree",
            "enveloppe": enveloppe_brute(at.s(qui), l.ecrire_json(corps(**remplace))), "attendu": refus(code) if code else OK})
    return sorties


def confiances(at: Atelier) -> tuple[dict[str, str], list[dict]]:
    base = at.confiance()
    orgs, zones = base["organisations"], base["zones"]
    vole = empreinte(lire_certificat(at.s("agent_revoque").cert_pem))
    valides = {
        "complete": base, "sans_zone_b": {**base, "zones": {n: z for n, z in zones.items() if n != "zone-b"}},
        "telephone_a": at.confiance_appareil(),
        "agent_revoque": {**base, "certificats_revoques": [vole]},
        "ac_appareils_revoquee": {**base, "certificats_revoques": [empreinte(at.appareils_a.cert)]},
        "organisation_a_revoquee": {**base, "organisations": {**orgs, A: {**orgs[A], "revoquee": True}}}}
    rsa_pem = _ac_rsa()
    refusees = [
        ("ac_partagee_par_deux_organisations", {**base, "organisations": {**orgs, C: orgs[B]}}, "ac_partagee"),
        ("zone_sans_organisation", {**base, "zones": {**zones, "zone-c": {**zones["zone-c"], "organisations": []}}},
         "champ_invalide"),
        ("zone_d_une_organisation_non_declaree", {**base, "organisations": {A: orgs[A], B: orgs[B]}},
         "organisation_inconnue"),
        ("certificat_ordinaire_comme_ac", {**base, "organisations": {**orgs, C: {
            "ac_pem": at.s("serveur_c").cert_pem, "ac_appareils_pem": "", "revoquee": False}}}, "certificat_invalide"),
        ("ac_absente", {**base, "organisations": {**orgs, C: {"ac_pem": "rien", "ac_appareils_pem": "", "revoquee": False}}},
         "certificat_invalide"),
        ("ac_avec_du_texte", {**base, "organisations": {**orgs, C: {
            "ac_pem": orgs[C]["ac_pem"] + "texte", "ac_appareils_pem": "", "revoquee": False}}}, "certificat_invalide"),
        ("criticite_inconnue", {**base, "zones": {**zones, "zone-c": {**zones["zone-c"], "criticite": "faible"}}},
         "champ_invalide"),
        ("zones_en_liste", {**base, "zones": []}, "champ_invalide"),
        ("zone_en_texte", {**base, "zones": {**zones, "zone-c": "ouverte"}}, "champ_invalide"),
        ("ac_rsa", {**base, "organisations": {**orgs, C: {"ac_pem": rsa_pem, "ac_appareils_pem": "", "revoquee": False}}}, "cle_refusee"),
        *((nom, {**base, "organisations": {**orgs, C: {**orgs[C], **champs}}}, code) for nom, champs, code in (
            ("ac_hors_ligne_vide", {"ac_pem": ""}, "champ_invalide"), ("ac_appareils_rsa", {"ac_appareils_pem": rsa_pem}, "cle_refusee"),
            ("ac_appareils_avec_du_texte", {"ac_appareils_pem": "aucune"}, "certificat_invalide"),
            ("meme_ac_dans_les_deux_champs", {"ac_appareils_pem": orgs[C]["ac_pem"]}, "ac_partagee"),
            ("meme_cle_dans_les_deux_champs", {"ac_appareils_pem": Autorite("autre nom", cle=at.ac[C].cle).pem}, "ac_partagee"),
            ("ac_appareils_d_une_autre_organisation", {"ac_appareils_pem": orgs[A]["ac_appareils_pem"]}, "ac_partagee"),
            ("ac_d_une_autre_organisation_pour_les_appareils", {"ac_appareils_pem": orgs[B]["ac_pem"]}, "ac_partagee"))),
        ("ac_appareils_non_declaree", {**base, "organisations": {**orgs, C: {"ac_pem": orgs[C]["ac_pem"], "revoquee": False}}},
         "champ_invalide"),
        ("revoquee_en_texte", {**base, "organisations": {**orgs, C: {**orgs[C], "revoquee": "false"}}},
         "champ_invalide"),
        ("controleur_d_une_autre_organisation", {**base, "zones": {**zones, "zone-a": {
            **zones["zone-a"], "controleurs": {B: "claude@serveur-b"}}}}, "organisation_hors_zone"),
        ("controleur_joker", {**base, "zones": {**zones, "zone-a": {**zones["zone-a"], "controleurs": {A: "claude@*"}}}},
         "destinataire_joker"),
        ("champ_inconnu", {**base, "ouvert": True}, "champ_invalide")]
    return ({n: l.ecrire_json(c) for n, c in valides.items()},
            [{"nom": n, "texte": l.ecrire_json(c), "attendu": refus(code)} for n, c, code in refusees])


def _ac_rsa() -> str:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.x509.oid import NameOID
    cle = rsa.generate_private_key(65537, 2048)
    nom = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "AC jetable RSA")])
    return (x509.CertificateBuilder().subject_name(nom).issuer_name(nom).public_key(cle.public_key())
            .serial_number(1).not_valid_before(DEBUT).not_valid_after(DEBUT + timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(cle, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode())


def lectures() -> list[dict]:
    return [{"nom": n, "texte": t, "attendu": refus(c) if c else OK} for n, t, c in [
        ("objet_simple", ' {"a":1,"b":[true,null,"é"]} ', None),
        ("entier_64_bits", '{"a":9223372036854775807}', None),
        ("paire_unicode", '{"a":"\\ud83d\\ude42"}', None),
        ("seize_niveaux", '{"a":' + "[" * 15 + "]" * 15 + "}", None),
        ("crochets_dans_une_chaine", '{"a":"' + "[" * 100 + '\\"{"}', None),
        ("crochets_apres_un_guillemet_echappe", '{"a":"\\"' + "[" * 20 + '"}', None),
        ("caractere_nul_dans_une_liste", '{"a":["\\u0000"]}', "json_invalide"),
        ("dix_sept_niveaux", '{"a":' + "[" * 16 + "]" * 16 + "}", "json_invalide"),
        ("entier_trop_grand", '{"a":9223372036854775808}', "json_invalide"),
        ("cle_en_double", '{"a":1,"a":1}', "cle_en_double"),
        ("cle_en_double_echappee", '{"a":1,"\\u0061":2}', "cle_en_double"),
        ("cle_en_double_profonde", '{"a":[{"b":1,"b":2}]}', "cle_en_double"),
        ("nan", '{"a":NaN}', "json_invalide"), ("infini", '{"a":-1e999}', "json_invalide"),
        ("suite_apres_l_objet", '{"a":1}{}', "json_invalide"), ("virgule_finale", '{"a":1,}', "json_invalide"),
        ("apostrophes", "{'a':1}", "json_invalide"), ("commentaire", '{"a":1}//x', "json_invalide"),
        ("tableau", "[1]", "json_invalide"), ("vide", "", "json_invalide"), ("bom", '\ufeff{"a":1}', "json_invalide"),
        ("saut_de_ligne_dans_une_chaine", '{"a":"x\ny"}', "json_invalide"),
        ("caractere_nul", '{"a":"\\u0000"}', "json_invalide"),
        ("demi_caractere", '{"a":"\\ud83d"}', "json_invalide"),
        ("zero_en_tete", '{"a":01}', "json_invalide")]]


def invitations(at: Atelier) -> dict:
    code = "ABCDEFGHJKMNPQRS"
    ident, cle = i.deriver_cle(code)
    texte = '{"id":"ABCD","nonce":"…","é":"corps d\'essai"}'
    ac = empreinte(at.appareils_a.cert)

    def lien(objet) -> str:
        texte_lien = objet if isinstance(objet, str) else l.ecrire_json(objet)
        return "https://passerelle.exemple.org:8443/join#d=" + base64.urlsafe_b64encode(texte_lien.encode()).decode().rstrip("=")
    bon = {"v": 2, "s": "https://passerelle.exemple.org:8443", "c": code}
    liens = [
        ("minimal", lien(bon), None), ("avec_empreinte", lien({**bon, "a": ac}), None),
        ("ipv6", lien({**bon, "s": "https://[2001:db8::1]:8443"}), None),
        ("sans_port", lien({**bon, "s": "https://passerelle.exemple.org"}), None),
        ("http", lien({**bon, "s": "http://passerelle.exemple.org:8443"}), "requete_invalide"),
        ("identifiants_dans_l_adresse", lien({**bon, "s": "https://a@b.exemple.org"}), "requete_invalide"),
        ("chemin_dans_l_adresse", lien({**bon, "s": "https://b.exemple.org/x"}), "requete_invalide"),
        ("saut_de_ligne", lien({**bon, "s": "https://b.exemple.org\n"}), "requete_invalide"),
        ("port_trop_grand", lien({**bon, "s": "https://b.exemple.org:70000"}), "requete_invalide"),
        ("code_avec_lettre_interdite", lien({**bon, "c": "ABCDEFGHJKMNPQRO"}), "requete_invalide"),
        ("version_1", lien({**bon, "v": 1}), "version_inconnue"),
        ("champ_inconnu", lien({**bon, "zone": "zone-a"}), "champ_invalide"),
        ("cle_en_double", lien('{"v":2,"v":2}'), "cle_en_double"),
        ("adresse_numerique", lien({**bon, "s": 8443}), "requete_invalide"),
        ("caractere_hors_base64url", lien(bon) + "....", "requete_invalide"),
        ("page_sur_un_autre_site", lien(bon).replace("passerelle.exemple.org:8443", "invitation.exemple.com"), None),
        ("page_sur_un_site_qui_n_existe_pas", i.creer_lien(bon["s"], code, ac), None),
        ("prefixe_d_une_autre_action", lien(bon).replace("join", "quit"), "requete_invalide"),
        ("ancien_schema", lien(bon).replace("https://passerelle.exemple.org:8443/", "agentbus://"), "requete_invalide"),
        ("page_en_http", lien(bon).replace("https://", "http://"), "requete_invalide"),
        ("code_envoye_au_site", lien(bon).replace("#d=", "?d="), "requete_invalide"),
        ("parametre_ajoute", lien(bon).replace("#d=", "?x=1#d="), "requete_invalide"),
        ("site_absent", lien(bon).replace("passerelle.exemple.org:8443", ""), "requete_invalide"),
        ("autre_schema", "https://join?d=e30", "requete_invalide")]
    return {
        "code": code, "code_affiche": i.afficher_code(code), "identifiant": ident, "secret": code[4:],
        "iterations": i.ITERATIONS, "cle_hex": cle.hex(), "corps": texte,
        "preuve_serveur": b64(i.preuve_serveur(cle, texte)), "preuve_appareil": b64(i.preuve_appareil(cle, texte)),
        "cle_temoin_hex": i.deriver_temoin(code).hex(), "temoin": b64(i.temoin_appareil(i.deriver_temoin(code), texte)),
        "saisies": [{"nom": n, "saisie": s, "attendu": {**OK, "code": code} if bon_code else refus("requete_invalide")}
                    for n, s, bon_code in [("groupes", "ABCD-EFGH-JKMN-PQRS", True),
                                           ("minuscules_et_espaces", " abcd efgh jkmn pqrs ", True),
                                           ("trop_court", "ABCD-EFGH", False), ("lettre_o", "ABCDEFGHJKMNPQRO", False),
                                           ("autre_separateur", "ABCD_EFGH_JKMN_PQRS", False)]],
        "liens": [{"nom": n, "lien": t, "attendu": refus(c) if c else OK} for n, t, c in liens]}


def octets_signes(at: Atelier) -> dict:
    """Valeurs intermédiaires : pour trouver où une réécriture dans un autre langage diverge."""
    texte = l.ecrire_json(corps())
    s = at.s("serveur_a")
    sig = s.signer(e.octets_message(texte))
    saut = l.ecrire_json({"passerelle": "connecteur-zone-a", "organisation": A, "suivant": at.nom("passerelle_1"),
                          "horodatage": quand(0)})
    return {"corps": texte, "octets_message_b64": b64(e.octets_message(texte)), "signature_origine": b64(sig),
            "saut": saut, "octets_saut_b64": b64(e.octets_saut(texte, sig, saut))}


def confiances_d_appareil(at: Atelier) -> dict:
    """``corps`` : réponse d'``ouvrir``, dont la preuve du serveur est déjà jugée. ``cle_temoin_hex`` : K2, connue de l'appareil."""
    k, k2 = i.deriver_cle("ABCDEFGHJKMNPQRS")[1], i.deriver_temoin("ABCDEFGHJKMNPQRS")
    entiere = l.ecrire_json(at.confiance())
    simple, a_deux = ca.reduire(entiere, "zone-a"), ca.reduire(entiere, "zone-ab")

    chef, scelle = "claude@serveur-g", i.sceau_confiance

    def rep(texte=simple, sceau=None, pour=A, scelle_pour=None, **plus) -> str:
        c = {"id": "ABCD", "nonce": b64(b"n" * 32), "defi": b64(b"d" * 32), "expire": quand(3600), "type": "telephone",
             "machine": "mobile-a", "ca_pem": at.appareils_a.pem, "zone": "zone-a", "nom_zone": "Zone A", "organisation": A,
             "nom_organisation": "Organisation A", "criticite": "standard", "controleur": "claude@serveur-a", "controleur_groupe": scelle_pour,
             "acces": [{"hote": "passerelle.exemple.org", "port": 8883, "chemin": "WAN_SANS_VPN", "priorite": 1}],
             "attestations": ["android"], "roles": ["tls", "ordres"], "confiance": texte,
             "sceau": sceau or b64(scelle(k2, pour, scelle_pour, texte)), **plus}
        return l.ecrire_json({n: v for n, v in c.items() if v is not None or n == "controleur_groupe"})

    def modifiee(organisation=A, **champs) -> str:
        c = json.loads(simple)
        c["organisations"][organisation] = {**c["organisations"][organisation], **champs}
        return l.ecrire_json(c)
    volee = modifiee(ac_pem=at.appareils_a.pem, ac_appareils_pem="")
    ab = {"texte": a_deux, "zone": "zone-ab", "criticite": "critique", "controleur": "claude@serveur-ab"}
    incoherente, sceau = refus("confiance_incoherente"), refus("sceau_invalide")
    cas = [
        ("telephone", rep(), OK), ("agent", rep(type="agent", machine="ia-a", attestations=[], roles=["tls"]), OK),
        ("zone_a_deux", rep(**ab), OK), ("sans_confiance", rep(confiance=None), refus("champ_invalide")),
        ("sans_sceau", rep(sceau=b64(bytes(32))).replace('"sceau"', '"sceaux"'), refus("champ_invalide")),
        ("sceau_trop_court", rep(sceau=b64(bytes(31))), refus("champ_invalide")),
        ("confiance_changee", rep(volee, b64(scelle(k2, A, None, simple))), sceau),
        ("sceau_fait_avec_k", rep(volee, b64(scelle(k, A, None, volee))), sceau),
        ("preuve_du_serveur_comme_sceau", rep(volee, b64(i.preuve_serveur(k, volee))), sceau),
        ("temoin_comme_sceau", rep(sceau=b64(i.temoin_appareil(k2, simple))), sceau),
        ("sceau_sans_organisation", rep(sceau=b64(i._preuve(k2, b"agentbus-confiance-v2\n", simple))), sceau),
        ("autre_organisation_de_la_zone", rep(**ab, organisation=B, sceau=b64(scelle(k2, A, None, a_deux))), sceau),
        ("organisation_etrangere_scellee", rep(pour=B, organisation=B), refus("organisation_hors_zone")),
        ("autre_zone_annoncee", rep(zone="zone-b"), incoherente), ("autre_criticite_annoncee", rep(criticite="critique"), incoherente),
        ("autre_controleur_annonce", rep(controleur="claude@serveur-x"), incoherente),
        ("autorite_hors_ligne_annoncee", rep(ca_pem=at.ac[A].pem), incoherente),
        ("autorite_inconnue_annoncee", rep(ca_pem=at.ac[C].pem), incoherente),
        ("deux_zones", rep(entiere), refus("champ_invalide")),
        ("organisation_en_trop", rep(l.ecrire_json({**json.loads(simple), "organisations": at.confiance()["organisations"]})),
         refus("champ_invalide")),
        ("groupe_d_un_sous_controleur", rep(scelle_pour=chef), OK),
        ("controleur_de_groupe_change", rep(scelle_pour=chef, controleur_groupe="claude@serveur-h"), sceau),
        ("controleur_de_groupe_efface", rep(scelle_pour=chef, controleur_groupe=None), sceau),
        ("controleur_de_groupe_ajoute", rep(controleur_groupe=chef), sceau),
        ("controleur_de_groupe_absent", rep().replace('"controleur_groupe":null,', ""), refus("champ_invalide")),
        ("controleur_de_groupe_vide", rep(controleur_groupe=""), refus("champ_invalide")),
        ("controleur_de_groupe_avec_saut_de_ligne", rep(controleur_groupe=chef + "\n"), refus("champ_invalide")),
        ("controleur_de_groupe_avec_joker", rep(controleur_groupe="claude@*"), refus("destinataire_joker")),
        ("controleur_de_groupe_numerote", rep(controleur_groupe=chef + ".r2"), refus("champ_invalide")),
        ("sceau_de_la_version_1", rep(sceau=b64(i._preuve(k2, b"agentbus-confiance-v1\n", f"{A}\n{simple}"))), sceau)]
    recus = [("telephone_du_groupe", "telephone_g", chef, OK), ("telephone_du_groupe_principal", "telephone_a", None, OK),
             ("autre_sous_controleur", "telephone_g", "claude@serveur-h", incoherente), ("groupe_tu", "telephone_g", None, incoherente),
             ("groupe_principal_avec_sous_controleur", "telephone_a", chef, incoherente)]
    return {"cle_temoin_hex": k2.hex(), "cle_hex": k.hex(), "organisation": A, "controleur_groupe": chef, "confiance": simple,
            "octets_scelles_b64": b64(f"agentbus-confiance-v2\n{A}\n{chef}\n{simple}".encode()), "sceau": b64(scelle(k2, A, chef, simple)),
            "certificats": [{"nom": n, "organisation": A, "controleur_groupe": c, "cert_pem": at.s(s).cert_pem, "attendu": x} for n, s, c, x in recus],
            "reponses": [{"nom": n, "corps": c, "attendu": x} for n, c, x in cas]}


def serveurs_mqtt(at: Atelier) -> list[dict]:
    """Certificat TLS du serveur MQTT de la passerelle, jugé par un téléphone (confiance ``telephone_a``)."""
    serveur = {"eku": ExtendedKeyUsageOID.SERVER_AUTH}
    a, en_ligne = at.ac[A], at.appareils_a
    cas = [("passerelle", a.emettre("passerelle-1", **serveur)[0], {**OK, "nom": f"{A}/passerelle-1"}),
           ("certificat_qui_signe_les_sauts", at.s("passerelle_1").cert_pem, refus("certificat_invalide")),
           ("sans_usage", a.emettre("passerelle-1", eku=None)[0], refus("certificat_invalide")),
           ("emis_en_ligne", en_ligne.emettre("passerelle-1", **serveur)[0], refus("certificat_non_reconnu")),
           ("service_d_inscription", en_ligne.emettre("inscription", **serveur)[0], refus("certificat_non_reconnu")),
           ("autre_organisation", at.ac[B].emettre("passerelle-2", **serveur)[0], refus("certificat_non_reconnu")),
           ("connecteur", a.emettre("connecteur-zone-a", **serveur)[0], refus("type_refuse")),
           ("expire", a.emettre("passerelle-1", duree=timedelta(days=1), **serveur)[0], refus("certificat_expire"))]
    return [{"nom": n, "confiance": "telephone_a", "organisation": A, "cert_pem": c, "attendu": x} for n, c, x in cas]


def vols(at: Atelier, publies: dict) -> dict:
    """Vol du principal de zone-a. Primaire : souscontroleur_g ; secondaire : souscontroleur_h. Chaque cas : des textes reçus dans
    l'ordre, avec le code du refus attendu ou ``null``, puis qui tient le rôle du principal à la fin."""
    x = publies.get("vols", {}).get("nouveau_principal")
    neuf = Signataire(x["cert_pem"], x["cle_privee_jetable_pem"]) if x else at.ac[A].signataire("controleur-zone-a", duree=timedelta(days=730))
    cle_neuve = x["cle_privee_jetable_pem"] if x else neuf.cle_pem
    versions = iter(range(1, 1000))

    def s(qui):
        return neuf if qui == "neuf" else at.s(qui)

    def marque(qui):
        return empreinte(lire_certificat(s(qui).cert_pem))

    def corps_de(**champs):
        return l.ecrire_json({"v": 1, "organisation": A, "zone": "zone-a", "version": next(versions), "emis": quand(-3600), **champs})

    def accords(corps, octets, qui):
        return [(lire_certificat(at.s(qui).cert_pem).public_key(), at.s(qui).signer(octets(corps, accord=True)))] if qui else []

    def reglages(mode=1, successeur="principal_et_administrateur", partage="deux_juges", nomination="secours", zone="zone-a",
                 qui="telephone_a_ordres"):
        return "reglages", rg.signer_reglages(corps_de(
            zone=zone, levee=True, ouverture="sensible", nomination=nomination, seuil=1, successeur=successeur, vol=mode,
            secours_partage=partage,
            genres=["telephone", "cle_materielle"], administrateurs={"mobile-a": administrateur(at, qui)},
            decisions=[]), [at.s("admin_a_1")])

    def succession(qui="controleur_a", admin="telephone_a_ordres", primaire="serveur-g", secondaire="serveur-h"):
        def place(m):
            return m and {"nom": m, "adresse": f"claude@{m}"}
        c = corps_de(primaire=place(primaire), secondaire=place(secondaire), panne=None)
        return "succession", rl.signer_succession(c, s(qui), accords(c, rl.octets_succession, admin))

    def vol(suc, *qui, admin=None, accuse="controleur_a", secours=(), gardes=()):
        c = corps_de(succession=rl.empreinte_du_corps(suc[1]), accuse={"cn": lire_cn_de(s(accuse)), "certificat": marque(accuse)},
                     secours=[marque(q) for q in secours], documents_gardes=[rl.empreinte_du_corps(g[1]) for g in gardes])
        return "vol", rl.signer_vol(c, suc[1], [s(q) for q in qui], accords(c, rl.octets_vol, admin))

    def retour(*qui, admin=None, certificat="neuf", gardes=()):
        c = corps_de(certificat=marque(certificat), documents_gardes=[rl.empreinte_du_corps(g[1]) for g in gardes])
        return "retour", rl.signer_retour(c, [s(q) for q in qui], accords(c, rl.octets_retour, admin))

    nomination = prouver(at, l.ecrire_json({"v": 1, "organisation": A, "zone": "zone-a", "nom": "mobile-g",
                                            **administrateur(at, "telephone_g_ordres"), "emis": quand(-7200)}), "telephone_a_ordres", nm.octets_nomination)

    def nommes(*liste, qui="controleur_a", preuve_de=None):
        c = corps_de(mandat=1, nominations=list(liste))
        accord = [(lire_certificat(at.s(q).cert_pem).public_key(), at.s(q).signer(nm.octets_retrait(c))) for q in [preuve_de] if q]
        return "nominations", nm.signer_nominations(c, at.s(qui), accord)

    def liste(qui, *vises, mandat=1):
        c = l.ecrire_json({"v": 1, "organisation": A, "mandat": mandat, "version": next(versions), "emis": quand(-3600), "pour_zone": "zone-a",
                           "revoques": [marque(q) for q in vises], "groupes": [], "documents_gardes": []})
        return "revocations", r.signer_revocations(c, s(qui))

    def blocage(qui, machine="mobile-a", mandat=1):
        c = corps_de(groupe=None, mandat=mandat, brules={machine: 1}, suspendus=[], preuves=[])
        return "identifiants", idf.signer_identifiants(c, s(qui))

    def lire_cn_de(x):
        return lire_certificat(x.cert_pem).subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    r1, r2, r3, suc, admin = reglages(1), reglages(2), reglages(3), succession(), "telephone_a_ordres"
    un_seul, un_ab = reglages(partage="un_administrateur"), reglages(partage="un_administrateur", zone="zone-ab", qui="telephone_g_ordres")

    def vol_a_deux(suc, *admins, gardes):
        c = corps_de(succession=rl.empreinte_du_corps(suc[1]), accuse={"cn": lire_cn_de(s("controleur_a")), "certificat": marque("controleur_a")},
                     secours=[marque("admin_a_1")], documents_gardes=[rl.empreinte_du_corps(g[1]) for g in gardes])
        return "vol", rl.signer_vol(c, suc[1], [], [a for q in admins for a in accords(c, rl.octets_vol, q)])
    prouve = vol(suc, "admin_a_2", admin=admin, secours=["admin_a_1"], gardes=[r1])
    ancien, du_primaire, du_secondaire = (blocage(q, "mobile-h") for q in ("controleur_a", "souscontroleur_g", "souscontroleur_h"))
    anciens_noms, de_l_interim, revoque = nommes(), liste("souscontroleur_g", "souscontroleur_h"), "certificat_revoque"
    du_vole, suc_2 = liste("controleur_a", "souscontroleur_h"), succession(qui="neuf", primaire="serveur-z", secondaire=None)
    second = vol(suc_2, "admin_a_2", admin=admin, accuse="neuf", gardes=[r1])
    trop = int((MAINTENANT - timedelta(seconds=3599)).timestamp())
    rendu_gardant = retour("souscontroleur_g", gardes=[du_primaire])
    seul3 = vol(suc, "souscontroleur_g", "admin_a_2", secours=["admin_a_1"], gardes=[r3])
    rendu = retour("souscontroleur_g")
    ecarte = "certificat_revoque"
    a_deux, nomme = reglages(nomination="principal_et_administrateur"), "telephone_g_ordres"
    ab = reglages(zone="zone-ab", qui=nomme)
    # nom, [texte ou (texte, code du refus)], {identité: rôle ou code du refus de son certificat}
    cas = [
        ("tout_va_bien", [r1, suc], {"controleur_a": "complet", "souscontroleur_g": None}),
        ("succession_sans_accord", [r1, (succession(admin=None), "accord_manquant")], {"controleur_a": "complet"}),
        ("succession_par_le_secours", [r1, (succession(qui="admin_a_1"), "succession_non_signee")], {}),
        ("primaire_retire_sans_accord", [r1, suc, (succession(admin=None, primaire=None, secondaire=None), "accord_manquant")], {}),
        ("succession_du_principal_seul_permise", [reglages(1, "principal"), succession(admin=None)], {"controleur_a": "complet"}),
        ("vol_prouve", [r1, suc, prouve],
         {"controleur_a": ecarte, "admin_a_1": ecarte, "admin_a_2": None, "souscontroleur_g": "complet", "souscontroleur_h": None, "neuf": None}),
        ("vol_sans_succession_connue", [r1, prouve], {"controleur_a": ecarte, "souscontroleur_g": "complet"}),
        ("primaire_seul_mode_1", [r1, suc, (vol(suc, "souscontroleur_g"), "vol_non_prouve")], {"controleur_a": "complet"}),
        ("primaire_seul_mode_2", [r2, suc, vol(suc, "souscontroleur_g")], {"controleur_a": ecarte, "souscontroleur_g": "limite"}),
        ("primaire_seul_mode_2_avec_le_secours", [r2, suc, (vol(suc, "souscontroleur_g", secours=["admin_a_1"], gardes=[r2]), "vol_non_prouve")], {}),
        ("primaire_seul_mode_3", [r3, suc, seul3], {"controleur_a": ecarte, "admin_a_1": ecarte, "souscontroleur_g": "complet"}),
        ("mode_2_puis_preuve", [r2, suc, vol(suc, "souscontroleur_g"), vol(suc, admin=admin)], {"souscontroleur_g": "complet"}),
        ("secondaire_seul", [r3, suc, (vol(suc, "souscontroleur_h"), "vol_non_prouve")], {}),
        ("un_seul_secours", [r1, suc, (vol(suc, "admin_a_2"), "vol_non_prouve")], {}),
        ("deux_secours", [r1, suc, vol(suc, "admin_a_2", "admin_a_3")], {"souscontroleur_g": "complet"}),
        ("deux_souscontroleurs", [r1, suc, (vol(suc, "souscontroleur_g", "souscontroleur_h"), "vol_non_prouve")], {}),
        ("reglages_oublies", [r1, suc, (vol(suc, "admin_a_2", admin=admin, secours=["admin_a_1"]), "reglages_a_garder")], {"controleur_a": "complet"}),
        # Le secours de l'organisation sert aussi à zone-ab, dont les réglages sont inconnus ici.
        ("secours_partage_un_seul_juge", [r1, suc, (vol(suc, admin=admin, secours=["admin_a_1"], gardes=[r1]), "second_juge_manquant"),
                                          vol(suc, admin=admin)], {"souscontroleur_g": "complet", "admin_a_1": None}),
        ("secours_partage_primaire_seul", [r3, suc, (vol(suc, "souscontroleur_g", secours=["admin_a_1"], gardes=[r3]), "second_juge_manquant")], {}),
        ("secours_partage_administrateur_de_l_autre_zone",
         [r1, ab, suc, vol_a_deux(suc, admin, nomme, gardes=[r1, ab])], {"souscontroleur_g": "complet", "admin_a_1": ecarte}),
        ("secours_partage_permis_partout", [un_seul, un_ab, suc, vol(suc, admin=admin, secours=["admin_a_1"], gardes=[un_seul, un_ab])],
         {"souscontroleur_g": "complet", "admin_a_1": ecarte}),
        ("secours_partage_permis_ici_seulement",
         [un_seul, ab, suc, (vol(suc, admin=admin, secours=["admin_a_1"], gardes=[un_seul, ab]), "second_juge_manquant")], {}),
        ("administrateur_retire_par_l_accuse", [a_deux, suc, nommes(nomination), nommes(), vol(suc, admin=nomme)], {"souscontroleur_g": "complet"}),
        ("administrateur_retire_par_un_secours", [a_deux, suc, nommes(nomination), nommes(qui="admin_a_2"), (vol(suc, admin=nomme), "vol_non_prouve")], {}),
        ("administrateur_retire_avec_un_autre", [a_deux, suc, nommes(nomination), nommes(preuve_de=admin), (vol(suc, admin=nomme), "vol_non_prouve")], {}),
        ("nomination_jamais_vue", [a_deux, suc, nommes(), (vol(suc, admin=nomme), "vol_non_prouve")], {}),
        ("administrateur_bloque_par_l_accuse", [r1, suc, blocage("controleur_a"), vol(suc, admin=admin)], {"souscontroleur_g": "complet"}),
        ("administrateur_bloque_par_un_secours", [r1, suc, blocage("admin_a_2"), (vol(suc, admin=admin), "vol_non_prouve")], {}),
        ("succession_depassee", [r3, suc, succession(primaire="serveur-h", secondaire=None), (vol(suc, "souscontroleur_g"), "succession_depassee")], {}),
        ("primaire_vole_un_seul_juge", [r3, suc, seul3, (vol(suc, admin=admin, accuse="souscontroleur_g"), "vol_non_prouve")], {}),
        ("primaire_vole_sa_declaration_tombe",
         [r3, suc, seul3, blocage("souscontroleur_g"), vol(suc, "admin_a_1", admin=admin, accuse="souscontroleur_g", gardes=[r3])],
         {"controleur_a": "complet", "admin_a_1": None, "souscontroleur_g": ecarte, "souscontroleur_h": None}),
        ("primaire_vole_apres_preuve", [r1, suc, prouve, vol(suc, "admin_a_2", admin=admin, accuse="souscontroleur_g")],
         {"controleur_a": ecarte, "souscontroleur_g": ecarte, "souscontroleur_h": "complet"}),
        ("retour", [r1, suc, prouve, rendu], {"controleur_a": ecarte, "neuf": "complet", "souscontroleur_g": None}),
        ("retour_sans_vol", [r1, suc, (retour("admin_a_2", "admin_a_3"), "retour_sans_vol")], {}),
        ("retour_au_certificat_vole", [r1, suc, prouve, (retour("souscontroleur_g", certificat="controleur_a"), ecarte)], {}),
        ("retour_par_l_interim_limite", [r2, suc, vol(suc, "souscontroleur_g"), (rendu, "retour_non_signe"), retour("souscontroleur_g", admin=admin)],
         {"neuf": "complet"}),
        ("retour_par_un_seul_secours", [r1, suc, prouve, (retour("admin_a_2"), "retour_non_signe")], {"neuf": None}),
        ("retour_signe_par_un_voleur", [r1, suc, prouve, rendu, vol(suc, "admin_a_2", admin=admin, accuse="souscontroleur_g")],
         {"neuf": None, "souscontroleur_h": "complet"}),
        ("retour_garde", [r1, suc, prouve, rendu, vol(suc, "admin_a_2", admin=admin, accuse="souscontroleur_g", gardes=[rendu])],
         {"neuf": "complet", "souscontroleur_h": None}),
        # Un retrait compte si son signataire a tenu le rôle, et s'il est cité ou d'avant le dernier changement de mains.
        ("garde_l_autre_certificat_du_principal", [r1, suc, vol(suc, "admin_a_2", admin=admin, accuse="neuf", gardes=[ancien]), ancien], {"souscontroleur_g": "complet"}),
        ("autre_certificat_du_principal_non_cite", [r1, suc, vol(suc, "admin_a_2", admin=admin, accuse="neuf"), ancien],
         {"souscontroleur_g": "complet"}),
        ("garde_le_successeur_devenu_principal", [r1, suc, prouve, vol(suc, "admin_a_2", admin=admin, accuse="souscontroleur_g", gardes=[du_primaire]), du_primaire],
         {"souscontroleur_h": "complet"}),
        ("garde_un_successeur_vole_apres_le_retour", [r1, suc, prouve, rendu_gardant, vol(suc, "admin_a_2", admin=admin, accuse="souscontroleur_g",
                                                                                          gardes=[du_primaire, rendu_gardant]), du_primaire], {"neuf": "complet"}),
        ("garde_par_le_primaire_seul_les_blocages", [r2, suc, vol(suc, "souscontroleur_g", accuse="neuf", gardes=[ancien]), ancien], {"souscontroleur_g": "limite"}),
        ("garde_par_le_primaire_seul_rien_d_autre", [r2, suc, vol(suc, "souscontroleur_g", accuse="neuf", gardes=[anciens_noms]), (anciens_noms, "nominations_non_signees")],
         {"souscontroleur_g": "limite"}),
        # Un retrait (révocation, blocage) ne tombe pas avec le rôle rendu, cité ou non ; sous un mandat pris après le retour, il ne vaut rien.
        ("retraits_de_l_interim_apres_le_retour", [r1, suc, prouve, de_l_interim, du_primaire, rendu], {"neuf": "complet", "souscontroleur_g": None, "souscontroleur_h": revoque}),
        ("retraits_de_l_interim_recus_apres_le_retour", [r1, suc, prouve, rendu, de_l_interim, du_primaire], {"neuf": "complet", "souscontroleur_h": revoque}),
        ("une_liste_de_l_interim_n_ecarte_pas_le_principal_rendu", [r1, suc, prouve, liste("souscontroleur_g", "neuf"), rendu], {"neuf": "complet"}),
        ("retraits_sous_un_mandat_pris_apres_le_retour", [r1, suc, prouve, rendu, (liste("souscontroleur_g", "souscontroleur_h", mandat=trop), "revocations_non_signees"),
                                                           (blocage("souscontroleur_g", "mobile-h", mandat=trop), "identifiants_non_signes")], {"neuf": "complet"}),
        ("retraits_d_un_successeur_vole_apres_le_retour", [r1, suc, prouve, rendu, vol(suc, "admin_a_2", admin=admin, accuse="souscontroleur_g", gardes=[rendu]),
                                                            (de_l_interim, revoque), (du_primaire, revoque)], {"neuf": "complet", "souscontroleur_h": None}),
        ("retraits_gardes_d_un_successeur_vole_apres_le_retour", [r1, suc, prouve, rendu, vol(suc, "admin_a_2", admin=admin, accuse="souscontroleur_g",
                                                                                                gardes=[rendu, de_l_interim, du_primaire]), de_l_interim, du_primaire],
         {"neuf": "complet", "souscontroleur_h": revoque}),
        ("retraits_du_premier_successeur_apres_un_second_vol", [r1, suc, prouve, de_l_interim, du_primaire, rendu, suc_2, second], {"neuf": revoque, "souscontroleur_h": revoque}),
        ("liste_non_citee_contre_le_successeur_en_place", [r1, suc, prouve, liste("neuf", "souscontroleur_g")], {"souscontroleur_g": "complet"}),
        ("liste_citee_du_principal_accuse", [r1, suc, du_vole, vol(suc, "admin_a_2", admin=admin, gardes=[r1, du_vole])], {"controleur_a": revoque, "souscontroleur_h": revoque}),
        ("garde_un_successeur_jamais_titulaire", [r1, suc, vol(suc, "admin_a_2", admin=admin, accuse="souscontroleur_h", gardes=[du_secondaire]),
                                                  (du_secondaire, "identifiants_non_signes")], {"controleur_a": "complet"}),
    ]
    return {"nouveau_principal": {"organisation": A, "cn": "controleur-zone-a", "cert_pem": neuf.cert_pem, "cle_privee_jetable_pem": cle_neuve},
            "cas": [{"nom": nom, "zone": "zone-a", "textes": [
                {"genre": t[0], "document": t[1], "refus": code}
                for t, code in (e if isinstance(e[0], tuple) else (e, None) for e in textes)], "roles": roles} for nom, textes, roles in cas]}


def pannes(at: Atelier) -> dict:
    """Panne du principal de zone-a ; arbitre : passerelle_1. Comme ``vols``, mais chaque texte arrive à une heure donnée, et les rôles
    se lisent à l'heure ``fin`` du cas."""
    versions, admin, heure, jour = iter(range(1, 1000)), "telephone_a_ordres", 3600, 86400

    def signe(qui, octets):
        return lire_certificat(at.s(qui).cert_pem).public_key(), at.s(qui).signer(octets)

    def corps_de(a, **champs):
        return l.ecrire_json({"v": 1, "organisation": A, "zone": "zone-a", "version": next(versions), "emis": quand(a), **champs})

    def reglages(successeur="principal_et_administrateur"):
        c = corps_de(-heure, levee=True, ouverture="sensible", nomination="secours", seuil=1, successeur=successeur, vol=1,
                     secours_partage="deux_juges", genres=["telephone", "cle_materielle"],
                     administrateurs={"mobile-a": administrateur(at, admin)}, decisions=[])
        return "reglages", rg.signer_reglages(c, [at.s("admin_a_1")]), -heure

    def succession(pouvoirs="limite", accord=True, primaire="serveur-g", prevue=True, **champs):
        def place(m):
            return m and {"nom": m, "adresse": f"claude@{m}"}
        panne = {"arbitre": "passerelle-1", "delai": 900, "duree": jour, "pouvoirs": pouvoirs, **champs}
        c = corps_de(-heure, primaire=place(primaire), secondaire=place("serveur-h"), panne=panne if prevue else None)
        return "succession", rl.signer_succession(c, at.s("controleur_a"), [signe(admin, rl.octets_succession(c, accord=True))] if accord else []), 0

    def vie(qui="controleur_a", mandat=1, a=0):
        c = corps_de(a, mandat=mandat)
        return "vie", pn.signer_vie(c, at.s(qui)), a

    def acte(suc, rang="primaire", mandat=2, debut=heure, a=None, fin=None, qui="passerelle_1", recu=None):
        a = debut if a is None else a
        c = corps_de(a, succession=rl.empreinte_du_corps(suc[1]), rang=rang, mandat=mandat, debut=quand(debut), fin=quand(fin or a + jour))
        return "relais", pn.signer_acte(c, suc[1], at.s(qui)), a if recu is None else recu

    def liste(qui, *vises, mandat=2, a=heure, zone="zone-a", levees=()):
        c = l.ecrire_json({"v": 1, "organisation": A, "mandat": mandat, "version": next(versions), "emis": quand(a), "pour_zone": zone,
                           "revoques": [empreinte(lire_certificat(at.s(v).cert_pem)) for v in vises], "groupes": [], "documents_gardes": [],
                           **({"listes_levees": [rl.empreinte_du_corps(x[1]) for x in levees]} if levees else {})})
        return "revocations", r.signer_revocations(c, at.s(qui)), a

    def nommes(qui, a=heure):
        return "nominations", nm.signer_nominations(corps_de(a, mandat=2, nominations=[]), at.s(qui)), a

    def droits(qui, mandat, a=heure):
        c = l.ecrire_json({"v": 1, "zone": "zone-a", "avec": "zone-a", "mandats": {A: mandat}, "version": next(versions), "emis": quand(a),
                           "sortie": [], "entree": [], "ouvertures": []})
        return "droits", d.signer_droits(c, [(A, at.s(qui))]), a

    def vol(suc, a=heure):
        c = corps_de(a, succession=rl.empreinte_du_corps(suc[1]), secours=[], documents_gardes=[], accuse={
            "cn": "controleur-zone-a", "certificat": empreinte(lire_certificat(at.s("controleur_a").cert_pem))})
        return "vol", rl.signer_vol(c, suc[1], [], [signe(admin, rl.octets_vol(c, accord=True))]), a

    regl, lim, com, bat = reglages(), succession(), succession("complet"), vie()
    seul, sans, autre = reglages("principal"), succession(prevue=False), succession(primaire="serveur-h2")
    ecarte, par_g = "certificat_revoque", liste("souscontroleur_g", "serveur_a")
    # nom, [texte ou (texte, code du refus)], heure de la fin, {identité: rôle ou code du refus de son certificat}
    cas = [
        ("sans_acte", [regl, lim, bat], 2 * jour, {"controleur_a": "complet", "souscontroleur_g": None}),
        ("acte_limite", [regl, lim, bat, acte(lim)], heure, {"controleur_a": "complet", "souscontroleur_g": "limite", "souscontroleur_h": None}),
        ("acte_complet", [regl, com, bat, acte(com)], heure, {"souscontroleur_g": "complet"}),
        ("acte_sans_succession_connue", [regl, acte(lim)], heure, {"souscontroleur_g": "limite"}),
        ("acte_fini", [regl, lim, bat, acte(lim)], heure + jour, {"souscontroleur_g": None}),
        ("acte_renouvele", [regl, lim, bat, acte(lim), acte(lim, a=heure + jour // 2)], heure + jour, {"souscontroleur_g": "limite"}),
        ("acte_recu_trop_tard", [regl, lim, bat, (acte(lim, recu=heure + jour), "relais_termine")], heure + jour, {}),
        ("acte_trop_long", [regl, lim, bat, (acte(lim, fin=heure + jour + 1), "champ_invalide")], heure, {"souscontroleur_g": None}),
        ("acte_d_une_autre_passerelle", [regl, lim, bat, (acte(lim, qui="passerelle_1_de_b"), "certificat_non_reconnu")], heure, {}),
        ("acte_du_primaire_lui_meme", [regl, lim, bat, (acte(lim, qui="souscontroleur_g"), "relais_non_signe")], heure, {"souscontroleur_g": None}),
        ("acte_du_secours", [regl, lim, bat, (acte(lim, qui="admin_a_1"), "relais_non_signe")], heure, {}),
        ("acte_sous_un_mandat_deja_vu", [regl, lim, vie(mandat=2), (acte(lim), "mandat_depasse")], heure, {}),
        ("acte_non_prevu", [regl, sans, bat, (acte(sans), "relais_non_prevu")], heure, {}),
        ("acte_d_une_ancienne_succession", [regl, lim, autre, bat, (acte(lim), "succession_depassee")], heure, {}),
        ("succession_changee_pendant_l_acte", [regl, lim, bat, acte(lim), (*autre[:2], heure)], heure, {"souscontroleur_g": None}),
        ("deux_actes_pour_un_mandat", [regl, lim, bat, acte(lim), (acte(lim, "secondaire"), "relais_contradictoire")], heure,
         {"souscontroleur_g": "limite", "souscontroleur_h": None}),
        ("primaire_absent_a_son_tour", [regl, lim, bat, acte(lim), acte(lim, "secondaire", 3, 2 * heure)], 2 * heure,
         {"souscontroleur_g": None, "souscontroleur_h": "limite"}),
        ("pouvoirs_complets_sans_administrateur", [seul, (succession("complet", accord=False), "accord_manquant"), succession(accord=False)], 0, {}),
        ("retour_du_principal", [regl, com, bat, acte(com), (vie(mandat=2, a=2 * heure), "mandat_depasse"), vie(mandat=3, a=2 * heure),
                                 (droits("souscontroleur_g", 2, 2 * heure), "droits_non_signes")], 2 * heure,
         {"controleur_a": "complet", "souscontroleur_g": None}),
        ("retour_par_un_autre_document", [regl, com, bat, acte(com), (droits("controleur_a", 2), "droits_non_signes"), droits("controleur_a", 3)], heure,
         {"souscontroleur_g": None}),
        ("vie_d_un_etranger", [regl, lim, (vie("admin_a_1"), "vie_non_signee"), vie("souscontroleur_g")], 0, {}),
        ("interim_complet_sous_son_seul_mandat", [regl, com, bat, acte(com), (droits("souscontroleur_g", 3), "droits_non_signes"),
                                                  droits("souscontroleur_g", 2)], heure, {"souscontroleur_g": "complet"}),
        ("interim_limite_sans_droits", [regl, lim, bat, acte(lim), (droits("souscontroleur_g", 2), "droits_non_signes")], heure, {}),
        ("interim_limite_revoque_un_agent", [regl, lim, bat, acte(lim), liste("souscontroleur_g", "serveur_a", "souscontroleur_h", "controleur_a")], jour * 2,
         {"serveur_a": ecarte, "souscontroleur_h": None, "controleur_a": "complet"}),
        ("interim_complet_epargne_principal_et_secours",
         [regl, com, bat, acte(com), liste("souscontroleur_g", "serveur_a", "souscontroleur_h", "controleur_a", "admin_a_1")], heure,
         {"serveur_a": ecarte, "souscontroleur_h": ecarte, "controleur_a": "complet", "admin_a_1": None}),
        ("liste_oubliee_au_retour", [regl, lim, bat, acte(lim), par_g, liste("controleur_a", mandat=3, a=2 * heure)], 2 * heure, {"serveur_a": ecarte}),
        ("liste_levee_au_retour", [regl, lim, bat, acte(lim), par_g, liste("controleur_a", mandat=3, a=2 * heure, levees=[par_g])], 2 * heure,
         {"serveur_a": None}),
        ("liste_levee_par_un_autre", [regl, com, bat, acte(com), par_g, (liste("souscontroleur_g", levees=[par_g]), "revocations_non_signees")], heure,
         {"serveur_a": ecarte}),
        ("interim_complet_ne_nomme_personne", [regl, com, bat, acte(com), (nommes("souscontroleur_g"), "nominations_non_signees")], heure, {}),
        ("vol_pendant_l_acte", [regl, lim, bat, acte(lim, "secondaire"), vol(lim), (acte(lim, "secondaire", 5, 2 * heure), "principal_vole")], 2 * heure,
         {"controleur_a": ecarte, "souscontroleur_g": "complet", "souscontroleur_h": None}),
        ("arbitre_revoque", [regl, lim, bat, acte(lim), liste("admin_a_1", "passerelle_1", mandat=1, zone=None)], heure, {"souscontroleur_g": None}),
    ]
    return {"cas": [{"nom": nom, "zone": "zone-a", "textes": [
        {"genre": t[0], "document": t[1], "recu": quand(t[2]), "refus": code}
        for t, code in (e if isinstance(e[0], tuple) else (e, None) for e in textes)], "fin": quand(fin), "roles": roles}
        for nom, textes, fin, roles in cas]}


def construire(publies: dict) -> dict:
    at = Atelier(publies)
    v = Enveloppes(at)
    cas_transit(v)
    cas_telephones(v)
    droits, documents = documents_droits(at)
    valides, refusees = confiances(at)
    attribuees, appartenances = attributions(at)
    identifies = [{"nom": n, "document": x, "attendu": a} for n, x, a in documents_identifiants(at)]
    return {
        "avertissement": "CLÉS JETABLES D'ESSAI, sans aucune valeur : ne jamais les utiliser hors de ces essais.",
        "protocole": "agent-bus/docs/PROTOCOLE-PASSERELLE.md", "v": 1, "maintenant": quand(0),
        "identites": {n: {"organisation": o, "cn": s.cn, "cert_pem": s.cert_pem, "cle_privee_jetable_pem": s.cle_pem}
                      for n, (o, s) in at.id.items()},
        "autorites_jetables": {o: {"cert_pem": x.pem, "cle_privee_jetable_pem": pem_cle(x.cle)}
                               for o, x in {**at.ac, "appareils-organisation-a": at.appareils_a}.items()},
        "confiances": valides, "confiances_refusees": refusees, "lecture_json": lectures(),
        "octets_signes": octets_signes(at), "droits": droits, "documents_droits": documents,
        "ouvertures": ouvertures(at), "autorisations": autorisations(at), "attributions": attribuees, "appartenances": appartenances,
        "preuves": [{"nom": n, "preuve": x, "attendu": a} for n, x, a in preuves(at)],
        "reglages": [{"nom": n, "document": x, "attendu": a} for n, x, a in documents_reglages(at)],
        "nominations": [{"nom": n, "document": x, "attendu": a} for n, x, a in documents_nominations(at)],
        "cles_ordres": [{"nom": n, "document": x, "attendu": a} for n, x, a in documents_cles_ordres(at)],
        "cles_accordees": cles_accordees(at), "identifiants": identifies, "numeros": numeros(at), "revocations": listes_revocation(at), "enveloppes": v.cas,
        "invitation": invitations(at), "confiance_appareil": confiances_d_appareil(at), "serveurs_mqtt": serveurs_mqtt(at),
        "vols": vols(at, publies), "pannes": pannes(at)}


if __name__ == "__main__":
    # « --neuf » : toutes les clés d'essai changent, à annoncer à ceux qui copient ce fichier.
    en_place = {} if "--neuf" in sys.argv or not SORTIE.exists() else json.loads(SORTIE.read_text(encoding="utf-8"))
    SORTIE.write_text(json.dumps(construire(en_place), ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(SORTIE)
