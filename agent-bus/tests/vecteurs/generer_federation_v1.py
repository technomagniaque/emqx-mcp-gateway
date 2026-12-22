"""Fabrique ``federation-v1.json`` : vecteurs partagés entre Python et Kotlin.

Les clés privées écrites dans ce fichier sont JETABLES : créées ici, pour ces essais, jamais utilisées ailleurs.
Chaque lancement en crée de nouvelles. Lancement (dans le conteneur d'essai, depuis ``agent-bus/``) :
``PYTHONPATH=src:tests python3 tests/vecteurs/generer_federation_v1.py``
"""
from __future__ import annotations

import base64
import json
from datetime import timedelta
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID
from federation_outils import DEBUT, MAINTENANT, Autorite, pem_cle

from mqtt_agent_bus.federation import attributions as at_
from mqtt_agent_bus.federation import droits as d
from mqtt_agent_bus.federation import enveloppe as e
from mqtt_agent_bus.federation import invitation as i
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import revocations as r
from mqtt_agent_bus.federation.certificats import Signataire, empreinte, lire_certificat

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

    def __init__(self) -> None:
        self.ac = {o: Autorite(f"AC jetable {o}") for o in (A, B, C)}
        self.appareils_a = Autorite("AC jetable appareils organisation-a", ec.SECP256R1())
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
            "connecteur_a_emis_par_b": (B, b.signataire("connecteur-zone-a")),
            "agent_revoque": (A, a.signataire("agent-vole")),
            "souscontroleur_principal": (A, a.signataire("souscontroleur-principal")),
            "type_inconnu": (A, a.signataire("robot-x")),
            "serveur_c": (C, c.signataire("agent-serveur-c")),
        }

    def s(self, nom: str) -> Signataire:
        return self.id[nom][1]

    def nom(self, nom: str) -> str:
        o, s = self.id[nom]
        return f"{o}/{s.cn}"

    def confiance(self, **remplace) -> dict:
        base = {
            "v": 1,
            "organisations": {A: {"ac_pem": self.ac[A].pem + self.appareils_a.pem, "revoquee": False},
                              B: {"ac_pem": self.ac[B].pem, "revoquee": False},
                              C: {"ac_pem": self.ac[C].pem, "revoquee": False}},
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
                          "sortie": list(sortie), "entree": list(entree), **plus})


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
        ("confirmation_en_plus", signer(base, "controleur_a", "telephone_a_ordres"), OK),
        ("confirmation_seule", signer(base, "telephone_a_ordres"), refus("droits_non_signes")),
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

    def liste(qui="admin_a", organisation=A, revoques=(vole,), emis=-3600, version=1, mandat=1, groupes=()) -> str:
        texte = l.ecrire_json({"v": 1, "organisation": organisation, "mandat": mandat, "version": version,
                               "emis": quand(emis), "revoques": list(revoques), "groupes": list(groupes)})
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


def confiances(at: Atelier) -> tuple[dict[str, str], list[dict]]:
    base = at.confiance()
    orgs, zones = base["organisations"], base["zones"]
    vole = empreinte(lire_certificat(at.s("agent_revoque").cert_pem))
    valides = {
        "complete": base, "sans_zone_b": {**base, "zones": {n: z for n, z in zones.items() if n != "zone-b"}},
        "telephone_a": at.confiance_appareil(),
        "agent_revoque": {**base, "certificats_revoques": [vole]},
        "organisation_a_revoquee": {**base, "organisations": {**orgs, A: {**orgs[A], "revoquee": True}}}}
    rsa_pem = _ac_rsa()
    refusees = [
        ("ac_partagee_par_deux_organisations", {**base, "organisations": {**orgs, C: orgs[B]}}, "ac_partagee"),
        ("zone_sans_organisation", {**base, "zones": {**zones, "zone-c": {**zones["zone-c"], "organisations": []}}},
         "champ_invalide"),
        ("zone_d_une_organisation_non_declaree", {**base, "organisations": {A: orgs[A], B: orgs[B]}},
         "organisation_inconnue"),
        ("certificat_ordinaire_comme_ac", {**base, "organisations": {**orgs, C: {
            "ac_pem": at.s("serveur_c").cert_pem, "revoquee": False}}}, "certificat_invalide"),
        ("ac_absente", {**base, "organisations": {**orgs, C: {"ac_pem": "rien", "revoquee": False}}},
         "certificat_invalide"),
        ("ac_avec_du_texte", {**base, "organisations": {**orgs, C: {
            "ac_pem": orgs[C]["ac_pem"] + "texte", "revoquee": False}}}, "certificat_invalide"),
        ("criticite_inconnue", {**base, "zones": {**zones, "zone-c": {**zones["zone-c"], "criticite": "faible"}}},
         "champ_invalide"),
        ("zones_en_liste", {**base, "zones": []}, "champ_invalide"),
        ("zone_en_texte", {**base, "zones": {**zones, "zone-c": "ouverte"}}, "champ_invalide"),
        ("ac_rsa", {**base, "organisations": {**orgs, C: {"ac_pem": rsa_pem, "revoquee": False}}}, "cle_refusee"),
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
        return i.PREFIXE_LIEN + base64.urlsafe_b64encode(texte_lien.encode()).decode().rstrip("=")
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
        ("prefixe_d_une_autre_action", lien(bon).replace("join", "quit"), "requete_invalide"),
        ("autre_schema", "https://join?d=e30", "requete_invalide")]
    return {
        "code": code, "code_affiche": i.afficher_code(code), "identifiant": ident, "secret": code[4:],
        "iterations": i.ITERATIONS, "cle_hex": cle.hex(), "corps": texte,
        "preuve_serveur": b64(i.preuve_serveur(cle, texte)), "preuve_appareil": b64(i.preuve_appareil(cle, texte)),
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


def construire() -> dict:
    at = Atelier()
    v = Enveloppes(at)
    cas_transit(v)
    cas_telephones(v)
    droits, documents = documents_droits(at)
    valides, refusees = confiances(at)
    attribuees, appartenances = attributions(at)
    return {
        "avertissement": "CLÉS JETABLES D'ESSAI, sans aucune valeur : ne jamais les utiliser hors de ces essais.",
        "protocole": "agent-bus/docs/PROTOCOLE-PASSERELLE.md", "v": 1, "maintenant": quand(0),
        "identites": {n: {"organisation": o, "cn": s.cn, "cert_pem": s.cert_pem, "cle_privee_jetable_pem": s.cle_pem}
                      for n, (o, s) in at.id.items()},
        "autorites_jetables": {o: {"cert_pem": x.pem, "cle_privee_jetable_pem": pem_cle(x.cle)}
                               for o, x in {**at.ac, "appareils-organisation-a": at.appareils_a}.items()},
        "confiances": valides, "confiances_refusees": refusees, "lecture_json": lectures(),
        "octets_signes": octets_signes(at), "droits": droits, "documents_droits": documents,
        "autorisations": autorisations(at), "attributions": attribuees, "appartenances": appartenances,
        "revocations": listes_revocation(at), "enveloppes": v.cas,
        "invitation": invitations(at)}


if __name__ == "__main__":
    SORTIE.write_text(json.dumps(construire(), ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(SORTIE)
