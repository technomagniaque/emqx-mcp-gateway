"""Organisation, zone et appareils fictifs pour essayer l'inscription de bout en bout, sans réseau."""
from __future__ import annotations

import hashlib
import base64
import json
from datetime import timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import attestation_outils as o
from federation_outils import MAINTENANT, Autorite, pem_cle
from mqtt_agent_bus.federation import attributions as at
from mqtt_agent_bus.federation import confiance_appareil as ca
from mqtt_agent_bus.federation import identifiants as idf
from mqtt_agent_bus.federation import invitation as inv
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import reglages as rg
from mqtt_agent_bus.federation.confiance import Confiance
from mqtt_agent_bus.federation.numeros import Identifiants
from mqtt_agent_bus.federation.preuves import preuve
from mqtt_agent_bus.inscription import attestation as aa
from mqtt_agent_bus.inscription.autorite import AutoriteAppareils
from mqtt_agent_bus.inscription.registre import Registre
from mqtt_agent_bus.inscription.service import Inscription, Reglages, signer_demande, signer_recuperation

ORG, ZONE, SERVEUR = "organisation-a", "zone-a", "https://passerelle.example:8443"


def b64(x: bytes) -> str:
    return base64.b64encode(x).decode()


def csr(cle, cn="nom-choisi-par-l-appareil") -> str:
    return (x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
            .sign(cle, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode())


def android(chaine) -> dict:
    return {"genre": "android", "donnees": chaine}


class Essai:
    def __init__(self, chemin=":memory:"):
        self.racine, self.appareils, self.autre = Autorite("racine a"), Autorite("appareils a"), Autorite("racine b")
        self.controleur = self.racine.signataire("controleur-zone-a")
        self.secours = self.racine.signataire("admin-organisation-a")
        self.chef_g = self.racine.signataire("souscontroleur-serveur-g")
        self.texte_confiance = l.ecrire_json({
            "v": 1, "certificats_revoques": [],
            "organisations": {ORG: {"ac_pem": self.racine.pem, "ac_appareils_pem": self.appareils.pem, "revoquee": False},
                              "organisation-b": {"ac_pem": self.autre.pem, "ac_appareils_pem": "", "revoquee": False}},
            "zones": {ZONE: {"organisations": [ORG], "criticite": "standard", "controleurs": {ORG: "claude@serveur-a"}},
                      "zone-b": {"organisations": ["organisation-b"], "criticite": "standard", "controleurs": {}}}})
        self.confiance = Confiance.lire(self.texte_confiance)
        self.attributions = at.Attributions()
        self.attribuer("serveur-g", telephones=["mobile-g1", "mobile-g2"], agents=["ia-g1"])
        self.attribuer("serveur-h", telephones=["mobile-h1"], agents=[])
        self.identifiants = Identifiants()
        self.telephone = o.Telephone()
        self.statut = {"entries": {}}
        self.registre, self.fermes = Registre(chemin), set[int]()       # numéros que le serveur MQTT refuse déjà
        self.service = self.demarrer()
        self.n = 0

    def demarrer(self, **kw) -> Inscription:
        reglages = Reglages(ORG, "Organisation A", {ZONE: "Zone A"},
                            ({"hote": "passerelle.example", "port": 8883, "chemin": "WAN_SANS_VPN", "priorite": 1},),
                            aa.Politique({o.PAQUET: frozenset({o.EMPREINTE})}, frozenset({aa.TEE, aa.STRONGBOX})))
        return Inscription(kw.get("registre", self.registre), kw.get("autorite") or
                           AutoriteAppareils(self.appareils.pem, pem_cle(self.appareils.cle)), reglages,
                           lambda: (self.confiance, self.attributions, self.identifiants), lambda: ([self.telephone.racine], self.statut), lambda: self.fermes)

    def attribuer(self, chef, *, telephones, agents, version=1):
        texte = l.ecrire_json({"v": 1, "zone": ZONE, "souscontroleur": f"{ORG}/{chef}", "mandats": {ORG: 1}, "version": version,
                               "emis": l.ecrire_date(MAINTENANT), "telephones": list(telephones), "agents": list(agents)})
        brut = at.signer_attribution(texte, [(ORG, self.controleur)])
        self.attributions = self.attributions.avec(at.verifier_attribution(brut, self.confiance, MAINTENANT))

    def declarer(self, remplaces=(), leves=(), suspendus=(), bloques=()):
        """Dernier document du contrôleur, avec l'accord du secours pour chaque numéro remis en service.

        ``remplaces`` : nom -> numéro valable ; ``leves`` et ``bloques`` : nom -> plus grand numéro mort."""
        remplaces, leves = dict(remplaces), dict(leves)
        textes = [l.ecrire_json({"v": 1, "organisation": ORG, "zone": ZONE, "machine": m, "brule": b, "valable": v})
                  for m, b, v in [*((m, n - 1, n) for m, n in remplaces.items()), *((m, n, 1) for m, n in leves.items())]]
        commun = {"v": 1, "organisation": ORG, "zone": ZONE, "version": 1, "emis": l.ecrire_date(MAINTENANT)}
        document = idf.signer_identifiants(l.ecrire_json({
            **commun, "groupe": None, "mandat": 1, "suspendus": list(suspendus), "preuves": [preuve(x) for x in textes],
            "brules": {**{m: n - 1 for m, n in remplaces.items()}, **leves, **dict(bloques)}}), self.controleur)
        reglages = rg.signer_reglages(l.ecrire_json({
            **commun, "levee": True, "ouverture": "sensible", "nomination": "secours", "seuil": 1,
            "successeur": "principal_et_administrateur", "vol": 1,
            "secours_partage": "deux_juges", "genres": ["phrase"],
            "administrateurs": {"cle-bureau": {"genre": "phrase", "cle": "0" * 64, "groupe": None}},
            "decisions": [hashlib.sha256(x.encode()).hexdigest() for x in textes]}), [self.racine.signataire(f"admin-{ORG}")])
        self.identifiants, ecartes = idf.en_vigueur([document], [reglages], self.confiance, MAINTENANT)
        assert ecartes == {}

    def revoquer(self, *empreintes, groupes=(), par="admin-organisation-a"):
        self.confiance = self.confiance.avec_revocations(ORG, par, empreintes, groupes)

    def demande(self, qui=None, quand=MAINTENANT, code=None, **plus) -> str:
        """Le contrôleur tire le code et n'envoie que l'identifiant public et K."""
        self.n += 1
        self.code = code or inv.nouveau_code()
        public, cle = inv.deriver_cle(self.code)
        confiee = plus.pop("confiance", None) or ca.reduire(self.texte_confiance, ZONE)
        groupe = plus.get("groupe", "principal")
        chef = plus.pop("controleur_groupe", None if groupe == "principal" else f"claude@{groupe}")
        if "sceau" not in plus:
            plus["sceau"] = b64(inv.sceau_confiance(inv.deriver_temoin(self.code), ORG, chef if chef is None or "@" in chef else None, confiee))
        return signer_demande(l.ecrire_json({
            "v": 1, "id": f"demande-{self.n:04}", "zone": ZONE, "type": "telephone", "groupe": "principal",
            "identifiant": "mobile-a1", "proprietaire": "", "emis": l.ecrire_date(quand), "duree_s": 3600,
            "invitation": public, "cle": b64(cle), "controleur_groupe": chef, "confiance": confiee, **plus}),
            qui or self.controleur)

    def inviter(self, qui=None, quand=MAINTENANT, **plus) -> dict:
        r = self.service.inviter(self.demande(qui, quand, **plus), quand)
        return {**r, "code": inv.afficher_code(self.code), "lien": inv.creer_lien(SERVEUR, self.code, r["ac"])}

    def recuperer(self, i, qui=None, quand=MAINTENANT, **plus) -> dict:
        return self.service.recuperer(signer_recuperation(l.ecrire_json({
            "v": 1, "zone": ZONE, "invitation": i["code"][:4], "emis": l.ecrire_date(quand), **plus}), qui or self.controleur), quand)

    def inviter_g(self, **plus) -> dict:
        return self.inviter(self.chef_g, **{"groupe": "serveur-g", "identifiant": None, **plus})

    def ouvrir(self, code, quand=MAINTENANT) -> dict:
        """Ce que fait l'appareil : la preuve du serveur est vérifiée avant de croire le contenu."""
        public, cle = inv.deriver_cle(inv.normaliser_code(code))
        r = self.service.ouvrir(l.ecrire_json({"v": 2, "id": public, "nonce": b64(b"n" * 32)}), quand)
        assert inv.preuve_serveur(cle, r["corps"]) == base64.b64decode(r["preuve"])
        corps = json.loads(r["corps"])
        assert corps["nonce"] == b64(b"n" * 32)
        ca.verifier_ouverture(r["corps"], inv.deriver_temoin(inv.normaliser_code(code)))
        return corps

    def corps_telephone(self, ouverture, cle_tls=None, cle_ordres=None, **plus) -> dict:
        self.cle_tls, self.cle_ordres = (c or ec.generate_private_key(ec.SECP256R1()) for c in (cle_tls, cle_ordres))
        defi = base64.b64decode(ouverture["defi"])
        return {"id": ouverture["id"], "defi": ouverture["defi"], "appareil": {"nom": "Téléphone d'essai"}, "cles": [
            {"role": "tls", "csr_pem": csr(self.cle_tls),
             "attestation": android(self.telephone.chaine(o.description("tls", defi=defi), cle=self.cle_tls))},
            {"role": "ordres",
             "attestation": android(self.telephone.chaine(o.description("ordres", defi=defi), cle=self.cle_ordres))}], **plus}

    def corps_agent(self, ouverture, cle=None) -> dict:
        self.cle_tls = cle or ec.generate_private_key(ec.SECP256R1())
        return {"id": ouverture["id"], "defi": ouverture["defi"], "appareil": {"nom": "Agent"},
                "cles": [{"role": "tls", "csr_pem": csr(self.cle_tls)}]}

    def requete(self, code, corps) -> str:
        texte = corps if isinstance(corps, str) else l.ecrire_json(corps)
        code = inv.normaliser_code(code)
        return l.ecrire_json({"corps": texte, "preuve": b64(inv.preuve_appareil(inv.deriver_cle(code)[1], texte)),
                              "temoin": b64(inv.temoin_appareil(inv.deriver_temoin(code), texte))})

    def inscrire(self, code, corps=None, quand=MAINTENANT) -> dict:
        return self.service.inscrire(self.requete(code, corps or self.corps_telephone(self.ouvrir(code, quand))), quand)

    def renouveler(self, cert_pem, roles=("tls", "ordres"), quand=MAINTENANT) -> dict:
        return self.service.renouveler(cert_pem, l.ecrire_json({"roles": list(roles)}), quand)


JOUR = timedelta(days=1)
