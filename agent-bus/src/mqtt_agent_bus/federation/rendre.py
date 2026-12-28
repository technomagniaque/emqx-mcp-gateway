"""``rendre`` : rendre le rôle du principal à un certificat neuf, après un vol (contrat § 12 et § 15).

Même marche que ``declarer-vol`` : l'outil montre et prépare, des personnes signent au terminal, et une passerelle en mémoire dit si leurs signatures suffisent."""
from __future__ import annotations

import argparse
from collections.abc import Sequence
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from . import administration as ad
from . import bloquer as bl
from . import documents as do
from . import lecture as l
from . import releve as rv
from . import voler as vo
from . import vues
from .certificats import CertificatVerifie, empreinte, lire_certificat
from .confiance import Confiance, Releve
from .configuration import MAX_CONFIGURATION
from .demandes import ecrire_tous
from .erreurs import ErreurFederation
from .identifiants import MAX_IDENTIFIANTS
from .membres import est_secours
from .preuves import empreinte_cle
from .reglages import ecrire_accords


class Cas(vo.Cas):
    """Le dossier d'aujourd'hui, et ce qu'il deviendrait une fois le rôle rendu."""

    def __init__(self, dossier: Path, zone: str, autres: Sequence[Path]):
        super().__init__(dossier, zone, autres)
        trouve = self.confiance.histoire(self.organisation, zone)
        if trouve is None and bl.vols_du_principal(self.dossier, zone):
            raise ErreurFederation("vol_non_prouve", f"ce dossier contient un vol du contrôleur principal de {zone}, mais il n'est pas admis. S'il vise un secours, donner par --autre-zone "
                                                     "les mêmes dossiers que pour le déclarer ; sinon, recopier du dossier d'une passerelle ce qui manque ici")
        if trouve is None:
            raise ErreurFederation("retour_sans_vol", f"aucune déclaration de vol du contrôleur principal de {zone} n'est admise dans ce dossier : il n'y a rien à rendre")
        self.histoire: Releve = trouve
        self.version = max((int(p.stem.partition("-")[2]) for p in (self.dossier / "documents").glob("retour-*.json") if p.stem.partition("-")[2].isdigit()), default=0)

    def apres_retour(self, x: rv.Retour) -> Confiance:
        return self.etat.confiance(self.rejeu.locale, self.maintenant, rendus=[x])

    def changes(self, x: rv.Retour) -> dict[str, tuple[str, str]]:
        """Ce qui tomberait, ou resterait à la merci d'un retard, si ce retour ne gardait rien ; et les tables signées pendant l'intérim : elles restent, à relire."""
        nu = self.apres_retour(rv.lire_retour(rv.signer_retour(l.ecrire_json({**l.lire_objet(_texte(x), rv.MAX_CORPS), "documents_gardes": []}), [])))
        ici = {b for p, b in self.rejeu.textes.items() if p.parent == self.dossier / "documents"}          # la table d'une autre zone n'est pas à relire
        return {e: (genre, b) for e, (genre, b) in self.en_place().items() if genre != "retour" and (not self.vaut(nu, genre, b) or self.laisse(nu, genre, b)
                or genre == "configuration" and b in ici and any(cn.startswith("souscontroleur-") for cn, _ in rv.signataires(b)))}


def _texte(x: rv.Retour) -> str:
    return l.ecrire_json({"v": 1, "organisation": x.organisation, "zone": x.zone, "version": x.version, "emis": l.ecrire_date(x.emis), "certificat": x.certificat,
                          "documents_gardes": sorted(x.gardes)})


def _nouveau(c: Cas, fichier: Path | None, attendu: str | None = None) -> CertificatVerifie:
    """Le certificat à qui rendre le rôle : du principal, en règle, et dont la clé n'a jamais servi à un certificat volé ou précédent."""
    if fichier is not None:
        pem = do.lire_fichier(fichier.expanduser(), 8192)
    else:
        pem = next((s["cert_pem"] for b in c.rejeu.textes.values() for s in _signatures(b) if empreinte(lire_certificat(s["cert_pem"])) == attendu), None)
        if pem is None:
            raise ErreurFederation("certificat_introuvable", "le certificat à qui rendre le rôle n'a rien signé dans ce dossier : le donner par --certificat, pour vérifier que c'est bien lui")
    if empreinte(lire_certificat(pem)) in _accuses(c):
        raise ErreurFederation("certificat_revoque", "ce certificat est déclaré volé : il ne reprend jamais le rôle. Il en faut un neuf, avec une clé neuve")
    cert = c.confiance.verifier(pem, c.organisation, c.maintenant)
    if cert.cn != f"controleur-{c.zone}" or attendu not in (None, cert.empreinte):
        raise ErreurFederation("certificat_inattendu", f"certificat de {cert.cn}, {cert.empreinte[:24]} : ce n'est pas celui attendu pour controleur-{c.zone}")
    for ancien in (x for b in c.rejeu.textes.values() for x in rv.certificats_de(b)):
        e = empreinte(ancien)
        if e != cert.empreinte and (e in _accuses(c) or _cn(ancien) == cert.cn) and empreinte_cle(ancien.public_key()) == empreinte_cle(cert.cle):
            raise ErreurFederation("cle_deja_volee", f"ce certificat est neuf, mais sa clé est celle du certificat {e[:24]} : qui a volé cette clé reprendrait le rôle. Refaire « preparer » "
                                                     "dans un dossier vide, puis « certifier »")
    return cert


def _signatures(brut: str) -> list[dict]:
    d = l.lire_objet(brut, 2 * rv.MAX_DOCUMENT)
    return d.get("signatures") or [d]


def _cn(cert) -> str:
    from cryptography.x509.oid import NameOID

    return next((str(x.value) for x in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)), "")


def _accuses(c: Cas) -> set[str]:
    return {e for _, v in c.etat.vols() for e in (v.accuse[1], *v.secours)}


def _delicats(c: Cas, brut: str) -> list[str]:
    """Administrateurs, successeurs et machine du principal que ces blocages arrêtent."""
    d = l.lire_objet(do.corps_de(brut), MAX_IDENTIFIANTS)
    machines = {l.separer_numero(a.machine)[0] for a in c.confiance.zone(c.zone).controleurs.values()}
    return list(dict.fromkeys([*vo.juges_bloques(c, brut), *sorted({*d["brules"], *d["suspendus"]} & machines)]))


def _corps(c: Cas, a: argparse.Namespace) -> str:
    cert = _nouveau(c, a.certificat)
    if c.histoire.rendu == cert.empreinte:
        raise ErreurFederation("deja_rendu", "ce certificat tient déjà le rôle dans ce dossier")
    if int(c.maintenant.timestamp()) < c.histoire.moments[-1]:
        raise ErreurFederation("horloge_en_avance", f"la dernière déclaration est datée en avance : attendre {c.histoire.moments[-1] - int(c.maintenant.timestamp())} s")
    corps = {"v": 1, "organisation": c.organisation, "zone": c.zone, "version": c.version + 1, "emis": l.ecrire_date(c.maintenant), "certificat": cert.empreinte, "documents_gardes": []}
    lire = lambda gardes: rv.lire_retour(rv.signer_retour(l.ecrire_json({**corps, "documents_gardes": gardes}), []))  # noqa: E731
    changes, gardes = c.changes(lire([])), set(a.garder)
    if inconnus := sorted(gardes - changes.keys()):
        raise ErreurFederation("document_inconnu", f"{inconnus[0]} n'est pas l'empreinte d'un document que ce retour touche : l'outil les montre tous")
    for e, (genre, brut) in changes.items():
        if genre == "revocations":
            gardes.add(e)
        elif genre == "identifiants":
            delicats = _delicats(c, brut)
            if delicats and a.blocages is None and e not in a.garder:
                raise ErreurFederation("choix_requis", f"pendant l'intérim, {', '.join(delicats)} a été bloqué ou suspendu, et peut juger, succéder ou tenir le rôle. Texte {e}. Choisir : "
                                                       "--blocages garder, tous ces blocages sont cités ; ou --blocages laisser, aucun ne l'est, mais une passerelle qui les a déjà reçus les "
                                                       "garde : seul un remplacement les lève")
            if a.blocages != vo.LAISSER:
                gardes.add(e)
    corps["documents_gardes"] = vo.gardables(gardes, a.garder, changes, lambda e, genre, brut: c.vaut(c.apres_retour(lire([e])), genre, brut))
    return l.ecrire_json(corps)


def _montrer(c: Cas, x: rv.Retour, cert: CertificatVerifie) -> None:
    apres, h = c.apres_retour(x), c.histoire
    print(f"RETOUR DU PRINCIPAL, version {x.version}, préparé le {x.emis:%Y-%m-%d %H:%M} UTC\n"
          f"   reprend le rôle de {c.zone} : {cert.cn}, certificat {cert.empreinte}\n"
          f"   le rend : {h.titulaire or 'PERSONNE ne le tenait'}{'' if h.complet or not h.titulaire else ', aux pouvoirs limités'}\n"
          f"   restent écartés POUR TOUJOURS : {', '.join(sorted(e[:24] for e in _accuses(c)))}")
    connus = {empreinte(k) for b in c.rejeu.textes.values() for k in rv.certificats_de(b)}
    if absents := sorted(_accuses(c) - connus):
        print(f"ATTENTION : certificat(s) volé(s) absent(s) de ce dossier, dont la clé n'a pas pu être comparée à la neuve : {', '.join(e[:24] for e in absents)}. "
              "Vérifier que la clé neuve est née sur une machine sûre, par « preparer »")
    changes = c.changes(x)
    tiennent = {e: v for e, v in changes.items() if c.vaut(apres, *v)}
    for titre, dire, choisis in (("Ce qui RESTE de l'intérim :", vo.dire_garde, tiennent),
                                 ("Ce qui TOMBE, à signer de nouveau par le principal rendu :", _tombe, {e: v for e, v in changes.items() if e not in tiennent})):
        print(titre + ("" if choisis else " rien"))
        for e, (genre, brut) in sorted(choisis.items(), key=lambda v: v[1][0]):
            dit = dire(c, genre, brut)
            if e in tiennent and e not in x.gardes and c.laisse(apres, genre, brut):
                dit.append("   NON CITÉ : une passerelle qui le reçoit après le premier texte du principal rendu le refuse. --garder l'évite")
            print("\n".join(f"   {d}" for d in dit) + f"\n      signé par {' et '.join(f'{cn}, certificat {k[:24]}' for cn, k in rv.signataires(brut))}\n      empreinte : {e}")


def _tombe(c: Cas, genre: str, brut: str) -> list[str]:
    if genre == "droits":
        d = l.lire_objet(do.corps_de(brut), MAX_CONFIGURATION)
        return [f"droits avec {d['avec']} : échanges COUPÉS jusqu'à ce que le principal rendu les signe de nouveau, ou --garder. Règles :", *vo.dire_droits(c, brut)]
    return [f"{genre} : ne compte plus, à signer de nouveau" + (", ou --garder" if genre == "nominations" else "")]


def _qui(c: Cas) -> str:
    h = c.histoire
    seul = f"{h.titulaire or 'le contrôleur principal'} seul (--identite), ou " if h.complet else ""
    limite = f" ou {h.titulaire} (--identite)" if h.titulaire and not h.complet else ""
    return f"Il faut {seul}deux secours (--secours), ou un administrateur de toute la zone (--cle) avec un secours{limite}."


def _rendre(a: argparse.Namespace) -> None:
    ad.exiger_terminal()
    c = Cas(a.dossier, a.zone, a.autre_zone)
    texte = rv.signer_retour(_corps(c, a), [])
    x = rv.lire_retour(texte)
    chemin = c.dossier / "a-confirmer" / f"retour-{x.empreinte[:16]}.json"
    chemin.parent.mkdir(mode=0o700, exist_ok=True)
    ecrire_tous({chemin: texte})
    _montrer(c, x, _nouveau(c, a.certificat, x.certificat))
    print(f"Pour l'instant, rien n'est signé et rien ne change. {_qui(c)}\nChacun, à son terminal :\n"
          f"   mqtt-agent-bus admin accorder {chemin} --dossier {c.dossier}{''.join(f' --autre-zone {d}' for d in c.dossiers[1:])} --certificat <fichier.crt> …")


def _signer(c: Cas, x: rv.Retour, brut: str, a: argparse.Namespace) -> str:
    """Le même texte, avec une signature de plus. Une signature qui ne peut pas servir est refusée."""
    objet, corps = l.lire_objet(brut, rv.MAX_DOCUMENT), do.corps_de(brut)
    if a.cle:
        cle = do.ouvrir_cle(a.cle.expanduser(), "Phrase de votre clé (rien ne s'affiche) : ")
        if empreinte_cle(cle.public_key()) not in c.etat.identifiants(c.confiance, c.maintenant).juges(c.organisation, c.zone):
            raise ErreurFederation("administrateur_inconnu", "cette clé n'est pas celle d'un administrateur de toute la zone, en règle dans les réglages en vigueur")
        accord = ecrire_accords(corps, [(cle.public_key(), cle.sign(rv.octets_retour(corps, accord=True), ec.ECDSA(hashes.SHA256())))])
        if accord[0]["cle"] in [k["cle"] for k in objet["accords"]]:
            raise ErreurFederation("deja_accorde", "cette clé a déjà signé : il en faut une autre")
        return l.ecrire_json({**objet, "accords": [*objet["accords"], *accord]})
    s = vues.controleur(a.identite, c.zone) if a.identite else do._signataire(a.secours.expanduser().absolute())
    cert = c.confiance.verifier(s.cert_pem, c.organisation, c.maintenant)
    if c.confiance.role(cert, c.zone) is None if a.identite else not est_secours(s.cn, c.organisation):
        raise ErreurFederation("signataire_refuse", f"{s.cn} n'est ni un secours de {c.organisation}, ni celui qui tient le rôle aujourd'hui")
    if s.cn in [cn for cn, _ in rv.signataires(brut)]:
        raise ErreurFederation("deja_accorde", f"{s.cn} a déjà signé : il faut une autre clé")
    return l.ecrire_json({**objet, "signatures": [*objet["signatures"], *l.lire_objet(rv.signer_retour(corps, [s]), rv.MAX_DOCUMENT)["signatures"]]})


def accorder_retour(chemin: Path, dossier: Path, a: argparse.Namespace) -> None:
    bl.faire(lambda a: _accorder(chemin, dossier, a), a)


def _accorder(chemin: Path, dossier: Path, a: argparse.Namespace) -> None:
    ad.exiger_terminal()
    brut = do.lire_fichier(chemin, rv.MAX_DOCUMENT)
    x = rv.lire_retour(brut)
    if chemin.name != f"retour-{x.empreinte[:16]}.json":
        raise ErreurFederation("empreinte_differente", f"{chemin} : ce n'est pas le texte qui a été préparé, ou il est déjà complet")
    c = Cas(dossier, x.zone, a.autre_zone)
    if x.organisation != c.organisation:
        raise ErreurFederation("document_deplace", f"ce retour est celui de {x.organisation}")
    if x.version != c.version + 1 or int(x.emis.timestamp()) < c.histoire.moments[-1]:
        raise ErreurFederation("vue_depassee", "un autre retour ou une autre déclaration de vol est en vigueur depuis : refaire « rendre »")
    cert = _nouveau(c, a.certificat, x.certificat)
    if inconnues := sorted(x.gardes - c.changes(x).keys()):
        raise ErreurFederation("garde_inconnue", f"ce retour garde {len(inconnues)} document(s) que ce dossier n'a pas en vigueur, ou qu'il ne touche pas. Ne pas le signer sans les voir : {inconnues[0]}")
    _montrer(c, x, cert)
    print("Ne dites oui que si vous avez vérifié ce certificat auprès de la personne qui tient cette machine : il aura tous les pouvoirs sur la zone.")
    do.demander_oui("Lui rendre le rôle ?")
    neuf = _signer(c, x, brut, a)
    try:
        c.rejeu.recevoir("retour", neuf, c.maintenant)
    except ErreurFederation as exc:
        if exc.code != "retour_non_signe":
            raise
        ad.remplacer(chemin, neuf)
        print(f"{chemin} : signé, mais cela ne suffit pas encore, rien ne change : {exc}.\n{_qui(c)}")
        return
    fini = vues.ranger(c.dossier, f"retour-{x.version}.json", neuf)
    print(f"{fini} : complet. Sans effet d'ici là : à déposer dans la zone et chez ses partenaires.\n"
          "Ensuite, sur sa machine, le principal rendu signe TOUT DE SUITE un premier texte : jusque-là, celui qui tenait le rôle peut encore révoquer ou bloquer.\n"
          f"La succession en vigueur vient du principal volé : la relire et la signer de nouveau (« nommer-successeur {c.zone} … --voir »).")


def ajouter_commandes(commandes: argparse._SubParsersAction) -> None:
    c = commandes.add_parser("rendre", help="prépare et montre le retour du contrôleur principal, sur un certificat neuf, après un vol ; « accorder » le signe")
    c.add_argument("zone")
    c.add_argument("--dossier", type=Path, required=True, help="dossier de la zone, avec confiance.json et documents/")
    c.add_argument("--certificat", type=Path, required=True, help="certificat neuf du contrôleur principal (.crt)")
    c.add_argument("--autre-zone", type=Path, action="append", default=[], metavar="DOSSIER", help="si le vol visait un secours : dossier d'une autre zone de l'organisation")
    c.add_argument("--garder", action="append", default=[], metavar="EMPREINTE", help="document de l'intérim à laisser en vigueur")
    c.add_argument("--blocages", choices=(vo.GARDER, vo.LAISSER), help="obligatoire si un administrateur, un successeur ou le principal a été bloqué pendant l'intérim")
    c.set_defaults(faire=lambda a: bl.faire(_rendre, a))
