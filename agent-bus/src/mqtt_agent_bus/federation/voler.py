"""``declarer-vol`` : écarter pour toujours le contrôleur principal, ou un successeur, dont la clé a été volée (contrat § 12 et § 15).

L'outil montre, une personne signe au terminal, et une passerelle en mémoire (``rejeu.py``) dit si les signatures suffisent. ``a-confirmer/vol-….json`` réunit les signatures ;
``documents/vol-<version>.json`` n'est écrit que lorsqu'une passerelle l'accepte."""
from __future__ import annotations

import argparse
import re
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from . import administration as ad
from . import bloquer as bl
from . import documents as do
from . import droits_admin as da
from . import lecture as l
from . import releve as rv
from . import vues
from .attributions import verifier_attribution
from .certificats import empreinte, lire_certificat
from .cles_ordres import verifier_cles_ordres
from .confiance import Confiance, Releve
from .configuration import MAX_CONFIGURATION
from .demandes import ecrire_tous
from .droits import MAX_DROITS, verifier_droits
from .erreurs import ErreurFederation
from .identifiants import MAX_IDENTIFIANTS, verifier_identifiants
from .membres import est_secours
from .nominations import verifier_nominations
from .preuves import empreinte_cle
from .reglages import ecrire_accords, verifier_reglages
from .rejeu import Rejeu
from .reseau import maintenant_utc
from .revocations import verifier_revocations

GARDER, LAISSER = "garder", "laisser"
_FICHIER = re.compile(r"vol-([1-9]\d{0,9})\.json")
INCOMPLET = ("vol_non_prouve", "second_juge_manquant")
VERIFIER: dict[str, Callable[..., Any]] = {"droits": verifier_droits, "identifiants": verifier_identifiants, "reglages": verifier_reglages, "revocations": verifier_revocations,
                                         "nominations": verifier_nominations, "attributions": verifier_attribution, "cles_ordres": verifier_cles_ordres}


class Cas:
    """Ce que le dossier dit aujourd'hui, jugé par une passerelle en mémoire."""

    def __init__(self, dossier: Path, zone: str, autres: Sequence[Path]):
        self.dossier, self.zone, self.maintenant = dossier.expanduser().absolute(), zone, maintenant_utc()
        self.dossiers = [self.dossier, *(d.expanduser().absolute() for d in autres)]
        self.rejeu = Rejeu(self.dossiers, self.maintenant)
        self.confiance, self.etat = self.rejeu.confiance, self.rejeu.etat
        self.organisation = vues.organisation_de(self.confiance, zone)
        lieu = f"{self.organisation}/{zone}"
        textes = self.etat.documents(f"successions/{lieu}")
        if not textes:
            raise ErreurFederation("succession_absente", f"{zone} n'a aucun successeur confirmé : une déclaration de vol ne servirait à rien. Un secours révoque le certificat volé "
                                                         "(liste de révocation), puis l'autorité de l'organisation en fait un neuf")
        self.texte = textes[0]
        self.succession = rv.lire_succession(self.texte)
        en_place = self.etat.identifiants(self.confiance, self.maintenant).reglages
        if (self.organisation, zone) not in en_place:
            raise ErreurFederation("reglages_absents", f"{zone} n'a pas de réglages en vigueur dans ce dossier : ils disent qui peut prouver un vol")
        self.reglages = en_place[self.organisation, zone]
        self.version = max((int(m[1]) for p in (self.dossier / "documents").glob("vol-*.json") if (m := _FICHIER.fullmatch(p.name))), default=0)

    def en_place(self) -> dict[str, tuple[str, str]]:
        """Empreinte -> (genre, texte) de ce qui compte aujourd'hui, quel que soit le signataire."""
        bruts = {brut for _, _, brut in self.etat.pieces()}
        return {rv.empreinte_du_corps(b): (genre, b) for p, b in self.rejeu.textes.items()
                if (genre := p.name.partition("-")[0]) not in ("vol", "succession") and b in bruts and self.vaut(self.confiance, genre, b)}

    def touches(self, v: rv.Vol) -> dict[str, tuple[str, str]]:
        """Ce que la déclaration ferait tomber ou laisserait à la merci d'un retard si elle ne gardait rien, et la table des passerelles signée au nom du contrôleur accusé : elle reste, mais elle est à relire."""
        apres = self.apres(replace(v, gardes=frozenset()))
        return {e: (genre, b) for e, (genre, b) in self.en_place().items() if not self.vaut(apres, genre, b) or self.laisse(apres, genre, b)
                or genre == "configuration" and any(cn == v.accuse[0] for cn, _ in rv.signataires(b))}

    def exiger_neuf(self, certificat: str) -> None:
        """Une déclaration du primaire seul, aux pouvoirs limités, peut encore être complétée par une autre, mieux prouvée."""
        if any(v.accuse[1] == certificat and niveau != rv.PRIMAIRE_LIMITE for niveau, v in self.etat.vols()):
            raise ErreurFederation("deja_declare", "ce certificat est déjà déclaré volé dans ce dossier")

    def apres(self, v: rv.Vol, niveau: str = rv.JUGES) -> Confiance:
        return self.etat.confiance(self.rejeu.locale, self.maintenant, plus=[(niveau, v)])

    def laisse(self, confiance: Confiance, genre: str, brut: str) -> bool:
        """Un retrait dont l'auteur n'a plus le rôle : non cité, une passerelle qui le reçoit tard le refuse, et il n'arrête aucun successeur."""
        lu = VERIFIER[genre](brut, confiance, self.maintenant) if genre in ("identifiants", "revocations") else None
        return bool(getattr(lu, "laisse", False) or getattr(lu, "laissee", False))

    def vaut(self, confiance: Confiance, genre: str, brut: str) -> bool:
        """Ce document compte-t-il sous cette confiance ? La table d'une passerelle reste en place quoi qu'il arrive (contrat § 5)."""
        if genre == "configuration":
            return True
        if genre == "retour":
            h = confiance.histoire(self.organisation, self.zone)
            return not rv.signe_par(brut, {e for r in confiance.releves for _, e in (r.accuse, *r.secours)}) or bool(h and h.rendu == rv.lire_retour(brut).certificat)
        try:
            VERIFIER[genre](brut, confiance, self.maintenant)
        except ErreurFederation:
            return False
        return True


def _releve(apres: Confiance, v: rv.Vol) -> Releve:
    return next(r for r in apres.releves if r.accuse == v.accuse and r.zone == v.zone)


def _accuse(c: Cas, nom: str) -> str:
    """CN de l'accusé."""
    if nom == f"controleur-{c.zone}":
        return nom
    origine = nom.removeprefix("souscontroleur-")
    if origine not in [x.nom for x in (c.succession.primaire, c.succession.secondaire) if x]:
        raise ErreurFederation("accuse_inconnu", f"{nom} n'est ni controleur-{c.zone}, ni un de ses successeurs. Un téléphone ou un agent volé s'arrête par « bloquer »")
    return f"souscontroleur-{origine}"


def _certificat(c: Cas, cn: str, fichier: Path | None) -> str:
    """Empreinte du certificat volé : celui du fichier donné, sinon le seul de ce nom qui a signé dans ce dossier."""
    if fichier is not None:
        cert = c.confiance.sans_revocation().verifier(do.lire_fichier(fichier.expanduser(), 8192), c.organisation, c.maintenant)
        if cert.cn != cn:
            raise ErreurFederation("certificat_inattendu", f"{fichier} est le certificat de {cert.cn}, pas de {cn}")
        return cert.empreinte
    trouves = {e for b in c.rejeu.admis.values() for n, e in rv.signataires(b) if n == cn}
    if len(trouves) != 1:
        raise ErreurFederation("certificat_introuvable" if not trouves else "certificat_ambigu",
                               f"{len(trouves)} certificat(s) de {cn} dans les documents de ce dossier : donner celui qui a été volé, par --certificat (sa clé n'est pas utile)")
    return trouves.pop()


def _secours(c: Cas) -> list[str]:
    """Certificats du secours qui part avec le principal, d'après les réglages signés de toutes ses zones."""
    connues = {l.lire_objet(do.corps_de(b), MAX_CONFIGURATION).get("zone") for p, b in c.rejeu.admis.items() if p.name.startswith("reglages-")}
    if manquent := sorted({n for n, z in c.confiance.zones.items() if c.organisation in z.organisations} - connues):
        raise ErreurFederation("zone_manquante", f"ce secours sert aussi à {', '.join(manquent)} : donner le dossier de chacune par --autre-zone, sinon elle perdrait ses réglages "
                                                 "et ses administrateurs")
    noms = (f"admin-{c.organisation}", f"admin-{c.organisation}-1")
    trouves = sorted({e for p, b in c.rejeu.admis.items() if p.name.startswith("reglages-") for n, e in rv.signataires(b) if n in noms})
    if not trouves:
        raise ErreurFederation("certificat_introuvable", f"aucun document de {' ou '.join(noms)} dans ces dossiers")
    return trouves


def juges_bloques(c: Cas, brut: str) -> list[str]:
    """Administrateurs, puis successeurs, que ce document bloque ou suspend."""
    d = l.lire_objet(do.corps_de(brut), MAX_IDENTIFIANTS)
    touches = {*d["brules"], *d["suspendus"]}
    administrateurs = {l.separer_numero(n)[0] for n in c.reglages.administrateurs}
    successeurs = {x.nom for x in (c.succession.primaire, c.succession.secondaire) if x}
    return [*sorted(touches & administrateurs), *sorted(touches & successeurs - administrateurs)]


def _successeurs_revoques(c: Cas, brut: str) -> list[str]:
    """Successeurs que cette liste écarterait une fois citée. Un certificat que ce dossier ne connaît pas en est peut-être un : il se montre aussi."""
    d = l.lire_objet(do.corps_de(brut), MAX_CONFIGURATION)
    connus = {e: l.separer_numero(cn.removeprefix("souscontroleur-"))[0] for b in c.rejeu.textes.values() for cn, e in rv.signataires(b) if cn.startswith("souscontroleur-")}
    vus = {e for b in c.rejeu.textes.values() for _, e in rv.signataires(b)}
    return [*sorted({x.nom for x in (c.succession.primaire, c.succession.secondaire) if x} & {*d["groupes"], *(connus.get(e) for e in d["revoques"])}),
            *(f"le certificat {e}, inconnu de ce dossier" for e in d["revoques"] if e not in vus)]


def gardables(gardes: Iterable[str], demandes: Collection[str], textes: Mapping[str, tuple[str, str]], vaut: Callable[[str, str, str], bool]) -> list[str]:
    """Celles qui auront un effet : une garde sans effet serait une promesse fausse, donc une erreur si elle a été demandée."""
    gardes = sorted(gardes)
    utiles = [e for e in gardes if vaut(e, *textes[e])]
    if perdues := [e for e in gardes if e in demandes and e not in utiles]:
        raise ErreurFederation("document_non_gardable", f"{perdues[0]} : aucune passerelle ne garderait ce document ({textes[perdues[0]][0]}) ; celui qui tient le rôle doit le signer de nouveau")
    return utiles


def _dire_retour(c: Cas, brut: str, corps: dict, e: str) -> str:
    """Qui avait rendu le rôle, et qui le tiendrait selon le choix."""
    def tenu(gardes: list[str]) -> str:
        r = c.apres(rv.lire_vol(rv.signer_vol(l.ecrire_json({**corps, "documents_gardes": gardes}), c.texte))).histoire(c.organisation, c.zone)
        return "PERSONNE" if r is None else f"le principal rendu, certificat {r.rendu[:24]}" if r.rendu else r.titulaire or "PERSONNE"
    x, seul = rv.lire_retour(brut), len(rv.signataires(brut)) == 1 and not l.lire_objet(brut, rv.MAX_DOCUMENT)["accords"]
    return (f"l'accusé a signé {'SEUL' if seul else 'avec un administrateur'} le retour du principal, version {x.version}, du {x.emis:%Y-%m-%d %H:%M}. Choisir : --retour garder, si ce retour était honnête : "
            f"{tenu([e])} tient le rôle ; ou --retour laisser, si l'accusé a pu y nommer un complice : {tenu([])} le tient")


def _corps(c: Cas, cn: str, a: argparse.Namespace) -> str:
    certificat = _certificat(c, cn, a.certificat)
    c.exiger_neuf(certificat)
    if a.viser_le_secours and cn != f"controleur-{c.zone}":
        raise ErreurFederation("champ_invalide", "le secours ne part qu'avec le contrôleur principal")
    vises = _secours(c) if a.viser_le_secours else []
    corps = {"v": 1, "organisation": c.organisation, "zone": c.zone, "version": c.version + 1, "emis": l.ecrire_date(c.maintenant), "succession": c.succession.empreinte,
             "accuse": {"cn": cn, "certificat": certificat}, "secours": vises, "documents_gardes": []}
    signes = c.touches(rv.lire_vol(rv.signer_vol(l.ecrire_json(corps), c.texte)))
    if inconnus := sorted(set(a.garder) - signes.keys()):
        raise ErreurFederation("document_inconnu", f"{inconnus[0]} n'est pas l'empreinte d'un document que cette déclaration fait tomber : elle les montre tous")
    gardes = set(a.garder) | {e for e, (genre, _) in signes.items() if genre == "reglages"}
    apres = c.apres(rv.lire_vol(rv.signer_vol(l.ecrire_json(corps), c.texte)))
    for e, (genre, brut) in signes.items():
        if genre == "retour" and e not in gardes:
            if a.retour is None:
                raise ErreurFederation("choix_requis", _dire_retour(c, brut, corps, e))
            if a.retour == GARDER:
                gardes.add(e)
        if genre != "identifiants" and not (genre == "revocations" and c.vaut(apres, genre, brut) and c.laisse(apres, genre, brut)):
            continue                                   # une liste de l'accusé ne se garde que par --garder
        juges = juges_bloques(c, brut) if genre == "identifiants" else _successeurs_revoques(c, brut)
        if juges and a.blocages is None and e not in a.garder:
            raise ErreurFederation("choix_requis", f"un texte signé par {' et '.join(cn for cn, _ in rv.signataires(brut))} a bloqué, suspendu ou révoqué {', '.join(juges)}, qui peut juger ou succéder. Texte {e}. "
                                                   "Choisir : --blocages laisser, rien n'est cité, tous les blocages de l'accusé tombent, les vrais aussi, et le successeur les refait ; ou "
                                                   "--blocages garder, ils restent tous, et ces noms-là avec")
        if a.blocages != LAISSER:
            gardes.add(e)
    seule = lambda e: rv.lire_vol(rv.signer_vol(l.ecrire_json({**corps, "documents_gardes": [e]}), c.texte))  # noqa: E731
    corps["documents_gardes"] = gardables(gardes, a.garder, signes, lambda e, genre, brut: c.vaut(c.apres(seule(e)), genre, brut))
    return l.ecrire_json(corps)


def dire_droits(c: Cas, brut: str) -> list[str]:
    corps = do.corps_de(brut)
    d = l.lire_objet(corps, MAX_DROITS)
    morts = da.signes(c.dossier, c.zone, d["avec"], c.confiance, c.maintenant).morts
    signees = {da._regle_de(o["texte"]) for o in d["ouvertures"]}
    muettes = {(s, r) for s, _, r in da._attente(corps, morts, c.dossier, c.confiance, c.organisation, c.maintenant)}
    return [f"   {da.en_clair(d, s, r)}\n         " + ("accord encore bon : le successeur recopie cette règle sans rien redemander" if (s, r) in signees - muettes else
                                                       "aucun accord d'administrateur valable : à relire") for s, _, r in da._lignes(d, c.organisation)]


def _tombe(c: Cas, genre: str, brut: str) -> list[str]:
    d = l.lire_objet(do.corps_de(brut), MAX_CONFIGURATION)
    if genre == "droits":
        return [f"droits avec {d['avec']} : échanges COUPÉS jusqu'à ce que le successeur les signe de nouveau. Règles :", *dire_droits(c, brut)]
    if genre == "identifiants":
        return [f"blocages : {m} ne sera plus bloqué" for m in sorted({*d["brules"], *d["suspendus"]})] or ["blocages : aucun n'était en cours"]
    if genre == "revocations":
        return [f"liste de révocation : {len(d['revoques'])} certificat(s) et {len(d['groupes'])} groupe(s) redeviennent acceptés, sauf si un secours les a aussi révoqués. "
                "Pour la garder, après avoir relu qui elle écarte : --garder, avec son empreinte", *(f"   {x}" for x in [*d["groupes"], *d["revoques"]])]
    return [f"{genre} : ne compte plus, à signer de nouveau"]


def dire_garde(c: Cas, genre: str, brut: str) -> list[str]:
    d = l.lire_objet(do.corps_de(brut), MAX_CONFIGURATION)
    if genre == "identifiants":
        noms = sorted({*d["brules"], *d["suspendus"]})
        return [f"blocages, version {d['version']} : restent bloqués {', '.join(noms) or 'aucun nom'}", *(["   si l'un d'eux l'a été par le voleur, le rendre ensuite par "
                                                                                                        f"« remplacer {c.zone} <nom> --lever »"] if noms else [])]
    if genre == "revocations":
        return [f"liste de révocation, version {d['version']} : restent écartés {len(d['revoques'])} certificat(s) et {len(d['groupes'])} groupe(s), jamais un contrôleur ni un secours",
                *(f"   {x}" for x in [*d["groupes"], *d["revoques"]]),
                *(f"   document qu'elle gardait et qu'elle ne garde plus : {x}" for x in d["documents_gardes"])]
    if genre == "configuration":
        return [f"table de {d['passerelle']}, version {d['version']} : la passerelle la garde en place, voleur compris s'il y a ajouté quelqu'un. À relire EN ENTIER et à signer de nouveau"]
    return [f"{genre}, version {d['version']}" + (f", zone {d['zone']}" if genre == "reglages" else f", avec {d['avec']}" if genre == "droits" else "")]


def _non_cite(c: Cas, apres: Confiance, genre: str, brut: str) -> list[str]:
    """Ce qu'il faut savoir d'un retrait qui reste sans que la déclaration le garde."""
    d = l.lire_objet(do.corps_de(brut), MAX_CONFIGURATION)
    ignores = sorted(apres.epargnes(c.organisation, c.zone) & {*d.get("brules", ()), *d.get("suspendus", ()), *d.get("groupes", ())})
    return ["   NON CITÉ : il compte encore, car son auteur n'est pas accusé, mais une passerelle qui le reçoit après le premier texte du successeur le refuse. --garder l'évite",
            *([f"   SANS EFFET sur {', '.join(ignores)}, qui peut succéder : un ancien titulaire n'arrête pas son remplaçant"] if ignores else []),
            *(["   un certificat de successeur, s'il est dans cette liste, n'est pas écarté non plus"] if genre == "revocations" else [])]


def _origine(c: Cas, v: rv.Vol, donne: Path | None) -> str:
    """D'où vient le certificat accusé. Refus s'il n'est connu ni du dossier, ni par un fichier donné."""
    vus = sorted((l.lire_objet(do.corps_de(b), MAX_CONFIGURATION)["emis"], p.name, x) for p, b in c.rejeu.textes.items() for x in rv.certificats_de(b) if empreinte(x) == v.accuse[1])
    if donne is not None:
        if _certificat(c, v.accuse[0], donne) != v.accuse[1]:
            raise ErreurFederation("certificat_inattendu", f"{donne} n'est pas le certificat que cette déclaration accuse")
        source, cert = f"donné par {donne.name}", lire_certificat(do.lire_fichier(donne.expanduser(), 8192))
    elif vus:
        source, cert = f"trouvé dans {vus[-1][1]}, du {vus[-1][0]}", vus[-1][2]
    else:
        raise ErreurFederation("certificat_introuvable", "le certificat accusé n'a rien signé dans ce dossier : le donner par --certificat, pour vérifier que c'est bien lui")
    return (f"{source}, valable du {cert.not_valid_before_utc:%Y-%m-%d} au {cert.not_valid_after_utc:%Y-%m-%d}"
            + ("" if donne else ".\n   S'il a été renouvelé depuis, ce n'est pas le bon : refaire en donnant le certificat volé par --certificat"))


def _exiger_connus(c: Cas, v: rv.Vol) -> None:
    """Rien de cité ne doit échapper à la personne qui signe."""
    connus = {e for b in c.rejeu.textes.values() for _, e in rv.signataires(b)}
    if v.secours - connus:
        raise ErreurFederation("secours_inconnu", "cette déclaration écarte un secours qui n'a rien signé dans ces dossiers (--autre-zone ?) : ne pas la signer")
    if inconnues := v.gardes - c.touches(v).keys():
        raise ErreurFederation("garde_inconnue", f"cette déclaration garde {len(inconnues)} document(s) que ces dossiers n'ont pas en vigueur, ou qu'elle ne touche pas (--autre-zone ?). "
                                                 f"Ne pas la signer sans les voir : {sorted(inconnues)[0]}")


def _montrer(c: Cas, v: rv.Vol, origine: str) -> None:
    apres = c.apres(v)
    r, zones = _releve(apres, v), sorted(n for n, z in c.confiance.zones.items() if v.organisation in z.organisations)
    print(f"DÉCLARATION DE VOL, version {v.version}, préparée le {v.emis:%Y-%m-%d %H:%M} UTC\n"
          f"   accusé : {v.accuse[0]}, certificat {v.accuse[1][:24]}, {origine}\n"
          f"   écarté POUR TOUJOURS, dans toutes les zones de {v.organisation} : {', '.join(zones)}")
    if v.du_principal:
        print(f"   prend sa place aussitôt : {r.titulaire}, à {r.adresse}" if r.titulaire else "   prend sa place : PERSONNE. Aucun successeur en règle : la zone ne pourra plus rien changer")
        if c.reglages.vol == 2:
            print("   si le primaire est seul à signer, ses pouvoirs seront limités : arrêter des téléphones et des agents, rien d'autre, jusqu'à la preuve d'un administrateur")
        accords = l.lire_objet(v.texte, rv.MAX_DOCUMENT)["accords"]
        print(f"   succession citée : version {v.succession.version}, du {v.succession.emis:%Y-%m-%d %H:%M}, " + ("confirmée par un administrateur" if accords else
              "signée par le principal SEUL : un voleur a pu y nommer son complice. Vérifier ce nom auprès du propriétaire"))
        print(f"   secours : {len(v.secours)} certificat(s) écarté(s) avec lui, {', '.join(sorted(x[:24] for x in v.secours))}" if v.secours else
              "   secours : aucun n'est écarté. Si la clé du sien a pu être volée avec lui, refaire avec --viser-le-secours")
    en_place = c.touches(v)
    tiennent = {e: x for e, x in en_place.items() if c.vaut(apres, *x)}
    for titre, dire, choisis in (("Ce qui RESTE, et qui serait tombé sans cette déclaration ou reste à relire :", dire_garde, tiennent), ("Ce qui TOMBE :", _tombe, {e: x for e, x in en_place.items() if e not in tiennent})):
        print(titre + ("" if choisis else " rien"))
        for e, (genre, brut) in sorted(choisis.items(), key=lambda x: x[1][0]):
            auteurs = [f"{cn}, certificat {x[:24]}" + (" (L'ACCUSÉ)" if x == v.accuse[1] else " (secours visé)" if x in v.secours else " (PAS le certificat accusé)")
                       for cn, x in rv.signataires(brut)]
            dit = dire(c, genre, brut) + (_non_cite(c, apres, genre, brut) if e in tiennent and e not in v.gardes and c.laisse(apres, genre, brut) else [])
            print("\n".join(f"   {x}" for x in dit) + f"\n      signé par {' et '.join(auteurs)}\n      empreinte : {e}")
    if v.du_principal and c.reglages.vol == 2:
        seul = c.apres(v, rv.PRIMAIRE_LIMITE)
        if tombes := [f"{genre}, version {l.lire_objet(do.corps_de(b), MAX_CONFIGURATION)['version']}" for genre, b in tiennent.values() if not c.vaut(seul, genre, b)]:
            print(f"ATTENTION, TOMBE si le primaire est SEUL à signer : {', '.join(tombes)}. Il faut qu'un administrateur ou deux secours signent aussi pour le garder")
    ecartes = {v.accuse[1], *v.secours}
    for p, exc in c.rejeu.refus.items():
        if not p.name.startswith(("vol-", "succession-")) and rv.signe_par(c.rejeu.textes[p], ecartes):
            print(f"Refusé par toute passerelle qui avait les textes précédents, donc ni gardé ni compté : {p.name} ({exc})")
    _dire_effaces(c, v)
    signes = max((l.date_utc(l.lire_objet(do.corps_de(b), MAX_CONFIGURATION)["emis"], "emis") for _, b in en_place.values()), default=None)
    if signes:
        print(f"Dernier document de l'accusé connu ici : {signes:%Y-%m-%d %H:%M} UTC. S'il en a publié d'autres depuis, les copier d'abord dans {c.dossier / 'documents'} : ce qu'ils disent "
              "n'est pas montré ici.")


def _dire_effaces(c: Cas, v: rv.Vol) -> None:
    """Noms qu'il a pu rendre au voleur : ils ne reviennent pas tout seuls."""
    if not v.du_principal:
        return
    deja = bl.signes(c.dossier, c.zone, c.organisation, c.confiance, c.maintenant, suite=False)          # déclarer un vol n'attend jamais
    derniers = l.lire_objet(deja.corps, MAX_IDENTIFIANTS)["brules"] if deja.corps else {}
    administrateurs = {l.separer_numero(n)[0] for n in c.reglages.administrateurs}
    lignes = [(m not in administrateurs, m, f"bloqué jusqu'au numéro {n} dans une version, disparu depuis. Le prochain « bloquer » du successeur le reprend tout seul")
              for m, n in deja.brules.items() if n > derniers.get(m, 0)]
    lignes += [(m not in administrateurs, m, f"suspendu dans une version, réactivé depuis. Si ce n'était pas voulu : « bloquer {c.zone} --suspendre {m} --voir » par le successeur")
               for m in deja.reactives]
    if lignes:
        print("À VÉRIFIER UN PAR UN, il a pu les rendre à dessein :\n   " + "\n   ".join(f"{m}{'' if pas_admin else ' (ADMINISTRATEUR)'} : {dit}" for pas_admin, m, dit in sorted(lignes)))


def _declarer(a: argparse.Namespace) -> None:
    ad.exiger_terminal()
    c = Cas(a.dossier, a.zone, a.autre_zone)
    corps = _corps(c, _accuse(c, a.accuse), a)
    texte = rv.signer_vol(corps, c.texte)
    v = rv.lire_vol(texte)
    chemin = c.dossier / "a-confirmer" / f"vol-{v.empreinte[:16]}.json"
    chemin.parent.mkdir(mode=0o700, exist_ok=True)
    ecrire_tous({chemin: texte})
    _montrer(c, v, _origine(c, v, a.certificat))
    autres = "".join(f" --autre-zone {d}" for d in c.dossiers[1:])
    if v.accuse[1] not in {e for b in c.rejeu.textes.values() for _, e in rv.signataires(b)}:
        autres += " --certificat <fichier.crt>"
    print(f"Pour l'instant, rien n'est signé et rien ne change. {_qui(c, v)}\nChacun, à son terminal, jamais sur la machine de l'accusé :\n"
          f"   mqtt-agent-bus admin accorder {chemin} --dossier {c.dossier}{autres} …")


def _qui(c: Cas, v: rv.Vol) -> str:
    if not v.du_principal:
        return "Il faut un secours (--secours) et un administrateur de toute la zone (--cle), ou deux secours."
    return ("Il faut un administrateur de toute la zone (--cle), ou deux secours qui ne sont pas visés (--secours)"
            + (", ou le primaire seul (--identite)" if c.reglages.vol == 3 or c.reglages.vol == 2 and not v.secours else "") + ".")


def _signer(c: Cas, v: rv.Vol, brut: str, a: argparse.Namespace) -> str:
    """Le même texte, avec une signature de plus. Une signature qui ne peut pas servir est refusée avant d'ouvrir la clé, sauf celle d'un administrateur."""
    objet, corps = l.lire_objet(brut, rv.MAX_DOCUMENT), do.corps_de(brut)
    if a.cle:
        cle = do.ouvrir_cle(a.cle.expanduser(), "Phrase de votre clé (rien ne s'affiche) : ")
        if empreinte_cle(cle.public_key()) not in c.etat.juges_du_vol(v, c.rejeu.locale, c.maintenant):
            raise ErreurFederation("administrateur_inconnu", "cette clé n'est pas celle d'un administrateur de toute la zone, en règle dans les réglages en vigueur")
        accord = ecrire_accords(corps, [(cle.public_key(), cle.sign(rv.octets_vol(corps, accord=True), ec.ECDSA(hashes.SHA256())))])
        if accord[0]["cle"] in [x["cle"] for x in objet["accords"]]:
            raise ErreurFederation("deja_accorde", "cette clé a déjà signé : il en faut une autre")
        return l.ecrire_json({**objet, "accords": [*objet["accords"], *accord]})
    dossier = (a.secours or a.identite).expanduser().absolute()
    if a.identite:
        primaire = c.succession.primaire
        cert = do.lire_fichier(dossier / f"souscontroleur-{primaire.nom}.crt", 8192) if primaire and (dossier / f"souscontroleur-{primaire.nom}.crt").exists() else None
        if cert is None or not v.du_principal:
            raise ErreurFederation("signataire_refuse", "seul le primaire peut signer avec son identité, et seulement contre le contrôleur principal")
        s = vues.controleur(dossier, c.zone)
    else:
        s = do._signataire(dossier)
        if not est_secours(s.cn, c.organisation):
            raise ErreurFederation("signataire_refuse", f"{s.cn} n'est pas un secours de {c.organisation}")
    if empreinte(lire_certificat(s.cert_pem)) in {v.accuse[1], *v.secours}:
        raise ErreurFederation("signataire_refuse", f"{s.cn} est visé par cette déclaration")
    if s.cn in [cn for cn, _ in v.signataires]:
        raise ErreurFederation("deja_accorde", f"{s.cn} a déjà signé : il faut une autre clé")
    return l.ecrire_json({**objet, "signatures": [*objet["signatures"], *l.lire_objet(rv.signer_vol(corps, v.texte, [s]), rv.MAX_DOCUMENT)["signatures"]]})


def accorder_vol(chemin: Path, dossier: Path, a: argparse.Namespace) -> None:
    bl.faire(lambda a: _accorder(chemin, dossier, a), a)


def _accorder(chemin: Path, dossier: Path, a: argparse.Namespace) -> None:
    ad.exiger_terminal()
    brut = do.lire_fichier(chemin, rv.MAX_DOCUMENT)
    v = rv.lire_vol(brut)
    if chemin.name != f"vol-{v.empreinte[:16]}.json":
        raise ErreurFederation("empreinte_differente", f"{chemin} : ce n'est pas le texte qui a été préparé, ou il est déjà complet")
    c = Cas(dossier, v.zone, a.autre_zone)
    if v.organisation != c.organisation:
        raise ErreurFederation("document_deplace", f"cette déclaration est celle de {v.organisation}")
    c.exiger_neuf(v.accuse[1])
    if v.version != c.version + 1 or v.succession.empreinte != c.succession.empreinte:
        raise ErreurFederation("vue_depassee", "une autre déclaration ou une autre succession est en vigueur depuis : refaire « declarer-vol »")
    _exiger_connus(c, v)
    _montrer(c, v, _origine(c, v, a.certificat))
    print("Ne dites oui que si vous avez vérifié ce vol vous-même : ceci ne s'annule pas.")
    do.demander_oui("Déclarer ce vol ?")
    neuf = _signer(c, v, brut, a)
    try:
        c.rejeu.recevoir("vol", neuf, c.maintenant)
    except ErreurFederation as exc:
        if exc.code not in INCOMPLET:
            raise
        ad.remplacer(chemin, neuf)                 # il ne fait que gagner une signature
        print(f"{chemin} : signé, mais cela ne suffit pas encore, rien ne change : {exc}.\n{_qui(c, v)}")
        return
    fini = vues.ranger(c.dossier, f"vol-{v.version}.json", neuf)
    print(f"{fini} : complet. Sans effet d'ici là : à déposer dans la zone et chez ses partenaires TOUT DE SUITE, avant tout autre document.")
    if v.du_principal and (r := _releve(c.etat.confiance(c.rejeu.locale, c.maintenant), v)).titulaire:
        print(f"Ensuite, sur sa machine, {r.titulaire} " + ("signe de nouveau ce qui est tombé, puis relit ce qui reste (--identite <son dossier>)." if r.complet else
              "n'a que des pouvoirs limités. Pour tout lui rendre, un administrateur refait « declarer-vol » et la signe."))


def ajouter_commandes(commandes: argparse._SubParsersAction) -> None:
    c = commandes.add_parser("declarer-vol", help="prépare et montre une déclaration de vol du contrôleur principal ou d'un successeur ; « accorder » la signe")
    c.add_argument("zone")
    c.add_argument("accuse", help="controleur-<zone>, ou le nom du successeur volé")
    c.add_argument("--dossier", type=Path, required=True, help="dossier de la zone, avec confiance.json et documents/")
    c.add_argument("--certificat", type=Path, help="certificat volé (.crt), si le dossier ne permet pas de le reconnaître")
    c.add_argument("--viser-le-secours", action="store_true", help="écarte aussi le secours du principal, volé avec lui")
    c.add_argument("--autre-zone", type=Path, action="append", default=[], metavar="DOSSIER", help="dossier d'une autre zone de l'organisation")
    c.add_argument("--garder", action="append", default=[], metavar="EMPREINTE", help="document de l'accusé à laisser en vigueur")
    c.add_argument("--blocages", choices=(GARDER, LAISSER), help="obligatoire si l'accusé a bloqué un administrateur ou un successeur")
    c.add_argument("--retour", choices=(GARDER, LAISSER), help="obligatoire si le successeur accusé avait rendu le rôle au principal")
    c.set_defaults(faire=lambda a: bl.faire(_declarer, a))
