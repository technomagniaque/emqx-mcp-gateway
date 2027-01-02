"""``nommer-successeur`` : le contrôleur principal nomme son primaire et son secondaire, un administrateur confirme (contrat § 12 et § 15).

``documents/succession-<version>.json``. Une version sans l'accord qu'il lui faut n'est pas en vigueur : la suivante repart de la dernière qui l'est. L'outil ne propose aucun nom."""
from __future__ import annotations

import argparse
import re
from datetime import datetime
from pathlib import Path
from typing import Any, NamedTuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from . import administration as ad
from . import bloquer as bl
from . import documents as do
from . import lecture as l
from . import releve as rv
from . import sortie_etat as se
from . import vues
from .adresses import lire_adresse
from .confiance import Confiance
from .erreurs import ErreurFederation
from .identifiants import MAX_IDENTIFIANTS
from .numeros import PRINCIPAL, PRINCIPAL_SEUL, Reglages
from .preuves import empreinte_cle
from .reglages import ecrire_accords
from .reseau import maintenant_utc

VUE, RANGS = "succession.json", ("primaire", "secondaire")
_FICHIER = re.compile(r"succession-([1-9]\d{0,9})\.json")


class _Zone(NamedTuple):
    dossier: Path
    confiance: Confiance
    organisation: str
    zone: str
    reglages: Reglages
    identifiants: Any
    maintenant: datetime

    def juger(self, brut: str, confiance: Confiance | None = None) -> rv.Succession:
        """Comme une passerelle neuve, avec les réglages en vigueur ; à sa date, car le certificat du principal a pu expirer depuis."""
        s = rv.verifier_succession(brut, confiance or self.confiance, min(self.maintenant, rv.lire_succession(brut).emis), self.reglages,
                                   self.identifiants.juges(self.organisation, self.zone))
        if (s.organisation, s.zone) != (self.organisation, self.zone):
            raise ErreurFederation("document_deplace", f"cette succession est celle de {s.organisation}, zone {s.zone}")
        return s


class _Place(NamedTuple):
    version: int                  # dernière du dossier, en vigueur ou non
    corps: str | None             # de la dernière qui a tous ses accords : base de la suivante
    revoquees: tuple[int, ...]    # versions d'un signataire révoqué depuis
    perdue: bool                  # ``corps`` en vient : une passerelle neuve le refuse

    @property
    def base(self) -> str | None:
        return vues.base(self.corps, self.revoquees)


def _zone(dossier: Path, zone: str) -> _Zone:
    dossier, maintenant = dossier.expanduser().absolute(), maintenant_utc()
    confiance = vues.confiance_du_dossier(dossier, maintenant)
    organisation = vues.organisation_de(confiance, zone)
    deja = bl.signes(dossier, zone, organisation, confiance, maintenant)
    # Un blocage que la dernière version aurait oublié compte aussi : ici, trop bloquer ne coûte qu'un refus.
    corps = deja.corps and l.ecrire_json({**l.lire_objet(deja.corps, MAX_IDENTIFIANTS), "brules": deja.brules})
    juge = bl.jugement(corps, dossier, zone, confiance, maintenant)
    if juge is None:
        raise ErreurFederation("reglages_absents", f"{zone} n'a pas encore de réglages en vigueur : ils disent qui confirme un successeur")
    return _Zone(dossier, confiance, organisation, zone, juge.reglages[organisation, zone], juge, maintenant)


def en_place(z: _Zone) -> _Place:
    trouves = {int(m[1]): p for p in (z.dossier / "documents").glob("succession-*.json") if (m := _FICHIER.fullmatch(p.name))}
    corps, revoquees, derniere = None, list[int](), 0
    for version, chemin in sorted(trouves.items()):
        brut = do.lire_fichier(chemin, rv.MAX_DOCUMENT)
        try:
            s, revoquee = vues.relire(lambda c, brut=brut: z.juger(brut, c), z.confiance)
        except ErreurFederation as exc:
            if exc.code == "accord_manquant":
                continue
            raise
        if s.version != version:
            raise ErreurFederation("document_deplace", f"{chemin} : c'est la version {s.version}")
        if revoquee:
            revoquees.append(version)
        corps, derniere = do.corps_de(brut), version
    return _Place(max(trouves, default=0), corps, tuple(revoquees), derniere in revoquees)


def _exiger_sain(z: _Zone, nom: str) -> None:
    """Ni bloqué, ni écarté par une liste, ni déclaré volé, d'après ce dossier."""
    groupe = f"{z.organisation}/{PRINCIPAL}"
    if z.identifiants.nom_en_vigueur(z.zone, groupe, nom) is None or z.identifiants.suspendu(z.zone, groupe, nom):
        raise ErreurFederation("identifiant_perime", f"{nom} est bloqué ou suspendu dans {z.zone}")
    documents = z.dossier / "documents"
    if z.confiance.groupe_exclu(z.organisation, nom):
        raise ErreurFederation("certificat_revoque", f"{nom} est écarté par une liste de révocation")
    for p in sorted(documents.glob("vol-*.json")):
        accuse = rv.lire_vol(do.lire_fichier(p, rv.MAX_DOCUMENT)).accuse[0]
        if l.separer_numero(accuse)[0] == f"souscontroleur-{nom}":
            raise ErreurFederation("certificat_revoque", f"{nom} a été déclaré volé ({p.name})")


def _nouveau(z: _Zone, version: int, place: str | None, voulus: dict[str, str | None]) -> str:
    c = l.lire_objet(place, rv.MAX_CORPS) if place else {"v": 1, "organisation": z.organisation, "zone": z.zone, "primaire": None, "secondaire": None, "panne": None}
    for rang, adresse in voulus.items():
        c[rang] = {"nom": lire_adresse(adresse, rang).machine, "adresse": adresse} if adresse else None
    if c["primaire"] is None and c["secondaire"] is None:
        c["panne"] = None                          # sans successeur, plus de relais possible
    return l.ecrire_json({**c, "version": version, "emis": l.ecrire_date(z.maintenant)})


def _lire_corps(corps: str) -> rv.Succession:
    return rv.lire_succession(l.ecrire_json({"corps": corps, "signatures": [], "accords": []}))


def _seul(z: _Zone, s: rv.Succession) -> bool:
    return z.reglages.successeur == PRINCIPAL_SEUL and not (s.panne and s.panne.complet)


def en_clair(avant: rv.Succession | None, apres: rv.Succession) -> list[str]:
    lignes = []
    for rang in RANGS:
        x, y = (getattr(s, rang) if s else None for s in (avant, apres))
        mot = "inchangé" if x == y else f"avant : {x.nom if x else 'personne'}"
        lignes.append(f"{rang} : {f'{y.nom} ({y.adresse})' if y else 'PERSONNE'} ({mot})")
    if apres.primaire:
        lignes.append(f"Si le principal est déclaré volé, {apres.primaire.nom} prend sa place aussitôt" + (f", puis {apres.secondaire.nom} s'il est volé à son tour" if apres.secondaire else ""))
    else:
        lignes.append("Si le principal est volé ou perdu, seul son secours, hors ligne, pourra le remplacer")
    p = apres.panne
    lignes.append(f"Relais en cas de panne, recopié tel quel : après {int(p.delai.total_seconds())} s de silence constaté par {p.arbitre}, pour {int(p.duree.total_seconds())} s renouvelables, "
                  f"pouvoirs {'complets' if p.complet else 'limités'}" if p else "Relais en cas de panne : aucun" + (" (retiré avec le dernier successeur)" if avant and avant.panne else ""))
    return lignes


def _avertir(z: _Zone, s: rv.Succession) -> None:
    if _seul(z, s):
        print("ATTENTION : dans cette zone, le principal nomme seul (successeur : principal). Celui qui vole le principal peut nommer son complice avant que le vol soit déclaré ;\n"
              "   le complice prend alors la zone, et les zones partenaires refusent ensuite le vrai primaire. Le réglage le plus sûr demande un administrateur.")
    print(f"Contrôlé d'après ce dossier seulement ({z.dossier}) : un blocage ou un vol signé ailleurs n'y est pas connu.\n"
          "   Une liste qui révoque un certificat sans nommer sa machine ne se reconnaît pas ici.")


def _dire_a_relire(deja: _Place, s: rv.Succession) -> None:
    vues.dire_a_relire(deja.revoquees, deja.perdue, en_clair(None, s))
    if deja.revoquees:
        se.avertir("Le révoqué a pu nommer un complice, ou un arbitre à lui : ne garder un nom que si le propriétaire de la zone le confirme.", "   ")


def _dire_reste(z: _Zone, s: rv.Succession) -> None:
    if s.primaire is None:
        return
    if z.reglages.seuil < 2:
        print(f"NOMINATION PAS TERMINÉE : un seul secours suffit encore à changer les réglages de {z.zone}. Il en faut deux dès qu'il y a un primaire :\n"
              f"   mqtt-agent-bus admin reglages {z.zone} --regler seuil=2 …")
    print(f"Chaque successeur ({', '.join(x.nom for x in (s.primaire, s.secondaire) if x)}) a besoin de son propre secours, gardé hors ligne et à part des autres :\n"
          f"   mqtt-agent-bus admin demander secours {z.organisation} --numero … (un numéro par secours)")


def _voir_dans(a: argparse.Namespace, avertissements: list[str] | None) -> None:
    voulus: dict[str, str | None] = {r: getattr(a, r) for r in RANGS if getattr(a, r) is not None}
    if not voulus and not a.retirer or set(voulus) & set(a.retirer):
        raise ErreurFederation("champ_invalide", "--voir demande --primaire, --secondaire ou --retirer, un seul par rang. C'est à vous de nommer : l'outil ne propose personne")
    z = _zone(a.dossier, a.zone)
    deja = en_place(z)
    place = deja.corps
    corps = _nouveau(z, deja.version + 1, place, {**voulus, **dict.fromkeys(a.retirer)})
    avant, apres = _lire_corps(place) if place else None, _lire_corps(corps)
    rangs = [(getattr(s, r) if s else None) for s in (avant, apres) for r in RANGS]
    if rangs[:2] == rangs[2:] and not deja.perdue:
        raise ErreurFederation("rien_a_changer", "ces successeurs sont déjà en vigueur")
    # Les mêmes refus que la passerelle, dits avant de signer.
    pris = {x.machine for x in z.confiance.zone(z.zone).controleurs.values()} | {l.separer_numero(m)[0] for m in z.reglages.administrateurs}
    for x in filter(None, (apres.primaire, apres.secondaire)):
        if x.nom in pris:
            raise ErreurFederation("champ_invalide", f"{x.nom} est la machine d'un contrôleur, ou un administrateur : il ne peut pas être successeur")
        _exiger_sain(z, x.nom)
    vues.ecrire(z.dossier, VUE, deja.base, corps)
    lignes = en_clair(avant, apres)
    if avertissements is not None:
        _dire_a_relire(deja, apres)
        if _seul(z, apres):
            avertissements.append("ATTENTION : dans cette zone, le principal nomme seul (successeur : principal). Celui qui vole le principal peut nommer son complice avant que le vol soit déclaré ; le réglage le plus sûr demande un administrateur.")
        avertissements.append("Contrôlé d'après ce dossier seulement : un blocage ou un vol signé ailleurs n'y est pas connu. Une liste qui révoque un certificat sans nommer sa machine ne se reconnaît pas ici.")
        se.emettre_vue(
            "nommer-successeur",
            genre="brouillon",
            fichier=f"a-confirmer/{VUE}",
            empreinte=vues.sha(corps),
            differences=lignes,
            avertissements=avertissements,
            peremption=l.ecrire_date(z.maintenant + vues.VALABLE),
            accord_requis=not _seul(z, apres),
            caches=se.chemins_a_masquer(a),
        )
        return
    print(f"Successeurs du contrôleur principal de {z.zone}, version {apres.version} :\n   " + "\n   ".join(lignes))
    _dire_a_relire(deja, apres)
    _avertir(z, apres)
    print(f"empreinte de ce texte, pour le signer et rien d'autre :\n   --confirmer {vues.sha(corps)}")


def _voir(a: argparse.Namespace) -> None:
    if getattr(a, "etat", False):
        with se.collecter_avertissements() as avertissements:
            _voir_dans(a, avertissements)
    else:
        _voir_dans(a, None)


def _confirmer(a: argparse.Namespace) -> None:
    se.exiger_sans_etat_sur_confirmer(a)
    if a.identite is None or a.primaire or a.secondaire or a.retirer:
        raise ErreurFederation("champ_invalide", "--confirmer demande --identite, sans aucun nom : il signe ce que --voir a montré")
    z = _zone(a.dossier, a.zone)
    deja = en_place(z)
    base, corps = vues.lire_montree(z.dossier / "a-confirmer" / VUE, rv.MAX_CORPS, a.confirmer)
    s = _lire_corps(corps)
    vues.exiger_a_jour(base, deja.base, s.emis, z.maintenant)
    if (s.organisation, s.zone, s.version) != (z.organisation, z.zone, deja.version + 1):
        raise ErreurFederation("vue_depassee", "cette vue est celle d'une autre zone ou d'une autre version : refaire --voir")
    for x in filter(None, (s.primaire, s.secondaire)):
        _exiger_sain(z, x.nom)
    if _seul(z, s):                                # plus personne ne passe après : c'est le geste d'un humain
        ad.exiger_terminal()
        print("\n".join(en_clair(_lire_corps(deja.corps) if deja.corps else None, s)))
        _dire_a_relire(deja, s)
        _avertir(z, s)
        do.demander_oui("Nommer ces successeurs, sans l'accord d'un administrateur ?")
    signe = rv.signer_succession(corps, vues.controleur(a.identite, z.zone))
    complet = _complet(z, signe)
    _dire_etat(z, vues.ranger(z.dossier, f"succession-{s.version}.json", signe), s, complet)


def _complet(z: _Zone, brut: str) -> bool:
    try:
        z.juger(brut)
    except ErreurFederation as exc:
        if exc.code == "accord_manquant":
            return False
        raise
    return True


def _dire_etat(z: _Zone, chemin: Path, s: rv.Succession, complet: bool) -> None:
    if not complet:
        print(f"{chemin} : signé, pas encore en vigueur. Un administrateur de toute la zone lance :\n   mqtt-agent-bus admin accorder {chemin} --dossier {z.dossier} --cle …")
        return
    print(f"{chemin} : en vigueur dans ce dossier, à déposer dans la zone.")
    _dire_reste(z, s)


def accorder_succession(chemin: Path, dossier: Path, cle: Path | None) -> None:
    if cle is None:
        raise ErreurFederation("champ_invalide", "un successeur se confirme avec la clé d'un administrateur (--cle), pas avec un secours")
    brut = do.lire_fichier(chemin, rv.MAX_DOCUMENT)
    s, corps = rv.lire_succession(brut), do.corps_de(brut)
    z = _zone(dossier, s.zone)
    if _complet(z, brut):
        raise ErreurFederation("deja_accorde", f"{chemin} : aucune autre signature n'est attendue")
    deja = en_place(z)
    avant = _lire_corps(deja.corps) if deja.corps else None
    if avant and avant.version > s.version:
        raise ErreurFederation("document_depasse", f"{chemin} : la version {avant.version} est plus récente")
    for x in filter(None, (s.primaire, s.secondaire)):
        _exiger_sain(z, x.nom)
    print(f"Successeurs du contrôleur principal de {s.zone}, version {s.version}, du {s.emis:%Y-%m-%d %H:%M}. Ce que vous acceptez :\n   " + "\n   ".join(en_clair(avant, s)))
    _dire_a_relire(deja, s)
    print("Ne dites oui que si le propriétaire de la zone vous a annoncé ces noms lui-même : un principal volé les demanderait aussi.")
    do.demander_oui("Donner votre accord ?")
    ouverte = do.ouvrir_cle(cle.expanduser(), "Phrase de votre clé (rien ne s'affiche) : ")
    if empreinte_cle(ouverte.public_key()) not in z.identifiants.juges(z.organisation, z.zone):
        raise ErreurFederation("administrateur_inconnu", "cette clé n'est pas celle d'un administrateur de toute la zone, en règle dans les réglages en vigueur")
    objet = l.lire_objet(brut, rv.MAX_DOCUMENT)
    objet["accords"] += ecrire_accords(corps, [(ouverte.public_key(), ouverte.sign(rv.octets_succession(corps, accord=True), ec.ECDSA(hashes.SHA256())))])
    neuf = l.ecrire_json(objet)
    z.juger(neuf)
    ad.remplacer(chemin, neuf)                       # jamais à moitié écrit ; il ne fait que gagner une signature
    _dire_etat(z, chemin, s, True)


def ajouter_commandes(commandes: argparse._SubParsersAction) -> None:
    c = commandes.add_parser("nommer-successeur", help="sur la machine du contrôleur principal : nomme, change ou retire ses successeurs ; --voir, puis --confirmer")
    c.add_argument("zone")
    c.add_argument("--dossier", type=Path, required=True, help="dossier de la zone, avec confiance.json")
    c.add_argument("--identite", type=Path, help="dossier d'identité du contrôleur principal")
    for rang in RANGS:
        c.add_argument(f"--{rang}", metavar="AGENT@MACHINE", help=f"adresse du {rang}, un sous-contrôleur de la zone")
    c.add_argument("--retirer", action="append", default=[], choices=RANGS)
    quoi = c.add_mutually_exclusive_group(required=True)
    quoi.add_argument("--voir", action="store_true")
    quoi.add_argument("--confirmer", metavar="EMPREINTE")
    c.add_argument("--etat", action="store_true", help="avec --voir : une seule ligne de JSON sur la sortie standard")
    c.set_defaults(faire=lambda a: bl.faire(_voir if a.voir else _confirmer, a))
