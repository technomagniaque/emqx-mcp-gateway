"""``revoquer`` (contrat § 15) : au poste d'un secours, une liste neuve qui redit toute la précédente. Une passerelle en mémoire la juge avant le « oui »."""
from __future__ import annotations

import argparse
import re
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID

from . import administration as ad
from . import documents as do
from . import lecture as l
from . import releve as rv
from . import vues
from .bloquer import faire
from .certificats import Signataire, empreinte, lire_certificat
from .confiance import Confiance
from .erreurs import ErreurFederation
from .identifiants import lire_identifiants
from .membres import PRINCIPAL, Type, est_secours, lire_cn
from .montrer import _Vue
from .reseau import maintenant_utc
from .revocations import MAX_EMPREINTES, Revocations, lire_revocations, signer_revocations
from .verifier import RENOUVELER, _propre

SIGNATAIRES = (Type.ADMIN, Type.CONTROLEUR, Type.SOUSCONTROLEUR)
Cle = tuple[str, str]              # ("certificat", empreinte) ou ("groupe", nom)


class Cas:
    """Le dossier d'aujourd'hui, et ce qu'il devient avec une liste de plus."""

    def __init__(self, dossiers: list[Path], maintenant: datetime, secours: Signataire, fichiers: Iterable[Path]):
        self.dossiers, self.maintenant, self.secours = dossiers, maintenant, secours
        self.vue = self._lire()
        self.confiance = self.vue.confiance
        self.organisation = next((o for o in self.confiance.organisations if est_secours(secours.cn, o)), "")
        if not self.organisation:
            raise ErreurFederation("signataire_refuse", f"{secours.cn} n'est pas un secours : révoquer pour toute l'organisation est son rôle")
        self.moi = self.confiance.verifier(secours.cert_pem, self.organisation, maintenant).empreinte
        self.certs = {empreinte(c): c for b in self.vue.r.textes.values() for c in rv.certificats_de(b)}
        for p in (*(p for d in dossiers for p in d.glob("*.crt")), *fichiers):
            try:
                c = lire_certificat(do.lire_fichier(p, 1 << 16))
            except (ErreurFederation, ValueError):
                continue
            self.certs[empreinte(c)] = c
        self.certs[self.moi] = lire_certificat(secours.cert_pem)
        miennes = self._miennes()
        self.derniere = max(miennes.values(), key=lambda x: (x.mandat, x.version), default=None)          # pour le numéro, même si elle ne compte plus
        self.miennes = [x for p, x in miennes.items() if p not in self.vue.tombes]

    def _lire(self) -> _Vue:
        v = _Vue(self.dossiers, self.maintenant)
        for p, exc in v.r.illisibles.items():
            v.r.fermer()
            raise ErreurFederation(exc.code, f"{p} : illisible. Il peut dire ce qui est déjà révoqué : le remplacer d'abord ({exc.message})")
        return v

    def _miennes(self) -> dict[Path, Revocations]:
        """Listes de ce secours, **admises** seulement : ce qui est repris ici repart sous sa vraie signature, un texte refusé peut mentir. Une liste à son nom et refusée arrête tout."""
        for p, exc in sorted(self.vue.r.refus.items()):
            if p.name.startswith("revocations-") and exc.code != "document_ancien" and rv.signataires(self.vue.r.textes[p])[0][0] == self.secours.cn:
                raise ErreurFederation("liste_non_admise", f"{p} se dit de {self.secours.cn}, mais une passerelle la refuse ({exc}). Rien n'en est repris : chercher d'où elle vient, puis la mettre à part")
        return {p: x for p, b in self.vue.en_place.items() if p.name.startswith("revocations-") and rv.signataires(b)[0][0] == self.secours.cn
                and (x := lire_revocations(b)).pour_zone is None and x.organisation == self.organisation}

    def nom(self, e: str) -> str:
        c = self.certs.get(e)
        return rv._noms([c])[0][0] if c else "certificat inconnu ici"

    def type(self, e: str) -> Type | None:
        try:
            return lire_cn(self.nom(e)).type
        except ErreurFederation:
            return None

    def gardes(self) -> tuple[str, ...]:
        """Documents que sa dernière liste en vigueur garde : la suivante les redit, sauf les identifiants d'un groupe remplacés ici."""
        d = max(self.miennes, key=lambda x: (x.mandat, x.version), default=None)
        if not d:
            return ()
        en_place = set(self.vue.en_place.values())
        remplaces = {
            rv.empreinte_du_corps(b)
            for p, b in self.vue.r.admis.items()
            if p.name.startswith("identifiants-") and b not in en_place and lire_identifiants(b).groupe is not None
        }
        return tuple(e for e in d.documents_gardes if e not in remplaces)

    def signer(self, cles: Iterable[Cle], gardes: Iterable[str]) -> str:
        tout, derniere = set(cles), self.derniere
        return signer_revocations(l.ecrire_json({
            "v": 1, "organisation": self.organisation, "mandat": derniere.mandat if derniere else 1, "version": derniere.version + 1 if derniere else 1,
            "emis": l.ecrire_date(self.maintenant), "pour_zone": None, "revoques": sorted(v for g, v in tout if g == "certificat"),
            "groupes": sorted(v for g, v in tout if g == "groupe"), "documents_gardes": sorted({*gardes, *self.gardes()})}), self.secours)

    def _appliquer_revocations(self, v: _Vue, liste: str) -> Confiance:
        v.r.recevoir("revocations", liste, self.maintenant)
        v.confiance = v.etat.confiance(v.r.locale, self.maintenant)
        gardes = set(lire_revocations(liste).documents_gardes)
        for p, b in v.r.admis.items():
            if not p.name.startswith("identifiants-"):
                continue
            d = lire_identifiants(b)
            if d.empreinte in gardes and b not in v.etat.documents("identifiants"):
                try:
                    v.r.recevoir("identifiants", b, self.maintenant)
                except ErreurFederation:
                    pass
        return v.confiance

    def apres(self, liste: str) -> tuple[Confiance, dict[Path, str]]:
        """Confiance avec cette liste, et textes qui comptaient et ne compteraient plus."""
        v = self._lire()
        try:
            self._appliquer_revocations(v, liste)
            return v.confiance, {p: b for p, b in v.en_place.items() if p not in v.tombes and v._refus(p, b)}
        finally:
            v.r.fermer()

    def rouvertures(self, liste: str, tombes: dict[Path, str]) -> dict[str, tuple[list[str], list[str], list[str], dict[str, list[str]], list[str]]]:
        """Par zone : (rouvertes_par_groupe, rouvertes_par_controleur, remplaçantes_coupées_par_groupe, {sous-contrôleur: [susp_perdues]}, susp_perdues_controleur)."""
        if not any(p.name.startswith("identifiants-") for p in tombes):
            return {}
        v = self._lire()
        try:
            conf_apres = self._appliquer_revocations(v, liste)
            ident_avant = self.vue.identifiants
            ident_apres = v.etat.identifiants(conf_apres, self.maintenant)
            attrs = self.vue.etat.attributions(self.confiance, self.maintenant).documents
        finally:
            v.r.fermer()
        # Par zone : rouvertes_grp, rouvertes_ctrl, coupees_grp, susp_grp, susp_ctrl
        par_zone: dict[str, tuple[set[str], set[str], dict[str, str], dict[str, set[str]], set[str]]] = {}
        for p, b in sorted(tombes.items()):
            if not p.name.startswith("identifiants-"):
                continue
            d = lire_identifiants(b)
            r_grp, r_ctrl, c_grp, s_grp, s_ctrl = par_zone.setdefault(d.zone, (set(), set(), {}, {}, set()))
            if d.groupe is not None:
                attr = attrs.get((d.zone, f"{d.organisation}/{d.groupe}"))
                membres = frozenset((*attr.telephones, *attr.agents)) if attr else frozenset()
            else:
                membres = None
            cibles = sorted({*d.brules, *(pr.machine for pr in d.preuves)})
            for m in cibles:
                if membres is not None:
                    if m not in membres:
                        continue
                    gr = f"{d.organisation}/{d.groupe}"
                else:
                    gr = next((k[1] for k, a in attrs.items() if k[0] == d.zone and k[1].startswith(f"{d.organisation}/")
                               and m in (*a.telephones, *a.agents)), f"{d.organisation}/{PRINCIPAL}")
                b_avant = ident_avant.brule(d.zone, gr, m)
                n_avant, n_apres = ident_avant.numero(d.zone, gr, m), ident_apres.numero(d.zone, gr, m)
                if b_avant > 0 and n_apres is not None and (n_avant is None or n_apres < n_avant):
                    nom_b = m if b_avant == 1 else f"{m}.r{b_avant}"
                    (r_grp if d.groupe is not None else r_ctrl).add(nom_b)
                elif n_avant is not None and n_apres is None:
                    nom_v = ident_avant.nom_en_vigueur(d.zone, gr, m) or m
                    if d.groupe is not None:
                        c_grp.setdefault(m, nom_v)
                    else:
                        r_ctrl.add(nom_v)
            for m in sorted(d.suspendus):
                if membres is not None:
                    if m not in membres:
                        continue
                    gr = f"{d.organisation}/{d.groupe}"
                else:
                    gr = next((k[1] for k, a in attrs.items() if k[0] == d.zone and k[1].startswith(f"{d.organisation}/")
                               and m in (*a.telephones, *a.agents)), f"{d.organisation}/{PRINCIPAL}")
                if ident_avant.suspendu(d.zone, gr, m) and not ident_apres.suspendu(d.zone, gr, m) and ident_apres.numero(d.zone, gr, m) is not None:
                    if d.groupe is not None:
                        s_grp.setdefault(d.groupe, set()).add(m)
                    else:
                        s_ctrl.add(m)
        return {
            z: (sorted(rg), sorted(rc), sorted(cg), {g: sorted(ms) for g, ms in sorted(sg.items()) if ms}, sorted(sc))
            for z, (rg, rc, cg, sg, sc) in sorted(par_zone.items()) if rg or rc or cg or sg or sc
        }

    def ecarte(self, confiance: Confiance, e: str) -> bool:
        try:
            confiance.verifier(self.certs[e].public_bytes(serialization.Encoding.PEM).decode(), self.organisation, self.maintenant)
        except ErreurFederation as exc:
            return exc.code in ("certificat_revoque", "groupe_revoque")
        return False

    def controleur_tombe(self, apres: Confiance, zone: str, tombes: dict[Path, str]) -> bool:
        """Vrai si le document du contrôleur de ``zone`` tombe avec cette révocation, ou si le certificat de son contrôleur est écarté."""
        if any(p.name.startswith("identifiants-") and (d := lire_identifiants(b)).organisation == self.organisation
               and d.zone == zone and d.groupe is None for p, b in tombes.items()):
            return True
        for e, cert_x in self.certs.items():
            try:
                pem = cert_x.public_bytes(serialization.Encoding.PEM).decode()
                verif = self.confiance.verifier(pem, self.organisation, self.maintenant)
            except ErreurFederation:
                continue
            if self.confiance.role(verif, zone) is not None and self.ecarte(apres, e):
                return True
        return False

    def rouvertes(self, confiance: Confiance, tombes: dict[Path, str]) -> tuple[dict[Cle, Revocations], dict[Cle, Revocations]]:
        """Révocations que les listes tombées portaient seules : (à recopier, dont l'effet ne peut pas être vérifié ici). Recopier donnerait à celles d'un sous-contrôleur
        ou d'un intérimaire un effet qu'elles n'avaient pas hors de son groupe : elles ne le sont que si le certificat est là, et bien écarté aujourd'hui."""
        disent = {(g, v) for (o, s, _), x in confiance.listes.items() if o == self.organisation and x.agit and not x.limitee and lire_cn(s).type is not Type.SOUSCONTROLEUR
                  for g, vs in (("certificat", x.revoques), ("groupe", x.groupes)) for v in vs}
        a_redire, douteuses = dict[Cle, Revocations](), dict[Cle, Revocations]()
        for b in (b for p, b in tombes.items() if p.name.startswith("revocations-")):
            x, type_ = lire_revocations(b), lire_cn(rv.signataires(b)[0][0]).type
            if x.organisation != self.organisation:
                continue
            for cle in [("certificat", v) for v in x.revoques] + [("groupe", v) for v in x.groupes]:
                if cle in disent:
                    continue
                if cle[0] == "certificat" and cle[1] in self.certs:
                    if self.ecarte(self.confiance, cle[1]):        # une liste sans effet, comme celle d'un contrôleur contre un secours, n'en gagne pas un
                        a_redire[cle] = x
                else:
                    (douteuses if type_ is Type.SOUSCONTROLEUR else a_redire)[cle] = x
        return a_redire, douteuses


def _cible(texte: str) -> tuple[str, Path | None]:
    if re.fullmatch(r"[0-9a-f]{64}", texte):
        return texte, None
    chemin = Path(texte).expanduser()
    return empreinte(lire_certificat(do.lire_fichier(chemin, 1 << 16))), chemin


def _dire(c: Cas, cle: Cle) -> str:
    return f"tout le groupe {cle[1]}, certificats futurs compris" if cle[0] == "groupe" else f"{c.nom(cle[1])}, certificat {cle[1]}"


def _exiger_les_deux(c: Cas, cibles: set[str], deja: set[str], un_seul: bool) -> None:
    """Une passerelle a deux certificats : en laisser un la laisserait en service."""
    for e in sorted(cibles):
        if c.type(e) is not Type.PASSERELLE:
            continue
        freres = {k for k, x in c.certs.items() if k != e and c.nom(k) == c.nom(e) and x.not_valid_after_utc > c.maintenant}
        if (reste := sorted(freres - cibles - deja)) and not un_seul:
            raise ErreurFederation("second_certificat", f"{c.nom(e)} a aussi le certificat {reste[0]} : l'ajouter, ou --un-seul si c'est voulu")
        if not freres:
            print(f"ATTENTION : une passerelle a DEUX certificats, et un seul de {c.nom(e)} est connu ici. Donner aussi l'autre, sinon elle reste en service.")


def _dire_document(p: Path, brut: str) -> str:
    d = l.lire_objet(do.corps_de(brut), 1 << 21)
    dit = f"   {p.name}, signé le {d['emis']} par {' et '.join(cn for cn, _ in rv.signataires(brut))}\n      empreinte : {rv.empreinte_du_corps(brut)}"
    return dit + ("\n      ATTENTION : les blocages qu'il porte tombent avec lui, une machine volée redeviendrait valable" if p.name.startswith("identifiants-") else "")


def _revoquer(a: argparse.Namespace) -> None:
    ad.exiger_terminal()
    dossiers = [d.expanduser().absolute() for d in (a.dossier, *a.autre_zone)]
    lues = [_cible(x) for x in a.cibles]
    if not lues and not a.groupe:
        raise ErreurFederation("rien_a_changer", "donner un certificat, une empreinte ou --groupe")
    c = Cas(dossiers, maintenant_utc(), do._signataire(a.secours.expanduser().absolute()), [p for _, p in lues if p])
    try:
        texte = _preparer(c, {e for e, _ in lues}, a)
        do.demander_oui("DÉFINITIF : aucune commande ne l'annule. Révoqué par erreur, un membre a besoin d'un nouveau certificat. Révoquer ?")
        version = lire_revocations(texte).version
        agents = sorted({c.nom(e).removeprefix("agent-") if e in c.certs else "<machine>" for e, _ in lues if e not in c.certs or c.nom(e).startswith("agent-")})
        fini = vues.ranger(dossiers[0], f"revocations-{c.secours.cn}-{version}.json", texte)
    finally:
        c.vue.r.fermer()
    print(f"{fini} : signé. Sans effet d'ici là : à déposer dans la zone TOUT DE SUITE (« deposer »), puis chez les partenaires, et à copier dans le dossier de chaque zone.\n{RENOUVELER}")
    if agents:
        print("ATTENTION, si c'est un agent : le serveur MQTT de sa zone ne connaît que les NOMS. Jusqu'à la fin de son certificat, il y lit encore son courrier, sauf si son contrôleur le bloque aussi :\n   "
              + "\n   ".join(f"bloquer <zone> {m} --voir" for m in agents))


def _serie_et_version(p: Path, brut: str) -> tuple[tuple[object, ...], tuple[int, int]]:
    corps = l.lire_objet(do.corps_de(brut), 1 << 21)
    signataires = tuple(sorted(cn for cn, _ in rv.signataires(brut)))
    serie = (
        p.name.partition("-")[0],
        corps.get("organisation"),
        corps.get("zone", corps.get("pour_zone")),
        corps.get("groupe") or corps.get("souscontroleur") or corps.get("avec") or "",
        signataires,
    )
    return serie, (int(corps.get("mandat", 0)), int(corps.get("version", 0)))


def _preparer(c: Cas, cibles: set[str], a: argparse.Namespace) -> str:
    if c.moi in cibles:
        raise ErreurFederation("signataire_refuse", "un secours ne se révoque pas lui-même : il faut deux autres secours")
    deja: set[Cle] = {(g, v) for x in c.miennes for g, vs in (("certificat", x.revoques), ("groupe", x.groupes)) for v in vs}
    neuves: set[Cle] = {("certificat", e) for e in cibles} | {("groupe", g) for g in a.groupe}
    if neuves <= deja and not a.garder:
        raise ErreurFederation("rien_a_changer", "la dernière liste de ce secours le dit déjà")
    _exiger_les_deux(c, cibles, {v for g, v in deja if g == "certificat"}, a.un_seul)
    a_redire, douteuses = c.rouvertes(*c.apres(c.signer(deja | neuves, ())))
    if inconnues := sorted(set(a.laisser_tomber) - {v for _, v in a_redire}):
        raise ErreurFederation("revocation_inconnue", f"{inconnues[0]} n'est pas une révocation que cette liste ferait tomber : l'outil les montre toutes")
    redites = {k for k in a_redire if k[1] not in a.laisser_tomber}
    tout = deja | neuves | redites
    if sum(g == "certificat" for g, _ in tout) > MAX_EMPREINTES:
        raise ErreurFederation("trop_gros", f"plus de {MAX_EMPREINTES} certificats dans une liste : remplacer l'autorité, ou révoquer par groupe")
    _, tombes = c.apres(c.signer(tout, ()))
    documents = {rv.empreinte_du_corps(b): p for p, b in tombes.items() if not p.name.startswith("revocations-")}
    gardables = dict(documents)
    series_tombes: dict[tuple[object, ...], tuple[int, int]] = {}
    for p, b in tombes.items():
        if not p.name.startswith("revocations-"):
            s, ver = _serie_et_version(p, b)
            series_tombes[s] = max(ver, series_tombes.get(s, ver))
    for p, b in c.vue.r.admis.items():
        if p.name.startswith("revocations-"):
            continue
        emp = rv.empreinte_du_corps(b)
        if emp in gardables:
            continue
        s, ver = _serie_et_version(p, b)
        if (max_v := series_tombes.get(s)) is not None and ver < max_v:
            gardables[emp] = p
    if inconnus := sorted(set(a.garder) - gardables.keys()):
        raise ErreurFederation("document_inconnu", f"{inconnus[0]} n'est pas l'empreinte d'un document que cette liste ferait tomber : l'outil les montre tous")
    texte = c.signer(tout, a.garder)
    apres, tombes = c.apres(texte)
    x = lire_revocations(texte)
    dites = [f"LISTE DE RÉVOCATION de {c.secours.cn}, version {x.version}, pour toute l'organisation {c.organisation}", "À révoquer :"]
    for cle in sorted(neuves):
        dites.append("   " + _dire(c, cle))
        if cle[0] == "groupe":
            if not any(cle[1] in (n.value for n in x.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)) or c.nom(e).removeprefix("souscontroleur-") == cle[1] for e, x in c.certs.items()):
                dites.append("      aucun certificat de ce groupe dans ce dossier : vérifier le nom, une erreur ne révoquerait personne")
            continue
        type_ = c.type(cle[1])
        if cle[1] in c.certs and not c.ecarte(apres, cle[1]):
            dites.append("      PAS ENCORE RÉVOQUÉ : il faut la même révocation par un autre secours, et aucun des deux ne peut être lui" if type_ is Type.ADMIN else
                         "      RESTE VALABLE malgré cette liste : ce certificat n'est pas reconnu comme celui d'un membre de l'organisation")
        elif cle[1] not in c.certs:
            dites.append("      certificat absent de ce dossier : vérifier l'empreinte, une erreur ne révoquerait personne. Son effet n'est pas montré ici")
        if type_ is Type.CONTROLEUR:
            dites.append("      s'il est VOLÉ, utiliser plutôt « declarer-vol » : révoquer ne passe pas le rôle à un successeur")
        if type_ is Type.SOUSCONTROLEUR:
            dites.append("      s'il a fait un intérim, la liste qu'il a signée pendant ce temps n'est pas forcément dans ce dossier : la récupérer d'abord")
    dites.append(f"Redit de ses listes précédentes : {len(deja)} révocation(s)")
    if c.gardes():
        noms = {rv.empreinte_du_corps(b): p.name for p, b in c.vue.r.textes.items()}
        dites.append("Documents GARDÉS EN VIGUEUR par ses listes précédentes, malgré la révocation de leur signataire, et redits ici :")
        dites += [f"   {noms.get(e, 'document absent de ce dossier')}, empreinte {e}" for e in c.gardes()]
    for titre, choisies in (("Révocations d'un signataire révoqué, RECOPIÉES pour qu'elles durent (s'il est un voleur : --laisser-tomber, une par une) :", redites),
                            ("Révocations ABANDONNÉES à votre demande, ces membres redeviennent valables si aucune autre liste ne les écarte :", a_redire.keys() - redites),
                            ("NON RECOPIÉES, leur certificat n'est pas ici et leur effet ne se vérifie pas ; pour en garder une, donner aussi son .crt ou son empreinte :", douteuses.keys() - tout)):
        if choisies:
            dites.append(titre)
            dites += [f"   {_dire(c, k)}, révoqué le {(a_redire | douteuses)[k].emis:%Y-%m-%d %H:%M} UTC" + (
                "\n      si c'est celui d'un secours, cette liste compte pour une des deux voix" if k in redites and k[0] == "certificat" and k[1] not in c.certs else "") for k in sorted(choisies)]
    perdus = sorted((p, b) for p, b in tombes.items() if not p.name.startswith("revocations-"))
    dites.append("Documents qui ne compteront plus, à signer de nouveau, ou à garder s'ils sont honnêtes (--garder <empreinte>) :" + ("" if perdus else " aucun"))
    dites += [_dire_document(p, b) for p, b in perdus]
    for z, (r_grp, r_ctrl, c_grp, s_grp, s_ctrl) in c.rouvertures(texte, tombes).items():
        ctrl_tombe = c.controleur_tombe(apres, z, tombes)
        if r_grp:
            dites.append(f"ATTENTION, dans {z}, ces machines se ROUVRIRAIENT aussitôt{' si rien n\'est fait avant' if not ctrl_tombe else ''} : {', '.join(r_grp)}")
            if ctrl_tombe:
                dites.append(f"   Le document du contrôleur de {z} tombe aussi : les reprendre ensuite avec le nouveau contrôleur")
            else:
                dites.append(f"   Avant de révoquer, les bloquer au poste du contrôleur : bloquer {z} {' '.join(r_grp)} --voir")
        if c_grp:
            dites.append(f"ATTENTION, dans {z}, ces remplaçantes en règle seraient COUPÉES sans leur preuve de groupe : {', '.join(c_grp)}")
            if ctrl_tombe:
                dites.append(f"   Le document du contrôleur de {z} tombe aussi : reprendre la preuve ensuite avec le nouveau contrôleur")
            else:
                dites.append(f"   Avant de révoquer, reprendre la preuve au poste du contrôleur : bloquer {z} {' '.join(c_grp)} --voir")
        if r_ctrl:
            dites.append(f"ATTENTION, dans {z}, le document du contrôleur tombe aussi ({', '.join(r_ctrl)}) : utiliser --garder <empreinte> s'il est honnête, ou les reprendre ensuite avec le nouveau contrôleur")
        for g, ms in s_grp.items():
            dites.append(f"ATTENTION, dans {z}, ces suspensions de {g} ne compteront plus : {', '.join(ms)}")
            if ctrl_tombe:
                dites.append(f"   Le document du contrôleur de {z} tombe aussi : les reprendre ensuite avec le nouveau contrôleur")
            else:
                dites.append(f"   Avant de révoquer, les reprendre au poste du contrôleur : bloquer {z} {g} --voir")
        if s_ctrl:
            dites.append(f"ATTENTION, dans {z}, ces suspensions du contrôleur ne compteront plus : {', '.join(s_ctrl)} (utiliser --garder <empreinte> ou les reprendre ensuite avec le nouveau contrôleur)")
    if a.garder:
        dites.append(f"Documents gardés à votre demande : {', '.join(sorted(gardables[e].name for e in a.garder))}")
    vues_ici = {v for b in c.vue.en_place.values() if isinstance(v := (d := l.lire_objet(do.corps_de(b), 1 << 21)).get("zone", d.get("pour_zone")), str)}
    if ailleurs := sorted(z for z, x in c.confiance.zones.items() if c.organisation in x.organisations and z not in vues_ici):
        dites.append(f"ZONES NON REGARDÉES : {', '.join(ailleurs)}. Des documents peuvent y tomber aussi : ajouter --autre-zone <dossier>")
    dites.append("Avant de dire oui : prévenir les personnes qui se servent de ces machines, elles seront coupées dès que la liste arrivera.")
    print("\n".join(_propre(y) for x in dites for y in x.split("\n")))
    return texte


def ajouter_commandes(commandes: argparse._SubParsersAction) -> None:
    c = commandes.add_parser("revoquer", help="au poste d'un secours : révoque définitivement des certificats ou des groupes, pour toute l'organisation")
    c.add_argument("cibles", nargs="*", help="fichier .crt, ou empreinte SHA-256 du certificat (64 caractères)")
    c.add_argument("--groupe", action="append", default=[], help="révoquer tout un groupe et son sous-contrôleur")
    c.add_argument("--dossier", type=Path, required=True, help="dossier de la zone : confiance.json et documents/")
    c.add_argument("--autre-zone", type=Path, action="append", default=[], help="dossier d'une autre zone de l'organisation, pour voir ce qui y tombe")
    c.add_argument("--secours", type=Path, required=True, help="dossier du secours qui signe")
    c.add_argument("--garder", action="append", default=[], help="empreinte d'un document honnête à garder en vigueur")
    c.add_argument("--laisser-tomber", action="append", default=[], help="empreinte ou groupe dont la révocation, signée par un voleur, ne doit pas être recopiée")
    c.add_argument("--un-seul", action="store_true", help="révoquer un seul des deux certificats d'une passerelle")
    c.set_defaults(faire=lambda a: faire(_revoquer, a))
