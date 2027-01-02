"""``montrer`` : ce que dit un dossier de zone, jugé comme par une passerelle en mémoire (contrat § 15). Rien n'est écrit, aucune clé n'est lue."""
from __future__ import annotations

import argparse
from collections.abc import Iterator
from datetime import datetime, timedelta
from pathlib import Path

from . import documents as do
from . import droits_admin as da
from . import lecture as l
from . import releve as rv
from . import sortie_etat as se
from . import vues
from .bloquer import faire
from .certificats import courte
from .configuration import lire_configuration
from .documents import GENRES_CLAIRS
from .droits import ENTREE, SORTIE
from .erreurs import ErreurFederation
from .membres import PRINCIPAL, est_secours
from .montrer_groupe import SEPARATION_GROUPES, _etat_membre, lignes_groupe
from .rejeu import Rejeu
from .reseau import maintenant_utc
from .verifier import JOURS, _propre
from .voler import VERIFIER

LIMITE = "D'après ce dossier seulement : une version plus récente peut exister ailleurs."
DETAIL = 20                        # au-delà, les certificats que ce dossier ne connaît pas sont seulement comptés


class _Vue:
    def __init__(self, dossiers: list[Path], maintenant: datetime):
        self.dossiers, self.maintenant = dossiers, maintenant
        self.r = Rejeu(dossiers, maintenant, tolerant=True)
        self.confiance, self.etat = self.r.confiance, self.r.etat
        self.identifiants = self.etat.identifiants(self.confiance, maintenant)
        self.droits = self.etat.droits(self.confiance, maintenant)
        gardes = {b for _, _, b in self.etat.pieces()}
        self.en_place = {p: b for p, b in self.r.textes.items() if b in gardes}
        self.tombes = {p: exc for p, b in self.en_place.items() if (exc := self._refus(p, b))}
        self.noms = {e: cn for b in self.en_place.values() for cn, e in rv.signataires(b)}      # jamais d'un texte refusé : il peut mentir
        for d in dossiers:
            for p in d.glob("*.crt"):
                try:
                    self.noms.update({e: cn for cn, e in rv.signataires(l.ecrire_json({"cert_pem": do.lire_fichier(p, 1 << 16)}))})
                except (ErreurFederation, ValueError):
                    continue                       # une autorité, ou un fichier à dire dans « verifier »

    def _refus(self, chemin: Path, brut: str) -> ErreurFederation | None:
        """Admis à sa date, ce texte compte-t-il encore aujourd'hui ?"""
        genre = chemin.name.partition("-")[0]
        try:
            if genre in VERIFIER:
                VERIFIER[genre](brut, self.confiance, self.maintenant)
            elif genre == "succession":
                self.r.recevoir(genre, brut, self.maintenant)
        except ErreurFederation as exc:
            return exc
        return None

    def zones(self) -> list[str]:
        vues = {v for b in self.r.textes.values() if isinstance(v := (c := l.lire_objet(do.corps_de(b), 1 << 20)).get("zone", c.get("pour_zone")), str)}
        return [z for z in sorted(self.confiance.zones) if z in vues]

    # --- une zone -----------------------------------------------------------------------------------------------------
    def zone(self, zone: str) -> Iterator[str]:
        for organisation in self.confiance.zone(zone).organisations:
            yield f"\nZONE {zone}, gérée par {organisation}"
            for titre, lignes in (("Contrôle", self._role), ("Successeurs", self._successeurs), ("Administrateurs et réglages", self._reglages),
                                  ("Droits", self._droits), ("Machines bloquées ou suspendues", self._bloques)):
                yield f"  {titre}"
                yield from (f"    {_propre(x)}" for x in lignes(organisation, zone))
            yield f"  {_propre(SEPARATION_GROUPES)}"

    def _role(self, o: str, z: str) -> Iterator[str]:
        principal, h = self.confiance.zone(z).controleurs[o], self.confiance.histoire(o, z)
        if h is None:
            yield f"le contrôleur principal, {principal}"
        elif h.rendu:
            yield f"le contrôleur principal, {principal} : le rôle lui a été rendu après un vol, avec le certificat {courte(bytes.fromhex(h.rendu))}"
        elif h.titulaire:
            yield f"{h.titulaire} ({h.adresse}), pouvoirs {'complets' if h.complet else 'limités'}, à la place du contrôleur principal déclaré volé"
        else:
            yield "PERSONNE : le contrôleur principal est déclaré volé, et aucun successeur ne peut prendre sa place"
        for v in self.confiance.releves:
            if (v.organisation, v.zone) == (o, z):
                yield f"certificat déclaré volé : {v.accuse[0]}, empreinte {courte(bytes.fromhex(v.accuse[1]))}" + (
                    f" ; secours écartés avec lui : {', '.join(sorted(cn for cn, _ in v.secours))}" if v.secours else "")
        yield "un relais en cours pour une panne ne s'écrit pas dans un dossier : il ne se voit pas ici"

    def _successeurs(self, o: str, z: str) -> Iterator[str]:
        for brut in self.etat.documents(f"successions/{o}/{z}"):
            s = rv.lire_succession(brut)
            for rang, x in (("primaire", s.primaire), ("secondaire", s.secondaire)):
                yield f"{rang} : {f'{x.nom} ({x.adresse})' if x else 'personne'}"
            p = s.panne
            yield (f"en cas de panne : après {int(p.delai.total_seconds())} s de silence constaté par {p.arbitre}, pouvoirs {'complets' if p.complet else 'limités'}" if p else
                   "en cas de panne : aucun relais prévu")
            return
        yield "aucun : si le principal est volé ou perdu, il faut son secours"

    def _reglages(self, o: str, z: str) -> Iterator[str]:
        r = self.identifiants.reglages.get((o, z))
        if r is None:
            yield "aucun réglage en vigueur : aucun administrateur ne compte"
            return
        for nom, a, compte in self.identifiants.administrateurs(o, z):
            yield (f"{nom} : {f'groupe {a.groupe} seulement' if a.groupe else 'toute la zone'}, {GENRES_CLAIRS[a.genre]}, clé {courte(bytes.fromhex(a.cle))}"
                   + ("" if compte else " — NE COMPTE PAS (bloqué, ou genre de preuve non accepté)"))
        if not self.identifiants.juges(o, z):
            yield "AUCUN administrateur de toute la zone ne compte"
        corps = next(l.lire_objet(do.corps_de(b), 1 << 20) for b in self.etat.documents(f"reglages/{o}/{z}"))
        yield from (do._reglage_clair(c, corps[c], corps[c]) for c in do.REGLABLES)

    def _droits(self, o: str, z: str) -> Iterator[str]:
        vus = [d for d in self.droits if d.zone == z]                    # admis : signé par chaque organisation de la zone
        for d in vus:
            corps = {"zone": d.zone, "avec": d.avec}
            regles = [(s, r) for s, rs in ((SORTIE, d.sortie), (ENTREE, d.entree)) for r in rs]
            yield f"avec {d.avec}, version {d.version} : {f'{len(regles)} règle(s)' if regles else 'rien n’est permis'}"
            yield from (f"  {da.en_clair(corps, s, r)}" for s, r in regles)
            yield from (f"  SANS ACCORD VALABLE, donc fermé : {da.en_clair(corps, s, r)}" for s, r in d.en_attente)
            if d.fin_signatures:
                yield f"  s'arrête le {d.fin_signatures:%Y-%m-%d}, avec le premier certificat de ses signataires qui expire"
        if not vus:
            yield "aucun document en vigueur : rien ne passe vers une autre zone"

    def _bloques(self, o: str, z: str) -> Iterator[str]:
        lignes = []
        for nom, groupe, n, autorise in self.identifiants.blocages(o, z):
            dans = f" (groupe {groupe})" if groupe else ""
            lignes.append(f"{nom}{f' et ses remplaçants jusqu’à {nom}.r{n}' if n > 1 else ''}{dans} : bloqué pour toujours" if autorise is None else
                          f"{nom}{dans} : blocage levé, la machine compte de nouveau" if autorise <= n else f"{nom}{dans} : bloqué ; {nom}.r{autorise} a repris ses droits")
        lignes += [f"{nom}{f' (groupe {g})' if g else ''} : suspendu, jusqu'à ce qu'une version suivante le réactive" for nom, g in self.identifiants.suspendus(o, z)]
        yield from lignes or ["aucune"]

    # --- tout le dossier ------------------------------------------------------------------------------------------------
    def listes(self) -> Iterator[str]:
        for (o, signataire, _), x in sorted(self.confiance.listes.items(), key=str):
            dits = sorted(x.revoques) if len(x.revoques) <= DETAIL else sorted(e for e in x.revoques if e in self.noms)
            quoi = [*(f"{self.noms.get(e, 'certificat inconnu ici')} {courte(bytes.fromhex(e))}{self._en_attente(o, e)}" for e in dits),
                    *([f"{n} autres certificats, inconnus ici"] if (n := len(x.revoques) - len(dits)) else []), *(f"tout le groupe {g}" for g in sorted(x.groupes))]
            yield f"{signataire} de {o} : {' ; '.join(quoi) or 'rien'}" + (f" ; garde {len(x.gardes)} document(s) d'un signataire révoqué" if x.gardes else "") + (
                "" if x.agit else " — SIGNATAIRE RÉVOQUÉ, sa liste n'écarte plus personne")
        if ailleurs := self.confiance.revoques:
            yield f"écrits dans confiance.json : {' ; '.join(courte(bytes.fromhex(e)) for e in sorted(ailleurs))}"

    def _en_attente(self, o: str, e: str) -> str:
        """Il faut les listes de deux autres secours pour en révoquer un : une seule le nomme sans l'écarter."""
        cn = self.noms.get(e, "")
        contre = {s for (org, s, _), x in self.confiance.listes.items() if org == o and s != cn and est_secours(s, o) and e in x.revoques}
        return " (PAS RÉVOQUÉ : il faut les listes de deux autres secours)" if est_secours(cn, o) and len(contre) < 2 else ""

    def passerelles(self) -> Iterator[str]:
        for p, brut in self.en_place.items():
            if p.name.startswith("configuration-"):
                c = lire_configuration(brut)
                yield f"{p.name} : version {c.version}"

    def expirations(self) -> Iterator[str]:
        fins: dict[tuple[datetime, str], set[str]] = {}
        for p, brut in self.en_place.items():
            if p not in self.tombes:
                for c in rv.certificats_de(brut):
                    if c.not_valid_after_utc - self.maintenant <= timedelta(days=JOURS):
                        fins.setdefault((c.not_valid_after_utc, rv._noms([c])[0][0]), set()).add(p.name)
        for (fin, cn), noms in sorted(fins.items()):
            yield f"{cn}, le {fin:%Y-%m-%d}{' (PASSÉ)' if fin <= self.maintenant else ''} : a signé {', '.join(sorted(noms))}"

    def refuses(self) -> Iterator[str]:
        for p, exc in sorted((self.r.illisibles | self.r.refus | self.tombes).items()):
            raison = "ILLISIBLE" if p in self.r.illisibles else "NE COMPTE PLUS" if p in self.tombes else "REFUSÉ"
            yield f"{p.name} : {raison}, {exc}"


def lignes(dossiers: list[Path], maintenant: datetime, zone: str | None = None) -> tuple[list[str], int]:
    """(texte, code de sortie)."""
    v = _Vue(dossiers, maintenant)
    try:
        if zone is not None:
            v.confiance.zone(zone)
        zones, refuses = [zone] if zone else v.zones(), list(v.refuses())
        dites = [LIMITE]
        for z in zones:
            dites += v.zone(z)
        if zone is None and (muettes := sorted(set(v.confiance.zones) - set(zones))):
            dites.append(f"\nAucun document ici pour : {', '.join(muettes)}")
        for titre, quoi, rien in (("LISTES DE RÉVOCATION", v.listes(), "aucune"), ("CONFIGURATIONS DES PASSERELLES", v.passerelles(), "aucune"),
                                  (f"SIGNATAIRES QUI EXPIRENT D'ICI {JOURS} JOURS", v.expirations(), "aucun"),
                                  ("DOCUMENTS QUI NE COMPTENT PAS", refuses, "aucun")):
            dites += [f"\n{titre}", *(f"  {_propre(x)}" for x in list(quoi) or [rien])]
        return [*dites, f"\nDate de cette machine : {maintenant:%Y-%m-%d %H:%M} (temps universel).", LIMITE], int(bool(refuses))
    finally:
        v.r.fermer()


def _genre_brouillon(nom: str) -> str:
    if nom.startswith(("remplacement-", "cles-")):
        return "demande"
    if nom.startswith("accord-"):
        return "accord"
    if nom.startswith("vol-"):
        return "vol"
    if nom.startswith("retour-"):
        return "retour"
    return "inconnu"


def _est_coffre_ou_cle(brut: str, objet: dict[str, object]) -> bool:
    if {"derivation", "sel", "nonce", "chiffre"} <= set(objet):
        return True
    return set(objet) != {"base", "corps"} and "PRIVATE KEY-----" in brut


def _brouillons(dossier: Path, maintenant: datetime) -> list[dict[str, object]]:
    """Liste les brouillons de ``a-confirmer/`` sans suivre de lien ni échouer sur un fichier abîmé."""
    rep = dossier / "a-confirmer"
    if not rep.is_dir() or rep.is_symlink():
        return []
    trouves: list[dict[str, object]] = []
    max_octets = 2 * (1 << 20) + 4096
    try:
        entrees = sorted(rep.iterdir())
    except OSError:
        se.avertir("dossier a-confirmer illisible")
        return []
    for p in entrees:
        if p.name.startswith(".") or p.is_symlink() or not p.is_file() or se.est_chemin_cle(p):
            continue
        if p.suffix != ".json":
            continue
        try:
            brut = do.lire_fichier(p, max_octets)
            objet = l.lire_objet(brut, max_octets)
        except ErreurFederation:
            trouves.append({
                "fichier": p.name, "genre": "inconnu", "empreinte": None, "emis": None,
                "peremption": None, "perime": None, "etat": "illisible", "texte": None,
                "avertissements": ["brouillon illisible"],
            })
            continue
        if _est_coffre_ou_cle(brut, objet):
            continue
        if set(objet) == {"base", "corps"} and isinstance(objet["corps"], str) and (
            objet["base"] is None or isinstance(objet["base"], str)
        ):
            corps = objet["corps"]
            emp = vues.sha(corps)
            try:
                if objet["base"] is not None:
                    l.empreinte_sha256(objet["base"], "base")
                interne = l.lire_objet(corps, 2 << 20)
                emis_dt = l.date_utc(interne["emis"], "emis")
            except (ErreurFederation, KeyError):
                trouves.append({
                    "fichier": p.name, "genre": "vue", "empreinte": emp, "emis": None,
                    "peremption": None, "perime": None, "etat": "illisible", "texte": corps,
                    "avertissements": ["brouillon de vue illisible, base invalide ou sans date d'émission"],
                })
                continue
            peremption_dt = emis_dt + vues.VALABLE
            perime = maintenant - emis_dt > vues.VALABLE
            trouves.append({
                "fichier": p.name, "genre": "vue", "empreinte": emp,
                "emis": l.ecrire_date(emis_dt), "peremption": l.ecrire_date(peremption_dt),
                "perime": perime, "etat": "perime" if perime else "valide", "texte": corps,
                "avertissements": ["brouillon périmé : refaire --voir"] if perime else [],
            })
        else:
            trouves.append({
                "fichier": p.name, "genre": _genre_brouillon(p.name), "empreinte": vues.sha(brut),
                "emis": None, "peremption": None, "perime": None, "etat": "valide", "texte": brut,
                "avertissements": [],
            })
    return trouves


def _etat_controle(v: _Vue, o: str, z: str) -> dict[str, object]:
    principal, h = v.confiance.zone(z).controleurs[o], v.confiance.histoire(o, z)
    vols = [
        {
            "accuse": val.accuse[0],
            "empreinte": courte(bytes.fromhex(val.accuse[1])),
            "secours_ecartes": sorted(cn for cn, _ in val.secours),
        }
        for val in v.confiance.releves if (val.organisation, val.zone) == (o, z)
    ]
    if h is None:
        return {"titulaire": "principal", "nom": str(principal), "adresse": str(principal), "pouvoirs": "complets",
                "rendu": False, "empreinte_certificat_rendu": None, "vols": vols}
    if h.rendu:
        return {"titulaire": "principal", "nom": str(principal), "adresse": str(principal), "pouvoirs": "complets",
                "rendu": True, "empreinte_certificat_rendu": courte(bytes.fromhex(h.rendu)), "vols": vols}
    if h.titulaire:
        return {"titulaire": "successeur", "nom": h.titulaire, "adresse": str(h.adresse),
                "pouvoirs": "complets" if h.complet else "limites", "rendu": False,
                "empreinte_certificat_rendu": None, "vols": vols}
    return {"titulaire": "personne", "nom": None, "adresse": None, "pouvoirs": "aucun",
            "rendu": False, "empreinte_certificat_rendu": None, "vols": vols}


def _etat_successeurs(v: _Vue, o: str, z: str) -> dict[str, object] | None:
    for brut in v.etat.documents(f"successions/{o}/{z}"):
        s = rv.lire_succession(brut)
        p = s.panne
        return {
            "primaire": {"nom": s.primaire.nom, "adresse": str(s.primaire.adresse)} if s.primaire else None,
            "secondaire": {"nom": s.secondaire.nom, "adresse": str(s.secondaire.adresse)} if s.secondaire else None,
            "panne": {"delai_secondes": int(p.delai.total_seconds()), "arbitre": str(p.arbitre), "complet": bool(p.complet)} if p else None,
        }
    return None


def _etat_groupes(v: _Vue, o: str, z: str, attributions: object) -> list[dict[str, object]]:
    docs = attributions.documents  # type: ignore[attr-defined]
    resultat: list[dict[str, object]] = []
    for (zone_a, gr_q), attr in sorted(docs.items()):
        if zone_a != z:
            continue
        org_g, _, groupe = gr_q.partition("/")
        if org_g != o:
            continue
        revoque = v.confiance.groupe_exclu(o, groupe)
        chef_etat, chef_nom = _etat_membre(v.identifiants, z, f"{o}/{PRINCIPAL}", groupe, revoque)
        membres = []
        for nom, genre in sorted([*((m, "agent") for m in attr.agents), *((m, "telephone") for m in attr.telephones)]):
            m_etat, m_nom = _etat_membre(v.identifiants, z, gr_q, nom, revoque)
            membres.append({"nom": nom, "genre": genre, "etat": m_etat, "nom_en_vigueur": m_nom})
        resultat.append({"nom": groupe, "organisation": o, "etat": chef_etat, "nom_en_vigueur": chef_nom, "membres": membres})
    return resultat


def _etat_une_zone(v: _Vue, o: str, z: str, attributions: object) -> dict[str, object]:
    r = v.identifiants.reglages.get((o, z))
    admins = [
        {"nom": nom, "groupe": a.groupe, "genre": a.genre, "cle": courte(bytes.fromhex(a.cle)), "compte": bool(compte)}
        for nom, a, compte in v.identifiants.administrateurs(o, z)
    ] if r is not None else []
    reglages_etat: dict[str, object] = {"en_vigueur": False, "valeurs": {}, "descriptions": []}
    if r is not None:
        docs_reg = list(v.etat.documents(f"reglages/{o}/{z}"))
        if docs_reg:
            corps = l.lire_objet(do.corps_de(docs_reg[0]), 1 << 20)
            reglages_etat = {
                "en_vigueur": True,
                "valeurs": {c: corps[c] for c in do.REGLABLES},
                "descriptions": [do._reglage_clair(c, corps[c], corps[c]) for c in do.REGLABLES],
            }
    droits_etat = []
    for d in v.droits:
        if d.zone != z:
            continue
        corps_d = {"zone": d.zone, "avec": d.avec}
        droits_etat.append({
            "avec": d.avec,
            "version": d.version,
            "regles": [da.en_clair(corps_d, s, rg) for s, rs in ((SORTIE, d.sortie), (ENTREE, d.entree)) for rg in rs],
            "en_attente": [da.en_clair(corps_d, s, rg) for s, rg in d.en_attente],
            "fin_signatures": f"{d.fin_signatures:%Y-%m-%d}" if d.fin_signatures else None,
        })
    bloques = [
        {
            "nom": nom,
            "groupe": groupe,
            "numero_bloque": n,
            "autorise": autorise,
            "etat": "bloque" if autorise is None else "leve" if autorise <= n else "remplace",
        }
        for nom, groupe, n, autorise in v.identifiants.blocages(o, z)
    ]
    suspendus = [{"nom": nom, "groupe": g} for nom, g in v.identifiants.suspendus(o, z)]
    return {
        "zone": z,
        "organisation": o,
        "controle": _etat_controle(v, o, z),
        "successeurs": _etat_successeurs(v, o, z),
        "administrateurs": admins,
        "reglages": reglages_etat,
        "groupes": _etat_groupes(v, o, z, attributions),
        "droits": droits_etat,
        "bloques": bloques,
        "suspendus": suspendus,
        "separation_des_groupes": {"reglage": 25, "disponible": False},
    }


def _etat_zone(dossiers: list[Path], maintenant: datetime, zone: str | None = None) -> tuple[dict[str, object], int]:
    with se.collecter_avertissements() as avertissements:
        v = _Vue(dossiers, maintenant)
        try:
            if zone is not None:
                v.confiance.zone(zone)
            zones = [zone] if zone else v.zones()
            muettes = [] if zone is not None else sorted(set(v.confiance.zones) - set(zones))
            attributions = v.etat.attributions(v.confiance, maintenant)
            zones_etat = [_etat_une_zone(v, o, z, attributions) for z in zones for o in v.confiance.zone(z).organisations]
            revocations = []
            for (o, signataire, _), x in sorted(v.confiance.listes.items(), key=str):
                dits = sorted(x.revoques) if len(x.revoques) <= DETAIL else sorted(e for e in x.revoques if e in v.noms)
                revocations.append({
                    "organisation": o,
                    "signataire": signataire,
                    "agit": bool(x.agit),
                    "revoques": [
                        {
                            "nom": v.noms.get(e, "certificat inconnu ici"),
                            "empreinte": courte(bytes.fromhex(e)),
                            "en_attente": bool(v._en_attente(o, e)),
                        }
                        for e in dits
                    ],
                    "autres_inconnus": len(x.revoques) - len(dits),
                    "groupes": sorted(x.groupes),
                    "gardes": len(x.gardes),
                })
            configurations = [
                {"fichier": p.name, "version": lire_configuration(brut).version}
                for p, brut in sorted(v.en_place.items()) if p.name.startswith("configuration-")
            ]
            fins: dict[tuple[datetime, str], set[str]] = {}
            for p, brut in v.en_place.items():
                if p not in v.tombes:
                    for c in rv.certificats_de(brut):
                        if c.not_valid_after_utc - maintenant <= timedelta(days=JOURS):
                            fins.setdefault((c.not_valid_after_utc, rv._noms([c])[0][0]), set()).add(p.name)
            expirations = [
                {"signataire": cn, "fin": f"{fin:%Y-%m-%d}", "passe": fin <= maintenant, "documents": sorted(noms)}
                for (fin, cn), noms in sorted(fins.items())
            ]
            refuses = []
            for p, exc in sorted((v.r.illisibles | v.r.refus | v.tombes).items()):
                raison = "ILLISIBLE" if p in v.r.illisibles else "NE COMPTE PLUS" if p in v.tombes else "REFUSÉ"
                refuses.append({"fichier": p.name, "raison": raison, "code": exc.code, "message": exc.message})
            brouillons = _brouillons(dossiers[0], maintenant)
            etat = {
                "v": 1,
                "contrat": se.CONTRAT,
                "limite": LIMITE,
                "date": l.ecrire_date(maintenant),
                "zones": zones_etat,
                "zones_sans_document": muettes,
                "revocations": revocations,
                "revoques_confiance": [courte(bytes.fromhex(e)) for e in sorted(v.confiance.revoques)],
                "configurations": configurations,
                "expirations": expirations,
                "documents_refuses": refuses,
                "brouillons": brouillons,
                "avertissements": avertissements,
            }
            return etat, int(bool(refuses))
        finally:
            v.r.fermer()


def _montrer(a: argparse.Namespace) -> None:
    if a.groupe is not None and a.zone is None:
        raise ErreurFederation("champ_invalide", "--groupe demande --zone")
    dossiers = [d.expanduser().absolute() for d in (a.dossier, *a.autre_zone)]
    if a.groupe is not None:
        texte, a.code = lignes_groupe(dossiers, maintenant_utc(), a.zone, a.groupe, etat=a.etat)
        print("\n".join(texte))
    elif a.etat:
        etat, a.code = _etat_zone(dossiers, maintenant_utc(), a.zone)
        se.emettre(etat)
    else:
        texte, a.code = lignes(dossiers, maintenant_utc(), a.zone)
        print("\n".join(texte))


def ajouter_commandes(commandes: argparse._SubParsersAction) -> None:
    c = commandes.add_parser("montrer", help="dit qui contrôle une zone, ses droits, ses blocages et ce qui n'y compte pas, sans rien changer ; sort en 0, ou 1 si un document ne compte pas")
    c.add_argument("dossier", type=Path, help="dossier de la zone : confiance.json et documents/")
    c.add_argument("--zone", help="cette zone seulement")
    c.add_argument("--groupe", help="ce groupe (sous-contrôleur) seulement : membres, états et droits réels")
    c.add_argument("--etat", action="store_true", help="une seule ligne de JSON sur la sortie standard")
    c.add_argument("--autre-zone", type=Path, action="append", default=[], help="dossier d'une autre zone de l'organisation, si un vol ou un secours en dépend")
    c.set_defaults(faire=lambda a: faire(_montrer, a), code=0)
