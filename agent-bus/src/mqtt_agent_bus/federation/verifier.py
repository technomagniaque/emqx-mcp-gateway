"""``verifier`` : ce qui expire bientôt, ce qui manque et ce qui est mal rangé (contrat § 15). Lit seulement ; aucun réseau, aucune clé montrée.

Code de sortie : 0 rien, 1 à prévoir, 3 à corriger maintenant, 78 commande impossible. Jamais 2 : ``argparse`` le rend pour une commande mal tapée."""
from __future__ import annotations

import argparse
import filecmp
import os
import re
import stat
from collections.abc import Iterable, Iterator
from datetime import datetime, timedelta
from pathlib import Path
from typing import NamedTuple

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from . import lecture as l
from . import sortie_etat as se
from .bloquer import faire
from .certificats import empreinte, lire_certificat
from .demandes import ROLES, _chemin
from .documents import comptent, lire_fichier
from .erreurs import ErreurFederation
from .identifiants import MAX_IDENTIFIANTS, lire_identifiants, verifier_identifiants
from .liens_admin import ACTUEL, LIENS, _age
from .membres import PRINCIPAL
from .numeros import Document
from .reglages import lire_reglages
from .rejeu import Rejeu
from .reseau import maintenant_utc
from .vues import REVOQUE

RAPPEL, BIENTOT, GRAVE = range(3)
NIVEAUX = {RAPPEL: "Rappel", BIENTOT: "À PRÉVOIR", GRAVE: "À CORRIGER"}
_NOMS_ETAT = {RAPPEL: "rappel", BIENTOT: "bientot", GRAVE: "grave"}
CODES = {RAPPEL: 0, BIENTOT: 1, GRAVE: 3}
JOURS = 60
UN_AN = timedelta(days=365)                        # une autorité ou sa liste se change sur toutes les machines à la fois
MAX_LU = 16 * 1024 * 1024
RENOUVELER = ("Au renouvellement du certificat d'un secours, d'un contrôleur ou d'un sous-contrôleur : redire toutes ses révocations dans une liste neuve, faire révoquer l'ancien certificat, "
              "puis détruire l'ancienne clé. Même expirée, elle pourrait encore signer une liste antidatée")
_PEM_EN_JSON = re.compile(rb"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\\\n]+-----END CERTIFICATE-----")
_VERSION = re.compile(r"(.+)-([1-9]\d{0,9})\.json")


class Constat(NamedTuple):
    niveau: int
    chemin: Path
    texte: str


_propre = l.propre


def _nom(nom: x509.Name) -> str:
    return _propre(", ".join(str(a.value) for a in nom.get_attributes_for_oid(NameOID.COMMON_NAME)) or nom.rfc4514_string())


def _dates(chemin: Path, quoi: str, debut: datetime, fin: datetime | None, avant: timedelta, maintenant: datetime, effet: str) -> Iterator[Constat]:
    if debut > maintenant:
        yield Constat(GRAVE, chemin, f"{quoi} : ne vaut qu'à partir du {debut:%Y-%m-%d}. L'horloge de cette machine est-elle juste ?")
    elif fin is None or fin <= maintenant:
        yield Constat(GRAVE, chemin, f"{quoi} : " + (f"expiré(e) depuis le {fin:%Y-%m-%d}" if fin else "sans date de fin") + f" ; {effet}")
    elif fin - maintenant < avant:
        yield Constat(BIENTOT, chemin, f"{quoi} : expire le {fin:%Y-%m-%d}, dans {(fin - maintenant).days} jour(s) ; {effet}")


def _est_autorite(cert: x509.Certificate) -> bool:
    try:
        return cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        return False


def _role(cert: x509.Certificate) -> tuple[object, ...]:
    """Deux certificats de même rôle : le plus récent remplace l'autre. L'adresse d'un serveur peut changer ; le champ d'un lien, lui, dit quel lien."""
    e = {type(x.value): x.value for x in cert.extensions}
    usages, noms = e.get(x509.ExtendedKeyUsage), e.get(x509.SubjectAlternativeName)
    serveur = isinstance(usages, x509.ExtendedKeyUsage) and ExtendedKeyUsageOID.SERVER_AUTH in usages
    return cert.issuer, cert.subject, serveur, None if serveur else noms


class _Tournee:
    def __init__(self, maintenant: datetime, jours: int):
        self.maintenant, self.avant = maintenant, timedelta(days=jours)
        self.constats: list[Constat] = []
        self.feuilles: list[tuple[Path, x509.Certificate]] = []
        self.administrateurs: list[Path] = []
        self.cles: set[Path] = set()
        self.zone = False                          # un dossier de zone, avec ses réglages, est parmi ceux donnés

    def dossier(self, racine: Path) -> None:
        if not racine.is_dir():
            self.dire(GRAVE, racine, "ce dossier n'existe pas ou ne se lit pas")
            return
        reconnus = 0
        for ici, sous, noms in os.walk(racine, onerror=lambda e: self.dire(GRAVE, Path(str(e.filename)), "illisible")):      # ne suit aucun lien symbolique
            sous.sort()
            dossier = Path(ici)
            self._droits(dossier, dossier.stat().st_mode)
            for nom in sorted(n for n in noms if not n.startswith("._")):                   # « ._… » : laissé par un Mac
                reconnus += self._fichier(dossier / nom)
            if dossier.name == "documents":
                self._versions(dossier, noms)
        if not reconnus:
            self.dire(GRAVE, racine, "aucun certificat, clé ni document ici : est-ce le bon dossier ?")
            return
        self._blocages_groupes(racine)

    def _blocages_groupes(self, racine: Path) -> None:
        docs_dir = racine / "documents"
        if not (racine / "confiance.json").is_file() or not docs_dir.is_dir():
            return
        if not any(docs_dir.glob("identifiants-*-*.json")):
            return
        try:
            r = Rejeu([racine], self.maintenant, tolerant=True)
        except (ErreurFederation, ValueError, OSError):
            return
        try:
            conf, ident = r.confiance, r.etat.identifiants(r.confiance, self.maintenant)
            attrs = r.etat.attributions(conf, self.maintenant).documents
            ctrl_docs: dict[tuple[str, str], Document] = {}
            grp_docs: dict[tuple[str, str, str, str], tuple[Path, str, Document]] = {}
            gardes_par_sig: dict[tuple[str, str, str, str], tuple[int, int]] = {}
            sans_rev = r.locale.avec_releves(conf.releves).avec_relais(conf.relais)
            candidats = list(r.admis.items())
            for p, exc in r.refus.items():
                if exc.code in REVOQUE and p.parent == docs_dir and p.name.startswith("identifiants-"):
                    brut = r.textes[p]
                    try:
                        verifier_identifiants(brut, sans_rev, min(self.maintenant, lire_identifiants(brut).emis))
                    except ErreurFederation:
                        continue
                    candidats.append((p, brut))
            for p, brut in sorted(candidats):
                if p.parent != docs_dir or not p.name.startswith("identifiants-"):
                    continue
                d = lire_identifiants(brut)
                if d.groupe is None:
                    cle = (d.organisation, d.zone)
                    if cle not in ctrl_docs or (d.mandat, d.version) > (ctrl_docs[cle].mandat, ctrl_docs[cle].version):
                        ctrl_docs[cle] = d
                else:
                    cert_id = empreinte(lire_certificat(l.lire_objet(brut, MAX_IDENTIFIANTS)["cert_pem"]))
                    cle_g = (d.organisation, d.zone, d.groupe, cert_id)
                    if cle_g not in grp_docs or (d.mandat, d.version) > (grp_docs[cle_g][2].mandat, grp_docs[cle_g][2].version):
                        grp_docs[cle_g] = (p, brut, d)
                    try:
                        d_v = verifier_identifiants(brut, conf, self.maintenant)
                    except ErreurFederation:
                        continue
                    if d_v.garde and not conf.groupe_exclu(d.organisation, d.groupe):
                        gardes_par_sig[cle_g] = max((d_v.mandat, d_v.version), gardes_par_sig.get(cle_g, (0, 0)))
            for (_, _, groupe, cert_id), (p, brut, d) in sorted(grp_docs.items()):
                gr_id = f"{d.organisation}/{groupe}"
                attr = attrs.get((d.zone, gr_id))
                membres = frozenset((*attr.telephones, *attr.agents)) if attr else frozenset()
                if not membres:
                    continue
                revoque = False
                try:
                    verifier_identifiants(brut, conf, self.maintenant)
                except ErreurFederation as exc:
                    revoque = exc.code in REVOQUE
                if revoque or conf.groupe_exclu(d.organisation, groupe):
                    if (plafond := gardes_par_sig.get((d.organisation, d.zone, groupe, cert_id))) is not None:
                        continue
                    leves = {(pr.machine, pr.brule) for pr in d.preuves if pr.valable == 1}
                    for m, n in sorted(d.brules.items()):
                        if m in membres and (m, n) not in leves and ident.brule(d.zone, gr_id, m) < n:
                            self.dire(GRAVE, p, f"zone {d.zone} : {m} (groupe {groupe}) est rouverte depuis la révocation ; la bloquer : bloquer {d.zone} {m} --voir")
                    continue
                if ident.numero(d.zone, f"{d.organisation}/{PRINCIPAL}", groupe) is None:
                    ctrl = ctrl_docs.get((d.organisation, d.zone))
                    ctrl_brules = ctrl.brules if ctrl else {}
                    ctrl_susp = set(ctrl.suspendus) if ctrl else set()
                    ctrl_preuves = {(pr.machine, pr.brule, pr.valable) for pr in ctrl.preuves} if ctrl else set()
                    manquants = [m for m, n in sorted(d.brules.items()) if m in membres and ctrl_brules.get(m, 0) < n]
                    manquants += [m for m in sorted(d.suspendus) if m in membres and m not in ctrl_susp and m not in ctrl_brules]
                    manquants += [pr.machine for pr in d.preuves if pr.valable > 1 and pr.machine in membres
                                  and ctrl_brules.get(pr.machine, 0) == pr.brule and (pr.machine, pr.brule, pr.valable) not in ctrl_preuves]
                    if manquants:
                        noms = ", ".join(dict.fromkeys(manquants))
                        self.dire(BIENTOT, p, f"zone {d.zone} : {groupe} est bloqué mais pas encore révoqué, reprendre ({noms}) : bloquer {d.zone} {groupe} --voir")
        finally:
            r.fermer()

    def dire(self, niveau: int, chemin: Path, texte: str) -> None:
        self.constats.append(Constat(niveau, chemin, texte))

    def _droits(self, chemin: Path, mode: int) -> bool:
        if mode & 0o022:
            self.dire(GRAVE, chemin, f"un autre compte de cette machine peut le changer (droits {stat.S_IMODE(mode):04o})")
        return not mode & 0o022

    def _fichier(self, chemin: Path) -> bool:
        try:
            mode = chemin.stat().st_mode
            if not stat.S_ISREG(mode):
                return False
            with chemin.open("rb") as f:
                lu = f.read(4096)
                pem, cle = b"-----BEGIN " in lu, chemin.suffix in (".cle", ".key")
                if not pem and not cle and chemin.suffix not in (".crt", ".pem", ".crl", ".json"):
                    self._droits(chemin, mode)
                    return False
                lu += f.read(MAX_LU)
        except OSError as exc:
            self.dire(GRAVE, chemin, f"illisible : {exc.strerror}")
            return True
        surs = self._droits(chemin, mode)
        if cle and chemin.name.startswith("administrateur-"):
            self.administrateurs.append(chemin)
        if chemin.suffix == ".json":
            if chemin.name != "confiance.json":     # un document signé garde le certificat de son signataire, même expiré
                return True
            lu = b"\n".join(_PEM_EN_JSON.findall(lu)).replace(b"\\n", b"\n")        # autorités reconnues, celles des partenaires comprises
        try:
            if cle or b"PRIVATE KEY-----" in lu:
                self.cles.add(chemin)
                self._cle(chemin, lu, mode if surs else 0)
            if b"-----BEGIN X509 CRL-----" in lu or chemin.suffix == ".crl":
                self._liste(chemin, lu)
            elif b"-----BEGIN CERTIFICATE-----" in lu or chemin.suffix == ".crt":
                self._certificats(chemin, lu)
        except (ValueError, TypeError, x509.DuplicateExtension):
            self.dire(GRAVE, chemin, "abîmé, ou pas ce que son nom annonce")
        return True

    def _certificats(self, chemin: Path, lu: bytes) -> None:
        actuel = chemin.parent.parent / ACTUEL
        if actuel.is_symlink() and actuel.resolve() != chemin.parent.resolve():
            return                                 # clé d'avant un renouvellement, gardée à côté : elle ne sert plus
        for cert in x509.load_pem_x509_certificates(lu):
            autorite = _est_autorite(cert)
            quoi, avant = (f"autorité {_nom(cert.subject)}", max(UN_AN, self.avant)) if autorite else (f"certificat de {_nom(cert.subject)}", self.avant)
            effet = "à changer sur toutes les machines qui la connaissent" if autorite else "à renouveler (« demander », ou « demander-lien --refaire » pour un lien)"
            if _nom(cert.subject).startswith(("admin-", "controleur-", "souscontroleur-")):
                effet += f". {RENOUVELER}"
            self.constats += _dates(chemin, quoi, cert.not_valid_before_utc, cert.not_valid_after_utc, avant, self.maintenant, effet)
            if not autorite:
                self.feuilles.append((chemin, cert))

    def _liste(self, chemin: Path, lu: bytes) -> None:
        liste = x509.load_pem_x509_crl(lu)
        fin = liste.next_update_utc
        avant = min(UN_AN, (fin - liste.last_update_utc) / 10) if fin else UN_AN
        self.constats += _dates(chemin, f"liste de révocation de {_nom(liste.issuer)}", liste.last_update_utc, fin, avant, self.maintenant,
                                "expirée, elle fait refuser tout le monde ; « revoquer-lien » en donne une neuve")

    def _cle(self, chemin: Path, lu: bytes, mode: int) -> None:
        fermee = b"BEGIN ENCRYPTED PRIVATE KEY" in lu or lu.lstrip().startswith(b"{")      # par une phrase
        if mode & 0o044:
            self.dire(BIENTOT if fermee else GRAVE, chemin, "clé lisible par d'autres comptes" + (" ; sa phrase est alors sa seule protection" if fermee else " : chmod 600, et la remplacer si quelqu'un a pu la lire"))
        if fermee:
            return
        cle = serialization.load_pem_private_key(lu, None).public_key()
        sien = next((p for s in (".crt", ".pem") if (p := chemin.with_suffix(s)) != chemin and p.is_file()), None)
        if sien is not None and _cle_du_certificat(sien) not in (None, _publique(cle)):
            self.dire(GRAVE, chemin, f"ce n'est pas la clé de {sien.name}")
        if chemin.name.startswith(ROLES["controleur"]):
            self.dire(RAPPEL, chemin, "cette clé signe les droits de la zone et se vole avec sa machine : à protéger comme un mot de passe d'administrateur")

    def _versions(self, dossier: Path, noms: Iterable[str]) -> None:
        genres: dict[str, list[int]] = {}
        for m in filter(None, map(_VERSION.fullmatch, noms)):
            genres.setdefault(m[1], []).append(int(m[2]))
        for genre, versions in sorted(genres.items()):
            suite = [0, *sorted(versions)]
            trous = [f"{a + 1}" if b == a + 2 else f"{a + 1} à {b - 1}" for a, b in zip(suite, suite[1:]) if b > a + 1]
            if trous:
                self.dire(GRAVE, dossier, f"{_propre(genre)} : version(s) signée(s) absente(s) : {', '.join(trous)}. Les recopier depuis une autre copie avant de signer la suivante")

        if "reglages" in genres:
            self._reglages(dossier / f"reglages-{max(genres['reglages'])}.json")

    def _reglages(self, chemin: Path) -> None:
        self.zone |= (chemin.parent.parent / "confiance.json").is_file()
        try:
            r = lire_reglages(lire_fichier(chemin))
        except ErreurFederation as exc:
            self.dire(GRAVE, chemin, f"réglages illisibles ({exc.code})")
            return
        if not comptent(r):
            raison = "ceux qui y sont nommés ne comptent pas (d'un groupe, ou d'un genre absent de « genres »)" if r.administrateurs else "personne n'y est nommé"
            self.dire(BIENTOT, chemin, f"zone {_propre(r.zone)} : aucun administrateur, {raison}. Sans lui, pas de machine bloquée à remplacer, ni de vol à lever, ni de "
                                       "successeur aux pleins pouvoirs pendant une panne. « reglages --administrateur » en nomme un (signature non vérifiée ici)")

    def dossiers_de_zone(self) -> None:
        if not self.zone:
            for chemin in self.administrateurs:
                self.dire(RAPPEL, chemin, "pour déclarer un vol dans l'urgence, ce poste doit aussi garder une copie à jour du dossier de la zone (confiance.json et "
                                          "documents/) ; il n'est pas parmi les dossiers donnés")

    def remplaces(self) -> None:
        recents: dict[tuple[object, ...], tuple[Path, x509.Certificate]] = {}
        for p, c in sorted(self.feuilles, key=lambda f: (_age(f[1]), LIENS in f[0].parts)):      # émis à la même seconde : celui en service dans l'identité fait foi
            recents[_role(c)] = p, c
        for p, c in self.feuilles:
            neuf, autre = recents[_role(c)]
            if c != autre:
                self.dire(BIENTOT, p, f"certificat de {_nom(c.subject)} remplacé par un plus récent, {neuf} : préparer un dossier neuf (« preparer »), puis redémarrer le service")


def _publique(cle: object) -> bytes:
    return cle.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)  # type: ignore[attr-defined]


def _cle_du_certificat(chemin: Path) -> bytes | None:
    try:
        return _publique(x509.load_pem_x509_certificate(chemin.read_bytes()).public_key())
    except (OSError, ValueError):
        return None                                # déjà dit pour ce fichier-là


def _comparer(dossier: Path, copie: Path) -> Iterator[Constat]:
    if not copie.is_dir():
        yield Constat(GRAVE, copie, "la copie n'existe pas ou ne se lit pas")
        return
    if copie.resolve() == dossier.resolve():
        yield Constat(GRAVE, copie, "c'est le même dossier, pas une copie")
        return
    ici, la = ({p.relative_to(d) for p in d.rglob("*") if p.is_file() and not p.name.startswith("._")} for d in (dossier, copie))
    for r in sorted(ici ^ la):
        yield Constat(BIENTOT, (dossier if r in ici else copie) / r, f"absent de {copie if r in ici else dossier}")
    for r in sorted(ici & la):
        try:
            pareils = filecmp.cmp(dossier / r, copie / r, shallow=False)
        except OSError as exc:
            yield Constat(GRAVE, Path(str(exc.filename)), "illisible")
            continue
        if not pareils:
            yield Constat(BIENTOT, copie / r, f"différent de {dossier / r}")


def _est_fichier_cle(chemin: Path) -> bool:
    if se.est_chemin_cle(chemin):
        return True
    try:
        with chemin.open("rb") as f:
            debut = f.read(4096)
    except OSError:
        return False
    return b"PRIVATE KEY-----" in debut or all(k in debut for k in (b'"derivation"', b'"sel"', b'"nonce"', b'"chiffre"'))


def _examiner(dossiers: list[Path], maintenant: datetime, jours: int = JOURS, copie: Path | None = None) -> tuple[list[Constat], set[Path]]:
    t = _Tournee(maintenant, jours)
    for d in dossiers:
        t.dossier(d)
    t.remplaces()
    t.dossiers_de_zone()
    if copie is not None:
        constats_copie = list(_comparer(dossiers[0], copie))
        for c in constats_copie:
            if c.chemin in t.cles or _est_fichier_cle(c.chemin):
                t.cles.add(c.chemin)
            else:
                try:
                    rel = c.chemin.relative_to(copie)
                except ValueError:
                    rel = None
                if rel is not None and (dossiers[0] / rel) in t.cles:
                    t.cles.add(c.chemin)
        t.constats += constats_copie
    return sorted(t.constats, key=lambda c: (-c.niveau, str(c.chemin))), t.cles


def examiner(dossiers: list[Path], maintenant: datetime, jours: int = JOURS, copie: Path | None = None) -> list[Constat]:
    return _examiner(dossiers, maintenant, jours, copie)[0]


def code_de_sortie(constats: Iterable[Constat]) -> int:
    return CODES[max((c.niveau for c in constats), default=RAPPEL)]


def _constat_etat(c: Constat, racines: list[Path], cles: set[Path], copie: Path | None = None) -> dict[str, object]:
    texte = c.texte
    racines_triees = sorted(racines, key=lambda p: len(str(p)), reverse=True)
    substitutions = [(str(r), "dossier") for r in racines]
    if copie is not None:
        substitutions.append((str(copie), "copie"))
    for ancien, nouveau in sorted(substitutions, key=lambda s: len(s[0]), reverse=True):
        texte = texte.replace(ancien, nouveau)
    if se.est_chemin_cle(c.chemin) or c.chemin in cles:
        return {
            "niveau": _NOMS_ETAT[c.niveau],
            "libelle": NIVEAUX[c.niveau],
            "chemin": None,
            "texte": se.nettoyer_texte(texte, (str(c.chemin), c.chemin.name)),
        }
    chemin = str(c.chemin)
    for racine in racines_triees:
        try:
            chemin = str(c.chemin.relative_to(racine))
            break
        except ValueError:
            continue
    else:
        if copie is not None:
            try:
                chemin = f"copie/{c.chemin.relative_to(copie)}"
            except ValueError:
                pass
    return {
        "niveau": _NOMS_ETAT[c.niveau],
        "libelle": NIVEAUX[c.niveau],
        "chemin": se.nettoyer_texte(chemin),
        "texte": se.nettoyer_texte(texte),
    }


def _verifier(a: argparse.Namespace) -> None:
    if a.jours < 1 or a.copie and len(a.dossiers) != 1:
        raise ErreurFederation("champ_invalide", "--jours : au moins 1 ; --copie : se compare à un seul dossier")
    maintenant = maintenant_utc()
    racines = [_chemin(d) for d in a.dossiers]
    copie = a.copie and _chemin(a.copie)
    constats, cles = _examiner(racines, maintenant, a.jours, copie)
    a.code = code_de_sortie(constats)
    if a.etat:
        caches = [x for p in cles for x in (str(p), p.name)]
        caches += [str(c.chemin) for c in constats if se.est_chemin_cle(c.chemin)]
        se.emettre(
            {
                "v": 1,
                "contrat": se.CONTRAT,
                "code": a.code,
                "date": l.ecrire_date(maintenant),
                "constats": [_constat_etat(c, racines, cles, copie) for c in constats],
            },
            caches,
        )
        return
    for c in constats:
        print(f"{NIVEAUX[c.niveau]} — {_propre(str(c.chemin))} : {c.texte}")
    if not a.code:
        print("Rien à signaler." if not constats else "Rien d'autre à signaler.")
    print(f"Date de cette machine : {maintenant:%Y-%m-%d %H:%M} (temps universel).")


def ajouter_commandes(commandes: argparse._SubParsersAction) -> None:
    c = commandes.add_parser("verifier", help="dit ce qui expire bientôt, manque ou est mal rangé, sans rien changer ; sort en 0 (rien), 1 (à prévoir) ou 3 (à corriger)")
    c.add_argument("dossiers", type=Path, nargs="+", help="dossiers écrits par l'outil : identité, zone, autorités, services préparés")
    c.add_argument("--jours", type=int, default=JOURS, help=f"prévenir ce nombre de jours avant la fin d'un certificat ({JOURS})")
    c.add_argument("--copie", type=Path, help="autre copie du même dossier, à comparer")
    c.add_argument("--etat", action="store_true", help="une seule ligne de JSON sur la sortie standard")
    c.set_defaults(faire=lambda a: faire(_verifier, a), code=0)
