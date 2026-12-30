"""Numéros des machines remplacées, et suspensions (§ 3) : qui porte aujourd'hui les droits d'un nom d'origine.

Bloquer et remplacer sont deux gestes séparés. Un signataire bloque seul, tout de suite : le numéro est **mort**. Remettre
un numéro en service demande la **preuve** d'un administrateur, vérifiée partout : un contrôleur volé ne le peut pas.

Une machine volée garde un nom bloqué. Sa remplaçante s'appelle ``<nom>.r2``, puis ``.r3`` : les droits,
écrits pour le nom d'origine, passent au nouveau numéro sans être refaits. Le nom contient l'ancien, donc un
signataire ne peut pas déclarer « remplaçante » la machine d'un autre groupe.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Set
from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol

from .erreurs import ErreurFederation
from .lecture import separer_numero
from .membres import PRINCIPAL


class Signee(Protocol):
    """Texte signé par une personne (``preuves.py``) : remettre un numéro en service, ou ouvrir un droit."""

    @property
    def empreinte(self) -> str: ...

    @property
    def cle(self) -> str | None: ...


@dataclass(frozen=True)
class Accord:
    """Texte d'une zone que signe un administrateur, à côté de ses autres signatures."""

    empreinte: str
    cle: str | None


@dataclass(frozen=True)
class Preuve:
    """Accord d'un administrateur pour **une** machine et **un** numéro. Le vol suivant la rend sans effet."""

    machine: str                  # nom d'origine
    brule: int                    # plus grand numéro mort au moment de l'accord
    valable: int                  # brule + 1 : remplacement ; 1 : vol levé
    empreinte: str                # SHA-256 du texte
    cle: str | None = None        # SHA-256 de la clé publique qui l'a signée ; ``None`` : décision du secours


SENSIBLE, TOUJOURS, JAMAIS = "sensible", "toujours", "jamais"
DEUX_JUGES, UN_ADMINISTRATEUR = "deux_juges", "un_administrateur"
PAR_LE_SECOURS, A_DEUX, PRINCIPAL_SEUL = "secours", "principal_et_administrateur", "principal"
TELEPHONE, CLE_MATERIELLE, PHRASE = "telephone", "cle_materielle", "phrase"


@dataclass(frozen=True)
class Administrateur:
    """Une personne : son téléphone, une clé matérielle, ou une clé gardée dans un fichier ouvert par une phrase. Les deux
    dernières ne sont pas membres du réseau : elles ne signent que des preuves, de la même façon qu'un téléphone. ``genre``
    est déclaré par le secours. ``groupe`` : responsable de ce groupe seulement ; il n'ouvre aucun droit."""

    genre: str
    cle: str                      # SHA-256 de la clé publique
    groupe: str | None = None     # ``None`` : toute la zone


@dataclass(frozen=True)
class Nomination:
    """Administrateur ajouté sans le secours (``nominations.py``)."""

    nom: str                      # nom exact, numéro compris
    administrateur: Administrateur
    emis: datetime
    empreinte: str                # SHA-256 du texte
    cle: str | None = None        # clé de l'administrateur qui l'accepte ; ``None`` : décision du secours


@dataclass(frozen=True)
class Nominations:
    organisation: str
    zone: str
    mandat: int
    version: int
    emis: datetime
    nominations: tuple[Nomination, ...]
    empreinte: str
    garde: bool = False
    cert_pem: str = ""            # certificat du signataire : ses nommés tombent avec lui
    signataire: str = ""          # son CN
    accords: frozenset[str] = frozenset()     # clés qui confirment un retrait


@dataclass(frozen=True)
class Reglages:
    """Réglages d'une zone pour une organisation, signés par le secours seulement (``reglages.py``)."""

    organisation: str
    zone: str
    version: int
    emis: datetime
    levee: bool                   # un vol peut-il être levé ?
    ouverture: str                # droits qu'un administrateur doit confirmer : sensible, toujours, jamais (``droits.py``)
    nomination: str               # qui ajoute un administrateur : secours, principal_et_administrateur
    seuil: int                    # clés à réunir pour changer ces réglages : 1 ou 2
    successeur: str               # qui confirme les successeurs du principal : principal_et_administrateur, principal
    vol: int                      # qui déclare le principal volé (``releve.py``) : 1, 2 ou 3
    secours_partage: str          # écarter un secours qui sert à plusieurs zones : deux_juges, un_administrateur
    genres: frozenset[str]        # genres d'administrateur dont la preuve compte
    administrateurs: Mapping[str, Administrateur]       # par nom exact, numéro compris
    decisions: frozenset[str]     # SHA-256 des textes de preuve que le secours accepte lui-même
    empreinte: str
    fin_signatures: datetime | None = None
    garde: bool = False
    secours: frozenset[str] = frozenset()     # CN des secours qui ont signé
    accords: frozenset[str] = frozenset()     # clés d'administrateurs qui ont signé aussi


@dataclass(frozen=True)
class Document:
    organisation: str
    zone: str
    groupe: str | None            # ``None`` : toute la zone ; sinon le groupe du sous-contrôleur qui signe
    mandat: int
    version: int
    emis: datetime
    brules: Mapping[str, int]     # nom d'origine -> plus grand numéro mort
    preuves: tuple[Preuve, ...]
    suspendus: frozenset[str]
    empreinte: str
    signataire: str = ""
    garde: bool = False
    laisse: bool = False          # son signataire n'a plus le rôle du principal : ses blocages comptent encore


@dataclass(frozen=True)
class ClesOrdres:
    """Clé d'ordres que chaque téléphone doit avoir (``cles_ordres.py``)."""

    organisation: str
    zone: str
    groupe: str | None
    mandat: int
    version: int
    emis: datetime
    cles: Mapping[str, str]       # nom exact, numéro compris -> SHA-256 de la clé publique
    empreinte: str
    signataire: str = ""
    garde: bool = False
    accords: Mapping[str, tuple[Accord, ...]] = field(default_factory=dict)      # nom exact -> accords donnés pour cette clé-là
    cle_signataire: str = ""      # il ne se donne jamais l'accord, même nommé administrateur avec la même clé


_Place = tuple[str, str, "str | None", str]        # organisation, zone, groupe du document, nom d'origine


@dataclass(frozen=True)
class Verdict:
    origine: str
    refus: ErreurFederation | None


class Identifiants:
    """Documents en vigueur, tous signataires réunis. L'ordre d'arrivée ne compte pas."""

    def __init__(self, documents: Iterable[Document] = (), reglages: Iterable[Reglages] = (),
                 deja_admises: Iterable[tuple[str, str, str, str]] = (), nominations: Iterable[Nominations] = (),
                 cles_ordres: Iterable[ClesOrdres] = (),
                 telephones_attribues: Iterable[tuple[str, str, str]] = (), accords_morts: Set[str] = frozenset(),
                 traces: Iterable[Document] = ()):
        """``deja_admises`` : (organisation, zone, empreinte, portée) des preuves acceptées avant la perte de leur
        administrateur. Portée : son groupe, vide pour toute la zone ; sans elle, recopier la preuve d'un responsable perdu
        l'étendrait à toute la zone. ``telephones_attribues`` : (zone, groupe qualifié, nom d'origine). Le document de clés d'un
        sous-contrôleur est ignoré pour tout autre téléphone. ``accords_morts`` : retirés d'un document de clés (``etat.py``).
        ``traces`` : blocages et preuves d'un groupe gardés en mémoire après révocation du signataire ; absents de ``documents``."""
        self.documents = tuple(documents)
        tous = (*self.documents, *traces)
        self.reglages = {(r.organisation, r.zone): r for r in reglages}
        self._deja_admises: dict[tuple[str, str, str], set[str | None]] = {}
        for organisation, zone, empreinte, portee in deja_admises:
            self._deja_admises.setdefault((organisation, zone, empreinte), set()).add(portee or None)
        self._nominations = {(n.organisation, n.zone): n for n in nominations}
        # Tables faites une fois : chaque message ne coûte que quelques recherches, quel que soit le nombre de documents.
        self._brules: dict[_Place, int] = {}
        self._suspendus: set[_Place] = set()
        self._groupes: dict[tuple[str, str, str], set[str]] = {}         # groupes dont le document cite cette machine
        self._valables: dict[tuple[_Place, int], int] = {}               # (place, numéro mort) -> numéro valable
        self._levees_controleur: set[tuple[_Place, int]] = set()         # (place, numéro mort) levés dans un document du contrôleur
        for d in tous:
            for m, n in d.brules.items():
                place = self._place(d, m)
                self._brules[place] = max(n, self._brules.get(place, 0))
        for d in self.documents:
            self._suspendus.update(self._place(d, m) for m in d.suspendus)
        self._nominateurs: dict[tuple[str, str], frozenset[str]] = {}
        self._cles: dict[tuple[str, str], dict[str, str | None]] = {}    # clé -> portée
        self._nommes_en_vigueur: dict[tuple[str, str], dict[str, str]] = {}   # clé nommée à deux -> empreinte de sa nomination
        self._noms_de_cle: set[tuple[str, str, str]] = set()
        for lieu, r in self.reglages.items():
            cles = self._cles_en_regle(r, r.administrateurs)
            self._nominateurs[lieu] = self.administrateurs_du_secours(r)
            nominations = self._nommes(r)
            nommes = {nom: x.administrateur for nom, x in nominations.items()}
            self._nommes_en_vigueur[lieu] = {x.administrateur.cle: x.empreinte for x in nominations.values()}
            self._cles[lieu] = {**cles, **self._cles_en_regle(r, nommes)}
            self._noms_de_cle |= {(*lieu, separer_numero(nom)[0]) for nom, a in (*r.administrateurs.items(), *nommes.items())
                                  if a.genre != TELEPHONE}
        # Chaque clé d'ordres compte par son accord, jugé comme celui d'un droit sensible ; les autres du document restent.
        attribues, cles_ordres = set(telephones_attribues), tuple(cles_ordres)
        self._accords_de_cles = [(k.organisation, k.zone, m, k, a) for k in cles_ordres for m in k.cles for a in k.accords.get(m, ()) if a.cle != k.cle_signataire]
        accordees = {(id(k), m) for o, z, m, k, a in self._accords_de_cles if a.empreinte not in accords_morts and self.admise(o, z, a)}
        self._cles_ordres: dict[_Place, tuple[str, str]] = {             # ici le nom exact -> (clé, signataire)
            (k.organisation, k.zone, k.groupe, m): (cle, k.signataire) for k in cles_ordres for m, cle in k.cles.items()
            if (id(k), m) in accordees and (k.groupe is None or (k.zone, f"{k.organisation}/{k.groupe}", separer_numero(m)[0]) in attribues)}
        for d in tous:
            r = self.reglages.get((d.organisation, d.zone))
            for p in d.preuves:
                if r is None or (p.valable == 1 and not r.levee):
                    continue
                for portee in self._portees(r, p):
                    if portee is None or d.groupe in (None, portee):
                        vise = self._place(d, p.machine, portee), p.brule
                        self._valables[vise] = max(p.valable, self._valables.get(vise, 0))
                        if d.groupe is None and p.valable == 1:
                            self._levees_controleur.add(vise)

    def _place(self, d: Document, machine: str, portee: str | None = None) -> _Place:
        groupe = d.groupe or portee
        if groupe:
            self._groupes.setdefault((d.organisation, d.zone, machine), set()).add(groupe)
        return d.organisation, d.zone, groupe, machine

    def _nommes(self, r: Reglages) -> dict[str, Nomination]:
        """Administrateurs ajoutés à deux. L'accord vient d'un administrateur nommé par le secours pour toute la zone : pas de
        chaîne. Un nom ou une clé que le secours a déjà nommés ne reviennent que par lui."""
        n = self._nominations.get((r.organisation, r.zone))
        if n is None or r.nomination != A_DEUX:
            return {}
        origines = {separer_numero(nom)[0] for nom in r.administrateurs}
        cles = {a.cle for a in r.administrateurs.values()}
        return {x.nom: x for x in n.nominations
                if separer_numero(x.nom)[0] not in origines and x.administrateur.cle not in cles
                and (x.empreinte in r.decisions or self._nomme(r, x)
                     or (r.organisation, r.zone, x.empreinte) in self._deja_admises)}

    def administrateurs(self, organisation: str, zone: str) -> list[tuple[str, Administrateur, bool]]:
        """(nom, administrateur, compte aujourd'hui) : ceux du secours, puis ceux nommés à deux."""
        r, cles = self.reglages[organisation, zone], self._cles.get((organisation, zone), {})
        tous = [*r.administrateurs.items(), *((nom, x.administrateur) for nom, x in self._nommes(r).items())]
        return [(nom, a, a.cle in cles) for nom, a in tous]

    def blocages(self, organisation: str, zone: str) -> list[tuple[str, str | None, int, int | None]]:
        """(nom d'origine, groupe, dernier numéro bloqué, numéro autorisé à sa place)."""
        return [(m, g, n, self._valables.get((place, n))) for place, n in sorted(self._brules.items(), key=lambda x: (x[0][3], x[0][2] or ""))
                for o, z, g, m in [place] if (o, z) == (organisation, zone)]

    def suspendus(self, organisation: str, zone: str) -> list[tuple[str, str | None]]:
        return sorted(((m, g) for o, z, g, m in self._suspendus if (o, z) == (organisation, zone)), key=str)

    def administrateurs_du_secours(self, r: Reglages) -> frozenset[str]:
        """Clés en règle nommées par le secours pour toute la zone : elles seules nomment, ou complètent un secours."""
        return frozenset(c for c, portee in self._cles_en_regle(r, r.administrateurs).items() if portee is None)

    def juges(self, organisation: str, zone: str) -> frozenset[str]:
        """Clés de tous les administrateurs en règle pour toute la zone."""
        return frozenset(c for c, portee in self._cles.get((organisation, zone), {}).items() if portee is None)

    def responsables(self, organisation: str, zone: str) -> dict[str, str]:
        """Clé -> groupe, pour chaque responsable d'un groupe en règle : sa preuve ne compte que dans ce groupe."""
        return {c: portee for c, portee in self._cles.get((organisation, zone), {}).items() if portee is not None}

    def nommes_juges(self, organisation: str, zone: str) -> dict[str, str]:
        """Empreinte de sa nomination -> clé, pour chaque administrateur de toute la zone ajouté sans le secours et en règle."""
        juges = self.juges(organisation, zone)
        return {e: c for c, e in self._nommes_en_vigueur.get((organisation, zone), {}).items() if c in juges}

    def _nomme(self, r: Reglages, x: Nomination) -> bool:
        return x.cle in self._nominateurs[r.organisation, r.zone]

    # --- une machine dont on connaît l'organisation et le groupe -----------------------------------
    @staticmethod
    def _places(zone: str, groupe: str, origine: str) -> tuple[_Place, _Place]:
        """Les deux documents qui décident d'elle : celui de toute la zone, et celui de son groupe."""
        organisation, _, nom = groupe.partition("/")
        return (organisation, zone, None, origine), (organisation, zone, nom, origine)

    def brule(self, zone: str, groupe: str, origine: str) -> int:
        """Plus grand numéro mort, 0 si aucun."""
        return max(self._brules.get(p, 0) for p in self._places(zone, groupe, origine))

    def numero(self, zone: str, groupe: str, origine: str) -> int | None:
        """Seul numéro valable ; ``None`` tant qu'aucune preuve ne le désigne. Entre un remplacement et une levée du même
        numéro, le remplacement l'emporte : la première machine reste morte ; une levée du groupe ne lève pas le blocage du contrôleur."""
        p_ctrl, p_grp = self._places(zone, groupe, origine)
        b_ctrl, b_grp = self._brules.get(p_ctrl, 0), self._brules.get(p_grp, 0)
        brule = max(b_ctrl, b_grp)
        if not brule:
            return 1
        if remp := max((v for p in (p_ctrl, p_grp) if (v := self._valables.get((p, brule), 0)) > 1), default=0):
            return remp
        if (p_ctrl, brule) in self._levees_controleur or (p_grp, brule) in self._levees_controleur:
            return 1
        if self._valables.get((p_grp, brule), 0) == 1 and (
            not b_ctrl or (p_ctrl, b_ctrl) in self._levees_controleur or (p_grp, b_ctrl) in self._levees_controleur
        ):
            return 1
        return None

    def admise(self, organisation: str, zone: str, p: Signee) -> bool:
        """Accord valable pour **toute la zone** : seul un tel accord ouvre un droit."""
        r = self.reglages.get((organisation, zone))
        return r is not None and None in self._portees(r, p)

    def _portees(self, r: Reglages, p: Signee) -> set[str | None]:
        """Où cette preuve compte : un groupe, ou ``None`` pour toute la zone. Vide : nulle part."""
        portees = set(self._deja_admises.get((r.organisation, r.zone, p.empreinte), ()))
        if p.empreinte in r.decisions:
            portees.add(None)
        cles = self._cles[r.organisation, r.zone]
        if p.cle is not None and p.cle in cles:
            portees.add(cles[p.cle])
        return portees

    def _cles_en_regle(self, r: Reglages, administrateurs: Mapping[str, Administrateur]) -> dict[str, str | None]:
        """Un administrateur se juge sur les blocages et les suspensions **seulement**, jamais sur une preuve : sinon, il
        pourrait se rétablir lui-même. Le sous-contrôleur d'un groupe peut aussi bloquer le responsable de ce groupe."""
        cles = dict[str, str | None]()
        for nom, a in administrateurs.items():
            origine, numero = separer_numero(nom)
            groupe = f"{r.organisation}/{a.groupe or PRINCIPAL}"
            if a.genre in r.genres and numero > self.brule(r.zone, groupe, origine) and not self.suspendu(r.zone, groupe, origine):
                cles[a.cle] = a.groupe
        return cles

    def a_retenir(self, ouvertures: Iterable[tuple[str, str, Signee]] = ()) -> set[tuple[str, str, str, str]]:
        """(empreinte de la preuve, portée, nomination, empreinte des réglages) admises aujourd'hui grâce à un administrateur
        en règle. Nomination : empreinte de celle qui l'a ajouté, vide s'il vient du secours ; la preuve tombe avec elle.
        ``ouvertures`` : (organisation, zone, accord) des documents de droits."""
        toutes = [*((d.organisation, d.zone, p) for d in self.documents for p in d.preuves), *((o, z, a) for o, z, _, _, a in self._accords_de_cles), *ouvertures]
        retenues = {(p.empreinte, self._cles[o, z][p.cle] or "", self._nommes_en_vigueur[o, z].get(p.cle, ""), self.reglages[o, z].empreinte) for o, z, p in toutes
                    if p.cle is not None and p.cle in self._cles.get((o, z), {})}
        return retenues | {(x.empreinte, "", "", r.empreinte) for lieu, n in self._nominations.items()
                           if (r := self.reglages.get(lieu)) and r.nomination == A_DEUX for x in n.nominations if self._nomme(r, x)}

    def nommes(self) -> list[tuple[str, Nominations]]:
        """(empreinte de la nomination, document qui la porte) de chaque administrateur ajouté à deux."""
        return [(x, self._nominations[lieu]) for lieu, cles in self._nommes_en_vigueur.items() for x in cles.values()]

    def nom_en_vigueur(self, zone: str, groupe: str, origine: str) -> str | None:
        numero = self.numero(zone, groupe, origine)
        return origine if numero == 1 else numero and f"{origine}.r{numero}"

    def suspendu(self, zone: str, groupe: str, origine: str) -> bool:
        return any(p in self._suspendus for p in self._places(zone, groupe, origine))

    def exiger_cle_ordres(self, zone: str, nom: str, groupe: str, empreinte: str) -> None:
        """Clé qui signe un ordre de ce téléphone. Celle que retient le contrôleur l'emporte sur celle du sous-contrôleur."""
        du_controleur, du_groupe = (self._cles_ordres.get(p, ("", ""))[0] for p in self._places(zone, groupe, nom))
        if (du_controleur or du_groupe) == empreinte:
            return
        if du_groupe == empreinte:
            raise ErreurFederation("cle_ordres_inconnue", "le contrôleur nomme encore une autre clé ; il doit retirer ce téléphone de son document")
        raise ErreurFederation("cle_ordres_inconnue", "le contrôleur n'a pas retenu cette clé d'ordres pour ce téléphone, ou aucun administrateur n'a donné son accord")

    def desaccords_de_cles(self) -> list[tuple[str, str, str, str, str]]:
        """(organisation, zone, téléphone, signataire qui l'emporte, sous-contrôleur) : à signaler, jamais à taire."""
        return sorted((o, z, m, autre[1], signataire) for (o, z, groupe, m), (cle, signataire) in self._cles_ordres.items()
                      if groupe and (autre := self._cles_ordres.get((o, z, None, m))) and autre[0] != cle)

    # --- seul passage d'un nom reçu à son nom d'origine ----------------------------------------------
    def juger(self, zone: str, nom: str, groupes: Iterable[str], *, trancher: bool) -> Verdict:
        """**Seule fonction** qui rend le nom d'origine d'un membre, donc ses droits, et juge son numéro avec lui.

        ``groupes`` : groupes qualifiés possibles de cette machine, un seul quand on le connaît. S'ils ne donnent pas
        tous la même réponse, ``trancher`` refuse (zone de destination) ; sinon la zone de destination tranchera."""
        origine = separer_numero(nom)[0]
        refus = [self._refus(zone, g, origine, nom) for g in groupes]
        if refus and all(refus):
            return Verdict(origine, refus[0])
        return Verdict(origine, _indetermine() if trancher and (any(refus) or not refus) else None)

    def est_une_cle(self, zone: str, groupe: str, origine: str) -> bool:
        """Nom d'une clé d'administrateur sans téléphone : aucune machine ne le porte."""
        return (groupe.partition("/")[0], zone, origine) in self._noms_de_cle

    def _refus(self, zone: str, groupe: str, origine: str, nom: str) -> ErreurFederation | None:
        if self.est_une_cle(zone, groupe, origine):
            return ErreurFederation("nom_de_cle", "ce nom désigne une clé d'administrateur, pas une machine")
        valable = self.nom_en_vigueur(zone, groupe, origine)
        if nom != valable:
            suite = f"il a été remplacé par {valable}" if valable else "aucun remplaçant n'est encore autorisé"
            return ErreurFederation("identifiant_perime", f"cet identifiant n'est plus valable ; {suite}")
        if self.suspendu(zone, groupe, origine):
            return ErreurFederation("identifiant_suspendu", "cet identifiant est suspendu")
        return None

    def exiger(self, zone: str, nom: str, groupe: str) -> str:
        """Nom d'origine d'un membre dont le certificat donne le groupe. Le refus ne dit pas le nom valable : l'auteur
        d'un message refusé est peut-être le voleur."""
        verdict = self.juger(zone, nom, [groupe], trancher=True)
        if verdict.refus:
            message = "cet identifiant n'est plus valable" if verdict.refus.code == "identifiant_perime" else verdict.refus.message
            raise ErreurFederation(verdict.refus.code, message)
        return verdict.origine

    def groupes_possibles(self, zone: str, organisations: Iterable[str], nom: str) -> list[str]:
        """Vu de l'extérieur, on ne sait pas dans quel groupe est une machine. Un groupe dont le document ne la cite pas
        donnerait la même réponse que le groupe principal : il est inutile de le juger."""
        origine = separer_numero(nom)[0]
        return [f"{o}/{g}" for o in organisations for g in sorted({PRINCIPAL, *self._groupes.get((o, zone, origine), ())})]


def _indetermine() -> ErreurFederation:
    return ErreurFederation("identifiant_indetermine", "impossible de dire à quelle organisation est cette machine")
