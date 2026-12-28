"""Programmes ``mqtt-agent-bus passerelle`` et ``connecteur`` : fichier local jugé en entier, puis service tenu jusqu'à SIGTERM."""
import json
import os
import plistlib
import shutil
import signal
import subprocess
import sys
import time
from datetime import timedelta
from pathlib import Path

import pytest
from federation_outils import Autorite
from test_relais import A, B
from test_reseau import REGLE, Hub, P, Reseau, attendre, envoyer, recus

from mqtt_agent_bus.federation import disque
from mqtt_agent_bus.federation import lancement as la
from mqtt_agent_bus.federation import lecture as l


class Programmes(Reseau):
    """Le même montage, mais chaque service est un vrai programme lancé depuis son fichier."""

    def __init__(self, tmp_path):
        super().__init__(tmp_path)
        self.processus, self.hotes = {}, {}
        self.ecrire("confiance.json", l.ecrire_json({
            "v": 1, "organisations": {o: {"ac_pem": ac.pem, "ac_appareils_pem": "", "revoquee": False} for o, ac in self.ac.items()},
            "zones": {f"zone-{x}": {"organisations": [o], "criticite": "standard", "controleurs": {o: f"claude@maitre-{x}/principal"}}
                      for x, o in (("a", A), ("b", B))}, "certificats_revoques": []}))

    def ecrire(self, nom, texte, mode=0o600):
        (self.tmp / nom).touch(mode)
        (self.tmp / nom).write_text(texte)
        (self.tmp / nom).chmod(mode)
        return nom

    def paire(self, nom, s):
        return {"certificat": self.ecrire(f"{nom}.pem", s.cert_pem), "cle": self.ecrire(f"{nom}.key", s.cle_pem)}

    def liaison(self, nom, port, ac_serveur, emetteur, cn):
        return {"hote": self.hotes.get(nom, "127.0.0.1"), "port": port, "ac": self.ecrire(f"{nom}.ac", ac_serveur.pem), **self.paire(nom, emetteur.signataire(cn))}

    def lien_vers(self, nom, membre, passerelle=P, **change):
        s = self.lien.lien(membre, passerelle, **change)
        return {"hote": self.hotes.get(nom, "127.0.0.1"), "port": self.serveur_p.port, "ac": self.ecrire(f"{nom}.ac", self.ac[passerelle.partition("/")[0]].pem), **self.paire(nom, s)}

    def fichier_passerelle(self, **change):
        membres = [{"nom": f"{o}/connecteur-zone-{x}", "zones": [f"zone-{x}"], "groupe": None, "par": None} for x, o in (("a", A), ("b", B))]
        return self.ecrire("passerelle.json", json.dumps({
            "v": 1, "organisation": A, "confiance": "confiance.json", "base": "passerelle.db", "identite": self.paire("identite-p", self.identite_p),
            "serveur": self.lien_vers("lien-p", P + "+service"), "membres": membres, "gestion": ["zone-a"],
            "voisines": [], "inscription": None, "listes": None, **change}))

    def fichier_connecteur(self, x, **change):
        o, cn, ac = A if x == "a" else B, f"connecteur-zone-{x}", self.zones_ac[f"zone-{x}"]
        return self.ecrire(f"connecteur-{x}.json", json.dumps({
            "v": 1, "organisation": o, "confiance": "confiance.json", "base": f"{x}.db", "identite": self.paire(f"identite-{x}", self.ac[o].signataire(cn)),
            "zone": self.liaison(f"lien-{x}", self.serveurs[x].port, ac, ac, cn),
            "passerelles": [{"nom": P, **self.lien_vers(f"lien-{x}-p", f"{o}/{cn}")}],
            "prefixe": "agents", "avis_non_lu": True, "avis_de_relais": ["administrateurs", "controleurs"],
            "presence": "accords", "entree": None, **change}))

    def lancer(self, role, fichier, *options):
        self.processus[fichier] = subprocess.Popen([sys.executable, "-m", "mqtt_agent_bus", role, "--fichier", str(self.tmp / fichier), *options],
                                                   stderr=open(self.tmp / f"{fichier}.journal", "a"), stdout=subprocess.DEVNULL)
        return self.processus[fichier]

    def fermer(self):
        for p in self.processus.values():
            if p.poll() is None:
                p.kill()
                p.wait()
        super().fermer()


@pytest.fixture
def r(tmp_path):
    if not shutil.which("mosquitto"):
        pytest.skip("mosquitto absent")
    x = Programmes(tmp_path)
    yield x
    x.fermer()


def test_trois_programmes_un_message_puis_un_arret_propre(r):
    r.droits("a", "b", sortie=[REGLE], entree=[REGLE])
    r.droits("b", "a", sortie=[REGLE], entree=[REGLE])
    r.recepteur = Hub(r, "b")
    r.fils.append(r.recepteur)
    r.emetteur = r.agent("a", "agent-serveur-a", "federation/v1/refus/agent-serveur-a")
    r.hotes = {"lien-p": "::1", "lien-a": "::1", "lien-b": "localhost", "lien-b-p": "::1"}                # IPv6, IPv4 et un nom, ensemble
    r.lancer("passerelle", r.fichier_passerelle())
    r.lancer("connecteur", r.fichier_connecteur("a"))
    r.lancer("connecteur", r.fichier_connecteur("b"))
    assert attendre(lambda: r.emetteur.raisons, 10)

    def arrive():
        envoyer(r, f"message-{time.monotonic_ns()}")
        return attendre(lambda: recus(r), 2)
    assert attendre(arrive, 40), {f.name: f.read_text()[-1500:] for f in r.tmp.glob("*.journal")}
    r.processus["passerelle.json"].kill()
    r.processus["passerelle.json"].wait()
    r.recepteur.recus.clear()
    envoyer(r, "message-pendant-la-panne")
    r.lancer("passerelle", "passerelle.json")
    assert attendre(lambda: recus(r), 40)                              # tué net, relancé : rien de perdu, rien en double
    time.sleep(3)
    assert len(recus(r)) == 1
    for p in r.processus.values():
        p.send_signal(signal.SIGTERM)
    assert [p.wait(20) for p in r.processus.values()] == [0, 0, 0]
    assert oct((r.tmp / "passerelle.db").stat().st_mode)[-3:] == "600"


def test_verifier_ne_touche_a_rien(r):
    for role, fichier in (("passerelle", r.fichier_passerelle()), ("connecteur", r.fichier_connecteur("a"))):
        assert r.lancer(role, fichier, "--verifier").wait(20) == 0
    assert not (r.tmp / "passerelle.db").exists() and not (r.tmp / "a.db").exists()


def code(faire):
    with pytest.raises(l.ErreurFederation) as exc:
        faire()
    return exc.value.code


@pytest.mark.parametrize("change", [
    {"v": 2}, {"inconnu": 1}, {"gestion": "zone-a"}, {"membres": [{"nom": "x"}]}, {"base": ""}, {"base": ":memory:"}, {"voisines": [{"nom": f"{B}/passerelle-2"}]},
    {"serveur": "::1"}, {"identite": None}, {"voisines": ["x"]}])
def test_fichier_mal_ecrit(r, change):
    assert code(lambda: la.preparer("passerelle", r.tmp / r.fichier_passerelle(**change), essai=True)) in ("champ_invalide", "version_inconnue")


@pytest.mark.parametrize("mode, nom, attendu", [
    (0o640, "identite-p.key", "fichier_expose"), (0o604, "lien-p.key", "fichier_expose"), (0o620, "passerelle.json", "fichier_expose"),
    (0o602, "confiance.json", "fichier_expose"), (0o644, "confiance.json", None), (0o644, "identite-p.pem", None), (0o664, "lien-p.ac", "fichier_expose")])
def test_droits_des_fichiers(r, mode, nom, attendu):
    """Une clé ne se lit que par son propriétaire ; rien de ce qui décide de la confiance ne s'écrit par un autre."""
    r.fichier_passerelle()
    (r.tmp / nom).chmod(mode)
    def faire():
        return la.preparer("passerelle", r.tmp / "passerelle.json", essai=True)
    assert code(faire) == attendu if attendu else faire()


def test_fichier_d_un_autre_compte(r, monkeypatch):
    """Son propriétaire peut toujours le réécrire, quels que soient les droits du groupe et des autres. Root est admis."""
    f = r.tmp / r.fichier_passerelle()
    moi = os.geteuid()
    monkeypatch.setattr(la.os, "geteuid", lambda: moi + 1)
    if moi:
        assert code(lambda: la.preparer("passerelle", f, essai=True)) == "fichier_expose"
    vrai = Path.stat
    monkeypatch.setattr(Path, "stat", lambda p, **kw: os.stat_result((*vrai(p, **kw)[:4], 0, *vrai(p, **kw)[5:])))
    assert la.preparer("passerelle", f, essai=True)


def test_launchd_ne_relance_pas_un_fichier_a_corriger(r):
    """launchd relance sur tout code autre que 0 et ne sait pas en excepter un."""
    f = r.fichier_passerelle(v=2)
    assert r.lancer("passerelle", f).wait(20) == 78
    assert r.lancer("passerelle", f, "--launchd").wait(20) == 0
    assert (r.tmp / f"{f}.journal").read_text().count("configuration :") == 2


@pytest.mark.parametrize("role", ["passerelle", "connecteur", "inscription", "entree"])
def test_modeles_de_service(role):
    deploy = Path(__file__).parent.parent / "deploy"
    unite = (deploy / "systemd" / f"mqtt-agent-bus-{role}.service").read_text()
    assert "RestartPreventExitStatus=78" in unite and "\nExecStartPre=" not in unite      # le 78 d'une étape préalable relancerait sans fin
    plist = plistlib.loads((deploy / "launchd" / f"mqtt-agent-bus.{role}.plist").read_bytes())
    assert plist["ProgramArguments"][1:3] == [role, "--fichier"] and "--launchd" in plist["ProgramArguments"]


def test_modeles_du_mosquitto_de_la_passerelle():
    """``entree`` l'arrête proprement pour couper une connexion : relancé seulement sur erreur, il resterait arrêté. Même compte et même dossier qu'elle."""
    deploy = Path(__file__).parent.parent / "deploy"
    unites = {x: (deploy / "systemd" / f"mqtt-agent-bus-{x}.service").read_text() for x in ("mosquitto", "entree")}
    assert "\nRestart=always\n" in unites["mosquitto"] and all("\nUser=mosquitto\n" in u and "\nStateDirectory=mqtt-agent-bus-mosquitto\n" in u for u in unites.values())
    plists = {x: plistlib.loads((deploy / "launchd" / f"mqtt-agent-bus.{x}.plist").read_bytes()) for x in ("mosquitto", "entree")}
    assert plists["mosquitto"]["KeepAlive"] is True and plists["mosquitto"]["UserName"] == plists["entree"]["UserName"]
    dossiers = {Path(p["ProgramArguments"][n]).parent for p, n in ((plists["mosquitto"], 2), (plists["entree"], 3))}
    assert len(dossiers) == 1


def test_documents_deposes_pour_l_inscription(r):
    """Chaque minute au plus tard, et dès qu'un document arrive : la date suffit à dire que la passerelle vit."""
    r.lancer("passerelle", r.fichier_passerelle(inscription="documents.json"))
    assert attendre(lambda: (r.tmp / "documents.json").exists(), 20), (r.tmp / "passerelle.json.journal").read_text()
    lu = l.lire_objet((r.tmp / "documents.json").read_text(), 1 << 20)
    assert abs(l.date_utc(lu["emis"], "emis") - la.maintenant_utc()) < timedelta(minutes=2) and lu["lots"] == []


def test_certificats_qui_ne_vont_pas(r):
    mauvais = r.paire("autre", r.ac[A].signataire("connecteur-zone-a"))
    assert code(lambda: la.preparer("passerelle", r.tmp / r.fichier_passerelle(identite=mauvais), essai=True)) == "type_refuse"
    lien = {**r.lien_vers("lien-x", P + "+service"), **r.paire("nu", r.lien.signataire("passerelle-1+service"))}
    assert code(lambda: la.preparer("passerelle", r.tmp / r.fichier_passerelle(serveur=lien), essai=True)) == "lien_refuse"
    croise = {**r.paire("un", r.identite_p), "cle": r.paire("deux", r.ac[A].signataire("passerelle-1"))["cle"]}
    assert code(lambda: la.preparer("passerelle", r.tmp / r.fichier_passerelle(identite=croise), essai=True)) == "cle_refusee"
    etranger = r.paire("etranger", r.ac[B].signataire("passerelle-1"))
    assert code(lambda: la.preparer("passerelle", r.tmp / r.fichier_passerelle(identite=etranger), essai=True)) == "certificat_non_reconnu"


def test_au_demarrage_un_lien_d_un_autre_est_refuse(r):
    """Mosquitto ne lit que le nom : sans ce contrôle, l'erreur se verrait en service, par un silence."""
    ici, p2 = f"{A}/connecteur-zone-a", f"{A}/passerelle-2"
    vieux = la.maintenant_utc() - timedelta(days=366)
    for membre, passerelle, change, dit in (
            (ici, p2, {}, "lien_d_une_autre_passerelle"), (f"{B}/connecteur-zone-a", P, {}, "lien_d_un_autre_membre"), (P + "+service", P, {}, "lien_d_un_autre_membre"),
            (ici, P, {"quand": vieux}, "certificat_expire")):
        x = [{"nom": P, **r.lien_vers("essai", membre, passerelle, **change)}]
        with pytest.raises(l.ErreurFederation) as exc:
            la.preparer("connecteur", r.tmp / r.fichier_connecteur("a", passerelles=x), essai=True)
        assert exc.value.code == dit and "essai.pem" in exc.value.message
    for membre, passerelle, dit in ((f"{B}/passerelle-1", P, "lien_d_un_autre_membre"), (p2 + "+service", p2, "lien_d_un_autre_membre")):
        assert code(lambda: la.preparer("passerelle", r.tmp / r.fichier_passerelle(serveur=r.lien_vers("s", membre, passerelle)), essai=True)) == dit
    voisine = {"nom": f"{B}/passerelle-2", **r.lien_vers("v", f"{A}/passerelle-1", f"{B}/passerelle-2")}
    assert la.preparer("passerelle", r.tmp / r.fichier_passerelle(voisines=[voisine], membres=[{"nom": voisine["nom"], "zones": ["zone-b"], "groupe": None, "par": None}]), essai=True)
    assert code(lambda: la.preparer("passerelle", r.tmp / r.fichier_passerelle(voisines=[{**voisine, "nom": f"{B}/passerelle-3"}]), essai=True)) == "lien_d_une_autre_passerelle"


def test_au_demarrage_l_autorite_du_serveur_doit_etre_celle_de_la_confiance(r):
    """Chiffré et authentifié, mais chez un inconnu : l'autorité écrite à côté du lien ne se prouve pas elle-même."""
    inconnue = r.ecrire("inconnue.ac", Autorite("organisation-a").pem)
    deux = r.ecrire("deux.ac", r.ac[A].pem + (r.tmp / inconnue).read_text())
    for ac in (inconnue, deux, r.ecrire("b.ac", r.ac[B].pem)):
        for role, fichier in (("passerelle", r.fichier_passerelle(serveur={**r.lien_vers("s", P + "+service"), "ac": ac})),
                              ("connecteur", r.fichier_connecteur("a", passerelles=[{"nom": P, **r.lien_vers("e", f"{A}/connecteur-zone-a"), "ac": ac}]))):
            with pytest.raises(l.ErreurFederation) as exc:
                la.preparer(role, r.tmp / fichier, essai=True)
            assert exc.value.code == "certificat_du_lien" and ac in exc.value.message


def test_un_lien_presque_fini_se_dit_au_demarrage(r, caplog):
    x = [{"nom": P, **r.lien_vers("essai", f"{A}/connecteur-zone-a", quand=la.maintenant_utc() - timedelta(days=340))}]
    assert la.preparer("connecteur", r.tmp / r.fichier_connecteur("a", passerelles=x), essai=True)
    assert "essai.pem" in caplog.text and "24 jours" in caplog.text
    caplog.clear()
    assert la.preparer("connecteur", r.tmp / r.fichier_connecteur("a"), essai=True) and "jours" not in caplog.text


def test_erreur_de_configuration_dite_sans_pile_ni_secret(r):
    f = r.fichier_passerelle()
    os.unlink(r.tmp / "identite-p.key")
    assert r.lancer("passerelle", f).wait(20) == 78
    texte = (r.tmp / f"{f}.journal").read_text()
    assert "identite-p.key" in texte and "Traceback" not in texte and "PRIVATE" not in texte


@pytest.mark.parametrize("change, dit", [({"presence": "personne"}, "accords"), ({"avis_de_relais": ["administrateurs"]}, "controleurs")])
def test_reglage_prevu_mais_pas_code_refuse_clairement(r, change, dit):
    with pytest.raises(l.ErreurFederation) as exc:
        la.preparer("connecteur", r.tmp / r.fichier_connecteur("a", **change), essai=True)
    assert exc.value.code == "reglage_pas_encore_code" and dit in exc.value.message
    faute = {nom: ["acords"] if isinstance(valeur, list) else "acords" for nom, valeur in change.items()}
    assert code(lambda: la.preparer("connecteur", r.tmp / r.fichier_connecteur("a", **faute), essai=True)) == "champ_invalide"


def test_fichier_des_signes_de_vie(r):
    def fichier(cn="controleur-zone-a", **change):
        return r.tmp / r.ecrire("signes.json", json.dumps({
            "v": 1, "organisation": A, "zone": "zone-a", "confiance": "confiance.json", "base": "signes.db",
            "identite": r.paire("controleur", r.ac[A].signataire(cn)), "retour_du_principal": "automatique", **change}))
    assert code(lambda: la.preparer_signes(fichier(retour_du_principal="manuel"))) == "reglage_pas_encore_code"
    assert code(lambda: la.preparer_signes(fichier("agent-serveur-a"))) == "type_refuse"
    assert code(lambda: la.preparer_signes(fichier(zone="zone-inconnue"))) == "zone_inconnue"
    assert code(lambda: la.preparer_signes(fichier(base=":memory:"))) == "champ_invalide"
    assert not (r.tmp / "signes.db").exists()
    s = la.preparer_signes(fichier())
    assert code(lambda: la.preparer_signes(fichier())) == "deja_lance" and s.a_publier(la.maintenant_utc())
    (r.tmp / "controleur.key").chmod(0o640)
    assert code(lambda: la.preparer_signes(r.tmp / "signes.json")) == "fichier_expose"


def test_faute_de_frappe_nommee(r):
    with pytest.raises(l.ErreurFederation) as exc:
        la.preparer("passerelle", r.tmp / r.fichier_passerelle(voisine=[]), essai=True)
    assert "'voisine'" in exc.value.message and "voisines" in exc.value.message
    lien = {**r.lien_vers("lien-y", P + "+service"), "prot": 1}
    with pytest.raises(l.ErreurFederation) as exc:
        la.preparer("passerelle", r.tmp / r.fichier_passerelle(serveur=lien), essai=True)
    assert "serveur" in exc.value.message and "'prot'" in exc.value.message


def test_deux_fois_la_meme_base(r):
    f = r.tmp / r.fichier_passerelle()
    premier = la.preparer("passerelle", f)
    assert code(lambda: la.preparer("passerelle", f)) == "deja_lance"
    assert la.preparer("passerelle", f, essai=True) and premier


MONTAGES = """24 1 8:1 / / rw - ext4 /dev/sda1 rw
30 24 0:40 / /mnt/partage\\040commun rw shared:5 - nfs4 nas:/x rw
31 24 0:41 / /mnt/nuage rw - fuse.rclone r: rw
32 30 8:2 / /mnt/partage\\040commun/local rw - xfs /dev/sdb rw
33 24 8:3 / /mnt/cle rw - fuseblk /dev/sdc rw
"""
MAC = """/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
/dev/disk3s5 on /System/Volumes/Data (apfs, local, journaled)
//moi@nas/commun on /Volumes/Mon partage (smbfs, nodev, nosuid)
"""


@pytest.mark.parametrize("montages, chemin, attendu", [
    (disque.lire_linux(MONTAGES), "/var/lib/x.db", None), (disque.lire_linux(MONTAGES), "/mnt/partage commun/x.db", "nfs4"),
    (disque.lire_linux(MONTAGES), "/mnt/partage communal/x.db", None), (disque.lire_linux(MONTAGES), "/mnt/partage commun/local/x.db", None),
    (disque.lire_linux(MONTAGES), "/mnt/nuage/x.db", "fuse.rclone"), (disque.lire_linux(MONTAGES), "/mnt/cle/x.db", None),
    (disque.lire_mac(MAC), "/Volumes/Mon partage/x.db", "smbfs"), (disque.lire_mac(MAC), "/System/Volumes/Data/x.db", None)])
def test_base_sur_un_partage_reseau(montages, chemin, attendu):
    assert disque.partage(montages, Path(chemin)) == attendu


def test_base_sur_un_partage_reseau_refusee(r, monkeypatch):
    monkeypatch.setattr(disque, "montages", lambda: [("/", "cifs")])
    assert code(lambda: la.preparer("passerelle", r.tmp / r.fichier_passerelle(), essai=True)) == "base_sur_un_partage"


def test_reglages_transmis(r):
    c = la.preparer("connecteur", r.tmp / r.fichier_connecteur("a", avis_non_lu=False, avis_de_relais=[]), essai=True)._c
    assert (c._avis_non_lu, c._avis_de_relais, c.passerelles) == (False, (), (P,))
    p = la.preparer("passerelle", r.tmp / r.fichier_passerelle(), essai=True)._p
    assert p.gestion == {"zone-a"} and {i.cn for i in p.table} == {"connecteur-zone-a", "connecteur-zone-b"}
