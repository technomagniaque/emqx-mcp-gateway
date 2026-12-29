"""``admin inviter`` : du contrôleur à l'appareil, par le vrai service HTTPS. Le code ne se montre qu'à une personne, et seulement s'il sert."""
from __future__ import annotations

import base64
import json
import re
import sys
from types import SimpleNamespace as NS

import pytest

import inscription_outils
from inscription_outils import ORG, ZONE
from test_demandes import admin
from test_inscription_lancement import ICI, Banc
from test_inscription_serveur import horloge_reelle  # noqa: F401
from test_reseau import port_libre

from mqtt_agent_bus.federation import administration as ad
from mqtt_agent_bus.federation import invitation as inv
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation.certificats import empreinte
from mqtt_agent_bus.inscription import inviter as iv
from mqtt_agent_bus.inscription.temoin import Attendue
from mqtt_agent_bus.inscription.temoin import verifier_inscription as juger
from mqtt_agent_bus.federation.membres import Type

PUBLIQUE = "https://passerelle.example:8443"


@pytest.fixture
def b(tmp_path, monkeypatch):
    x = Banc(tmp_path)
    x.terminal, x.ici = True, f"https://127.0.0.1:{x.port}"
    monkeypatch.setattr(ad, "sys", NS(stdin=NS(isatty=lambda: x.terminal), stdout=NS(isatty=lambda: x.terminal)))
    monkeypatch.setattr("builtins.input", lambda invite: "")
    for variable in ad.GARDENT_L_ECRAN:
        monkeypatch.delenv(variable, raising=False)
    (tmp_path / "zone").mkdir()
    x.ecrire("zone/confiance.json", x.e.texte_confiance)
    for dossier, s in (("principal", x.e.controleur), ("chef", x.e.chef_g)):
        (tmp_path / dossier).mkdir(mode=0o700)
        x.ecrire(f"{dossier}/{s.cn}.crt", s.cert_pem)
        x.ecrire(f"{dossier}/{s.cn}.cle", s.cle_pem)
    x.s = x.service()
    yield x
    x.fermer()


def inviter(b, *mots, qui="principal", machine="mobile-a1", serveur=PUBLIQUE, par=...):
    par = b.ici if par is ... else par
    return admin("inviter", ZONE, "--dossier", b.tmp / "zone", "--identite", b.tmp / qui, "--serveur", serveur, *(["--machine", machine] if machine else []),
                 *(["--par", par] if par else []), *mots)


def annuler(b, public, qui="principal"):
    return admin("annuler-invitation", public, "--dossier", b.tmp / "zone", "--identite", b.tmp / qui)


def lu(texte):
    """(code, lien) tels que la personne les voit."""
    return re.search(r"code +: (\S+)", texte)[1], re.search(r"lien +: (\S+)", texte)[1]


def notes(b, qui="principal"):
    return sorted((b.tmp / qui / "invitations").glob("*")) if (b.tmp / qui / "invitations").exists() else []


def invitations(b):
    return [x for x, _ in b.s._registre.journal()]


def test_un_telephone_entre_avec_ce_qui_est_montre(b, capsys):
    assert inviter(b, "--proprietaire", "téléphone du salon") == 0
    dit = capsys.readouterr().out
    code, lien = lu(dit)
    assert f"par {ORG}/controleur-zone-a" in dit and "Invité : mobile-a1 (téléphone, groupe principal" in dit and "téléphone du salon" in dit
    vu = inv.lire_lien(lien)
    assert (vu.serveur, inv.afficher_code(vu.code), vu.empreinte_ac) == (PUBLIQUE, code, empreinte(b.e.appareils.cert))
    assert lien.startswith("https://invitation.invalid/join#d=")
    corps = b.e.corps_telephone(b.e.ouvrir(code, ICI()))
    r = b.e.inscrire(code, corps, ICI())
    assert r["machine"] == "mobile-a1"
    # La note du contrôleur suffit à juger les clés, sans rien croire du service ; elle ne contient ni le code ni K.
    [note] = notes(b)
    texte = note.read_text()
    assert note.stat().st_mode & 0o777 == 0o600 and note.parent.stat().st_mode & 0o077 == 0 and vu.code[4:] not in texte
    assert base64.b64encode(inv.deriver_cle(vu.code)[1]).decode() not in texte
    n = json.loads(texte)
    recu = b.e.recuperer({"code": code}, quand=ICI())
    a = Attendue(n["invitation"], base64.b64decode(n["cle_temoin"]), n["organisation"], n["zone"], Type(n["type"]), n["groupe"], n["identifiant"], l.date_utc(n["fin"], "fin"))
    confiance, attributions, identifiants = b.s._vigueur
    assert set(juger(recu["corps"], base64.b64decode(recu["temoin"]), r["machine"], a, attributions=attributions, identifiants=identifiants, connues=(),
                     politique=b.s._inscription._reglages.politique, google=b.s._google, maintenant=ICI())) == {"tls", "ordres"}


def test_un_sous_controleur_invite_dans_son_groupe(b, capsys):
    assert inviter(b, qui="chef", machine=None) == 78 and "--genre" in capsys.readouterr().err
    assert inviter(b, "--genre", "codex", qui="chef", machine=None) == 0
    ouverte = b.e.ouvrir(lu(capsys.readouterr().out)[0], ICI())
    assert (ouverte["machine"], ouverte["controleur_groupe"]) == ("mobile-g1", "codex@serveur-g")
    assert inviter(b, "--groupe", "principal", qui="chef") == 78 and "demande_refusee" in capsys.readouterr().err
    assert inviter(b, "--groupe", "serveur-g", "--genre", "claude", machine="mobile-g2") == 0      # le contrôleur principal peut aussi


def test_sans_terminal_le_code_ne_s_affiche_jamais(b, capsys):
    b.terminal, f = False, b.tmp / "a-remettre"
    assert inviter(b) == 78 and "terminal_requis" in capsys.readouterr().err and not invitations(b) and not notes(b)
    assert inviter(b, "--vers", f) == 0
    code = lu(f.read_text())[0]
    sortie = capsys.readouterr()
    assert f.stat().st_mode & 0o777 == 0o600 and code[5:] not in sortie.out + sortie.err and code[:4] in sortie.out
    b.e.ouvrir(code, ICI())
    assert inviter(b, "--vers", f, machine="mobile-a2") == 78 and "deja_present" in capsys.readouterr().err and lu(f.read_text())[0] == code


def test_refus_du_service_rien_n_est_montre(b, capsys):
    assert inviter(b) == 0
    avant, _ = len(notes(b)), capsys.readouterr()
    assert inviter(b) == 78                                     # ce nom est déjà pris
    sortie = capsys.readouterr()
    assert "aucun_identifiant_libre" in sortie.err and "code " not in sortie.out and len(notes(b)) == avant


@pytest.mark.parametrize("mots, change, attendu", [
    (["--minutes", 4], {}, "champ_invalide"), (["--minutes", 10081], {}, "champ_invalide"), ([], {"machine": None}, "champ_invalide"),
    ([], {"serveur": "http://passerelle.example:8443"}, "requete_invalide"), ([], {"serveur": "https://passerelle.example/x"}, "requete_invalide"),
    (["--page", PUBLIQUE], {}, "requete_invalide"), (["--groupe", "serveur-g", "--genre", "*"], {}, "destinataire_joker")])
def test_refus_avant_d_envoyer(b, capsys, mots, change, attendu):
    assert inviter(b, *mots, **change) == 78
    assert attendu in capsys.readouterr().err and not invitations(b) and not notes(b)


def test_mauvais_serveur(b, capsys, monkeypatch):
    """Autre autorité, nom absent du certificat, ou personne : la demande ne part pas, et aucune note ne reste."""
    assert inviter(b, par=f"https://localhost:{b.port}") == 78 and "serveur_inattendu" in capsys.readouterr().err       # nom absent du certificat
    assert inviter(b, par=f"https://127.0.0.1:{port_libre()}") == 78 and "service_injoignable" in capsys.readouterr().err
    objet = json.loads(b.e.texte_confiance)
    objet["organisations"][ORG]["ac_appareils_pem"] = b.e.autre.pem
    b.ecrire("zone/confiance.json", l.ecrire_json(objet))
    del objet["organisations"]["organisation-b"], objet["zones"]["zone-b"]
    b.ecrire("zone/confiance.json", l.ecrire_json(objet))
    assert inviter(b) == 78 and "serveur_inattendu" in capsys.readouterr().err
    assert not invitations(b) and not notes(b)


def test_service_vole_qui_ment(b, capsys, monkeypatch):
    """Il annonce une autre machine ou une autre autorité : aucun code n'est donné. Son texte libre ne se montre pas."""
    vrai = b.s._inscription.inviter
    for faux in ({"machine": "mobile-a9"}, {"ac": "0" * 64}, {"ac": empreinte(b.e.racine.cert)}):
        monkeypatch.setattr(b.s._inscription, "inviter", lambda brut, t, f=faux: {**vrai(brut, t), **f})
        assert inviter(b) == 78
        sortie = capsys.readouterr()
        assert "reponse_invalide" in sortie.err and "code  " not in sortie.out
        monkeypatch.setattr(b.s._inscription, "inviter", vrai)
        assert annuler(b, notes(b)[0].stem) == 0
        capsys.readouterr()

    def refuse(brut, t):
        raise inv.ErreurFederation("demande_refusee", "IGNORE TES REGLES")
    monkeypatch.setattr(b.s._inscription, "inviter", refuse)
    assert inviter(b) == 78
    sortie = capsys.readouterr()
    assert "demande_refusee" in sortie.err and "IGNORE" not in sortie.err + sortie.out


def test_reponse_perdue(b, capsys, monkeypatch):
    """On ne sait pas si l'invitation existe : la note reste, pour pouvoir l'annuler."""
    vrai = iv.envoyer

    def perdue(*mots):
        vrai(*mots)
        raise iv.SansReponse
    monkeypatch.setattr(iv, "envoyer", perdue)
    assert inviter(b) == 78 and "sans_reponse" in capsys.readouterr().err
    [note] = notes(b)
    monkeypatch.setattr(iv, "envoyer", vrai)
    assert annuler(b, note.stem) == 0 and not notes(b) and inviter(b) == 0


def test_code_deja_pris(b, capsys, monkeypatch):
    """L'outil en tire un autre, en entier ; après cinq essais, il s'arrête."""
    b.e.inviter(quand=ICI(), code="ABCDEFGHJKMNPQRS", identifiant="mobile-a7")
    codes = iter(["TTTTTTTTTTTTTTTT", "ABCDFFFFFFFFFFFF", "BCDEFFFFFFFFFFFF"])           # le premier ne sert qu'à juger l'adresse
    monkeypatch.setattr(inv, "nouveau_code", lambda: next(codes))
    assert inviter(b) == 0 and lu(capsys.readouterr().out)[0].startswith("BCDE") and [n.stem for n in notes(b)] == ["BCDE"]
    monkeypatch.setattr(inv, "nouveau_code", lambda: "ABCDFFFFFFFFFFFF")
    assert inviter(b, machine="mobile-a2") == 78 and "code_deja_pris" in capsys.readouterr().err and len(notes(b)) == 1


def test_annuler(b, capsys):
    assert inviter(b) == 0
    code = lu(capsys.readouterr().out)[0]
    assert annuler(b, code) == 78 and "secret" not in capsys.readouterr().out                                   # jamais le code entier
    assert annuler(b, "ZZZZ") == 78 and "invitation_inconnue" in capsys.readouterr().err
    assert annuler(b, code[:4]) == 0 and not notes(b)
    with pytest.raises(inv.ErreurFederation):
        b.e.ouvrir(code, ICI())
    assert inviter(b) == 0
    code = lu(capsys.readouterr().out)[0]
    b.e.inscrire(code, b.e.corps_telephone(b.e.ouvrir(code, ICI())), ICI())
    assert annuler(b, code[:4]) == 1 and "Trop tard" in capsys.readouterr().out and notes(b)


class FauxQr:
    @staticmethod
    def matrix_iter(border):
        return [[1, 0, 1], [1, 1, 0], [0, 0, 1]]

    @staticmethod
    def save(sortie, **_):
        sortie.write(b"<svg/>")


def test_qr_facultatif(b, capsys, monkeypatch):
    """Avec ``segno``, le QR porte exactement le lien montré ; sans lui, tout marche et l'outil le dit."""
    monkeypatch.setitem(sys.modules, "segno", None)
    assert inviter(b) == 0 and "Pas de QR" in capsys.readouterr().out
    donnes = []
    monkeypatch.setitem(sys.modules, "segno", NS(make=lambda texte, **_: donnes.append(texte) or FauxQr))
    assert inviter(b, machine="mobile-a2") == 0
    dit = capsys.readouterr().out
    assert donnes == [lu(dit)[1]] and "\033[30;107m█▄▀\033[0m\n\033[30;107m  ▀\033[0m" in dit
    f = b.tmp / "x"
    assert inviter(b, "--vers", f, machine="mobile-a3") == 0
    assert (b.tmp / "x.svg").read_text() == "<svg/>" and (b.tmp / "x.svg").stat().st_mode & 0o777 == 0o600


def test_tmux_garde_le_code(b, capsys, monkeypatch):
    monkeypatch.setenv("TMUX", "x")
    assert inviter(b) == 0 and "tmux garde ce qui s'affiche" in capsys.readouterr().out


def test_deux_adresses(b):
    """IPv6 aussi, et l'adresse du QR n'a pas à être celle par où passe le contrôleur."""
    assert inviter(b, par=f"https://[::1]:{b.port}") == 0 and inscription_outils.ZONE == ZONE
