"""Commande ``revoquer`` (contrat § 15) : la liste signée est rejugée par une passerelle neuve."""
import json
from datetime import timedelta

import pytest
from federation_outils import Autorite
from test_demandes import PHRASE
from test_bloquer import publier
from test_demandes import admin, lieu, modele, porter  # noqa: F401
from test_documents_admin import zone  # noqa: F401
from test_droits_admin import z  # noqa: F401
from test_voler import v  # noqa: F401

from mqtt_agent_bus.federation import documents as do
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import releve as rv
from mqtt_agent_bus.federation import revoquer as rq
from mqtt_agent_bus.federation import vues
from mqtt_agent_bus.federation.certificats import empreinte, lire_certificat
from mqtt_agent_bus.federation.erreurs import ErreurFederation
from mqtt_agent_bus.federation.rejeu import Rejeu
from mqtt_agent_bus.federation.reseau import maintenant_utc
from mqtt_agent_bus.federation.revocations import lire_revocations, signer_revocations

INCONNU, AUTRE = "ab" * 32, "cd" * 32


def revoquer(z, *mots, secours="s1"):  # noqa: F811
    z.terminal = True
    return admin("revoquer", *mots, "--dossier", z.z, "--secours", z.racine / secours)


def crt(z, d):  # noqa: F811
    genre = {"s": "admin", "c": "controleur"}.get(d[0], "souscontroleur")
    (p,) = (z.racine / d).glob(f"{genre}-*.crt")
    return p


def marque(p):
    return empreinte(lire_certificat(p.read_text()))


def lue(z, version, n=1):  # noqa: F811
    return lire_revocations((z.z / "documents" / f"revocations-admin-organisation-a-{n}-{version}.json").read_text())


def ecartes(z, *fichiers):  # noqa: F811
    r = Rejeu([z.z], maintenant_utc())
    r.fermer()

    def un(p):
        try:
            r.confiance.verifier(p.read_text(), "organisation-a", maintenant_utc())
        except ErreurFederation as exc:
            return exc.code
        return None
    return [un(p) for p in fichiers]


def liste_de(z, par, vises, zone_=None, groupes=(), nom="autre"):  # noqa: F811
    """Une liste qu'un autre signataire a publiée avant."""
    z.terminal = True
    s = do._signataire(z.racine / par) if par.startswith("s") else vues.controleur(z.racine / par, "zone-a")
    texte = l.ecrire_json({"v": 1, "organisation": "organisation-a", "mandat": 1, "version": 1, "emis": l.ecrire_date(maintenant_utc()), "pour_zone": zone_,
                           "revoques": list(vises), "groupes": list(groupes), "documents_gardes": []})
    (z.z / "documents" / f"revocations-{nom}-1.json").write_text(signer_revocations(texte, s))


def test_premiere_puis_la_suivante_redit_tout(z, capsys):  # noqa: F811
    assert revoquer(z, INCONNU, "--groupe", "mobile-g") == 0
    dit = capsys.readouterr().out
    assert "Sans effet d'ici là" in dit
    assert INCONNU in dit and "absent de ce dossier" in dit and "tout le groupe mobile-g" in dit and "détruire l'ancienne clé" in dit and "prévenir" in dit
    assert revoquer(z, AUTRE) == 0
    assert "Redit de ses listes précédentes : 2" in capsys.readouterr().out
    x = lue(z, 2)
    assert set(x.revoques) == {INCONNU, AUTRE} and x.groupes == ("mobile-g",) and x.version == 2
    assert revoquer(z, INCONNU) == 78 and "rien_a_changer" in capsys.readouterr().err


def test_non_ne_signe_rien(z, monkeypatch, capsys):  # noqa: F811
    questions = []
    monkeypatch.setattr("builtins.input", lambda q: questions.append(q) or "non")
    assert revoquer(z, INCONNU) == 78 and "refuse" in capsys.readouterr().err and "DÉFINITIF" in questions[0]
    assert not list((z.z / "documents").glob("revocations-*"))


def test_terminal_obligatoire(z, capsys):  # noqa: F811
    z.terminal = False
    assert admin("revoquer", INCONNU, "--dossier", z.z, "--secours", z.racine / "s1") == 78 and "terminal_requis" in capsys.readouterr().err


def test_un_controleur_et_ce_qui_tombe(z, capsys):  # noqa: F811
    publier(z, 1, {"mobile-m": 1})
    assert revoquer(z, crt(z, "c")) == 0
    dit = capsys.readouterr().out
    assert "declarer-vol" in dit and "identifiants-1.json, signé le" in dit and "une machine volée redeviendrait valable" in dit
    assert ecartes(z, crt(z, "c")) == ["certificat_revoque"]


def test_garder_un_document_honnete(z, capsys):  # noqa: F811
    publier(z, 1, {"mobile-m": 1})
    e = rv.empreinte_du_corps((z.z / "documents" / "identifiants-1.json").read_text())
    assert revoquer(z, crt(z, "c"), "--garder", INCONNU) == 78 and "document_inconnu" in capsys.readouterr().err
    assert revoquer(z, crt(z, "c"), "--garder", e) == 0
    dit = capsys.readouterr().out
    assert "gardés à votre demande : identifiants-1.json" in dit and "redeviendrait valable" not in dit
    assert revoquer(z, AUTRE) == 0 and lue(z, 2).documents_gardes == (e,)          # la suivante le garde encore
    r = Rejeu([z.z], maintenant_utc())
    assert r.etat.identifiants(r.confiance, maintenant_utc()).blocages("organisation-a", "zone-a")
    r.fermer()


def test_revocations_d_un_controleur_revoque(v, capsys):  # noqa: F811
    """Recopiées d'office, avec leur date ; celles d'un voleur se laissent tomber une par une."""
    h = crt(v, "h")
    liste_de(v, "c", [marque(h), INCONNU], "zone-a")
    assert ecartes(v, h) == ["certificat_revoque"]
    assert revoquer(v, crt(v, "c"), "--laisser-tomber", AUTRE) == 78 and "revocation_inconnue" in capsys.readouterr().err
    assert revoquer(v, crt(v, "c"), "--laisser-tomber", INCONNU) == 0
    dit = capsys.readouterr().out
    recopie, _, abandon = dit.partition("ABANDONNÉES")
    assert f"{marque(h)}, révoqué le 2" in recopie.partition("RECOPIÉES")[2] and INCONNU in abandon
    assert set(lue(v, 1).revoques) == {marque(crt(v, "c")), marque(h)} and ecartes(v, h, crt(v, "c")) == ["certificat_revoque"] * 2


def test_un_controleur_ne_fait_pas_voter_contre_un_secours(z, capsys):  # noqa: F811
    """Sa liste ne pouvait rien contre un secours : la recopier lui donnerait une voix sur les deux qu'il faut."""
    s2 = crt(z, "s2")
    (z.z / "s2.crt").write_text(s2.read_text())
    liste_de(z, "c", [marque(s2)], "zone-a")
    assert revoquer(z, crt(z, "c")) == 0 and marque(s2) not in lue(z, 1).revoques and marque(s2) not in capsys.readouterr().out


def test_liste_d_un_sous_controleur(v, capsys):  # noqa: F811
    """Il ne révoque que dans son groupe : ce qui ne se vérifie pas ici ne prend pas la force d'un secours."""
    h = crt(v, "h")
    (v.z / "h.crt").write_text(h.read_text())
    liste_de(v, "g", [INCONNU, marque(h)])
    assert revoquer(v, crt(v, "g")) == 0
    dit = capsys.readouterr().out
    assert INCONNU in dit.partition("NON RECOPIÉES")[2] and marque(h) not in dit and "intérim" in dit
    assert set(lue(v, 1).revoques) == {marque(crt(v, "g"))} and ecartes(v, h) == [None]


def test_un_secours_n_en_revoque_pas_un_autre_tout_seul(z, capsys):  # noqa: F811
    assert revoquer(z, crt(z, "s1")) == 78 and "signataire_refuse" in capsys.readouterr().err
    assert revoquer(z, crt(z, "s2")) == 0 and "PAS ENCORE RÉVOQUÉ" in capsys.readouterr().out and ecartes(z, crt(z, "s2")) == [None]


def test_les_deux_certificats_d_une_passerelle(z, capsys):  # noqa: F811
    ac = Autorite("essai")
    for n in "12":
        (z.z / f"p{n}.crt").write_text(ac.signataire("passerelle-p").cert_pem)
    un, deux = z.z / "p1.crt", z.z / "p2.crt"
    assert revoquer(z, un) == 78 and f"second_certificat : passerelle-p a aussi le certificat {marque(deux)}" in capsys.readouterr().err
    assert revoquer(z, un, deux) == 0 and "RESTE VALABLE" in capsys.readouterr().out                 # d'une autorité inconnue : jamais dit révoqué
    (z.z / "p3.crt").write_text(ac.signataire("passerelle-q").cert_pem)
    assert revoquer(z, z.z / "p3.crt") == 0 and "un seul de passerelle-q est connu ici" in capsys.readouterr().out


def test_un_seul_si_c_est_voulu(z):  # noqa: F811
    ac = Autorite("essai")
    for n in "12":
        (z.z / f"p{n}.crt").write_text(ac.signataire("passerelle-p").cert_pem)
    assert revoquer(z, z.z / "p1.crt", "--un-seul") == 0 and len(lue(z, 1).revoques) == 1


def test_zones_non_regardees(z, capsys):  # noqa: F811
    c = json.loads((z.z / "confiance.json").read_text())
    c["zones"]["zone-c"] = json.loads(json.dumps(c["zones"]["zone-a"]))
    (z.z / "confiance.json").write_text(json.dumps(c))
    assert revoquer(z, INCONNU) == 0 and "ZONES NON REGARDÉES : zone-c" in capsys.readouterr().out


@pytest.mark.parametrize(("mots", "code"), [((), "rien_a_changer"), (("nexiste-pas.crt",), "fichier_illisible"), (("--groupe", "PAS UN GROUPE"), "champ_invalide")])
def test_demandes_refusees(z, capsys, mots, code):  # noqa: F811
    assert revoquer(z, *mots) == 78 and code in capsys.readouterr().err and not list((z.z / "documents").glob("revocations-*"))


def test_un_dossier_illisible_arrete_tout(z, capsys):  # noqa: F811
    """Une liste qu'on ne sait pas lire dit peut-être ce qui est déjà révoqué."""
    (z.z / "documents" / "revocations-x-1.json").write_text("{")
    assert revoquer(z, INCONNU) == 78 and "revocations-x-1.json : illisible" in capsys.readouterr().err


def test_seul_un_secours(z, capsys):  # noqa: F811
    assert revoquer(z, INCONNU, secours="c") == 78 and "secours_introuvable" in capsys.readouterr().err


def test_liste_pleine(z, capsys, monkeypatch):  # noqa: F811
    monkeypatch.setattr(rq, "MAX_EMPREINTES", 1)
    assert revoquer(z, INCONNU, AUTRE) == 78 and "trop_gros" in capsys.readouterr().err


def test_ce_qu_une_liste_oubliait_est_redit(z):  # noqa: F811
    """Une révocation est définitive : la liste neuve reprend toutes celles du secours, pas seulement la dernière."""
    z.terminal = True
    for n, e in ((1, INCONNU), (2, AUTRE)):
        texte = l.ecrire_json({"v": 1, "organisation": "organisation-a", "mandat": 1, "version": n, "emis": l.ecrire_date(maintenant_utc()), "pour_zone": None,
                               "revoques": [e], "groupes": [], "documents_gardes": []})
        (z.z / "documents" / f"revocations-admin-organisation-a-1-{n}.json").write_text(signer_revocations(texte, do._signataire(z.racine / "s1")))
    assert revoquer(z, "ef" * 32) == 0 and set(lue(z, 3).revoques) == {INCONNU, AUTRE, "ef" * 32}
    assert revoquer(z, "ee" * 32, secours="s2") == 0 and set(lue(z, 1, n=2).revoques) == {"ee" * 32}          # celles d'un autre secours restent les siennes


def test_deux_secours_en_revoquent_un_troisieme(z, capsys):  # noqa: F811
    """Ses listes s'arrêtent alors : ce qu'elles seules disaient est recopié."""
    z.terminal = True
    assert admin("demander", "secours", "organisation-a", "--numero", "3", "--dossier", z.racine / "s3") == 0
    porter(z, z.racine / "s3")
    assert admin("certifier", z.usb, "--autorites", z.org) == 0 and admin("installer", z.usb, "--dossier", z.racine / "s3") == 0
    s3 = crt(z, "s3")
    assert revoquer(z, INCONNU, "--groupe", "mobile-g", secours="s3") == 0
    assert revoquer(z, s3) == 0 and "RECOPIÉES" not in capsys.readouterr().out and ecartes(z, s3) == [None]
    assert revoquer(z, s3, "--laisser-tomber", "mobile-g", secours="s2") == 0
    dit = capsys.readouterr().out
    assert INCONNU in dit.partition("RECOPIÉES")[2].partition("ABANDONNÉES")[0] and "groupe mobile-g" in dit.partition("ABANDONNÉES")[2] and "PAS ENCORE" not in dit
    assert ecartes(z, s3) == ["certificat_revoque"] and set(lue(z, 1, n=2).revoques) == {marque(s3), INCONNU} and lue(z, 1, n=2).groupes == ()


def test_un_groupe_ecarte_son_sous_controleur(v, capsys):  # noqa: F811
    g = crt(v, "g")
    groupe = g.name.removeprefix("souscontroleur-").removesuffix(".crt")
    liste_de(v, "g", [INCONNU])
    assert revoquer(v, "--groupe", groupe) == 0 and INCONNU in capsys.readouterr().out.partition("NON RECOPIÉES")[2] and ecartes(v, g) == ["groupe_revoque"]


def test_verifier_rappelle_le_renouvellement(z):  # noqa: F811
    from mqtt_agent_bus.federation import verifier as ve
    fin = lire_certificat(crt(z, "s1").read_text()).not_valid_after_utc
    dits = [c.texte for c in ve.examiner([z.racine / "s1"], fin - timedelta(days=5)) if "admin-organisation-a-1" in c.texte and "expire le" in c.texte]
    assert dits and all("détruire l'ancienne clé" in x for x in dits)


def test_recopie_ce_qu_un_autre_ne_dit_pas_aussi_fort(v, capsys):  # noqa: F811
    """Dite aussi par un sous-contrôleur, elle ne tiendrait que dans son groupe : recopiée. Dite par un autre secours, elle tient déjà."""
    liste_de(v, "c", [INCONNU, AUTRE], "zone-a")
    liste_de(v, "g", [INCONNU], nom="g")
    liste_de(v, "s2", [AUTRE], nom="s2")
    assert revoquer(v, crt(v, "c")) == 0 and set(lue(v, 1).revoques) == {marque(crt(v, "c")), INCONNU}
    assert AUTRE not in capsys.readouterr().out


def test_ce_qui_ne_comptait_deja_plus_n_est_pas_annonce(z, capsys):  # noqa: F811
    publier(z, 1, {"mobile-m": 1})
    assert revoquer(z, crt(z, "c")) == 0 and "identifiants-1.json" in capsys.readouterr().out
    assert revoquer(z, INCONNU) == 0 and "identifiants-1.json" not in capsys.readouterr().out


def test_second_certificat_deja_revoque_ou_expire(z, capsys):  # noqa: F811
    ac = Autorite("essai")
    (z.z / "p1.crt").write_text(ac.signataire("passerelle-p").cert_pem)
    (z.z / "p2.crt").write_text(ac.signataire("passerelle-p").cert_pem)
    assert revoquer(z, z.z / "p1.crt", "--un-seul") == 0 and revoquer(z, z.z / "p2.crt") == 0
    (z.z / "q1.crt").write_text(ac.signataire("passerelle-q").cert_pem)
    (z.z / "q2.crt").write_text(ac.signataire("passerelle-q", debut=maintenant_utc() - timedelta(days=9), duree=timedelta(days=1)).cert_pem)
    capsys.readouterr()
    assert revoquer(z, z.z / "q1.crt") == 0 and "un seul de passerelle-q est connu ici" in capsys.readouterr().out


def test_un_secours_ne_recopie_pas_sa_propre_revocation(z, capsys):  # noqa: F811
    """Un contrôleur volé peut l'avoir nommé : même si son certificat n'est dans aucun document, il ne s'accuse pas lui-même."""
    s2 = marque(crt(z, "s2"))
    liste_de(z, "c", [s2], "zone-a")
    assert revoquer(z, crt(z, "c"), secours="s2") == 0 and set(lue(z, 1, n=2).revoques) == {marque(crt(z, "c"))}
    assert s2 not in capsys.readouterr().out


def forger(z, comment, version=7):  # noqa: F811
    """Une liste au nom du secours, qu'il n'a pas signée, posée dans un dossier qui a voyagé."""
    z.terminal = True
    vrai = do._signataire(z.racine / "s1")
    texte = l.ecrire_json({"v": 1, "organisation": "organisation-a", "mandat": 5, "version": version, "emis": l.ecrire_date(maintenant_utc()), "pour_zone": None,
                           "revoques": [INCONNU], "groupes": [], "documents_gardes": [AUTRE]})
    d = json.loads(signer_revocations(texte, Autorite("autre").signataire("admin-organisation-a-1") if comment == "autorite" else vrai))
    if comment == "signature":
        d["sig"] = json.loads(signer_revocations(texte, do._signataire(z.racine / "s2")))["sig"]
    if comment == "texte":
        d["corps"] = d["corps"].replace(INCONNU, "ef" * 32)
    p = z.z / "documents" / "revocations-forgee-7.json"
    p.write_text(json.dumps(d))
    return p


@pytest.mark.parametrize("comment", ["signature", "autorite", "texte"])
def test_une_liste_a_son_nom_mais_refusee_arrete_tout(z, capsys, comment):  # noqa: F811
    assert revoquer(z, "ee" * 32) == 0
    p = forger(z, comment)
    capsys.readouterr()
    assert revoquer(z, "ed" * 32) == 78
    dit = capsys.readouterr()
    assert str(p) in dit.err and "liste_non_admise" in dit.err and len(list((z.z / "documents").glob("revocations-*"))) == 2
    p.rename(p.with_name("mise-a-part.json"))
    assert revoquer(z, "ed" * 32) == 0
    x = lue(z, 2)
    assert set(x.revoques) == {"ee" * 32, "ed" * 32} and x.documents_gardes == () and (x.mandat, x.version) == (1, 2)


def test_ce_qui_est_garde_et_redit_se_voit(z, capsys):  # noqa: F811
    publier(z, 1, {"mobile-m": 1})
    e = rv.empreinte_du_corps((z.z / "documents" / "identifiants-1.json").read_text())
    assert revoquer(z, crt(z, "c"), "--garder", e) == 0
    capsys.readouterr()
    assert revoquer(z, INCONNU, "--groupe", "nul-part") == 0
    dit = capsys.readouterr().out
    assert f"identifiants-1.json, empreinte {e}" in dit.partition("GARDÉS EN VIGUEUR par ses listes précédentes")[2]
    assert "aucun certificat de ce groupe dans ce dossier" in dit


def test_recopie_sans_certificat_dit_la_voix(z, capsys):  # noqa: F811
    liste_de(z, "c", [INCONNU], "zone-a")
    assert revoquer(z, crt(z, "c")) == 0 and "si c'est celui d'un secours, cette liste compte pour une des deux voix" in capsys.readouterr().out


def test_listes_de_son_ancien_certificat(z, capsys):  # noqa: F811
    """Renouvelé, il les redit ; une fois l'ancien certificat révoqué par deux autres, elles ne comptent plus et rien n'en est repris, sauf le numéro."""
    z.terminal = True
    for n, d in ((3, "s3"), (1, "s1b")):
        assert admin("demander", "secours", "organisation-a", "--numero", str(n), "--dossier", z.racine / d) == 0
        porter(z, z.racine / d)
        assert admin("certifier", z.usb, "--autorites", z.org) == 0 and admin("installer", z.usb, "--dossier", z.racine / d) == 0
    assert revoquer(z, INCONNU) == 0 and revoquer(z, AUTRE, secours="s1b") == 0
    assert set(lue(z, 2).revoques) == {INCONNU, AUTRE}
    for s in ("s2", "s3"):
        assert revoquer(z, crt(z, "s1"), "--laisser-tomber", INCONNU, secours=s) in (0, 78)
    if ecartes(z, crt(z, "s1")) != ["certificat_revoque"]:
        for s in ("s2", "s3"):
            assert revoquer(z, crt(z, "s1"), secours=s) == 0
    assert ecartes(z, crt(z, "s1"), crt(z, "s1b")) == ["certificat_revoque", None]
    capsys.readouterr()
    assert revoquer(z, "ef" * 32, secours="s1b") == 0
    assert set(lue(z, 3).revoques) == {INCONNU, AUTRE, "ef" * 32}


def test_les_listes_d_un_secours_vole_ne_passent_pas_a_son_remplacant(z):  # noqa: F811
    """Même nom, certificat neuf : ce que l'ancien avait signé, abandonné par les deux autres, ne revient pas par lui."""
    z.terminal = True
    for n, d in ((3, "s3"), (1, "s1b")):
        assert admin("demander", "secours", "organisation-a", "--numero", str(n), "--dossier", z.racine / d) == 0
        porter(z, z.racine / d)
        assert admin("certifier", z.usb, "--autorites", z.org) == 0 and admin("installer", z.usb, "--dossier", z.racine / d) == 0
    assert revoquer(z, INCONNU) == 0
    assert revoquer(z, crt(z, "s1"), secours="s2") == 0 and revoquer(z, crt(z, "s1"), "--laisser-tomber", INCONNU, secours="s3") == 0
    assert revoquer(z, AUTRE, secours="s1b") == 0
    assert set(lue(z, 2).revoques) == {AUTRE}


def test_un_agent_est_aussi_a_bloquer(z, capsys):  # noqa: F811
    """Le serveur de la zone ne connaît que des noms : l'outil donne la commande qui l'y arrête."""
    d = z.racine / "poste-z"
    assert admin("demander", "agent", "poste-z", "--dossier", d) == 0
    z.terminal, z.oui, z.phrases = True, "oui", [PHRASE]
    assert admin("certifier", d / "a-certifier", "--autorites", z.org) == 0 and admin("installer", d / "a-certifier", "--dossier", d) == 0
    capsys.readouterr()
    z.phrases = [PHRASE]
    assert revoquer(z, d / "agent-poste-z.crt") == 0 and "bloquer <zone> poste-z --voir" in capsys.readouterr().out
    z.phrases = [PHRASE]
    assert revoquer(z, INCONNU) == 0 and "bloquer <zone> <machine> --voir" in capsys.readouterr().out
