"""Présence des zones : dite aux seuls partenaires dans les deux sens, de proche en proche, sans tourner en rond."""
import json

import pytest
from test_relais import A, B, CONNECTEUR_A, CONNECTEUR_B, MOBILE_G, VOISINE, Monde, regle

from mqtt_agent_bus.federation.erreurs import ErreurFederation
from mqtt_agent_bus.federation.presence_zones import Presences, ZonesPresentes
from mqtt_agent_bus.federation.relais import DESCENTE, Inscrit

AB = [("zone-a", "zone-b"), ("zone-b", "zone-a")]


def passerelle(n, *zones):
    return Inscrit(f"{A}/passerelle-{n}", frozenset(zones))


class Reseau:
    """Des passerelles reliées deux à deux ; ``tables[x][y]`` : zones que ``y`` représente chez ``x``."""

    def __init__(self, tables, accords=AB):
        self.p = {x: Presences(f"{A}/passerelle-{x}") for x in tables}
        self.tables, self.coupes, self.recus, self.echanges = tables, set(), {}, 0
        for x, voisines in tables.items():
            self.p[x].accorder(accords)
            for y, zones in voisines.items():
                self.p[x].arrive(passerelle(y, *zones))

    def calmer(self):
        for _ in range(100):
            dits = [(x, cn, json.loads(json.dumps(m))) for x in self.p for cn, m in self.p[x].annoncer()]
            if not dits:
                return
            for x, cn, m in dits:
                self.recus[x, cn] = m["presentes"]
                y = cn.removeprefix("passerelle-")
                if cn != y:
                    self.echanges += 1
                    self.p[y].recevoir(passerelle(x, *self.tables[y][x]), m)
        raise AssertionError("les passerelles se répondent sans fin")


def test_seulement_avec_un_accord_dans_les_deux_sens():
    for accords, attendu in ((AB, ["zone-b"]), (AB[:1], []), (AB[1:], []), ([], [])):
        p = Presences(f"{A}/passerelle-1")
        p.accorder([*accords, ("zone-a", "zone-a")])
        p.arrive(CONNECTEUR_A)
        p.arrive(CONNECTEUR_B)
        assert dict(p.annoncer())["connecteur-zone-a"] == {"v": 1, "presentes": attendu}


def test_accord_retire_puis_revenu():
    p = Presences(f"{A}/passerelle-1")
    p.arrive(CONNECTEUR_A)
    p.arrive(CONNECTEUR_B)
    assert [m["presentes"] for _, m in p.annoncer()] == [[], []]
    p.accorder(AB)
    assert [m["presentes"] for _, m in p.annoncer()] == [["zone-b"], ["zone-a"]]
    p.accorder(AB)
    assert p.annoncer() == []
    p.accorder(AB[:1])
    assert [m["presentes"] for _, m in p.annoncer()] == [[], []]


def test_depart_retour_et_annonce_perdue():
    p = Presences(f"{A}/passerelle-1")
    p.accorder(AB)
    p.arrive(CONNECTEUR_A)
    assert p.annoncer() == [("connecteur-zone-a", {"v": 1, "presentes": []})]
    p.arrive(CONNECTEUR_B)
    assert dict(p.annoncer())["connecteur-zone-a"]["presentes"] == ["zone-b"] and p.annoncer() == []
    p.redire("connecteur-zone-b")
    p.redire("jamais-vu")
    assert p.annoncer() == [("connecteur-zone-b", {"v": 1, "presentes": ["zone-a"]})]
    p.parti("connecteur-zone-b")
    p.parti("jamais-vu")
    assert p.annoncer() == [("connecteur-zone-a", {"v": 1, "presentes": []})]
    p.arrive(CONNECTEUR_A)                                            # nouveau lien : tout est redit, même sans changement
    assert p.annoncer() == [("connecteur-zone-a", {"v": 1, "presentes": []})]


def test_un_telephone_ne_compte_pas_et_ne_recoit_rien():
    p = Presences(f"{A}/passerelle-1")
    p.accorder(AB)
    p.arrive(MOBILE_G)
    p.arrive(CONNECTEUR_B)
    assert p.annoncer() == [("connecteur-zone-b", {"v": 1, "presentes": []})]


def test_chaine_de_trois_et_depart():
    r = Reseau({"1": {"2": ["zone-b"]}, "2": {"1": ["zone-a"], "3": ["zone-b"]}, "3": {"2": ["zone-a"]}})
    r.p["1"].arrive(CONNECTEUR_A)
    r.p["3"].arrive(CONNECTEUR_B)
    r.calmer()
    assert r.recus["1", "connecteur-zone-a"] == ["zone-b"] and r.recus["3", "connecteur-zone-b"] == ["zone-a"]
    assert r.recus["2", "passerelle-1"] == {"zone-b": [f"{A}/passerelle-3", f"{A}/passerelle-2"]}
    r.p["3"].parti("connecteur-zone-b")
    r.calmer()
    assert r.recus["1", "connecteur-zone-a"] == []
    r.p["3"].arrive(CONNECTEUR_B)
    r.calmer()
    r.p["2"].parti("passerelle-3")                                    # la voisine tombe : ce qu'elle disait ne vaut plus
    r.calmer()
    assert r.recus["1", "connecteur-zone-a"] == []


def test_en_triangle_une_zone_partie_ne_survit_pas():
    toutes = ["zone-a", "zone-b"]
    r = Reseau({x: {y: toutes for y in "123" if y != x} for x in "123"})
    r.p["1"].arrive(CONNECTEUR_A)
    r.p["3"].arrive(CONNECTEUR_B)
    r.calmer()
    assert r.recus["1", "connecteur-zone-a"] == ["zone-b"]
    r.p["1"].parti("passerelle-3")
    r.p["3"].parti("passerelle-1")
    r.calmer()
    assert r.recus["1", "connecteur-zone-a"] == ["zone-b"]             # par l'autre chemin
    r.p["3"].parti("connecteur-zone-b")
    r.calmer()
    assert r.recus["1", "connecteur-zone-a"] == [] and r.echanges < 60


def test_une_voisine_ne_parle_que_de_ses_zones():
    p, voisine = Presences(f"{A}/passerelle-1"), passerelle(2, "zone-c")
    p.accorder(AB)
    p.arrive(CONNECTEUR_A)
    p.arrive(voisine)
    p.annoncer()
    p.recevoir(voisine, {"v": 1, "presentes": {"zone-b": [voisine.nom]}})
    assert p.annoncer() == []
    p.parti(voisine.cn)
    bonne = passerelle(2, "zone-b")
    p.recevoir(bonne, {"v": 1, "presentes": {"zone-b": [bonne.nom]}})   # arrivé après son départ
    p.redire("connecteur-zone-a")
    assert p.annoncer() == [("connecteur-zone-a", {"v": 1, "presentes": []})]


def test_une_voisine_n_apprend_que_les_partenaires_de_ses_zones():
    p = Presences(f"{A}/passerelle-1")
    p.accorder(AB)
    p.arrive(CONNECTEUR_A)
    p.arrive(passerelle(2, "zone-c"))
    p.arrive(passerelle(3, "zone-b"))
    dits = dict(p.annoncer())
    assert dits["passerelle-2"]["presentes"] == {} and dits["passerelle-3"]["presentes"] == {"zone-a": [f"{A}/passerelle-1"]}


def test_chemin_trop_long_pas_repete():
    p, v = Presences(f"{A}/passerelle-1"), passerelle(2, "zone-b")
    p.accorder(AB)
    p.arrive(v)
    p.arrive(CONNECTEUR_A)
    for n, attendu in ((8, []), (7, ["zone-b"])):
        p.recevoir(v, {"v": 1, "presentes": {"zone-b": [*(f"{A}/passerelle-{i}" for i in range(10, 9 + n)), v.nom]}})
        p.redire("connecteur-zone-a")
        assert dict(p.annoncer())["connecteur-zone-a"]["presentes"] == attendu


@pytest.mark.parametrize("presentes", [[], None, {"zone-b": []}, {"zone-b": "x"}, {"zone-b": [f"{A}/passerelle-9"]}, {"Zone B": [f"{A}/passerelle-2"]},
                                       {"zone-b": [f"{A}/passerelle-2"] * 9}, {f"zone-{n}": [f"{A}/passerelle-2"] for n in range(1001)}])
def test_annonce_malformee(presentes):
    p, v = Presences(f"{A}/passerelle-1"), passerelle(2, "zone-b")
    p.arrive(v)
    p.annoncer()
    with pytest.raises(ErreurFederation):
        p.recevoir(v, {"v": 1, "presentes": presentes})
    assert p.annoncer() == []


def test_par_la_passerelle_et_les_droits_signes():
    m = Monde(CONNECTEUR_A, CONNECTEUR_B, droits=("sortie",))
    for i in (CONNECTEUR_A, CONNECTEUR_B):
        m.p.presences.arrive(i)
    assert {json.loads(t)["presentes"] == [] for _, t in m.p.annoncer()} == {True}
    m.droits("zone-b", "zone-a", entree=[regle()])
    assert m.p.annoncer() == [(DESCENTE + f"connecteur-zone-{x}", f'{{"v":1,"presentes":["zone-{y}"]}}') for x, y in ("ab", "ba")]
    assert m.deposer("connecteur-zone-a", '{"v":1,"presentes":{}}')[0] == "type_refuse"
    m = Monde(CONNECTEUR_A, VOISINE)
    for i in (CONNECTEUR_A, VOISINE):
        m.p.presences.arrive(i)
    m.p.annoncer()
    assert m.deposer("passerelle-2", json.dumps({"v": 1, "presentes": {"zone-b": [f"{B}/passerelle-2"]}})) == (None, None)
    assert m.p.annoncer() == [(DESCENTE + "connecteur-zone-a", '{"v":1,"presentes":["zone-b"]}')]


def test_une_liste_recue_fait_redire_une_annonce_perdue():
    """Le serveur d'une voisine redémarre : ce qui lui est dit avant son abonnement se perd. Sa liste, envoyée à qui arrive, prouve qu'elle écoute."""
    m = Monde(CONNECTEUR_A, VOISINE)
    for i in (CONNECTEUR_A, VOISINE):
        m.p.presences.arrive(i)
    dit = dict(m.p.annoncer())[DESCENTE + "passerelle-2"]
    assert m.p.annoncer() == [] and m.deposer("passerelle-2", '{"v":1,"inventaire":{}}') == (None, None)
    assert m.p.annoncer() == [(DESCENTE + "passerelle-2", dit)]


def test_cote_connecteur():
    z, accords = ZonesPresentes(), dict.fromkeys([*AB, ("zone-a", "zone-c"), ("zone-a", "zone-a")])
    assert z.etat("zone-a", accords) == {"zone-b": None}
    z.recevoir("p1", {"v": 1, "presentes": []})
    assert z.etat("zone-a", accords) == {"zone-b": False}
    z.recevoir("p2", {"v": 1, "presentes": ["zone-b", "zone-c"]})     # une passerelle ne révèle rien d'une zone sans accord
    assert z.etat("zone-a", accords) == {"zone-b": True}
    z.oublier("p2")
    assert z.etat("zone-a", accords) == {"zone-b": False}
    with pytest.raises(ErreurFederation):
        z.recevoir("p1", {"v": 1, "presentes": {"zone-b": True}})


def test_une_annonce_en_attente_survit_a_un_rafraichissement():
    p = Presences(f"{A}/passerelle-1")
    p.accorder(AB)
    p.arrive(CONNECTEUR_A)
    p.accorder(AB)
    assert len(p.annoncer()) == 1


def test_les_deux_defenses_contre_les_boucles():
    p, v = Presences(f"{A}/passerelle-1"), passerelle(2, "zone-a", "zone-b")
    p.accorder(AB)
    p.arrive(v)
    p.arrive(CONNECTEUR_A)
    p.recevoir(v, {"v": 1, "presentes": {"zone-b": [f"{A}/passerelle-1", v.nom]}})     # passé par nous : ignoré
    assert dict(p.annoncer())["connecteur-zone-a"]["presentes"] == []
    p.recevoir(v, {"v": 1, "presentes": {"zone-b": [v.nom]}})
    p.redire(v.cn)
    dits = dict(p.annoncer())
    assert dits["connecteur-zone-a"]["presentes"] == ["zone-b"] and "zone-b" not in dits["passerelle-2"]["presentes"]     # jamais rendu à qui l'a dit
