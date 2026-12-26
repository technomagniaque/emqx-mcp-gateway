"""Un essai qui démarre un serveur sur plusieurs ports ne doit jamais tirer deux fois le même (échec vu une fois sur 29)."""
from test_integration_emqx import _free_ports


def test_ports_tous_differents():
    for _ in range(50):
        assert len(set(_free_ports(200))) == 200
