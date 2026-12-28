"""Qui est au bout du socket local : l'identité vient du noyau, et sans elle personne n'entre."""
from __future__ import annotations

import os
import socket
import struct
import sys

import pytest

from mqtt_agent_bus import ipc


class Prise:
    """Répond comme le noyau d'un Mac (``struct xucred``, sys/ucred.h) ; note ce qui lui est demandé."""

    def __init__(self, rend):
        self.rend, self.demandes = rend, []

    def getsockopt(self, *mots):
        self.demandes.append(mots)
        if isinstance(self.rend, Exception):
            raise self.rend
        return self.rend


def xucred(uid, version=0, groupes=(20, 12)):
    return struct.pack("=IIhxx16I", version, uid, len(groupes), *groupes, *[0] * (16 - len(groupes)))


@pytest.mark.parametrize("systeme", ["darwin", "freebsd14"])
def test_mac_et_freebsd(monkeypatch, systeme):
    monkeypatch.setattr(sys, "platform", systeme)
    p = Prise(xucred(501))
    assert len(p.rend) == 76 and ipc.get_peer_uid(p) == 501 and p.demandes[0][:2] == (0, 1) and p.demandes[0][2] >= 76
    assert ipc.verify_peer_uid(p, 501) and not ipc.verify_peer_uid(p, 502) and not ipc.verify_peer_uid(Prise(xucred(0)), 501)


@pytest.mark.parametrize("rend", [OSError(57, "Socket is not connected"), b"", b"\0" * 7, xucred(501, version=1)], ids=["erreur", "vide", "tronquee", "autre version"])
def test_identite_inconnue_refusee(monkeypatch, rend):
    monkeypatch.setattr(sys, "platform", "darwin")
    assert ipc.get_peer_uid(Prise(rend)) is None and not ipc.verify_peer_uid(Prise(rend), 501) and not ipc.verify_peer_uid(Prise(rend), 0)


@pytest.mark.parametrize("systeme", ["openbsd7", "sunos5", "win32"])
def test_systeme_sans_reponse_connue(monkeypatch, systeme):
    """OpenBSD a aussi un ``SO_PEERCRED``, mais dans un autre ordre : mieux vaut refuser que lire un numéro de processus."""
    monkeypatch.setattr(sys, "platform", systeme)
    p = Prise(xucred(501))
    assert not ipc.verify_peer_uid(p, 501) and not p.demandes


@pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="vrai noyau")
def test_vrai_noyau():
    a, b = socket.socketpair(socket.AF_UNIX)
    with a, b:
        assert ipc.get_peer_uid(a) == os.getuid() and ipc.verify_peer_uid(b) and not ipc.verify_peer_uid(b, os.getuid() + 1)
