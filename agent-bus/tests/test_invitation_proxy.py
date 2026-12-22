"""Tests unitaires du module d'invitation 1-clic côté proxy MQTT (interopérabilité Android)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import unittest

from mqtt_agent_bus.invitation_proxy import (
    analyser_lien_profond,
    creer_invitation_rapide,
    generer_code_court,
    normaliser_code_court,
)


class TestInvitationProxy(unittest.TestCase):
    def test_aller_retour_lien_profond_et_masquage_secret(self) -> None:
        now = datetime(2026, 12, 22, 22, 0, 0, tzinfo=timezone.utc)
        ca = "a" * 64
        inv = creer_invitation_rapide(
            service_inscription_url="https://join.apart.example:8443",
            proxy_host="gw.apart.example",
            ca_sha256=ca,
            zone_id="atelier",
            nom_zone="Atelier",
            organisation_id="organisation-a",
            nom_organisation="Organisation A",
            coordinateur_host="regie",
            duree_minutes=15,
            now=now,
        )
        self.assertFalse(inv.est_expiree(now))
        self.assertTrue(inv.est_expiree(now + timedelta(minutes=15)))
        self.assertIn("***REMOVED***", repr(inv))
        self.assertNotIn(inv.code_court, repr(inv))

        lien = inv.vers_lien_profond()
        self.assertTrue(lien.startswith("agentbus://join?d="))
        relue = analyser_lien_profond(lien)
        self.assertEqual(inv, relue)

    def test_code_court_sans_caracteres_ambigus(self) -> None:
        code = generer_code_court(16)
        self.assertEqual(len(code), 19)  # XXXX-XXXX-XXXX-XXXX
        for interdit in ("0", "O", "1", "I", "L"):
            self.assertNotIn(interdit, code)
        self.assertEqual(code, normaliser_code_court(code.lower().replace("-", " ")))

        with self.assertRaises(ValueError):
            normaliser_code_court("0000-OOOO-1111-IIII")

    def test_refus_http_clair_et_lien_hostile(self) -> None:
        with self.assertRaises(ValueError):
            creer_invitation_rapide(
                service_inscription_url="http://join.example:8443",
                proxy_host="gw.example",
                ca_sha256="b" * 64,
                zone_id="atelier",
                nom_zone="Atelier",
                organisation_id="organisation-a",
                nom_organisation="Organisation A",
            )
        with self.assertRaises(ValueError):
            analyser_lien_profond("https://evil.example/join?d=abc")
        with self.assertRaises(ValueError):
            analyser_lien_profond("agentbus://join?d=" + "A" * 5000)


if __name__ == "__main__":
    unittest.main()
