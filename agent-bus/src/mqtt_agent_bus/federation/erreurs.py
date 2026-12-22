"""Refus typés : ``code`` stable (partagé avec l'application Android), ``message`` en français simple."""
from __future__ import annotations


class ErreurFederation(Exception):
    """Refus d'un document, d'un message ou d'une demande. Refuser est le comportement par défaut."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code} : {message}")
        self.code = code
        self.message = message
