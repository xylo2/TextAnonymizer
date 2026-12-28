# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Détection automatique contextuelle des civilités et paires Prénom/Nom."""

import re
from typing import Callable, Optional
from text_anonymizer.config import AnonymizerConfig
from text_anonymizer.lexicons import MaskerLexicons
from text_anonymizer.text_ops import normalize_word

_NAME_TOK: str = r"[A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇ][A-Za-zÉÈÊËÀÂÄÎÏÔÖÙÛÜÇéèêëàâäîïôöùûüç'\-]{1,28}"
_UPPER_TOK: str = r"[A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇ'\-]{2,28}"
_TITLE_PREFIX: str = (
    r"(?:M\.|Mr\.?|Mme\.?|Mlle\.?|Monsieur|Madame|Mademoiselle|"
    r"Dr\.?|Docteur|Pr\.?|Professeur|Me\.?|Ma[îi]tre)"
)

REGEX_TITLE_NAME = re.compile(
    rf"\b(?P<title>{_TITLE_PREFIX})\s+(?P<w1>{_NAME_TOK})(?:\s+(?P<w2>{_NAME_TOK}))?\b"
)
REGEX_PAIR_FIRST_LAST = re.compile(
    rf"\b(?P<first>{_NAME_TOK})\s+(?P<last>{_NAME_TOK})\b"
)
REGEX_PAIR_LAST_FIRST = re.compile(
    rf"\b(?P<last>{_UPPER_TOK})\s+(?P<first>{_NAME_TOK})\b"
)


class ContextualIdentityDetector:
    """Identifie les civilités et paires Prénom/Nom sans règles explicites."""

    def __init__(
        self,
        config: AnonymizerConfig,
        record_cb: Optional[Callable[[str, str, str], None]] = None,
        stat_cb: Optional[Callable[[str, int], None]] = None,
    ) -> None:
        """Initialise le détecteur avec la configuration et les callbacks."""
        self.config: AnonymizerConfig = config
        self._record_cb = record_cb
        self._stat_cb = stat_cb

    def _is_valid_surname(
        self, token: str, allow_upper_collision: bool = False
    ) -> bool:
        """Vérifie qu'un nom de famille candidat n'est ni un stopword ni exclu."""
        norm: str = normalize_word(token)
        if len(norm) < 2:
            return False
        if token.upper() in MaskerLexicons.SAFE_UPPER_WORDS:
            return False
        is_upper_coll: bool = (
            allow_upper_collision
            and token.isupper()
            and norm in self.config.surname_collisions
        )
        if token.upper() in MaskerLexicons.EXTRA_SAFE_UPPER and not is_upper_coll:
            return False
        if norm in MaskerLexicons.VERBS_AND_PRONOUNS_FOLLOWING_FIRSTNAME:
            return False
        if norm in self.config.excluded_words or norm in self.config.masked_locations:
            return False
        return True

    def _mask_title_match(self, match: re.Match) -> str:
        """Remplace 'Civilité [Prénom] Nom' par 'Civilité [Prénom] N.'."""
        title: str = match.group("title")
        w1: str = match.group("w1")
        w2: Optional[str] = match.group("w2")
        if (
            w2
            and normalize_word(w1) in self.config.known_first_names
            and self._is_valid_surname(w2, allow_upper_collision=True)
        ):
            alias: str = f"{title} {w1} {w2[0].upper()}."
        elif self._is_valid_surname(w1):
            alias = f"{title} {w1[0].upper()}."
        else:
            return match.group(0)
        if self._stat_cb:
            self._stat_cb("noms_masques", 1)
        if self._record_cb:
            self._record_cb(alias, match.group(0), "Identité / Civilité")
        return alias

    def _mask_first_last_match(self, match: re.Match) -> str:
        """Remplace 'Prénom Nom' par 'Prénom N.' si le prénom est connu."""
        first: str = match.group("first")
        last: str = match.group("last")
        if normalize_word(first) not in self.config.known_first_names:
            return match.group(0)
        if not self._is_valid_surname(last, allow_upper_collision=True):
            return match.group(0)
        if (
            normalize_word(last) in self.config.surname_collisions
            and not last.isupper()
        ):
            return match.group(0)
        alias: str = f"{first} {last[0].upper()}."
        if self._stat_cb:
            self._stat_cb("noms_masques", 1)
        if self._record_cb:
            self._record_cb(alias, match.group(0), "Identité / Paire")
        return alias

    def _mask_last_first_match(self, match: re.Match) -> str:
        """Remplace 'NOM Prénom' par 'Prénom N.' si le prénom est connu."""
        last: str = match.group("last")
        first: str = match.group("first")
        if normalize_word(
            first
        ) not in self.config.known_first_names or not self._is_valid_surname(last):
            return match.group(0)
        alias: str = f"{first} {last[0].upper()}."
        if self._stat_cb:
            self._stat_cb("noms_masques", 1)
        if self._record_cb:
            self._record_cb(alias, match.group(0), "Identité / Paire")
        return alias

    def mask_text(self, text: str) -> str:
        """Applique successivement les passes civilités, Prénom Nom et NOM Prénom."""
        res: str = REGEX_TITLE_NAME.sub(self._mask_title_match, text)
        res = REGEX_PAIR_FIRST_LAST.sub(self._mask_first_last_match, res)
        return REGEX_PAIR_LAST_FIRST.sub(self._mask_last_first_match, res)
