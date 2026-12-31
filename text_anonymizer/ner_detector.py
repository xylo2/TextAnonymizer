# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Détection automatique contextuelle des civilités et paires Prénom/Nom."""

import re
from typing import Any, Callable, Optional
from text_anonymizer.config import AnonymizerConfig
from text_anonymizer.identity_matcher import (
    build_config_masker_adapter,
    build_identity_regexes,
    is_blocked_surname,
    resolve_identity_match,
)

_REGEXES = build_identity_regexes()
REGEX_TITLE_NAME = _REGEXES["tfl"]
REGEX_PAIR_FIRST_LAST = _REGEXES["fl"]
REGEX_PAIR_LAST_FIRST = _REGEXES["lf"]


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
        self._adapter: Any = build_config_masker_adapter(config)
        self._record_cb = record_cb
        self._stat_cb = stat_cb

    def _is_valid_surname(
        self, token: str, allow_upper_collision: bool = False
    ) -> bool:
        """Vérifie qu'un nom de famille candidat n'est ni un stopword ni exclu."""
        return len(token.strip()) >= 2 and not is_blocked_surname(
            self._adapter,
            token,
            allow_upper_collision=allow_upper_collision,
        )

    def _apply_kind(self, match: re.Match, kind: str, category: str) -> str:
        """Résout une correspondance via le moteur partagé et notifie."""
        alias: Optional[str] = resolve_identity_match(self._adapter, match, kind)
        if not alias:
            return match.group(0)
        if self._stat_cb:
            self._stat_cb("noms_masques", 1)
        if self._record_cb:
            self._record_cb(alias, match.group(0), category)
        return alias

    def mask_text(self, text: str) -> str:
        """Applique successivement les passes civilités, Prénom Nom et NOM Prénom."""
        res: str = _REGEXES["tfl"].sub(
            lambda m: self._apply_kind(m, "tfl", "Identité / Civilité"), text
        )
        res = _REGEXES["tl"].sub(
            lambda m: self._apply_kind(m, "tl", "Identité / Civilité"), res
        )
        res = _REGEXES["fl"].sub(
            lambda m: self._apply_kind(m, "fl", "Identité / Paire"), res
        )
        return _REGEXES["lf"].sub(
            lambda m: self._apply_kind(m, "lf", "Identité / Paire"), res
        )
