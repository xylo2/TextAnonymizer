# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Anonymisation des lignes du journal technique pour éviter toute fuite PII."""

import os
import re
from typing import Dict, Iterable, List, Optional, Tuple
from text_anonymizer.text_ops import normalize_any_phone, normalize_identifier


class TechnicalLogSanitizer:
    """Masque identités, coordonnées et identifiants sensibles dans les logs."""

    _EMAIL_RE = re.compile(
        r"[A-Za-z0-9](?:[A-Za-z0-9.%+\-]*[A-Za-z0-9])?@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"
    )
    _PHONE_RE = re.compile(
        r"(?<!\d)(?:(?:\+|00)\s*[1-9]\d{0,2}[\s.\-]*|0\s*[1-9])(?:[\s.\-]*\d){6,12}(?!\d)"
    )
    _IBAN_RE = re.compile(
        r"[A-Z]{2}\d{2}(?:[\s\-]?[A-Z0-9]{4}){2,7}(?:[\s\-]?[A-Z0-9]{1,3})?"
    )
    _SSN_RE = re.compile(
        r"[12]\s*\d{2}\s*(?:0[1-9]|1[0-2]|[2-9]\d)\s*"
        r"(?:\d{2}|2[AB])\s*\d{3}\s*\d{3}(?:\s*\d{2})?"
    )
    _BRACKET_NAME_RE = re.compile(
        r"\[\s*([A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇ][a-zéèêëàâäîïôöùûüç'\-]+"
        r"(?:[\s_]+[A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇ][A-Za-zÉÈÊËÀÂÄÎÏÔÖÙÛÜÇéèêëàâäîïôöùûüç'\-]*){1,3})\s*\]"
    )

    def __init__(
        self,
        rule_files: Optional[Iterable[str]] = None,
        inline_rules: Optional[Dict[str, str]] = None,
    ) -> None:
        """Charge les règles de contacts et alias fournis."""
        self._identity_rules: List[Tuple[re.Pattern[str], str]] = []
        self._coord_map: Dict[str, str] = {}
        self._load_rules(rule_files or (), inline_rules or {})

    @staticmethod
    def _is_coordinate(value: str) -> bool:
        """Indique si value est une adresse e-mail ou un numéro de téléphone."""
        if "@" in value and "." in value.split("@")[-1]:
            return True
        digits: int = sum(1 for ch in value if ch.isdigit())
        return digits >= 7 and not any(ch.isalpha() for ch in value)

    def _register_pair(
        self, raw_left: str, raw_right: str, raw_names: Dict[str, str]
    ) -> None:
        """Enregistre une paire Cible = Alias dans les tables d'indexation."""
        target: str = raw_left.strip()
        alias: str = raw_right.strip()
        if not target or not alias or target.lower() == alias.lower():
            return
        if self._is_coordinate(target):
            norm_k: str = (
                normalize_identifier(target)
                if "@" in target
                else normalize_any_phone(target)
            )
            if norm_k:
                self._coord_map[norm_k] = alias
        elif len(target) >= 3:
            raw_names[target] = alias
    def _load_rules(
        self, rule_files: Iterable[str], inline_rules: Dict[str, str]
    ) -> None:
        """Compile les motifs des noms et coordonnées connus."""
        raw_names: Dict[str, str] = {}
        for rpath in rule_files:
            if not rpath or not os.path.isfile(rpath):
                continue
            try:
                with open(rpath, "r", encoding="utf-8", errors="ignore") as f_in:
                    for raw_ln in f_in:
                        ln: str = raw_ln.strip()
                        if not ln or ln.startswith("#") or "=" not in ln:
                            continue
                        left_p, right_p = ln.split("=", 1)
                        self._register_pair(left_p, right_p, raw_names)
            except OSError:
                continue
        for left_k, right_v in inline_rules.items():
            self._register_pair(left_k, right_v, raw_names)
        for name_k in sorted(raw_names.keys(), key=lambda s: (-len(s), s.lower())):
            pat = re.compile(re.escape(name_k), re.IGNORECASE)
            self._identity_rules.append((pat, raw_names[name_k]))

    @staticmethod
    def _replace_isolated_match(text: str, pat: re.Pattern[str], alias: str) -> str:
        """Remplace une correspondance uniquement si elle n'est pas collée à des lettres/chiffres."""
        def _sub(match: re.Match[str]) -> str:
            """Vérifie les bornes alphanumériques autour de la correspondance."""
            s_idx, e_idx = match.span()
            if s_idx > 0 and text[s_idx - 1].isalnum():
                return match.group(0)
            if e_idx < len(text) and text[e_idx].isalnum():
                return match.group(0)
            return alias

        return pat.sub(_sub, text)

    @staticmethod
    def _mask_bracket_match(match: re.Match[str]) -> str:
        """Abrège une identité détectée entre crochets."""
        tokens: List[str] = [t for t in re.split(r"[\s_]+", match.group(1)) if t]
        first_tok: str = next(iter(tokens), "")
        last_init: str = tokens[-1][:1].upper() if tokens else ""
        return f"[{first_tok} {last_init}.]"

    def sanitize_line(self, line: str) -> str:
        """Retourne la ligne débarrassée des identités, e-mails, téléphones et NIR."""
        if not line:
            return line
        res: str = line
        for pat, alias in self._identity_rules:
            res = self._replace_isolated_match(res, pat, alias)
        res = self._BRACKET_NAME_RE.sub(self._mask_bracket_match, res)
        res = self._EMAIL_RE.sub(
            lambda m: self._coord_map.get(
                normalize_identifier(m.group(0)), "[EMAIL_MASQUE]"
            ),
            res,
        )
        res = self._PHONE_RE.sub(
            lambda m: self._coord_map.get(
                normalize_any_phone(m.group(0)), "[TEL_MASQUE]"
            ),
            res,
        )
        res = self._replace_isolated_match(res, self._SSN_RE, "[NIR_MASQUE]")
        return self._replace_isolated_match(res, self._IBAN_RE, "[IBAN_MASQUE]")
