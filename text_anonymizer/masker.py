# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Moteur autonome de masquage contextuel multi-passes."""

import re
import threading
from typing import Any, Dict, List, Optional, Pattern
from text_anonymizer.config import AnonymizerConfig
from text_anonymizer.lexicons import MaskerLexicons
from text_anonymizer.ner_detector import ContextualIdentityDetector
from text_anonymizer.rules_loader import ContactRulesLoader
from text_anonymizer.text_ops import (
    normalize_any_phone,
    normalize_identifier,
    normalize_word,
)
from text_anonymizer.text_utils import DocumentTextUtils


class SensitiveTextMasker:
    """Remplace identités, coordonnées, dates, adresses et identifiants."""

    SAFE_UPPER_WORDS = MaskerLexicons.SAFE_UPPER_WORDS
    EXTRA_SAFE_UPPER = MaskerLexicons.EXTRA_SAFE_UPPER
    VERBS_AND_PRONOUNS_FOLLOWING_FIRSTNAME = (
        MaskerLexicons.VERBS_AND_PRONOUNS_FOLLOWING_FIRSTNAME
    )
    CASE_SENSITIVE_LOCATIONS = MaskerLexicons.CASE_SENSITIVE_LOCATIONS

    def __init__(
        self,
        config: AnonymizerConfig,
        rules: ContactRulesLoader,
        manual_only: bool = False,
        vault: Optional[Any] = None,
    ) -> None:
        """Initialise le moteur avec sa configuration, ses règles et son coffre."""
        self.config: AnonymizerConfig = config
        self.rules: ContactRulesLoader = rules
        self.manual_only: bool = manual_only
        self.vault: Optional[Any] = vault
        self.dynamic_tokens: Dict[str, str] = {}
        self.email_counter: int = 1
        self.phone_counter: int = 1
        self._stats_local: threading.local = threading.local()
        self.regex_compiled: bool = False
        self.fast_replacer_regex: Optional[Pattern[str]] = None
        self.fast_replacer_map: Dict[str, str] = {}
        self.title_last_name_regex: Optional[Pattern[str]] = None
        self.title_first_last_regex: Optional[Pattern[str]] = None
        self.auto_first_last_regex: Optional[Pattern[str]] = None
        self.auto_last_first_regex: Optional[Pattern[str]] = None
        self.locations_regex: Optional[Pattern[str]] = None

    def _bump_stat(self, key: str, count: int = 1) -> None:
        """Incrémente un compteur statistique thread-local."""
        stats = getattr(self._stats_local, "active", None)
        if stats is not None and count > 0:
            stats[key] = stats.get(key, 0) + count
    def _record_vault(self, token: str, original_val: str, category: str) -> None:
        """Enregistre une correspondance dans le coffre de réversibilité."""
        if self.vault is not None and token and original_val:
            self.vault.record_mapping(token, original_val, category)

    def _mask_entity_value(
        self, original_val: str, static_tag: str, prefix: str, category: str
    ) -> str:
        """Retourne un jeton numéroté ou statique selon la configuration."""
        clean_orig: str = original_val.strip()
        if self.vault is not None and self.config.numbered_placeholders:
            return self.vault.get_or_create_numbered_token(
                prefix, clean_orig, category
            )
        self._record_vault(static_tag, clean_orig, category)
        return static_tag

    def _sub_regex_tracked(
        self,
        rx: Pattern[str],
        text: str,
        static_tag: str,
        prefix: str,
        category: str,
        stat_key: str,
    ) -> str:
        """Applique une regex, incrémente les statistiques et nourrit le coffre."""
        def _repl(m: re.Match) -> str:
            """Remplace une correspondance regex et incrémente le compteur."""
            self._bump_stat(stat_key)
            return self._mask_entity_value(
                m.group(0), static_tag, prefix, category
            )

        return rx.sub(_repl, text)

    def get_or_create_token(self, raw_val: str, prefix: str) -> str:
        """Génère ou réutilise un jeton déterministe EMAIL_XXX ou TEL_XXX."""
        norm: str = (
            normalize_any_phone(raw_val)
            if prefix == "TEL"
            else normalize_identifier(raw_val)
        ) or raw_val.strip().lower()
        key: str = f"{prefix}:{norm}"
        if key in self.dynamic_tokens:
            tok_existing: str = self.dynamic_tokens[key]
            self._record_vault(tok_existing, raw_val.strip(), "Coordonnée")
            return tok_existing
        if prefix == "EMAIL":
            token: str = f"EMAIL_{self.email_counter:03d}"
            self.email_counter += 1
        else:
            token = f"TEL_{self.phone_counter:03d}"
            self.phone_counter += 1
        self.dynamic_tokens[key] = token
        self._record_vault(token, raw_val.strip(), "Coordonnée")
        return token

    def compile_patterns(self) -> None:
        """Compile les motifs regex d'identités, titres et localités."""
        self.fast_replacer_map = {}
        raw_targets: List[str] = []
        for target, alias in self.rules.keyword_to_alias.items():
            clean_t: str = target.strip()
            norm_t: str = normalize_word(clean_t)
            if len(norm_t) <= 2 or norm_t.upper() in self.SAFE_UPPER_WORDS:
                continue
            self.fast_replacer_map[norm_t] = alias
            raw_targets.append(clean_t)
        if raw_targets:
            sorted_t: List[str] = sorted(
                set(raw_targets), key=lambda s: (-len(s), s.lower())
            )
            self.fast_replacer_regex = re.compile(
                rf"(?<![A-Za-zÀ-ÿ0-9])"
                rf"(?:{'|'.join(re.escape(t) for t in sorted_t)})"
                rf"(?![A-Za-zÀ-ÿ0-9])",
                re.IGNORECASE,
            )
        if self.config.masked_birth_dates:
            self.config.custom_birth_date_pattern = (
                AnonymizerConfig._compile_custom_dates_pattern(
                    self.config.masked_birth_dates
                )
            )
        if self.config.masked_locations:
            locs: List[str] = sorted(
                self.config.masked_locations, key=lambda s: (-len(s), s)
            )
            self.locations_regex = re.compile(
                rf"(?<![A-Za-zÀ-ÿ0-9])"
                rf"(?:{'|'.join(re.escape(w) for w in locs)})"
                rf"(?![A-Za-zÀ-ÿ0-9])",
                re.IGNORECASE,
            )
        self.regex_compiled = True
    def _replace_fast_target(self, match: re.Match) -> str:
        """Remplace une cible explicite par son alias et l'inscrit au coffre."""
        raw: str = match.group(0)
        key: str = normalize_word(raw)
        if key in self.fast_replacer_map:
            self._bump_stat("noms_masques")
            alias_v: str = self.fast_replacer_map[key]
            self._record_vault(alias_v, raw.strip(), "Identité / Règle")
            return alias_v
        return raw

    def _replace_location_match(self, match: re.Match) -> str:
        """Masque une commune connue en respectant la casse des homonymes."""
        raw: str = match.group(0)
        if (
            normalize_word(raw) in self.CASE_SENSITIVE_LOCATIONS
            and not raw[:1].isupper()
        ):
            return raw
        self._bump_stat("lieux_dates_masques")
        return self._mask_entity_value(raw, "[LIEU_MASQUE]", "LIEU", "Lieu")

    def _replace_email_with_alias(self, match: re.Match) -> str:
        """Remplace une adresse e-mail par son alias ou EMAIL_XXX."""
        rm: str = match.group(0)
        self._bump_stat("coordonnees_masquees")
        av: str = (
            self.rules.email_to_alias.get(normalize_identifier(rm))
            or self.get_or_create_token(rm, "EMAIL")
        )
        self._record_vault(av, rm.strip(), "E-mail")
        return av

    def _replace_phone_with_alias(self, match: re.Match) -> str:
        """Remplace un téléphone par son alias ou TEL_XXX."""
        rt: str = match.group(0)
        nt: str = normalize_any_phone(rt)
        self._bump_stat("coordonnees_masquees")
        av: str = (
            self.rules.target_phones.get(nt)
            if (nt and nt in self.rules.target_phones)
            else self.get_or_create_token(rt, "TEL")
        )
        self._record_vault(av, rt.strip(), "Téléphone")
        return av

    def _run_full_pipeline(self, text: str) -> str:
        """Applique toutes les passes contextuelles et regex sur un texte."""
        res: str = text
        if self.config.custom_birth_date_pattern:
            res = self._sub_regex_tracked(
                self.config.custom_birth_date_pattern,
                res, "[DATE_MASQUEE]", "DATE", "Date", "lieux_dates_masques",
            )
        if self.fast_replacer_regex:
            res = self.fast_replacer_regex.sub(self._replace_fast_target, res)
        res = ContextualIdentityDetector(
            self.config, record_cb=self._record_vault, stat_cb=self._bump_stat
        ).mask_text(res)
        if self.config.mask_ssn:
            res = self._sub_regex_tracked(
                DocumentTextUtils.REGEX_SSN,
                res, "[NUM_SECU_MASQUE]", "NUM_SECU", "Identifiant", "identifiants_masques",
            )
        if self.config.mask_addresses:
            res = self._sub_regex_tracked(
                DocumentTextUtils.REGEX_STREET_ADDRESS,
                res, "[ADRESSE_MASQUEE]", "ADRESSE", "Adresse", "lieux_dates_masques",
            )
        if self.locations_regex:
            res = self.locations_regex.sub(self._replace_location_match, res)
        if self.config.mask_urls:
            res = self._sub_regex_tracked(
                DocumentTextUtils.REGEX_URL,
                res, "[URL_MASQUEE]", "URL", "URL", "coordonnees_masquees",
            )
        res = DocumentTextUtils.REGEX_EMAIL.sub(self._replace_email_with_alias, res)
        return DocumentTextUtils.REGEX_PHONE.sub(self._replace_phone_with_alias, res)

    def anonymize_text(
        self, text: str, stats_collector: Optional[Dict[str, int]] = None
    ) -> str:
        """Exécute la chaîne complète de masquage contextuel sur un texte."""
        if not text:
            return text
        if not self.regex_compiled:
            self.compile_patterns()
        prev_stats = getattr(self._stats_local, "active", None)
        self._stats_local.active = stats_collector
        try:
            if self.manual_only:
                return (
                    self.fast_replacer_regex.sub(self._replace_fast_target, text)
                    if self.fast_replacer_regex
                    else text
                )
            return self._run_full_pipeline(text)
        finally:
            self._stats_local.active = prev_stats
