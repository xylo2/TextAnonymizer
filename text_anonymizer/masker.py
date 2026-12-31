# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Moteur autonome de masquage contextuel multi-passes."""

import re
import threading
from typing import Any, Dict, List, Optional, Pattern
from text_anonymizer.chunk_pipeline import process_text_chunk
from text_anonymizer.config import AnonymizerConfig
from text_anonymizer.identity_matcher import resolve_identity_match
from text_anonymizer.lexicons import MaskerLexicons
from text_anonymizer.masker_compiler import (
    compile_masker_patterns,
    compile_rule_targets,
)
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
    ):
        """Initialise le moteur avec configuration, règles et coffre."""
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
        self.upper_surnames_regex: Optional[Pattern[str]] = None
        self.identity_regexes: Dict[str, Pattern[str]] = {}
        self.locations_regex: Optional[Pattern[str]] = None

    def _bump_stat(self, key: str, count: int = 1):
        """Incrémente un compteur statistique thread-local."""
        stats = getattr(self._stats_local, "active", None)
        if stats is not None and count > 0:
            stats[key] = stats.get(key, 0) + count

    def _record_vault(self, token: str, original_val: str, category: str):
        """Enregistre une correspondance dans le coffre de réversibilité."""
        if self.vault is not None and token and original_val:
            self.vault.record_mapping(token, original_val, category)

    def _mask_entity_value(
        self, original_val: str, static_tag: str, prefix: str, category: str
    ):
        """Retourne un jeton numéroté ou statique selon la configuration."""
        clean_orig: str = original_val.strip()
        if self.vault is not None and self.config.numbered_placeholders:
            return self.vault.get_or_create_numbered_token(prefix, clean_orig, category)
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
    ):
        """Applique une regex, incrémente les stats et nourrit le coffre."""

        def _repl(m: re.Match):
            """Remplace une correspondance regex et incrémente le compteur."""
            self._bump_stat(stat_key)
            return self._mask_entity_value(m.group(0), static_tag, prefix, category)

        return rx.sub(_repl, text)

    def get_or_create_token(self, raw_val: str, prefix: str):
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

    @staticmethod
    def _normalize_fast_key(raw_text: str):
        """Normalise une cible en aplatissant espaces, tirets et apostrophes."""
        return re.sub(r"[\s\-'\u2019_]+", " ", normalize_word(raw_text)).strip()

    def _is_known_first_name(self, token: str):
        """Indique si le jeton est un prénom simple ou composé connu."""
        norm: str = normalize_word(token)
        if not norm:
            return False
        if self.rules.is_first_name(token):
            return True
        if "-" in norm:
            parts: List[str] = [p for p in norm.split("-") if p]
            if len(parts) > 1 and self.rules.is_first_name(next(iter(parts))):
                return True
        sub_toks: List[str] = [p for p in re.split(r"[\s_]+", norm) if p]
        if len(sub_toks) == 2:
            f_sub, s_sub = sub_toks
            blocked = self.config.excluded_words | self.config.masked_locations
            if self._is_known_first_name(f_sub) and s_sub not in blocked:
                return True
        return (
            not self.config.known_first_names
            and len(norm) > 1
            and norm not in self.config.masked_locations
        )

    def _compile_rule_targets(self):
        """Compile les cibles explicites de substitution."""
        compile_rule_targets(self)

    def compile_patterns(self):
        """Compile les automates regex OCR, civilités, paires et localités."""
        compile_masker_patterns(self)

    def _replace_fast_target(self, match: re.Match):
        """Remplace une cible explicite par son alias."""
        raw: str = match.group(0)
        for key in (normalize_word(raw), self._normalize_fast_key(raw)):
            if key in self.fast_replacer_map:
                self._bump_stat("noms_masques")
                alias_v: str = self.fast_replacer_map[key]
                self._record_vault(alias_v, raw.strip(), "Identité / Règle")
                return alias_v
        return raw

    def _split_glued_first_upper(self, match: re.Match):
        """Sépare un prénom collé à un NOM en majuscules si connu."""
        first_part, upper_part = match.group(1), match.group(2)
        if self._is_known_first_name(first_part):
            return f"{first_part} {upper_part}"
        return match.group(0)

    def _replace_identity_match(self, match: re.Match, kind: str):
        """Masque une identité détectée selon son motif."""
        raw: str = match.group(0)
        repl: Optional[str] = resolve_identity_match(self, match, kind)
        if not repl:
            return raw
        self._bump_stat("noms_masques")
        self._record_vault(repl, raw, "Identité détectée")
        return repl

    def _process_chunks_fast(self, chunks: List[str], can_cache: bool):
        """Traite une liste de tranches en réutilisant les tranches identiques."""
        cache: Dict[str, str] = {}
        out: List[str] = []
        for ch in chunks:
            if can_cache and ch in cache:
                out.append(cache[ch])
                continue
            prev_counts = (self.email_counter, self.phone_counter)
            masked_ch: str = process_text_chunk(ch, self)
            out.append(masked_ch)
            if can_cache and (self.email_counter, self.phone_counter) == prev_counts:
                cache[ch] = masked_ch
        return "".join(out)

    def anonymize_text(
        self, text: str, stats_collector: Optional[Dict[str, int]] = None
    ):
        """Exécute le masquage contextuel par tranches de 16 Ko."""
        if not text:
            return text
        if not self.regex_compiled:
            self.compile_patterns()
        prev_stats = getattr(self._stats_local, "active", None)
        self._stats_local.active = stats_collector
        try:
            chunks: List[str] = DocumentTextUtils.split_text_chunks(
                text, max_chars=16384
            )
            if self.manual_only:
                out_m: List[str] = []
                for ch in chunks:
                    rep_ch: str = DocumentTextUtils.repair_mojibake(ch)
                    if self.fast_replacer_regex:
                        rep_ch = self.fast_replacer_regex.sub(
                            self._replace_fast_target, rep_ch
                        )
                    out_m.append(rep_ch)
                return "".join(out_m)
            can_cache: bool = (
                stats_collector is None and not self.config.numbered_placeholders
            )
            return self._process_chunks_fast(chunks, can_cache)
        finally:
            self._stats_local.active = prev_stats
