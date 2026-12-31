# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Compilation et mise en cache des automates regex du moteur de masquage."""

import re
from typing import Any, Dict, FrozenSet, List, Optional, Pattern
from text_anonymizer.config import AnonymizerConfig
from text_anonymizer.identity_matcher import build_identity_regexes
from text_anonymizer.text_ops import normalize_word
from text_anonymizer.text_utils import DocumentTextUtils

_LOCATIONS_REGEX_CACHE: Dict[FrozenSet[str], Pattern[str]] = {}


def compile_rule_targets(masker: Any) -> None:
    """Compile les cibles explicites de substitution dans le moteur."""
    masker.fast_replacer_map = {}
    raw_targets: List[str] = []
    for target, alias in masker.rules.keyword_to_alias.items():
        clean_t: str = target.strip()
        norm_t: str = normalize_word(clean_t)
        if len(norm_t) > 2 and norm_t.upper() not in masker.SAFE_UPPER_WORDS:
            masker.fast_replacer_map[norm_t] = alias
            masker.fast_replacer_map[masker._normalize_fast_key(clean_t)] = alias
            raw_targets.append(clean_t)
    if raw_targets:
        pats: List[str] = []
        for t in sorted(set(raw_targets), key=lambda s: (-len(s), s.lower())):
            pats.append("".join(DocumentTextUtils.char_to_ocr_regex(ch) for ch in t))
        masker.fast_replacer_regex = re.compile(
            rf"(?<![A-Za-zÀ-ÿ0-9])(?:{'|'.join(pats)})(?![A-Za-zÀ-ÿ0-9])",
            re.IGNORECASE,
        )


def _compile_locations_regex(
    masked_locations: FrozenSet[str],
) -> Optional[Pattern[str]]:
    """Construit ou récupère depuis le cache l'automate des communes."""
    if not masked_locations:
        return None
    if masked_locations not in _LOCATIONS_REGEX_CACHE:
        trie_p: str = DocumentTextUtils.build_ocr_tolerant_trie_regex(
            sorted(masked_locations)
        )
        if trie_p:
            _LOCATIONS_REGEX_CACHE[masked_locations] = re.compile(
                rf"(?<![A-Za-zÀ-ÿ0-9])(?:{trie_p})(?![A-Za-zÀ-ÿ0-9])",
                re.IGNORECASE,
            )
    return _LOCATIONS_REGEX_CACHE.get(masked_locations)


def compile_masker_patterns(masker: Any) -> None:
    """Compile les automates regex OCR, civilités, paires et localités."""
    compile_rule_targets(masker)
    if masker.rules.auto_surnames:
        up_surs = sorted(
            {s.upper() for s in masker.rules.auto_surnames if len(s) > 3},
            key=lambda s: (-len(s), s),
        )
        if up_surs:
            joined_s: str = "|".join(re.escape(s) for s in up_surs)
            masker.upper_surnames_regex = re.compile(
                rf"(?<![A-Za-zÀ-ÿ0-9])(?:{joined_s})(?![A-Za-zÀ-ÿ0-9])"
            )
    all_dates: List[str] = list(masker.config.masked_birth_dates) + sorted(
        masker.rules.extra_sensitive_dates
    )
    if all_dates:
        masker.config.custom_birth_date_pattern = (
            AnonymizerConfig._compile_custom_dates_pattern(all_dates)
        )
    masker.identity_regexes = build_identity_regexes()
    masker.locations_regex = _compile_locations_regex(
        frozenset(masker.config.masked_locations)
    )
    masker.regex_compiled = True
