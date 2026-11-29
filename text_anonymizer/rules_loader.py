# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Charge et fusionne les règles d'anonymisation (contacts, chats, manuelles)."""

import os
import re
from typing import Any, Dict, List, Set
from text_anonymizer.text_ops import (
    normalize_any_phone,
    normalize_identifier,
    normalize_word,
)


class ContactRulesLoader:
    """Gestionnaire des règles de substitution et noms de famille sûrs."""

    COMMON_WORD_COLLISIONS: Set[str] = {
        "la", "le", "les", "un", "une", "des", "du", "de", "au", "aux",
        "ce", "cet", "cette", "ces", "mon", "ton", "son", "ma", "ta", "sa",
        "je", "tu", "il", "elle", "on", "nous", "vous", "ils", "elles",
        "paris", "lyon", "marseille", "lille", "nantes", "bordeaux",
        "toulouse", "rennes", "nice", "strasbourg", "montpellier",
        "france", "europe", "lundi", "mardi", "mercredi", "jeudi",
        "vendredi", "samedi", "dimanche", "janvier", "fevrier", "mars",
        "avril", "mai", "juin", "juillet", "aout", "septembre", "octobre",
        "novembre", "decembre", "saint", "sainte", "rue", "avenue",
        "boulevard", "place", "route", "chemin", "mairie", "ecole",
        "hopital", "clinique", "centre", "service", "dossier", "document",
    }

    def __init__(self, config: Any, manual_only: bool = False) -> None:
        """Initialise les index de règles d'anonymisation."""
        self.config: Any = config
        self.manual_only: bool = manual_only
        self.email_to_alias: Dict[str, str] = {}
        self.target_phones: Dict[str, str] = {}
        self.keyword_to_alias: Dict[str, str] = {}
        self.manual_keywords: Set[str] = set()
        self.extra_sensitive_dates: Set[str] = set()
        self.auto_surnames: Dict[str, str] = {}
        self.auto_first_names: Set[str] = set()
        self.last_name_to_aliases: Dict[str, Set[str]] = {}
        self.last_name_display: Dict[str, str] = {}
        self.learned_first_names: Set[str] = set()
        self.full_targets: Set[str] = set()
        self.alias_words: Set[str] = {
            "contact", "mail", "tel", "sms", "chat", "pseudo", "email",
        }
    def register_inline_rule(
        self, raw_target: str, raw_alias: str, is_manual: bool = True
    ) -> None:
        """Enregistre une règle 'Cible -> Alias' directement en mémoire."""
        target: str = raw_target.strip()
        alias: str = raw_alias.strip()
        if not target or not alias:
            return
        for tok in re.split(r"[^A-Za-zÀ-ÿ0-9]+", alias):
            nw: str = normalize_word(tok)
            if len(nw) >= 2:
                self.alias_words.add(nw)
        if alias == "[DATE_MASQUEE]":
            self.extra_sensitive_dates.add(target)
            return
        if "@" in target:
            nm: str = normalize_identifier(target)
            if nm:
                self.email_to_alias[nm] = alias
                self.full_targets.add(nm)
            return
        nt: str = normalize_any_phone(target)
        if nt:
            self.target_phones[nt] = alias
            self.full_targets.add(nt)
            return
        nkw: str = normalize_word(target)
        if len(nkw) > 2:
            self.full_targets.add(nkw)
            self.keyword_to_alias[nkw] = alias
            if is_manual:
                self.manual_keywords.add(nkw)

    def load_all(self) -> bool:
        """Charge toutes les règles depuis les fichiers configurés."""
        for attr in (
            self.email_to_alias, self.target_phones, self.keyword_to_alias,
            self.manual_keywords, self.extra_sensitive_dates,
            self.auto_surnames, self.auto_first_names,
            self.last_name_to_aliases, self.last_name_display,
            self.learned_first_names, self.full_targets,
        ):
            attr.clear()
        paths: List[str] = [
            getattr(self.config, "contacts_file", ""),
            getattr(self.config, "discovered_contacts_file", ""),
            getattr(self.config, "discovered_chats_file", ""),
            getattr(self.config, "manual_contacts_file", ""),
        ]
        for fpath in paths:
            if not fpath or not os.path.exists(fpath):
                continue
            is_man: bool = fpath == getattr(self.config, "manual_contacts_file", "")
            with open(fpath, "r", encoding="utf-8", errors="ignore") as f_in:
                for raw_ln in f_in:
                    ln: str = raw_ln.strip()
                    if not ln or ln.startswith("#") or "=" not in ln:
                        continue
                    left, right = ln.split("=", 1)
                    self.register_inline_rule(left, right, is_manual=is_man)
        return True
