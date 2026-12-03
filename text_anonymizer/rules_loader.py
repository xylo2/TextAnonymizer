# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Charge et fusionne les règles d'anonymisation (contacts, chats, manuelles)."""

import os
import re
from typing import Any, Dict, List, Set, Tuple
from text_anonymizer.text_ops import (
    normalize_any_phone,
    normalize_identifier,
    normalize_word,
)


def _is_contact_id(value: str):
    """Indique si une chaîne est un e-mail ou un numéro de téléphone."""
    s: str = value.strip()
    if "@" in s and "." in s.split("@", 1)[-1]:
        return True
    return bool(normalize_any_phone(s))


def _resolve_pair(left: str, right: str):
    """Ordonne une paire brute en (cible, alias)."""
    l_c, r_c = left.strip(), right.strip()
    if _is_contact_id(r_c) and not _is_contact_id(l_c):
        return r_c, l_c
    return l_c, r_c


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
        "vacances", "ferie", "jour", "nuit", "matin", "midi", "soir",
        "fiers", "fier", "fiere", "fieres", "orn", "orne", "chou", "maire",
    }
    def __init__(self, config: Any, manual_only: bool = False):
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

    def is_first_name(self, token: str):
        """Vérifie si un jeton simple ou composé est un prénom connu."""
        norm: str = normalize_word(token)
        if not norm:
            return False
        known: Set[str] = getattr(self.config, "known_first_names", set())
        if norm in known or norm in self.learned_first_names:
            return True
        if "-" in norm:
            parts: List[str] = [p for p in norm.split("-") if p]
            return bool(parts) and all(
                p in known or p in self.learned_first_names for p in parts
            )
        return False

    def _is_safe_auto_surname(self, norm_word: str):
        """Vérifie qu'un nom de famille déduit ne heurte aucun mot courant."""
        if not norm_word or len(norm_word) in {0, 1, 2, 3}:
            return False
        if norm_word in self.COMMON_WORD_COLLISIONS:
            return False
        known: Set[str] = getattr(self.config, "known_first_names", set())
        excluded: Set[str] = getattr(self.config, "excluded_words", set())
        collisions: Set[str] = getattr(self.config, "surname_collisions", set())
        locations: Set[str] = getattr(self.config, "masked_locations", set())
        return (
            norm_word not in known
            and norm_word not in excluded
            and norm_word not in collisions
            and norm_word not in locations
        )
    def _register_glued_pair_variants(
        self, first_tok: str, last_tok: str, alias: str
    ):
        """Ajoute uniquement les variantes collées OCR du contact réel."""
        if len(first_tok) in {0, 1, 2} or len(last_tok) in {0, 1, 2, 3}:
            return
        cap: str = first_tok.capitalize()
        sur_init: str = f"{last_tok[:1].upper()}."
        self.keyword_to_alias.setdefault(
            f"{first_tok}{last_tok}", f"{cap} {sur_init}"
        )
        self.keyword_to_alias.setdefault(
            f"{last_tok}{first_tok}", f"{sur_init} {cap}"
        )

    def _store_learned_identity(
        self, first_n: str, last_n: str, last_disp: str, alias: str
    ):
        """Enregistre un prénom et un nom de famille sûrs déduits."""
        self.auto_first_names.add(first_n)
        self.learned_first_names.add(first_n)
        self.auto_surnames.setdefault(last_n, f"{last_n[:1].upper()}.")
        self.last_name_to_aliases.setdefault(last_n, set()).add(alias)
        self.last_name_display.setdefault(last_n, last_disp)
        self._register_glued_pair_variants(first_n, last_n, alias)
    def _register_auto_surname_from_pair(self, target: str, alias: str):
        """Déduit un nom de famille sûr depuis une paire 'Prénom Nom' ou e-mail."""
        known: Set[str] = getattr(self.config, "known_first_names", set())
        if "@" in target:
            local_p, _ = target.split("@", 1)
            parts = [p for p in re.split(r"[._\-]+", local_p.lower()) if p.isalpha()]
            a_toks = [t for t in re.sub(r"\([^)]*\)", "", alias).split() if t]
            if len(parts) not in {0, 1} and len(a_toks) not in {0, 1}:
                f_tok = normalize_word(next(iter(parts)))
                l_tok = normalize_word(parts[-1])
                init_a = normalize_word(a_toks[-1])
                if f_tok in known and len(init_a) == 1 and l_tok.startswith(init_a) and self._is_safe_auto_surname(l_tok):
                    self._store_learned_identity(f_tok, l_tok, parts[-1].capitalize(), alias)
            return
        words: List[str] = [w for w in re.split(r"[\s\-]+", target.strip()) if w]
        if len(words) in {0, 1}:
            return
        w_f, w_l = normalize_word(next(iter(words))), normalize_word(words[-1])
        if w_f in known and self._is_safe_auto_surname(w_l):
            self._store_learned_identity(w_f, w_l, words[-1].capitalize(), alias)
        elif w_l in known and self._is_safe_auto_surname(w_f):
            self._store_learned_identity(w_l, w_f, next(iter(words)).capitalize(), alias)

    def _index_alias_tokens(self, alias: str):
        """Ajoute les mots composant un alias aux mots protégés."""
        for tok in re.split(r"[^A-Za-zÀ-ÿ0-9]+", alias):
            nw: str = normalize_word(tok)
            if len(nw) not in {0, 1}:
                self.alias_words.add(nw)
    def register_inline_rule(
        self, raw_target: str, raw_alias: str, is_manual: bool = True,
        extract_auto: bool = False,
    ):
        """Enregistre une règle 'Cible -> Alias' directement en mémoire."""
        target, alias = _resolve_pair(raw_target, raw_alias)
        if not target or not alias:
            return
        self._index_alias_tokens(alias)
        if alias == "[DATE_MASQUEE]":
            self.extra_sensitive_dates.add(target)
            return
        if "@" in target:
            nm: str = normalize_identifier(target)
            if nm:
                self.email_to_alias[nm] = alias
                self.full_targets.add(nm)
                if extract_auto:
                    self._register_auto_surname_from_pair(target, alias)
            return
        nt: str = normalize_any_phone(target)
        if nt:
            self.target_phones[nt] = alias
            self.full_targets.add(nt)
            return
        nkw: str = normalize_word(target)
        if len(nkw) not in {0, 1, 2} and (is_manual or nkw not in self.COMMON_WORD_COLLISIONS):
            self.full_targets.add(nkw)
            self.keyword_to_alias[nkw] = alias
            if is_manual:
                self.manual_keywords.add(nkw)
            if extract_auto:
                self._register_auto_surname_from_pair(target, alias)

    def load_all(self):
        """Charge toutes les règles depuis les fichiers configurés."""
        for attr in (
            self.email_to_alias, self.target_phones, self.keyword_to_alias,
            self.manual_keywords, self.extra_sensitive_dates,
            self.auto_surnames, self.auto_first_names,
            self.last_name_to_aliases, self.last_name_display,
            self.learned_first_names, self.full_targets,
        ):
            attr.clear()
        man_path: str = getattr(self.config, "manual_contacts_file", "")
        paths: List[str] = [man_path] if self.manual_only else [
            getattr(self.config, "contacts_file", ""),
            getattr(self.config, "discovered_contacts_file", ""),
            getattr(self.config, "discovered_chats_file", ""),
            man_path,
        ]
        for fpath in paths:
            if fpath and os.path.exists(fpath):
                is_man: bool = fpath == man_path
                is_main: bool = fpath == getattr(self.config, "contacts_file", "")
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f_in:
                    for raw_ln in f_in:
                        ln: str = raw_ln.strip()
                        if ln and not ln.startswith("#") and "=" in ln:
                            left, right = ln.split("=", 1)
                            self.register_inline_rule(left, right, is_man, is_main)
        return True
