# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Charge et fusionne les règles d'anonymisation (contacts, chats, manuelles)."""

import os
import re
from typing import Any, Dict, FrozenSet, List, Set
from text_anonymizer.lexicons import MaskerLexicons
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

    COMMON_WORD_COLLISIONS: FrozenSet[str] = MaskerLexicons.COMMON_WORD_COLLISIONS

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
            "contact",
            "mail",
            "tel",
            "sms",
            "chat",
            "pseudo",
            "email",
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
        if norm_word in MaskerLexicons.COMMON_WORD_COLLISIONS:
            return False
        blocked: Set[str] = (
            getattr(self.config, "known_first_names", set())
            | getattr(self.config, "excluded_words", set())
            | getattr(self.config, "surname_collisions", set())
            | getattr(self.config, "masked_locations", set())
        )
        return norm_word not in blocked

    def _store_learned_identity(
        self, first_n: str, last_n: str, last_disp: str, alias: str
    ):
        """Enregistre un prénom, un nom sûr et ses variantes collées OCR."""
        self.auto_first_names.add(first_n)
        self.learned_first_names.add(first_n)
        self.auto_surnames.setdefault(last_n, f"{last_n[:1].upper()}.")
        self.last_name_to_aliases.setdefault(last_n, set()).add(alias)
        self.last_name_display.setdefault(last_n, last_disp)
        if len(first_n) > 2 and len(last_n) > 3:
            cap, ini = first_n.capitalize(), f"{last_n[:1].upper()}."
            self.keyword_to_alias.setdefault(f"{first_n}{last_n}", f"{cap} {ini}")
            self.keyword_to_alias.setdefault(f"{last_n}{first_n}", f"{ini} {cap}")

    def _register_auto_surname_from_pair(self, target: str, alias: str):
        """Déduit un nom de famille sûr depuis une paire 'Prénom Nom' ou e-mail."""
        known: Set[str] = getattr(self.config, "known_first_names", set())
        if "@" in target:
            local_p, _ = target.split("@", 1)
            parts = [p for p in re.split(r"[._\-]+", local_p.lower()) if p.isalpha()]
            a_toks = [t for t in re.sub(r"\([^)]*\)", "", alias).split() if t]
            if len(parts) > 1 and len(a_toks) > 1:
                f_tok, l_tok = normalize_word(parts[0]), normalize_word(parts[-1])
                init_a = normalize_word(a_toks[-1])
                if (
                    f_tok in known
                    and len(init_a) == 1
                    and l_tok.startswith(init_a)
                    and self._is_safe_auto_surname(l_tok)
                ):
                    self._store_learned_identity(
                        f_tok, l_tok, parts[-1].capitalize(), alias
                    )
            return
        words: List[str] = [w for w in re.split(r"[\s\-]+", target.strip()) if w]
        if len(words) > 1:
            w_f, w_l = normalize_word(words[0]), normalize_word(words[-1])
            if w_f in known and self._is_safe_auto_surname(w_l):
                self._store_learned_identity(w_f, w_l, words[-1].capitalize(), alias)
            elif w_l in known and self._is_safe_auto_surname(w_f):
                self._store_learned_identity(w_l, w_f, words[0].capitalize(), alias)

    def _index_alias_tokens(self, alias: str):
        """Ajoute les mots composant un alias aux mots protégés."""
        for tok in re.split(r"[^A-Za-zÀ-ÿ0-9]+", alias):
            nw: str = normalize_word(tok)
            if len(nw) > 1:
                self.alias_words.add(nw)

    def _register_keyword_rule(
        self, target: str, alias: str, is_manual: bool, extract_auto: bool
    ) -> None:
        """Indexe une règle nominative ou un mot-clé explicite."""
        nkw: str = normalize_word(target)
        if len(nkw) > 2 and (
            is_manual or nkw not in MaskerLexicons.COMMON_WORD_COLLISIONS
        ):
            self.full_targets.add(nkw)
            self.keyword_to_alias[nkw] = alias
            if is_manual:
                self.manual_keywords.add(nkw)
            if extract_auto:
                self._register_auto_surname_from_pair(target, alias)

    def register_inline_rule(
        self,
        raw_target: str,
        raw_alias: str,
        is_manual: bool = True,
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
        self._register_keyword_rule(target, alias, is_manual, extract_auto)

    def _clear_indexes(self) -> None:
        """Vide les dictionnaires et ensembles d'indexation."""
        for attr in (
            self.email_to_alias,
            self.target_phones,
            self.keyword_to_alias,
            self.manual_keywords,
            self.extra_sensitive_dates,
            self.auto_surnames,
            self.auto_first_names,
            self.last_name_to_aliases,
            self.last_name_display,
            self.learned_first_names,
            self.full_targets,
        ):
            attr.clear()

    def _resolve_rule_paths(self) -> List[str]:
        """Retourne l'ordre des fichiers de règles à charger."""
        man_path: str = getattr(self.config, "manual_contacts_file", "")
        if self.manual_only:
            return [man_path]
        return [
            getattr(self.config, "contacts_file", ""),
            getattr(self.config, "discovered_contacts_file", ""),
            getattr(self.config, "discovered_chats_file", ""),
            man_path,
        ]

    def _load_rules_file(self, fpath: str, is_manual: bool, is_main: bool) -> None:
        """Lit et enregistre les paires Cible = Alias d'un fichier."""
        with open(fpath, "r", encoding="utf-8", errors="ignore") as f_in:
            for raw_ln in f_in:
                ln: str = raw_ln.strip()
                if ln and not ln.startswith("#") and "=" in ln:
                    left, right = ln.split("=", 1)
                    self.register_inline_rule(left, right, is_manual, is_main)

    def load_all(self):
        """Charge toutes les règles depuis les fichiers configurés."""
        self._clear_indexes()
        man_path: str = getattr(self.config, "manual_contacts_file", "")
        main_path: str = getattr(self.config, "contacts_file", "")
        for fpath in self._resolve_rule_paths():
            if fpath and os.path.exists(fpath):
                self._load_rules_file(fpath, fpath == man_path, fpath == main_path)
        return True
