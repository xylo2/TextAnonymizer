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


def _is_contact_id(value: str) -> bool:
    """Indique si une chaîne est un e-mail ou un numéro de téléphone."""
    s: str = value.strip()
    if "@" in s and "." in s.split("@", 1)[-1]:
        return True
    return bool(normalize_any_phone(s))


def _resolve_pair(left: str, right: str) -> Tuple[str, str]:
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
    def is_first_name(self, token: str) -> bool:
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

    def _is_safe_auto_surname(self, norm_word: str) -> bool:
        """Vérifie qu'un nom de famille déduit ne heurte aucun mot courant."""
        if not norm_word or len(norm_word) < 4:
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

    def _register_auto_surname_from_pair(self, target: str, alias: str) -> None:
        """Déduit un nom de famille sûr depuis une paire 'Prénom Nom' ou e-mail."""
        known: Set[str] = getattr(self.config, "known_first_names", set())
        if "@" in target:
            local_p, _ = target.split("@", 1)
            parts: List[str] = [p for p in re.split(r"[._\-]+", local_p.lower()) if p.isalpha()]
            alias_toks: List[str] = [t for t in re.sub(r"\([^)]*\)", "", alias).split() if t]
            if len(parts) >= 2 and len(alias_toks) >= 2:
                f_tok, l_tok = normalize_word(next(iter(parts))), normalize_word(parts[-1])
                init_a: str = normalize_word(alias_toks[-1])
                if f_tok in known and len(init_a) == 1 and l_tok.startswith(init_a) and self._is_safe_auto_surname(l_tok):
                    self.auto_first_names.add(f_tok)
                    self.learned_first_names.add(f_tok)
                    self.auto_surnames.setdefault(l_tok, f"{l_tok[:1].upper()}.")
                    self.last_name_to_aliases.setdefault(l_tok, set()).add(alias)
                    self.last_name_display.setdefault(l_tok, parts[-1].capitalize())
            return
        words: List[str] = [w for w in re.split(r"[\s\-]+", target.strip()) if w]
        if len(words) < 2:
            return
        w_f, w_l = normalize_word(next(iter(words))), normalize_word(words[-1])
        if w_f in known and self._is_safe_auto_surname(w_l):
            self.auto_first_names.add(w_f)
            self.learned_first_names.add(w_f)
            self.auto_surnames.setdefault(w_l, f"{w_l[:1].upper()}.")
            self.last_name_to_aliases.setdefault(w_l, set()).add(alias)
            self.last_name_display.setdefault(w_l, words[-1].capitalize())
        elif w_l in known and self._is_safe_auto_surname(w_f):
            self.auto_first_names.add(w_l)
            self.learned_first_names.add(w_l)
            self.auto_surnames.setdefault(w_f, f"{w_f[:1].upper()}.")
            self.last_name_to_aliases.setdefault(w_f, set()).add(alias)
            self.last_name_display.setdefault(w_f, next(iter(words)).capitalize())
    def _build_glued_ocr_compounds(self) -> None:
        """Génère les variantes collées OCR PrénomNom et NomPrénom."""
        if not self.auto_surnames:
            return
        known: Set[str] = getattr(self.config, "known_first_names", set())
        firsts: Set[str] = set(self.auto_first_names) | {
            fn for fn in known if len(fn) >= 4 and fn not in self.COMMON_WORD_COLLISIONS
        }
        for norm_sur, sur_alias in self.auto_surnames.items():
            if len(norm_sur) < 4:
                continue
            for fn in firsts:
                if len(fn) >= 4:
                    cap: str = fn.capitalize()
                    self.keyword_to_alias.setdefault(f"{fn}{norm_sur}", f"{cap} {sur_alias}")
                    self.keyword_to_alias.setdefault(f"{norm_sur}{fn}", f"{sur_alias} {cap}")

    def register_inline_rule(
        self, raw_target: str, raw_alias: str, is_manual: bool = True,
        extract_auto: bool = False,
    ) -> None:
        """Enregistre une règle 'Cible -> Alias' directement en mémoire."""
        target, alias = _resolve_pair(raw_target, raw_alias)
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
                if extract_auto:
                    self._register_auto_surname_from_pair(target, alias)
            return
        nt: str = normalize_any_phone(target)
        if nt:
            self.target_phones[nt] = alias
            self.full_targets.add(nt)
            return
        nkw: str = normalize_word(target)
        if len(nkw) > 2:
            self.full_targets.add(nkw)
            if not is_manual and nkw in self.COMMON_WORD_COLLISIONS:
                return
            self.keyword_to_alias[nkw] = alias
            if is_manual:
                self.manual_keywords.add(nkw)
            if extract_auto:
                self._register_auto_surname_from_pair(target, alias)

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
        man_path: str = getattr(self.config, "manual_contacts_file", "")
        if self.manual_only:
            paths: List[str] = [man_path]
        else:
            paths = [
                getattr(self.config, "contacts_file", ""),
                getattr(self.config, "discovered_contacts_file", ""),
                getattr(self.config, "discovered_chats_file", ""),
                man_path,
            ]
        for fpath in paths:
            if not fpath or not os.path.exists(fpath):
                continue
            is_man: bool = fpath == man_path
            is_main_contacts: bool = fpath == getattr(self.config, "contacts_file", "")
            with open(fpath, "r", encoding="utf-8", errors="ignore") as f_in:
                for raw_ln in f_in:
                    ln: str = raw_ln.strip()
                    if not ln or ln.startswith("#") or "=" not in ln:
                        continue
                    left, right = ln.split("=", 1)
                    self.register_inline_rule(left, right, is_manual=is_man, extract_auto=is_main_contacts)
        if not self.manual_only:
            self._build_glued_ocr_compounds()
        return True
