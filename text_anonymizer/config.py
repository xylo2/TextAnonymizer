# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Configuration autonome du moteur d'anonymisation de texte."""

from dataclasses import dataclass, field
import os
import re
import secrets
from typing import Dict, List, Optional, Pattern, Set
from text_anonymizer.text_utils import DocumentTextUtils

_PKG_DATA_DIR: str = os.path.join(os.path.dirname(__file__), "data")


@dataclass
class AnonymizerConfig:
    """Paramètres autonomes de masquage contextuel et d'audit."""

    first_names_file: str = field(
        default_factory=lambda: os.path.join(_PKG_DATA_DIR, "prenoms.txt")
    )
    locations_file: str = field(
        default_factory=lambda: os.path.join(_PKG_DATA_DIR, "villes_masquees.txt")
    )
    surname_collisions_file: str = field(
        default_factory=lambda: os.path.join(_PKG_DATA_DIR, "collisions_noms.txt")
    )
    excluded_words_file: str = field(
        default_factory=lambda: os.path.join(_PKG_DATA_DIR, "mots_exclus.txt")
    )
    contacts_file: str = ""
    manual_contacts_file: str = ""
    discovered_contacts_file: str = ""
    discovered_chats_file: str = ""
    results_dir: str = "anonymized_results"
    audit_report_file: str = "audits/residual_names_audit.txt"
    audit_copy_file: str = "audits/residual_names_copy.txt"
    resume_state_file: str = "anonymized_results/.anonymization_state.json"
    main_character_name: str = "Personnage_Principal"
    file_prefix: str = "anonymized_"
    secret_salt: str = field(default_factory=lambda: secrets.token_hex(32))
    min_audit_occurrences: int = 1
    mask_ssn: bool = True
    mask_addresses: bool = True
    mask_urls: bool = True
    mask_financial_and_admin_ids: bool = True
    numbered_placeholders: bool = False
    masked_birth_dates: List[str] = field(default_factory=list)
    extra_locations: List[str] = field(default_factory=list)
    known_first_names: Set[str] = field(default_factory=set)
    masked_locations: Set[str] = field(default_factory=set)
    surname_collisions: Set[str] = field(default_factory=set)
    excluded_words: Set[str] = field(default_factory=set)
    domain_aliases: Dict[str, str] = field(default_factory=dict)
    custom_birth_date_pattern: Optional[Pattern[str]] = None

    def __post_init__(self) -> None:
        """Charge les lexiques et compile les dates personnalisées."""
        self.load_external_lists()
        if self.masked_birth_dates and self.custom_birth_date_pattern is None:
            self.custom_birth_date_pattern = (
                self._compile_custom_dates_pattern(self.masked_birth_dates)
            )
    def load_external_lists(self) -> None:
        """Charge les dictionnaires de prénoms, villes, collisions et exclusions."""
        if not self.known_first_names:
            self.known_first_names = self._load_word_set(self.first_names_file)
        if not self.masked_locations:
            self.masked_locations = self._load_word_set(self.locations_file)
        for loc in self.extra_locations:
            norm: str = DocumentTextUtils.normalize_word(loc)
            if norm:
                self.masked_locations.add(norm)
        if not self.surname_collisions:
            self.surname_collisions = self._load_word_set(
                self.surname_collisions_file
            )
        if not self.excluded_words:
            self.excluded_words = self._load_word_set(self.excluded_words_file)

    @staticmethod
    def _load_word_set(file_path: str) -> Set[str]:
        """Lit un fichier dictionnaire ligne par ligne en un ensemble normalisé."""
        words: Set[str] = set()
        if not file_path or not os.path.exists(file_path):
            return words
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f_in:
            for line in f_in:
                stripped: str = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                norm: str = DocumentTextUtils.normalize_word(stripped)
                if norm:
                    words.add(norm)
        return words

    @staticmethod
    def _compile_custom_dates_pattern(
        dates_list: List[str],
    ) -> Optional[Pattern[str]]:
        """Compile un motif regex tolérant les séparateurs pour les dates cibles."""
        patterns: List[str] = []
        for raw_d in dates_list:
            m_fr = re.fullmatch(r"(\d{1,2})[/\-.](\d{1,2})[/\-.](\d{4})", raw_d)
            m_iso = re.fullmatch(
                r"(\d{4})[/\-.](\d{1,2})[/\-.](\d{1,2})", raw_d
            )
            if m_fr:
                dd, mm, yyyy = (
                    m_fr.group(1).zfill(2),
                    m_fr.group(2).zfill(2),
                    m_fr.group(3),
                )
            elif m_iso:
                yyyy, mm, dd = (
                    m_iso.group(1),
                    m_iso.group(2).zfill(2),
                    m_iso.group(3).zfill(2),
                )
            else:
                continue
            d_pat: str = str(int(dd)) if int(dd) >= 10 else f"0?{int(dd)}"
            m_pat: str = str(int(mm)) if int(mm) >= 10 else f"0?{int(mm)}"
            patterns.extend([
                rf"{d_pat}[/\-.\s]{m_pat}[/\-.\s]{yyyy}",
                rf"{yyyy}[/\-.\s]{m_pat}[/\-.\s]{d_pat}",
                rf"{yyyy}{mm}{dd}",
                rf"{dd}{mm}{yyyy}",
            ])
        if not patterns:
            return None
        return re.compile(rf"(?<!\d)(?:{'|'.join(patterns)})(?!\d)")
