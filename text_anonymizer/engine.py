# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Façade haut niveau prête à l'emploi de la librairie TextAnonymizer."""

from typing import Any, Dict, List, Optional
from text_anonymizer.config import AnonymizerConfig
from text_anonymizer.deanon_vault import DeanonVaultManager
from text_anonymizer.deanonymizer import DocumentDeanonymizer
from text_anonymizer.masker import SensitiveTextMasker
from text_anonymizer.rules_loader import ContactRulesLoader


class TextAnonymizer:
    """API autonome d'anonymisation, d'audit et de désanonymisation."""

    def __init__(
        self,
        config: Optional[AnonymizerConfig] = None,
        rules: Optional[Dict[str, str]] = None,
        vault_path: str = "",
        numbered_placeholders: bool = False,
    ) -> None:
        """Initialise le moteur avec une configuration et des règles optionnelles."""
        self.config: AnonymizerConfig = config or AnonymizerConfig(
            numbered_placeholders=numbered_placeholders
        )
        if numbered_placeholders:
            self.config.numbered_placeholders = True
        self.rules: ContactRulesLoader = ContactRulesLoader(self.config)
        self.rules.load_all()
        if rules:
            for target, alias in rules.items():
                self.add_rule(target, alias)
        self.vault: DeanonVaultManager = DeanonVaultManager(vault_path)
        self.vault.load()
        self.masker: SensitiveTextMasker = SensitiveTextMasker(
            self.config, self.rules, vault=self.vault
        )
        self.masker.compile_patterns()

    def add_rule(self, target: str, alias: str) -> None:
        """Ajoute dynamiquement une règle 'Cible -> Alias' et recompile."""
        self.rules.register_inline_rule(target, alias)
        if hasattr(self, "masker"):
            self.masker.compile_patterns()

    def anonymize(
        self, text: str, stats: Optional[Dict[str, int]] = None
    ) -> str:
        """Anonymise un texte brut et retourne la version protégée."""
        return self.masker.anonymize_text(text, stats_collector=stats)

    def deanonymize(self, anonymized_text: str) -> str:
        """Restitue les valeurs d'origine à partir du coffre en mémoire."""
        proposals: List[Dict[str, Any]] = []
        for token, cands in self.vault.get_all_ranked_entries().items():
            if cands:
                proposals.append(
                    {"token": token, "proposed": cands[0][0], "apply": True}
                )
        return DocumentDeanonymizer.apply_replacements_to_text(
            anonymized_text, proposals
        )

    def save_vault(self) -> None:
        """Persiste le coffre de réversibilité sur disque."""
        self.vault.save()
