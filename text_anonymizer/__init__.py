# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""
Paquet autonome de détection, masquage contextuel et réversibilité
des données personnelles (100 % hors-ligne, zéro dépendance externe).
"""

from text_anonymizer.ai_followup_prompt import AiFollowupPromptBuilder
from text_anonymizer.config import AnonymizerConfig
from text_anonymizer.deanon_vault import DeanonVaultManager
from text_anonymizer.deanonymizer import DocumentDeanonymizer
from text_anonymizer.engine import TextAnonymizer
from text_anonymizer.lexicons import AuditLexicons, MaskerLexicons
from text_anonymizer.log_sanitizer import TechnicalLogSanitizer
from text_anonymizer.masker import SensitiveTextMasker
from text_anonymizer.ner_detector import ContextualIdentityDetector
from text_anonymizer.pdf_visual_redactor import PdfVisualRedactor
from text_anonymizer.residual_scanner import ResidualNameScanner
from text_anonymizer.rules_loader import ContactRulesLoader

__all__ = [
    "AiFollowupPromptBuilder",
    "AnonymizerConfig",
    "AuditLexicons",
    "ContactRulesLoader",
    "ContextualIdentityDetector",
    "DeanonVaultManager",
    "DocumentDeanonymizer",
    "MaskerLexicons",
    "PdfVisualRedactor",
    "ResidualNameScanner",
    "SensitiveTextMasker",
    "TechnicalLogSanitizer",
    "TextAnonymizer",
]
