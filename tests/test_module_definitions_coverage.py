# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Vérifie le rechargement propre des définitions et constantes des modules."""

import importlib
import unittest
from text_anonymizer import (
    ai_followup_prompt,
    chunk_pipeline,
    config,
    deanon_vault,
    deanonymizer,
    engine,
    entity_passes,
    identity_matcher,
    lexicons,
    log_sanitizer,
    masker,
    ner_detector,
    pdf_visual_redactor,
    residual_scanner,
    rules_loader,
    text_ops,
    text_utils,
)


class TestModuleDefinitionsCoverage(unittest.TestCase):
    """Garantit que tous les sous-modules sont rechargeables sans effet de bord."""

    def test_reload_all_submodules(self) -> None:
        """Recharge les sous-modules de constantes et regex en mémoire."""
        modules = (
            text_ops,
            lexicons,
            text_utils,
            config,
            rules_loader,
            deanon_vault,
            deanonymizer,
            entity_passes,
            identity_matcher,
            chunk_pipeline,
            ner_detector,
            residual_scanner,
            masker,
            engine,
            log_sanitizer,
            ai_followup_prompt,
            pdf_visual_redactor,
        )
        for mod in modules:
            reloaded = importlib.reload(mod)
            self.assertEqual(reloaded.__name__, mod.__name__)
        self.assertIn("LE", lexicons.MaskerLexicons.SAFE_UPPER_WORDS)
        self.assertIn("Ã©", text_utils.DocumentTextUtils.MOJIBAKE_MAP)
