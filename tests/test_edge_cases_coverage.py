# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Tests des cas limites et branches de résilience de TextAnonymizer."""

import json
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT_DIR: str = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from text_anonymizer import (
    AnonymizerConfig,
    ContactRulesLoader,
    DeanonVaultManager,
    DocumentDeanonymizer,
    SensitiveTextMasker,
)
from text_anonymizer.text_ops import atomic_write_text


class TestEdgeCasesCoverage(unittest.TestCase):
    """Couvre les branches d'erreur, fichiers corrompus et cas limites."""

    def test_config_and_vault_corrupted_or_unusual_inputs(self) -> None:
        """Couvre les motifs de dates invalides et coffres JSON dégradés."""
        self.assertIsNone(
            AnonymizerConfig._compile_custom_dates_pattern(["aucune_date"])
        )
        with tempfile.TemporaryDirectory(prefix="test_ta_edge_") as tmp_dir:
            bad_vault_p: str = os.path.join(tmp_dir, "bad.json")
            with open(bad_vault_p, "w", encoding="utf-8") as f_b:
                f_b.write("{json_invalide")
            v_bad = DeanonVaultManager(bad_vault_p)
            v_bad.load()
            self.assertEqual(v_bad.get_all_ranked_entries(), {})

            odd_vault_p: str = os.path.join(tmp_dir, "odd.json")
            with open(odd_vault_p, "w", encoding="utf-8") as f_o:
                json.dump(
                    {
                        "entries": {
                            "BAD_INFO": "pas_un_dict",
                            "BAD_VAR": {"category": "Cat", "variants": "non"},
                            "[TEST_05]": {"category": "Test", "variants": {"X": 2}},
                        }
                    },
                    f_o,
                )
            v_odd = DeanonVaultManager(odd_vault_p)
            v_odd.load()
            ranked = v_odd.get_all_ranked_entries()
            self.assertIn("[TEST_05]", ranked)
            v_empty = DeanonVaultManager("")
            v_empty.save()

    def test_masker_safe_words_and_atomic_write_retry(self) -> None:
        """Couvre l'exclusion SAFE_UPPER_WORDS et le repli atomic_write_text."""
        cfg = AnonymizerConfig(
            first_names_file="",
            locations_file="",
            surname_collisions_file="",
            excluded_words_file="",
        )
        rules = ContactRulesLoader(cfg)
        rules.register_inline_rule("PARIS", "Ville_X")
        rules.register_inline_rule("Dupont", "Alias_D")
        masker = SensitiveTextMasker(cfg, rules)
        self.assertEqual(masker.anonymize_text("PARIS et Dupont"), "PARIS et Alias_D")
        self.assertEqual(
            masker._replace_fast_target(mock.Mock(group=lambda _i: "INCONNU")),
            "INCONNU",
        )

        self.assertEqual(
            DocumentDeanonymizer.apply_replacements_to_text(
                "Aucun jeton ici",
                [{"token": "ABSENT_01", "proposed": "Val", "apply": True}],
            ),
            "Aucun jeton ici",
        )

        with tempfile.TemporaryDirectory(prefix="test_ta_perm_") as tmp_dir:
            target_p: str = os.path.join(tmp_dir, "locked.txt")
            with mock.patch("os.replace", side_effect=PermissionError("locked")):
                atomic_write_text(target_p, "ecriture_secours")
            with open(target_p, "r", encoding="utf-8") as f_in:
                self.assertEqual(f_in.read(), "ecriture_secours")


if __name__ == "__main__":
    unittest.main()
