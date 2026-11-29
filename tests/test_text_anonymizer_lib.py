# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Tests unitaires de la librairie autonome TextAnonymizer."""

import os
import sys
import tempfile
import unittest

ROOT_DIR: str = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from text_anonymizer import AnonymizerConfig, TextAnonymizer


class TestTextAnonymizerStandalone(unittest.TestCase):
    """Vérifie l'API autonome TextAnonymizer et la réversibilité."""

    def test_standalone_anonymize_and_deanonymize_roundtrip(self) -> None:
        """Valide le masquage et la restitution exacte via le coffre."""
        with tempfile.TemporaryDirectory(prefix="test_ta_lib_") as tmp_dir:
            vault_p: str = os.path.join(tmp_dir, "vault.json")
            cfg = AnonymizerConfig(
                numbered_placeholders=True,
                masked_birth_dates=["14/07/1985"],
                extra_locations=["Ville-Alpha"],
                known_first_names={"camille", "marc"},
            )
            engine = TextAnonymizer(
                config=cfg,
                rules={"Camille Dupont": "Camille D."},
                vault_path=vault_p,
            )
            raw: str = (
                "Camille Dupont (née le 14/07/1985) habite à Ville-Alpha "
                "et joint marc@exemple.fr au 06 11 22 33 44."
            )
            masked: str = engine.anonymize(raw)
            self.assertIn("Camille D.", masked)
            self.assertIn("[DATE_01]", masked)
            self.assertIn("[LIEU_01]", masked)
            self.assertIn("EMAIL_001", masked)
            self.assertIn("TEL_001", masked)

            engine.save_vault()
            self.assertTrue(os.path.isfile(vault_p))

            restored: str = engine.deanonymize(masked)
            self.assertIn("Camille Dupont", restored)
            self.assertIn("14/07/1985", restored)
            self.assertIn("Ville-Alpha", restored)
            self.assertIn("marc@exemple.fr", restored)
            self.assertIn("06 11 22 33 44", restored)


if __name__ == "__main__":
    unittest.main()
