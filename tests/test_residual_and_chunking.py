# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Tests unitaires pour le découpage par tranches et ResidualNameScanner."""

import os
import tempfile
import time
import unittest
from text_anonymizer import (
    AnonymizerConfig,
    ContactRulesLoader,
    ResidualNameScanner,
    TextAnonymizer,
)
from text_anonymizer.text_utils import DocumentTextUtils


class TestResidualAndChunking(unittest.TestCase):
    """Vérifie le découpage par tranches, la rapidité SMS et ResidualNameScanner."""

    def test_split_text_chunks_preserves_lines_and_content(self) -> None:
        """Vérifie que split_text_chunks découpe aux sauts de ligne sans perte."""
        lines = [f"Ligne {idx:04d} : message de test standard\n" for idx in range(600)]
        full_text: str = "".join(lines)
        chunks = DocumentTextUtils.split_text_chunks(full_text, max_chars=4096)
        self.assertGreater(len(chunks), 3)
        self.assertEqual("".join(chunks), full_text)
        for ch in chunks[:-1]:
            self.assertTrue(ch.endswith("\n"))

    def test_large_sms_text_anonymizes_fast_across_chunks(self) -> None:
        """Vérifie qu'un gros export SMS (> 250 Ko) est traité rapidement par tranches."""
        cfg = AnonymizerConfig()
        engine = TextAnonymizer(
            config=cfg,
            rules={"Camille Dupont": "Camille D.", "06 00 00 00 01": "TEL_001"},
        )
        block: str = (
            "[2026-03-14 09:12] Camille Dupont (06 00 00 00 01) : "
            "Rendez-vous au 14 rue de la Republique avec CamilleDupont "
            "et reference dossier ABCDEFGHIJKLMNOPQRSTUVWX sans chiffre.\n"
        )
        big_sms: str = block * 1800
        t0: float = time.perf_counter()
        masked: str = engine.anonymize(big_sms)
        elapsed: float = time.perf_counter() - t0
        self.assertLess(elapsed, 3.0)
        self.assertNotIn("Camille Dupont", masked)
        self.assertNotIn("CamilleDupont", masked)
        self.assertNotIn("06 00 00 00 01", masked)
        self.assertIn("Camille D.", masked)
        self.assertIn("TEL_001", masked)

    def test_residual_name_scanner_detects_pairs_and_fuzzy_matches(self) -> None:
        """Vérifie la détection des noms résiduels et le rapprochement phonétique."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            contacts_p: str = os.path.join(tmp_dir, "contacts.txt")
            with open(contacts_p, "w", encoding="utf-8") as f_out:
                f_out.write("Camille Dupont = Camille D.\n")

            cfg = AnonymizerConfig(contacts_file=contacts_p)
            rules = ContactRulesLoader(cfg)
            rules.load_all()
            scanner = ResidualNameScanner(cfg, rules)

            sample_text: str = (
                "Bonjour, Mme Martin a transmis le dossier à Lucas Moreau "
                "et au Dr Lefebvre. Paris France et CHU CAEN sont ignorés."
            )
            candidates = scanner.extract_candidates_from_text(sample_text)
            self.assertIn("Lucas Moreau", candidates)
            self.assertTrue(any("Martin" in c for c in candidates))
            self.assertIn("Lefebvre", candidates)
            self.assertNotIn("Paris France", candidates)

            fuzzy = scanner.suggest_alias_from_fuzzy_last_name("Camille Dupond")
            self.assertIsNotNone(fuzzy)
            if fuzzy is not None:
                self.assertEqual(fuzzy[0], "Camille D.")

            self.assertTrue(scanner.is_entry_still_valid("Lucas Moreau"))
            self.assertFalse(scanner.is_entry_still_valid("TEL_001"))
            self.assertFalse(scanner.is_entry_still_valid("Saint-Martin-De"))


if __name__ == "__main__":
    unittest.main()
