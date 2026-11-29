# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Tests unitaires de détection contextuelle (civilités et paires Prénom/Nom)."""

import os
import sys
import unittest

ROOT_DIR: str = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from text_anonymizer import AnonymizerConfig, TextAnonymizer


class TestContextualIdentityDetector(unittest.TestCase):
    """Vérifie le masquage automatique des identités sans règles explicites."""

    def test_titles_and_name_pairs_without_explicit_rules(self) -> None:
        """Valide M./Mme/Dr, Prénom Nom, NOM Prénom et le roundtrip coffre."""
        cfg = AnonymizerConfig(
            known_first_names={"paul", "claire", "lucas"},
            surname_collisions={"grand", "blanc"},
            excluded_words={"doctolib"},
            masked_locations={"paris"},
        )
        engine = TextAnonymizer(config=cfg)
        stats: dict[str, int] = {}

        raw: str = (
            "Consultation avec Dr Lefebvre et Mme Claire Martin. "
            "Courrier reçu de M. Bernard, Lucas Moreau et DUPONT Claire. "
            "Faux positifs : Paul Grand, Lucas Doctolib, Claire Paris, "
            "Paul BONJOUR et Dr MEDECIN."
        )
        masked: str = engine.anonymize(raw, stats=stats)

        self.assertIn("Dr L.", masked)
        self.assertIn("Mme Claire M.", masked)
        self.assertIn("M. B.", masked)
        self.assertIn("Lucas M.", masked)
        self.assertIn("Claire D.", masked)

        # Vérifie que les collisions et stopwords sont préservés
        self.assertIn("Paul Grand", masked)
        self.assertIn("Lucas Doctolib", masked)
        self.assertIn("Paul BONJOUR", masked)
        self.assertIn("Dr MEDECIN", masked)
        self.assertEqual(stats["noms_masques"], 5)

        # Vérifie la réversibilité intégrale
        restored: str = engine.deanonymize(masked)
        self.assertIn("Dr Lefebvre", restored)
        self.assertIn("Mme Claire Martin", restored)
        self.assertIn("Lucas Moreau", restored)
        self.assertIn("DUPONT Claire", restored)

    def test_uppercase_collision_surname_is_masked(self) -> None:
        """Valide qu'un nom en majuscules (Paul GRAND) est bien masqué."""
        cfg = AnonymizerConfig(
            known_first_names={"paul"},
            surname_collisions={"grand"},
        )
        engine = TextAnonymizer(config=cfg)
        self.assertEqual(engine.anonymize("Paul GRAND signe."), "Paul G. signe.")


if __name__ == "__main__":
    unittest.main()
