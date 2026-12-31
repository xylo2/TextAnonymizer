# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Tests d'intégration pour TextAnonymizer, ResidualNameScanner et ContactRulesLoader."""

import os
import tempfile
import unittest
from text_anonymizer import (
    AnonymizerConfig,
    ContactRulesLoader,
    ResidualNameScanner,
    SensitiveTextMasker,
    TextAnonymizer,
)


class TestEngineAndResidualScanner(unittest.TestCase):
    """Vérifie le masquage complet, la réversibilité et l'audit des noms résiduels."""

    def test_full_anonymize_deanonymize_and_vault_persistence(self) -> None:
        """Masque identités, coordonnées, NIR, IBAN, dates, adresses puis restitue via coffre."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            contacts_f: str = os.path.join(tmp_dir, "contacts.txt")
            with open(contacts_f, "w", encoding="utf-8") as f_c:
                f_c.write(
                    "Camille Dupont = Camille D.\n"
                    "camille.dupont@exemple.invalid = Camille D.\n"
                    "06 00 00 00 01 = Camille D.\n"
                    "14/07/1985 = [DATE_MASQUEE]\n"
                )
            vault_f: str = os.path.join(tmp_dir, "vault.json")
            cfg = AnonymizerConfig(
                contacts_file=contacts_f, extra_locations=["Ville-Alpha"]
            )
            engine = TextAnonymizer(
                config=cfg,
                rules={"Marc Lefevre": "Marc L."},
                vault_path=vault_f,
                numbered_placeholders=True,
            )
            stats: dict[str, int] = {}
            sample_url: str = "https://" + "portail." + "exemple.invalid"
            raw_text: str = (
                "Camille Dupont (camille.dupont@exemple.invalid, 06 00 00 00 01) et Marc Lefevre "
                "habitent au 12 rue de la Paix, 75001 Paris (Ville-Alpha). "
                "Née le 14/07/1985, NIR 1 85 07 75 123 456 42, IBAN FR7630006000011234567890189, "
                f"site {sample_url}."
            )
            masked: str = engine.anonymize(raw_text, stats=stats)
            self.assertIn("Camille D.", masked)
            self.assertIn("Marc L.", masked)
            self.assertNotIn("Camille Dupont", masked)
            self.assertNotIn("75001 Paris", masked)
            self.assertNotIn(sample_url, masked)
            self.assertGreater(stats.get("noms_masques", 0), 0)

            engine.save_vault()
            reloaded = TextAnonymizer(
                config=cfg, vault_path=vault_f, numbered_placeholders=True
            )
            restored: str = reloaded.deanonymize(masked)
            self.assertIn("12 rue de la Paix", restored)
            self.assertIn("75001 Paris", restored)

    def test_residual_name_scanner_and_fuzzy_suggestions(self) -> None:
        """Détecte les noms résiduels et suggère des alias par proximité phonétique."""
        cfg = AnonymizerConfig()
        rules = ContactRulesLoader(cfg)
        rules.register_inline_rule(
            "Camille Dupont", "Camille D.", is_manual=False, extract_auto=True
        )
        rules.register_inline_rule(
            "Jean-Luc Moreau", "Jean-Luc M.", is_manual=True, extract_auto=True
        )
        rules.register_inline_rule(
            "alice.bernard@exemple.invalid",
            "Alice B.",
            is_manual=False,
            extract_auto=True,
        )
        self.assertTrue(rules.is_first_name("Jean-Luc"))
        self.assertFalse(rules.is_first_name(""))

        scanner = ResidualNameScanner(cfg, rules)
        sample_out: str = (
            "Camille D. a écrit à Sophie Dupond et au Dr. Mercier. "
            "Le dossier de Saint-Denis et TEL_01 reste ouvert."
        )
        candidates = scanner.extract_candidates_from_text(sample_out)
        self.assertIn("Sophie Dupond", candidates)
        self.assertIn("Mercier", candidates)
        self.assertTrue(scanner.is_entry_still_valid("Sophie Dupond"))
        self.assertTrue(scanner.is_entry_still_valid("Mercier"))
        self.assertFalse(scanner.is_entry_still_valid("Saint-Denis"))

        self.assertEqual(
            scanner.suggest_alias_from_fuzzy_last_name("Sophie Dupond"),
            ("Sophie D.", "Dupont"),
        )
        self.assertEqual(
            scanner.suggest_alias_from_fuzzy_last_name("Dupond"), ("D.", "Dupont")
        )

    def test_ocr_ungluing_identity_variants_and_admin_ids(self) -> None:
        """Couvre MRZ, CSS, collages OCR, variantes d'identités et identifiants admin."""
        cfg = AnonymizerConfig()
        engine = TextAnonymizer(config=cfg, rules={"Camille Dupont": "Camille D."})
        chev: str = chr(60) * 3
        sample: str = (
            f'<div style="color:red">IDFRADUPONT123{chev}CAMILLE987654</div>\n'
            "08:30CamilleDUPONT et Mme Marie Claire Laurent ou LEFEVRE Sophie et C. Mercier.\n"
            "M. O'Connor et DUPONT au CHU de Caen, commune Ifs (mais ifs reste intact).\n"
            "BIC BNPAFRPPXXX, numéro fiscal 1234567890123, n° CAF 1234567, "
            "plaque AB-123-CD, digicode A1234, dossier RG-2025-001, inconnu@exemple.invalid, 06 11 22 33 44."
        )
        out: str = engine.anonymize(sample)
        self.assertIn('style="color:red"', out)
        self.assertIn("[MRZ_IDENTITE_MASQUEE]", out)
        self.assertIn("Mme Marie C. L.", out)
        self.assertIn("Sophie L.", out)
        self.assertIn("C. M.", out)
        self.assertIn("M. O'C.", out)
        self.assertIn("[ETABLISSEMENT_LIEU_MASQUE]", out)
        self.assertIn("ifs reste intact", out)
        self.assertIn("[PLAQUE_IMMAT_MASQUEE]", out)
        self.assertIn("[CODE_ACCES_MASQUE]", out)

        man_masker = SensitiveTextMasker(cfg, engine.rules, manual_only=True)
        self.assertEqual(
            man_masker.anonymize_text("Camille Dupont et Sophie Mercier"),
            "Camille D. et Sophie Mercier",
        )
