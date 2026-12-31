# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Tests unitaires complets de la librairie autonome TextAnonymizer."""

import os
import sys
import tempfile
import unittest

ROOT_DIR: str = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from text_anonymizer import (
    AnonymizerConfig,
    ContactRulesLoader,
    DeanonVaultManager,
    DocumentDeanonymizer,
    SensitiveTextMasker,
    TextAnonymizer,
)
from text_anonymizer.text_ops import (
    atomic_write_text,
    normalize_any_phone,
    normalize_fr_phone,
    normalize_identifier,
    normalize_word,
)
from tools.fix_docs_and_urls import cleanup_temp_files, fix_readme_urls

class TestTextAnonymizerStandalone(unittest.TestCase):
    """Vérifie l'API autonome TextAnonymizer et la réversibilité."""

    def test_roundtrip_and_vault_persistence(self) -> None:
        """Valide le masquage numéroté, la sauvegarde et le rechargement du coffre."""
        with tempfile.TemporaryDirectory(prefix="test_ta_lib_") as tmp_dir:
            vault_p: str = os.path.join(tmp_dir, "vault.json")
            cfg = AnonymizerConfig(
                numbered_placeholders=True,
                masked_birth_dates=["14/07/1985", "1990-03-05", "invalide"],
                extra_locations=["Ville-Alpha", "nice"],
                known_first_names={"camille", "marc"},
            )
            engine = TextAnonymizer(
                config=cfg,
                rules={"Camille Dupont": "Camille D.", "14/07/1985": "[DATE_MASQUEE]"},
                vault_path=vault_p,
            )
            stats: dict[str, int] = {}
            raw: str = (
                "Camille Dupont (14/07/1985 et 1990-03-05) habite Ville-Alpha, "
                "c'est nice à Nice, 12 rue de la Paix, NIR 1 85 07 75 111 222 33, "
                "https://exemple.fr et marc@exemple.fr / marc@exemple.fr au "
                "06 11 22 33 44 et 06.11.22.33.44."
            )
            masked: str = engine.anonymize(raw, stats=stats)
            self.assertIn("Camille D.", masked)
            self.assertIn("[DATE_01]", masked)
            self.assertIn("c'est nice à [LIEU_02]", masked)
            self.assertIn("[ADRESSE_01]", masked)
            self.assertIn("[NUM_SECU_01]", masked)
            self.assertIn("[URL_01]", masked)
            self.assertEqual(masked.count("EMAIL_001"), 2)
            self.assertEqual(masked.count("TEL_001"), 2)
            self.assertGreater(stats["coordonnees_masquees"], 0)
            self.assertEqual(engine.anonymize(""), "")

            engine.save_vault()
            reloaded = TextAnonymizer(vault_path=vault_p)
            restored: str = reloaded.deanonymize(masked)
            self.assertIn("Camille Dupont", restored)
            self.assertIn("Ville-Alpha", restored)
            self.assertIn("marc@exemple.fr", restored)
            self.assertIn("06 11 22 33 44", restored)

    def test_rules_files_and_manual_only_mode(self) -> None:
        """Valide le chargement fichier et le mode manual_only."""
        with tempfile.TemporaryDirectory(prefix="test_ta_rules_") as tmp_dir:
            rules_p: str = os.path.join(tmp_dir, "rules.txt")
            with open(rules_p, "w", encoding="utf-8") as f_r:
                f_r.write(
                    "# Commentaire\n"
                    "ligne_sans_egal\n"
                    "Jean-Luc=JL\n"
                    "jean.luc+pro@domaine.fr=Mail_JL\n"
                    "+33 6 99 88 77 66=Tel_JL\n"
                )
            cfg = AnonymizerConfig(
                first_names_file="",
                locations_file="",
                surname_collisions_file="",
                excluded_words_file="",
                manual_contacts_file=rules_p,
            )
            rules = ContactRulesLoader(cfg)
            self.assertTrue(rules.load_all())
            rules.register_inline_rule("", "Vide")

            masker_man = SensitiveTextMasker(cfg, rules, manual_only=True)
            out_man: str = masker_man.anonymize_text(
                "Jean-Luc joint autre@test.fr au 01 23 45 67 89"
            )
            self.assertEqual(out_man, "JL joint autre@test.fr au 01 23 45 67 89")

            masker_full = SensitiveTextMasker(cfg, rules, manual_only=False)
            out_full: str = masker_full.anonymize_text(
                "Jean-Luc : jean.luc@domaine.fr et 06 99 88 77 66"
            )
            self.assertIn("Mail_JL", out_full)
            self.assertIn("Tel_JL", out_full)
    def test_normalization_and_atomic_write_primitives(self) -> None:
        """Valide les primitives de normalisation et d'écriture atomique."""
        self.assertEqual(normalize_word(""), "")
        self.assertEqual(normalize_identifier(""), "")
        self.assertEqual(normalize_identifier("abc"), "abc")
        self.assertEqual(normalize_fr_phone("0033612345678"), "0612345678")
        self.assertEqual(normalize_fr_phone("123"), "")
        self.assertEqual(normalize_any_phone("00447911123456"), "+447911123456")
        self.assertEqual(normalize_any_phone("abc"), "")
        with tempfile.TemporaryDirectory(prefix="test_ta_prim_") as tmp_dir:
            out_file: str = os.path.join(tmp_dir, "atomic.txt")
            atomic_write_text(out_file, "contenu_atomique")
            with open(out_file, "r", encoding="utf-8") as f_a:
                self.assertEqual(f_a.read(), "contenu_atomique")

    def test_vault_deanonymizer_and_maintenance_tools(self) -> None:
        """Valide le coffre, la dé-anonymisation et les outils de dépôt."""
        vault = DeanonVaultManager()
        self.assertEqual(
            vault.get_or_create_numbered_token("LIEU", "   ", "Lieu"),
            "[LIEU_MASQUE]",
        )
        vault.record_mapping("TOK", "TOK", "Test")
        self.assertEqual(vault.get_all_ranked_entries(), {})

        restored_sent: str = DocumentDeanonymizer.apply_replacements_to_text(
            "EMAIL_001 et EMAIL_001_BIS",
            [
                {"token": "EMAIL_001", "proposed": "a@b.fr", "apply": True},
                {"token": "EMAIL_001_BIS", "proposed": "c@d.fr", "apply": True},
            ],
        )
        self.assertEqual(restored_sent, "a@b.fr et c@d.fr")

        with tempfile.TemporaryDirectory(prefix="test_ta_tools_") as tmp_dir:
            readme_fake: str = os.path.join(tmp_dir, "README.md")
            with open(readme_fake, "w", encoding="utf-8") as f_rm:
                f_rm.write("pip install git+https://" + "github.com\n")
            self.assertEqual(fix_readme_urls(tmp_dir), ["README.md"])
            self.assertEqual(fix_readme_urls(tmp_dir), [])
            tmp_ia: str = os.path.join(tmp_dir, "iaexport")
            with open(tmp_ia, "w", encoding="utf-8") as f_ia:
                f_ia.write("tmp")
            self.assertEqual(cleanup_temp_files(tmp_dir), ["iaexport"])

if __name__ == "__main__":
    unittest.main()
