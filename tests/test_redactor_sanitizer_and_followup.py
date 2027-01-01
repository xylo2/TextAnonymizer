# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Tests unitaires pour PdfVisualRedactor, TechnicalLogSanitizer et AiFollowupPromptBuilder."""

import os
import tempfile
import unittest
import pymupdf
from text_anonymizer import (
    AiFollowupPromptBuilder,
    AnonymizerConfig,
    PdfVisualRedactor,
    TechnicalLogSanitizer,
)

class TestRedactorSanitizerAndFollowup(unittest.TestCase):
    """Vérifie le caviardage PDF, le masquage des logs et la relance IA."""

    def test_pdf_visual_redactor_purges_underlying_text(self) -> None:
        """Vérifie que PyMuPDF supprime définitivement le texte caviardé et gère les homonymes."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            contacts_f: str = os.path.join(tmp_dir, "contacts.txt")
            with open(contacts_f, "w", encoding="utf-8") as f_c:
                f_c.write("Camille Dupont = Camille D.\nMarc Lefevre = Marc L.\n")
            src_dir: str = os.path.join(tmp_dir, "sources")
            extra_dir: str = os.path.join(tmp_dir, "extra")
            os.makedirs(src_dir, exist_ok=True)
            os.makedirs(extra_dir, exist_ok=True)

            for target_p, lines in (
                (
                    os.path.join(src_dir, "piece.pdf"),
                    [
                        "Camille Dupont — test1@exemple.invalid — 06 00 00 00 01",
                        "NIR : 1 85 05 75 123 456 42 — IBAN : FR7630006000011234567890189",
                        "Mentions neutres à conserver intactes.",
                    ],
                ),
                (os.path.join(extra_dir, "piece.pdf"), ["Marc Lefevre — Ville-Alpha"]),
            ):
                doc = pymupdf.open()
                page = doc.new_page()
                for idx_l, ln in enumerate(lines):
                    page.insert_text((72, 72 + idx_l * 24), ln)
                doc.save(target_p)
                doc.close()

            cfg = AnonymizerConfig(
                contacts_file=contacts_f,
                masked_birth_dates=["14/07/1985"],
                extra_locations=["Ville-Alpha"],
            )
            out_dir: str = os.path.join(tmp_dir, "caviardes")
            redactor = PdfVisualRedactor(cfg, output_dir=out_dir)
            nb_pdf, nb_zones, _ = redactor.redact_directory(
                src_dir, extra_files=[os.path.join(extra_dir, "piece.pdf")]
            )
            self.assertEqual(nb_pdf, 2)
            self.assertGreaterEqual(nb_zones, 6)
            self.assertIn("caviarde_piece_2.pdf", os.listdir(out_dir))
            self.assertEqual(
                redactor.redact_directory(os.path.join(tmp_dir, "vide"))[:2], (0, 0)
            )
    def test_technical_log_sanitizer_and_ai_followup(self) -> None:
        """Vérifie l'assainissement des logs depuis fichier et la relance IA."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            rules_f: str = os.path.join(tmp_dir, "rules.txt")
            with open(rules_f, "w", encoding="utf-8") as f_r:
                f_r.write(
                    "# Commentaire\n"
                    "Utilisateur_A = Utilisateur A.\n"
                    "test1@exemple.invalid = Utilisateur A.\n"
                    "ext@exemple.invalid = Contact_Mail_001\n"
                )
            sanitizer = TechnicalLogSanitizer(
                rule_files=[rules_f, os.path.join(tmp_dir, "absent.txt")],
                inline_rules={"06 00 00 00 01": "Utilisateur A."},
            )
            self.assertEqual(sanitizer.sanitize_line(""), "")
            raw_log: str = (
                "[1/2] Utilisateur_A — test1@exemple.invalid — "
                "(ext@exemple.invalid / 06 00 00 00 01) — [Personne_B] — "
                "inconnu@exemple.invalid"
            )
            cleaned: str = sanitizer.sanitize_line(raw_log)
            self.assertNotIn("Utilisateur_A", cleaned)
            self.assertNotIn("Personne_B", cleaned)
            self.assertNotIn("06 00 00 00 01", cleaned)
            self.assertIn("Contact_Mail_001", cleaned)
            self.assertIn("[EMAIL_MASQUE]", cleaned)

            self.assertEqual(AiFollowupPromptBuilder.extract_ai_requests(""), [])
            self.assertEqual(
                AiFollowupPromptBuilder.list_recent_batch_files(
                    os.path.join(tmp_dir, "absent")
                ),
                [],
            )
            res_dir: str = os.path.join(tmp_dir, "results")
            os.makedirs(res_dir, exist_ok=True)
            batch_f: str = os.path.join(res_dir, "anonymized_part_002.txt")
            with open(batch_f, "w", encoding="utf-8") as f_b:
                f_b.write("lot")
            self.assertEqual(
                AiFollowupPromptBuilder.list_recent_batch_files(res_dir), [batch_f]
            )
            prompt: str = AiFollowupPromptBuilder.build_followup_prompt(
                "- Pouvez-vous fournir l'attestation manquante ?",
                new_batch_files=[batch_f],
                extra_notes="Document complémentaire ajouté.",
            )
            self.assertIn("attestation manquante", prompt)
            self.assertIn("anonymized_part_002.txt", prompt)
