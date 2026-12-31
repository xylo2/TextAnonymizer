# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Tests unitaires pour ContextualIdentityDetector, DocumentTextUtils et text_ops."""

import os
import re
import tempfile
import unittest
from text_anonymizer import AnonymizerConfig, ContextualIdentityDetector
from text_anonymizer.lexicons import AuditLexicons, MaskerLexicons
from text_anonymizer.text_ops import (
    atomic_write_text,
    normalize_any_phone,
    normalize_fr_phone,
    normalize_identifier,
    normalize_word,
)
from text_anonymizer.text_utils import DocumentTextUtils


class TestNerAndTextUtils(unittest.TestCase):
    """Vérifie la détection contextuelle NER, les lexiques et les utilitaires texte."""

    def test_contextual_identity_detector_titles_and_pairs(self) -> None:
        """Détecte civilités, Prénom Nom et NOM Prénom en ignorant les collisions."""
        recorded: list[tuple[str, str, str]] = []
        stats: dict[str, int] = {"noms_masques": 0}
        cfg = AnonymizerConfig()
        det = ContextualIdentityDetector(
            cfg,
            record_cb=lambda a, r, c: recorded.append((a, r, c)),
            stat_cb=lambda k, v: stats.__setitem__(k, stats.get(k, 0) + v),
        )
        sample: str = (
            "Mme Camille Dupont et Dr. Marc Lefevre ont reçu DURAND Sophie. "
            "Mais Paul grand et Camille parle ne sont pas masqués."
        )
        out: str = det.mask_text(sample)
        self.assertIn("Mme Camille D.", out)
        self.assertIn("Dr. Marc L.", out)
        self.assertIn("Sophie D.", out)
        self.assertIn("Paul grand", out)
        self.assertIn("Camille parle", out)
        self.assertGreaterEqual(stats["noms_masques"], 3)
        self.assertGreaterEqual(len(recorded), 3)

    def test_document_text_utils_and_text_ops(self) -> None:
        """Vérifie mojibake, découpage, Trie OCR, normalisation téléphones et écriture."""
        broken: str = "Attestation dÃ©livrÃ©e Ã  lâ€™intÃ©ressÃ©e."
        self.assertEqual(
            DocumentTextUtils.repair_mojibake(broken),
            "Attestation délivrée à l'intéressée.",
        )
        self.assertEqual(DocumentTextUtils.repair_mojibake("Texte sain"), "Texte sain")

        long_txt: str = "\n".join(f"Ligne numéro {i}" for i in range(40))
        chunks = DocumentTextUtils.split_text_chunks(long_txt, max_chars=120)
        self.assertGreater(len(chunks), 2)
        self.assertEqual("".join(chunks), long_txt)

        pat = re.compile(
            DocumentTextUtils.build_ocr_tolerant_trie_regex(["Camille", "Camilla", ""]),
            re.IGNORECASE,
        )
        self.assertIsNotNone(pat.search("Cam1lle"))
        self.assertIn("LE", MaskerLexicons.SAFE_UPPER_WORDS)
        self.assertIn("de", AuditLexicons.COMPOUND_PLACE_PARTICLES)

        self.assertEqual(normalize_word(""), "")
        self.assertEqual(
            normalize_identifier("Alice+tag@Exemple.Invalid"), "alice@exemple.invalid"
        )
        self.assertEqual(normalize_fr_phone("0033 6 00 00 00 01"), "0600000001")
        self.assertEqual(normalize_any_phone("0044 20 7946 0958"), "+442079460958")
        with tempfile.TemporaryDirectory() as tmp_dir:
            out_f: str = os.path.join(tmp_dir, "sub", "note.txt")
            atomic_write_text(out_f, "Contenu atomique")
            with open(out_f, "r", encoding="utf-8") as f_in:
                self.assertEqual(f_in.read(), "Contenu atomique")
