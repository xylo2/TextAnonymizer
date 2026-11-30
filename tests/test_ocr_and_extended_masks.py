# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Tests unitaires des prétraitements OCR, HTML/CSS et identifiants étendus."""

import os
import sys
import tempfile
import unittest

ROOT_DIR: str = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from text_anonymizer import AnonymizerConfig, TextAnonymizer


class TestOcrAndExtendedMasks(unittest.TestCase):
    """Vérifie le masquage OCR, HTML/CSS, MRZ, plaques, digicodes et noms composés."""

    def test_ocr_glued_titles_css_preservation_and_extended_ids(self) -> None:
        """Valide le décollage OCR, la préservation CSS et les identifiants étendus."""
        cfg = AnonymizerConfig(
            known_first_names={"camille", "jean", "evelyne", "charlotte", "nadia"},
            masked_locations={"caen", "saint-jean-de-luz"},
            masked_birth_dates=["02/05/2013", "10/10/1980"],
        )
        engine = TextAnonymizer(
            config=cfg,
            rules={
                "Jean Dupont": "Jean D.",
                "Alice Mercier": "Alice M.",
                "Jean De La Tour": "Jean D. L. T.",
            },
        )
        sample: str = (
            '<div style="margin:0.5rem; padding:0.75rem;">'
            "Le 29/01/2020 11:57camille@exemple.invalid écrit à Jean Dupont.\n"
            "Docteur Evelyne Marneau, Jean De La Tour, Dr Jean Philippe Bernard.\n"
            "MMEAlice Mercier, DrLAMOTTE, RuedelaCabottiere, CHU Caen, Saint-Jean-de-Luz.\n"
            "Enfant : 02/05/2013, ISO 2013-05-02, ICS 20130502 et ddn 14/09/2015.\n"
            "Mère née 10.10.1980, titre 123456789012 délivrée le 01/03/2020.\n"
            "Véhicule AB-123-CD, carte ************2922, commande n° P16048112.\n"
            "Visio 832 1462 0148, passcode GihJ2Q, digicode : A1234.\n"
            "Dossier n° 2025-07-29-04, IBAN FR76 3000 6000 0112 3456 7890 189.\n"
            "MRZ : IDFRADUPONT" + ("<" * 19) + "8010104F3110145\n"
            "SaisieparCharlotte Lemaitre et audition de B. Nadia.\n"
            "</div>"
        )
        masked: str = engine.anonymize(sample)
        self.assertIn('style="margin:0.5rem; padding:0.75rem;"', masked)
        self.assertIn("11:57 EMAIL_001", masked)
        self.assertIn("Docteur Evelyne M.", masked)
        self.assertIn("Jean D. L. T.", masked)
        self.assertIn("Dr Jean P. B.", masked)
        self.assertIn("MME Alice M.", masked)
        self.assertIn("Dr L.", masked)
        self.assertNotIn("RuedelaCabottiere", masked)
        self.assertIn("[ETABLISSEMENT_LIEU_MASQUE]", masked)
        self.assertIn("[LIEU_MASQUE]", masked)
        self.assertIn("[DATE_MASQUEE]", masked)
        self.assertIn("[JOUR_MOIS_MASQUES]/2015", masked)
        self.assertIn("[ID_CNI_PERMIS_MASQUE]", masked)
        self.assertIn("[DATE_TITRE_MASQUEE]", masked)
        self.assertIn("[PLAQUE_IMMAT_MASQUEE]", masked)
        self.assertIn("[REF_BANCAIRE_TX_MASQUEE]", masked)
        self.assertIn("[ID_REUNION_MASQUE]", masked)
        self.assertIn("[CODE_ACCES_MASQUE]", masked)
        self.assertIn("[REF_ADMIN_MASQUEE]", masked)
        self.assertIn("[IBAN_MASQUE]", masked)
        self.assertIn("[MRZ_IDENTITE_MASQUEE]", masked)
        self.assertIn("Charlotte L.", masked)
        self.assertIn("B. Nadia", masked)

    def test_auto_surnames_from_contacts_file_and_glued_compounds(self) -> None:
        """Valide la déduction automatique des noms de famille et composés collés."""
        with tempfile.TemporaryDirectory(prefix="test_ta_surnames_") as tmp_dir:
            contacts_p: str = os.path.join(tmp_dir, "contacts.txt")
            with open(contacts_p, "w", encoding="utf-8") as f_c:
                f_c.write(
                    "camille.valmont@exemple.invalid = Camille V.\n"
                    "marie.delacroix@exemple.invalid = Marie D.\n"
                )
            cfg = AnonymizerConfig(
                known_first_names={"camille", "marie", "claire"},
                contacts_file=contacts_p,
            )
            engine = TextAnonymizer(config=cfg)
            raw: str = (
                "Dossier VALMONT, CAMILLEVALMONT, SOCIETEDELACROIX "
                "et Claire MERCIER DUPONT."
            )
            masked: str = engine.anonymize(raw)
            self.assertNotIn("VALMONT", masked)
            self.assertNotIn("DELACROIX", masked)
            self.assertIn("Claire M. D.", masked)


if __name__ == "__main__":
    unittest.main()
