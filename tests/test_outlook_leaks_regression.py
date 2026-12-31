# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Tests de non-régression sur les fuites relevées dans les exports Outlook."""

import unittest
from text_anonymizer import AnonymizerConfig, TextAnonymizer


class TestOutlookLeaksRegression(unittest.TestCase):
    """Vérifie le masquage des noms, e-mails obfusqués, codes et lieux."""

    def setUp(self) -> None:
        """Initialise un moteur configuré comme en production."""
        cfg = AnonymizerConfig(numbered_placeholders=False)
        self.engine = TextAnonymizer(
            config=cfg,
            rules={"Camille Dupont": "Camille D."},
        )

    def test_uppercase_compound_names_and_apostrophes(self) -> None:
        """Masque NOM Prénom, noms composés en majuscules et apostrophes."""
        sample = (
            "Expéditeur : LEVALOIS Ronan et BEN DARWIN Fatima Zahrae.\n"
            "Copie : L'ORMEAU Camille, DUPONT, Claire et LE MERLE P.\n"
            "Homonymes prénoms : ALEXANDRE Quentin et VALENTIN T.\n"
            "Homonymes villes : Jean PARIS et CAEN Sophie en réunion à Caen."
        )
        masked = self.engine.anonymize(sample)
        for leaked in (
            "LEVALOIS",
            "DARWIN",
            "Zahrae",
            "L'ORMEAU",
            "DUPONT",
            "LE MERLE",
            "ALEXANDRE",
            "VALENTIN",
            "PARIS",
            "CAEN",
        ):
            self.assertNotIn(leaked, masked)
        self.assertIn("Ronan L.", masked)
        self.assertIn("Fatima Z. B. D.", masked)
        self.assertIn("Quentin A.", masked)
        self.assertIn("T. V.", masked)
        self.assertIn("Jean P.", masked)
        self.assertIn("Sophie C.", masked)
        self.assertIn("à [LIEU_MASQUE]", masked)

    def test_structured_org_headers_tables_and_json_identities(self) -> None:
        """Masque les en-têtes d'organisation, tableaux | NOM | Prénom et JSON."""
        sample = (
            "De : BEN SALEM F. (OrgAlpha) et @MOREL F. (OrgAlpha).\n"
            "Tableau : | Prestataire | TESSIER | Fabien |\n"
            'Payload : {"nom" : "VALLOIS", "prenom" : "ETIENNE STEPHAN"}'
        )
        masked = self.engine.anonymize(sample)
        for leaked in ("BEN SALEM", "MOREL", "TESSIER", "VALLOIS"):
            self.assertNotIn(leaked, masked)
        self.assertIn("F. B. S. (OrgAlpha)", masked)
        self.assertIn("@F. M. (OrgAlpha)", masked)
        self.assertIn("| T. | Fabien |", masked)
        self.assertIn('"nom" : "V."', masked)
    def test_obfuscated_emails_and_bare_user_headers(self) -> None:
        """Masque les e-mails avec espaces, [at], points médians et sans @."""
        sample = (
            "De : julie.mercier\n"
            "À : claire.moreau  @exemple.fr ; y ves.garcia - externe @exemple.fr\n"
            "Annonce : sophie·laurent[at]exemple·fr"
        )
        masked = self.engine.anonymize(sample)
        for leaked in (
            "mercier",
            "moreau",
            "garcia",
            "laurent",
            "exemple.fr",
            "exemple·fr",
        ):
            self.assertNotIn(leaked, masked)
        self.assertIn("Julie M.", masked)
        self.assertIn("EMAIL_001", masked)

    def test_short_internal_phones_and_abbreviated_addresses(self) -> None:
        """Masque les numéros courts internes, abréviations CRS/CHE et villes."""
        sample = (
            "Contact : Tél : 61 2281 (N° court : 75 8392, N°Court : 661956).\n"
            "Site : 590 CRS DU 3è MILLENAIRE, 14200 HEROUVILLE ST CLAIR.\n"
            "Autre : CHE DE CEINTURE, 13720 LA BOUILLADISSE."
        )
        masked = self.engine.anonymize(sample)
        for leaked in (
            "61 2281",
            "75 8392",
            "661956",
            "MILLENAIRE",
            "CEINTURE",
            "HEROUVILLE",
            "BOUILLADISSE",
        ):
            self.assertNotIn(leaked, masked)
        self.assertEqual(masked.count("[ADRESSE_MASQUEE]"), 4)

    def test_matricules_passwords_uuids_and_jwt_tokens(self) -> None:
        """Masque matricules agents, tickets, mots de passe, UUID et JWT."""
        sample = (
            "Agents : AC75008143, UR28700439, ticket AC750-I0217987.\n"
            "Accès : Mp :: SecretPass01+ | Trace Id-cde88d629a417cc99a6a1364\n"
            "Log : bad5bc8d-3deb-4f1c-8cb2-f178f2107304\n"
            "Token : eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.SflKxwRJSMe"
        )
        masked = self.engine.anonymize(sample)
        for leaked in (
            "AC75008143",
            "UR28700439",
            "AC750-I0217987",
            "SecretPass01+",
            "cde88d629a417cc99a6a1364",
            "bad5bc8d-3deb",
            "eyJhbGciOiJIUzI1NiJ9",
        ):
            self.assertNotIn(leaked, masked)
        self.assertIn("[CODE_ACCES_MASQUE]", masked)
        self.assertIn("[REF_ADMIN_MASQUEE]", masked)

    def test_thread_first_name_propagation_preserves_aliases_and_common_words(
        self,
    ) -> None:
        """Masque les prénoms isolés du fil tout en préservant Camille D. et rose."""
        sample = (
            "De : Ronan Levalois <ronan.levalois@exemple.fr>\n"
            "Bonjour Ronan,\n"
            "Camille D. a validé le dossier sur une feuille rose.\n"
            "Cordialement, Ronan."
        )
        masked = self.engine.anonymize(sample)
        self.assertIn("De : Ronan L. <EMAIL_001>", masked)
        self.assertIn("Bonjour R.", masked)
        self.assertIn("Cordialement, R.", masked)
        self.assertIn("Camille D.", masked)
        self.assertIn("feuille rose", masked)


if __name__ == "__main__":
    unittest.main()
