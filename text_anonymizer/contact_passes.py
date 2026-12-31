# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Passes de masquage des adresses, lieux, e-mails et téléphones."""

import re
from typing import Any
from text_anonymizer.text_ops import (
    normalize_any_phone,
    normalize_identifier,
    normalize_word,
)
from text_anonymizer.text_utils import DocumentTextUtils

_FACILITY_HINT_RX = re.compile(
    r"\b(?:CHU|CHR|EHPAD|IME|SESSAD|CAMSP|CMP|CATTP|PMI|CAF|CPAM|MDPH|"
    r"Gare|Clinique|H[ôo]pital)\b"
)
_BARE_EMAIL_USER_RX = re.compile(
    r"(?<![A-Za-z0-9._%+\-@])([a-z][a-z\-]{1,20})\.([a-z][a-z\-]{2,25})"
    r"(?:-externe)?(?![A-Za-z0-9._%+\-@])"
)


def _clean_obfuscated_email(raw_email: str) -> str:
    """Nettoie espaces, [at] et points médians d'une adresse e-mail."""
    cleaned: str = re.sub(r"\s+", "", raw_email.strip())
    cleaned = re.sub(r"\[at\]|\(at\)", "@", cleaned, flags=re.IGNORECASE)
    cleaned = cleaned.replace("[.]", ".").replace("·", ".")
    return normalize_identifier(cleaned)


def _mask_locations_only(text: str, masker: Any) -> str:
    """Masque les communes configurées en respectant la casse sensible."""
    if not masker.locations_regex:
        return text

    def _sub_loc(m: re.Match) -> str:
        """Remplace une commune détectée."""
        raw: str = m.group(0)
        if (
            normalize_word(raw) in masker.CASE_SENSITIVE_LOCATIONS
            and not raw[:1].isupper()
        ):
            return raw
        masker._bump_stat("lieux_dates_masques")
        return masker._mask_entity_value(raw, "[LIEU_MASQUE]", "LIEU", "Lieu")

    return masker.locations_regex.sub(_sub_loc, text)


def _mask_ssn_pass(text: str, masker: Any, has_digits: bool) -> str:
    """Masque les numéros de Sécurité sociale standard et collés OCR."""
    res: str = text
    if has_digits and masker.config.mask_ssn:
        for rx in (
            DocumentTextUtils.REGEX_SSN,
            DocumentTextUtils.REGEX_SSN_OCR_GLUED,
        ):
            res = masker._sub_regex_tracked(
                rx,
                res,
                "[NUM_SECU_MASQUE]",
                "NUM_SECU",
                "Identifiant",
                "identifiants_masques",
            )
    return res


def mask_addresses_and_locations(text: str, masker: Any, has_digits: bool) -> str:
    """Masque les numéros de Sécurité sociale, adresses et communes."""
    res: str = _mask_ssn_pass(text, masker, has_digits)
    if masker.config.mask_addresses:
        if has_digits:
            res = masker._sub_regex_tracked(
                DocumentTextUtils.REGEX_POSTAL_CITY,
                res,
                "[ADRESSE_MASQUEE]",
                "ADRESSE",
                "Adresse",
                "lieux_dates_masques",
            )
        res = masker._sub_regex_tracked(
            DocumentTextUtils.REGEX_STREET_ADDRESS,
            res,
            "[ADRESSE_MASQUEE]",
            "ADRESSE",
            "Adresse",
            "lieux_dates_masques",
        )
        if _FACILITY_HINT_RX.search(res):
            res = masker._sub_regex_tracked(
                DocumentTextUtils.REGEX_FACILITIES_AND_ZONES,
                res,
                "[ETABLISSEMENT_LIEU_MASQUE]",
                "ETABLISSEMENT",
                "Établissement",
                "lieux_dates_masques",
            )
    return _mask_locations_only(res, masker)


def _sub_single_email(m: re.Match, masker: Any) -> str:
    """Remplace une correspondance d'adresse e-mail."""
    masker._bump_stat("coordonnees_masquees")
    nm: str = _clean_obfuscated_email(m.group(0))
    av: str = masker.rules.email_to_alias.get(nm) or masker.get_or_create_token(
        nm or m.group(0), "EMAIL"
    )
    masker._record_vault(av, m.group(0).strip(), "E-mail")
    return av


def _sub_single_phone(m: re.Match, masker: Any) -> str:
    """Remplace une correspondance de numéro de téléphone."""
    masker._bump_stat("coordonnees_masquees")
    nt: str = normalize_any_phone(m.group(0))
    phones = masker.rules.target_phones
    av: str = (
        phones.get(nt)
        if (nt and nt in phones)
        else masker.get_or_create_token(m.group(0), "TEL")
    )
    masker._record_vault(av, m.group(0).strip(), "Téléphone")
    return av


def _sub_short_phone(m: re.Match, masker: Any) -> str:
    """Remplace un numéro court interne."""
    masker._bump_stat("coordonnees_masquees")
    tok: str = masker.get_or_create_token(m.group(0), "TEL")
    masker._record_vault(tok, m.group(0).strip(), "Téléphone interne")
    return tok


def _sub_bare_email_user(m: re.Match, masker: Any) -> str:
    """Masque un identifiant isolé 'prenom.nom' en 'Prénom N.'."""
    if not masker._is_known_first_name(m.group(1)):
        return m.group(0)
    masker._bump_stat("noms_masques")
    repl: str = f"{m.group(1).capitalize()} {m.group(2)[:1].upper()}."
    masker._record_vault(repl, m.group(0), "Identifiant e-mail")
    return repl


def mask_emails_and_phones(text: str, masker: Any, has_digits: bool) -> str:
    """Masque les adresses e-mail, identifiants prenom.nom et téléphones."""
    res: str = text
    low: str = res.lower()
    if "@" in res or "[at]" in low or "(at)" in low:
        res = DocumentTextUtils.REGEX_EMAIL.sub(
            lambda m: _sub_single_email(m, masker), res
        )
    if "." in res:
        res = _BARE_EMAIL_USER_RX.sub(lambda m: _sub_bare_email_user(m, masker), res)
    if has_digits:
        res = DocumentTextUtils.REGEX_PHONE.sub(
            lambda m: _sub_single_phone(m, masker), res
        )
        res = DocumentTextUtils.REGEX_SHORT_INTERNAL_PHONE.sub(
            lambda m: _sub_short_phone(m, masker), res
        )
    return res
