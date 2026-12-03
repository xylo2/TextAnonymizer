# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Exécution optimisée du pipeline de masquage par tranches de texte."""

import re
from typing import List
from text_anonymizer.entity_passes import (
    mask_dates_and_ids,
    mask_mrz_tokens,
    restore_css_attributes,
    stash_css_attributes,
    unglue_ocr_tokens,
)
from text_anonymizer.text_ops import (
    normalize_any_phone,
    normalize_identifier,
    normalize_word,
)
from text_anonymizer.text_utils import DocumentTextUtils

_HAS_DIGIT_RX = re.compile(r"\d")
_FACILITY_HINT_RX = re.compile(
    r"\b(?:CHU|CHR|EHPAD|IME|SESSAD|CAMSP|CMP|CATTP|PMI|CAF|CPAM|MDPH|"
    r"Gare|Clinique|H[ôo]pital)\b"
)


def _mask_locations_only(text: str, masker: object) -> str:
    """Masque les communes configurées en respectant la casse sensible."""
    if not masker.locations_regex:  # type: ignore[attr-defined]
        return text
    return masker.locations_regex.sub(  # type: ignore[attr-defined]
        lambda m: m.group(0)
        if normalize_word(m.group(0)) in masker.CASE_SENSITIVE_LOCATIONS  # type: ignore[attr-defined]
        and not m.group(0)[:1].isupper()
        else (
            masker._bump_stat("lieux_dates_masques"),  # type: ignore[attr-defined]
            masker._mask_entity_value(  # type: ignore[attr-defined]
                m.group(0), "[LIEU_MASQUE]", "LIEU", "Lieu"
            ),
        )[-1],
        text,
    )


def _mask_addresses_and_locations(
    text: str, masker: object, has_digits: bool
) -> str:
    """Masque les numéros de Sécurité sociale, adresses et communes."""
    res: str = text
    if has_digits and masker.config.mask_ssn:  # type: ignore[attr-defined]
        res = masker._sub_regex_tracked(  # type: ignore[attr-defined]
            DocumentTextUtils.REGEX_SSN, res, "[NUM_SECU_MASQUE]",
            "NUM_SECU", "Identifiant", "identifiants_masques",
        )
        res = masker._sub_regex_tracked(  # type: ignore[attr-defined]
            DocumentTextUtils.REGEX_SSN_OCR_GLUED, res, "[NUM_SECU_MASQUE]",
            "NUM_SECU", "Identifiant", "identifiants_masques",
        )
    if masker.config.mask_addresses:  # type: ignore[attr-defined]
        if has_digits:
            res = masker._sub_regex_tracked(  # type: ignore[attr-defined]
                DocumentTextUtils.REGEX_POSTAL_CITY, res, "[ADRESSE_MASQUEE]",
                "ADRESSE", "Adresse", "lieux_dates_masques",
            )
        res = masker._sub_regex_tracked(  # type: ignore[attr-defined]
            DocumentTextUtils.REGEX_STREET_ADDRESS, res, "[ADRESSE_MASQUEE]",
            "ADRESSE", "Adresse", "lieux_dates_masques",
        )
        if _FACILITY_HINT_RX.search(res):
            res = masker._sub_regex_tracked(  # type: ignore[attr-defined]
                DocumentTextUtils.REGEX_FACILITIES_AND_ZONES, res,
                "[ETABLISSEMENT_LIEU_MASQUE]", "ETABLISSEMENT",
                "Établissement", "lieux_dates_masques",
            )
    return _mask_locations_only(res, masker)
def _mask_emails_and_phones(
    text: str, masker: object, has_digits: bool
) -> str:
    """Masque les adresses e-mail et numéros de téléphone."""
    res: str = text
    if "@" in res:
        res = DocumentTextUtils.REGEX_EMAIL.sub(
            lambda m: (
                masker._bump_stat("coordonnees_masquees"),  # type: ignore[attr-defined]
                av := masker.rules.email_to_alias.get(  # type: ignore[attr-defined]
                    normalize_identifier(m.group(0))
                )
                or masker.get_or_create_token(m.group(0), "EMAIL"),  # type: ignore[attr-defined]
                masker._record_vault(av, m.group(0).strip(), "E-mail"),  # type: ignore[attr-defined]
                av,
            )[-1],
            res,
        )
    if has_digits:
        res = DocumentTextUtils.REGEX_PHONE.sub(
            lambda m: (
                masker._bump_stat("coordonnees_masquees"),  # type: ignore[attr-defined]
                nt := normalize_any_phone(m.group(0)),
                av := masker.rules.target_phones.get(nt)  # type: ignore[attr-defined]
                if (nt and nt in masker.rules.target_phones)  # type: ignore[attr-defined]
                else masker.get_or_create_token(m.group(0), "TEL"),  # type: ignore[attr-defined]
                masker._record_vault(av, m.group(0).strip(), "Téléphone"),  # type: ignore[attr-defined]
                av,
            )[-1],
            res,
        )
    return res


def _mask_contacts_and_urls(
    text: str, masker: object, has_digits: bool
) -> str:
    """Masque les URLs puis délègue le masquage des e-mails et téléphones."""
    res: str = text
    if masker.config.mask_urls and ("http" in res.lower() or "www." in res.lower()):  # type: ignore[attr-defined]
        res = masker._sub_regex_tracked(  # type: ignore[attr-defined]
            DocumentTextUtils.REGEX_URL, res, "[URL_MASQUEE]",
            "URL", "URL", "coordonnees_masquees",
        )
    return _mask_emails_and_phones(res, masker, has_digits)


def process_text_chunk(chunk: str, masker: object) -> str:
    """Exécute la chaîne complète de masquage sur une tranche de 16 Ko."""
    res: str = DocumentTextUtils.repair_mojibake(chunk)
    res = mask_mrz_tokens(res, masker)
    css_stash: List[str] = []
    res = stash_css_attributes(res, css_stash)
    res = unglue_ocr_tokens(res, masker._split_glued_first_upper)  # type: ignore[attr-defined]
    has_digits: bool = bool(_HAS_DIGIT_RX.search(res))
    res = mask_dates_and_ids(res, masker, has_digits)
    if masker.fast_replacer_regex:  # type: ignore[attr-defined]
        res = masker.fast_replacer_regex.sub(masker._replace_fast_target, res)  # type: ignore[attr-defined]
    if masker.upper_surnames_regex:  # type: ignore[attr-defined]
        res = masker.upper_surnames_regex.sub(
            lambda m: (
                masker._bump_stat("noms_masques"),  # type: ignore[attr-defined]
                a := masker.rules.auto_surnames.get(  # type: ignore[attr-defined]
                    normalize_word(m.group(0)), f"{m.group(0)[:1].upper()}."
                ),
                masker._record_vault(a, m.group(0), "Nom de famille"),  # type: ignore[attr-defined]
                a,
            )[-1],
            res,
        )
    res = _mask_addresses_and_locations(res, masker, has_digits)
    for k_tag in ("tfl", "fdu", "lf", "fl", "tl", "ini"):
        rx_obj = masker.identity_regexes.get(k_tag)  # type: ignore[attr-defined]
        if rx_obj:
            res = rx_obj.sub(
                lambda m, kt=k_tag: masker._replace_identity_match(m, kt), res  # type: ignore[attr-defined]
            )
    res = _mask_contacts_and_urls(res, masker, has_digits)
    return restore_css_attributes(res, css_stash)
