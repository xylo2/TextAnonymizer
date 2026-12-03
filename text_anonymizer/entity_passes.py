# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Passes de décollage OCR et masquage des dates et identifiants."""

import re
from typing import Callable, List, Tuple
from text_anonymizer.text_utils import DocumentTextUtils

_CHEVRON: str = chr(60)
_MRZ_RX = re.compile(
    rf"\b[A-Z0-9]{{10,}}{_CHEVRON}{{2,}}[A-Z0-9{_CHEVRON}]{{10,}}\b"
)
_CSS_RX = re.compile(
    r'\b(?:style|class|width|height|cellpadding|cellspacing|border)'
    r'\s*=\s*"[^"]*"',
    re.IGNORECASE,
)
_GLUE_TIME_RX = re.compile(r"\b([0-2]\d:[0-5]\d)([A-Za-zÀ-ÿ])")
_GLUE_TITLE_RX = re.compile(
    r"\b(SOCIETE|Societe|SOCIÉTÉ|Société|EAEA|IDFRA|DOCTEUR|Docteur|"
    r"MADAME|Madame|MONSIEUR|Monsieur|MME|Mme|MR|Mr|DR|Dr|MLLE|Mlle|"
    r"ENFANT|Enfant)_?([A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇ]"
    r"[A-Za-zÉÈÊËÀÂÄÎÏÔÖÙÛÜÇéèêëàâäîïôöùûüç\-]{2,})"
)
_GLUE_PERSON_RX = re.compile(
    r"\b(Dr\.?|Docteur|Pr\.?|Professeur|Mme\.?|Madame|M\.|Mr\.?|Monsieur|"
    r"Mlle\.?|Mademoiselle)[ \t]*"
    r"([A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇ][a-zéèêëàâäîïôöùûüç]{2,})"
    r"([A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇ]{3,25})\b"
)
_GLUE_FIRST_UPPER_RX = re.compile(
    r"\b([A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇ][a-zéèêëàâäîïôöùûüç]{1,20}"
    r"(?:-[A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇ]?[a-zéèêëàâäîïôöùûüç]{1,20})?)"
    r"([A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇ]{3,25})\b"
)
_GLUE_STREET_RX = re.compile(
    r"\b(Rue|Avenue|Boulevard|Allée|Allee|Impasse|Place|Chemin|Route)"
    r"(de|du|des|la|le|les)(de|du|des|la|le|les)"
    r"([A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇ][a-zéèêëàâäîïôöùûüç]{2,})\b"
)
_GLUE_PREP_RX = re.compile(
    r"\b([A-Za-zéèêëàâäîïôöùûüç]{2,20})(par|avec|pour|de|du|des|le|la|les)"
    r"([A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇ][a-zéèêëàâäîïôöùûüç]{2,20})\b"
)
_ID_SPECS: Tuple[Tuple[re.Pattern, str, str], ...] = (
    (DocumentTextUtils.REGEX_IBAN, "[IBAN_MASQUE]", "IBAN"),
    (DocumentTextUtils.REGEX_BIC, "[BIC_MASQUE]", "BIC"),
    (DocumentTextUtils.REGEX_FISCAL_ID, "[ID_FISCAL_MASQUE]", "ID_FISCAL"),
    (DocumentTextUtils.REGEX_FRANCE_TRAVAIL, "[ID_FT_MASQUE]", "ID_FT"),
    (DocumentTextUtils.REGEX_CAF_ALLOCATAIRE, "[ID_CAF_MASQUE]", "ID_CAF"),
    (DocumentTextUtils.REGEX_OFFICIAL_MEDICAL_ID, "[ID_CNI_PERMIS_MASQUE]", "ID_CNI_PERMIS"),
    (DocumentTextUtils.REGEX_ISOLATED_12_DIGITS, "[ID_CNI_PERMIS_MASQUE]", "ID_CNI_PERMIS"),
    (DocumentTextUtils.REGEX_BANK_TX_AND_CARDS, "[REF_BANCAIRE_TX_MASQUEE]", "REF_BANCAIRE_TX"),
    (DocumentTextUtils.REGEX_MEETING_IDS, "[ID_REUNION_MASQUE]", "ID_REUNION"),
    (DocumentTextUtils.REGEX_LICENSE_PLATE, "[PLAQUE_IMMAT_MASQUEE]", "PLAQUE_IMMAT"),
    (DocumentTextUtils.REGEX_ACCESS_CODES, "[CODE_ACCES_MASQUE]", "CODE_ACCES"),
    (DocumentTextUtils.REGEX_ADMIN_REFS, "[REF_ADMIN_MASQUEE]", "REF_ADMIN"),
)
_ID_KEYWORD_RX = re.compile(
    r"(?i)(?:bic|swift|fiscal|spi|p[ôo]le\s*emploi|france\s*travail|"
    r"allocataire|caf|cni|passeport|permis|titre|rpps|adeli|finess|"
    r"carte|cb|visa|mastercard|op[ée]ration|transaction|mandat|rum|"
    r"r[ée]union|meeting|visio|zoom|teams|secret|passcode|"
    r"digicode|pin|interphone|wifi|passe|mdp|"
    r"r[ée]f|dossier|sinistre|contrat|police|adh[ée]rent|immat|"
    r"siret|siren|commande|affaire)"
)
_FAST_ID_SPECS: Tuple[Tuple[re.Pattern, str, str], ...] = (
    (DocumentTextUtils.REGEX_IBAN, "[IBAN_MASQUE]", "IBAN"),
    (DocumentTextUtils.REGEX_ISOLATED_12_DIGITS, "[ID_CNI_PERMIS_MASQUE]", "ID_CNI_PERMIS"),
    (DocumentTextUtils.REGEX_LICENSE_PLATE, "[PLAQUE_IMMAT_MASQUEE]", "PLAQUE_IMMAT"),
)
_KEYWORD_ID_SPECS: Tuple[Tuple[re.Pattern, str, str], ...] = (
    (DocumentTextUtils.REGEX_BIC, "[BIC_MASQUE]", "BIC"),
    (DocumentTextUtils.REGEX_FISCAL_ID, "[ID_FISCAL_MASQUE]", "ID_FISCAL"),
    (DocumentTextUtils.REGEX_FRANCE_TRAVAIL, "[ID_FT_MASQUE]", "ID_FT"),
    (DocumentTextUtils.REGEX_CAF_ALLOCATAIRE, "[ID_CAF_MASQUE]", "ID_CAF"),
    (DocumentTextUtils.REGEX_OFFICIAL_MEDICAL_ID, "[ID_CNI_PERMIS_MASQUE]", "ID_CNI_PERMIS"),
    (DocumentTextUtils.REGEX_BANK_TX_AND_CARDS, "[REF_BANCAIRE_TX_MASQUEE]", "REF_BANCAIRE_TX"),
    (DocumentTextUtils.REGEX_MEETING_IDS, "[ID_REUNION_MASQUE]", "ID_REUNION"),
    (DocumentTextUtils.REGEX_ACCESS_CODES, "[CODE_ACCES_MASQUE]", "CODE_ACCES"),
    (DocumentTextUtils.REGEX_ADMIN_REFS, "[REF_ADMIN_MASQUEE]", "REF_ADMIN"),
)


def stash_css_attributes(text: str, css_stash: List[str]) -> str:
    """Met de côté les attributs HTML/CSS avant le décollage OCR."""
    if "=" not in text:
        return text
    return _CSS_RX.sub(
        lambda m: css_stash.append(m.group(0))
        or f"_CSS_ATTR_{len(css_stash) - 1}_",
        text,
    )


def restore_css_attributes(text: str, css_stash: List[str]) -> str:
    """Restitue les attributs HTML/CSS préservés."""
    res: str = text
    for idx, original_css in enumerate(css_stash):
        res = res.replace(f"_CSS_ATTR_{idx}_", original_css)
    return res


def unglue_ocr_tokens(
    text: str, split_first_upper_cb: Callable[[re.Match], str]
) -> str:
    """Sépare les jetons collés par l'OCR (horodatages, titres, noms, rues)."""
    res: str = _GLUE_TIME_RX.sub(r"\1 \2", text) if ":" in text else text
    res = _GLUE_TITLE_RX.sub(r"\1 \2", res)
    res = _GLUE_PERSON_RX.sub(r"\1 \2 \3", res)
    res = _GLUE_FIRST_UPPER_RX.sub(split_first_upper_cb, res)
    res = _GLUE_STREET_RX.sub(r"\1 \2 \3 \4", res)
    return _GLUE_PREP_RX.sub(r"\1 \2 \3", res)


def mask_mrz_tokens(text: str, masker: object) -> str:
    """Masque les bandes MRZ avant tout décollage OCR."""
    if masker.config.mask_financial_and_admin_ids and (_CHEVRON * 2) in text:  # type: ignore[attr-defined]
        return masker._sub_regex_tracked(  # type: ignore[attr-defined]
            _MRZ_RX, text, "[MRZ_IDENTITE_MASQUEE]",
            "MRZ_IDENTITE", "Identifiant", "identifiants_masques",
        )
    return text


def mask_dates_and_ids(text: str, masker: object, has_digits: bool) -> str:
    """Masque les dates sensibles et identifiants financiers/administratifs."""
    if not has_digits:
        return text
    res: str = text
    if masker.config.custom_birth_date_pattern:  # type: ignore[attr-defined]
        res = masker._sub_regex_tracked(  # type: ignore[attr-defined]
            masker.config.custom_birth_date_pattern, res, "[DATE_MASQUEE]",  # type: ignore[attr-defined]
            "DATE", "Date", "lieux_dates_masques",
        )
    res, n_gd = DocumentTextUtils.REGEX_GLUED_PERSON_BIRTH_DATE.subn(r"\1[DATE_MASQUEE]", res)
    res, n_bd = DocumentTextUtils.REGEX_BIRTH_DATE.subn(r"\1[JOUR_MOIS_MASQUES]/\2", res)
    res, n_id_d = DocumentTextUtils.REGEX_ID_DOC_DATES.subn(r"\1[DATE_TITRE_MASQUEE]", res)
    masker._bump_stat("lieux_dates_masques", n_gd + n_bd + n_id_d)  # type: ignore[attr-defined]
    if masker.config.mask_financial_and_admin_ids:  # type: ignore[attr-defined]
        for rx, tag, pfx in _FAST_ID_SPECS:
            res = masker._sub_regex_tracked(rx, res, tag, pfx, "Identifiant", "identifiants_masques")  # type: ignore[attr-defined]
        if _ID_KEYWORD_RX.search(res):
            for rx, tag, pfx in _KEYWORD_ID_SPECS:
                res = masker._sub_regex_tracked(rx, res, tag, pfx, "Identifiant", "identifiants_masques")  # type: ignore[attr-defined]
    return res
