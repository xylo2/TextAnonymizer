# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Moteur autonome de masquage contextuel multi-passes."""

import re
import threading
from typing import Any, Dict, List, Optional, Pattern
from text_anonymizer.config import AnonymizerConfig
from text_anonymizer.lexicons import MaskerLexicons
from text_anonymizer.rules_loader import ContactRulesLoader
from text_anonymizer.text_ops import (
    normalize_any_phone,
    normalize_identifier,
    normalize_word,
)
from text_anonymizer.text_utils import DocumentTextUtils


class SensitiveTextMasker:
    """Remplace identités, coordonnées, dates, adresses et identifiants."""

    SAFE_UPPER_WORDS = MaskerLexicons.SAFE_UPPER_WORDS
    EXTRA_SAFE_UPPER = MaskerLexicons.EXTRA_SAFE_UPPER
    VERBS_AND_PRONOUNS_FOLLOWING_FIRSTNAME = (
        MaskerLexicons.VERBS_AND_PRONOUNS_FOLLOWING_FIRSTNAME
    )
    CASE_SENSITIVE_LOCATIONS = MaskerLexicons.CASE_SENSITIVE_LOCATIONS

    def __init__(
        self,
        config: AnonymizerConfig,
        rules: ContactRulesLoader,
        manual_only: bool = False,
        vault: Optional[Any] = None,
    ) -> None:
        """Initialise le moteur avec configuration, règles et coffre."""
        self.config: AnonymizerConfig = config
        self.rules: ContactRulesLoader = rules
        self.manual_only: bool = manual_only
        self.vault: Optional[Any] = vault
        self.dynamic_tokens: Dict[str, str] = {}
        self.email_counter: int = 1
        self.phone_counter: int = 1
        self._stats_local: threading.local = threading.local()
        self.regex_compiled: bool = False
        self.fast_replacer_regex: Optional[Pattern[str]] = None
        self.fast_replacer_map: Dict[str, str] = {}
        self.upper_surnames_regex: Optional[Pattern[str]] = None
        self.title_last_name_regex: Optional[Pattern[str]] = None
        self.title_first_last_regex: Optional[Pattern[str]] = None
        self.auto_first_double_upper_regex: Optional[Pattern[str]] = None
        self.auto_first_last_regex: Optional[Pattern[str]] = None
        self.auto_last_first_regex: Optional[Pattern[str]] = None
        self.initial_last_name_regex: Optional[Pattern[str]] = None
        self.locations_regex: Optional[Pattern[str]] = None
    def _bump_stat(self, key: str, count: int = 1) -> None:
        """Incrémente un compteur statistique thread-local."""
        stats = getattr(self._stats_local, "active", None)
        if stats is not None and count > 0:
            stats[key] = stats.get(key, 0) + count

    def _record_vault(
        self, token: str, original_val: str, category: str
    ) -> None:
        """Enregistre une correspondance dans le coffre de réversibilité."""
        if self.vault is not None and token and original_val:
            self.vault.record_mapping(token, original_val, category)

    def _mask_entity_value(
        self, original_val: str, static_tag: str, prefix: str, category: str
    ) -> str:
        """Retourne un jeton numéroté ou statique selon la configuration."""
        clean_orig: str = original_val.strip()
        if self.vault is not None and self.config.numbered_placeholders:
            return self.vault.get_or_create_numbered_token(
                prefix, clean_orig, category
            )
        self._record_vault(static_tag, clean_orig, category)
        return static_tag

    def _sub_regex_tracked(
        self,
        rx: Pattern[str],
        text: str,
        static_tag: str,
        prefix: str,
        category: str,
        stat_key: str,
    ) -> str:
        """Applique une regex, incrémente les stats et nourrit le coffre."""
        def _repl(m: re.Match) -> str:
            """Remplace une correspondance regex et incrémente le compteur."""
            self._bump_stat(stat_key)
            return self._mask_entity_value(
                m.group(0), static_tag, prefix, category
            )

        return rx.sub(_repl, text)

    def sync_dynamic_counters(self) -> None:
        """Synchronise les compteurs EMAIL_XXX et TEL_XXX."""
        for token in self.dynamic_tokens.values():
            parts: List[str] = token.split("_")
            tail: str = parts[-1] if parts else ""
            if token.startswith("EMAIL_") and tail.isdigit():
                self.email_counter = max(self.email_counter, int(tail) + 1)
            elif token.startswith("TEL_") and tail.isdigit():
                self.phone_counter = max(self.phone_counter, int(tail) + 1)
    def get_or_create_token(self, raw_val: str, prefix: str) -> str:
        """Génère ou réutilise un jeton déterministe EMAIL_XXX ou TEL_XXX."""
        norm: str = (
            normalize_any_phone(raw_val)
            if prefix == "TEL"
            else normalize_identifier(raw_val)
        ) or raw_val.strip().lower()
        key: str = f"{prefix}:{norm}"
        if key in self.dynamic_tokens:
            tok_existing: str = self.dynamic_tokens[key]
            self._record_vault(tok_existing, raw_val.strip(), "Coordonnée")
            return tok_existing
        if prefix == "EMAIL":
            token: str = f"EMAIL_{self.email_counter:03d}"
            self.email_counter += 1
        else:
            token = f"TEL_{self.phone_counter:03d}"
            self.phone_counter += 1
        self.dynamic_tokens[key] = token
        self._record_vault(token, raw_val.strip(), "Coordonnée")
        return token

    @staticmethod
    def _normalize_fast_key(raw_text: str) -> str:
        """Normalise une cible en aplatissant espaces, tirets et apostrophes."""
        return re.sub(r"[\s\-'\u2019_]+", " ", normalize_word(raw_text)).strip()

    @staticmethod
    def _format_surname_initials(last_name: str) -> str:
        """Formate les initiales d'un nom composé ou à apostrophe."""
        parts: List[str] = [p for p in re.split(r"[\s\-]+", last_name.strip()) if p]
        initials: List[str] = []
        ap_rx = r"^([A-Za-zÉÈÊËÀÂÄÎÏÔÖÙÛÜÇ])(['\u2019])([A-Za-zÉÈÊËÀÂÄÎÏÔÖÙÛÜÇ])"
        for part in parts:
            m_ap = re.match(ap_rx, part)
            if m_ap:
                g1, g2, g3 = m_ap.group(1), m_ap.group(2), m_ap.group(3)
                initials.append(f"{g1.upper()}{g2}{g3.upper()}.")
            else:
                initials.append(f"{part[:1].upper()}.")
        return " ".join(initials)

    def _is_known_first_name(self, token: str) -> bool:
        """Indique si le jeton est un prénom simple ou composé connu."""
        norm: str = normalize_word(token)
        if not norm:
            return False
        if self.rules.is_first_name(token):
            return True
        if "-" in norm:
            parts: List[str] = [p for p in norm.split("-") if p]
            if len(parts) >= 2 and self.rules.is_first_name(next(iter(parts))):
                return True
        sub_toks: List[str] = [p for p in re.split(r"[\s_]+", norm) if p]
        if len(sub_toks) == 2:
            f_sub, s_sub = sub_toks
            if self._is_known_first_name(f_sub) and s_sub not in (
                self.config.excluded_words | self.config.masked_locations
            ):
                return True
        return (
            not self.config.known_first_names
            and len(norm) >= 2
            and norm not in self.config.masked_locations
        )
    def compile_patterns(self) -> None:
        """Compile les automates regex OCR, civilités, paires et localités."""
        self.fast_replacer_map = {}
        raw_targets: List[str] = []
        for target, alias in self.rules.keyword_to_alias.items():
            clean_t: str = target.strip()
            norm_t: str = normalize_word(clean_t)
            if len(norm_t) <= 2 or norm_t.upper() in self.SAFE_UPPER_WORDS:
                continue
            self.fast_replacer_map[norm_t] = alias
            self.fast_replacer_map[self._normalize_fast_key(clean_t)] = alias
            raw_targets.append(clean_t)
        if raw_targets:
            sorted_t: List[str] = sorted(
                set(raw_targets), key=lambda s: (-len(s), s.lower())
            )
            pats: List[str] = [
                "".join(DocumentTextUtils.char_to_ocr_regex(ch) for ch in t)
                for t in sorted_t
            ]
            self.fast_replacer_regex = re.compile(
                rf"(?<![A-Za-zÀ-ÿ0-9])(?:{'|'.join(pats)})(?![A-Za-zÀ-ÿ0-9])",
                re.IGNORECASE,
            )
        if self.rules.auto_surnames:
            up_surs: List[str] = sorted(
                {s.upper() for s in self.rules.auto_surnames if len(s) >= 4},
                key=lambda s: (-len(s), s),
            )
            if up_surs:
                self.upper_surnames_regex = re.compile(
                    rf"(?<![A-Za-zÀ-ÿ0-9])(?:{'|'.join(re.escape(s) for s in up_surs)})(?![A-Za-zÀ-ÿ0-9])"
                )
        all_dates: List[str] = list(self.config.masked_birth_dates) + sorted(
            self.rules.extra_sensitive_dates
        )
        if all_dates:
            self.config.custom_birth_date_pattern = (
                AnonymizerConfig._compile_custom_dates_pattern(all_dates)
            )
        titles_p: str = r"(?:Dr\.?|Dra\.?|Docteur|Doctor|Doutor|Doutora|Pr\.?|Professeur|Professor|Professora|Me\.?|Ma[îi]tre|Mme\.?|Madame|Mrs\.?|Ms\.?|Miss|Mlle\.?|Mademoiselle|M\.|Mr\.?|Monsieur|Sr\.?|Sra\.?|Srta\.?|Senhor|Senhora|Famille|Family|Fam[íi]lia)"
        cap_w: str = r"[A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇÃÕÁÍÓÚ][A-Za-zÉÈÊËÀÂÄÎÏÔÖÙÛÜÇÃÕÁÍÓÚéèêëàâäîïôöùûüçãõáíóú'\-]+"
        up_w: str = r"[A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇÃÕÁÍÓÚ]{2,25}"
        part_p: str = r"(?:(?:[Dd]e|[Dd]u|[Dd]es|[Dd]o|[Dd]os|[Dd]as|[Ll]e|[Ll]a|[Ll]es|[Vv]an|[Vv]on|[Dd]a|[Dd]i)[ \t]+){1,2}"
        sur_p: str = rf"(?:{part_p})?{cap_w}"
        self.title_first_last_regex = re.compile(rf"\b({titles_p})[ \t]+({cap_w}(?:[ \t]+{cap_w})?)[ \t]+({sur_p})\b")
        self.title_last_name_regex = re.compile(rf"\b({titles_p})[ \t]+({sur_p})\b")
        self.auto_first_double_upper_regex = re.compile(rf"\b({cap_w})[ \t]+({up_w})[ \t]+({up_w})\b")
        self.auto_first_last_regex = re.compile(rf"(?<![A-Za-zÀ-ÿ])(?:({cap_w}[ \t]+{cap_w})[ \t]+({cap_w})|({cap_w})[ \t]+({cap_w})|({cap_w})_({cap_w}))(?![A-Za-zÀ-ÿ])")
        self.auto_last_first_regex = re.compile(rf"(?<![A-Za-zÀ-ÿ])({up_w}(?:[ \t]+(?:DE|DU|DES|LE|LA|LES|VAN|VON|DA|DI|[A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇ]{{2,25}}))*)[ \t_]+({cap_w})(?![A-Za-zÀ-ÿ])")
        self.initial_last_name_regex = re.compile(rf"\b([A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇ])\.[ \t]+({up_w}|{cap_w})\b")
        if self.config.masked_locations:
            loc_trie: str = DocumentTextUtils.build_ocr_tolerant_trie_regex(sorted(self.config.masked_locations))
            if loc_trie:
                self.locations_regex = re.compile(rf"(?<![A-Za-zÀ-ÿ0-9])(?:{loc_trie})(?![A-Za-zÀ-ÿ0-9])", re.IGNORECASE)
        self.regex_compiled = True
    def _is_blocked_surname(
        self, token: str, check_common: bool = False, allow_upper_collision: bool = False
    ) -> bool:
        """Indique si un nom candidat est protégé contre le masquage."""
        nl: str = normalize_word(token)
        is_up_coll: bool = (
            allow_upper_collision
            and token.isupper()
            and nl in self.config.surname_collisions
        )
        in_extra: bool = nl.upper() in self.EXTRA_SAFE_UPPER and not is_up_coll
        is_coll: bool = nl in self.config.surname_collisions and not is_up_coll
        return (
            nl.upper() in self.SAFE_UPPER_WORDS or in_extra
            or nl in self.config.excluded_words
            or is_coll or nl in self.config.masked_locations
            or self._is_known_first_name(token)
            or (check_common and nl in self.rules.COMMON_WORD_COLLISIONS)
        )

    def _replace_fast_target(self, match: re.Match) -> str:
        """Remplace une cible explicite par son alias."""
        raw: str = match.group(0)
        for key in (normalize_word(raw), self._normalize_fast_key(raw)):
            if key in self.fast_replacer_map:
                self._bump_stat("noms_masques")
                alias_v: str = self.fast_replacer_map[key]
                self._record_vault(alias_v, raw.strip(), "Identité / Règle")
                return alias_v
        return raw

    def _replace_identity_match(self, match: re.Match, kind: str) -> str:
        """Masque une identité détectée selon son motif (titre, paire, initiale)."""
        raw: str = match.group(0)
        if kind == "tfl":
            title, firsts, last = match.group(1), match.group(2), match.group(3)
            f_toks: List[str] = [t for t in re.split(r"[\s\-]+", firsts) if t]
            last_n: str = normalize_word(next(reversed(last.split())))
            if not f_toks or not self._is_known_first_name(next(iter(f_toks))) or last_n.upper() in (self.SAFE_UPPER_WORDS | self.EXTRA_SAFE_UPPER) or last_n in self.config.excluded_words:
                return raw
            l_init: str = self._format_surname_initials(last)
            repl: str = f"{title} {next(iter(f_toks))} {' '.join(f'{p[:1].upper()}.' for p in f_toks[1:])} {l_init}" if len(f_toks) >= 2 and " " in firsts else f"{title} {firsts} {l_init}"
        elif kind == "tl":
            title, last = match.group(1), match.group(2)
            if self._is_blocked_surname(next(reversed(last.split()))):
                return raw
            repl = f"{title} {self._format_surname_initials(last)}"
        elif kind == "fdu":
            first, l1, l2 = match.group(1), match.group(2), match.group(3)
            if not self._is_known_first_name(first) or self._is_blocked_surname(l1) or self._is_blocked_surname(l2):
                return raw
            repl = f"{first} {l1[:1].upper()}. {l2[:1].upper()}."
        elif kind == "lf":
            last_u, first = match.group(1), match.group(2)
            sep: str = "_" if "_" in raw else " "
            f_tok: str = next(iter(last_u.split()))
            if self._is_blocked_surname(f_tok) or not self._is_known_first_name(next(iter(re.split(r"[\s\-]+", first)), first)):
                return raw
            repl = f"{first}{sep}{f_tok[:1].upper()}."
        elif kind == "ini":
            ini, last = match.group(1), match.group(2)
            if self._is_blocked_surname(last, check_common=True):
                return raw
            repl = f"{ini}. {self._format_surname_initials(last)}"
        else:
            firsts = match.group(1) or match.group(3) or match.group(5) or ""
            last = match.group(2) or match.group(4) or match.group(6) or ""
            sep = "_" if "_" in raw else " "
            core_l: str = next(reversed(last.split()))
            if self._is_blocked_surname(core_l, allow_upper_collision=True) or normalize_word(core_l) in self.VERBS_AND_PRONOUNS_FOLLOWING_FIRSTNAME:
                return raw
            l_init = self._format_surname_initials(last)
            if " " in firsts and len(firsts.split(" ")) == 2:
                p1, p2 = firsts.split(" ")
                if self._is_known_first_name(p2) or (self._is_known_first_name(p1) and normalize_word(p2) not in self.rules.auto_surnames and not p2.isupper()):
                    repl = f"{p1} {p2} {l_init}"
                elif self._is_known_first_name(firsts):
                    repl = f"{firsts}{sep}{l_init}"
                else:
                    return raw
            elif self._is_known_first_name(firsts):
                repl = f"{firsts}{sep}{l_init}"
            else:
                return raw
        self._bump_stat("noms_masques")
        self._record_vault(repl, raw, "Identité détectée")
        return repl
    _MRZ_RX = re.compile(r"\b[A-Z0-9]{10,}\x3c{2,}[A-Z0-9\x3c]{10,}\b")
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
        r"([A-Za-zéèêëàâäîïôöùûüç]{2,})(par|avec|pour|de|du|des|le|la|les)"
        r"([A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇ][a-zéèêëàâäîïôöùûüç]{2,})"
    )

    def _split_glued_first_upper(self, match: re.Match) -> str:
        """Sépare un prénom collé à un NOM en majuscules si le prénom est connu."""
        first_part, upper_part = match.group(1), match.group(2)
        if self._is_known_first_name(first_part):
            return f"{first_part} {upper_part}"
        return match.group(0)
    def _run_chunk_pipeline(self, chunk: str) -> str:
        """Exécute la chaîne de masquage sur une tranche d'au plus 16 Ko."""
        res: str = DocumentTextUtils.repair_mojibake(chunk)
        if self.config.mask_financial_and_admin_ids:
            res = self._sub_regex_tracked(
                self._MRZ_RX, res, "[MRZ_IDENTITE_MASQUEE]",
                "MRZ_IDENTITE", "Identifiant", "identifiants_masques",
            )
        css_stash: List[str] = []
        if "=" in res:
            res = self._CSS_RX.sub(
                lambda m: css_stash.append(m.group(0))
                or f"_CSS_ATTR_{len(css_stash) - 1}_",
                res,
            )
        res = self._GLUE_TIME_RX.sub(r"\1 \2", res)
        res = self._GLUE_TITLE_RX.sub(r"\1 \2", res)
        res = self._GLUE_PERSON_RX.sub(r"\1 \2 \3", res)
        res = self._GLUE_FIRST_UPPER_RX.sub(self._split_glued_first_upper, res)
        res = self._GLUE_STREET_RX.sub(r"\1 \2 \3 \4", res)
        res = self._GLUE_PREP_RX.sub(r"\1 \2 \3", res)
        if self.config.custom_birth_date_pattern:
            res = self._sub_regex_tracked(
                self.config.custom_birth_date_pattern, res, "[DATE_MASQUEE]",
                "DATE", "Date", "lieux_dates_masques",
            )
        res, n_gd = DocumentTextUtils.REGEX_GLUED_PERSON_BIRTH_DATE.subn(
            r"\1[DATE_MASQUEE]", res
        )
        res, n_bd = DocumentTextUtils.REGEX_BIRTH_DATE.subn(
            r"\1[JOUR_MOIS_MASQUES]/\2", res
        )
        res, n_id_d = DocumentTextUtils.REGEX_ID_DOC_DATES.subn(
            r"\1[DATE_TITRE_MASQUEE]", res
        )
        self._bump_stat("lieux_dates_masques", n_gd + n_bd + n_id_d)
        if self.config.mask_financial_and_admin_ids:
            id_specs = (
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
            for rx, tag, pfx in id_specs:
                res = self._sub_regex_tracked(
                    rx, res, tag, pfx, "Identifiant", "identifiants_masques"
                )
        if self.fast_replacer_regex:
            res = self.fast_replacer_regex.sub(self._replace_fast_target, res)
        if self.upper_surnames_regex:
            res = self.upper_surnames_regex.sub(
                lambda m: (
                    self._bump_stat("noms_masques"),
                    self._record_vault(
                        a := self.rules.auto_surnames.get(
                            normalize_word(m.group(0)),
                            f"{m.group(0)[:1].upper()}.",
                        ),
                        m.group(0),
                        "Nom de famille",
                    ),
                    a,
                )[-1],
                res,
            )
        if self.config.mask_ssn:
            res = self._sub_regex_tracked(
                DocumentTextUtils.REGEX_SSN, res, "[NUM_SECU_MASQUE]",
                "NUM_SECU", "Identifiant", "identifiants_masques",
            )
            res = self._sub_regex_tracked(
                DocumentTextUtils.REGEX_SSN_OCR_GLUED, res, "[NUM_SECU_MASQUE]",
                "NUM_SECU", "Identifiant", "identifiants_masques",
            )
        if self.config.mask_addresses:
            res = self._sub_regex_tracked(
                DocumentTextUtils.REGEX_STREET_ADDRESS, res, "[ADRESSE_MASQUEE]",
                "ADRESSE", "Adresse", "lieux_dates_masques",
            )
            res = self._sub_regex_tracked(
                DocumentTextUtils.REGEX_POSTAL_CITY, res, "[ADRESSE_MASQUEE]",
                "ADRESSE", "Adresse", "lieux_dates_masques",
            )
            res = self._sub_regex_tracked(
                DocumentTextUtils.REGEX_FACILITIES_AND_ZONES, res,
                "[ETABLISSEMENT_LIEU_MASQUE]", "ETABLISSEMENT",
                "Établissement", "lieux_dates_masques",
            )
        if self.locations_regex:
            res = self.locations_regex.sub(
                lambda m: m.group(0)
                if normalize_word(m.group(0)) in self.CASE_SENSITIVE_LOCATIONS
                and not m.group(0)[:1].isupper()
                else (
                    self._bump_stat("lieux_dates_masques"),
                    self._mask_entity_value(
                        m.group(0), "[LIEU_MASQUE]", "LIEU", "Lieu"
                    ),
                )[-1],
                res,
            )
        identity_passes = (
            (self.title_first_last_regex, "tfl"),
            (self.auto_first_double_upper_regex, "fdu"),
            (self.auto_last_first_regex, "lf"),
            (self.auto_first_last_regex, "fl"),
            (self.title_last_name_regex, "tl"),
            (self.initial_last_name_regex, "ini"),
        )
        for rx_obj, k_tag in identity_passes:
            if rx_obj:
                res = rx_obj.sub(
                    lambda m, kt=k_tag: self._replace_identity_match(m, kt), res
                )
        if self.config.mask_urls:
            res = self._sub_regex_tracked(
                DocumentTextUtils.REGEX_URL, res, "[URL_MASQUEE]",
                "URL", "URL", "coordonnees_masquees",
            )
        if "@" in res:
            res = DocumentTextUtils.REGEX_EMAIL.sub(
                lambda m: (
                    self._bump_stat("coordonnees_masquees"),
                    av := self.rules.email_to_alias.get(
                        normalize_identifier(m.group(0))
                    )
                    or self.get_or_create_token(m.group(0), "EMAIL"),
                    self._record_vault(av, m.group(0).strip(), "E-mail"),
                    av,
                )[-1],
                res,
            )
        res = DocumentTextUtils.REGEX_PHONE.sub(
            lambda m: (
                self._bump_stat("coordonnees_masquees"),
                nt := normalize_any_phone(m.group(0)),
                av := self.rules.target_phones.get(nt)
                if (nt and nt in self.rules.target_phones)
                else self.get_or_create_token(m.group(0), "TEL"),
                self._record_vault(av, m.group(0).strip(), "Téléphone"),
                av,
            )[-1],
            res,
        )
        for idx, original_css in enumerate(css_stash):
            res = res.replace(f"_CSS_ATTR_{idx}_", original_css)
        return res

    def anonymize_text(
        self, text: str, stats_collector: Optional[Dict[str, int]] = None
    ) -> str:
        """Exécute le masquage contextuel par tranches de 16 Ko."""
        if not text:
            return text
        if not self.regex_compiled:
            self.compile_patterns()
        prev_stats = getattr(self._stats_local, "active", None)
        self._stats_local.active = stats_collector
        try:
            chunks: List[str] = DocumentTextUtils.split_text_chunks(
                text, max_chars=16384
            )
            if self.manual_only:
                out_m: List[str] = []
                for ch in chunks:
                    rep: str = DocumentTextUtils.repair_mojibake(ch)
                    out_m.append(
                        self.fast_replacer_regex.sub(
                            self._replace_fast_target, rep
                        )
                        if self.fast_replacer_regex
                        else rep
                    )
                return "".join(out_m)
            return "".join(self._run_chunk_pipeline(ch) for ch in chunks)
        finally:
            self._stats_local.active = prev_stats
