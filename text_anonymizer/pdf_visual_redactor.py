# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Caviardage visuel irréversible des pièces PDF via PyMuPDF."""

import os
import re
from typing import Iterable, List, Optional, Set, Tuple
from text_anonymizer.config import AnonymizerConfig
from text_anonymizer.rules_loader import ContactRulesLoader


class PdfVisualRedactor:
    """Applique un caviardage noir irréversible sur des fichiers PDF."""

    EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
    PHONE_RE = re.compile(
        r"(?<!\d)(?:(?:\+33|0033)\s*[1-9]|0\s*[1-9])(?:[\s.\-]*\d){8}(?!\d)"
    )
    IBAN_RE = re.compile(
        r"\b[A-Z]{2}\d{2}(?:[\s\-]?[A-Z0-9]{4}){2,7}(?:[\s\-]?[A-Z0-9]{1,3})?\b"
    )
    SSN_RE = re.compile(
        r"\b[12]\s*\d{2}\s*(?:0[1-9]|1[0-2]|[2-9]\d)\s*"
        r"(?:\d{2}|2[AB])\s*\d{3}\s*\d{3}(?:\s*\d{2})?\b"
    )

    def __init__(
        self,
        config: Optional[AnonymizerConfig] = None,
        output_dir: str = "",
        extra_terms: Optional[Iterable[str]] = None,
    ) -> None:
        """Initialise le module de caviardage avec la configuration fournie."""
        self.config: AnonymizerConfig = config or AnonymizerConfig()
        self.output_dir: str = os.path.abspath(output_dir or "pdf_caviardes")
        self.extra_terms: List[str] = [
            str(t).strip() for t in (extra_terms or ()) if str(t).strip()
        ]
        self.rules: ContactRulesLoader = ContactRulesLoader(self.config)

    def collect_sensitive_terms(self) -> List[str]:
        """Rassemble les identités, coordonnées et dates exactes à caviarder."""
        self.rules.load_all()
        terms: Set[str] = set(self.extra_terms)
        for src_file in (
            self.config.contacts_file,
            self.config.manual_contacts_file,
            self.config.discovered_contacts_file,
            self.config.discovered_chats_file,
        ):
            if not src_file or not os.path.isfile(src_file):
                continue
            with open(src_file, "r", encoding="utf-8", errors="ignore") as f_in:
                for raw_ln in f_in:
                    ln: str = raw_ln.strip()
                    if not ln or ln.startswith("#") or "=" not in ln:
                        continue
                    left_p, right_p = [x.strip() for x in ln.split("=", 1)]
                    if len(left_p) >= 3 and not left_p.startswith("["):
                        terms.add(left_p)
                    if (
                        len(right_p) >= 4
                        and not right_p.startswith("[")
                        and not right_p.endswith(".")
                    ):
                        terms.add(right_p)
        for bdate in self.config.masked_birth_dates:
            if len(bdate.strip()) >= 6:
                terms.add(bdate.strip())
        for loc in self.config.masked_locations:
            if len(loc.strip()) >= 4:
                terms.add(loc.strip())
        return sorted(terms, key=lambda s: (-len(s), s.lower()))

    def _collect_page_sensitive_strings(
        self, page_text: str, base_terms: List[str]
    ) -> List[str]:
        """Combine les termes connus et les motifs sensibles trouvés sur la page."""
        targets: Set[str] = set(base_terms)
        for m in self.EMAIL_RE.finditer(page_text):
            targets.add(m.group(0))
        for m in self.PHONE_RE.finditer(page_text):
            targets.add(m.group(0))
        if self.config.mask_financial_and_admin_ids:
            for m in self.IBAN_RE.finditer(page_text):
                targets.add(m.group(0))
        if self.config.mask_ssn:
            for m in self.SSN_RE.finditer(page_text):
                targets.add(m.group(0))
        return sorted(targets, key=lambda s: (-len(s), s.lower()))

    def redact_pdf_file(
        self, pdf_path: str, dest_path: str, base_terms: Optional[List[str]] = None
    ) -> int:
        """Caviarde irréversiblement les zones sensibles d'un PDF via PyMuPDF."""
        import pymupdf

        terms_pool: List[str] = (
            base_terms if base_terms is not None else self.collect_sensitive_terms()
        )
        doc = pymupdf.open(pdf_path)
        redactions_count: int = 0
        try:
            for page in doc:
                page_txt: str = page.get_text("text") or ""
                if not page_txt.strip():
                    continue
                terms = self._collect_page_sensitive_strings(page_txt, terms_pool)
                page_hits: int = 0
                for term in terms:
                    for rect in page.search_for(term):
                        page.add_redact_annot(rect, fill=(0, 0, 0))
                        page_hits += 1
                if page_hits > 0:
                    page.apply_redactions()
                    redactions_count += page_hits
            os.makedirs(os.path.dirname(os.path.abspath(dest_path)), exist_ok=True)
            doc.save(dest_path, garbage=4, deflate=True)
        finally:
            doc.close()
        return redactions_count

    @staticmethod
    def _collect_directory_pdfs(
        sources_dir: str,
        extra_files: Optional[Iterable[str]],
        ignored_dirs: Optional[Set[str]],
    ) -> List[str]:
        """Liste les PDF uniques présents dans sources_dir et extra_files."""
        skip: Set[str] = ignored_dirs or set()
        found: List[str] = []
        seen: Set[str] = set()
        if sources_dir and os.path.isdir(sources_dir):
            for root_p, dirs, files in os.walk(sources_dir):
                dirs[:] = [
                    d for d in sorted(dirs) if d not in skip and not d.startswith(".")
                ]
                for fn in sorted(files):
                    if not fn.startswith(".") and fn.lower().endswith(".pdf"):
                        fp: str = os.path.normpath(os.path.join(root_p, fn))
                        nk: str = os.path.normcase(fp)
                        if nk not in seen:
                            seen.add(nk)
                            found.append(fp)
        for raw_fp in extra_files or ():
            fp = os.path.normpath(raw_fp)
            nk = os.path.normcase(fp)
            if nk not in seen and fp.lower().endswith(".pdf"):
                seen.add(nk)
                found.append(fp)
        return sorted(found)

    def redact_directory(
        self,
        sources_dir: str,
        extra_files: Optional[Iterable[str]] = None,
        ignored_dirs: Optional[Set[str]] = None,
    ) -> Tuple[int, int, str]:
        """Caviarde tous les PDF d'un dossier et d'une liste optionnelle."""
        found: List[str] = self._collect_directory_pdfs(
            sources_dir, extra_files, ignored_dirs
        )
        if not found:
            return 0, 0, self.output_dir
        base_terms: List[str] = self.collect_sensitive_terms()
        os.makedirs(self.output_dir, exist_ok=True)
        total_zones: int = 0
        used_names: Set[str] = set()
        for idx, pdf_p in enumerate(found, start=1):
            base_fn: str = f"caviarde_{os.path.basename(pdf_p)}"
            if base_fn.lower() in used_names:
                stem, ext = os.path.splitext(base_fn)
                base_fn = f"{stem}_{idx}{ext}"
            used_names.add(base_fn.lower())
            total_zones += self.redact_pdf_file(
                pdf_p, os.path.join(self.output_dir, base_fn), base_terms
            )
        return len(found), total_zones, self.output_dir
