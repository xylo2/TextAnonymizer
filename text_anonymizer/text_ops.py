# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Primitives de normalisation, téléphones, paires de contacts et écriture."""

import os
import re
import stat
import tempfile
import time
from typing import Dict, List, Tuple
import unicodedata


def normalize_word(word: str) -> str:
    """Normalise un mot en minuscules ASCII sans accents ni ponctuation."""
    if not word:
        return ""
    nfkd: str = unicodedata.normalize("NFKD", word.strip().lower())
    ascii_only: str = "".join(ch for ch in nfkd if not unicodedata.combining(ch))
    ascii_only = re.sub(r"^[^a-z0-9]+|[^a-z0-9]+$", "", ascii_only)
    return re.sub(r"\s+", " ", ascii_only).strip()


def normalize_identifier(identifier: str) -> str:
    """Normalise un e-mail (sans suffixe +alias) ou une chaîne."""
    if not identifier:
        return ""
    cleaned: str = identifier.strip().lower()
    if "@" in cleaned:
        local_part, domain = cleaned.split("@", 1)
        if "+" in local_part:
            local_part = local_part.split("+", 1)[0]
        return f"{local_part}@{domain.strip()}"
    return cleaned


def normalize_fr_phone(raw_val: str) -> str:
    """Normalise un numéro français au format canonique '0XXXXXXXXX'."""
    digits: str = re.sub(r"[\s.\-()]+", "", raw_val.strip())
    if digits.startswith("+33") and len(digits) == 12 and digits[3:].isdigit():
        return "0" + digits[3:]
    if digits.startswith("0033") and len(digits) == 13 and digits[4:].isdigit():
        return "0" + digits[4:]
    if digits.startswith("0") and len(digits) == 10 and digits.isdigit():
        return digits
    return ""


def normalize_any_phone(raw_phone: str) -> str:
    """Normalise un numéro français ou international (+CC...)."""
    compact: str = re.sub(
        r"[\s\u00a0\u202f.\-()/,]+", "", (raw_phone or "").lstrip("* ").strip()
    )
    fr: str = normalize_fr_phone(compact)
    if fr:
        return fr
    if compact.startswith("00") and len(compact) > 6 and compact[2:].isdigit():
        compact = "+" + compact[2:]
    if compact.startswith("+") and 8 <= len(compact) <= 16 and compact[1:].isdigit():
        return compact
    return ""


def atomic_write_text(
    target_path: str, content: str, encoding: str = "utf-8"
) -> None:
    """Écrit un fichier texte de façon atomique avec tolérance Windows."""
    parent_dir: str = os.path.dirname(os.path.abspath(target_path))
    os.makedirs(parent_dir, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(
        dir=parent_dir, prefix=".tmp_anon_", suffix=".txt"
    )
    try:
        with os.fdopen(fd, "w", encoding=encoding, newline="\n") as f_out:
            f_out.write(content)
        for attempt in range(5):
            try:
                os.replace(tmp_path, target_path)
                return
            except PermissionError:
                if os.path.exists(target_path):
                    try:
                        os.chmod(target_path, stat.S_IWRITE)
                    except OSError:
                        pass
                if attempt < 4:
                    time.sleep(0.05 * (attempt + 1))
        with open(target_path, "w", encoding=encoding, newline="\n") as f_dir:
            f_dir.write(content)
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
    except Exception:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise
