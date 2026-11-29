# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Restitution sécurisée par sentinelles des valeurs d'origine."""

import re
from typing import Any, Dict, List, Tuple


class DocumentDeanonymizer:
    """Applique les remplacements nominatifs sans collisions en cascade."""

    @staticmethod
    def apply_replacements_to_text(
        text: str, proposals: List[Dict[str, Any]]
    ) -> str:
        """Remplace chaque jeton actif via des sentinelles nulles."""
        active: List[Tuple[str, str]] = [
            (str(it["token"]), str(it["proposed"]).strip())
            for it in proposals
            if it.get("apply")
            and str(it.get("token") or "").strip()
            and str(it.get("proposed") or "").strip()
        ]
        active.sort(key=lambda pair: -len(pair[0]))
        result: str = text
        slot_values: List[str] = []
        for tok, real_val in active:
            slot_marker: str = f"\x00DEANON_SLOT_{len(slot_values)}\x00"
            if tok.startswith("[") and tok.endswith("]"):
                if tok in result:
                    slot_values.append(real_val)
                    result = result.replace(tok, slot_marker)
            else:
                pat = re.compile(
                    rf"(?<![A-Za-zÀ-ÿ0-9]){re.escape(tok)}(?![A-Za-zÀ-ÿ0-9])"
                )
                new_res, n_sub = pat.subn(
                    lambda _m, s=slot_marker: s, result
                )
                if n_sub > 0:
                    slot_values.append(real_val)
                    result = new_res
        for idx, real_val in enumerate(slot_values):
            result = result.replace(f"\x00DEANON_SLOT_{idx}\x00", real_val)
        return result
