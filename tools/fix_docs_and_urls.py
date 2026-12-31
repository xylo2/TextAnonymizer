# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Répare automatiquement les URLs tronquées dans la documentation."""

import os
import re
from typing import List

ROOT_DIR: str = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def fix_readme_urls(base_dir: str) -> List[str]:
    """Restaure l'URL complète du dépôt et du badge CI dans README.md."""
    readme_p: str = os.path.join(base_dir, "README.md")
    if not os.path.isfile(readme_p):
        return []
    gh_root: str = "https://" + "github.com"
    repo_base: str = gh_root + "/xylo2/TextAnonymizer"
    full_repo: str = repo_base + ".git"
    ci_url: str = repo_base + "/actions/workflows/ci.yml"
    with open(readme_p, "r", encoding="utf-8") as f_in:
        txt: str = f_in.read()
    new_txt: str = txt.replace(
        f"pip install git+{gh_root}\n", f"pip install git+{full_repo}\n"
    )
    new_txt = new_txt.replace(
        f"pip install git+{gh_root}\r\n", f"pip install git+{full_repo}\r\n"
    )
    badge_re = re.compile(
        r"\[!\[([^\]]+)\]\("
        + re.escape(gh_root)
        + r"\)\]\("
        + re.escape(gh_root)
        + r"\)"
    )
    new_txt = badge_re.sub(rf"[![\1]({ci_url}/badge.svg)]({ci_url})", new_txt)
    if new_txt != txt:
        with open(readme_p, "w", encoding="utf-8") as f_out:
            f_out.write(new_txt)
        return ["README.md"]
    return []


def cleanup_temp_files(base_dir: str) -> List[str]:
    """Supprime les fichiers temporaires d'export à la racine."""
    removed: List[str] = []
    for fn in ("iaexport", "verification_liens.txt"):
        fp: str = os.path.join(base_dir, fn)
        if os.path.isfile(fp):
            os.remove(fp)
            removed.append(fn)
    return removed


def main() -> int:
    """Point d'entrée CLI pour la réparation des URLs."""
    fixed: List[str] = fix_readme_urls(ROOT_DIR)
    cleaned: List[str] = cleanup_temp_files(ROOT_DIR)
    print(f"[OK] Fichiers réparés : {fixed} | Temporaires supprimés : {cleaned}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
