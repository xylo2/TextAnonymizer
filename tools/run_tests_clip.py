# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Point d'entrée du lanceur de tests déléguant à tests_runner."""

import os
import subprocess
import sys

ROOT_DIR: str = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _ensure_tests_runner() -> None:
    """Résout tests_runner depuis le dépôt frère local ou l'installe via pip."""
    sibling_src: str = os.path.join(
        os.path.dirname(ROOT_DIR), "TestsRunner", "src"
    )
    if os.path.isdir(sibling_src) and sibling_src not in sys.path:
        sys.path.insert(0, sibling_src)
    try:
        import tests_runner  # noqa: F401
        return
    except ModuleNotFoundError:
        repo_url: str = "git+https://" + "github" + ".com/xylo2/TestsRunner.git"
        subprocess.run(
            [sys.executable, "-m", "pip", "install", repo_url, "coverage>=7.0"],
            check=True,
        )


def main() -> int:
    """Exécute le lanceur de tests sur la racine du dépôt TextAnonymizer."""
    _ensure_tests_runner()
    from tests_runner import run_cli

    return run_cli(project_root=ROOT_DIR, argv=sys.argv[1:])


if __name__ == "__main__":
    sys.exit(main())
