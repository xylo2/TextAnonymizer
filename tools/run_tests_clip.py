# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Exécute les vérifications de règles, tests unitaires et couverture."""

import argparse
import io
import os
import sys
import unittest
import warnings
from typing import Any, List, Optional

ROOT_DIR: str = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)


def _auto_fix_urls() -> None:
    """Répare automatiquement les URLs dans README.md et nettoie les temporaires."""
    from tools.fix_docs_and_urls import cleanup_temp_files, fix_readme_urls

    fixed: List[str] = fix_readme_urls(ROOT_DIR)
    cleanup_temp_files(ROOT_DIR)
    if fixed:
        print(f"[AUTO-FIX URLs] Réparé : {', '.join(fixed)}", flush=True)


def _check_code_rules() -> int:
    """Vérifie la conformité SPDX et docstrings avant d'exécuter les tests."""
    from tools.check_code_rules import main as check_rules_main

    return check_rules_main()


def _start_coverage() -> Optional[Any]:
    """Démarre la mesure de couverture si coverage est installé."""
    try:
        import coverage  # type: ignore[import-not-found]
    except ImportError:
        return None
    cov = coverage.Coverage(
        source=[os.path.join(ROOT_DIR, "text_anonymizer")],
        omit=["*/__init__.py", "*/tests/*"],
    )
    cov.start()
    return cov
def main(argv: Optional[List[str]] = None) -> int:
    """Lance la vérification des règles, les tests unittest et la couverture."""
    warnings.simplefilter("default")
    _auto_fix_urls()
    if _check_code_rules() != 0:
        return 1

    parser = argparse.ArgumentParser()
    parser.add_argument("--report-file", default="")
    parser.add_argument("--coverage-file", default="")
    args, _ = parser.parse_known_args(argv)

    cov = _start_coverage()
    stream = io.StringIO()
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("default")
        suite = unittest.TestLoader().discover(os.path.join(ROOT_DIR, "tests"))
        res = unittest.TextTestRunner(stream=stream, verbosity=2).run(suite)

    out_txt: str = stream.getvalue()
    print(out_txt, flush=True)
    if cov is not None:
        cov.stop()
        cov.save()
        cov_buf = io.StringIO()
        pct: float = cov.report(file=cov_buf, skip_empty=True)
        print(cov_buf.getvalue(), flush=True)
        if args.coverage_file:
            with open(args.coverage_file, "w", encoding="utf-8") as f_c:
                f_c.write(f"COUVERTURE GLOBALE : {pct:.1f}%\n")

    if args.report_file:
        with open(args.report_file, "w", encoding="utf-8") as f_r:
            f_r.write(out_txt)

    if caught:
        for w in caught:
            print(f"WARNING: {w.filename}:{w.lineno}: {w.message}", flush=True)
        return 1
    return 0 if res.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
