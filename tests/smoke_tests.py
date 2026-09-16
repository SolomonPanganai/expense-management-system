#!/usr/bin/env python3
"""Smoke test: compile all Python files in the repository.

Usage: python tests/smoke_tests.py
Exits with non-zero status if any file fails to compile.
"""
import os
import sys
import py_compile
import traceback


def compile_file(path):
    try:
        py_compile.compile(path, doraise=True)
        return True, None
    except Exception:
        return False, traceback.format_exc()


def main():
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    failures = []
    skip_dirs = {'.git', '.venv', 'venv', 'env', 'node_modules', 'instance'}

    for dirpath, dirs, files in os.walk(repo_root):
        # prune skip dirs in-place for performance
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        for fname in files:
            if not fname.endswith('.py'):
                continue
            path = os.path.join(dirpath, fname)
            ok, err = compile_file(path)
            if ok:
                print(f"OK: {os.path.relpath(path, repo_root)}")
            else:
                print(f"FAILED: {os.path.relpath(path, repo_root)}")
                print(err)
                failures.append((path, err))

    if failures:
        print(f"\n{len(failures)} file(s) failed to compile.")
        sys.exit(1)

    print("\nAll Python files compiled successfully.")
    sys.exit(0)


if __name__ == '__main__':
    main()
