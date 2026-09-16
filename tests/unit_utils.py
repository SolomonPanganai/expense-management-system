#!/usr/bin/env python3
"""Simple unit checks for password utilities in app.py

Run with: python tests/unit_utils.py
"""
import os
import sys
from datetime import datetime

# Ensure repo root is on path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

try:
    from app import (
        generate_temporary_password,
        hash_password,
        is_bcrypt_hash,
        normalize_security_setting_value,
        validate_password,
        validate_security_settings_submission,
        verify_password,
        BCRYPT_ROUNDS,
    )
except Exception as exc:
    print(f"Failed to import utilities from app.py: {exc}")
    sys.exit(2)


def main():
    pwd = 'UnitTestP@ss1'
    h = hash_password(pwd)
    if not is_bcrypt_hash(h):
        print('FAIL: hash is not recognized as bcrypt')
        sys.exit(1)

    if not verify_password(h, pwd):
        print('FAIL: verify_password failed for correct password')
        sys.exit(1)

    if verify_password(h, pwd + 'x'):
        print('FAIL: verify_password returned True for wrong password')
        sys.exit(1)

    if normalize_security_setting_value('audit_logging_enabled', 'false') != 'false':
        print('FAIL: boolean normalization should persist false')
        sys.exit(1)
    if normalize_security_setting_value('audit_logging_enabled', 'yes') != 'true':
        print('FAIL: boolean normalization should map yes to true')
        sys.exit(1)
    if normalize_security_setting_value('session_timeout_minutes', '45') != '45':
        print('FAIL: numeric settings should pass through unchanged')
        sys.exit(1)

    previous = {
        'audit_logging_enabled': 'true',
        'session_timeout_minutes': '30',
    }
    proposed = {
        'audit_logging_enabled': 'false',
        'session_timeout_minutes': '30',
    }
    _, errors, _ = validate_security_settings_submission(proposed, previous, confirm_weakening=False)
    if not errors:
        print('FAIL: disabling audit logging should require confirmation')
        sys.exit(1)

    _, errors_ok, _ = validate_security_settings_submission(proposed, previous, confirm_weakening=True)
    if errors_ok:
        print(f'FAIL: expected no errors with confirmation: {errors_ok}')
        sys.exit(1)

    bad = {'session_timeout_minutes': '2'}
    _, errors_range, _ = validate_security_settings_submission(bad, previous, confirm_weakening=True)
    if not errors_range:
        print('FAIL: session timeout below minimum should be rejected')
        sys.exit(1)

    temp = generate_temporary_password()
    ok, msg = validate_password(temp)
    if not ok:
        print(f'FAIL: temporary password should be valid: {msg}')
        sys.exit(1)

    print('unit_utils: OK')


if __name__ == '__main__':
    main()
