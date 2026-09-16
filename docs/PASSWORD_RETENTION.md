# Password retention policy (AUTH-08)

**Control AUTH-08** — administrator-configurable password retention and rotation.

## Setting

| Key | Default | Location |
|-----|---------|----------|
| `password_retention_days` | `90` | **Admin → System Settings → Configuration** |

Valid range when saving: **30–1825** days (maximum-security recommendation: **≥ 90**).

## Behaviour

1. **Maximum password age** — After `password_retention_days` from `password_changed_at`, the user must set a new password on next sign-in (same screen as activation password change).
2. **Reuse prevention** — Previous password hashes are stored in `password_history`. Users cannot set a password that matches the current password or any hash still within the retention window.
3. **History cleanup** — The scheduled retention job deletes `password_history` rows older than `password_retention_days`.

## SRTM

This feature is the **40th** security control, categorised under **Authentication & Credential Security** (8 controls total in that category).

## Related settings

- `password_min_length` — minimum length for new passwords  
- `audit_log_retention_days` — audit log archive (separate from password retention)
