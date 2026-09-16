# Password reset flow

How **Forgot password?** works in ExpenseFlow, from the user’s perspective and in the application.

## User journey

```mermaid
sequenceDiagram
    participant U as User
    participant App as ExpenseFlow
    participant Mail as Email

    U->>App: Login → Forgot password?
    U->>App: Enter registered email
    App->>App: Validate email format
    alt Active account exists
        App->>App: Create signed token (30 min)
        App->>Mail: Send reset link
    else Unknown or inactive email
        App->>App: Log only (no email)
    end
    App->>U: "Check your inbox" (same message always)
    U->>Mail: Open Reset Password link
    U->>App: Set new password (strength rules)
    App->>App: Hash with bcrypt, invalidate other sessions
    App->>U: Redirect to login
```

## Security properties

| Control | Implementation |
|---------|----------------|
| No account enumeration | Same success screen whether or not the email exists |
| Time-limited link | `URLSafeTimedSerializer`, default **30 minutes** (`PASSWORD_RESET_TOKEN_MINUTES`) |
| One-time use | Token includes a fingerprint of the current password hash; after reset the link is invalid |
| Signed token | Tampering fails validation (`BadData`) |
| Inactive accounts | No email sent; user still sees the generic success message |
| Password policy | Minimum length from **System Settings** (`password_min_length`), plus upper, lower, digit |
| Session cleanup | All active `user_sessions` for that user are terminated on reset |
| Audit | `PASSWORD_RESET_REQUEST` and `PASSWORD_RESET` logged |

## Routes

| URL | Purpose |
|-----|---------|
| `GET/POST /forgot-password` | Request a reset link |
| `GET/POST /reset-password/<token>` | Set a new password from the email link |

## Configuration

| Variable | Default | Meaning |
|----------|---------|---------|
| `PASSWORD_RESET_TOKEN_MINUTES` | `30` | Link validity |
| `PASSWORD_RESET_SALT` | `expenseflow-password-reset` | Serializer salt (set in production) |
| `MAIL_*` / SMTP settings | — | Required for email delivery |

## UI screens

1. **Forgot password** — step indicator, email field, tips about expiry  
2. **Check your inbox** — shown after submit (`?sent=1`), no hint whether the email exists  
3. **Reset password** — masked email, live password checklist, show/hide toggles  

## Administrator reset

Administrators can reset a user’s password from **Manage Users**. That sends a **temporary password by email** and requires the user to set a new password on first sign-in. See [ACCOUNT_ACTIVATION.md](ACCOUNT_ACTIVATION.md).

## Account activation (new registrations)

When an admin **activates** a pending registration, a temporary password is emailed to the requester (not shown in the admin UI). First login forces a personal password change. Details: [ACCOUNT_ACTIVATION.md](ACCOUNT_ACTIVATION.md).

## Testing locally

1. Ensure SMTP/mail is configured (`INSTALLATION.md`).  
2. Sign in is not required; open `/forgot-password`.  
3. Use a known test account email from `docs/README.md`.  
4. Check the inbox for the branded **Reset Password** button.  
5. Complete the form; sign in with the new password.
