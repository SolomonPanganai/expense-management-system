# Account activation and first-login passwords

How new users get access after **self-registration** or **administrator activation**.

## Self-registration (`/register`)

1. User registers with name, email, and a password they choose.
2. Account is created **inactive** (`is_active = false`).
3. Administrator receives an email (`notify_admin_new_registration`).
4. User sees: *registration submitted; wait for activation*.

## Administrator activates the account

When an admin clicks **Activate** on **Manage Users**:

1. Account is set to **active**.
2. A **new temporary password** is generated (replacing any password from registration).
3. An email is sent to the **requester’s email address** with:
   - Account email
   - Temporary password
   - Instruction to sign in and **set a new personal password**
4. `must_change_password` is set to **1** in the database.

The temporary password is **not** shown on the admin screen (only emailed).

## First sign-in (requester)

1. User opens **Sign In** and enters email + **temporary password** from the email.
2. If MFA applies to their role, they complete MFA first.
3. They are redirected to **Set your personal password** (`/account/required-password-change`).
4. They cannot use the dashboard until they save a new password.
5. After that, `must_change_password` is cleared and normal access applies.

## Administrator “Reset Password”

Same pattern: new temporary password is **emailed** to the user, `must_change_password = 1`, mandatory change on next login.

## Administrator “Create user” (active immediately)

If **Activate immediately** is checked when creating a user:

- The password entered in the form is emailed to the user as the initial credential.
- `must_change_password = 1` — they must change it on first login.

## Forgot password (self-service)

Separate flow: user requests a link at `/forgot-password`. See [PASSWORD_RESET.md](PASSWORD_RESET.md).  
Does not use the temporary-password activation email.

## Security summary

| Step | Behaviour |
|------|-----------|
| Activation email | Sent only to the user’s registered email |
| Admin UI | Does not display temporary passwords (email only) |
| First login | Forced password change before dashboard |
| Used temp password | Invalid after personal password is set |
| Deactivation | Standard inactive email; no password sent |
