# SecureFin — User Authentication & Authorization Module

**Author:** Khairunnajla Khairani (379661)
**Module:** Secured Software System Assignment 2 (Q3: Secure Coding Implementation)

A secure user authentication and authorization component for the SecureFin
customer portal. Implements the five processes from the Level-1 DFD:
registration (P1), login (P2), credential verification (P3), session
management with multi-factor authentication (P4), and role-based
authorization (P5). Built with Python + Flask + SQLite.

## 1. Requirements

- Python 3.11 (via Anaconda)
- Packages: Flask, Flask-Bcrypt, Flask-Limiter, pyotp, qrcode

Install with:

    pip install Flask Flask-Bcrypt Flask-Limiter pyotp qrcode

## 2. Security-relevant configuration

### Secret key (required)
The application signs session cookies with a secret key and refuses to start
unless the key is set as an environment variable (fail-safe default). No
secret is hard-coded in the source.

Generate a strong key:

    python -c "import secrets; print(secrets.token_hex(32))"

Set it permanently on Windows (then reopen the terminal):

    setx SECUREFIN_SECRET_KEY "your_generated_key_here"

Or for the current session only:

    set SECUREFIN_SECRET_KEY=your_generated_key_here

In production this should be handled by a dedicated secrets manager rather
than a user environment variable.

### TLS / HTTPS
The design requires HTTPS for all traffic. Session cookies are configured
HttpOnly and SameSite. SESSION_COOKIE_SECURE is set to False for the local
HTTP demo; in production it must be True so cookies are sent only over HTTPS.

### Sensitive files
The database (securefin.db) and audit log (audit.log) are excluded from
version control via .gitignore to prevent leakage of credential hashes and
activity logs.

## 3. Running the prototype

From the project folder, with the secret key set:

    python app.py

The database is created automatically on first run. Open the app at
http://127.0.0.1:5000

## 4. Usage

1. Register at /register. Scan the QR code shown with an authenticator app
   (e.g. Google Authenticator) to enrol MFA.
2. Log in at /login with username and password.
3. Enter the 6-digit MFA code from the authenticator app.
4. On success you reach the dashboard.

## 5. Creating an admin account (for RBAC testing)

New accounts default to the "user" role. To demonstrate role-based access
control on the /admin route, promote an account to admin using:

    python make_admin.py

Then log in with that account and visit /admin. Non-admin users who attempt
to reach /admin receive HTTP 403 (access denied), logged in the audit trail.

## 6. Security controls implemented

- Parameterized SQL queries (prevents SQL injection)
- bcrypt password hashing, cost factor 12
- 12-character minimum password policy (OWASP ASVS 4.0.3)
- Server-side input validation
- Multi-factor authentication (TOTP)
- Session cookie hardening (HttpOnly, SameSite, Secure-in-production)
- Rate limiting and per-account lockout (5 attempts / 15 minutes)
- Role-based access control enforced server-side
- Audit logging of all authentication events

## 7. AI-use declaration
Any use of generative AI tools in producing this component is declared in the
report appendix in accordance with Taylor's University policy.