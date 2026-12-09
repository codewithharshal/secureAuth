# SecureAuth

SecureAuth is a FastAPI authentication backend for applications that need secure user accounts and session management.

## What it includes

- User registration and email verification
- Secure password hashing and password reset
- Login with short-lived JWT access tokens
- Refresh-token rotation and reuse detection
- Session and device management
- Single-session logout and revoke-all sessions
- Protected user APIs
- Security checks for token tampering, weak secrets, and password attacks

## Main endpoints

All endpoints use the `/api/v1/auth` prefix.

- `POST /register` — create an account
- `GET /verify-email` — verify an email address
- `POST /login` — receive access and refresh tokens
- `POST /refresh` — rotate a refresh token
- `POST /logout` — log out one device
- `GET /me` — access the authenticated user profile
- `GET /sessions` — list active sessions/devices
- `DELETE /sessions/{session_id}` — revoke one session
- `POST /sessions/revoke-others` — revoke other devices
- `POST /sessions/revoke-all` — revoke all devices

## Technology

- Python 3.14+
- FastAPI
- SQLAlchemy async
- MySQL with `aiomysql`
- Alembic migrations
- PyJWT
- Argon2 password hashing through `pwdlib`

## Local setup

1. Create and activate a virtual environment.
2. Install dependencies from `pyproject.toml`.
3. Configure `.env.dev` with a database URL and JWT secret.
4. Apply database migrations:

```bash
alembic upgrade head
```

5. Seed the default roles:

```bash
python scripts/default_roles.py
```

6. Start the API:

```bash
uvicorn main:app --reload
```

API documentation is available at `http://localhost:8000/docs`.

## Security notes

Use a strong secret and HTTPS in production. Do not commit `.env.dev`, tokens, passwords, or email API keys. See [SECURITY_CHECKLIST.md](SECURITY_CHECKLIST.md) for the security checklist and tests.
