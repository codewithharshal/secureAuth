# Security hardening checklist

## Implemented

- Passwords use `pwdlib`'s recommended password hashing configuration.
- Login checks a dummy password hash for unknown emails to reduce timing-based user enumeration.
- JWTs use an explicit HMAC algorithm allowlist and require `sub`, `sid`, `type`, `iss`, `aud`, `iat`, and `exp`.
- JWT issuer and audience are validated.
- Production rejects placeholder or short JWT secrets.
- Access is bound to an active, non-expired server-side session.
- Refresh tokens are stored as SHA-256 hashes and rotated on use.
- Refresh-token reuse revokes the complete session.
- Password reset revokes all active sessions after the password changes.
- Verification and reset links are not written to logs.
- Authentication responses are marked `Cache-Control: no-store`.
- API security headers are applied, including `nosniff`, `DENY`, and referrer protection.
- Database connection configuration comes from `DB_URL`; credentials are not hardcoded in code.

## Attack scenarios covered by tests

- Wrong password and plaintext password storage.
- Tampered JWT payload.
- Wrong JWT issuer or audience.
- Unapproved JWT algorithm configuration.
- Placeholder production secret configuration.
- Token hash storage behavior.

## Deployment requirements

- Set a randomly generated `JWT_SECRET` of at least 32 characters in production.
- Serve the API exclusively over HTTPS; HSTS is emitted for HTTPS requests.
- Add a distributed login rate limiter and authentication failure monitoring before production traffic.
- Replace the development email adapter with a provider implementation that sends links without logging them.
