# Authentication security note
| Risk | Control | Test |
|---|---|---|
| Stolen database | PBKDF2-SHA256, 600,000 iterations, random salt; session tokens stored hashed | test_password_is_hashed_with_salt |
| Bad input | Server-side allow-list, length limits, 2 KB body limit, parameterised SQL | test_bad_input_rejected |
| Cross-site requests | SameSite=Strict, Origin and JSON content-type checks | test_cross_origin_rejected |
| Cookie theft | HttpOnly, Secure, CSP | test_cookie_flags |
| Old sessions | Server-side logout and 15 minute expiry | logout and expiry tests |
| Password guessing | 5 per user+IP and 20 per IP in 5 minutes | test_rate_limit_and_reset |
| Account discovery | Same login error for unknown user and wrong password | test_errors_are_generic |

## Limitations
- Local lab over http://localhost; a real deployment needs HTTPS.
- Rate limits are kept in memory and reset on restart.
- Registration fails for a taken username, so usernames can still be discovered there. Email verification would fix this.
- No MFA or password reset.
