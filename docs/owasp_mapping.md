| Server-side role check on every request, role re-read from DB each time | Confidentiality | Broken Access Control | app/auth.py |
| Admin has no evidence access (least privilege) | Confidentiality | Broken Access Control | app/auth.py |
| Password hashing (salted), only hashes stored | Confidentiality | Cryptographic Failures | app/seed.py |
| Account lockout after 5 failures | Availability | Authentication Failures | app/auth.py |
| Generic login error + constant-time dummy hash | Confidentiality | Authentication Failures | app/auth.py |
| Fresh session on login, JSON-only login (CSRF defence) | Confidentiality | Authentication Failures | app/auth.py |
| Per-route and global rate limiting | Availability | Insecure Design | app/security/throttle.py |
| Server-side input validation | Integrity | Insecure Design | app/auth.py |
| Security events logged (failures, lockouts, denials, throttling) | Integrity | Logging and Monitoring Failures | app/security/events.py |
| Security headers (nosniff, DENY, CSP, no-store) | Confidentiality | Insecure Design | app/__init__.py |