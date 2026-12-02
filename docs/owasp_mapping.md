# OWASP Mapping (running table)

| Security measure | CIA goal | OWASP item | Where |
|---|---|---|---|
| Secrets in .env, app refuses to start without SECRET_KEY | Confidentiality | Cryptographic Failures | app/config.py |
| HttpOnly + SameSite session cookie, 15 min expiry | Confidentiality | Authentication Failures | app/config.py |
| Debug mode off when SECURE_MODE=1 | Confidentiality | Insecure Design | run.py |
| 10 MB request size limit | Availability | Insecure Design | app/config.py |
| Parameterised SQL only | Integrity | Insecure Design | app/db.py |


