# Secured Wireless Communication Gateway using CAPTCHA

A Python-based captive portal and access-control gateway designed to mitigate automated brute-force, credential stuffing, and unauthorized bot connections on wireless local area networks (WLANs).

## Architecture Overview
1. **Unauthenticated Interception:** Intercepts new client connections prior to granting upstream network routing leases.
2. **Challenge-Response Verification:** Dynamically generates high-entropy visual CAPTCHA challenges tied to server-side cryptographic sessions.
3. **Brute-Force Rate Limiting:** Tracks per-IP failure velocity and enforces temporary lockouts against automated scripts.
4. **Lease Management:** Issues time-bounded access tokens (`SESSION_TTL_SECONDS`) upon successful human verification.

## Quick Start
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python3 gateway_auth.py

```
