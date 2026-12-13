# HealthSec Check

**Open security audits for small clinics.**

People who cannot afford good healthcare facilities usually receive whatever service is available. Wealthy patients use large hospitals with IT and security teams. Poor patients depend on small clinics and community health centers — facilities that must now use electronic medical records, but have no security staff and cannot pay for a professional security audit.

HealthSec Check is a free, open-source security and privacy assessment tool for small clinics. It checks 14 controls and produces a simple 0–100 risk score with prioritized repair guidance in plain language, so clinic staff can understand what to fix first.

Poor patients deserve decent service, including protection of their medical data.

## What it checks

- Multi-factor authentication for admin and health-worker accounts
- Role-based access control
- Cross-patient object access protection (IDOR/BOLA)
- Encryption in transit and at rest
- Medical-record access logging
- Session timeout and token revocation
- File-upload validation
- API authentication and rate limiting
- Privacy notice and user consent
- Data retention and deletion policy
- Backup and restore testing
- Vulnerability management
- Incident response procedure

## Try the prototype

```bash
python3 healthsec_check.py profil-uji-sintetis.json
```

The sample profile is synthetic. It contains no real patient data. The lab result for the sample profile is a score of **34.5/100 (high risk)**, with cross-patient access control and MFA as the top priorities. See `hasil-uji-lab.json`.

## Status

Working prototype, lab-tested on synthetic data. Next steps: production version, pilot with small clinics in Indonesia under written permission (test accounts and synthetic data only), staff training materials in Indonesian, and a stable public release. The tool and training must remain available, and the core service stays free and open source for small clinics.

## Author

Riansyah Rian — independent entrepreneur and application security tester from Musi Rawas Utara, Indonesia. Bug bounty researcher since November 2026; main skill: authentication bypass testing.

## License

MIT — see `LICENSE`.
