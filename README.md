# T&D Cryptographic QR Certification Authority (`qr-cert-mvp`)

A runnable, single-command **Streamlit MVP** for **Training & Development (T&D) Operations** that issues, verifies, and revokes tamper-evident digital certificates and skill badges using **Ed25519 (EdDSA)** asymmetric signatures, **canonical SHA-256** payload digests, **Level-Q (25% ECC) QR codes**, **minimalist monochrome vector PDFs**, **OpenCV QR decoding**, and a **real-time SQLite revocation ledger**.

---

## System Architecture

![System Architecture](docs/architecture.png)

- **Technical Case Study & Future Scale Roadmap (PDF):** [docs/qr_cert_case_study.pdf](docs/qr_cert_case_study.pdf)

---

## Project Structure

```text
qr-cert-mvp/
├── .streamlit/
│   └── config.toml                # Headless & proxy-friendly CORS/XSRF config
├── core/
│   ├── __init__.py
│   ├── crypto.py                  # Ed25519 keygen, canonical SHA-256, JWS sign & verify
│   ├── qr_pdf.py                  # Level-Q QR PNG, OpenCV QR decoder, monochrome A4 PDF
│   ├── ledger.py                  # SQLite WAL credential storage, scan telemetry & revocation
│   └── mailer.py                  # Python smtplib email dispatch (PDF + QR attachments)
├── docs/
│   ├── architecture.png           # End-to-end system architecture diagram
│   ├── qr_cert_case_study.pdf     # Executive case study, security controls & scale roadmap
│   └── screenshots/               # Live Streamlit UI screenshots
├── app.py                         # 4-tab Streamlit application + ?t=<jws> auto-verification
├── requirements.txt
└── README.md
```

---

## Quickstart

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

Open `http://localhost:8501` in your browser (or scan an issued QR code to auto-verify via `http://localhost:8501/?t=<jws>`).

> **Note:** On first launch, `app.py` automatically generates an Ed25519 keypair under `data/keys/` (`0o600` private key permissions) and initializes `data/credentials_ledger.db`. The `data/` directory is excluded from git via `.gitignore`.

### SMTP Email Delivery (Optional)
Certificates can be emailed directly to recipients upon generation, immediately after clicking **Download Monochrome Certificate (PDF)**, or on demand via `core/mailer.py` (`smtplib` + `EmailMessage`). Configure SMTP either in Tab 1's **SMTP Email Delivery Configuration** expander or via environment variables:

```bash
export SMTP_HOST="smtp.gmail.com"
export SMTP_PORT="587"
export SMTP_SECURITY="STARTTLS"   # STARTTLS | SSL | NONE
export SMTP_USERNAME="issuer@company.com"
export SMTP_PASSWORD="your-app-password"
export SMTP_FROM="certifications@company.com"
```

---

## 4-Tab Streamlit UI & Screenshots

### 1. Issue Credential
Generates canonical claims, computes the SHA-256 payload digest, signs a compact EdDSA JWS, renders a Level-Q QR badge PNG, and builds a monochrome landscape A4 vector PDF certificate.

![Issue Credential Tab](docs/screenshots/01_issue_credential.png)

### 2. Verify Credential & Tamper Simulation
Decodes uploaded PNG/JPG QR images via OpenCV (`cv2.QRCodeDetector` + NumPy), verifies pasted JWS tokens or `?t=<jws>` URLs, and includes a one-click 1-character payload tamper simulator.

![Verify Credential & Tamper Detection](docs/screenshots/02_verify_tamper.png)

### 3. Revocation & SQLite Ledger
Provides live KPI metrics, search and status filtering (`ACTIVE` vs `REVOKED`), instant credential revocation/reinstatement, PDF/QR re-export, and a verification audit log.

![Revocation & SQLite Ledger](docs/screenshots/03_revocation_ledger.png)

### 4. Keys, Architecture & Case Study
Displays the active Ed25519 SPKI public key (`kid`, PEM, raw hex), gated key rotation, the embedded system architecture diagram, research citations, and a one-click download for the Case Study PDF.

![Keys & Architecture Tab](docs/screenshots/04_keys_architecture.png)

### URL Query-Parameter Auto-Verification (`?t=<jws>`)
Scanning an issued QR badge navigates directly to `/?t=<jws>`, running Layer 1 (stateless Ed25519 + SHA-256 + `exp`) and Layer 2 (real-time SQLite revocation check) automatically.

![URL Auto-Verification](docs/screenshots/05_url_autoverify.png)

---

## Research Papers & Standards

- **Bernstein et al. (2011/2012):** *High-speed high-security signatures* — [ePrint 2011/368](https://eprint.iacr.org/2011/368)
- **Brendel et al. (IEEE S&P 2021):** *The Provable Security of Ed25519: Theory and Practice* — ePrint `2020/823`
- **Jonderko & Wodo (2026):** *Secure QR Codes: Authenticity Verification via EdDSA Signatures and CBOR Certificates* — `arXiv:2607.08383`
- **Standards:** IETF RFC 8032 (EdDSA), RFC 7515 (JWS), RFC 8037 (JOSE EdDSA), RFC 8785 (JCS), NIST FIPS 180-4 (SHA-256), ISO/IEC 18004:2024 (QR Level-Q), W3C Verifiable Credentials v2.0 & VC Barcodes v1.0.

---

## Future Scope & Enterprise Scale

See [docs/qr_cert_case_study.pdf](docs/qr_cert_case_study.pdf) (Section 6) for the 4-phase scaling roadmap:
1. **Key Governance:** Cloud KMS / HashiCorp Vault signing, `/.well-known/jwks.json`, historical `kid` key registry, and OIDC/SSO RBAC.
2. **Distributed Ledger:** PostgreSQL + Redis hot revocation cache and W3C Bitstring Status List for privacy-preserving bulk status checks.
3. **Compact QR Density & W3C VC:** CBOR/COSE + ZLIB/Base45 payload compression (~40–60% smaller QR payloads) and OpenBadges 3.0 / OpenID4VP wallet flows.
4. **Cohort Automation:** Decoupled FastAPI microservices on Cloud Run / GKE with async batch issuance and Workday/Cornerstone/Moodle webhooks.
