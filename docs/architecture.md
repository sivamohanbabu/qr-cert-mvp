# Enterprise Architecture: Credential Issuance and Verification

## 1. Purpose and scope

This document describes the current implementation and a production-oriented target architecture for issuing, verifying, and revoking cryptographically signed credentials. It is a design proposal, not a claim that the controls or service levels below are implemented.

The target is deliberately a **modular monolith with an API-first boundary**. It keeps credential rules and data ownership cohesive while allowing the web interface, verification traffic, and artifact-generation workers to scale independently. Split modules into services only when measured scale, ownership, or availability requirements justify the operational cost.

## 2. Current implementation

The repository is a local Streamlit application:

- `app.py` handles credential issuance, QR upload and verification, ledger administration, and key rotation in the UI process.
- `core/crypto.py` creates and verifies Ed25519 JWS credentials and computes canonical SHA-256 digests.
- `core/ledger.py` stores credentials and verification events in a local SQLite database using WAL mode.
- `core/qr_pdf.py` decodes and generates QR images and renders PDF certificates.
- The application creates its signing keypair and ledger below `data/` at runtime. The private key is a PEM file on the same host as the application.
- Issued claims include recipient name and email. The verification URL embeds the complete JWS in the `t` query parameter.

This is suitable for a demonstration or a trusted single-user environment, but the local files, single-process UI, and lack of an identity boundary are not a production deployment model. Running multiple replicas against local files would create inconsistent ledgers and signing keys.

## 3. Target architecture

```mermaid
flowchart LR
    issuer[Issuer / administrator]
    verifier[Recipient / verifier]
    idp[Enterprise IdP<br/>OIDC, MFA, groups]
    edge[DNS + CDN + WAF<br/>TLS + rate limits]
    admin[Private issuer portal]
    public[Public verification web]
    api[Credential API<br/>modular monolith]
    worker[Artifact worker]
    queue[Managed queue]
    db[(Managed PostgreSQL<br/>HA + point-in-time recovery)]
    kms[Signing service<br/>HSM / managed key store]
    objects[(Private object storage<br/>PDF / QR artifacts)]
    audit[Central audit + SIEM]
    telemetry[Metrics, traces, logs]

    issuer --> edge
    verifier --> edge
    edge --> admin
    edge --> public
    admin --> idp
    admin --> api
    public --> api
    api --> db
    api --> kms
    api --> queue
    queue --> worker
    worker --> db
    worker --> objects
    api --> audit
    worker --> audit
    api --> telemetry
    worker --> telemetry
```

### Trust boundaries

1. **Public boundary:** Treat all uploaded images, tokens, URLs, and request fields as untrusted. Apply request-size limits, validation, throttling, and abuse monitoring at the edge and API.
2. **Issuer boundary:** Require enterprise SSO and MFA for issuance, revocation, reinstatement, key administration, and access to recipient data. Enforce authorization in the API, not only in the UI.
3. **Application boundary:** Keep the API stateless. Validate input and apply business rules in an application/domain layer; use infrastructure adapters for PostgreSQL, signing, object storage, and the queue.
4. **Key boundary:** Private signing material is non-exportable and accessible only to the signing service/workload identity. The application stores key identifiers and public keys, not private PEM files.
5. **Data boundary:** Keep recipient PII and generated artifacts private, encrypted, access-controlled, and retained only as long as required. Public verification returns only the minimum claims needed to establish authenticity and status.
6. **Operations boundary:** Send security and audit events to access-controlled central storage separate from the operational database; alert on privileged actions and anomalous verification traffic.

## 4. Application modules and ownership

| Module | Responsibility |
| --- | --- |
| Identity and authorization | OIDC login, issuer roles, tenant/issuer scope, service identities |
| Credential issuance | Validate requests, enforce idempotency, assemble claims, request signing, persist issuance |
| Signing and key registry | Sign with an active key version; resolve public keys by `kid`; publish rotation state |
| Verification | Parse and validate JWS, enforce algorithm/key policy, evaluate expiry, resolve authoritative revocation state |
| Revocation | Revoke or reinstate with authorization, reason, actor, timestamp, and audit event |
| Artifact generation | Render QR/PDF artifacts from persisted issuance data; store artifacts privately |
| Audit and reporting | Append privileged and verification events; expose authorized operational reporting |

Keep the existing `core/crypto.py` and `core/qr_pdf.py` concepts behind typed interfaces. Move UI event handlers out of `app.py` into application services before adding another UI or API framework. Streamlit can remain an internal admin interface during migration, but it should call the same authenticated application/API boundary rather than directly owning production persistence and key access.

## 5. Main request flows

### Issue a credential

1. An authenticated issuer submits a validated issuance request with an idempotency key.
2. The API checks issuer authorization and request constraints, creates a credential identifier, and builds the versioned claims.
3. The signing adapter signs using the active key version. The API does not receive or persist the private key.
4. In one database transaction, persist the credential, its key identifier, and an outbox event. A retry with the same idempotency key returns the original issuance rather than creating a duplicate.
5. An outbox publisher enqueues artifact generation. A worker creates the PDF/QR, stores them in private object storage, and records artifact metadata.
6. The issuer receives the credential identifier and an authorized artifact download link. Do not put recipient PII or the full signed token in analytics, access logs, or referrer-bearing URLs.

### Verify or revoke

1. A verifier presents a credential identifier or signed credential to the public verification endpoint.
2. The API applies input and rate limits, resolves the public key using the token's `kid`, and verifies the allowed signature algorithm, issuer, claims, expiry, and schema.
3. The API checks current revocation status against the authoritative datastore. Do not let a stale cache make a revoked credential appear active.
4. Return a minimal result (validity, active/revoked/expired state, and explicitly approved public claims). Record a privacy-minimized verification event.
5. An authorized issuer's revoke/reinstate command updates credential status and appends an immutable audit event in the same transaction. The new status is visible to subsequent verification requests.

## 6. Data and consistency

Use managed PostgreSQL as the system of record when moving beyond the single-host MVP. A first normalized model should include:

- `credentials`: opaque ID, issuer/tenant ID, claims or minimized indexed fields, status, issue/expiry timestamps, signing-key version, and digest.
- `signing_keys`: `kid`, algorithm, public key, activation/deactivation timestamps, and lifecycle state. Private key material remains in the key service.
- `idempotency_records`: issuer scope, idempotency key, request digest, and resulting credential ID.
- `credential_artifacts`: credential ID, artifact type, private object key, checksum, and generation status.
- `audit_events`: actor/service identity, action, target, reason, timestamp, correlation ID, and minimal before/after state.
- `verification_events`: timestamp, outcome, source class, and credential ID where appropriate; avoid storing raw tokens or unnecessary PII.
- `outbox_events`: transactional events awaiting publication to the worker queue.

Keep status reads strongly consistent with revocation writes, at least for the public verification decision. Read replicas may serve non-critical dashboards, but must not be used for a verification response unless the consistency model and revocation delay are explicitly accepted. Establish retention and deletion policies for PII, artifacts, and event data before production.

## 7. Security and privacy controls

- **Authentication and authorization:** OIDC for issuer users; MFA for privileged roles; role-based permissions such as issuer, revoker, auditor, and key administrator. Enforce issuer/tenant scoping server-side and log privileged actions.
- **Signing keys:** Use an HSM or managed signing service that supports the selected algorithm and operational requirements. Confirm Ed25519 support in the chosen provider before committing to it; otherwise select a supported signing algorithm and version the credential format. Support overlapping old/new public keys during rotation so previously issued credentials remain verifiable.
- **Credential contents:** Minimize claims. Consider keeping email and other sensitive attributes out of public tokens; use opaque IDs and authenticated recipient access for private details.
- **URLs and tokens:** Avoid placing complete signed tokens in query strings, where browser history, proxy logs, analytics, screenshots, and referrer headers can expose them. Prefer an opaque credential ID for public verification or a POST body for token submission. Redact credentials and PII from logs.
- **Data protection:** TLS in transit; managed encryption at rest; least-privilege service identities; private object buckets; short-lived, scoped artifact download links; managed secret storage; regular access review.
- **Input and abuse protection:** Bound image and token sizes, validate content types and claim schemas, cap expensive decoding/rendering work, throttle public verification, and monitor for scraping and denial-of-service patterns.
- **Audit integrity:** Keep audit records append-only to application roles, export to a separate protected system, alert on key lifecycle and status changes, and document retention and incident procedures.
- **Supply chain:** Pin and review dependencies, scan source and container images, produce an SBOM, protect build credentials, and deploy signed/approved artifacts through controlled environments.

## 8. Deployment and operations

Deploy separate **development, staging, and production** environments with isolated identities, databases, keys, buckets, and network policies. Run stateless API/web containers behind a managed ingress or API gateway. Scale API instances horizontally; scale artifact workers independently. Prefer a managed container platform; use Kubernetes only where the organization already operates it or needs its specific controls.

Production foundations:

- Managed PostgreSQL with high availability, encrypted automated backups, point-in-time recovery, tested restore procedures, and schema migrations gated through deployment.
- Managed queue with retry policy, dead-letter handling, idempotent workers, and queue-depth alerts.
- Managed object storage with private access, encryption, lifecycle policies, and versioning where recovery requirements justify it.
- Centralized structured logs, metrics, and traces with correlation IDs. Never log raw JWS tokens, private keys, or full PII-bearing claims.
- Health/readiness checks, graceful shutdown, dependency timeouts, bounded retries, and documented rollback procedures.
- CI/CD with automated tests, dependency and image scanning, migration checks, staged rollout, and environment-specific approvals.
- Runbooks for signing-key rotation, suspected key compromise, database restore, queue backlog, revocation incidents, and credential-data exposure.

### Availability and recovery objectives

Treat these as initial **planning targets**, to be confirmed through product and operations review and load testing:

| Measure | Initial target |
| --- | --- |
| Public verification availability | 99.9% monthly |
| Verification latency | p95 below 500 ms at the agreed test load |
| Database recovery point | 5 minutes or better |
| Service recovery time | 1 hour or better |

Define separate objectives for issuance and artifact generation. If the revocation store is unavailable, fail closed or return an explicit “status unavailable” result; never imply that an unconfirmed credential is active.

## 9. Migration plan

1. **Harden the MVP:** Add configuration validation, automated tests, issuer authentication/authorization, audit records for privileged actions, input limits, and log redaction. Treat the current local key and SQLite database as development-only.
2. **Extract application services:** Separate issuance, verification, revocation, and artifact workflows from Streamlit handlers. Define API contracts and version the credential claims.
3. **Move state and signing:** Migrate SQLite data to PostgreSQL with reconciliation checks. Introduce the key-service adapter and key registry. Verify old credentials with retained public keys; never silently replace the signing key.
4. **Introduce production delivery:** Deploy stateless API and internal admin UI, add queue/outbox-based artifact workers, private object storage, SSO, and central audit/observability.
5. **Prove operational readiness:** Load-test agreed traffic, test revocation latency and failure behavior, exercise key rotation and database restore, complete threat modeling, and review privacy/retention obligations before public launch.

## 10. Decisions to confirm before implementation

- Cloud/provider, region, data residency, and managed services already approved by the organization.
- Expected issuance and verification traffic, availability commitments, RPO/RTO, and budget.
- Whether credentials are public, recipient-private, or tenant-private; which claims may appear to anonymous verifiers.
- Identity provider, tenant model, issuer/revoker roles, and approval requirements for high-impact actions.
- Signing algorithm and key-service support, rotation policy, and historical verification requirements.
- Applicable privacy, records-retention, accessibility, and regulatory requirements.
