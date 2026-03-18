# Threat Model — Patient Journal API

**Method:** STRIDE
**Standard:** OWASP ASVS v5.0.0 (L2, selected L3)
**Date:** 2026-03-18
**Status:** Initial / Draft
**Scope:** Phase 1 — M2M REST API migrating patient records from legacy system to new containerized service

---

## 1. System Overview

The Patient Journal API is an internal-only, containerized REST API that ingests and serves Protected Health Information (PHI) and PII during a system migration. Communication is machine-to-machine (M2M) between the legacy system and the new platform. No browser clients exist; all callers are backend services.

### Assets

| Asset | Classification | Description |
|-------|---------------|-------------|
| Patient PII | Critical | Name, DOB, identifiers |
| PHI / Medical History | Critical | Diagnoses, treatments, encounter records |
| Encounter Records | Critical | Visit records with clinical details |
| JWT Signing Keys | Critical | Used to authenticate all M2M requests |
| TLS Private Keys | Critical | Secure all transport channels |
| Service Account Credentials | High | Credentials used by legacy system to call the API |
| Secrets Manager Credentials | High | Access credentials to the key/secrets vault |
| API Logs | High | Contain metadata about PHI access patterns |
| Container Images | Medium | Custom runtime environment |

### Trust Boundaries

1. **Legacy System → API Gateway / Load Balancer** (external mTLS boundary)
2. **API Gateway → Patient Journal API Container** (internal TLS boundary)
3. **Patient Journal API → Database** (internal TLS boundary)
4. **Patient Journal API → Secrets Manager** (internal TLS + RBAC boundary)
5. **CI/CD Pipeline → Container Registry** (supply-chain boundary)

### Endpoints in Scope

| Endpoint | Method | Function |
|----------|--------|----------|
| `/patients` | POST | Submit new patient record |
| `/patients/{id}` | GET | Query patient profile / PII |
| `/patients/{id}/history` | POST | Ingest existing medical history |
| `/patients/{id}/history` | GET | Retrieve medical history |
| `/patients/{id}/encounters` | POST | Submit new encounter/visit |

---

## 2. STRIDE Threat Analysis

### S — Spoofing

Threats where an attacker impersonates a legitimate identity (service, user, system).

| ID | Threat | Component | Likelihood | Impact | Related SR |
|----|--------|-----------|-----------|--------|-----------|
| S-01 | Attacker replays a captured JWT to impersonate the legacy system | API Authentication | Medium | Critical | SR-AUTH-03, SR-TOK-06, SR-TOK-10 |
| S-02 | Attacker uses a forged JWT with `alg: none` to bypass signature verification | JWT Validation | Low | Critical | SR-TOK-07, SR-TOK-08 |
| S-03 | Attacker supplies a malicious `jku`/`x5u` JWT header to redirect key resolution to an attacker-controlled JWKS endpoint | JWT Validation | Low | Critical | SR-TOK-09 |
| S-04 | Attacker compromises a static/long-lived API key left in legacy system config and uses it indefinitely | API Authentication | Medium | Critical | SR-AUTH-03, SR-TOK-06 |
| S-05 | Default or well-known service account (`admin`, `root`, `sa`) used and targeted via credential stuffing | Service Accounts | Low | High | SR-AUTH-02, SR-AUTH-01 |
| S-06 | Attacker spoofs the legacy system IP/identity by subverting a proxy header (e.g., `X-Forwarded-For`) | API Gateway | Medium | High | SR-API-03 |
| S-07 | Rogue container image deployed impersonating a legitimate service image | Container Registry | Low | Critical | SR-DEP-05 |

**Mitigations:**
- Short-lived, cryptographically signed JWTs with strict `exp`/`nbf` validation (SR-TOK-06, SR-TOK-10).
- Allowlist of permitted JWT signing algorithms; explicit rejection of `alg: none` (SR-TOK-08).
- JWKS URL validation against a pre-configured allowlist (SR-TOK-09).
- Eliminate static API keys; enforce short-lived token issuance per authentication (SR-AUTH-03, SR-TOK-03).
- Disable/remove default service accounts (SR-AUTH-02).
- Strip and re-set proxy headers at the trusted gateway layer (SR-API-03).
- Sign and verify container images; source only from trusted registries (SR-DEP-05).

---

### T — Tampering

Threats where an attacker modifies data in transit or at rest without authorization.

| ID | Threat | Component | Likelihood | Impact | Related SR |
|----|--------|-----------|-----------|--------|-----------|
| T-01 | Man-in-the-middle attack on legacy-to-API channel modifies PHI in transit | Network / TLS | Low | Critical | SR-TLS-01, SR-TLS-03, SR-TLS-08 |
| T-02 | Attacker modifies patient records directly in the database (bypassing API) | Database | Low | Critical | SR-CRYPTO-03, SR-DATA-05 |
| T-03 | Attacker tampers with a JWT payload (e.g., alters `sub` or `aud` claims) before forwarding | JWT Validation | Low | Critical | SR-TOK-07, SR-TOK-11 |
| T-04 | HTTP request smuggling used to inject a malicious request between a trusted proxy and the API | API Layer | Low | High | SR-API-04 |
| T-05 | Attacker intercepts internal API-to-database channel and modifies query results | Internal Network | Very Low | Critical | SR-TLS-05, SR-TLS-06 |
| T-06 | Malicious dependency (supply-chain) injects modified behaviour into the API at build time | CI/CD / Build | Low | Critical | SR-DEP-05, SR-DEP-02 |
| T-07 | Partial write of a patient record leaves data in an inconsistent state, exploitable later | Business Logic | Medium | High | SR-INP-06 |

**Mitigations:**
- TLS 1.2/1.3 with ECDHE cipher suites and mTLS for legacy channel (SR-TLS-01, SR-TLS-08).
- AES-GCM authenticated encryption with integrity verification for data at rest (SR-CRYPTO-02, SR-CRYPTO-03).
- Cryptographic signature verification on every JWT (SR-TOK-07).
- Correct HTTP message boundary parsing; reject malformed requests (SR-API-04).
- TLS for all internal service channels with certificate validation (SR-TLS-05, SR-TLS-06).
- SBOM, pinned dependencies, and verified supply chain (SR-DEP-02, SR-DEP-05).
- Atomic transactions; roll back on partial failures (SR-INP-06).

---

### R — Repudiation

Threats where an actor denies performing an action and there is insufficient evidence to prove otherwise.

| ID | Threat | Component | Likelihood | Impact | Related SR |
|----|--------|-----------|-----------|--------|-----------|
| R-01 | Legacy system denies having submitted a malformed or unauthorized patient record | Audit Log | Medium | High | SR-LOG-02, SR-LOG-05 |
| R-02 | Insider actor accesses PHI records and denies doing so due to missing access logs | Audit Log | Medium | High | SR-LOG-06, SR-LOG-07 |
| R-03 | Token used after revocation; revocation event not logged, attacker denies use | Token Revocation | Medium | High | SR-AUTH-07, SR-LOG-05 |
| R-04 | Timestamps in logs are manipulated or unsynchronized, making event ordering disputable | Logging | Low | Medium | SR-LOG-03 |
| R-05 | Log data contains no authenticated identity, preventing attribution of a data access event | Logging | Medium | High | SR-LOG-02 |

**Mitigations:**
- Structured JSON logs with UTC timestamps, source IP, authenticated identity, operation, and outcome on every request (SR-LOG-02, SR-LOG-04).
- Log all authentication events (success, failure, revocation) and failed authorization attempts (SR-LOG-05, SR-LOG-06).
- Synchronize log timestamps with a trusted time source (SR-LOG-03).
- Log security-relevant anomalies for alerting (SR-LOG-07).
- Immutable, append-only log storage (outside scope of current SR, recommended addition).

---

### I — Information Disclosure

Threats where sensitive data is exposed to unauthorized parties.

| ID | Threat | Component | Likelihood | Impact | Related SR |
|----|--------|-----------|-----------|--------|-----------|
| I-01 | PHI exposed in URL query strings, captured in proxy access logs or browser history | API Design | Medium | Critical | SR-DATA-02 |
| I-02 | API response leaks entire internal data model (over-exposure), revealing fields beyond the caller's scope | API Response | Medium | High | SR-DATA-06, SR-AZ-04 |
| I-03 | Sensitive PHI fields (diagnoses, medications) returned to a caller without the appropriate scope | Authorization | Medium | Critical | SR-AZ-04 |
| I-04 | PHI/PII appears unmasked in application logs, accessible to log infrastructure operators | Logging | Medium | High | SR-DATA-08 |
| I-05 | Verbose error messages or stack traces in responses expose internal architecture details | Error Handling | Medium | Medium | SR-SEC-09 |
| I-06 | Swagger/OpenAPI explorer endpoint publicly accessible, revealing internal API structure | API Docs | Low | Medium | SR-SEC-10 |
| I-07 | Secrets, keys, or credentials hardcoded in container image or source code, exposed via registry access | Secrets | Low | Critical | SR-SEC-01 |
| I-08 | PHI cached by a proxy or load balancer and served to a subsequent unauthorized caller | Caching | Low | Critical | SR-DATA-03 |
| I-09 | `.git` directory accessible in deployed container, exposing source and commit history | Container Config | Low | High | SR-SEC-08 |
| I-10 | TLS downgrade or weak cipher negotiation exposes PHI in transit | TLS | Low | Critical | SR-TLS-01, SR-TLS-02 |
| I-11 | Data flows to unapproved external service, exfiltrating PHI | SSRF / Egress | Low | Critical | SR-SEC-06, SR-DATA-04 |

**Mitigations:**
- Never place sensitive data in query strings; use request bodies or headers (SR-DATA-02).
- Allowlist response fields; never expose full internal models (SR-DATA-06).
- Field-level authorization per caller scope (SR-AZ-04).
- Mask/hash PII and PHI in all log output (SR-DATA-08).
- Disable debug mode and stack traces in production (SR-SEC-09).
- Restrict API documentation and health endpoints to internal networks (SR-SEC-10).
- Store all secrets in a dedicated secrets manager; prohibit hardcoded secrets (SR-SEC-01).
- Apply `Cache-Control: no-store` headers on all PHI responses (SR-DATA-03).
- Exclude `.git` and dev artifacts from container images (SR-SEC-08).
- Enforce TLS 1.2/1.3 with strong cipher suites; disable negotiation of weaker versions (SR-TLS-01, SR-TLS-02).
- Define and enforce an egress allowlist (SR-SEC-06).

---

### D — Denial of Service

Threats where an attacker disrupts availability of the API or degrades its performance.

| ID | Threat | Component | Likelihood | Impact | Related SR |
|----|--------|-----------|-----------|--------|-----------|
| D-01 | Attacker floods authentication endpoint with credential-stuffing requests, exhausting resources | API Authentication | Medium | High | SR-AUTH-01, SR-INP-07 |
| D-02 | Large or deeply nested malformed request bodies exhaust CPU/memory in the API container | Input Validation | Medium | High | SR-API-05, SR-INP-03 |
| D-03 | Excessively long URI or header fields cause buffer exhaustion or parsing failures | API Layer | Medium | Medium | SR-API-05 |
| D-04 | Attacker submits many large medical history payloads concurrently, saturating database write capacity | Database | Low | High | SR-INP-07 |
| D-05 | Secrets manager becomes unavailable; API cannot retrieve signing keys and all requests fail | Secrets Manager | Low | High | SR-SEC-01 (availability aspect) |
| D-06 | HTTP/1.1 request smuggling desynchronizes connection state, causing subsequent legitimate requests to be misrouted or dropped | API Gateway | Low | Medium | SR-API-04 |

**Mitigations:**
- Rate limiting and throttling on all endpoints, with adaptive controls on authentication paths (SR-AUTH-01, SR-INP-07).
- Maximum request size and URI/header length enforcement; reject oversized requests with 413/414 (SR-API-05).
- Correct HTTP message boundary parsing to prevent smuggling (SR-API-04).
- Schema validation to reject malformed or oversized payloads early (SR-INP-03).
- Secrets manager high-availability design and local key-caching strategy (operational control).

---

### E — Elevation of Privilege

Threats where an attacker gains capabilities or data access beyond what is authorized.

| ID | Threat | Component | Likelihood | Impact | Related SR |
|----|--------|-----------|-----------|--------|-----------|
| E-01 | IDOR/BOLA: caller supplies a different patient ID and retrieves another patient's records | Authorization | High | Critical | SR-AZ-03 |
| E-02 | Mass assignment: caller submits extra fields in request body that are automatically bound to internal model, overwriting privileged attributes | Input Deserialization | Medium | High | SR-DEP-06, SR-INP-03 |
| E-03 | Caller supplies a client-side role or permission claim in the JWT payload that is trusted by the API without server-side verification | Authorization | Medium | Critical | SR-AZ-05 |
| E-04 | Broken function-level access: caller of one service discovers and successfully invokes an endpoint intended for a different service | Authorization | Medium | High | SR-AZ-02 |
| E-05 | Compromised container escapes to host; runs as root due to privileged container configuration | Container Runtime | Low | Critical | SR-DEP-04 (implied) |
| E-06 | Service account holds excessive permissions in the secrets manager, allowing it to access keys it should not | Secrets / IAM | Low | High | SR-SEC-02, SR-SEC-05 |
| E-07 | Attacker submits encounter data before medical history exists, violating business logic ordering and potentially bypassing integrity checks | Business Logic | Medium | Medium | SR-INP-05 |
| E-08 | Authorization change (token revocation, role removal) not immediately effective; attacker continues acting with stale permissions | Token / AuthZ | Medium | High | SR-AZ-06, SR-AUTH-07, SR-TOK-04 |

**Mitigations:**
- Enforce data-level authorization server-side: validate that the calling service is permitted to access the requested patient ID (SR-AZ-03).
- Explicitly allowlist accepted request fields; disable automatic model binding of arbitrary properties (SR-DEP-06).
- Never trust client-supplied role or permission claims; resolve permissions from server-side identity store (SR-AZ-05).
- Function-level access control per endpoint per service identity (SR-AZ-02).
- Run containers as non-root, read-only filesystem, minimal capabilities (SR-DEP-04).
- Apply least-privilege RBAC to all service accounts in the secrets manager (SR-SEC-02, SR-SEC-05).
- Enforce business logic ordering (history before encounter); validate sequencing server-side (SR-INP-05).
- Token revocation takes effect immediately; no grace window for revoked tokens (SR-TOK-04, SR-AZ-06).

---

## 3. Risk Summary

| Rank | ID | STRIDE | Threat Summary | Likelihood | Impact |
|------|----|--------|----------------|-----------|--------|
| 1 | E-01 | Elevation | IDOR/BOLA — cross-patient record access | High | Critical |
| 2 | I-03 | Disclosure | PHI field-level data over-exposure to unauthorized caller | Medium | Critical |
| 3 | S-01 | Spoofing | JWT replay to impersonate legacy system | Medium | Critical |
| 4 | S-04 | Spoofing | Static/long-lived API key compromise | Medium | Critical |
| 5 | I-01 | Disclosure | PHI in URL query strings logged by proxies | Medium | Critical |
| 6 | E-02 | Elevation | Mass assignment overwrites privileged attributes | Medium | High |
| 7 | E-03 | Elevation | Client-supplied role claim trusted without server verification | Medium | Critical |
| 8 | T-07 | Tampering | Partial write leaves record in inconsistent state | Medium | High |
| 9 | D-01 | DoS | Credential-stuffing floods auth endpoint | Medium | High |
| 10 | R-02 | Repudiation | PHI access not logged; insider denial | Medium | High |

---

## 4. Out of Scope

- End-user browser clients (Phase 1 is M2M only).
- Legacy system internals (separate trust boundary; assumed hostile network).
- Physical security and data centre threats.
- HIPAA/regulatory compliance attestation (security requirements inform compliance; formal attestation is a separate workstream).

---

## 5. Recommended Next Steps

1. **IDOR controls** — define and implement data-level authorization checks as the highest-priority control (E-01).
2. **Field-level authorization** — map PHI fields to required caller scopes before any endpoint is implemented (I-03, E-03).
3. **JWT hardening** — enforce algorithm allowlist, `aud`/`exp`/`nbf` validation, and JWKS allowlisting from day one (S-01 to S-03).
4. **Secrets management** — integrate secrets manager before any credential is generated; prohibit hardcoded secrets in all environments (I-07, SR-SEC-01).
5. **Rate limiting** — implement at the gateway layer on authentication and all write endpoints before opening to the legacy system (D-01, D-02).
6. **Logging baseline** — structured JSON logs with PHI masking and authenticated identity on all requests before go-live (R-01 to R-05, I-04).
7. **Mass assignment** — configure explicit field allowlists in the deserialization layer before any endpoint accepts POST/PUT bodies (E-02).

---

*This threat model should be reviewed and updated as implementation progresses and as architectural decisions are finalized.*
