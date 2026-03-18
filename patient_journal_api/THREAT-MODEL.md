# Threat Model — Patient Journal API

**Method:** STRIDE
**Standard:** OWASP ASVS v5.0.0 (L2, selected L3)
**Date:** 2026-03-18
**Last updated:** 2026-03-18 (infrastructure details added)
**Status:** Initial / Draft
**Scope:** Phase 1 — M2M REST API migrating patient records from legacy system to new containerized service
**Platform:** Azure (Container Apps, Azure SQL, Azure Key Vault, Azure API Management, Azure Container Registry)

---

## 1. System Overview

The Patient Journal API is an internal-only, containerized REST API that ingests and serves Protected Health Information (PHI) and PII during a system migration. Communication is machine-to-machine (M2M) between the legacy system and the new platform. No browser clients exist; all callers are backend services.

The system runs on Azure: the API container is hosted in **Azure Container Apps** (VNet-integrated, no public ingress) behind **Azure API Management** (internal mode). Persistent storage is **Azure SQL Database** accessed via private endpoint. Secrets, JWT signing keys, and TLS certificates are stored in **Azure Key Vault** accessed via private endpoint and Managed Identity. Custom container images are stored in **Azure Container Registry**. All services are within an Azure Virtual Network with no public endpoints on backend resources.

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
| Azure Managed Identity Token | High | Short-lived Azure AD token issued to Container Apps instance; grants access to Key Vault, ACR, and SQL |
| Azure Key Vault (service) | Critical | Stores all keys and secrets; loss or compromise affects entire system |
| Azure SQL Connection String | Critical | Retrieved from Key Vault at runtime; grants full database access |
| Log Analytics Workspace | High | Contains PHI access metadata and security events |

### Trust Boundaries

1. **Legacy System → Azure API Management** (mTLS over private network; external trust boundary)
2. **Azure API Management → Azure Container Apps** (internal VNet TLS; APIM-to-app trust boundary)
3. **Azure Container Apps → Azure SQL** (private endpoint; TDE; app-to-data trust boundary)
4. **Azure Container Apps → Azure Key Vault** (private endpoint + Managed Identity RBAC; secrets trust boundary)
5. **Azure Container Apps → Azure Instance Metadata Service (IMDS)** (implicit; source of Managed Identity tokens at `169.254.169.254`)
6. **CI/CD Pipeline → Azure Container Registry** (Managed Identity or service principal; supply-chain boundary)
7. **Azure RBAC control plane** (Azure Resource Manager; governs who can modify network, firewall, RBAC assignments across all services)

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
| S-07 | Rogue container image deployed impersonating a legitimate service image | Azure Container Registry | Low | Critical | SR-DEP-05 |
| S-08 | Attacker enables ACR admin account (disabled by default) after gaining Azure RBAC access, then pushes a malicious image | Azure Container Registry | Low | Critical | SR-DEP-05, SR-SEC-02 |
| S-09 | Attacker obtains a Managed Identity token via SSRF to IMDS (`169.254.169.254`) and uses it to authenticate as the API to Azure Key Vault or Azure SQL | Azure IMDS / SSRF | Medium | Critical | SR-SEC-06, SR-AUTH-03 |

**Mitigations:**
- Short-lived, cryptographically signed JWTs with strict `exp`/`nbf` validation (SR-TOK-06, SR-TOK-10).
- Allowlist of permitted JWT signing algorithms; explicit rejection of `alg: none` (SR-TOK-08).
- JWKS URL validation against a pre-configured allowlist (SR-TOK-09).
- Eliminate static API keys; enforce short-lived token issuance per authentication (SR-AUTH-03, SR-TOK-03).
- Disable/remove default service accounts, including ACR admin account (SR-AUTH-02).
- Strip and re-set proxy headers at the trusted gateway layer (SR-API-03).
- Sign and verify container images; source only from trusted ACR with Managed Identity pull (SR-DEP-05).
- Block egress from Container Apps to `169.254.169.254` (IMDS) except from the application process itself; enforce SSRF egress allowlist (SR-SEC-06).
- Apply least-privilege RBAC on the Managed Identity — grant only the specific Key Vault secrets/keys access required, not broad Contributor or Key Vault Administrator roles (SR-SEC-02).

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
| T-08 | Azure SQL firewall or private endpoint misconfiguration re-enables public endpoint, exposing the database to the internet | Azure SQL / Network | Low | Critical | SR-TLS-05, SR-DATA-05 |
| T-09 | Azure Key Vault TDE key for Azure SQL is disabled or purged, making encrypted data permanently inaccessible (availability) or (if key rotated without re-encryption) corrupting data integrity | Azure Key Vault / SQL | Low | Critical | SR-CRYPTO-07 |
| T-10 | Infrastructure-as-code (Bicep/Terraform) template modified in source control to weaken network rules or RBAC, silently applied by CI/CD pipeline | CI/CD / IaC | Low | High | SR-DEP-05 |

**Mitigations:**
- TLS 1.2/1.3 with ECDHE cipher suites and mTLS for legacy channel (SR-TLS-01, SR-TLS-08).
- AES-GCM authenticated encryption with integrity verification for data at rest (SR-CRYPTO-02, SR-CRYPTO-03).
- Cryptographic signature verification on every JWT (SR-TOK-07).
- Correct HTTP message boundary parsing; reject malformed requests (SR-API-04).
- TLS for all internal service channels with certificate validation (SR-TLS-05, SR-TLS-06).
- SBOM, pinned dependencies, and verified supply chain (SR-DEP-02, SR-DEP-05).
- Atomic transactions; roll back on partial failures (SR-INP-06).
- Azure SQL deployed with public endpoint disabled and private endpoint only; Azure Policy to deny re-enabling public access.
- Key Vault soft-delete and purge protection enabled; key rotation tested before production; TDE key lifecycle policy documented (SR-CRYPTO-07).
- IaC changes subject to pull request review with security checklist; pipeline uses restricted service principal with scoped permissions.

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
| I-12 | Azure Container Registry set to public access (misconfiguration); anyone can pull container images and inspect their contents for secrets or source | Azure Container Registry | Low | High | SR-SEC-01, SR-DEP-05 |
| I-13 | Azure Key Vault network access control misconfigured (set to "Allow all networks"); Key Vault accessible from the internet, exposing secrets via stolen Azure AD token | Azure Key Vault | Low | Critical | SR-SEC-01, SR-SEC-02 |
| I-14 | Log Analytics Workspace RBAC grants read access to too many principals; operators can query logs containing PHI access metadata | Azure Monitor | Medium | High | SR-DATA-08, SR-LOG-01 |
| I-15 | Azure APIM developer portal enabled and publicly accessible, exposing API schema and endpoint details | Azure API Management | Low | Medium | SR-SEC-10 |

**Mitigations:**
- Never place sensitive data in query strings; use request bodies or headers (SR-DATA-02).
- Allowlist response fields; never expose full internal models (SR-DATA-06).
- Field-level authorization per caller scope (SR-AZ-04).
- Mask/hash PII and PHI in all log output (SR-DATA-08).
- Disable debug mode and stack traces in production (SR-SEC-09).
- Restrict API documentation endpoints; disable APIM developer portal or restrict to internal VNet only (SR-SEC-10).
- Store all secrets in Azure Key Vault; prohibit hardcoded secrets in images or config (SR-SEC-01).
- Apply `Cache-Control: no-store` headers on all PHI responses (SR-DATA-03).
- Exclude `.git` and dev artifacts from container images (SR-SEC-08).
- Enforce TLS 1.2/1.3 with strong cipher suites (SR-TLS-01, SR-TLS-02).
- Define and enforce an egress allowlist via VNet egress rules and Azure Firewall / NSG rules (SR-SEC-06).
- ACR network rules set to private endpoint only; admin account disabled; image push requires Managed Identity or scoped service principal.
- Key Vault firewall set to deny public access; allow only VNet subnets via private endpoint.
- Log Analytics Workspace RBAC scoped to security/ops roles; data export restrictions applied.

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
| D-07 | Azure Key Vault rate limits (throttled at 2000 GET operations/10s per vault) exhausted by high request volume, causing signing-key lookups to fail with 429 and breaking all JWT validation | Azure Key Vault | Low | High | SR-SEC-01 |
| D-08 | Azure SQL DTU/vCore resource limits hit under concurrent bulk ingestion of medical history records, causing write operations to queue or fail | Azure SQL | Low | High | SR-INP-07 |
| D-09 | Azure Container Apps scale-to-zero event during a burst of incoming records from the legacy system causes cold-start latency spike or dropped connections | Azure Container Apps | Medium | Medium | — |

**Mitigations:**
- Rate limiting and throttling on all endpoints, with adaptive controls on authentication paths (SR-AUTH-01, SR-INP-07).
- Maximum request size and URI/header length enforcement; reject oversized requests with 413/414 (SR-API-05).
- Correct HTTP message boundary parsing to prevent smuggling (SR-API-04).
- Schema validation to reject malformed or oversized payloads early (SR-INP-03).
- Cache Azure Key Vault signing keys in-process with a short TTL (e.g., 5 minutes) to avoid per-request Key Vault calls; document cache invalidation on rotation (SR-CRYPTO-07).
- Right-size Azure SQL tier for expected peak ingestion load; define connection pool limits in the application.
- Configure minimum Container Apps replica count to avoid scale-to-zero for latency-sensitive ingestion paths.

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
| E-09 | Managed Identity assigned overly broad Azure RBAC role (e.g., Contributor or Key Vault Administrator) instead of a scoped role (Key Vault Secrets User), allowing the compromised identity to modify vault policies or other Azure resources | Azure RBAC / Managed Identity | Medium | Critical | SR-SEC-02, SR-SEC-05 |
| E-10 | SSRF in application code reaches Azure IMDS (`http://169.254.169.254/metadata/identity`) and returns the Managed Identity access token, which is then used to authenticate to Key Vault, ACR, or Azure SQL as the API service | Azure IMDS / SSRF | Medium | Critical | SR-SEC-06, SR-INP-02 |
| E-11 | Azure RBAC misconfiguration grants a developer or CI/CD service principal Owner or Contributor at the subscription or resource group level, enabling modification of VNet rules, private endpoints, or Key Vault access policies | Azure Control Plane | Low | Critical | SR-SEC-02, SR-SEC-05 |

**Mitigations:**
- Enforce data-level authorization server-side: validate that the calling service is permitted to access the requested patient ID (SR-AZ-03).
- Explicitly allowlist accepted request fields; disable automatic model binding of arbitrary properties (SR-DEP-06).
- Never trust client-supplied role or permission claims; resolve permissions from server-side identity store (SR-AZ-05).
- Function-level access control per endpoint per service identity (SR-AZ-02).
- Run containers as non-root, read-only filesystem, minimal capabilities (SR-DEP-04).
- Assign Managed Identity only the minimum required Azure built-in roles: `Key Vault Secrets User` (not Administrator), `AcrPull` (not AcrPush or Contributor) (SR-SEC-02, SR-SEC-05).
- Enforce SSRF egress allowlist at the network level (NSG / Azure Firewall outbound rules); block unexpected outbound calls including to `169.254.169.254` from application workloads where possible, and validate all outbound URL targets in code (SR-SEC-06, SR-INP-02).
- Apply Azure RBAC at the resource level, not subscription or resource group; use custom roles where built-in roles are too broad; review assignments regularly (SR-SEC-05).
- Enforce business logic ordering (history before encounter); validate sequencing server-side (SR-INP-05).
- Token revocation takes effect immediately; no grace window for revoked tokens (SR-TOK-04, SR-AZ-06).

---

## 3. Risk Summary

| Rank | ID | STRIDE | Threat Summary | Likelihood | Impact |
|------|----|--------|----------------|-----------|--------|
| 1 | E-01 | Elevation | IDOR/BOLA — cross-patient record access | High | Critical |
| 2 | S-09 / E-10 | Spoofing / Elevation | SSRF to Azure IMDS steals Managed Identity token; used to access Key Vault or SQL as the API | Medium | Critical |
| 3 | E-09 | Elevation | Managed Identity assigned overly broad Azure RBAC role; compromised identity modifies Azure resources | Medium | Critical |
| 4 | I-03 | Disclosure | PHI field-level data over-exposure to unauthorized caller | Medium | Critical |
| 5 | S-01 | Spoofing | JWT replay to impersonate legacy system | Medium | Critical |
| 6 | S-04 | Spoofing | Static/long-lived API key compromise | Medium | Critical |
| 7 | I-01 | Disclosure | PHI in URL query strings captured by APIM access logs | Medium | Critical |
| 8 | E-03 | Elevation | Client-supplied role claim trusted without server verification | Medium | Critical |
| 9 | I-13 | Disclosure | Azure Key Vault accessible from public internet due to firewall misconfiguration | Low | Critical |
| 10 | E-02 | Elevation | Mass assignment overwrites privileged attributes | Medium | High |
| 11 | T-07 | Tampering | Partial write leaves patient record in inconsistent state | Medium | High |
| 12 | D-01 | DoS | Credential-stuffing floods auth endpoint | Medium | High |
| 13 | R-02 | Repudiation | PHI access not logged; insider denial | Medium | High |
| 14 | E-11 | Elevation | Overly broad Azure RBAC on CI/CD service principal enables VNet or Key Vault modification | Low | Critical |
| 15 | D-07 | DoS | Azure Key Vault rate limit exhausted; all JWT validation fails | Low | High |

---

## 4. Out of Scope

- End-user browser clients (Phase 1 is M2M only).
- Legacy system internals (separate trust boundary; assumed hostile network).
- Physical security and data centre threats.
- HIPAA/regulatory compliance attestation (security requirements inform compliance; formal attestation is a separate workstream).

---

## 5. Recommended Next Steps

**Application layer:**
1. **IDOR controls** — define and implement data-level authorization checks as the highest-priority control (E-01).
2. **Field-level authorization** — map PHI fields to required caller scopes before any endpoint is implemented (I-03, E-03).
3. **JWT hardening** — enforce algorithm allowlist, `aud`/`exp`/`nbf` validation, and JWKS allowlisting from day one (S-01 to S-03).
4. **SSRF prevention** — validate and allowlist all outbound URLs in code; never follow user-supplied URLs (E-10, S-09).
5. **Rate limiting** — implement at the APIM gateway layer on authentication and all write endpoints (D-01, D-02).
6. **Mass assignment** — configure explicit field allowlists in the deserialization layer before any endpoint accepts POST/PUT bodies (E-02).
7. **Logging baseline** — structured JSON logs with PHI masking and authenticated identity on all requests before go-live (R-01 to R-05, I-04).

**Azure infrastructure layer:**
8. **Managed Identity RBAC review** — assign only minimum required built-in roles (`Key Vault Secrets User`, `AcrPull`); audit all role assignments at resource level before deployment (E-09, E-11).
9. **Network hardening** — confirm Azure SQL and Key Vault have public access disabled and private endpoints configured; add Azure Policy to deny re-enabling public access (T-08, I-13).
10. **Key Vault configuration** — enable soft-delete and purge protection; document TDE key rotation procedure; implement in-process key caching to avoid rate-limit DoS (T-09, D-07, SR-CRYPTO-07).
11. **ACR hardening** — disable ACR admin account; restrict to private endpoint; require Managed Identity for image pull (I-12, S-08).
12. **APIM developer portal** — disable or restrict to internal VNet only before any API is published (I-15).
13. **CI/CD RBAC scoping** — restrict pipeline service principal to the minimum required resource-level permissions; prohibit subscription-level Contributor role (E-11).

---

*This threat model should be reviewed and updated as implementation progresses and as architectural decisions are finalized.*
