# Patient Journal System (1st phase)

This is the first phase of a patient journal system, on its first phase the system will provide functionality to start feeding patient information from the old system, this will occur via machine-to-machine communication (api integration) between the two systems.

The new solution is containerized, we are going to be building our own custom images and store them in a container registry.

## Functional requirements

The system should:

- Expose an endpoint to submit a new patient record
- Expose an endpoint to query/consult a patient profile / personal information
- Expose an endpoint to ingest a patient existing medical history
- Expose an endpoint to submit a new encounter/visit
- Expose an endpoint to get the medical history of a patient

## Non-functional requirements

- Application: Containerized solution, selection of secure base container images, as secure as possible without sacrificing much functionality
- Application: any backend service should not be reachable from the Internet.
- Network: Secure communication betweent the old and new system, to prevent tampering or eavesdropping.
- Network/application: New system must work only via HTTPs
- Application: Secrets, keys and certificates must not be stored in application configuration rather on a secrets/key/certficate manager solution.
- RBAC: Controlled/restricted access to the secrets manager.
- Data security: Data ought to be protected during transit and at rest given the the nature of the information and the amount of PII that the system processes and stores.

## Infrastructure

The API will be hosted on Azure using Azure SQL as database.

### Components

| Component | Azure Service | Role |
|-----------|--------------|------|
| API Gateway | Azure API Management (internal mode) | Ingress, rate limiting, mTLS termination from legacy system |
| API Runtime | Azure Container Apps (VNet-integrated) | Hosts the containerized Patient Journal API; no public ingress |
| Database | Azure SQL Database | Persistent PHI/PII storage with TDE and private endpoint |
| Secrets & Keys | Azure Key Vault | Stores JWT signing keys, TLS certificates, DB credentials; accessed via private endpoint + Managed Identity |
| Container Registry | Azure Container Registry | Stores custom container images; access restricted to Managed Identity, no admin account |
| Observability | Azure Monitor + Log Analytics Workspace | Centralised structured logging, alerting, and audit trail |
| Network | Azure Virtual Network (VNet) | Isolates all services; no public endpoints on backend resources |

### Architecture Diagram

```mermaid
flowchart LR
    Legacy["🏥 Legacy System\n(separate network)"]

    subgraph vnet["Azure Virtual Network"]
        direction TB

        subgraph gw["Gateway Subnet"]
            APIM["Azure API Management\n(internal mode)"]
        end

        subgraph app["App Subnet"]
            ACA["Azure Container Apps\nPatient Journal API\n(no public ingress)"]
        end

        subgraph data["Data Subnet — Private Endpoints"]
            SQL["Azure SQL\nDatabase (TDE)"]
            KV["Azure Key Vault"]
        end

        subgraph reg["Registry"]
            ACR["Azure Container\nRegistry"]
        end

        subgraph obs["Observability"]
            LA["Log Analytics\nWorkspace"]
        end
    end

    Legacy -->|"mTLS / HTTPS\n(private network)"| APIM
    APIM -->|"HTTPS (internal VNet)"| ACA
    ACA -->|"Private Endpoint\n(Managed Identity)"| SQL
    ACA -->|"Private Endpoint\n(Managed Identity)"| KV
    ACA -->|"Managed Identity\n(image pull)"| ACR
    ACA -->|"Diagnostic logs"| LA
    APIM -->|"Access logs"| LA
```

### Key Security Controls per Layer

| Layer | Control |
|-------|---------|
| Network | All backend resources behind VNet; private endpoints for SQL and Key Vault; no public IPs on Container Apps |
| Ingress | APIM in internal mode; mTLS with the legacy system; rate limiting and request validation at gateway |
| Identity | Managed Identity used for all service-to-service auth (no static credentials); least-privilege RBAC per service |
| Secrets | Azure Key Vault with private endpoint; no hardcoded secrets in images or config; automatic rotation policy |
| Data at rest | Azure SQL TDE (customer-managed key in Key Vault); AES-GCM for application-layer encryption of sensitive fields |
| Data in transit | TLS 1.2/1.3 enforced at all hops; mTLS evaluated for Container Apps ↔ SQL internal channel |
| Container supply chain | ACR with image signing; Managed Identity pull (admin account disabled); minimal base images |
| Observability | Centralised Log Analytics; structured JSON logs; PHI fields masked before logging |