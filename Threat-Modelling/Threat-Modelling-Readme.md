# Threat Modelling with STRIDE — Three-Scenario Analysis

A structured threat modelling exercise applying the **STRIDE** methodology across three systems of increasing complexity: a user authentication system, a third-party API integration (e-commerce), and a microservices-based healthcare application. Each scenario includes a Data Flow Diagram built in OWASP Threat Dragon, identified threats mapped to STRIDE categories, mitigations grounded in OWASP Top 10 / NIST 800-53 / ISO 27001, and — for Scenario 3 — a full attack chain analysis and prioritised remediation plan.

---

## Table of Contents

- [Methodology](#methodology)
- [Scenario 1 — User Authentication System](#scenario-1--user-authentication-system)
- [Scenario 2 — Third-Party API Integration](#scenario-2--third-party-api-integration)
- [Scenario 3 — Microservices Healthcare Application](#scenario-3--microservices-healthcare-application)
- [Cross-Scenario Observations](#cross-scenario-observations)
- [Threat Dragon Model Files](#threat-dragon-model-files)

---

## Methodology

**STRIDE** classifies threats across six categories:

| Category | Description |
|---|---|
| **S**poofing | Impersonating another user or system |
| **T**ampering | Unauthorised modification of data |
| **R**epudiation | Denying an action without a verifiable audit trail |
| **I**nformation Disclosure | Exposing data to unauthorised parties |
| **D**enial of Service | Making a system unavailable |
| **E**levation of Privilege | Gaining capabilities beyond what is authorised |

For each scenario, the process was:
1. Define system components and trust boundaries
2. Draw a Level-1 DFD in OWASP Threat Dragon
3. Enumerate threats at each trust boundary crossing and process
4. Map each threat to a STRIDE category and assess severity
5. Propose mitigations referencing OWASP, NIST 800-53, or ISO 27001 controls

---

## Scenario 1 — User Authentication System

### System Overview

A simple web application authentication flow with four components across two trust boundaries:

```
[Public Internet]
    └── User (browser)
          │ HTTPS Login Request
          ▼
[DMZ / Application Boundary]
    └── Web Server (validates input, coordinates session)
          │ SQL/TLS Credential Lookup
          ▼
[Internal Network]
    ├── Session Manager (creates / validates / expires tokens)
    └── User Database (stores usernames + hashed passwords)
```

Trust boundaries:
- **Boundary A**: Public internet ↔ Web Server (HTTPS)
- **Boundary B**: Web Server ↔ Internal Network (Session Manager + DB not directly reachable)

### Identified Threats

| Threat | STRIDE | Description | Mitigation |
|---|---|---|---|
| **Credential Brute-Force** | Spoofing | No account lockout or MFA — automated tools (Hydra, Burp Intruder) can systematically guess passwords against the login endpoint | Account lockout / exponential back-off after N failures; rate-limiting at reverse proxy; CAPTCHA; MFA |
| **Session Token Theft via XSS** | Tampering | If the app is XSS-vulnerable and cookies lack `HttpOnly`, an attacker reads `document.cookie` and hijacks the session without needing credentials | `HttpOnly` + `Secure` flags on all cookies; strict CSP; server-side input sanitisation and output encoding |
| **SQL Injection on Credential Lookup** | Information Disclosure | Concatenated SQL queries allow payloads like `' OR '1'='1` to bypass authentication or dump the entire user table | Parameterised queries / prepared statements everywhere; least-privilege DB account (SELECT only on necessary tables); WAF |
| **Missing Audit Logging** | Repudiation | Without tamper-evident logs of login events, attackers can operate without forensic trace; malicious insiders can deny actions | Centralised, immutable audit logging (timestamp, IP, username, outcome, session ID); remote syslog / SIEM; cryptographic log integrity |

---

## Scenario 2 — Third-Party API Integration

### System Overview

An e-commerce platform split into two trust zones:

```
[Internal Platform]
    ├── Frontend (HTTPS to customer)
    ├── Backend Server (API key mgmt, order processing)
    └── Transaction Database (payment results, order history)

[External Third-Party Services]
    ├── Payment Gateway (REST + API key auth)
    └── Email Service (HTTPS/SMTP order confirmations)
```

Key data flows: customer order → frontend → backend → payment gateway (REST + API key) → webhook response → transaction DB → email service → customer.

### Identified Threats

| Threat | STRIDE | Severity | Description | Mitigation |
|---|---|---|---|---|
| **API Key Exposure** | Spoofing | High | Hardcoded API keys in source or config leak via repo commits, container inspection, or env var disclosure — stolen key lets attacker impersonate the platform at the gateway | Secrets manager (HashiCorp Vault / AWS Secrets Manager); never commit secrets; regular rotation; IP whitelisting at gateway |
| **Payment Data Tampering in Transit** | Tampering | High | Misconfigured or disabled TLS certificate validation enables a MITM attacker to alter transaction amounts or redirect funds | TLS 1.2+ with strict cert validation; disable legacy protocols; certificate pinning; HMAC-sign payment payloads independently of transport |
| **Sensitive Data Leaked via Email Service** | Information Disclosure | Medium | Backend transmits customer PII / order details to a third-party email provider — data leaves organisational control | Data minimisation (order ID + masked last-4 only); Data Processing Agreement (DPA); encrypt sensitive fields before transmission |
| **Fraudulent Webhook Injection** | Spoofing | High | Backend does not verify webhook authenticity — attacker POSTs a crafted "payment successful" event, releasing goods without actual payment | Verify HMAC signature on every inbound webhook; validate transaction ID against internal DB; distinguish sandbox vs. production events |
| **No Rate Limiting on Checkout** | Denial of Service | Medium | Flooding checkout endpoint exhausts API quota with gateway (legitimate users affected) or enables carding attacks at scale | Per-session + per-IP rate limiting; CAPTCHA on anomalous volume; velocity thresholds with gateway; carding pattern alerts |
| **Transaction Non-Repudiation Absence** | Repudiation | Medium | Without cryptographically verifiable records, customers can falsely deny payments or the platform can dispute gateway charges without proof | Immutable timestamped transaction logs in a separate system; include gateway reference ID, amount, currency; retain 5–7 years |

### Trust Boundary Violation Analysis

**Most significant violation:** Backend Server → Email Service

This flow crosses from the internal trust zone into an external third-party zone, carrying customer PII and order details. The security implications:

- **Data sovereignty lost** — once data enters the email provider's infrastructure, the organisation cannot guarantee how it is stored or protected
- **Supply chain risk** — a breach of the email provider directly exposes internally-originated customer data
- **Regulatory liability** — under GDPR Article 28, a Data Processing Agreement is mandatory; without one the organisation is in violation regardless of the provider's behaviour
- **Oversharing** — if the payload contains more than the email template requires (e.g., full card details), the violation compounds

**Mitigation:** Apply data minimisation to all payloads crossing this boundary; enforce a formal DPA; route notifications through a dedicated Notification Microservice that strips sensitive fields before they leave the internal zone.

---

## Scenario 3 — Microservices Healthcare Application

### System Overview

A patient management system with three distinct trust boundaries:

```
[Public Internet]
    └── Patient Browser
          │ HTTPS
          ▼
[DMZ]
    ├── Patient Portal
    └── API Gateway
          │ HTTPS + JWT
          ▼
[Internal Services Network]
    ├── Identity Service ──── Identity DB
    ├── Medical Records Service ──── Medical Records DB
    ├── Appointment Service
    └── Notification Service
          │ SMS/Email Dispatch
          ▼
[External]
    └── SMS/Email Provider
```

Boundary (a): Public Internet → DMZ (only Portal and API Gateway exposed)
Boundary (b): DMZ → Internal Services (JWT-based authorisation + network segmentation)
Boundary (c): Individual services communicate only with direct dependencies via TLS-encrypted SQL

### Identified Threats

| Threat | STRIDE | Severity | Affected Components | Attack Vector | Mitigation |
|---|---|---|---|---|---|
| **JWT Forgery via Weak Signing Secret** | Spoofing | Critical | Identity Service, Medical Records Service | Attacker brute-forces weak HS256 secret, forges tokens with `role: admin`, gains full PHI access | Asymmetric signing (RS256/ES256, 2048-bit minimum); private key in HSM/KMS; short-lived tokens (15 min) with refresh rotation |
| **SQL Injection on Medical Records** | Tampering | Critical | Medical Records Service, DB | Authenticated patient crafts malicious query parameter to read/modify/delete other patients' PHI (HIPAA breach) | Parameterised queries + ORM validation; database activity monitoring; least-privilege DB account; NIST 800-53 SI-10 |
| **Excessive Data Exposure via API Gateway** | Information Disclosure | High | API Gateway, Medical Records Service | Medical Records returns full patient objects when downstream services need only a subset — compromised service exposes unnecessary PHI | Field-level access control + response filtering at gateway; minimum-necessary data contracts; OWASP API3 |
| **Notification Service PHI Leakage** | Information Disclosure | High | Notification Service, SMS/Email Provider | Appointment reminders containing diagnosis-implying context cross the external boundary to a third-party provider | Minimise PHI in notification content; Business Associate Agreements (BAAs) per HIPAA; encrypt at rest and in transit; ISO 27001 A.13.2.3 |
| **BOLA on Patient Portal** | Elevation of Privilege | Critical | Patient Portal, API Gateway, Medical Records Service | Patient A manipulates record ID in URL (`/records/12345` → `/records/12346`) to access Patient B's records if resource ownership is not validated — OWASP API1 | Object-level authorisation at service layer (not just gateway); every retrieval validates JWT subject against resource owner; automated BOLA testing with OWASP ZAP |
| **DoS via API Gateway Flooding** | Denial of Service | High | API Gateway, all internal services | Volumetric DDoS against the single entry point overwhelms all downstream services simultaneously — healthcare unavailability directly affects patient care | WAF + DDoS protection (Cloudflare/AWS Shield) in front of gateway; per-client rate limiting; circuit breakers; horizontal auto-scaling; NIST 800-53 SC-5 |
| **Lateral Movement via Compromised Internal Service** | Elevation of Privilege | Critical | All internal microservices | Compromised Notification Service pivots to Medical Records / Identity Service over unauthenticated internal HTTP | mTLS for all inter-service communication (Istio service mesh); per-service identity; least-privilege service-to-service authorisation; NIST 800-53 SC-8 |
| **Audit Log Tampering / Absence** | Repudiation | High | All services | No tamper-evident logs means PHI access cannot be detected or proven — HIPAA Audit Control violation (45 CFR 164.312(b)) | Immutable SIEM (Splunk/CloudTrail); cryptographic hash-chain log entries; anomalous access alerts; 6-year retention per HIPAA; ISO 27001 A.12.4.1 |
| **OAuth Token Theft via Redirect URI Manipulation** | Spoofing | High | Identity Service, Patient Portal | Loose redirect URI matching enables attacker to craft malicious auth URL — patient's authorisation code redirected to attacker-controlled domain, exchanged for valid access token | Exact-match redirect URI validation; PKCE for public clients; token binding to client IP/user-agent; OWASP API2 |
| **IDOR on Appointment Booking** | Tampering | Medium | Appointment Service, Medical Records Service | Patient manipulates appointment request to reference another patient's ID — Appointment Service reads from Medical Records and may expose scheduling data linked to sensitive conditions | JWT subject validation at Appointment Service layer; row-level DB security; integration tests explicitly verifying cross-patient access rejection; NIST 800-53 AC-3 |

### Attack Chain Analysis

#### Chain 1: OAuth Token Theft → BOLA → Mass PHI Exfiltration

```
Step 1 [Spoofing]
  └── Attacker exploits loose redirect URI matching in Identity Service
  └── Patient visits malicious auth URL → authorisation code sent to attacker
  └── Attacker exchanges code for valid JWT

Step 2 [Elevation of Privilege]
  └── Stolen JWT used to access Medical Records via API Gateway
  └── Attacker iterates patient record IDs in request path
  └── No object-level ownership check → reads records of thousands of patients

Compounded Impact:
  └── Single phishing attack → mass PHI breach
  └── HIPAA reportable breach + potential criminal liability
```

**Breaking the chain:**
- PKCE + exact redirect URI matching → breaks Step 1
- JWT-subject-to-resource-owner validation at Medical Records Service → breaks Step 2
- Either control independently reduces damage; both together prevent the chain entirely

---

#### Chain 2: Supply Chain Compromise → Lateral Movement → Identity Service Takeover

```
Step 1 [Tampering / Initial Access]
  └── Notification Service compromised via supply chain attack or unpatched dependency
  └── Attacker gains foothold inside the internal network

Step 2 [Elevation of Privilege]
  └── Internal HTTP (no mTLS) — attacker pivots:
      Notification Service → Medical Records Service → Identity Service

Step 3 [Full Takeover]
  └── Identity Service compromised
  └── Attacker issues arbitrary JWTs with any role or patient ID
  └── God-mode access to all services and databases
```

**Breaking the chain:**
- mTLS between all internal services (service mesh) → breaks Step 2
- Least-privilege service-to-service authorisation (Notification Service cannot call Medical Records or Identity) → further limits Step 2
- Network micro-segmentation to isolate Notification Service → defence in depth

---

### Prioritised Remediation Plan

| Priority | Action | Rationale | Effort |
|---|---|---|---|
| 1 | Asymmetric JWT signing (RS256) + short token expiry | Critical severity; library config change — low effort, high impact | Low |
| 2 | Object-level authorisation (BOLA) at Medical Records + Appointment Services | Blocks OWASP API1 — most critical access control vulnerability | Medium |
| 3 | mTLS for all inter-service communication via service mesh | Prevents lateral movement after initial compromise; breaks Chain 2 | Medium |
| 4 | Centralised immutable audit logging (SIEM) | HIPAA compliance + incident response foundation | Medium |
| 5 | WAF + rate limiting + DDoS protection at API Gateway | Prevents single-point DoS; cloud-native solutions are low-effort | Low |
| 6 | OAuth exact redirect URI matching + PKCE | Closes token theft vector; config change in Identity Service | Low |
| 7 | PHI minimisation in Notification Service + BAAs with providers | Reduces third-party breach blast radius; legal + code effort | Medium |
| 8 | Parameterised queries + database activity monitoring across all services | Eliminates SQL injection; requires systematic code review | High |

---

## Cross-Scenario Observations

Three recurring lessons emerged across all scenarios:

**1. Trust boundaries are the most important analytical tool.** The majority of high-severity threats arise precisely at points where data crosses from one trust zone to another. Careful boundary definition in the DFD makes these risk points immediately visible — without the DFD, several threats (webhook injection, PHI leakage via email service, notification service lateral movement entry point) would be easy to overlook.

**2. Authentication and authorisation failures consistently represent the highest-severity threats.** JWT forgery, BOLA, and API key exposure appeared across scenarios. The OWASP API Security Top 10 — particularly API1 (BOLA) and API2 (Broken Authentication) — proved consistently applicable across all three system types.

**3. Individually manageable threats compound into catastrophic outcomes.** The Chain 1 analysis (OAuth theft + BOLA = mass PHI breach) and Chain 2 analysis (low-privilege service compromise + no mTLS = full system takeover) illustrate that a security posture addressing each threat in isolation may still be insufficient. Ongoing threat modelling, integrated into the development lifecycle, is essential as systems evolve.

---

## Threat Dragon Model Files

The `models/` directory contains OWASP Threat Dragon JSON files for all three scenarios:

```
models/
├── scenario1_auth_system.json
├── scenario2_api_integration.json
└── scenario3_healthcare_microservices.json
```

To open: load any `.json` file via **File → Open Model** in [OWASP Threat Dragon](https://www.threatdragon.com/) (web or desktop). The DFDs, trust boundaries, and all annotated threats are embedded in the model files and render interactively.

> **Why include the model files?** A static screenshot conveys structure. An interactive Threat Dragon model lets a reviewer click each threat, see its STRIDE classification, and step through mitigations. For a portfolio piece aimed at security researchers or graduate school reviewers, the model file is significantly more informative than an image.

---

## Tools Used

- [OWASP Threat Dragon](https://www.threatdragon.com/) — DFD construction and threat annotation
- STRIDE methodology — threat classification framework
- OWASP Top 10 / OWASP API Security Top 10 — mitigation reference
- NIST 800-53 — control framework reference
- ISO 27001 — information security standard reference
