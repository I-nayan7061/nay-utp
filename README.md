# NAY UTP — Unified Threat Intelligence & Incident Response Platform

<div align="center">

![Platform Status](https://img.shields.io/badge/status-active-success?style=for-the-badge)
![Node Version](https://img.shields.io/badge/node-%3E%3D18.0.0-blue?style=for-the-badge&logo=node.js)
![Architecture](https://img.shields.io/badge/architecture-zero--dependency-brightgreen?style=for-the-badge)
![Security](https://img.shields.io/badge/security-JWT%20HS256%20%7C%20PBKDF2--SHA512-critical?style=for-the-badge)
![Deployment](https://img.shields.io/badge/deploy-Render%20Ready-46e3b7?style=for-the-badge&logo=render)
![Institution](https://img.shields.io/badge/MIT--ADT-School%20of%20Computing-red?style=for-the-badge)

<p align="center">
  <strong>A resilient, centralized cybersecurity platform designed to integrate fragmented security data, automate multi-source threat correlation, and orchestrate immediate incident response workflows across enterprise digital assets.</strong>
</p>

[Live Demo](#-deploying-to-render-rendercom) • [Key Capabilities](#-six-integrated-security-modules) • [System Architecture](#-system-architecture--data-flow) • [Quick Start](#-running-locally) • [Demo Credentials](#-pre-configured-demo-credentials) • [Team](#-project-team--academic-credits)

</div>

---

## 📌 Executive Summary

Modern Security Operations Centers (SOCs) are overwhelmed by siloed security monitoring tools, excessive alert fatigue, delayed threat detection, and cumbersome manual incident response procedures. 

**NAY UTP** (Unified Threat Platform) is an end-to-end, zero-dependency cybersecurity intelligence platform built to bridge the gap between detection and remediation. It centralizes threat telemetry from distributed enterprise assets, evaluates IOCs (Indicators of Compromise) and CVEs in real time, applies heuristic correlation to reconstruct multi-stage attack chains, and provides automated containment orchestration through a cyber-defense dashboard.

---

## 🎯 The Problem & Our Solution

### The Challenge
- **Fragmented Security Telemetry:** Security teams monitor distinct dashboards for firewalls, endpoints, cloud workloads, and identity providers, losing global visibility.
- **Delayed Threat Detection:** Manual triage of high-volume alerts leads to extended Mean Time to Detect (MTTD).
- **Uncoordinated Incident Response:** Lack of automated containment workflows delays Mean Time to Respond (MTTR), allowing lateral movement by attackers.
- **Inconsistent Security Posture:** Disconnected asset inventories make it difficult to determine asset criticality and associated threat exposure.

### The NAY UTP Solution
- **Unified Data Fabric:** Consolidates raw telemetry, network feeds, and endpoint logs into a normalized intelligence layer.
- **Real-Time Detection Engine:** Dynamic anomaly scoring and customizable, rule-based detection logic executed in real time.
- **Automated Correlation Engine:** Graph-based temporal correlation identifying multi-asset coordinated attacks and attack chains (3+ correlated events within a 1-hour window).
- **Incident Response Orchestration:** One-click active response capabilities (Host Isolation, Malicious IP Blocking, Token Revocation, Artifact Quarantine).
- **Adaptive Asset Risk Scoring:** Live risk scoring based on vulnerability metrics and active threat associations.

---

## 🛡️ Six Integrated Security Modules

NAY UTP provides a modular SOC workspace with 6 core functional modules:

| # | Module | Core Functionality | Key Metrics / Capabilities |
|---|---|---|---|
| **1** | **Executive Overview** | Real-time SOC command dashboard | Active threat counter, Critical incident tracker, Monitored asset count, MTTD/MTTR analytics, and historical threat trend graphs. |
| **2** | **Threat Intelligence Feed** | Global threat stream & vulnerability tracking | Real-time IOC ingestion (IPs, hashes, domains), CVE mappings, actor attribution, confidence scoring, and threat classification (Ransomware, APT, Zero-Day). |
| **3** | **Detection Engine** | Anomaly detection & rule governance | Dynamic anomaly evaluation, customizable security detection rules (thresholds, patterns, severity flags), and categorized detection timelines. |
| **4** | **Correlation Engine** | Attack chain reconstruction | Multi-source event correlation, temporal event scatter timeline across assets, and automated detection of multi-stage attack vectors. |
| **5** | **Incident Management** | Full incident lifecycle management (CRUD) | SLA tracking, incident severity classification (Critical, High, Medium, Low), investigator assignments, audit logs, and response orchestration playbooks. |
| **6** | **Asset Visibility** | Enterprise attack surface inventory | Device discovery, categorization (Endpoints, Servers, Cloud Instances, Gateways, Databases), OS tracking, and dynamic risk scoring based on active incident links. |

---

## 🏗️ System Architecture & Data Flow

NAY UTP adopts a decoupled, event-driven data flow that processes events from initial ingestion to defensive orchestration:

```
┌────────────────────────────────────────────────────────────────────────┐
│                        DATA INGESTION LAYER                            │
│     Syslog · Network Flow · Cloud Telemetry · Endpoint Logs · IOCs    │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│                     NORMALIZED DATA FABRIC LAYER                       │
│    Data Validation · JSON Normalization · Indexed Client Storage       │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
                  ┌─────────────────┴─────────────────┐
                  ▼                                   ▼
┌───────────────────────────────────┐   ┌────────────────────────────────┐
│         DETECTION ENGINE          │   │       ASSET INVENTORY          │
│   • Pattern Matching Rules        │   │   • Host & Service Discovery   │
│   • Anomaly Scoring Algorithms    │   │   • Vulnerability Indexing     │
│   • Threshold Crossings           │   │   • Dynamic Asset Risk Scoring │
└─────────────────┬─────────────────┘   └───────────────┬────────────────┘
                  │                                     │
                  └─────────────────┬───────────────────┘
                                    │
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│                   CORRELATION & ATTACK CHAIN ENGINE                    │
│   • Temporal Window Analysis (Events within 1-Hour Windows)            │
│   • Cross-Asset Event Correlation & Graph Linkage                      │
│   • Multi-stage Kill Chain Synthesis                                   │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
                  ┌─────────────────┴─────────────────┐
                  ▼                                   ▼
┌───────────────────────────────────┐   ┌────────────────────────────────┐
│       INCIDENT MANAGEMENT         │   │     RESPONSE ORCHESTRATION     │
│   • Severity Triaging (P1–P4)     │   │   • Host Network Isolation     │
│   • Owner & Status Assignment     │   │   • Firewall IP Block Action   │
│   • Audit Logging & SLA Tracking  │   │   • Token Revocation           │
└─────────────────┬─────────────────┘   └───────────────┬────────────────┘
                  │                                     │
                  └─────────────────┬───────────────────┘
                                    │
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│             UNIFIED DASHBOARD & ROLE-BASED INTERFACE (RBAC)            │
│     Executive Overview · Analyst Workbench · Admin Governance (CISO)    │
└────────────────────────────────────────────────────────────────────────┘
```

---

## 🔒 Enterprise Security Architecture & Access Control

NAY UTP features a multi-tiered security defense architecture implemented natively:

- **RFC 7519 JSON Web Token (JWT) Engine:**
  - Standard HMAC-SHA256 (`HS256`) signed access tokens.
  - Short-lived Access Tokens (15 minutes) with automatic silent client refresh.
  - Long-lived Rotating Refresh Tokens (7 days, single-use token rotation preventing replay attacks).
  - Server-side JTI token revocation blacklist.
- **Salted Key Derivation (PBKDF2-SHA512):**
  - Passwords hashed using PBKDF2 with **100,000 iterations**, a cryptographically random **32-byte salt**, and SHA-512 digest.
  - Constant-time verification (`crypto.timingSafeEqual`) to prevent side-channel timing attacks.
- **Stateful Session Management & Remote Kill Switch:**
  - Active session registry tracking IP, user-agent device, creation time, and last active timestamp.
  - Device management panel enabling users and administrators to remotely revoke active sessions from other devices.
- **Defense-in-Depth & Rate Limiting:**
  - Per-IP sliding-window rate limiting on all endpoints.
  - Account lockout after 5 consecutive failed login attempts with progressive cooldown.
  - Cookie security flags: `HttpOnly; SameSite=Strict; Secure`.
- **Role-Based Access Control (RBAC):**
  - Fine-grained role hierarchy (`analyst`, `soc-manager`, `security-admin`, `ciso`).
  - Restricts critical operations (e.g., audit log access, global rule definitions) to authorized personnel.
- **Tamper-Evident Security Audit Trail:**
  - Real-time logging of authentication events (`LOGIN_SUCCESS`, `LOGIN_FAILED`, `SESSION_REVOKED`, `PASSWORD_CHANGED`).
  - Dedicated Audit Trail Explorer for Security Admins and CISOs.
- **Hardened Security Headers:**
  - `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `X-XSS-Protection`, `Strict-Transport-Security`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`.
- **Zero Third-Party Node Vulnerabilities:**
  - Built 100% on native Node.js standard libraries (`crypto`, `http`, `fs`, `path`, `url`), avoiding supply-chain risks.

---

## 🔑 Pre-configured Demo Credentials

For academic review, evaluation, and live demonstration, the platform includes 4 pre-configured enterprise personas:

| Role | Name | Email Address | Password | Permissions & Scope |
|---|---|---|---|---|
| **SOC Analyst** | Aarav Sharma | `analyst@nayutp.com` | `Demo@1234` | Incident triage, threat analysis, detection feed review |
| **SOC Manager** | Priya Verma | `manager@nayutp.com` | `Demo@1234` | Incident escalation, assignment, correlation monitoring |
| **Security Admin** | Rohan Deshmukh | `admin@nayutp.com` | `Demo@1234` | Rule configuration, asset registration, system governance |
| **CISO** | Dr. Vikram Malhotra | `ciso@nayutp.com` | `Demo@1234` | High-level risk visibility, executive audit, policy control |

*(You can also create custom accounts at any time via the registration portal.)*

---

## 💻 Running Locally

### Prerequisites
- [Node.js](https://nodejs.org/) version 18.0.0 or higher.
- Modern web browser (Chrome, Edge, Firefox, or Safari).

### Method 1: One-Click Launch (Windows)
Double-click `start-localhost.bat`. The script will start the server and open your browser automatically at `http://localhost:3000`.

### Method 2: Command Line (Windows, macOS, Linux)
```bash
# 1. Clone the repository
git clone https://github.com/I-nayan7061/nay-utp.git
cd nay-utp

# 2. Start the local server
npm start
```

Open your browser and navigate to:
```
http://localhost:3000
```

To verify the server health check endpoint:
```bash
curl http://localhost:3000/healthz
# Returns: {"status":"healthy","uptime":...}
```

---

## 🚀 Deploying to Render (render.com)

NAY UTP is pre-configured for **zero-configuration continuous deployment** on Render.

### Option 1: Automatic Blueprint Deploy (Recommended)
1. Fork or push this repository to GitHub: `https://github.com/I-nayan7061/nay-utp`.
2. Open your [Render Dashboard](https://dashboard.render.com).
3. Click **New +** → **Blueprint**.
4. Connect your `nay-utp` repository.
5. Render reads [`render.yaml`](render.yaml) automatically:
   - **Environment:** `Node`
   - **Plan:** `Free`
   - **Health Check Path:** `/healthz`
   - **Start Command:** `npm start`
6. Click **Apply**. Your platform will be live on an `onrender.com` domain in under 2 minutes.

### Option 2: Manual Web Service Setup
1. In Render Dashboard, click **New +** → **Web Service**.
2. Connect your repository.
3. Configure:
   - **Runtime:** `Node`
   - **Build Command:** `npm install` *(runs instantly - no dependencies)*
   - **Start Command:** `npm start`
   - **Health Check Path:** `/healthz`
4. Click **Deploy Web Service**.

---

## 📁 Repository Structure

```
nay-utp/
├── NAY/                                 # Platform Frontend Core
│   ├── index.html                       # High-impact landing page & overview
│   ├── login.html                       # Secure authentication portal
│   ├── register.html                    # User registration & organization setup
│   ├── dashboard.html                   # Unified SOC workspace & multi-module UI
│   └── assets/
│       ├── css/
│       │   ├── global.css               # Design tokens, variables & base UI components
│       │   ├── landing.css              # Cyber-themed landing animations & layout
│       │   ├── auth.css                 # Login & registration authentication styles
│       │   └── dashboard.css            # SOC dashboard, cards, modals & status styles
│       └── js/
│           ├── auth.js                  # SHA-256 Web Crypto authentication & lockout logic
│           ├── dashboard.js             # Shell router, tab management & global UI events
│           ├── overview.js              # Command overview KPIs & Chart.js visualizations
│           ├── threat-feed.js           # Threat intelligence ingestion & filtering
│           ├── detection.js             # Anomaly engine & custom detection rules
│           ├── correlation.js           # Multi-asset timeline & attack chain synthesis
│           ├── incidents.js             # Full incident lifecycle & response playbooks
│           ├── assets-module.js         # Asset inventory & dynamic risk calculation
│           └── settings.js              # Profile management & JSON backup export/import
├── server.js                            # Production-hardened, zero-dependency Node HTTP server
├── render.yaml                          # Infrastructure-as-code blueprint for Render
├── package.json                         # Project specifications & runtime requirements
├── .gitignore                           # Git ignore rules for media, logs, and artifacts
├── start-localhost.bat                  # One-click Windows development launcher
└── README.md                            # Comprehensive project documentation
```

---

## 👥 Project Team & Academic Credits

Developed under the **Department of Computer Science & Engineering**, **MIT School of Computing, MIT-ADT University, Pune, India** as part of the Capstone Project (Group **TY-CS-118**).

### Team Members
- **Nayan Solanki** — *Team Lead* (Architecture, Threat Intelligence & Detection Engine)
- **Vansh Gupta** — *Core Developer* (Incident Management & Correlation Engine)
- **Atharva Patre** — *Core Developer* (Asset Visibility & Dashboard UI/UX Engineering)
- **Saurav Kumar** — *Core Developer* (Authentication Security, Cryptography & Platform Integration)

### Faculty Guide
- **Prof. Vikas More** — *Faculty Guide & Academic Supervisor*  
  Department of Computer Science & Engineering, MIT School of Computing, MIT-ADT University, Pune

---

## 📜 License

This project is licensed under the **ISC License** — see the [package.json](package.json) file for details.
