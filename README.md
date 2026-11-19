# NAY UTP (SENTIQ) — Unified Threat Intelligence, Anticipation & Incident Response Platform

<div align="center">

![Platform Status](https://img.shields.io/badge/status-active-success?style=for-the-badge)
![Node Version](https://img.shields.io/badge/node-%3E%3D18.0.0-blue?style=for-the-badge&logo=node.js)
![Database](https://img.shields.io/badge/database-SQLite%203%20(WAL%20Mode)-003B57?style=for-the-badge&logo=sqlite)
![Framework](https://img.shields.io/badge/framework-MITRE%20ATT%26CK%20v14-orange?style=for-the-badge)
![Security](https://img.shields.io/badge/security-Zero--Trust%20RBAC%20%2B%20PBKDF2-critical?style=for-the-badge)
![Deployment](https://img.shields.io/badge/deploy-Render%20Ready-46e3b7?style=for-the-badge&logo=render)
![Institution](https://img.shields.io/badge/MIT--ADT-School%20of%20Computing-red?style=for-the-badge)

<p align="center">
  <strong>An enterprise-grade, zero-dependency autonomous cybersecurity intelligence platform integrating multi-source event telemetry, AST-driven detection, STIX 2.1 threat intelligence, graph-based attack path anticipation, and controlled SOAR remediation.</strong>
</p>

[Executive Summary](#-executive-summary) • [Core Modules](#-integrated-soc-dashboard-modules) • [System Architecture](#-seven-phase-system-architecture) • [API Reference](#-unified-rest-api-reference) • [Quick Start](#-quick-start--local-setup) • [Demo Credentials](#-pre-configured-demo-personas) • [Team](#-project-team--academic-credits)

</div>

---

## 📌 Executive Summary

Modern Security Operations Centers (SOCs) face escalating challenges: fragmented telemetry across disconnected security tools, alert fatigue from uncontextualized alarms, delayed detection resulting in extended Mean Time to Detect (MTTD), and disjointed manual workflows that slow Mean Time to Respond (MTTR).

**NAY UTP (SENTIQ)** is an autonomous, full-stack cybersecurity defense and response platform developed at **MIT School of Computing, MIT-ADT University**. The platform provides an end-to-end operational pipeline that normalizes raw telemetry, evaluates threats with an Abstract Syntax Tree (AST) detection rule engine, enriches IOCs with MITRE ATT&CK® v14 and STIX 2.1 frameworks, anticipates emerging attack paths using predictive heuristics, and executes controlled, verifiable SOAR playbooks.

---

## 🛡️ Integrated SOC Dashboard Modules

NAY UTP features a unified, dark-themed SOC command center with 8 specialized operational modules:

| # | Module | Route | Operational Scope & Core Capabilities |
|---|---|---|---|
| **1** | **Executive Overview** | `data-module="overview"` | High-level SOC situational awareness: Active threat levels, MTTR/MTTD analytics, asset risk summaries, incident severity charts, and live telemetry feeds via Server-Sent Events (SSE). |
| **2** | **Threat Anticipation** | `data-module="anticipation"` | Predictive cyber defense: Graph-based attack path analysis, probability-weighted breach forecasts, early warning signals, and automated continuous learning feedback loops. |
| **3** | **Detection Engine** | `data-module="detection"` | Real-time threat detection: Abstract Syntax Tree (AST) rule evaluation, sliding-window threshold checks, anomaly scoring, and alert suppression/deduplication. |
| **4** | **Correlation Engine** | `data-module="correlation"` | Cross-telemetry correlation: Multi-factor entity linking (IP, user, asset), temporal scatter plots, and automatic multi-stage attack chain synthesis. |
| **5** | **Incident Management** | `data-module="incidents"` | Full lifecycle incident response (CRUD): SLA timers, evidence locking, investigator assignment, forensic timeline logging, and automated escalation. |
| **6** | **Asset Visibility & Risk** | `data-module="assets"` | Comprehensive enterprise inventory: Endpoints, servers, cloud workloads, network devices, and dynamic CVSS vulnerability risk scoring. |
| **7** | **SOAR Automation** | `data-module="soar"` | Security Orchestration, Automation & Response: Pre-built response playbooks (Host Isolation, Firewall IP Block, Credential Revocation), approval workflows, and automated post-remediation verification. |
| **8** | **Governance & Settings** | `data-module="settings"` | Platform administration: Role-Based Access Control (RBAC), cryptographically audited system logs, JSON state export/import, and database health metrics. |

---

## 🏗️ Seven-Phase System Architecture

The NAY UTP platform was architected across 7 progressive engineering phases:

```
┌────────────────────────────────────────────────────────────────────────┐
│               PHASE 1: SECURITY HARDENING & ZERO-TRUST                │
│    SHA-256 / PBKDF2 Hashing · Strict CSP Headers · Rate Limiting      │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│            PHASE 2: RELATIONAL DATABASE & UNIFIED REST APIS            │
│    SQLite (WAL Mode) · 37 Normalized Tables · Foreign Key Enforced     │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│          PHASE 3: TELEMETRY INGESTION & AST DETECTION ENGINE           │
│   Event Normalizer · AST Rule Condition Evaluator · Sliding Windows    │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│         PHASE 4: THREAT INTEL, MITRE ATT&CK & DYNAMIC RISK             │
│   STIX 2.1 Parser · IOC Enrichment · CVSS Matrix · Asset Risk Engine   │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│           PHASE 5: CONTROLLED INCIDENT RESPONSE & SOAR                 │
│  Playbook Engine · Action Approval Gate · Post-Remediation Verification│
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│           PHASE 6: THREAT ANTICIPATION & CONTINUOUS LEARNING           │
│  Graph Attack Paths · Predictive Forecasts · Heuristic Rule Refinement │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│       PHASE 7: UNIFIED DECISION ORCHESTRATION & OPTIMIZATION           │
│    Autonomous Decision Pipeline · SSE Live Streaming · Unified SOC     │
└────────────────────────────────────────────────────────────────────────┘
```

---

## 🗄️ Relational Database Schema (SQLite WAL)

The platform is powered by an embedded, zero-dependency SQLite architecture configured with **Write-Ahead Logging (WAL)** and foreign key integrity. The relational model spans 37 normalized tables:

- **Identity & RBAC:** `roles`, `permissions`, `role_permissions`, `users`, `user_sessions`.
- **Attack Surface:** `assets`, `vulnerabilities`, `asset_vulnerabilities`, `asset_risk_assessments`.
- **Threat Intelligence:** `threat_sources`, `threat_indicators`, `stix_objects`, `stix_relationships`, `threat_relationships`.
- **Operational Telemetry & Detection:** `security_events`, `detection_rules`, `detection_alerts`.
- **Correlation & Incidents:** `correlation_groups`, `correlation_events`, `incidents`, `incident_assets`, `incident_indicators`, `incident_timeline`, `incident_comments`, `incident_evidence`.
- **SOAR Orchestration:** `playbooks`, `playbook_runs`, `response_actions`, `action_approvals`, `remediation_tasks`.
- **Threat Anticipation & Learning:** `security_watchlists`, `early_warnings`, `predictive_forecasts`, `analyst_feedback`, `rule_improvement_suggestions`.
- **Compliance & Auditing:** `audit_logs`, `notifications`.

---

## 🔌 Unified REST API Reference

The backend exposes an asynchronous RESTful API with SSE real-time streaming:

### 1. Authentication & Identity
- `POST /api/auth/register` — Register new user account.
- `POST /api/auth/login` — Authenticate and issue secure session cookie.
- `POST /api/auth/refresh` — Extend active session lifetime.
- `POST /api/auth/logout` — Invalidate session and destroy auth context.
- `GET /api/auth/me` — Retrieve authenticated user profile and permissions.

### 2. Telemetry & Detection
- `POST /api/telemetry/ingest` — Ingest raw syslog or JSON telemetry batch.
- `GET /api/telemetry` — Query recent normalized security events.
- `POST /api/telemetry/simulate-attack` — Trigger synthetic multi-stage attack scenarios.
- `GET /api/detection/rules` — Retrieve AST detection rules.
- `POST /api/detection/rules` — Deploy a new AST detection rule.
- `POST /api/detection/rules/test` — Validate an AST rule condition against sample events.
- `GET /api/detection/alerts` — Fetch triaged detection alerts.

### 3. Threat Intelligence & Correlation
- `GET /api/threat-intel/feed` — Real-time threat indicator feed.
- `POST /api/threat-intel/lookup` — Query IOC reputation across feeds.
- `GET /api/mitre/tactics` — Retrieve MITRE ATT&CK enterprise tactics.
- `GET /api/mitre/techniques` — Retrieve mapped MITRE ATT&CK techniques.
- `GET /api/correlation/groups` — Inspect correlated attack clusters and timelines.

### 4. Incident Response & SOAR
- `GET /api/incidents` — List security incidents with filtering.
- `POST /api/incidents` — Create or escalate a new incident.
- `POST /api/soar/contain` — Execute containment action (Host Isolation, IP Block, Token Revoke).
- `GET /api/soar/status` — Query playbook execution status and verification state.

### 5. Threat Anticipation & Predictive Analytics
- `GET /api/anticipation/warnings` — Retrieve active early warning signals.
- `POST /api/anticipation/warnings/scan` — Trigger proactive anomaly scan across assets.
- `GET /api/anticipation/attack-paths` — Retrieve graph-modeled attack paths.
- `GET /api/anticipation/predictions` — Fetch statistical threat forecast models.
- `GET /api/stream/events` — Server-Sent Events (SSE) live telemetry stream.

---

## 🔑 Pre-configured Demo Personas

For academic evaluation, faculty review, and demonstration, 4 role-specific accounts are built in:

| Role | Name | Email | Password | Access Scope |
|---|---|---|---|---|
| **SOC Analyst** | Aarav Sharma | `analyst@nayutp.com` | `Demo@1234` | Alert triage, event inspection, incident investigation |
| **SOC Manager** | Priya Verma | `manager@nayutp.com` | `Demo@1234` | Incident assignment, playbook escalation, correlation oversight |
| **Security Admin** | Rohan Deshmukh | `admin@nayutp.com` | `Demo@1234` | Rule management, asset configuration, SOAR approval control |
| **CISO** | Dr. Vikram Malhotra | `ciso@nayutp.com` | `Demo@1234` | Executive dashboard, risk oversight, strategic anticipation |

---

## 💻 Quick Start & Local Setup

### System Requirements
- **Node.js**: `v18.0.0` or higher (tested on Node.js 18, 20, 22).
- **Zero Third-Party Dependencies**: Server runs exclusively using Node.js core modules (`http`, `fs`, `path`, `crypto`, `url`, `events`).

### Method 1: Windows One-Click Launcher
Double-click `start-localhost.bat`. The script initializes the environment, launches the server, and opens your default browser at `http://localhost:3000`.

### Method 2: Standard Terminal
```bash
# 1. Clone repository
git clone https://github.com/I-nayan7061/nay-utp.git
cd nay-utp

# 2. Run database migration (initializes SQLite schema)
npm run db:migrate

# 3. Start production server
npm start
```

Navigate to [http://localhost:3000](http://localhost:3000) in your browser.

Verify system health:
```bash
curl http://localhost:3000/healthz
# Response: {"status":"healthy","uptime":...,"database":"connected"}
```

---

## 🚀 Deploying to Render (render.com)

NAY UTP includes a pre-configured infrastructure blueprint ([`render.yaml`](render.yaml)) for **one-click continuous deployment**:

1. Fork or push this repository to GitHub: `https://github.com/I-nayan7061/nay-utp`.
2. Open your [Render Dashboard](https://dashboard.render.com).
3. Select **New +** → **Blueprint**.
4. Connect the `nay-utp` repository.
5. Render detects [`render.yaml`](render.yaml) automatically:
   - **Environment:** `Node`
   - **Plan:** `Free`
   - **Build Command:** `npm install` *(instant, zero dependencies)*
   - **Start Command:** `npm start`
   - **Health Check Path:** `/healthz`
6. Click **Apply**. Your SOC platform will be live on an `onrender.com` domain within 2 minutes.

---

## 📁 Repository Structure

```
nay-utp/
├── NAY/                                 # Frontend SOC Interface
│   ├── index.html                       # Landing page & platform overview
│   ├── login.html                       # Secure authentication portal
│   ├── register.html                    # User registration & organization setup
│   ├── dashboard.html                   # Unified 8-module SOC command center
│   └── assets/
│       ├── css/
│       │   ├── global.css               # Design system tokens & base elements
│       │   ├── landing.css              # Cyber-themed landing animations
│       │   ├── auth.css                 # Login & registration authentication styles
│       │   └── dashboard.css            # SOC layout, data tables, modals & badges
│       └── js/
│           ├── auth.js                  # Client authentication & session handler
│           ├── dashboard.js             # Shell router, tab management & SSE listener
│           ├── overview.js              # Executive KPIs & Chart.js visualizations
│           ├── anticipation-module.js   # Threat anticipation & attack path visualizer
│           ├── detection.js             # AST rule builder & alert triage
│           ├── correlation.js           # Multi-asset timeline & kill chain graph
│           ├── incidents.js             # Incident lifecycle & evidence repository
│           ├── assets-module.js         # Asset inventory & CVSS vulnerability scoring
│           ├── soar-module.js           # SOAR playbook runner & action approvals
│           ├── threat-feed.js           # STIX 2.1 IOC ingestion & MITRE mapping
│           └── settings.js              # Profile management & system audit logs
├── db/                                  # Database Layer
│   ├── schema.sql                       # 37-table normalized relational schema
│   ├── database.js                      # SQLite connector, WAL mode & connection pool
│   ├── services.js                      # High-level database service operations
│   └── migrate.js                       # Schema migration & table initialization
├── engine/                              # Autonomous Security Intelligence Engines
│   ├── index.js                         # Core engine pipeline orchestrator
│   ├── normalizer.js                    # Telemetry validation & deduplication
│   ├── detectionEngine.js               # AST rule evaluator & sliding window matcher
│   ├── alertManager.js                  # Alert suppression & lifecycle management
│   ├── correlationEngine.js             # Cross-telemetry event correlation
│   ├── threatEnricher.js                # IOC reputation & threat context enrichment
│   ├── mitreAttack.js                   # MITRE ATT&CK v14 tactics & techniques
│   ├── stixParser.js                    # STIX 2.1 bundle validator & parser
│   ├── vulnManager.js                   # CVE & CVSS vulnerability manager
│   ├── riskEngine.js                    # Dynamic asset risk scoring engine
│   ├── soarExecutionEngine.js           # Automated response playbook executor
│   ├── responseLibrary.js               # Containment action definitions
│   ├── verificationEngine.js            # Post-remediation verification checks
│   ├── threatAnticipationEngine.js      # Heuristic early warning & anomaly scanner
│   ├── attackPathEngine.js              # Graph-based lateral movement predictor
│   ├── predictiveAnalyticsEngine.js     # Trend forecasting & probability models
│   ├── continuousLearningEngine.js      # Analyst feedback loop & rule tuning
│   └── decisionOrchestrationEngine.js   # Centralized security decision pipeline
├── server.js                            # Production Node.js server (REST API & SSE)
├── render.yaml                          # Infrastructure blueprint for Render.com
├── package.json                         # Project metadata & runtime scripts
├── .gitignore                           # Git ignore rules for media, logs, and temp data
├── .env.example                         # Environment configuration template
├── start-localhost.bat                  # One-click Windows launch script
└── README.md                            # Comprehensive project documentation
```

---

## 👥 Project Team & Academic Credits

Developed under the **Department of Computer Science & Engineering**, **MIT School of Computing, MIT-ADT University, Pune, India** as part of the Capstone Project (Group **TY-CS-118**).

### Team Members
- **Nayan Solanki** — *Team Lead* (System Architecture, Detection Engine, Threat Anticipation & Decision Orchestration)
- **Vansh Gupta** — *Core Developer* (Incident Management, Correlation Engine & SOAR Automation)
- **Atharva Patre** — *Core Developer* (Asset Visibility, Threat Intelligence & Dashboard UX)
- **Saurav Kumar** — *Core Developer* (Authentication Security, Database Services & Platform Integration)

### Faculty Guide
- **Prof. Vikas More** — *Faculty Guide & Academic Supervisor*  
  Department of Computer Science & Engineering, MIT School of Computing, MIT-ADT University, Pune

---

## 📜 License

This project is licensed under the **ISC License** — see [package.json](package.json) for details.
