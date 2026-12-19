# NAY UTP (SENTIQ) — Unified Threat Intelligence, Anticipation & Incident Response Platform

<div align="center">

![Platform Status](https://img.shields.io/badge/status-active-success?style=for-the-badge)
![Node Version](https://img.shields.io/badge/node-%3E%3D22.5.0-blue?style=for-the-badge&logo=node.js)
![Database](https://img.shields.io/badge/database-SQLite%203%20(WAL%20Mode)-003B57?style=for-the-badge&logo=sqlite)
![Framework](https://img.shields.io/badge/framework-MITRE%20ATT%26CK%20v14-orange?style=for-the-badge)
![Security](https://img.shields.io/badge/security-Zero--Trust%20RBAC%20%2B%20PBKDF2-critical?style=for-the-badge)
![Deployment](https://img.shields.io/badge/deploy-Render%20%26%20Netlify%20Ready-46e3b7?style=for-the-badge&logo=render)
![Platform Type](https://img.shields.io/badge/platform-SIEM%20%7C%20SOAR%20%7C%20TIP-purple?style=for-the-badge)

<p align="center">
  <strong>An enterprise-grade, zero-dependency autonomous cybersecurity intelligence platform integrating multi-source event telemetry, AST-driven detection, STIX 2.1 &amp; OSINT threat intelligence, live endpoint probing, graph-based attack path anticipation, and controlled SOAR remediation.</strong>
</p>

[Executive Summary](#-executive-summary) • [Core Modules](#-integrated-soc-dashboard-modules) • [System Architecture](#-seven-phase-system-architecture) • [API Reference](#-unified-rest-api-reference) • [Quick Start](#-quick-start--local-setup)

</div>

---

## 📌 Executive Summary

Modern Security Operations Centers (SOCs) face escalating challenges: fragmented telemetry across disconnected security tools, alert fatigue from uncontextualized alarms, delayed detection resulting in extended Mean Time to Detect (MTTD), and disjointed manual workflows that slow Mean Time to Respond (MTTR).

**NAY UTP (SENTIQ)** is an autonomous, enterprise-grade cybersecurity defense and unified operations platform engineered for modern Security Operations Centers (SOCs). The platform provides an end-to-end operational pipeline that normalizes heterogeneous telemetry, evaluates threats with a high-throughput Abstract Syntax Tree (AST) detection rule engine, enriches IOCs with MITRE ATT&CK® v14, STIX 2.1, and live OSINT/CISA feeds, probes connected web/system endpoints in real time, anticipates emerging attack paths using predictive heuristics, and executes controlled, verifiable SOAR playbooks.

---

## 🛡️ Integrated SOC Dashboard Modules

NAY UTP features a unified, dark-themed SOC command center with **9 specialized operational modules** in `NAY/dashboard.html`:

| # | Module | Route | Operational Scope & Core Capabilities |
|---|---|---|---|
| **1** | **Executive Overview** | `data-module="overview"` | High-level SOC situational awareness: Active threat levels, MTTR/MTTD analytics, asset risk summaries, incident severity charts, unified intelligence metrics, and live telemetry feeds via Server-Sent Events (SSE). |
| **2** | **Threat Intelligence Feed** | `data-module="threat-feed"` | Live IOC & threat intelligence management: Real-time OSINT/CISA KEV feed synchronization, STIX 2.1 bundle import/export, IOC reputation lookup, and MITRE ATT&CK® tactic/technique mapping. |
| **3** | **Threat Anticipation** | `data-module="anticipation"` | Predictive cyber defense: Graph-based attack path analysis, probability-weighted breach forecasts, early warning signals, proactive recommendations, and continuous learning feedback loops. |
| **4** | **Detection Engine** | `data-module="detection"` | Real-time threat detection: Abstract Syntax Tree (AST) rule evaluation, live rule testing, sliding-window threshold checks, anomaly scoring, and alert triage/deduplication. |
| **5** | **Correlation Engine** | `data-module="correlation"` | Cross-telemetry correlation: Multi-factor entity linking (IP, user, asset), temporal scatter plots, and automatic multi-stage attack chain synthesis. |
| **6** | **Incident Management** | `data-module="incidents"` | Full lifecycle incident response (CRUD): SLA timers, evidence locking, investigator assignment, forensic timeline logging, comments, and automated prioritization. |
| **7** | **Asset Visibility & Risk** | `data-module="assets"` | Comprehensive enterprise inventory: Endpoints, servers, cloud workloads, connected external systems (`liveProber`), and dynamic CVSS vulnerability risk scoring. |
| **8** | **SOAR Automation** | `data-module="soar"` | Security Orchestration, Automation & Response: Pre-built response playbooks (Host Isolation, Firewall IP Block, Credential Revocation), action approval gates, remediation tracking, and post-remediation verification. |
| **9** | **Governance & Settings** | `data-module="settings"` | Platform administration: Profile & session management, Role-Based Access Control (RBAC), cryptographically audited system logs, JSON state export, and system health benchmarks. |

---

## 🏗️ Seven-Phase System Architecture

The NAY UTP platform is architected across 7 progressive engineering phases:

```
┌────────────────────────────────────────────────────────────────────────┐
│               PHASE 1: SECURITY HARDENING & ZERO-TRUST                │
│    SHA-256 / PBKDF2 Hashing · Strict CSP Headers · Rate Limiting      │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│            PHASE 2: RELATIONAL DATABASE & UNIFIED REST APIS            │
│   Node SQLite (WAL Mode) · 38 Normalized Tables · Foreign Key Enforced │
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
│  STIX 2.1 · OSINT Sync · Live Endpoint Prober · CVSS Asset Risk Engine │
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

The platform is powered by an embedded, zero-dependency SQLite architecture built on Node.js native `node:sqlite` (`DatabaseSync`), configured with **Write-Ahead Logging (WAL)** and foreign key integrity (`PRAGMA foreign_keys = ON`). The relational model spans **38 normalized tables** in [`db/schema.sql`](db/schema.sql):

- **Identity & RBAC:** `roles`, `permissions`, `role_permissions`, `users`, `user_sessions`.
- **Attack Surface & Risk:** `assets`, `vulnerabilities`, `asset_vulnerabilities`, `asset_risk_assessments`.
- **Threat Intelligence:** `threat_sources`, `threat_indicators`, `stix_objects`, `stix_relationships`, `threat_relationships`.
- **Operational Telemetry & Detection:** `security_events`, `detection_rules`, `detection_alerts`.
- **Correlation & Incidents:** `correlation_groups`, `correlation_events`, `incidents`, `incident_assets`, `incident_indicators`, `incident_timeline`, `incident_comments`, `incident_evidence`.
- **SOAR Orchestration:** `playbooks`, `playbook_runs`, `response_actions`, `action_approvals`, `remediation_tasks`.
- **Threat Anticipation & Learning:** `security_watchlists`, `early_warnings`, `predictive_forecasts`, `security_recommendations`, `analyst_feedback`, `rule_improvement_suggestions`.
- **Compliance & Auditing:** `audit_logs`, `notifications`.

---

## 🔌 Unified REST API Reference

The backend (`server.js`) exposes an asynchronous RESTful API with Server-Sent Events (SSE) live streaming:

### 1. Authentication, Sessions & Security Governance
- `POST /api/auth/register` — Register a new user account.
- `POST /api/auth/login` — Authenticate and issue secure session cookie.
- `POST /api/auth/refresh` — Extend active session lifetime.
- `POST /api/auth/logout` — Invalidate session and destroy auth context.
- `GET /api/auth/me` — Retrieve authenticated user profile and permissions.
- `POST /api/auth/profile` — Update user profile (role mutation prohibited).
- `GET /api/auth/sessions` / `POST /api/auth/sessions/revoke` — List and revoke active sessions.
- `POST /api/auth/change-password` — Update account password.
- `GET /api/security/audit-logs` / `GET /api/security/status` — RBAC-protected (`security-admin`, `ciso`) audit logs and security posture.

### 2. Telemetry, Events & Detection
- `POST /api/telemetry/ingest` — Ingest raw syslog or JSON telemetry batch (supports `SENSOR_API_KEY` header for forwarder agents).
- `GET /api/telemetry` — Query recent normalized security events.
- `POST /api/telemetry/simulate-attack` — Trigger synthetic multi-stage attack scenarios.
- `GET /api/events` / `GET /api/events/:id` — Inspect stored security events.
- `GET /api/detection/rules` / `POST /api/detection/rules` / `PUT|DELETE /api/detection/rules/:id` — Manage AST detection rules.
- `POST /api/detection/rules/test` — Validate an AST rule condition against sample events.
- `GET /api/detection/alerts` / `GET /api/detection/alerts/:id` / `PUT /api/detection/alerts/:id/status` — Fetch and triage detection alerts.
- `GET /api/stream/events` — Server-Sent Events (SSE) live telemetry stream.

### 3. Threat Intelligence, STIX 2.1 & MITRE ATT&CK
- `GET /api/threat-intel/feed` / `GET /api/threats` — Real-time threat indicator feed.
- `POST /api/threat-intel/lookup` — Query IOC reputation across feeds.
- `POST /api/threats/sync` — Synchronize live global OSINT / CISA threat feeds (`engine/threatFeedSyncer.js`).
- `GET /api/threats/search` / `POST /api/threats` / `GET|PUT|DELETE /api/threats/:id` — Search and manage threat indicators.
- `POST /api/threats/enrich` — Enrich IOCs with threat context.
- `POST /api/stix/import` / `GET /api/stix/export` — Import and export STIX 2.1 bundles.
- `GET /api/mitre/tactics` / `GET /api/mitre/techniques` — Retrieve MITRE ATT&CK® enterprise tactics and techniques.

### 4. Assets, Live Endpoint Probing & Vulnerabilities
- `GET /api/assets` / `POST /api/assets` / `GET|PUT|DELETE /api/assets/:id` — Manage monitored enterprise assets.
- `POST /api/systems/connect` — Onboard and connect an external web application or endpoint for live monitoring.
- `POST /api/assets/:id/probe` — Trigger an immediate live HTTP/TLS/latency probe via `engine/liveProber.js`.
- `GET /api/vulnerabilities` / `POST /api/vulnerabilities` / `POST /api/vulnerabilities/bind` — Manage CVEs and bind vulnerabilities to assets.
- `GET /api/risk/summary` — Dynamic asset risk summary.

### 5. Correlation, Incidents & SOAR
- `GET /api/correlation/groups` / `GET /api/correlation/groups/:id` — Inspect correlated attack clusters and timelines.
- `GET /api/incidents` / `POST /api/incidents` / `GET|PUT /api/incidents/:id` — Manage security incidents.
- `POST /api/incidents/:id/assign` / `POST /api/incidents/:id/comments` / `GET /api/incidents/:id/timeline` — Incident assignment, comments, and forensic timeline.
- `POST /api/incidents/prioritize` — Automated incident prioritization.
- `POST /api/soar/contain` / `GET /api/soar/status` — Execute containment actions and query SOAR status.
- `GET /api/response/playbooks` / `GET /api/response/playbooks/:id` / `POST /api/response/playbooks/run` — Manage and execute SOAR playbooks.
- `GET /api/response/playbook-runs` / `GET /api/response/playbook-runs/:id` — Inspect playbook execution runs.
- `GET|POST /api/response/actions` & `/api/response/actions/:id/(approve|reject|execute|verify|rollback)` — Full response action approval and verification workflow.
- `GET /api/response/approvals` / `GET /api/response/metrics` / `POST /api/response/risk-comparison` — Approval queues, SOAR metrics, and risk comparisons.
- `GET|POST /api/response/remediations` / `GET /api/response/remediations/overdue` / `POST /api/response/remediations/:id/(evidence|verify)` — Remediation task tracking.
- `GET|POST /api/response/watchlists` / `DELETE /api/response/watchlists/:id` — Security watchlist management.

### 6. Threat Anticipation, Continuous Learning & Orchestration
- `GET /api/anticipation/warnings` / `POST /api/anticipation/warnings/scan` / `GET /api/anticipation/metrics` / `PUT /api/anticipation/warnings/:id/status` — Early warning signals and anomaly scans.
- `GET /api/anticipation/attack-paths` / `GET /api/analysis/attack-paths` / `GET /api/analysis/relationships` — Graph-modeled attack paths and entity relationships.
- `GET /api/anticipation/predictions` / `POST /api/anticipation/predictions/forecast` / `GET /api/trends/security` — Predictive threat forecasts and security trends.
- `GET|POST /api/feedback` / `POST /api/feedback/:id/review` — Analyst feedback loop.
- `GET|POST /api/rules/improvements` & `/api/rules/improvements/:id/(replay|review|publish|rollback)` — Heuristic rule refinement lifecycle.
- `GET /api/recommendations/proactive` / `POST /api/recommendations/proactive/generate` / `POST /api/recommendations/proactive/:id/(status|accept)` — Proactive security recommendations.
- `GET /api/anticipation/data-quality` — Telemetry and intelligence data quality metrics.
- `GET /api/lifecycle/stages` / `POST /api/lifecycle/execute-pipeline` / `GET /api/lifecycle/lineage/:entityType/:entityId` — End-to-end lifecycle orchestration and lineage.
- `GET /api/decisions` / `POST /api/decisions/evaluate` / `GET /api/decisions/recommendations` / `POST /api/decisions/generate` / `POST /api/decisions/:id/route-action` — Unified decision engine.

### 7. Dashboard, Workflows, Reports & System Health
- `GET /api/dashboard/summary` / `threat-statistics` / `incident-statistics` / `asset-risk` / `recent-activity` / `unified-intelligence` — Dashboard analytics endpoints.
- `GET /api/workflows/scenarios` / `POST /api/workflows/run-scenario` — Scenario workflow runner.
- `GET /api/reports/executive` / `GET /api/reports/export` / `GET /api/data/export` — Executive reporting and JSON data export.
- `GET /api/notifications` / `POST /api/notifications/:id/read` / `POST /api/notifications/read-all` — Notification management.
- `GET /api/audit-logs` — System audit log queries.
- `GET /api/system/data-integrity` / `POST /api/system/optimize` / `GET /api/system/benchmark` / `GET /api/system/health` — System diagnostics and optimization.
- `GET /healthz` (or `/health`) — Health check endpoint.

---

## 💻 Quick Start & Local Setup

### System Requirements
- **Node.js**: `v22.5.0` or higher (uses Node's built-in `node:sqlite` `DatabaseSync` engine; tested on Node.js 24.x).
- **Zero Third-Party Dependencies**: Server runs exclusively using Node.js built-in modules (`http`, `https`, `fs`, `path`, `crypto`, `url`, `events`, `os`, `node:sqlite`).

### Method 1: Windows One-Click Launchers
- **Batch Launcher:** Double-click [`start-localhost.bat`](start-localhost.bat).
- **PowerShell Launcher:** Run [`start-localhost.ps1`](start-localhost.ps1).

Both scripts check your Node.js installation, start the server on `http://localhost:3000`, and open your default browser.

### Method 2: Standard Terminal
```bash
# 1. Clone repository
git clone https://github.com/I-nayan7061/nay-utp.git
cd nay-utp

# 2. (Optional) Configure environment variables
cp .env.example .env

# 3. Run database migration (initializes SQLite schema & baseline data)
npm run db:migrate

# 4. (Optional) Seed additional demo telemetry, assets & incidents
node scripts/seed-platform-data.js

# 5. Start production server
npm start
```

Navigate to [http://localhost:3000](http://localhost:3000) in your browser.

Verify system health:
```bash
curl http://localhost:3000/healthz
# Response: {"status":"healthy","uptime":...,"database":"connected"}
```

### Real-Time Telemetry Forwarder Agent
Stream live telemetry, host OS sensor metrics, or tail local log files into the platform using [`scripts/live-log-forwarder.js`](scripts/live-log-forwarder.js):
```bash
# Continuous simulated web & security telemetry stream
node scripts/live-log-forwarder.js --mode stream

# Real host OS sensor telemetry (CPU, memory, network)
node scripts/live-log-forwarder.js --mode sensor

# Tail a local log file
node scripts/live-log-forwarder.js --file /path/to/access.log
```

---

## 🚀 Deployment (Render & Netlify)

### Backend + Full-Stack on Render (`render.yaml`)
NAY UTP includes a pre-configured infrastructure blueprint ([`render.yaml`](render.yaml)) for **one-click deployment**:
1. Push this repository to GitHub.
2. Open your [Render Dashboard](https://dashboard.render.com) → **New +** → **Blueprint**.
3. Connect the `nay-utp` repository. Render detects `render.yaml` automatically (`Node` runtime, `npm install`, `npm start`, health check `/healthz`, auto-generated `JWT_SECRET`).
4. Ensure your Render Node version is `>=22.5.0` (e.g., via `NODE_VERSION` env var) so `node:sqlite` is available.

### Frontend + API Proxy on Netlify (`netlify.toml`)
You can optionally host the static frontend (`NAY/`) on Netlify and proxy `/api/*` and `/healthz` to your Render backend using [`netlify.toml`](netlify.toml) and [`NAY/_redirects`](NAY/_redirects):
1. Connect the repository to Netlify (publish directory: `NAY`).
2. Update the target backend URL in `netlify.toml` and `NAY/_redirects` if your Render service URL differs from `https://nay-utp.onrender.com`.

---

## 📁 Repository Structure

```
nay-utp/
├── NAY/                                   # Frontend SOC Interface
│   ├── index.html                         # Landing page & platform overview
│   ├── login.html                         # Secure authentication portal
│   ├── register.html                      # User registration & organization setup
│   ├── dashboard.html                     # Unified 9-module SOC command center
│   ├── _redirects                         # Netlify SPA/API reverse proxy rules
│   └── assets/
│       ├── css/
│       │   ├── global.css                 # Design system tokens & base elements
│       │   ├── landing.css                # Cyber-themed landing animations
│       │   ├── auth.css                   # Login & registration authentication styles
│       │   └── dashboard.css              # SOC layout, data tables, modals & badges
│       └── js/
│           ├── auth.js                    # Client authentication & session handler
│           ├── dashboard.js               # Shell router, tab management & SSE listener
│           ├── platform-seed.js           # Client-side baseline data & fallback helpers
│           ├── overview.js                # Executive KPIs & Chart.js visualizations
│           ├── threat-feed.js             # STIX 2.1 IOC ingestion, OSINT sync & MITRE mapping
│           ├── anticipation-module.js     # Threat anticipation & attack path visualizer
│           ├── detection.js               # AST rule builder & alert triage
│           ├── correlation.js             # Multi-asset timeline & kill chain graph
│           ├── incidents.js               # Incident lifecycle & evidence repository
│           ├── assets-module.js           # Asset inventory, live prober & CVSS scoring
│           ├── soar-module.js             # SOAR playbook runner & action approvals
│           └── settings.js                # Profile management & system audit logs
├── db/                                    # Database Layer
│   ├── schema.sql                         # 38-table normalized relational schema
│   ├── database.js                        # Native node:sqlite connector, WAL mode & migrations
│   ├── services.js                        # High-level database service operations
│   └── migrate.js                         # Schema migration & table initialization
├── engine/                                # Autonomous Security Intelligence Engines
│   ├── index.js                           # Core engine pipeline orchestrator
│   ├── normalizer.js                      # Telemetry validation & deduplication
│   ├── detectionEngine.js                 # AST rule evaluator & sliding window matcher
│   ├── alertManager.js                    # Alert suppression & lifecycle management
│   ├── correlationEngine.js               # Cross-telemetry event correlation
│   ├── threatEnricher.js                  # IOC reputation & threat context enrichment
│   ├── threatFeedSyncer.js                # Live OSINT & CISA KEV feed synchronizer
│   ├── liveProber.js                      # Live HTTP/TLS/latency endpoint prober
│   ├── mitreAttack.js                     # MITRE ATT&CK v14 tactics & techniques
│   ├── stixParser.js                      # STIX 2.1 bundle validator & parser
│   ├── vulnManager.js                     # CVE & CVSS vulnerability manager
│   ├── riskEngine.js                      # Dynamic asset risk scoring engine
│   ├── relationshipEngine.js              # Entity relationship graph builder
│   ├── soarExecutionEngine.js             # Automated response playbook executor
│   ├── playbookEngine.js                  # Playbook definition & step orchestrator
│   ├── responseLibrary.js                 # Containment action definitions
│   ├── verificationEngine.js              # Post-remediation verification checks
│   ├── remediationManager.js              # Remediation task & SLA tracker
│   ├── threatAnticipationEngine.js        # Heuristic early warning & anomaly scanner
│   ├── attackPathEngine.js                # Graph-based lateral movement predictor
│   ├── predictiveAnalyticsEngine.js       # Trend forecasting & probability models
│   ├── proactiveRecommendationEngine.js   # Proactive hardening recommendations
│   ├── continuousLearningEngine.js        # Analyst feedback loop & rule tuning
│   ├── decisionEngine.js                  # Security decision & prioritization engine
│   ├── decisionOrchestrationEngine.js     # Centralized security decision pipeline
│   ├── lifecycleOrchestrator.js           # End-to-end threat lifecycle & lineage
│   ├── explainability.js                  # Explainable AI/heuristic decision rationale
│   ├── historicalAnalyticsEngine.js       # Historical trend & MTTR/MTTD analytics
│   ├── unifiedDashboardEngine.js          # Unified SOC intelligence aggregator
│   ├── reportingEngine.js                 # Executive & compliance report generator
│   ├── scenarioWorkflowRunner.js          # End-to-end attack scenario runner
│   ├── dataQualityEngine.js               # Telemetry & IOC data quality scorer
│   ├── dataConsistencyEngine.js           # Cross-table consistency validator
│   ├── performanceOptimizationEngine.js   # SQLite & pipeline optimization engine
│   └── systemHealthManager.js             # Runtime health & benchmark monitor
├── scripts/                               # Operational & Seeding Scripts
│   ├── live-log-forwarder.js              # Real-time telemetry, sensor & file forwarder
│   └── seed-platform-data.js              # Enterprise baseline data seeder
├── server.js                              # Production Node.js server (REST API & SSE)
├── render.yaml                            # Infrastructure blueprint for Render.com
├── netlify.toml                           # Netlify frontend & API proxy configuration
├── package.json                           # Project metadata & runtime scripts
├── .env.example                           # Environment configuration template
├── .gitignore                             # Git ignore rules
├── start-localhost.bat                    # One-click Windows Batch launch script
├── start-localhost.ps1                    # One-click Windows PowerShell launch script
└── README.md                              # Comprehensive project documentation
```

---

## 📜 License

This project is licensed under the **ISC License** — see [package.json](package.json) for details.
