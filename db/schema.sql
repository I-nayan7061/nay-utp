-- =====================================================================
-- SENTIQ (NAY UTP) — Unified Relational Database Schema (SQLite 3 / node:sqlite)
-- Architecture Phase 2: Relational Data Model & Unified Persistence
-- =====================================================================

PRAGMA foreign_keys = ON;

-- 1. Roles & Permissions (RBAC)
CREATE TABLE IF NOT EXISTS roles (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS permissions (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT
);

CREATE TABLE IF NOT EXISTS role_permissions (
  role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  permission_id TEXT NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
  PRIMARY KEY (role_id, permission_id)
);

-- 2. Users & Sessions
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  full_name TEXT NOT NULL,
  email TEXT UNIQUE NOT NULL,
  organization TEXT NOT NULL,
  role_id TEXT NOT NULL REFERENCES roles(id),
  password_hash TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS user_sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  ip_address TEXT,
  user_agent TEXT,
  status TEXT NOT NULL DEFAULT 'active',
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- 3. Assets & Inventory
CREATE TABLE IF NOT EXISTS assets (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  ip TEXT,
  type TEXT NOT NULL, -- server, network, endpoint, database, cloud
  status TEXT NOT NULL DEFAULT 'online', -- online, warning, critical, offline
  criticality TEXT NOT NULL DEFAULT 'medium', -- low, medium, high, critical
  owner TEXT,
  location TEXT,
  notes TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- 4. Threat Intelligence Sources & Indicators
CREATE TABLE IF NOT EXISTS threat_sources (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  source_type TEXT NOT NULL, -- internal, curated, feed, osint, vendor
  url TEXT,
  confidence_rating REAL DEFAULT 1.0,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS threat_indicators (
  id TEXT PRIMARY KEY,
  indicator_value TEXT NOT NULL,
  indicator_type TEXT NOT NULL, -- IP, IPv6, Domain, Port, URL, Hash (MD5, SHA1, SHA256)
  threat_type TEXT,            -- Command Injection, SQL Injection, C2 Beacon, Brute Force, etc.
  category TEXT,               -- Web Shell / C2, Cobalt Strike C2, Exfiltration Gateway, etc.
  classification TEXT NOT NULL DEFAULT 'unknown', -- known_malicious, suspicious, unknown, known_benign, insufficient_evidence
  severity TEXT NOT NULL DEFAULT 'medium', -- low, medium, high, critical
  confidence INTEGER NOT NULL DEFAULT 85,
  actor TEXT,
  cve TEXT,
  origin_country TEXT,
  protocol TEXT,
  port INTEGER,
  status TEXT NOT NULL DEFAULT 'Active', -- Active, Revoked, Under Investigation
  description TEXT,
  source_id TEXT REFERENCES threat_sources(id) ON DELETE SET NULL,
  first_observed TEXT,
  last_observed TEXT,
  last_enriched TEXT,
  enrichment_sources TEXT,     -- JSON array of provider names/status
  enrichment_data TEXT,        -- JSON object containing provider response details
  stix_id TEXT,                -- Linked STIX 2.1 indicator id
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- 5. Security Events (Telemetry Stream)
CREATE TABLE IF NOT EXISTS security_events (
  id TEXT PRIMARY KEY,
  timestamp TEXT NOT NULL DEFAULT (datetime('now')),
  source TEXT NOT NULL DEFAULT 'simulated', -- auth, sysmon, suricata, firewall, web, manual, simulation
  event_type TEXT NOT NULL,                -- AUTH_SUCCESS, AUTH_FAILED, PORT_SCAN, PROCESS_CREATE, C2_BEACON, etc.
  category TEXT NOT NULL DEFAULT 'General',-- Authentication, Endpoint, Network, Web Application, Threat Intel
  severity TEXT NOT NULL DEFAULT 'low',    -- low, medium, high, critical
  source_ip TEXT,
  dest_ip TEXT,
  source_port INTEGER,
  dest_port INTEGER,
  protocol TEXT,
  username TEXT,
  hostname TEXT,
  target_host TEXT,
  command_line TEXT,
  domain TEXT,
  asset_id TEXT REFERENCES assets(id) ON DELETE SET NULL,
  event_description TEXT,
  raw_payload TEXT,
  normalized_payload TEXT,
  tags TEXT,
  dedup_hash TEXT,
  soar_status TEXT,
  matched_ioc_id TEXT REFERENCES threat_indicators(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- 6. Detection Rules & Alerts
CREATE TABLE IF NOT EXISTS detection_rules (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT,
  category TEXT NOT NULL DEFAULT 'Threat Detection',
  severity TEXT NOT NULL DEFAULT 'medium', -- low, medium, high, critical
  event_source TEXT NOT NULL DEFAULT 'all',
  condition TEXT NOT NULL,                -- Structured AST Condition (JSON or DSL)
  threshold INTEGER NOT NULL DEFAULT 1,
  time_window_sec INTEGER NOT NULL DEFAULT 60,
  group_by TEXT,                          -- source_ip, dest_ip, username, target_host
  status TEXT NOT NULL DEFAULT 'active',   -- active, disabled
  mitre_technique TEXT,
  mitre_technique_id TEXT,                -- T1110.001
  mitre_technique_name TEXT,              -- Password Spraying
  mitre_tactic TEXT,                      -- Credential Access
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS detection_alerts (
  id TEXT PRIMARY KEY,
  rule_id TEXT REFERENCES detection_rules(id) ON DELETE SET NULL,
  rule_name TEXT NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL,                 -- low, medium, high, critical
  confidence INTEGER NOT NULL DEFAULT 85,
  triggering_event_id TEXT REFERENCES security_events(id) ON DELETE SET NULL,
  triggering_event_ids TEXT,              -- JSON array of event IDs
  affected_asset_id TEXT REFERENCES assets(id) ON DELETE SET NULL,
  source_ip TEXT,
  detection_explanation TEXT,             -- Deterministic Explanation
  recommended_actions TEXT,               -- Prescribed Response & Investigation Steps
  status TEXT NOT NULL DEFAULT 'new',     -- new, acknowledged, investigating, escalated, closed, false_positive
  incident_id TEXT REFERENCES incidents(id) ON DELETE SET NULL,
  occurrence_count INTEGER NOT NULL DEFAULT 1,
  details TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- 7. Incidents & Associated Entities
CREATE TABLE IF NOT EXISTS incidents (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  category TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'medium', -- low, medium, high, critical
  status TEXT NOT NULL DEFAULT 'open',     -- open, investigating, contained, resolved, closed
  assignee TEXT,
  description TEXT,
  mitre_tactic TEXT,
  source_ip TEXT,
  target_host TEXT,
  attack_chain_id TEXT,
  created_by TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Many-to-Many: Incidents <-> Assets
CREATE TABLE IF NOT EXISTS incident_assets (
  incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  relationship_type TEXT DEFAULT 'target', -- target, source, compromised, investigated
  PRIMARY KEY (incident_id, asset_id)
);

-- Many-to-Many: Incidents <-> Threat Indicators
CREATE TABLE IF NOT EXISTS incident_indicators (
  incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  indicator_id TEXT NOT NULL REFERENCES threat_indicators(id) ON DELETE CASCADE,
  PRIMARY KEY (incident_id, indicator_id)
);

-- Chronological Incident Timeline
CREATE TABLE IF NOT EXISTS incident_timeline (
  id TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  event_type TEXT NOT NULL, -- created, status_change, assigned, containment, comment_added, alert_correlated
  description TEXT NOT NULL,
  actor TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Incident Analyst Comments
CREATE TABLE IF NOT EXISTS incident_comments (
  id TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  author_name TEXT NOT NULL,
  comment TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Incident Evidence Artifacts
CREATE TABLE IF NOT EXISTS incident_evidence (
  id TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  evidence_type TEXT NOT NULL, -- pcap, log_snippet, memory_dump, hash, file
  description TEXT NOT NULL,
  data TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- 8. Correlation Groups & Relationships
CREATE TABLE IF NOT EXISTS correlation_groups (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  correlation_reason TEXT NOT NULL DEFAULT 'Multi-factor security event correlation',
  mitre_chain TEXT,
  confidence REAL DEFAULT 0.9,
  severity TEXT NOT NULL DEFAULT 'medium',
  shared_indicators TEXT, -- JSON array of shared indicators
  affected_assets TEXT,   -- JSON array of affected asset IDs
  related_event_ids TEXT, -- JSON array of event IDs
  related_alert_ids TEXT, -- JSON array of alert IDs
  incident_id TEXT REFERENCES incidents(id) ON DELETE SET NULL,
  status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS correlation_events (
  correlation_group_id TEXT NOT NULL REFERENCES correlation_groups(id) ON DELETE CASCADE,
  incident_id TEXT REFERENCES incidents(id) ON DELETE CASCADE,
  event_id TEXT REFERENCES security_events(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (correlation_group_id, incident_id, event_id)
);

-- 9. Notifications
CREATE TABLE IF NOT EXISTS notifications (
  id TEXT PRIMARY KEY,
  user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  message TEXT NOT NULL,
  type TEXT NOT NULL DEFAULT 'info', -- info, warning, critical, success
  is_read INTEGER NOT NULL DEFAULT 0,
  link TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- 10. Audit Logging
CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  action TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'info',
  user_id TEXT,
  user_email TEXT,
  user_role TEXT,
  ip_address TEXT,
  details TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- 11. SOAR Response Actions
CREATE TABLE IF NOT EXISTS response_actions (
  id TEXT PRIMARY KEY,
  action_type TEXT NOT NULL, -- block_ip, isolate_host, revoke_user
  target TEXT NOT NULL,
  incident_id TEXT REFERENCES incidents(id) ON DELETE SET NULL,
  actor_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  actor_email TEXT NOT NULL,
  actor_role TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'contained', -- pending_approval, contained, reverted
  result_message TEXT,
  approved_by TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- =====================================================================
-- Phase 4: Threat Intelligence, Vulnerability Management & Risk Models
-- =====================================================================

-- 12. Vulnerabilities (CVE, CVSS v3.1, EPSS & CISA KEV)
CREATE TABLE IF NOT EXISTS vulnerabilities (
  id TEXT PRIMARY KEY,
  cve_id TEXT UNIQUE NOT NULL,
  title TEXT NOT NULL,
  description TEXT,
  affected_product TEXT,
  affected_version TEXT,
  cvss_score REAL DEFAULT 0.0,
  cvss_version TEXT DEFAULT '3.1',
  cvss_severity TEXT DEFAULT 'NONE', -- NONE, LOW, MEDIUM, HIGH, CRITICAL
  cvss_vector TEXT,
  epss_score REAL DEFAULT 0.0,       -- 0.00000 - 1.00000
  epss_percentile REAL DEFAULT 0.0,  -- 0.00000 - 1.00000
  known_exploited INTEGER DEFAULT 0,  -- 1 if on CISA KEV
  cisa_kev_date TEXT,
  remediation_guidance TEXT,
  references_json TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Asset Vulnerabilities Link (with Remediation Status)
CREATE TABLE IF NOT EXISTS asset_vulnerabilities (
  id TEXT PRIMARY KEY,
  asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  vulnerability_id TEXT NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
  remediation_status TEXT NOT NULL DEFAULT 'unpatched', -- unpatched, patching, mitigated, remediated
  port INTEGER,
  service TEXT,
  first_detected TEXT NOT NULL DEFAULT (datetime('now')),
  last_assessed TEXT NOT NULL DEFAULT (datetime('now')),
  remediation_notes TEXT,
  UNIQUE(asset_id, vulnerability_id)
);

-- 13. STIX 2.1 Repository
CREATE TABLE IF NOT EXISTS stix_objects (
  id TEXT PRIMARY KEY,               -- e.g. indicator--..., malware--...
  type TEXT NOT NULL,
  spec_version TEXT NOT NULL DEFAULT '2.1',
  name TEXT,
  description TEXT,
  raw_json TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS stix_relationships (
  id TEXT PRIMARY KEY,               -- e.g. relationship--...
  source_ref TEXT NOT NULL,
  target_ref TEXT NOT NULL,
  relationship_type TEXT NOT NULL,
  confidence INTEGER DEFAULT 85,
  raw_json TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- 14. Asset Risk Assessments (Multi-Factor Explainable Scoring)
CREATE TABLE IF NOT EXISTS asset_risk_assessments (
  id TEXT PRIMARY KEY,
  asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  risk_score REAL NOT NULL,          -- 0.0 to 100.0
  risk_category TEXT NOT NULL,       -- low, medium, high, critical
  factor_scores_json TEXT NOT NULL,  -- JSON object with exact weights & factor values
  scoring_model_version TEXT NOT NULL DEFAULT 'v1.0-weighted',
  explanation TEXT NOT NULL,
  recommended_actions_json TEXT,
  assessed_by TEXT DEFAULT 'system',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- 15. Explainable Security Recommendations (Decision Engine)
CREATE TABLE IF NOT EXISTS security_recommendations (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  recommendation_type TEXT NOT NULL, -- patch, configuration, containment, network_segmentation, credential_rotation
  priority TEXT NOT NULL,            -- low, medium, high, critical
  target_entity_type TEXT NOT NULL,  -- asset, vulnerability, incident, alert, indicator
  target_entity_id TEXT NOT NULL,
  supporting_evidence_json TEXT,
  rationale TEXT NOT NULL,
  expected_benefit TEXT NOT NULL,
  potential_impact TEXT NOT NULL,
  required_authorization TEXT NOT NULL DEFAULT 'analyst', -- analyst, soc-manager, security-admin, ciso
  suggested_steps_json TEXT,
  confidence INTEGER NOT NULL DEFAULT 90,
  status TEXT NOT NULL DEFAULT 'active', -- active, implemented, rejected, superseded
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- 16. Threat Relationships & Attack-Paths (Graph Provenance)
CREATE TABLE IF NOT EXISTS threat_relationships (
  id TEXT PRIMARY KEY,
  source_type TEXT NOT NULL,         -- indicator, event, alert, incident, asset, vulnerability, mitre_technique
  source_id TEXT NOT NULL,
  target_type TEXT NOT NULL,
  target_id TEXT NOT NULL,
  relationship_type TEXT NOT NULL,   -- indicates, triggers, escalates_to, targets, exploits, executes, mitigates
  confidence INTEGER NOT NULL DEFAULT 85,
  evidence_json TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- =====================================================================
-- Phase 5: Controlled Incident Response, SOAR Automation & Remediation
-- =====================================================================

-- 17. Security Playbooks (Versioned IR Playbook Workflows)
CREATE TABLE IF NOT EXISTS playbooks (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL,
  version TEXT NOT NULL DEFAULT '1.0.0',
  trigger_conditions_json TEXT NOT NULL,
  severity_min TEXT NOT NULL DEFAULT 'medium',
  confidence_min INTEGER NOT NULL DEFAULT 80,
  required_inputs_json TEXT,
  workflow_steps_json TEXT NOT NULL,
  recommended_actions_json TEXT NOT NULL,
  approval_requirements_json TEXT NOT NULL,
  execution_conditions_json TEXT,
  verification_conditions_json TEXT,
  failure_handling_json TEXT,
  rollback_instructions_json TEXT,
  is_active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Playbook Execution Runs
CREATE TABLE IF NOT EXISTS playbook_runs (
  id TEXT PRIMARY KEY,
  playbook_id TEXT NOT NULL REFERENCES playbooks(id) ON DELETE CASCADE,
  incident_id TEXT REFERENCES incidents(id) ON DELETE CASCADE,
  alert_id TEXT REFERENCES detection_alerts(id) ON DELETE SET NULL,
  status TEXT NOT NULL DEFAULT 'RUNNING', -- RUNNING, WAITING_APPROVAL, COMPLETED, FAILED, CANCELLED
  current_step_index INTEGER NOT NULL DEFAULT 0,
  steps_state_json TEXT NOT NULL,
  initiated_by TEXT NOT NULL,
  execution_mode TEXT NOT NULL DEFAULT 'simulation', -- simulation, authorized_lab
  start_time TEXT NOT NULL DEFAULT (datetime('now')),
  end_time TEXT,
  summary TEXT
);

-- 18. Action Approvals (Dual-Control & Separation of Duties)
CREATE TABLE IF NOT EXISTS action_approvals (
  id TEXT PRIMARY KEY,
  action_id TEXT NOT NULL REFERENCES response_actions(id) ON DELETE CASCADE,
  requester_id TEXT NOT NULL REFERENCES users(id),
  approver_id TEXT REFERENCES users(id),
  required_role TEXT NOT NULL, -- soc-manager, security-admin, ciso
  status TEXT NOT NULL DEFAULT 'PENDING', -- PENDING, APPROVED, REJECTED, EXPIRED
  rejection_reason TEXT,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  decided_at TEXT
);

-- 19. Remediation Management & Verification Tracking
CREATE TABLE IF NOT EXISTS remediation_tasks (
  id TEXT PRIMARY KEY,
  incident_id TEXT REFERENCES incidents(id) ON DELETE CASCADE,
  alert_id TEXT REFERENCES detection_alerts(id) ON DELETE SET NULL,
  vulnerability_id TEXT REFERENCES vulnerabilities(id) ON DELETE SET NULL,
  asset_id TEXT REFERENCES assets(id) ON DELETE SET NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  recommended_action TEXT NOT NULL,
  assigned_to TEXT,
  assigned_by TEXT,
  priority TEXT NOT NULL DEFAULT 'medium', -- low, medium, high, critical
  status TEXT NOT NULL DEFAULT 'OPEN', -- OPEN, ASSIGNED, IN_PROGRESS, PENDING_VERIFICATION, VERIFIED, REOPENED, CLOSED
  due_date TEXT,
  completed_at TEXT,
  evidence_json TEXT,
  verification_result TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- 20. Security Watchlists
CREATE TABLE IF NOT EXISTS security_watchlists (
  id TEXT PRIMARY KEY,
  item_type TEXT NOT NULL, -- ip, domain, hash, user
  item_value TEXT NOT NULL,
  reason TEXT NOT NULL,
  added_by TEXT NOT NULL,
  source_action_id TEXT REFERENCES response_actions(id) ON DELETE SET NULL,
  expires_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE(item_type, item_value)
);

-- =====================================================================
-- Performance & Query Optimization Indexes
-- =====================================================================
CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
CREATE INDEX IF NOT EXISTS idx_threat_indicators_val ON threat_indicators(indicator_value);
CREATE INDEX IF NOT EXISTS idx_threat_indicators_type ON threat_indicators(indicator_type);
CREATE INDEX IF NOT EXISTS idx_threat_indicators_severity ON threat_indicators(severity);
CREATE INDEX IF NOT EXISTS idx_security_events_created ON security_events(created_at);
CREATE INDEX IF NOT EXISTS idx_security_events_type ON security_events(event_type);
CREATE INDEX IF NOT EXISTS idx_security_events_source_ip ON security_events(source_ip);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents(severity);
CREATE INDEX IF NOT EXISTS idx_incidents_created ON incidents(created_at);
CREATE INDEX IF NOT EXISTS idx_incident_timeline_inc ON incident_timeline(incident_id);
CREATE INDEX IF NOT EXISTS idx_incident_comments_inc ON incident_comments(incident_id);
CREATE INDEX IF NOT EXISTS idx_notifications_read ON notifications(is_read);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at);
CREATE INDEX IF NOT EXISTS idx_response_actions_target ON response_actions(target);
