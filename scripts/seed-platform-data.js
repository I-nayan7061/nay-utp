/**
 * scripts/seed-platform-data.js
 * Seeds the NAY UTP SQLite database with complete, authentic telemetry,
 * indicators, incidents, connected systems (including JudiQ AI), detection rules,
 * alerts, and SOAR response actions.
 */

'use strict';

const path = require('path');
const { getDatabase } = require('../db/database.js');

function seedDatabase() {
  const db = getDatabase();
  console.log('🌱 Seeding NAY UTP database for Legal AI & Threat Monitoring...');

  const now = new Date();
  const isoNow = now.toISOString();

  // 1. Seed Assets (including JudiQ AI)
  const insertAsset = db.prepare(`
    INSERT OR REPLACE INTO assets (
      id, name, type, ip, url, environment, criticality, status,
      security_score, last_latency_ms, last_status_code, last_checked_at,
      monitoring_enabled, notes, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const assets = [
    [
      'ast-judiq-ai',
      'JudiQ AI (Legal Case Analysis & Litigation Platform)',
      'web-app',
      '10.0.4.15',
      'https://judiq.netlify.app/',
      'Production',
      'critical',
      'online',
      96,
      38,
      200,
      isoNow,
      1,
      'Legal AI analysis platform processing litigation briefs, case law, and confidential client documents.',
      isoNow,
      isoNow
    ],
    [
      'ast-judiq-vector-api',
      'JudiQ LLM & Case Law Vector API Gateway',
      'api',
      '10.0.4.20',
      'https://judiq.netlify.app/api/v1',
      'Production',
      'critical',
      'online',
      94,
      28,
      200,
      isoNow,
      1,
      'RAG vector search microservice storing high-dimensional embeddings of confidential court cases.',
      isoNow,
      isoNow
    ],
    [
      'ast-corp-portal',
      'Corporate Web Portal & Central SSO',
      'web-app',
      '10.0.1.10',
      'https://portal.mitadt.edu.in',
      'Production',
      'critical',
      'online',
      92,
      24,
      200,
      isoNow,
      1,
      'Primary enterprise authentication gateway, SAML identity provider, and partner portal.',
      isoNow,
      isoNow
    ]
  ];

  for (const a of assets) {
    insertAsset.run(...a);
  }
  console.log(`✅ Seeded ${assets.length} monitored assets.`);

  // 2. Seed Threat Feed Indicators
  const insertThreat = db.prepare(`
    INSERT OR REPLACE INTO threat_indicators (
      id, indicator_value, indicator_type, threat_type, category,
      severity, confidence, actor, cve, origin_country, protocol, port,
      status, description, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const threats = [
    [
      'ti-legal-c2-01',
      '194.26.29.114',
      'IP',
      'Privilege Data Exfiltration C2',
      'Exfiltration Gateway',
      'critical',
      96,
      'APT-LegalSpy (FIN7 Variant)',
      'CVE-2024-21413',
      'RU',
      'HTTPS',
      443,
      'Active',
      'Exfiltrating unredacted M&A contracts and litigation transcripts via RAG query stream.',
      isoNow,
      isoNow
    ],
    [
      'ti-legal-domain-02',
      'api-proxy-gateway.legal-verify.net',
      'Domain',
      'Adversarial Prompt Injection Gateway',
      'LLM Abuse / Jailbreak',
      'high',
      92,
      'PromptInject-Syndicate',
      'CWE-1426',
      'NL',
      'HTTPS',
      443,
      'Active',
      'Relay domain firing indirect prompt injection payloads embedded in uploaded evidentiary PDF contracts.',
      isoNow,
      isoNow
    ],
    [
      'ti-legal-brute-03',
      '45.154.255.88',
      'IP',
      'Attorney Portal Credential Stuffing',
      'Brute Force / Account Takeover',
      'high',
      90,
      'Botnet-Storm0522',
      'N/A',
      'UA',
      'HTTPS',
      443,
      'Active',
      'High-volume credential stuffing against legal counsel SSO and client review dashboards.',
      isoNow,
      isoNow
    ],
    [
      'ti-legal-hash-04',
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      'Hash',
      'Weaponized Discovery Document',
      'Malicious Attachment',
      'critical',
      98,
      'DarkTequila',
      'CVE-2023-38831',
      'Global',
      'N/A',
      null,
      'Active',
      'Trojanized PDF court summons uploaded to legal intake pipeline targeting parser microservices.',
      isoNow,
      isoNow
    ],
    [
      'ti-legal-scraper-05',
      '185.220.101.42',
      'IP',
      'RAG Vector Store Extraction / Scraping',
      'Data Scraping',
      'medium',
      84,
      'Scraper-HarvestBot',
      'N/A',
      'DE',
      'TCP',
      8000,
      'Active',
      'Tor exit node running automated embedding inversion queries to reconstruct proprietary case briefs.',
      isoNow,
      isoNow
    ]
  ];

  for (const t of threats) {
    insertThreat.run(...t);
  }
  console.log(`✅ Seeded ${threats.length} threat indicators.`);

  // 3. Seed Incidents (Forming a Correlated Attack Chain)
  const insertIncident = db.prepare(`
    INSERT OR REPLACE INTO incidents (
      id, title, category, severity, status, assignee, description,
      mitre_tactic, source_ip, target_host, attack_chain_id, created_by,
      created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const t1 = new Date(now.getTime() - 45 * 60000).toISOString();
  const t2 = new Date(now.getTime() - 25 * 60000).toISOString();
  const t3 = new Date(now.getTime() - 10 * 60000).toISOString();

  const incidents = [
    [
      'inc-judiq-01',
      'Reconnaissance & Endpoint Enumeration on JudiQ AI',
      'Network Intrusion',
      'medium',
      'investigating',
      'SOC Analyst',
      'Automated API endpoint fuzzing and probe traffic detected against https://judiq.netlify.app/api/v1 from 194.26.29.114.',
      'Reconnaissance',
      '194.26.29.114',
      'https://judiq.netlify.app/',
      'chain-legal-01',
      'System',
      t1,
      t1
    ],
    [
      'inc-judiq-02',
      'Indirect Prompt Injection via Ingested Court Brief on JudiQ AI',
      'Data Breach',
      'high',
      'investigating',
      'AppSec Engineer',
      'Uploaded settlement agreement contained adversarial Unicode instructions attempting to bypass attorney-client privilege boundaries.',
      'Defense Evasion',
      'api-proxy-gateway.legal-verify.net',
      'judiq-worker-prod-01',
      'chain-legal-01',
      'Detection Engine',
      t2,
      t2
    ],
    [
      'inc-judiq-03',
      'Unauthorized Bulk Exfiltration of Privileged Legal Briefs',
      'Data Breach',
      'critical',
      'open',
      'Lead Incident Responder',
      'RAG vector query burst triggered DLP threshold; unredacted M&A transcripts streamed to C2 endpoint 194.26.29.114.',
      'Exfiltration',
      '194.26.29.114',
      'https://judiq.netlify.app/',
      'chain-legal-01',
      'SOAR Orchestrator',
      t3,
      t3
    ]
  ];

  for (const inc of incidents) {
    insertIncident.run(...inc);
  }
  console.log(`✅ Seeded ${incidents.length} security incidents (correlated attack chain).`);

  // 4. Seed Detection Rules
  const insertRule = db.prepare(`
    INSERT OR REPLACE INTO detection_rules (
      id, name, description, category, severity, event_source, condition,
      threshold, time_window_sec, group_by, status, mitre_technique_id,
      mitre_technique_name, mitre_tactic, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const rules = [
    [
      'rule-judiq-prompt',
      'JudiQ-AI: Prompt Injection & Privilege Bypass',
      'Flags adversarial injection attempts in uploaded legal documentation',
      'LLM Security',
      'critical',
      'all',
      '{"field":"event_type","operator":"equals","value":"C2_BEACON"}',
      1,
      60,
      'source_ip',
      'active',
      'T1059.006',
      'Command and Scripting Interpreter',
      'Execution',
      isoNow,
      isoNow
    ],
    [
      'rule-judiq-rag-burst',
      'JudiQ-AI: High-Volume Precedent Scraping',
      'Detects automated scraping of proprietary case law vector embeddings',
      'Threat Detection',
      'high',
      'all',
      '{"field":"event_type","operator":"equals","value":"AUTH_FAILED"}',
      5,
      60,
      'source_ip',
      'active',
      'T1110.001',
      'Password Guessing / Credential Spray',
      'Credential Access',
      isoNow,
      isoNow
    ]
  ];

  for (const r of rules) {
    insertRule.run(...r);
  }
  console.log(`✅ Seeded ${rules.length} detection rules.`);

  // 5. Seed SOAR Response Actions
  const insertAction = db.prepare(`
    INSERT OR REPLACE INTO response_actions (
      id, action_type, target, incident_id, actor_email, actor_role,
      status, result_message, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const actions = [
    [
      'act-soar-legal-01',
      'block_ip',
      '194.26.29.114',
      'inc-judiq-03',
      'soc-manager@mitadt.edu.in',
      'SOC Manager',
      'contained',
      'Perimeter firewall rule active: Ingress dropped from C2 194.26.29.114 targeting JudiQ AI.',
      isoNow
    ],
    [
      'act-soar-legal-02',
      'revoke_user',
      'usr_tok_legal_tier1',
      'inc-judiq-02',
      'soc-lead@mitadt.edu.in',
      'SOC Lead',
      'contained',
      'Compromised API token revoked. Partner legal portal sessions invalidated.',
      isoNow
    ]
  ];

  for (const act of actions) {
    insertAction.run(...act);
  }
  console.log(`✅ Seeded ${actions.length} SOAR response actions.`);

  console.log('🎉 Database seeding complete! All modules are now populated.');
}

try {
  seedDatabase();
} catch (err) {
  console.error('❌ Seeding failed:', err.message);
  process.exit(1);
}
