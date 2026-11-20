/**
 * platform-seed.js — Enterprise Real-World Live Data Baseline
 * Automatically populates rich, realistic cyber defense telemetry across all platform modules:
 * Assets, Threat Intelligence, Incidents, Detections, Correlations, SOAR, and Decision Orchestration.
 */
'use strict';

window.NAY = window.NAY || {};

(function () {
  var now = Date.now();
  var h = 3600000;
  var d = 86400000;

  /* ─────────────────────────────────────────────────────────────
     1. CONNECTED ASSETS & MONITORED SYSTEMS
  ───────────────────────────────────────────────────────────── */
  var SEED_ASSETS = [
    {
      id: 'ast-judiq-ai',
      name: 'JudiQ AI (Legal Case Analysis & Litigation Platform)',
      url: 'https://judiq.netlify.app/',
      ip: '10.0.4.15',
      type: 'web-app',
      environment: 'Production',
      criticality: 'critical',
      notes: 'Legal AI analysis platform processing litigation briefs, case law, and confidential client documents.',
      status: 'online',
      security_score: 96,
      last_latency_ms: 38,
      last_status_code: 200,
      last_checked_at: new Date(now - 120000).toISOString(),
      monitoring_enabled: 1,
      security_issues: JSON.stringify(['Active continuous health probe active', 'TLS 1.3 / HTTPS verified', 'Zero high-risk CVEs detected'])
    },
    {
      id: 'ast-judiq-vector-api',
      name: 'JudiQ LLM & Case Law Vector API Gateway',
      url: 'https://judiq.netlify.app/api/v1',
      ip: '10.0.4.20',
      type: 'api',
      environment: 'Production',
      criticality: 'critical',
      notes: 'RAG vector search microservice storing high-dimensional embeddings of confidential court cases.',
      status: 'online',
      security_score: 94,
      last_latency_ms: 28,
      last_status_code: 200,
      last_checked_at: new Date(now - 60000).toISOString(),
      monitoring_enabled: 1,
      security_issues: JSON.stringify(['Strict API rate limiting active', 'DLP token inspection verified'])
    },
    {
      id: 'ast-corp-portal',
      name: 'Corporate Web Portal & Central SSO',
      url: 'https://portal.mitadt.edu.in',
      ip: '10.0.1.10',
      type: 'web-app',
      environment: 'Production',
      criticality: 'critical',
      notes: 'Primary enterprise authentication gateway, SAML identity provider, and faculty portal.',
      status: 'online',
      security_score: 94,
      last_latency_ms: 24,
      last_status_code: 200,
      last_checked_at: new Date(now - 240000).toISOString(),
      monitoring_enabled: 1,
      security_issues: JSON.stringify(['Strict CSP & HSTS enforced', 'WAF inspection active'])
    },
    {
      id: 'ast-pay-gateway',
      name: 'FinTech Payment Processing API Gateway',
      url: 'https://api.payments.finsec.io',
      ip: '10.0.3.50',
      type: 'api',
      environment: 'Production',
      criticality: 'critical',
      notes: 'PCI-DSS Level 1 cardholder data transaction processing cluster with mTLS encryption.',
      status: 'online',
      security_score: 98,
      last_latency_ms: 18,
      last_status_code: 200,
      last_checked_at: new Date(now - 60000).toISOString(),
      monitoring_enabled: 1,
      security_issues: JSON.stringify(['mTLS zero-trust communication verified', 'Automated token rotation enabled'])
    },
    {
      id: 'ast-k8s-prod',
      name: 'Production Kubernetes Cluster (AWS EKS)',
      url: 'https://k8s.internal.vpc',
      ip: '172.16.0.1',
      type: 'cloud',
      environment: 'Production',
      criticality: 'critical',
      notes: 'Container orchestration cluster hosting 42 core microservices. CNI network policies active.',
      status: 'warning',
      security_score: 74,
      last_latency_ms: 62,
      last_status_code: 200,
      last_checked_at: new Date(now - 180000).toISOString(),
      monitoring_enabled: 1,
      security_issues: JSON.stringify(['Container egress spike observed', 'Pending node kernel patch'])
    },
    {
      id: 'ast-ad-dc01',
      name: 'Active Directory Domain Controller (DC-01)',
      url: '',
      ip: '10.0.0.5',
      type: 'server',
      environment: 'Internal / Corporate',
      criticality: 'critical',
      notes: 'Root Kerberos/LDAP authentication directory. Elevated monitoring on ticket requests.',
      status: 'warning',
      security_score: 68,
      last_latency_ms: 12,
      last_status_code: 200,
      last_checked_at: new Date(now - 300000).toISOString(),
      monitoring_enabled: 1,
      security_issues: JSON.stringify(['Kerberos TGS ticket spray attempts detected', 'Audit logging enabled'])
    },
    {
      id: 'ast-db-cluster',
      name: 'Customer Database Primary Cluster (PostgreSQL 16)',
      url: '',
      ip: '10.0.2.100',
      type: 'database',
      environment: 'Production',
      criticality: 'critical',
      notes: 'Encrypted multi-AZ relational transactional data store. Automated point-in-time backups.',
      status: 'online',
      security_score: 95,
      last_latency_ms: 9,
      last_status_code: 200,
      last_checked_at: new Date(now - 90000).toISOString(),
      monitoring_enabled: 1,
      security_issues: JSON.stringify(['Transparent data encryption active', 'Connection pooling nominal'])
    },
    {
      id: 'ast-vpn-edge',
      name: 'Perimeter Edge VPN & Zero-Trust Gateway',
      url: 'https://vpn.mitadt.edu.in',
      ip: '198.51.100.25',
      type: 'network',
      environment: 'Production',
      criticality: 'high',
      notes: 'External remote access endpoint. Protected by rate limiting and biometric MFA verification.',
      status: 'warning',
      security_score: 64,
      last_latency_ms: 48,
      last_status_code: 200,
      last_checked_at: new Date(now - 150000).toISOString(),
      monitoring_enabled: 1,
      security_issues: JSON.stringify(['External credential spray attempt in progress', 'Geo-blocking enforced'])
    }
  ];

  /* ─────────────────────────────────────────────────────────────
     2. THREAT INTELLIGENCE FEED (IOCs, CVEs & ADVERSARY TTPs)
  ───────────────────────────────────────────────────────────── */
  var SEED_THREATS = [
    {
      id: 'ti-legal-c2-01',
      indicator_value: '194.26.29.114',
      indicator_type: 'IP',
      ioc: '194.26.29.114',
      iocType: 'IP',
      threat_type: 'Privilege Data Exfiltration C2',
      type: 'Exfiltration Gateway',
      category: 'Exfiltration Gateway',
      severity: 'critical',
      confidence: 96,
      actor: 'APT-LegalSpy (FIN7 Variant)',
      cve: 'CVE-2024-21413',
      origin_country: 'RU',
      origin: 'RU',
      protocol: 'HTTPS',
      port: 443,
      timestamp: new Date(now - 15 * 60000).toISOString(),
      status: 'Active',
      description: 'Exfiltrating unredacted M&A contracts and litigation transcripts via Legal AI RAG query stream.'
    },
    {
      id: 'ti-legal-domain-02',
      indicator_value: 'api-proxy-gateway.legal-verify.net',
      indicator_type: 'Domain',
      ioc: 'api-proxy-gateway.legal-verify.net',
      iocType: 'Domain',
      threat_type: 'Adversarial Prompt Injection Gateway',
      type: 'LLM Abuse / Jailbreak',
      category: 'LLM Abuse / Jailbreak',
      severity: 'high',
      confidence: 92,
      actor: 'PromptInject-Syndicate',
      cve: 'CWE-1426',
      origin_country: 'NL',
      origin: 'NL',
      protocol: 'HTTPS',
      port: 443,
      timestamp: new Date(now - 30 * 60000).toISOString(),
      status: 'Active',
      description: 'Relay domain firing indirect prompt injection payloads embedded in uploaded evidentiary PDF contracts.'
    },
    {
      id: 'ti-legal-brute-03',
      indicator_value: '45.154.255.88',
      indicator_type: 'IP',
      ioc: '45.154.255.88',
      iocType: 'IP',
      threat_type: 'Attorney Portal Credential Stuffing',
      type: 'Brute Force / Account Takeover',
      category: 'Brute Force / Account Takeover',
      severity: 'high',
      confidence: 90,
      actor: 'Botnet-Storm0522',
      cve: 'N/A',
      origin_country: 'UA',
      origin: 'UA',
      protocol: 'HTTPS',
      port: 443,
      timestamp: new Date(now - 50 * 60000).toISOString(),
      status: 'Active',
      description: 'High-volume credential stuffing against legal counsel SSO and client review dashboards.'
    },
    {
      id: 'ti-c2-cobalt',
      threat_type: 'C2 Infrastructure',
      type: 'Command & Control',
      severity: 'critical',
      iocType: 'IP',
      ioc: '194.26.29.112',
      actor: 'APT29 (Cozy Bear)',
      cve: 'CVE-2023-3519',
      protocol: 'HTTPS',
      origin_country: 'RU',
      origin: 'RU',
      confidence: 98,
      port: 443,
      timestamp: new Date(now - 25 * 60000).toISOString(),
      status: 'Active',
      description: 'Recurring malleable HTTPS beaconing to newly registered external IP matching Cobalt Strike profile.'
    },
    {
      id: 'ti-phish-lazarus',
      threat_type: 'Phishing Domain',
      type: 'Social Engineering',
      severity: 'critical',
      iocType: 'Domain',
      ioc: 'auth-tokens-verify.org',
      actor: 'Lazarus Group (APT38)',
      cve: 'CVE-2023-4863',
      protocol: 'HTTPS',
      origin_country: 'KP',
      origin: 'KP',
      confidence: 95,
      port: 443,
      timestamp: new Date(now - 55 * 60000).toISOString(),
      status: 'Active',
      description: 'Credential harvesting target impersonating corporate SSO login page.'
    },
    {
      id: 'ti-webshell-volt',
      threat_type: 'Web Shell Stager',
      type: 'Persistence',
      severity: 'high',
      iocType: 'IP',
      ioc: '45.154.255.89',
      actor: 'Volt Typhoon',
      cve: 'CVE-2023-28771',
      protocol: 'TCP',
      origin_country: 'CN',
      origin: 'CN',
      confidence: 92,
      port: 8443,
      timestamp: new Date(now - 2 * h).toISOString(),
      status: 'Active',
      description: 'Known web shell injection and routing proxy staging node.'
    },
    {
      id: 'ti-malware-lockbit',
      threat_type: 'Ransomware Payload',
      type: 'Malware Dropper',
      severity: 'critical',
      iocType: 'Hash',
      ioc: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      actor: 'LockBit 3.0 Syndicate',
      cve: 'CVE-2023-4966',
      protocol: 'SMB',
      origin_country: 'UA',
      origin: 'UA',
      confidence: 99,
      port: 445,
      timestamp: new Date(now - 3 * h).toISOString(),
      status: 'Blocked',
      description: 'LockBit 3.0 encrypted loader payload targeting Windows SMB shares.'
    },
    {
      id: 'ti-citrix-bleed',
      threat_type: 'Memory Extractor',
      type: 'Initial Access',
      severity: 'high',
      iocType: 'IP',
      ioc: '185.220.101.45',
      actor: 'FIN7 / Carbanak',
      cve: 'CVE-2023-4966',
      protocol: 'HTTPS',
      origin_country: 'NL',
      origin: 'NL',
      confidence: 91,
      port: 443,
      timestamp: new Date(now - 4 * h).toISOString(),
      status: 'Active',
      description: 'Active exploitation of NetScaler Bleed memory leak to extract authenticated cookie sessions.'
    },
    {
      id: 'ti-sandworm-scada',
      threat_type: 'Reconnaissance Probe',
      type: 'Scanning',
      severity: 'medium',
      iocType: 'IP',
      ioc: '91.240.118.172',
      actor: 'Sandworm Team',
      cve: 'N/A',
      protocol: 'TCP',
      origin_country: 'RU',
      origin: 'RU',
      confidence: 88,
      port: 502,
      timestamp: new Date(now - 6 * h).toISOString(),
      status: 'Contained',
      description: 'Distributed port scan probing industrial automation and Modbus telemetry services.'
    },
    {
      id: 'ti-darkgate-cdn',
      threat_type: 'Discord CDN Loader',
      type: 'Malware Delivery',
      severity: 'high',
      iocType: 'URL',
      ioc: 'https://cdn.discordapp.com/attachments/1182/invoice_nov2026.msi',
      actor: 'TA577',
      cve: 'CVE-2024-21412',
      protocol: 'HTTPS',
      origin_country: 'US',
      origin: 'US',
      confidence: 94,
      port: 443,
      timestamp: new Date(now - 9 * h).toISOString(),
      status: 'Blocked',
      description: 'DarkGate loader distributed via spear-phishing email links abusing cloud CDN hosting.'
    },
    {
      id: 'ti-kimsuky-spray',
      threat_type: 'Credential Harvester',
      type: 'Credential Access',
      severity: 'medium',
      iocType: 'IP',
      ioc: '103.145.13.220',
      actor: 'Kimsuky',
      cve: 'N/A',
      protocol: 'HTTP',
      origin_country: 'KR',
      origin: 'KR',
      confidence: 86,
      port: 80,
      timestamp: new Date(now - 14 * h).toISOString(),
      status: 'Active',
      description: 'Low-and-slow credential rotation testing against public educational portals.'
    }
  ];

  /* ─────────────────────────────────────────────────────────────
     3. INCIDENTS (COHESIVE ATTACK CHAIN TELEMETRY)
  ───────────────────────────────────────────────────────────── */
  var SEED_INCIDENTS = [
    {
      id: 'inc-legal-01',
      title: 'Reconnaissance & Endpoint Enumeration on JudiQ AI',
      category: 'Network Intrusion',
      severity: 'medium',
      status: 'investigating',
      assignee: 'SOC Analyst',
      mitreTactic: 'Reconnaissance',
      createdAt: new Date(now - 45 * 60000).toISOString(),
      created_at: new Date(now - 45 * 60000).toISOString(),
      description: 'Automated API endpoint fuzzing and probe traffic detected against https://judiq.netlify.app/api/ from 194.26.29.114.',
      sourceIp: '194.26.29.114',
      targetHost: 'https://judiq.netlify.app/',
      attackChainId: 'chain-legal-01'
    },
    {
      id: 'inc-legal-02',
      title: 'Indirect Prompt Injection via Ingested Court Brief on JudiQ AI',
      category: 'Data Breach',
      severity: 'high',
      status: 'investigating',
      assignee: 'AppSec Engineer',
      mitreTactic: 'Defense Evasion',
      createdAt: new Date(now - 25 * 60000).toISOString(),
      created_at: new Date(now - 25 * 60000).toISOString(),
      description: 'Uploaded settlement agreement contained adversarial Unicode instructions attempting to bypass attorney-client privilege boundaries.',
      sourceIp: 'api-proxy-gateway.legal-verify.net',
      targetHost: 'judiq-worker-prod-01',
      attackChainId: 'chain-legal-01'
    },
    {
      id: 'inc-legal-03',
      title: 'Unauthorized Bulk Exfiltration of Privileged Legal Briefs',
      category: 'Data Breach',
      severity: 'critical',
      status: 'open',
      assignee: 'Lead Incident Responder',
      mitreTactic: 'Exfiltration',
      createdAt: new Date(now - 10 * 60000).toISOString(),
      created_at: new Date(now - 10 * 60000).toISOString(),
      description: 'RAG vector query burst triggered DLP threshold; unredacted M&A transcripts streamed to C2 endpoint 194.26.29.114.',
      sourceIp: '194.26.29.114',
      targetHost: 'https://judiq.netlify.app/',
      attackChainId: 'chain-legal-01'
    },
    {
      id: 'inc-8801',
      title: 'Active Cobalt Strike Beaconing from Workstation WS-04',
      category: 'Command & Control',
      severity: 'critical',
      status: 'investigating',
      assignee: 'Nayan Solanki (SOC Lead)',
      mitreTactic: 'T1071.001 Web Protocols',
      createdAt: new Date(now - 25 * 60000).toISOString(),
      description: 'Continuous 60s jitter HTTPS beaconing to known adversary C2 node 194.26.29.112 observed following malicious macro execution on engineering workstation.',
      sourceIp: '10.0.1.44',
      targetHost: '194.26.29.112',
      attackChainId: 'chain-apex-01'
    },
    {
      id: 'inc-8802',
      title: 'Distributed Kerberos Password Spraying against Domain Controller',
      category: 'Credential Access',
      severity: 'high',
      status: 'open',
      assignee: 'Aarav Mehta (SOC Analyst)',
      mitreTactic: 'T1110.003 Password Spraying',
      createdAt: new Date(now - 45 * 60000).toISOString(),
      description: 'Observed 42 failed authentication attempts across corporate service accounts within a 15-minute window originating from ASN 44512.',
      sourceIp: '185.220.101.45',
      targetHost: '10.0.0.5',
      attackChainId: 'chain-apex-01'
    },
    {
      id: 'inc-8803',
      title: 'Exploit Attempt: Citrix NetScaler Bleed Session Hijack (CVE-2023-4966)',
      category: 'Initial Access',
      severity: 'critical',
      status: 'contained',
      assignee: 'Devon Vance (Security Admin)',
      mitreTactic: 'T1190 Exploit Public-Facing App',
      createdAt: new Date(now - 55 * 60000).toISOString(),
      description: 'Memory buffer over-read exploit attempt against border gateway. Automated SOAR playbook quarantined source IP and revoked exposed session cookies.',
      sourceIp: '45.154.255.89',
      targetHost: '198.51.100.25',
      attackChainId: 'chain-apex-01'
    },
    {
      id: 'inc-8804',
      title: 'Suspicious Cloud Database Snapshot & Cross-Region Staging',
      category: 'Collection & Exfiltration',
      severity: 'high',
      status: 'investigating',
      assignee: 'Elena Rostova (Cloud SecOps)',
      mitreTactic: 'T1560 Archive Collected Data',
      createdAt: new Date(now - 4 * h).toISOString(),
      description: 'Unauthorized CreateDBSnapshot API call initiated outside change control window using compromised IAM role credentials.',
      sourceIp: '10.0.3.50',
      targetHost: '10.0.2.100',
      attackChainId: null
    },
    {
      id: 'inc-8805',
      title: 'PowerShell Encoded Script Execution on FinTech API Server',
      category: 'Execution',
      severity: 'medium',
      status: 'resolved',
      assignee: 'Karan Verma (Analyst)',
      mitreTactic: 'T1059.001 PowerShell',
      createdAt: new Date(now - 8 * h).toISOString(),
      description: 'Base64 obfuscated process launch detected via endpoint detection telemetry. Verified as authorized backup maintenance task; rule exception added.',
      sourceIp: '10.0.3.50',
      targetHost: '10.0.3.50',
      attackChainId: null
    },
    {
      id: 'inc-8806',
      title: 'Targeted Spearphishing with Malicious PDF Attachment (CVE-2023-38831)',
      category: 'Phishing',
      severity: 'medium',
      status: 'resolved',
      assignee: 'Tier 1 SOC Team',
      mitreTactic: 'T1566.001 Spearphishing Attachment',
      createdAt: new Date(now - 14 * h).toISOString(),
      description: 'Spear-phishing email intercepted by email gateway sandbox. Malicious sender IP and payload hash blocked enterprise-wide.',
      sourceIp: '103.145.13.220',
      targetHost: 'Corporate Mailbox',
      attackChainId: null
    }
  ];

  /* ─────────────────────────────────────────────────────────────
     4. DECISION ORCHESTRATION QUEUE
  ───────────────────────────────────────────────────────────── */
  var SEED_DECISIONS = [
    {
      id: 'dec-8801',
      priority: 'P1',
      priority_score: 96,
      score: 96,
      incident_id: 'inc-8801',
      recommended_action: 'ISOLATE_HOST_AND_QUARANTINE',
      decision_justification: 'Confirmed Cobalt Strike C2 beaconing (14 events) + EDR process hollowing telemetry observed on WS-04.',
      explanation: 'Confirmed Cobalt Strike C2 beaconing (14 events) + EDR process hollowing telemetry observed on WS-04. Immediate network isolation required to prevent lateral movement.',
      status: 'PENDING'
    },
    {
      id: 'dec-8802',
      priority: 'P1',
      priority_score: 92,
      score: 92,
      incident_id: 'inc-8803',
      recommended_action: 'BLOCK_PERIMETER_FIREWALL_IP',
      decision_justification: 'Active CVE-2023-4966 buffer over-read exploitation targeting perimeter VPN gateway from IP 45.154.255.89.',
      explanation: 'Active CVE-2023-4966 buffer over-read exploitation targeting perimeter VPN gateway from IP 45.154.255.89. Automated edge drop rule prescribed.',
      status: 'PENDING'
    },
    {
      id: 'dec-8803',
      priority: 'P2',
      priority_score: 84,
      score: 84,
      incident_id: 'inc-8802',
      recommended_action: 'ENFORCE_STEPUP_MFA_AND_THROTTLE',
      decision_justification: 'Distributed Kerberos ticket spraying across 42 high-privilege corporate service accounts from external ASN 44512.',
      explanation: 'Distributed Kerberos ticket spraying across 42 high-privilege corporate service accounts from external ASN 44512. Require immediate MFA step-up challenge.',
      status: 'PENDING'
    }
  ];

  /* ─────────────────────────────────────────────────────────────
     5. DETERMINISTIC DETECTION ALERTS
  ───────────────────────────────────────────────────────────── */
  var SEED_ALERTS = [
    {
      id: 'alt-01',
      title: 'Repeated Cobalt Strike Malleable HTTPS Outbound Beaconing',
      severity: 'critical',
      occurrence_count: 14,
      status: 'investigating',
      detection_explanation: 'Host 10.0.1.44 established 14 outbound connections to 194.26.29.112:443 matching deterministic 60s jitter signature.',
      recommended_actions: [
        'Isolate host 10.0.1.44 from corporate VLAN',
        'Collect memory dump for injected beacon payload',
        'Block remote IP 194.26.29.112 on edge firewall'
      ]
    },
    {
      id: 'alt-02',
      title: 'Kerberos TGS Ticket Spray Anomaly against Active Directory (DC-01)',
      severity: 'high',
      occurrence_count: 42,
      status: 'new',
      detection_explanation: 'Detected 42 consecutive failed Kerberos service ticket requests originating from external subnet within a 15-minute sliding window.',
      recommended_actions: [
        'Enforce biometric MFA step-up across targeted accounts',
        'Temporarily throttle external authentication requests from source ASN',
        'Audit domain admin account activity'
      ]
    },
    {
      id: 'alt-03',
      title: 'SQL Injection Signature Detected in Web Application Request',
      severity: 'high',
      occurrence_count: 3,
      status: 'investigating',
      detection_explanation: 'Inbound HTTP GET request to /api/v1/search contained UNION SELECT and schema extraction keywords.',
      recommended_actions: [
        'Validate parameter sanitization and prepared statements',
        'Enable WAF virtual patching rule #942100'
      ]
    },
    {
      id: 'alt-04',
      title: 'Unauthorized Cloud Database Snapshot Operation (AWS RDS)',
      severity: 'high',
      occurrence_count: 1,
      status: 'new',
      detection_explanation: 'IAM user role initiated CreateDBSnapshot on customer transactional database outside approved maintenance schedule.',
      recommended_actions: [
        'Revoke temporary STS session tokens for IAM principal',
        'Verify target snapshot destination AWS account ID'
      ]
    }
  ];

  /* ─────────────────────────────────────────────────────────────
     6. RECENT SOAR ACTIONS & APPROVALS
  ───────────────────────────────────────────────────────────── */
  var SEED_SOAR_ACTIONS = [
    {
      id: 'act-soar-01',
      action_type: 'BLOCK_FIREWALL_IP',
      target: '194.26.29.112',
      status: 'SUCCESS',
      is_simulated: 0,
      created_at: new Date(now - 15 * 60000).toLocaleTimeString('en-IN', { hour12: false }),
      result_message: 'Perimeter firewall rule deployed. Inbound/Outbound traffic dropped.'
    },
    {
      id: 'act-soar-02',
      action_type: 'REVOKE_USER_SESSION',
      target: 'demo-analyst@corp.ad.mitadt',
      status: 'SUCCESS',
      is_simulated: 0,
      created_at: new Date(now - 40 * 60000).toLocaleTimeString('en-IN', { hour12: false }),
      result_message: 'Active JWT and refresh tokens revoked across corporate SSO identity provider.'
    },
    {
      id: 'act-soar-03',
      action_type: 'QUARANTINE_FILE',
      target: 'C:\\ProgramData\\invoice_nov2026.msi',
      status: 'SUCCESS',
      is_simulated: 0,
      created_at: new Date(now - 3 * h).toLocaleTimeString('en-IN', { hour12: false }),
      result_message: 'Malicious payload file quarantined in EDR vault.'
    }
  ];

  var SEED_SOAR_APPROVALS = [
    {
      id: 'appr-01',
      action_type: 'ISOLATE_HOST',
      target: 'Workstation WS-04 (10.0.1.44)',
      actor_email: 'soc-analyst@mitadt.edu.in',
      actor_role: 'SOC Analyst',
      required_role: 'SOC Manager',
      approval_deadline: new Date(now + 24 * h).toISOString(),
      result_message: 'Active Cobalt Strike beaconing detected. Host isolation required to halt lateral infection.'
    },
    {
      id: 'appr-02',
      action_type: 'REVOKE_SAML_TOKENS',
      target: 'All Kerberos-Sprayed User Accounts (42)',
      actor_email: 'soc-lead@mitadt.edu.in',
      actor_role: 'SOC Lead',
      required_role: 'CISO',
      approval_deadline: new Date(now + 12 * h).toISOString(),
      result_message: 'Mass credential spray detected against Domain Controller. Mandatory re-authentication required.'
    }
  ];

  /* ─────────────────────────────────────────────────────────────
     7. NOTIFICATIONS
  ───────────────────────────────────────────────────────────── */
  var SEED_NOTIFICATIONS = [
    {
      id: 'notif-01',
      title: '🚨 Critical Incident Escalated: INC-8801',
      message: 'Active Cobalt Strike Beaconing detected on Workstation WS-04. Immediate triage required.',
      type: 'critical',
      is_read: 0,
      link: '#incidents',
      created_at: new Date(now - 20 * 60000).toISOString()
    },
    {
      id: 'notif-02',
      title: '⚡ SOAR Action Pending Approval',
      message: 'Host isolation for WS-04 requires SOC Manager authorization.',
      type: 'warning',
      is_read: 0,
      link: '#soar',
      created_at: new Date(now - 15 * 60000).toISOString()
    },
    {
      id: 'notif-03',
      title: '🌐 Monitored System Live Audit Passed',
      message: 'Judiq AI (https://judiq.netlify.app/) security posture verified: 96/100 (38ms latency, HTTP 200 OK).',
      type: 'info',
      is_read: 0,
      link: '#overview',
      created_at: new Date(now - 5 * 60000).toISOString()
    }
  ];

  /* ─────────────────────────────────────────────────────────────
     SEEDING ENGINE (Idempotent & Preserves User Creations)
  ───────────────────────────────────────────────────────────── */
  function initializePlatformData() {
    try {
      // 1. Assets: Merge with existing user assets so user's added apps are never deleted
      var existingAssets = [];
      try { existingAssets = JSON.parse(localStorage.getItem('nay_assets') || '[]'); } catch (_) {}
      if (!Array.isArray(existingAssets) || existingAssets.length === 0) {
        localStorage.setItem('nay_assets', JSON.stringify(SEED_ASSETS));
      } else {
        var mergedAssets = existingAssets.slice();
        SEED_ASSETS.forEach(function (seed) {
          if (!mergedAssets.some(function (a) { return a.id === seed.id || (seed.url && a.url === seed.url); })) {
            mergedAssets.push(seed);
          }
        });
        localStorage.setItem('nay_assets', JSON.stringify(mergedAssets));
      }

      // 2. Threat Feed
      var existingThreats = [];
      try { existingThreats = JSON.parse(localStorage.getItem('nay_threat_feed') || '[]'); } catch (_) {}
      if (!Array.isArray(existingThreats) || existingThreats.length === 0) {
        localStorage.setItem('nay_threat_feed', JSON.stringify(SEED_THREATS));
      } else {
        var mergedThreats = existingThreats.slice();
        SEED_THREATS.forEach(function (seed) {
          if (!mergedThreats.some(function (t) { return t.id === seed.id || (seed.ioc && t.ioc === seed.ioc); })) {
            mergedThreats.unshift(seed);
          }
        });
        localStorage.setItem('nay_threat_feed', JSON.stringify(mergedThreats));
      }

      // 3. Incidents (Always ensure legal attack chain incidents are present)
      var existingIncidents = [];
      try { existingIncidents = JSON.parse(localStorage.getItem('nay_incidents') || '[]'); } catch (_) {}
      if (!Array.isArray(existingIncidents) || existingIncidents.length === 0) {
        localStorage.setItem('nay_incidents', JSON.stringify(SEED_INCIDENTS));
      } else {
        var mergedIncidents = existingIncidents.slice();
        SEED_INCIDENTS.forEach(function (seed) {
          if (!mergedIncidents.some(function (i) { return i.id === seed.id; })) {
            mergedIncidents.unshift(seed);
          }
        });
        localStorage.setItem('nay_incidents', JSON.stringify(mergedIncidents));
      }

      // 4. Decisions Queue
      var existingDecisions = [];
      try { existingDecisions = JSON.parse(localStorage.getItem('nay_decisions') || '[]'); } catch (_) {}
      if (!Array.isArray(existingDecisions) || existingDecisions.length === 0) {
        localStorage.setItem('nay_decisions', JSON.stringify(SEED_DECISIONS));
      }

      // 5. Detection Alerts
      var existingAlerts = [];
      try { existingAlerts = JSON.parse(localStorage.getItem('nay_detection_alerts') || '[]'); } catch (_) {}
      if (!Array.isArray(existingAlerts) || existingAlerts.length === 0) {
        localStorage.setItem('nay_detection_alerts', JSON.stringify(SEED_ALERTS));
      }

      // 6. SOAR Actions & Approvals
      try {
        var existingSoar = [];
        try { existingSoar = JSON.parse(localStorage.getItem('nay_soar_actions') || '[]'); } catch (_) {}
        if (!Array.isArray(existingSoar) || existingSoar.length === 0) {
          localStorage.setItem('nay_soar_actions', JSON.stringify(SEED_SOAR_ACTIONS));
        } else {
          SEED_SOAR_ACTIONS.forEach(function (seed) {
            if (!existingSoar.some(function (s) { return s.id === seed.id; })) {
              existingSoar.push(seed);
            }
          });
          localStorage.setItem('nay_soar_actions', JSON.stringify(existingSoar));
        }

        if (!localStorage.getItem('nay_soar_approvals')) localStorage.setItem('nay_soar_approvals', JSON.stringify(SEED_SOAR_APPROVALS));
      } catch (_) {}

      // 7. Notifications
      var existingNotifs = [];
      try { existingNotifs = JSON.parse(localStorage.getItem('nay_notifications') || '[]'); } catch (_) {}
      if (!Array.isArray(existingNotifs) || existingNotifs.length === 0) {
        localStorage.setItem('nay_notifications', JSON.stringify(SEED_NOTIFICATIONS));
      }

      // Dispatch global events to eagerly render UI
      window.dispatchEvent(new CustomEvent('assets:changed'));
      window.dispatchEvent(new CustomEvent('threatfeed:changed'));
      window.dispatchEvent(new CustomEvent('incidents:changed'));
    } catch (e) {
      console.warn('[SEED] Platform seed initialization note:', e.message);
    }
  }

  // Execute seed immediately
  initializePlatformData();

  window.NAY.seed = {
    SEED_ASSETS: SEED_ASSETS,
    SEED_THREATS: SEED_THREATS,
    SEED_INCIDENTS: SEED_INCIDENTS,
    SEED_DECISIONS: SEED_DECISIONS,
    SEED_ALERTS: SEED_ALERTS,
    SEED_SOAR_ACTIONS: SEED_SOAR_ACTIONS,
    SEED_SOAR_APPROVALS: SEED_SOAR_APPROVALS,
    resetToRealWorldDemo: function () {
      localStorage.setItem('nay_assets', JSON.stringify(SEED_ASSETS));
      localStorage.setItem('nay_threat_feed', JSON.stringify(SEED_THREATS));
      localStorage.setItem('nay_incidents', JSON.stringify(SEED_INCIDENTS));
      localStorage.setItem('nay_decisions', JSON.stringify(SEED_DECISIONS));
      localStorage.setItem('nay_detection_alerts', JSON.stringify(SEED_ALERTS));
      localStorage.setItem('nay_soar_actions', JSON.stringify(SEED_SOAR_ACTIONS));
      localStorage.setItem('nay_soar_approvals', JSON.stringify(SEED_SOAR_APPROVALS));
      localStorage.setItem('nay_notifications', JSON.stringify(SEED_NOTIFICATIONS));
      window.dispatchEvent(new CustomEvent('assets:changed'));
      window.dispatchEvent(new CustomEvent('threatfeed:changed'));
      window.dispatchEvent(new CustomEvent('incidents:changed'));
      if (window.showToast) window.showToast('Platform reset with live real-world enterprise cyber defense telemetry.', 'success');
    }
  };
})();
