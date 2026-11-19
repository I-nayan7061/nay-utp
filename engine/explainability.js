/**
 * engine/explainability.js — SENTIQ SOC Explainable Detection & Playbook Generator
 * 
 * Provides deterministic, auditable explanations for all detection alerts:
 * 1. Rule & MITRE ATT&CK Attribution (Tactic, Technique ID, Technique Name)
 * 2. Condition & Threshold Justification (Why the rule triggered, counts, sliding window)
 * 3. Targeted Entity Context (Asset, IP, User, Hostname)
 * 4. Threat Intelligence Enrichment (Actor, CVE, IOC details)
 * 5. Prescribed SOC Playbook Actions (Step-by-step containment and investigation guidance)
 */

'use strict';

/**
 * Generates structured explanation and recommended actions for a detection alert.
 * @param {object} params
 * @param {object} params.rule - The detection rule definition
 * @param {Array<object>} params.matchedEvents - The triggering events
 * @param {string} [params.entity] - Key target/source entity (e.g. IP or username)
 * @param {object} [params.threatInfo] - Threat intelligence enrichment record if available
 * @param {object} [params.assetInfo] - Asset metadata record if available
 * @returns {{ explanation: string, recommendedActions: Array<string> }}
 */
function generateExplanation({ rule, matchedEvents = [], entity = null, threatInfo = null, assetInfo = null }) {
  const eventCount = matchedEvents.length;
  const mitreInfo = rule.mitre_technique_id
    ? `[${rule.mitre_technique_id}] ${rule.mitre_technique_name || rule.mitre_technique || ''} (${rule.mitre_tactic || 'Security Detection'})`
    : (rule.mitre_technique || 'MITRE ATT&CK Framework');

  let explanationLines = [
    `DETECTION FINDING: Triggered Rule '${rule.name}' (ID: ${rule.id}).`,
    `MITRE ATT&CK: ${mitreInfo}.`,
    `SEVERITY: ${(rule.severity || 'medium').toUpperCase()} | CATEGORY: ${rule.category || 'General'}.`
  ];

  if (rule.threshold && rule.threshold > 1) {
    explanationLines.push(
      `THRESHOLD MET: ${eventCount} matching event(s) observed within ${rule.time_window_sec || 60} seconds (Threshold: >= ${rule.threshold} events grouped by ${rule.group_by || 'source_ip'}).`
    );
  } else {
    explanationLines.push(
      `CONDITION MET: Real-time event matching structured detection criteria observed.`
    );
  }

  if (entity) {
    explanationLines.push(`PRIMARY ENTITY: ${entity}`);
  }

  if (assetInfo) {
    explanationLines.push(
      `TARGET ASSET: ${assetInfo.name || assetInfo.id} (${assetInfo.ip || 'Unknown IP'}) - Criticality: ${(assetInfo.criticality || 'medium').toUpperCase()}`
    );
  }

  if (threatInfo) {
    explanationLines.push(
      `THREAT INTEL MATCH: Malicious indicator '${threatInfo.indicator_value}' identified. Attributed to Threat Actor '${threatInfo.actor || 'Unknown'}' (CVE: ${threatInfo.cve || 'N/A'}, Confidence: ${threatInfo.confidence || 85}%).`
    );
  }

  // Generate Prescribed SOC Playbook Actions based on rule type & severity
  const actions = [];
  const cat = (rule.category || '').toLowerCase();
  const ruleId = rule.id || '';

  if (ruleId === 'rule-1' || cat === 'authentication') {
    actions.push(`Review recent authentication logs for source IP: ${entity || 'affected host'}.`);
    actions.push(`Check if targeted accounts experienced successful logins immediately following failures.`);
    actions.push(`If brute force is persistent, execute SOAR containment: 'block_ip' on perimeter firewall.`);
    actions.push(`Notify targeted user(s) to verify access legitimacy and enforce MFA reset if necessary.`);
  } else if (ruleId === 'rule-3' || (rule.name && rule.name.toLowerCase().includes('port scan'))) {
    actions.push(`Verify if source IP ${entity || 'unknown'} is an authorized internal vulnerability scanner.`);
    actions.push(`Inspect perimeter firewall logs to confirm if any probed ports accepted connection.`);
    actions.push(`Block offending source IP ${entity || ''} at border firewall via SOAR containment.`);
  } else if (ruleId === 'rule-4' || ruleId === 'rule-7' || cat.includes('c2') || cat.includes('threat intel')) {
    actions.push(`IMMEDIATE ACTION: Isolate affected internal host from local network segment (SOAR isolate_host).`);
    actions.push(`Block destination C2 IP/domain at perimeter egress firewalls and DNS resolvers.`);
    actions.push(`Capture memory dump and active network socket table (netstat) on affected host.`);
    actions.push(`Initiate compromise assessment and search for persistence mechanisms (services, run keys, scheduled tasks).`);
  } else if (ruleId === 'rule-5' || cat === 'endpoint') {
    actions.push(`Inspect parent process tree and command-line execution parameters on host ${entity || 'affected station'}.`);
    actions.push(`Verify whether execution was initiated by an administrator or unauthorized account.`);
    actions.push(`Check Endpoint Detection & Response (EDR) quarantine status for dropped script files or tools.`);
    actions.push(`Isolate host if unapproved privilege escalation tool execution is confirmed.`);
  } else if (ruleId === 'rule-6' || (rule.name && rule.name.toLowerCase().includes('lateral'))) {
    actions.push(`Identify the initial beachhead host originating lateral connection attempts.`);
    actions.push(`Audit active Kerberos ticket granting requests (TGT) and SMB session logs.`);
    actions.push(`Revoke compromised credentials across Active Directory / identity provider.`);
    actions.push(`Isolate source station to halt further internal reconnaissance or pivot.`);
  } else {
    actions.push(`Review raw event payload and correlate with nearby timeline events.`);
    actions.push(`Determine whether activity represents normal administrative operations or an anomaly.`);
    actions.push(`Escalate to Tier 2 SOC Analyst or Incident Response team if confirmed anomalous.`);
  }

  return {
    explanation: explanationLines.join(' '),
    recommendedActions: actions
  };
}

module.exports = {
  generateExplanation
};
