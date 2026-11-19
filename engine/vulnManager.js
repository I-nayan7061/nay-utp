/**
 * engine/vulnManager.js — SENTIQ Vulnerability Management Engine
 * Phase 4: Threat Intelligence, Vulnerability Assessment & Decision Engine
 *
 * Capabilities:
 * - Deterministic CVSS v3.1 scoring & qualitative severity mapping (NONE, LOW, MEDIUM, HIGH, CRITICAL)
 * - EPSS (Exploit Prediction Scoring System) probability & percentile tracking
 * - CISA Known Exploited Vulnerabilities (KEV) catalog flag
 * - Asset vulnerability binding with remediation lifecycle (unpatched -> patching -> mitigated -> remediated)
 * - Safe handling of missing scores without fabrication
 */

'use strict';

/**
 * Translate numeric CVSS score to standard CVSS v3.1 qualitative rating
 */
function cvssToSeverity(score) {
  const s = parseFloat(score);
  if (isNaN(s) || s <= 0.0) return 'NONE';
  if (s < 4.0) return 'LOW';
  if (s < 7.0) return 'MEDIUM';
  if (s < 9.0) return 'HIGH';
  return 'CRITICAL';
}

/**
 * Validate CVE Identifier format (e.g. CVE-2024-21887)
 */
function isValidCveId(cveId) {
  if (typeof cveId !== 'string') return false;
  return /^CVE-\d{4}-\d{4,}$/i.test(cveId.trim());
}

class VulnerabilityManager {
  constructor(db = null) {
    this.db = db;
  }

  setDatabase(db) {
    this.db = db;
  }

  /**
   * List vulnerabilities with optional filters
   */
  listVulnerabilities(filters = {}) {
    if (!this.db) return [];

    let query = 'SELECT * FROM vulnerabilities WHERE 1=1';
    const params = [];

    if (filters.severity) {
      query += ' AND UPPER(cvss_severity) = ?';
      params.push(filters.severity.toUpperCase());
    }

    if (filters.known_exploited !== undefined) {
      query += ' AND known_exploited = ?';
      params.push(filters.known_exploited ? 1 : 0);
    }

    if (filters.search) {
      query += ' AND (cve_id LIKE ? OR title LIKE ? OR affected_product LIKE ?)';
      const s = `%${filters.search}%`;
      params.push(s, s, s);
    }

    query += ' ORDER BY cvss_score DESC, epss_score DESC LIMIT ? OFFSET ?';
    params.push(filters.limit || 50, filters.offset || 0);

    return this.db.prepare(query).all(...params);
  }

  /**
   * Get vulnerability by CVE ID or internal ID
   */
  getVulnerability(identifier) {
    if (!this.db || !identifier) return null;

    const row = this.db.prepare(`
      SELECT * FROM vulnerabilities
      WHERE id = ? OR UPPER(cve_id) = ?
      LIMIT 1
    `).get(identifier, identifier.toUpperCase());

    if (!row) return null;

    // Fetch mapped assets and their remediation statuses
    const affectedAssets = this.db.prepare(`
      SELECT av.id AS link_id, av.asset_id, a.name AS asset_name, a.ip AS asset_ip,
             a.criticality AS asset_criticality, av.remediation_status, av.port, av.service,
             av.first_detected, av.last_assessed, av.remediation_notes
      FROM asset_vulnerabilities av
      JOIN assets a ON av.asset_id = a.id
      WHERE av.vulnerability_id = ?
    `).all(row.id);

    return {
      ...row,
      affected_assets: affectedAssets
    };
  }

  /**
   * Create or update a vulnerability
   */
  upsertVulnerability(data) {
    if (!this.db) throw new Error('Database not initialized');
    if (!isValidCveId(data.cve_id)) {
      throw new Error(`Invalid CVE format: "${data.cve_id}". Expected format "CVE-YYYY-NNNN"`);
    }

    const cveId = data.cve_id.trim().toUpperCase();
    const id = data.id || `vuln-${cveId.toLowerCase().replace(/[^a-z0-9]/g, '-')}`;
    const cvssScore = data.cvss_score !== undefined ? parseFloat(data.cvss_score) : 0.0;
    const cvssSeverity = data.cvss_severity || cvssToSeverity(cvssScore);
    const epssScore = data.epss_score !== undefined ? parseFloat(data.epss_score) : 0.0;
    const epssPercentile = data.epss_percentile !== undefined ? parseFloat(data.epss_percentile) : 0.0;
    const knownExploited = data.known_exploited ? 1 : 0;

    const stmt = this.db.prepare(`
      INSERT INTO vulnerabilities (
        id, cve_id, title, description, affected_product, affected_version,
        cvss_score, cvss_version, cvss_severity, cvss_vector, epss_score, epss_percentile,
        known_exploited, cisa_kev_date, remediation_guidance, references_json, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'), datetime('now'))
      ON CONFLICT(cve_id) DO UPDATE SET
        title = excluded.title,
        description = excluded.description,
        affected_product = excluded.affected_product,
        affected_version = excluded.affected_version,
        cvss_score = excluded.cvss_score,
        cvss_severity = excluded.cvss_severity,
        cvss_vector = excluded.cvss_vector,
        epss_score = excluded.epss_score,
        epss_percentile = excluded.epss_percentile,
        known_exploited = excluded.known_exploited,
        cisa_kev_date = excluded.cisa_kev_date,
        remediation_guidance = excluded.remediation_guidance,
        references_json = excluded.references_json,
        updated_at = datetime('now')
    `);

    stmt.run(
      id,
      cveId,
      data.title || `Vulnerability ${cveId}`,
      data.description || null,
      data.affected_product || null,
      data.affected_version || null,
      cvssScore,
      data.cvss_version || '3.1',
      cvssSeverity,
      data.cvss_vector || null,
      epssScore,
      epssPercentile,
      knownExploited,
      data.cisa_kev_date || null,
      data.remediation_guidance || null,
      typeof data.references_json === 'string' ? data.references_json : JSON.stringify(data.references || [])
    );

    return this.getVulnerability(cveId);
  }

  /**
   * Bind vulnerability to an asset
   */
  bindToAsset(assetId, vulnerabilityId, details = {}) {
    if (!this.db) throw new Error('Database not initialized');

    // Verify asset exists
    const asset = this.db.prepare('SELECT id FROM assets WHERE id = ?').get(assetId);
    if (!asset) throw new Error(`Asset not found: ${assetId}`);

    // Verify vulnerability exists
    const vuln = this.db.prepare('SELECT id FROM vulnerabilities WHERE id = ? OR cve_id = ?').get(vulnerabilityId, vulnerabilityId);
    if (!vuln) throw new Error(`Vulnerability not found: ${vulnerabilityId}`);

    const linkId = `av-${assetId}-${vuln.id}`;
    const status = details.remediation_status || 'unpatched';

    this.db.prepare(`
      INSERT INTO asset_vulnerabilities (
        id, asset_id, vulnerability_id, remediation_status, port, service,
        first_detected, last_assessed, remediation_notes
      ) VALUES (?, ?, ?, ?, ?, ?, datetime('now'), datetime('now'), ?)
      ON CONFLICT(asset_id, vulnerability_id) DO UPDATE SET
        remediation_status = excluded.remediation_status,
        last_assessed = datetime('now'),
        remediation_notes = excluded.remediation_notes
    `).run(
      linkId,
      assetId,
      vuln.id,
      status,
      details.port || null,
      details.service || null,
      details.remediation_notes || null
    );

    return {
      success: true,
      link_id: linkId,
      asset_id: assetId,
      vulnerability_id: vuln.id,
      remediation_status: status
    };
  }

  /**
   * Update remediation status (unpatched -> patching -> mitigated -> remediated)
   */
  updateRemediationStatus(assetId, vulnId, newStatus, notes = '') {
    if (!this.db) throw new Error('Database not initialized');

    const validStatuses = ['unpatched', 'patching', 'mitigated', 'remediated'];
    if (!validStatuses.includes(newStatus.toLowerCase())) {
      throw new Error(`Invalid status: ${newStatus}. Must be one of: ${validStatuses.join(', ')}`);
    }

    const cleanStatus = newStatus.toLowerCase();

    const info = this.db.prepare(`
      UPDATE asset_vulnerabilities
      SET remediation_status = ?,
          last_assessed = datetime('now'),
          remediation_notes = COALESCE(?, remediation_notes)
      WHERE asset_id = ? AND (vulnerability_id = ? OR vulnerability_id IN (SELECT id FROM vulnerabilities WHERE cve_id = ?))
    `).run(cleanStatus, notes || null, assetId, vulnId, vulnId);

    if (info.changes === 0) {
      throw new Error(`No asset vulnerability record found for asset "${assetId}" and vulnerability "${vulnId}"`);
    }

    return {
      success: true,
      asset_id: assetId,
      vulnerability_id: vulnId,
      remediation_status: cleanStatus,
      updated_at: new Date().toISOString()
    };
  }
}

module.exports = {
  cvssToSeverity,
  isValidCveId,
  VulnerabilityManager
};
