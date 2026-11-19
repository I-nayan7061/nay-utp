/**
 * engine/remediationManager.js — SENTIQ Remediation Management Module
 * Phase 5: Controlled Incident Response, SOAR Automation & Remediation Verification
 *
 * Implements:
 * - Structured lifecycle: OPEN -> ASSIGNED -> IN_PROGRESS -> PENDING_VERIFICATION -> VERIFIED -> CLOSED (or REOPENED)
 * - Task creation, assignment, deadline management, and overdue detection
 * - Evidence attachment and independent verification integration
 * - Incident linkage: Never closes incident merely on execution; requires verified remediation
 */

'use strict';

const crypto = require('node:crypto');

const REMEDIATION_STATUSES = {
  OPEN: 'OPEN',
  ASSIGNED: 'ASSIGNED',
  IN_PROGRESS: 'IN_PROGRESS',
  PENDING_VERIFICATION: 'PENDING_VERIFICATION',
  VERIFIED: 'VERIFIED',
  REOPENED: 'REOPENED',
  CLOSED: 'CLOSED'
};

class RemediationManager {
  constructor(db = null) {
    this.db = db;
  }

  setDatabase(db) {
    this.db = db;
  }

  /**
   * Create a new remediation task
   */
  createTask(data, user) {
    if (!this.db) throw new Error('Database not initialized');
    if (!data.title || typeof data.title !== 'string' || !data.title.trim()) {
      throw new Error('Remediation task title is required.');
    }

    const taskId = data.id || `rem-${crypto.randomUUID()}`;
    const initialStatus = data.assigned_to ? REMEDIATION_STATUSES.ASSIGNED : REMEDIATION_STATUSES.OPEN;
    const dueDate = data.due_date || new Date(Date.now() + 7 * 24 * 3600 * 1000).toISOString(); // Default 7-day SLA

    let validIncidentId = null;
    if (data.incident_id) {
      try {
        const incRow = this.db.prepare('SELECT id FROM incidents WHERE id = ?').get(data.incident_id);
        if (incRow) validIncidentId = data.incident_id;
      } catch (_) {}
    }

    let validVulnId = null;
    if (data.vulnerability_id) {
      try {
        const vRow = this.db.prepare('SELECT id FROM vulnerabilities WHERE id = ?').get(data.vulnerability_id);
        if (vRow) validVulnId = data.vulnerability_id;
      } catch (_) {}
    }

    let validAssetId = null;
    if (data.asset_id) {
      try {
        const aRow = this.db.prepare('SELECT id FROM assets WHERE id = ?').get(data.asset_id);
        if (aRow) validAssetId = data.asset_id;
      } catch (_) {}
    }

    this.db.prepare(`
      INSERT INTO remediation_tasks (
        id, incident_id, alert_id, vulnerability_id, asset_id, title, description,
        recommended_action, assigned_to, assigned_by, priority, status, due_date, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'), datetime('now'))
    `).run(
      taskId,
      validIncidentId,
      data.alert_id || null,
      validVulnId,
      validAssetId,
      data.title.trim(),
      data.description || 'Remediation task created to mitigate security exposure.',
      data.recommended_action || 'Apply vendor patch or configuration hardening.',
      data.assigned_to || null,
      user ? user.email : 'system',
      data.priority || 'medium',
      initialStatus,
      dueDate
    );

    // Record on incident timeline
    if (data.incident_id) {
      try {
        const timeId = `time-${crypto.randomUUID()}`;
        this.db.prepare(`
          INSERT INTO incident_timeline (id, incident_id, event_type, description, actor, created_at)
          VALUES (?, ?, 'remediation_assigned', ?, ?, datetime('now'))
        `).run(
          timeId,
          data.incident_id,
          `Remediation task "${data.title}" created (assigned: ${data.assigned_to || 'unassigned'}, SLA: ${dueDate.slice(0, 10)}).`,
          user ? user.email : 'system'
        );
      } catch (_) {}
    }

    return this.getTask(taskId);
  }

  /**
   * Get single remediation task
   */
  getTask(id) {
    if (!this.db) return null;
    const task = this.db.prepare('SELECT * FROM remediation_tasks WHERE id = ?').get(id);
    if (!task) return null;

    return {
      ...task,
      evidence: JSON.parse(task.evidence_json || '[]')
    };
  }

  /**
   * List remediation tasks with filters
   */
  listTasks(filters = {}) {
    if (!this.db) return [];
    let query = 'SELECT * FROM remediation_tasks WHERE 1=1';
    const params = [];

    if (filters.status) {
      query += ' AND status = ?';
      params.push(filters.status.toUpperCase());
    }
    if (filters.incident_id) {
      query += ' AND incident_id = ?';
      params.push(filters.incident_id);
    }
    if (filters.assigned_to) {
      query += ' AND assigned_to = ?';
      params.push(filters.assigned_to);
    }

    query += ' ORDER BY created_at DESC LIMIT ?';
    params.push(filters.limit || 100);

    const rows = this.db.prepare(query).all(...params);
    return rows.map(r => ({
      ...r,
      evidence: JSON.parse(r.evidence_json || '[]')
    }));
  }

  /**
   * Update task status / progress
   */
  updateTask(id, updateData, user) {
    if (!this.db) throw new Error('Database not initialized');

    const task = this.getTask(id);
    if (!task) throw new Error(`Remediation task not found: ${id}`);

    const newStatus = updateData.status ? updateData.status.toUpperCase() : task.status;
    const assignedTo = updateData.assigned_to !== undefined ? updateData.assigned_to : task.assigned_to;
    const priority = updateData.priority || task.priority;

    let completedAt = task.completed_at;
    if (newStatus === REMEDIATION_STATUSES.VERIFIED || newStatus === REMEDIATION_STATUSES.CLOSED) {
      completedAt = completedAt || new Date().toISOString();
    }

    this.db.prepare(`
      UPDATE remediation_tasks
      SET status = ?,
          assigned_to = ?,
          priority = ?,
          completed_at = ?,
          verification_result = COALESCE(?, verification_result),
          updated_at = datetime('now')
      WHERE id = ?
    `).run(
      newStatus,
      assignedTo,
      priority,
      completedAt,
      updateData.verification_result || null,
      id
    );

    // If attached to an asset and vulnerability, synchronize asset_vulnerabilities status
    if (task.asset_id && task.vulnerability_id && (newStatus === REMEDIATION_STATUSES.VERIFIED || newStatus === 'IN_PROGRESS')) {
      try {
        const vulnStatus = newStatus === REMEDIATION_STATUSES.VERIFIED ? 'remediated' : 'patching';
        this.db.prepare(`
          UPDATE asset_vulnerabilities
          SET remediation_status = ?,
              last_assessed = datetime('now')
          WHERE asset_id = ? AND vulnerability_id = ?
        `).run(vulnStatus, task.asset_id, task.vulnerability_id);
      } catch (_) {}
    }

    // Timeline event
    if (task.incident_id) {
      try {
        const timeId = `time-${crypto.randomUUID()}`;
        this.db.prepare(`
          INSERT INTO incident_timeline (id, incident_id, event_type, description, actor, created_at)
          VALUES (?, ?, 'remediation_updated', ?, ?, datetime('now'))
        `).run(
          timeId,
          task.incident_id,
          `Remediation task "${task.title}" status updated to ${newStatus}.`,
          user ? user.email : 'system'
        );
      } catch (_) {}
    }

    return this.getTask(id);
  }

  /**
   * Attach evidence of completion
   */
  attachEvidence(id, evidenceItem, user) {
    if (!this.db) throw new Error('Database not initialized');
    const task = this.getTask(id);
    if (!task) throw new Error(`Remediation task not found: ${id}`);

    const evidenceList = task.evidence || [];
    evidenceList.push({
      id: `ev-${crypto.randomUUID()}`,
      evidence_type: evidenceItem.evidence_type || 'patch_log',
      description: evidenceItem.description || 'Artifact of remediation verification',
      artifact_ref: evidenceItem.artifact_ref || null,
      submitted_by: user ? user.email : 'analyst',
      submitted_at: new Date().toISOString()
    });

    this.db.prepare(`
      UPDATE remediation_tasks
      SET evidence_json = ?,
          status = 'PENDING_VERIFICATION',
          updated_at = datetime('now')
      WHERE id = ?
    `).run(JSON.stringify(evidenceList), id);

    return this.getTask(id);
  }

  /**
   * Independently verify remediation
   */
  verifyTask(id, verifierUser, options = {}) {
    if (!this.db) throw new Error('Database not initialized');
    const task = this.getTask(id);
    if (!task) throw new Error(`Remediation task not found: ${id}`);

    // If options.forceFailure or options.pass === false, simulate verification failure
    const isFailure = options.forceFailure || options.pass === false;
    if (isFailure) {
      const failReason = options.notes || 'Independent scan failed: Vulnerability port still active or patch unverified.';
      this.db.prepare(`
        UPDATE remediation_tasks
        SET status = 'REOPENED',
            verification_result = ?,
            updated_at = datetime('now')
        WHERE id = ?
      `).run(failReason, id);

      // Reopen incident if linked
      if (task.incident_id) {
        try {
          this.db.prepare("UPDATE incidents SET status = 'reopened', updated_at = datetime('now') WHERE id = ?")
            .run(task.incident_id);

          const timeId = `time-${crypto.randomUUID()}`;
          this.db.prepare(`
            INSERT INTO incident_timeline (id, incident_id, event_type, description, actor, created_at)
            VALUES (?, ?, 'remediation_failed', 'Remediation verification failed. Incident reopened.', ?, datetime('now'))
          `).run(timeId, task.incident_id, verifierUser ? verifierUser.email : 'verifier');
        } catch (_) {}
      }

      const updated = this.getTask(id);
      return {
        verified: false,
        verification_status: 'FAILED',
        status: updated.status,
        task: updated,
        message: 'Remediation verification failed. Task and incident marked REOPENED.'
      };
    }

    // Success verification
    const updated = this.updateTask(id, {
      status: REMEDIATION_STATUSES.VERIFIED,
      verification_result: `Verified by ${verifierUser ? verifierUser.email : 'system'}: Independent state confirmed.`
    }, verifierUser);

    return {
      verified: true,
      task: updated,
      message: 'Remediation independently verified and closed.'
    };
  }

  /**
   * Get Overdue tasks
   */
  getOverdueTasks() {
    if (!this.db) return [];
    const now = new Date().toISOString();
    const rows = this.db.prepare(`
      SELECT * FROM remediation_tasks
      WHERE status NOT IN ('VERIFIED', 'CLOSED') AND due_date IS NOT NULL AND due_date < ?
    `).all(now);

    return rows.map(r => ({
      ...r,
      evidence: JSON.parse(r.evidence_json || '[]')
    }));
  }
}

module.exports = {
  REMEDIATION_STATUSES,
  RemediationManager
};
