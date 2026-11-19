/**
 * engine/responseLibrary.js — SENTIQ SOAR Response Action Library & State Machine
 * Phase 5: Controlled Incident Response, SOAR Automation & Remediation Verification
 *
 * Implements:
 * - 13 standardized response action types
 * - Strict server-side state machine:
 *   PENDING_APPROVAL -> APPROVED -> EXECUTING -> EXECUTED -> VERIFYING -> VERIFIED
 *   Additional terminal / exceptional states: REJECTED, FAILED, CANCELLED, EXPIRED, ROLLBACK_REQUIRED, ROLLED_BACK
 * - Role-Based Approval requirements & Separation of Duties (anti-self-approval)
 * - Target input validation & sanitization
 */

'use strict';

const crypto = require('node:crypto');

const ACTION_TYPES = {
  BLOCK_IP: 'block_ip',
  DISABLE_ACCOUNT: 'disable_account',
  REVOKE_SESSIONS: 'revoke_sessions',
  ISOLATE_ENDPOINT: 'isolate_endpoint',
  QUARANTINE_FILE: 'quarantine_file',
  ADD_IP_WATCHLIST: 'add_ip_watchlist',
  ADD_DOMAIN_WATCHLIST: 'add_domain_watchlist',
  CREATE_INVESTIGATION_TASK: 'create_investigation_task',
  ASSIGN_INCIDENT: 'assign_incident',
  ESCALATE_INCIDENT: 'escalate_incident',
  NOTIFY_ADMIN: 'notify_admin',
  REQUEST_EVIDENCE: 'request_evidence',
  MARK_REMEDIATION_COMPLETED: 'mark_remediation_completed'
};

const ACTION_STATES = {
  PENDING_APPROVAL: 'PENDING_APPROVAL',
  APPROVED: 'APPROVED',
  EXECUTING: 'EXECUTING',
  EXECUTED: 'EXECUTED',
  VERIFYING: 'VERIFYING',
  VERIFIED: 'VERIFIED',
  REJECTED: 'REJECTED',
  FAILED: 'FAILED',
  CANCELLED: 'CANCELLED',
  EXPIRED: 'EXPIRED',
  ROLLBACK_REQUIRED: 'ROLLBACK_REQUIRED',
  ROLLED_BACK: 'ROLLED_BACK'
};

// Valid state transitions
const STATE_TRANSITIONS = {
  [ACTION_STATES.PENDING_APPROVAL]: [ACTION_STATES.APPROVED, ACTION_STATES.REJECTED, ACTION_STATES.EXPIRED, ACTION_STATES.CANCELLED],
  [ACTION_STATES.APPROVED]: [ACTION_STATES.EXECUTING, ACTION_STATES.CANCELLED],
  [ACTION_STATES.EXECUTING]: [ACTION_STATES.EXECUTED, ACTION_STATES.FAILED],
  [ACTION_STATES.EXECUTED]: [ACTION_STATES.VERIFYING, ACTION_STATES.FAILED, ACTION_STATES.ROLLBACK_REQUIRED],
  [ACTION_STATES.VERIFYING]: [ACTION_STATES.VERIFIED, ACTION_STATES.FAILED, ACTION_STATES.ROLLBACK_REQUIRED],
  [ACTION_STATES.ROLLBACK_REQUIRED]: [ACTION_STATES.ROLLED_BACK, ACTION_STATES.FAILED],
  // Terminal states
  [ACTION_STATES.VERIFIED]: [ACTION_STATES.ROLLBACK_REQUIRED],
  [ACTION_STATES.REJECTED]: [],
  [ACTION_STATES.FAILED]: [ACTION_STATES.EXECUTING], // Allow retry from failed
  [ACTION_STATES.CANCELLED]: [],
  [ACTION_STATES.EXPIRED]: [],
  [ACTION_STATES.ROLLED_BACK]: []
};

// Authorization & Impact Policy per Action
const ACTION_POLICY = {
  [ACTION_TYPES.BLOCK_IP]: {
    high_impact: false,
    requires_approval: true,
    permitted_approver_roles: ['soc-manager', 'security-admin', 'ciso'],
    target_type: 'ip'
  },
  [ACTION_TYPES.DISABLE_ACCOUNT]: {
    high_impact: true,
    requires_approval: true,
    permitted_approver_roles: ['soc-manager', 'security-admin', 'ciso'],
    separation_of_duties: true,
    target_type: 'account'
  },
  [ACTION_TYPES.REVOKE_SESSIONS]: {
    high_impact: false,
    requires_approval: true,
    permitted_approver_roles: ['soc-manager', 'security-admin', 'ciso'],
    target_type: 'account'
  },
  [ACTION_TYPES.ISOLATE_ENDPOINT]: {
    high_impact: true,
    requires_approval: true,
    permitted_approver_roles: ['soc-manager', 'security-admin', 'ciso'],
    separation_of_duties: true,
    target_type: 'host'
  },
  [ACTION_TYPES.QUARANTINE_FILE]: {
    high_impact: false,
    requires_approval: true,
    permitted_approver_roles: ['soc-manager', 'security-admin', 'ciso'],
    target_type: 'file'
  },
  [ACTION_TYPES.ADD_IP_WATCHLIST]: {
    high_impact: false,
    requires_approval: false,
    permitted_approver_roles: ['analyst', 'soc-manager', 'security-admin', 'ciso'],
    target_type: 'ip'
  },
  [ACTION_TYPES.ADD_DOMAIN_WATCHLIST]: {
    high_impact: false,
    requires_approval: false,
    permitted_approver_roles: ['analyst', 'soc-manager', 'security-admin', 'ciso'],
    target_type: 'domain'
  },
  [ACTION_TYPES.CREATE_INVESTIGATION_TASK]: {
    high_impact: false,
    requires_approval: false,
    permitted_approver_roles: ['analyst', 'soc-manager', 'security-admin', 'ciso'],
    target_type: 'task'
  },
  [ACTION_TYPES.ASSIGN_INCIDENT]: {
    high_impact: false,
    requires_approval: false,
    permitted_approver_roles: ['soc-manager', 'security-admin', 'ciso'],
    target_type: 'incident'
  },
  [ACTION_TYPES.ESCALATE_INCIDENT]: {
    high_impact: false,
    requires_approval: false,
    permitted_approver_roles: ['analyst', 'soc-manager', 'security-admin', 'ciso'],
    target_type: 'incident'
  },
  [ACTION_TYPES.NOTIFY_ADMIN]: {
    high_impact: false,
    requires_approval: false,
    permitted_approver_roles: ['analyst', 'soc-manager', 'security-admin', 'ciso'],
    target_type: 'notification'
  },
  [ACTION_TYPES.REQUEST_EVIDENCE]: {
    high_impact: false,
    requires_approval: false,
    permitted_approver_roles: ['analyst', 'soc-manager', 'security-admin', 'ciso'],
    target_type: 'incident'
  },
  [ACTION_TYPES.MARK_REMEDIATION_COMPLETED]: {
    high_impact: false,
    requires_approval: true,
    permitted_approver_roles: ['soc-manager', 'security-admin', 'ciso'],
    target_type: 'remediation'
  }
};

/**
 * Validate Target format according to target type
 */
function validateTarget(actionType, target) {
  if (!target || typeof target !== 'string' || !target.trim()) {
    return { valid: false, error: 'Target identifier is required.' };
  }

  const clean = target.trim();
  const policy = ACTION_POLICY[actionType];
  const targetType = policy ? policy.target_type : 'generic';

  if (targetType === 'ip') {
    const ipv4Regex = /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
    const ipv6Regex = /^[a-fA-F0-9:]+$/;
    if (!ipv4Regex.test(clean) && !ipv6Regex.test(clean)) {
      return { valid: false, error: `Invalid IP target "${clean}". Dotted-quad IPv4 or valid IPv6 expected.` };
    }
  } else if (targetType === 'domain') {
    if (!/^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/.test(clean)) {
      return { valid: false, error: `Invalid Domain target "${clean}". Valid FQDN expected.` };
    }
  } else if (targetType === 'account') {
    if (clean.length < 2 || clean.length > 80 || /[\s;'"<>]/.test(clean)) {
      return { valid: false, error: `Invalid account username/identifier "${clean}".` };
    }
  } else if (targetType === 'host') {
    if (clean.length < 2 || clean.length > 100 || !/^[a-zA-Z0-9.\-_ ()]+$/.test(clean)) {
      return { valid: false, error: `Invalid endpoint host identifier "${clean}".` };
    }
  } else if (targetType === 'file') {
    if (clean.length < 3) {
      return { valid: false, error: `Invalid file path or hash target "${clean}".` };
    }
  }

  return { valid: true, cleanTarget: clean, targetType };
}

/**
 * Validate State Transition
 */
function canTransition(currentState, targetState) {
  if (!currentState || !targetState) return false;
  const allowed = STATE_TRANSITIONS[currentState];
  return Array.isArray(allowed) && allowed.includes(targetState);
}

/**
 * Validate Approval Eligibility
 */
function canUserApprove(user, actionRecord) {
  if (!user || !actionRecord) return { allowed: false, reason: 'Missing user or action context.' };

  const policy = ACTION_POLICY[actionRecord.action_type];
  if (!policy) return { allowed: false, reason: `Unknown action type "${actionRecord.action_type}".` };

  // 1. Role check
  if (!policy.permitted_approver_roles.includes(user.role)) {
    return {
      allowed: false,
      reason: `Role "${user.role}" is not authorized to approve "${actionRecord.action_type}". Required: ${policy.permitted_approver_roles.join(', ')}`
    };
  }

  // 2. Separation of Duties: Prohibit self-approval on high-impact actions
  if (policy.separation_of_duties && (
    (actionRecord.requester_id && actionRecord.requester_id === user.userId) ||
    (actionRecord.requester_email && actionRecord.requester_email.toLowerCase() === (user.email || '').toLowerCase())
  )) {
    return {
      allowed: false,
      reason: 'Separation of duties policy violation: Users cannot approve their own high-impact actions.'
    };
  }

  // 3. Expiration check
  if (actionRecord.approval_expires_at) {
    const expires = new Date(actionRecord.approval_expires_at).getTime();
    if (Date.now() > expires) {
      return { allowed: false, reason: 'Approval request has expired.' };
    }
  }

  return { allowed: true };
}

class ResponseLibrary {
  constructor(db = null) {
    this.db = db;
  }

  setDatabase(db) {
    this.db = db;
  }

  /**
   * Request a new response action
   */
  createAction(params, user) {
    if (!this.db) throw new Error('Database not initialized');
    if (!Object.values(ACTION_TYPES).includes(params.action_type)) {
      throw new Error(`Invalid action_type: "${params.action_type}". Allowed types: ${Object.values(ACTION_TYPES).join(', ')}`);
    }

    const valTarget = validateTarget(params.action_type, params.target);
    if (!valTarget.valid) {
      throw new Error(valTarget.error);
    }

    const policy = ACTION_POLICY[params.action_type];
    const needsApproval = policy.requires_approval;
    const initialStatus = needsApproval ? ACTION_STATES.PENDING_APPROVAL : ACTION_STATES.APPROVED;

    const actionId = `action-${crypto.randomUUID()}`;
    const expiresAt = needsApproval ? new Date(Date.now() + 24 * 3600 * 1000).toISOString() : null; // 24hr expiry

    let validUserId = null;
    if (user && user.userId) {
      try {
        const uRow = this.db.prepare('SELECT id FROM users WHERE id = ?').get(user.userId);
        if (uRow) {
          validUserId = user.userId;
        } else {
          const defaultHash = 'pbkdf2_sha512$100000$ephemeral$ephemeral';
          this.db.prepare(`
            INSERT OR IGNORE INTO users (id, email, password_hash, full_name, organization, role_id, created_at, updated_at)
            VALUES (?, ?, ?, ?, 'SENTIQ Security Operations', ?, datetime('now'), datetime('now'))
          `).run(user.userId, user.email || `${user.userId}@sentiq.internal`, defaultHash, user.email || user.userId, user.role || 'analyst');
          validUserId = user.userId;
        }
      } catch (_) {}
    }

    let validIncidentId = null;
    if (params.incident_id) {
      try {
        const incRow = this.db.prepare('SELECT id FROM incidents WHERE id = ?').get(params.incident_id);
        if (incRow) validIncidentId = params.incident_id;
      } catch (_) {}
    }

    let validAlertId = null;
    if (params.alert_id) {
      try {
        const altRow = this.db.prepare('SELECT id FROM alerts WHERE id = ?').get(params.alert_id);
        if (altRow) validAlertId = params.alert_id;
      } catch (_) {}
    }

    const stmt = this.db.prepare(`
      INSERT INTO response_actions (
        id, action_type, target, target_type, incident_id, alert_id, playbook_run_id,
        actor_id, actor_email, actor_role, requester_id, requester_email,
        status, execution_mode, approval_expires_at, is_simulated, result_message, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, datetime('now'))
    `);

    stmt.run(
      actionId,
      params.action_type,
      valTarget.cleanTarget,
      valTarget.targetType,
      validIncidentId,
      validAlertId,
      params.playbook_run_id || null,
      validUserId,
      user.email,
      user.role,
      user.userId || user.email,
      user.email,
      initialStatus,
      params.execution_mode || 'simulation',
      expiresAt,
      needsApproval ? 'Awaiting authorization review.' : 'Pre-approved operational action.'
    );

    // If approval is required, create approval request record
    if (needsApproval) {
      const approvalId = `appr-${crypto.randomUUID()}`;
      this.db.prepare(`
        INSERT INTO action_approvals (
          id, action_id, requester_id, required_role, status, expires_at, created_at
        ) VALUES (?, ?, ?, ?, 'PENDING', ?, datetime('now'))
      `).run(
        approvalId,
        actionId,
        validUserId,
        policy.permitted_approver_roles[0],
        expiresAt
      );
    }

    // Append to incident timeline if incident_id provided
    if (params.incident_id) {
      try {
        const timeId = `time-${crypto.randomUUID()}`;
        this.db.prepare(`
          INSERT INTO incident_timeline (id, incident_id, event_type, description, actor, created_at)
          VALUES (?, ?, 'response_proposed', ?, ?, datetime('now'))
        `).run(
          timeId,
          params.incident_id,
          `Response action "${params.action_type}" proposed against target "${valTarget.cleanTarget}" (${initialStatus}).`,
          user.email
        );
      } catch (_) {}
    }

    return this.getAction(actionId);
  }

  /**
   * Get single action record
   */
  getAction(actionId) {
    if (!this.db) return null;
    return this.db.prepare('SELECT * FROM response_actions WHERE id = ?').get(actionId);
  }

  /**
   * List actions with filters
   */
  listActions(filters = {}) {
    if (!this.db) return [];
    let query = 'SELECT * FROM response_actions WHERE 1=1';
    const params = [];

    if (filters.status) {
      query += ' AND status = ?';
      params.push(filters.status.toUpperCase());
    }
    if (filters.action_type) {
      query += ' AND action_type = ?';
      params.push(filters.action_type);
    }
    if (filters.incident_id) {
      query += ' AND incident_id = ?';
      params.push(filters.incident_id);
    }

    query += ' ORDER BY created_at DESC LIMIT ?';
    params.push(filters.limit || 100);

    return this.db.prepare(query).all(...params);
  }

  /**
   * Approve response action
   */
  approveAction(actionId, approverUser, comments = '') {
    if (!this.db) throw new Error('Database not initialized');

    const action = this.getAction(actionId);
    if (!action) throw new Error(`Action not found: ${actionId}`);

    if (action.status !== ACTION_STATES.PENDING_APPROVAL) {
      throw new Error(`Cannot approve action in status "${action.status}". Expected PENDING_APPROVAL.`);
    }

    const check = canUserApprove(approverUser, action);
    if (!check.allowed) {
      throw new Error(`Approval denied: ${check.reason}`);
    }

    // Atomic transition to APPROVED
    this.db.prepare(`
      UPDATE response_actions
      SET status = ?,
          approved_by = ?,
          result_message = ?
      WHERE id = ?
    `).run(
      ACTION_STATES.APPROVED,
      approverUser.email,
      `Approved by ${approverUser.role} (${approverUser.email}): ${comments || 'Action verified and approved.'}`,
      actionId
    );

    // Update approval record
    let validApproverId = null;
    if (approverUser && approverUser.userId) {
      try {
        const uRow = this.db.prepare('SELECT id FROM users WHERE id = ?').get(approverUser.userId);
        if (uRow) {
          validApproverId = approverUser.userId;
        } else {
          const defaultHash = 'pbkdf2_sha512$100000$ephemeral$ephemeral';
          this.db.prepare(`
            INSERT OR IGNORE INTO users (id, email, password_hash, full_name, organization, role_id, created_at, updated_at)
            VALUES (?, ?, ?, ?, 'SENTIQ Security Operations', ?, datetime('now'), datetime('now'))
          `).run(approverUser.userId, approverUser.email || `${approverUser.userId}@sentiq.internal`, defaultHash, approverUser.email || approverUser.userId, approverUser.role || 'soc-manager');
          validApproverId = approverUser.userId;
        }
      } catch (_) {}
    }

    this.db.prepare(`
      UPDATE action_approvals
      SET status = 'APPROVED',
          approver_id = ?,
          decided_at = datetime('now')
      WHERE action_id = ?
    `).run(validApproverId, actionId);

    // Record on timeline
    if (action.incident_id) {
      try {
        const timeId = `time-${crypto.randomUUID()}`;
        this.db.prepare(`
          INSERT INTO incident_timeline (id, incident_id, event_type, description, actor, created_at)
          VALUES (?, ?, 'action_approved', ?, ?, datetime('now'))
        `).run(
          timeId,
          action.incident_id,
          `Action "${action.action_type}" against "${action.target}" was approved by ${approverUser.role}.`,
          approverUser.email
        );
      } catch (_) {}
    }

    return this.getAction(actionId);
  }

  /**
   * Reject response action (Mandatory rejection reason required)
   */
  rejectAction(actionId, rejectorUser, reason) {
    if (!this.db) throw new Error('Database not initialized');
    if (!reason || typeof reason !== 'string' || reason.trim().length < 5) {
      throw new Error('Mandatory rejection reason required (minimum 5 characters).');
    }

    const action = this.getAction(actionId);
    if (!action) throw new Error(`Action not found: ${actionId}`);

    if (action.status !== ACTION_STATES.PENDING_APPROVAL) {
      throw new Error(`Cannot reject action in status "${action.status}". Expected PENDING_APPROVAL.`);
    }

    const check = canUserApprove(rejectorUser, action);
    if (!check.allowed) {
      throw new Error(`Rejection authorization denied: ${check.reason}`);
    }

    const cleanReason = reason.trim();

    this.db.prepare(`
      UPDATE response_actions
      SET status = ?,
          rejection_reason = ?,
          result_message = ?
      WHERE id = ?
    `).run(
      ACTION_STATES.REJECTED,
      cleanReason,
      `Rejected by ${rejectorUser.role} (${rejectorUser.email}): ${cleanReason}`,
      actionId
    );

    let validRejectorId = null;
    if (rejectorUser && rejectorUser.userId) {
      try {
        const uRow = this.db.prepare('SELECT id FROM users WHERE id = ?').get(rejectorUser.userId);
        if (uRow) {
          validRejectorId = rejectorUser.userId;
        } else {
          const defaultHash = 'pbkdf2_sha512$100000$ephemeral$ephemeral';
          this.db.prepare(`
            INSERT OR IGNORE INTO users (id, email, password_hash, full_name, organization, role_id, created_at, updated_at)
            VALUES (?, ?, ?, ?, 'SENTIQ Security Operations', ?, datetime('now'), datetime('now'))
          `).run(rejectorUser.userId, rejectorUser.email || `${rejectorUser.userId}@sentiq.internal`, defaultHash, rejectorUser.email || rejectorUser.userId, rejectorUser.role || 'ciso');
          validRejectorId = rejectorUser.userId;
        }
      } catch (_) {}
    }

    this.db.prepare(`
      UPDATE action_approvals
      SET status = 'REJECTED',
          approver_id = ?,
          rejection_reason = ?,
          decided_at = datetime('now')
      WHERE action_id = ?
    `).run(validRejectorId, cleanReason, actionId);

    // Record on timeline
    if (action.incident_id) {
      try {
        const timeId = `time-${crypto.randomUUID()}`;
        this.db.prepare(`
          INSERT INTO incident_timeline (id, incident_id, event_type, description, actor, created_at)
          VALUES (?, ?, 'action_rejected', ?, ?, datetime('now'))
        `).run(
          timeId,
          action.incident_id,
          `Action "${action.action_type}" against "${action.target}" was REJECTED: ${cleanReason}`,
          rejectorUser.email
        );
      } catch (_) {}
    }

    return this.getAction(actionId);
  }

  /**
   * Check & Expire stale approvals
   */
  expireStaleApprovals() {
    if (!this.db) return 0;
    const now = new Date().toISOString();

    const stale = this.db.prepare(`
      SELECT id FROM response_actions
      WHERE status = 'PENDING_APPROVAL' AND approval_expires_at IS NOT NULL AND approval_expires_at < ?
    `).all(now);

    for (const r of stale) {
      this.db.prepare(`
        UPDATE response_actions
        SET status = 'EXPIRED',
            result_message = 'Approval request expired automatically after SLA timeout.'
        WHERE id = ?
      `).run(r.id);

      this.db.prepare(`
        UPDATE action_approvals SET status = 'EXPIRED', decided_at = datetime('now') WHERE action_id = ?
      `).run(r.id);
    }

    return stale.length;
  }
}

module.exports = {
  ACTION_TYPES,
  ACTION_STATES,
  ACTION_POLICY,
  validateTarget,
  canTransition,
  canUserApprove,
  ResponseLibrary
};
