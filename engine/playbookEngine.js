/**
 * engine/playbookEngine.js — SENTIQ Incident Response Playbook Engine
 * Phase 5: Controlled Incident Response, SOAR Automation & Remediation Verification
 *
 * Implements:
 * - 5 Predefined Master IR Playbooks (Brute Force, Suspicious IP, Malware, Compromised Account, Multi-Asset)
 * - Safe workflow orchestration (Zero arbitrary code execution, deterministic step sequencing)
 * - Human-in-the-loop approval gating (Transitions to WAITING_APPROVAL on high-impact steps)
 * - Execution state persistence in playbook_runs SQLite table
 * - Automated post-action verification and incident timeline synchronization
 */

'use strict';

const crypto = require('node:crypto');
const { ResponseLibrary } = require('./responseLibrary');
const { SoarExecutionEngine } = require('./soarExecutionEngine');
const { VerificationEngine } = require('./verificationEngine');

class PlaybookEngine {
  constructor(db = null) {
    this.db = db;
    this.responseLib = new ResponseLibrary(db);
    this.soarExec = new SoarExecutionEngine(db);
    this.verifier = new VerificationEngine(db);
  }

  setDatabase(db) {
    this.db = db;
    this.responseLib.setDatabase(db);
    this.soarExec.setDatabase(db);
    this.verifier.setDatabase(db);
  }

  /**
   * List all configured playbooks
   */
  listPlaybooks(filters = {}) {
    if (!this.db) return [];
    let query = 'SELECT * FROM playbooks WHERE 1=1';
    const params = [];

    if (filters.is_active !== undefined) {
      query += ' AND is_active = ?';
      params.push(filters.is_active ? 1 : 0);
    }

    const rows = this.db.prepare(query).all(...params);
    return rows.map(r => ({
      ...r,
      trigger_conditions: JSON.parse(r.trigger_conditions_json || '{}'),
      required_inputs: JSON.parse(r.required_inputs_json || '[]'),
      workflow_steps: JSON.parse(r.workflow_steps_json || '[]'),
      recommended_actions: JSON.parse(r.recommended_actions_json || '[]'),
      approval_requirements: JSON.parse(r.approval_requirements_json || '{}'),
      execution_conditions: JSON.parse(r.execution_conditions_json || '{}'),
      verification_conditions: JSON.parse(r.verification_conditions_json || '{}'),
      failure_handling: JSON.parse(r.failure_handling_json || '{}'),
      rollback_instructions: JSON.parse(r.rollback_instructions_json || '{}')
    }));
  }

  /**
   * Get single playbook by ID
   */
  getPlaybook(id) {
    if (!this.db) return null;
    const row = this.db.prepare('SELECT * FROM playbooks WHERE id = ?').get(id);
    if (!row) return null;

    return {
      ...row,
      trigger_conditions: JSON.parse(row.trigger_conditions_json || '{}'),
      required_inputs: JSON.parse(row.required_inputs_json || '[]'),
      workflow_steps: JSON.parse(row.workflow_steps_json || '[]'),
      recommended_actions: JSON.parse(row.recommended_actions_json || '[]'),
      approval_requirements: JSON.parse(row.approval_requirements_json || '{}'),
      execution_conditions: JSON.parse(row.execution_conditions_json || '{}'),
      verification_conditions: JSON.parse(row.verification_conditions_json || '{}'),
      failure_handling: JSON.parse(row.failure_handling_json || '{}'),
      rollback_instructions: JSON.parse(row.rollback_instructions_json || '{}')
    };
  }

  /**
   * Trigger a playbook run on an incident or alert
   */
  async runPlaybook(playbookId, context, user) {
    if (!this.db) throw new Error('Database not initialized');

    const pb = this.getPlaybook(playbookId);
    if (!pb) throw new Error(`Playbook not found: ${playbookId}`);
    if (pb.is_active === 0) throw new Error(`Playbook "${pb.name}" is disabled.`);

    // 1. Validate required inputs
    for (const reqField of pb.required_inputs) {
      if (!context[reqField] && !context.target && !context.source_ip && !context.username) {
        throw new Error(`Missing required playbook input field: "${reqField}"`);
      }
    }

    const runId = `pbrun-${crypto.randomUUID()}`;
    const target = context.target || context.source_ip || context.username || context.affected_asset_ids || 'incident-target';
    const incidentId = context.incident_id || null;
    const alertId = context.alert_id || null;
    const mode = context.execution_mode || 'simulation';

    // Initial step states
    const stepsState = pb.workflow_steps.map((s, idx) => ({
      step_order: s.step_order,
      step_name: s.step_name,
      status: idx === 0 ? 'IN_PROGRESS' : 'PENDING',
      details: null
    }));

    this.db.prepare(`
      INSERT INTO playbook_runs (
        id, playbook_id, incident_id, alert_id, status, current_step_index,
        steps_state_json, initiated_by, execution_mode, start_time
      ) VALUES (?, ?, ?, ?, 'RUNNING', 0, ?, ?, ?, datetime('now'))
    `).run(
      runId,
      pb.id,
      incidentId,
      alertId,
      JSON.stringify(stepsState),
      user.email,
      mode
    );

    // Record on timeline
    if (incidentId) {
      try {
        const timeId = `time-${crypto.randomUUID()}`;
        this.db.prepare(`
          INSERT INTO incident_timeline (id, incident_id, event_type, description, actor, created_at)
          VALUES (?, ?, 'playbook_triggered', ?, ?, datetime('now'))
        `).run(
          timeId,
          incidentId,
          `IR Playbook "${pb.name}" (${pb.id} v${pb.version}) triggered by ${user.role} in ${mode.toUpperCase()} mode.`,
          user.email
        );
      } catch (_) {}
    }

    // Execute first primary proposed action
    let createdAction = null;
    let finalStatus = 'COMPLETED';
    let summary = `Playbook ${pb.name} executed successfully.`;

    if (pb.recommended_actions.length > 0) {
      const primaryActionType = pb.recommended_actions[0];
      try {
        createdAction = this.responseLib.createAction({
          action_type: primaryActionType,
          target: String(target),
          incident_id: incidentId,
          alert_id: alertId,
          playbook_run_id: runId,
          execution_mode: mode
        }, user);

        if (createdAction.status === 'PENDING_APPROVAL') {
          finalStatus = 'WAITING_APPROVAL';
          summary = `Playbook proposed action "${primaryActionType}" against "${target}". Awaiting required authorization.`;

          // Mark approval step
          const apprStep = stepsState.find(s => s.step_name.includes('approval'));
          if (apprStep) apprStep.status = 'WAITING_APPROVAL';
        } else {
          // Pre-approved action -> execute immediately
          const execRes = await this.soarExec.executeAction(createdAction.id, user, { execution_mode: mode });
          summary = `Playbook executed and action "${primaryActionType}" completed: ${execRes.result.summary}`;

          // Perform verification
          await this.verifier.verifyAction(createdAction.id);
        }
      } catch (err) {
        finalStatus = 'FAILED';
        summary = `Playbook action failed: ${err.message}`;
      }
    }

    // Update steps state to completed where applicable
    stepsState.forEach(s => {
      if (s.status !== 'WAITING_APPROVAL' && finalStatus !== 'FAILED') {
        s.status = 'COMPLETED';
      }
    });

    this.db.prepare(`
      UPDATE playbook_runs
      SET status = ?,
          steps_state_json = ?,
          end_time = datetime('now'),
          summary = ?
      WHERE id = ?
    `).run(
      finalStatus,
      JSON.stringify(stepsState),
      summary,
      runId
    );

    return {
      run_id: runId,
      playbook_id: pb.id,
      playbook_name: pb.name,
      status: finalStatus,
      execution_mode: mode,
      proposed_action: createdAction,
      summary,
      steps_state: stepsState
    };
  }

  /**
   * List Playbook execution runs
   */
  listPlaybookRuns(filters = {}) {
    if (!this.db) return [];
    let query = `
      SELECT pr.*, p.name AS playbook_name
      FROM playbook_runs pr
      JOIN playbooks p ON pr.playbook_id = p.id
      WHERE 1=1
    `;
    const params = [];

    if (filters.incident_id) {
      query += ' AND pr.incident_id = ?';
      params.push(filters.incident_id);
    }
    if (filters.status) {
      query += ' AND pr.status = ?';
      params.push(filters.status.toUpperCase());
    }

    query += ' ORDER BY pr.start_time DESC LIMIT ?';
    params.push(filters.limit || 50);

    const rows = this.db.prepare(query).all(...params);
    return rows.map(r => ({
      ...r,
      steps_state: JSON.parse(r.steps_state_json || '[]')
    }));
  }
}

module.exports = {
  PlaybookEngine
};
