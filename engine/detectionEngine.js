/**
 * engine/detectionEngine.js — SENTIQ Safe Structured AST Detection Engine
 * 
 * Features:
 * - Safe recursive AST condition parser without eval() or dynamic code execution
 * - Rich operators: equals, not_equals, contains, starts_with, greater_than, less_than, in, exists, matches
 * - Logical combinators: AND, OR, NOT
 * - Stateful threshold & sliding-window evaluation backed by indexed SQLite queries
 * - Support for 8 mandatory detection rules (brute-force, port scan, C2, priv-esc, multi-asset, IOC match, auth anomaly)
 * - Safe dry-run rule testing utility
 */

'use strict';

/**
 * Safely retrieves a property from an event object.
 * @param {object} event - The event object
 * @param {string} path - Property name or dot-notation path
 * @returns {any} Property value or undefined
 */
function getEventValue(event, path) {
  if (!event || !path) return undefined;
  
  // Direct property check
  if (path in event) return event[path];

  // Common aliases
  const aliasMap = {
    'eventType': 'event_type',
    'event_type': 'eventType',
    'sourceIp': 'source_ip',
    'source_ip': 'sourceIp',
    'destIp': 'dest_ip',
    'dest_ip': 'destIp',
    'sourcePort': 'source_port',
    'source_port': 'sourcePort',
    'destPort': 'dest_port',
    'dest_port': 'destPort',
    'targetHost': 'hostname',
    'hostname': 'targetHost',
    'payload': 'raw_payload',
    'raw_payload': 'payload'
  };

  if (aliasMap[path] && aliasMap[path] in event) {
    return event[aliasMap[path]];
  }

  // Nested dot notation traversal
  const parts = path.split('.');
  let curr = event;
  for (const p of parts) {
    if (curr === null || curr === undefined || typeof curr !== 'object') return undefined;
    curr = curr[p];
  }
  return curr;
}

/**
 * Safely evaluates a single atomic AST condition leaf.
 * @param {object} cond - { field, operator, value }
 * @param {object} event - The normalized security event
 * @returns {boolean}
 */
function evaluateAtomicCondition(cond, event) {
  if (!cond || typeof cond !== 'object') return false;

  const field = cond.field;
  const operator = (cond.operator || 'equals').toLowerCase();
  const targetVal = cond.value;
  const actualVal = getEventValue(event, field);

  switch (operator) {
    case 'equals':
    case '==':
    case 'eq':
      if (typeof actualVal === 'string' && typeof targetVal === 'string') {
        return actualVal.toLowerCase() === targetVal.toLowerCase();
      }
      return actualVal === targetVal;

    case 'not_equals':
    case '!=':
    case 'neq':
      if (typeof actualVal === 'string' && typeof targetVal === 'string') {
        return actualVal.toLowerCase() !== targetVal.toLowerCase();
      }
      return actualVal !== targetVal;

    case 'contains':
      if (actualVal === null || actualVal === undefined) return false;
      const strActual = String(actualVal).toLowerCase();
      const strTarget = String(targetVal).toLowerCase();
      return strActual.includes(strTarget);

    case 'starts_with':
      if (actualVal === null || actualVal === undefined) return false;
      return String(actualVal).toLowerCase().startsWith(String(targetVal).toLowerCase());

    case 'greater_than':
    case '>':
    case 'gt':
      return Number(actualVal) > Number(targetVal);

    case 'less_than':
    case '<':
    case 'lt':
      return Number(actualVal) < Number(targetVal);

    case 'in':
      if (Array.isArray(targetVal)) {
        if (actualVal === null || actualVal === undefined) return false;
        return targetVal.some(item => {
          if (typeof item === 'string' && typeof actualVal === 'string') {
            return item.toLowerCase() === actualVal.toLowerCase();
          }
          return item == actualVal;
        });
      }
      if (typeof targetVal === 'string' && actualVal !== null && actualVal !== undefined) {
        return targetVal.toLowerCase().includes(String(actualVal).toLowerCase());
      }
      return false;

    case 'exists':
      return actualVal !== null && actualVal !== undefined && actualVal !== '';

    case 'matches':
    case 'regex':
      if (actualVal === null || actualVal === undefined) return false;
      try {
        const pattern = typeof targetVal === 'string' ? targetVal : String(targetVal);
        // Guard against overly long regex strings
        if (pattern.length > 256) return false;
        const re = new RegExp(pattern, 'i');
        return re.test(String(actualVal));
      } catch (_) {
        return false;
      }

    default:
      return false;
  }
}

/**
 * Safely evaluates an arbitrary structured AST condition tree against an event.
 * @param {object|string} ast - AST JSON object or string
 * @param {object} event - Security event
 * @returns {boolean}
 */
function evaluateCondition(ast, event) {
  if (!ast) return false;

  let parsed = ast;
  if (typeof ast === 'string') {
    try {
      parsed = JSON.parse(ast);
    } catch (_) {
      // If condition is legacy DSL string, handle common basic expressions safely
      const trimmed = ast.trim();
      if (trimmed.includes('failed_attempts')) {
        return (event.event_type === 'AUTH_FAILED' || event.eventType === 'auth_failure');
      }
      if (trimmed.includes('4444')) {
        return event.dest_port === 4444 || event.destPort === 4444 || (event.raw_payload && event.raw_payload.includes('4444'));
      }
      return false;
    }
  }

  if (!parsed || typeof parsed !== 'object') return false;

  // Logical AND
  if (Array.isArray(parsed.AND)) {
    return parsed.AND.length > 0 && parsed.AND.every(child => evaluateCondition(child, event));
  }

  // Logical OR
  if (Array.isArray(parsed.OR)) {
    return parsed.OR.length > 0 && parsed.OR.some(child => evaluateCondition(child, event));
  }

  // Logical NOT
  if (parsed.NOT !== undefined) {
    return !evaluateCondition(parsed.NOT, event);
  }

  // Atomic condition leaf
  if (parsed.field) {
    return evaluateAtomicCondition(parsed, event);
  }

  return false;
}

/**
 * Evaluates a detection rule (AST condition + sliding window threshold) against a new event.
 * @param {object} rule - Rule record from database
 * @param {object} event - Normalized security event
 * @param {object} db - SQLite database instance
 * @returns {{ triggered: boolean, matchedEvents: Array<object>, entity: string|null }}
 */
function evaluateRule(rule, event, db) {
  // If rule is disabled, never trigger
  if (rule.status && rule.status !== 'active') {
    return { triggered: false, matchedEvents: [], entity: null };
  }

  // Check event_source filter
  if (rule.event_source && rule.event_source !== 'all') {
    const evSource = (event.source || '').toLowerCase();
    const evCategory = (event.category || '').toLowerCase();
    const targetSource = rule.event_source.toLowerCase();
    const matchesSource = evSource === targetSource ||
      evCategory === targetSource ||
      evCategory.includes(targetSource) ||
      evSource.includes(targetSource);

    if (!matchesSource && targetSource !== 'all') {
      return { triggered: false, matchedEvents: [], entity: null };
    }
  }

  // 1. Evaluate AST condition on the current event
  const conditionMatches = evaluateCondition(rule.condition, event);
  if (!conditionMatches) {
    return { triggered: false, matchedEvents: [], entity: null };
  }

  const threshold = rule.threshold || 1;
  const windowSec = rule.time_window_sec || 60;
  const groupByField = rule.group_by || 'source_ip';
  const entity = getEventValue(event, groupByField) || event.source_ip || event.hostname || event.username || 'unknown';

  // 2. If single-event threshold, rule triggers immediately
  if (threshold <= 1) {
    // Special Rule 8 check: Credential Compromise Sequence (Failed Logins followed by Success)
    if (rule.id === 'rule-8' || (rule.name && rule.name.includes('Credential Compromise Sequence'))) {
      if (!db || !event.source_ip) {
        return { triggered: false, matchedEvents: [], entity };
      }
      try {
        const priorFailures = db.prepare(`
          SELECT * FROM security_events
          WHERE event_type = 'AUTH_FAILED'
          AND source_ip = ?
          AND created_at >= datetime('now', '-' || ? || ' seconds')
          ORDER BY created_at DESC
        `).all(event.source_ip, windowSec);

        if (priorFailures.length >= 2) {
          return {
            triggered: true,
            matchedEvents: [event, ...priorFailures],
            entity: event.source_ip
          };
        }
        return { triggered: false, matchedEvents: [], entity };
      } catch (_) {
        return { triggered: false, matchedEvents: [], entity };
      }
    }

    return {
      triggered: true,
      matchedEvents: [event],
      entity
    };
  }

  // 3. Multi-event threshold evaluation with sliding window in SQLite
  if (!db) {
    return { triggered: true, matchedEvents: [event], entity };
  }

  try {
    // Special Rule 3 check: Port scan probe across distinct destination ports
    if (rule.id === 'rule-3' || (rule.name && rule.name.toLowerCase().includes('port scan'))) {
      const srcIp = event.source_ip;
      if (!srcIp) return { triggered: false, matchedEvents: [], entity };

      const distinctPortEvents = db.prepare(`
        SELECT * FROM security_events
        WHERE (event_type IN ('PORT_SCAN', 'CONNECTION_ATTEMPT', 'TCP_SYN') OR dest_port IS NOT NULL)
        AND source_ip = ?
        AND created_at >= datetime('now', '-' || ? || ' seconds')
        GROUP BY dest_port
        ORDER BY created_at DESC
      `).all(srcIp, windowSec);

      if (distinctPortEvents.length >= threshold) {
        return {
          triggered: true,
          matchedEvents: distinctPortEvents,
          entity: srcIp
        };
      }
      return { triggered: false, matchedEvents: [], entity };
    }

    // Special Rule 6 check: Multiple distinct target assets probed by source IP
    if (rule.id === 'rule-6' || (rule.name && rule.name.toLowerCase().includes('multi-asset'))) {
      const srcIp = event.source_ip;
      if (!srcIp) return { triggered: false, matchedEvents: [], entity };

      const distinctAssetEvents = db.prepare(`
        SELECT * FROM security_events
        WHERE source_ip = ?
        AND (dest_ip IS NOT NULL OR asset_id IS NOT NULL)
        AND created_at >= datetime('now', '-' || ? || ' seconds')
        GROUP BY COALESCE(asset_id, dest_ip)
        ORDER BY created_at DESC
      `).all(srcIp, windowSec);

      if (distinctAssetEvents.length >= threshold) {
        return {
          triggered: true,
          matchedEvents: distinctAssetEvents,
          entity: srcIp
        };
      }
      return { triggered: false, matchedEvents: [], entity };
    }

    // Standard threshold: count matching events grouped by groupByField
    const dbGroupByCol = groupByField === 'username' ? 'username' : (groupByField === 'hostname' ? 'hostname' : 'source_ip');
    const matchedEvents = db.prepare(`
      SELECT * FROM security_events
      WHERE event_type = ?
      AND ${dbGroupByCol} = ?
      AND created_at >= datetime('now', '-' || ? || ' seconds')
      ORDER BY created_at DESC
    `).all(event.event_type, entity, windowSec);

    if (matchedEvents.length >= threshold) {
      return {
        triggered: true,
        matchedEvents: matchedEvents,
        entity
      };
    }
  } catch (err) {
    console.error('[DETECTION ENGINE ERROR]', err);
  }

  return { triggered: false, matchedEvents: [], entity };
}

/**
 * Runs the full detection rule evaluation pipeline across all active rules for an event.
 * @param {object} normalizedEvent - The normalized security event
 * @param {object} db - SQLite database instance
 * @returns {Array<{ rule: object, matchedEvents: Array<object>, entity: string }>}
 */
function evaluateAllRules(normalizedEvent, db) {
  if (!db || !normalizedEvent) return [];

  const activeRules = db.prepare(`
    SELECT * FROM detection_rules
    WHERE status = 'active'
    ORDER BY created_at DESC
  `).all();

  const triggeredResults = [];

  for (const rule of activeRules) {
    const result = evaluateRule(rule, normalizedEvent, db);
    if (result.triggered) {
      triggeredResults.push({
        rule,
        matchedEvents: result.matchedEvents,
        entity: result.entity
      });
    }
  }

  return triggeredResults;
}

/**
 * Tests an AST condition dry-run against a test event without touching the database.
 * @param {object|string} condition - The condition AST
 * @param {object} testEvent - Test event object
 * @returns {{ matched: boolean, reason: string }}
 */
function testRuleCondition(condition, testEvent) {
  try {
    const matched = evaluateCondition(condition, testEvent);
    return {
      matched,
      reason: matched ? 'Condition successfully evaluated to TRUE on test payload.' : 'Condition evaluated to FALSE.'
    };
  } catch (err) {
    return {
      matched: false,
      reason: 'Condition evaluation error: ' + err.message
    };
  }
}

module.exports = {
  getEventValue,
  evaluateAtomicCondition,
  evaluateCondition,
  evaluateRule,
  evaluateAllRules,
  testRuleCondition
};
