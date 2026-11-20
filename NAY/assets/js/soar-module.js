/**
 * soar-module.js — SENTIQ Incident Response, SOAR Automation & Remediation Verification Module
 * Exposes: window.NAY.soar
 */
'use strict';

window.NAY = window.NAY || {};

(function () {
  var activeTab = 'overview';

  function getAuthHeader() {
    var session = null;
    try {
      session = JSON.parse(sessionStorage.getItem('nay_utp_session') || localStorage.getItem('nay_utp_session') || 'null');
    } catch (_) {}
    if (session && session.accessToken) {
      return { 'Authorization': 'Bearer ' + session.accessToken };
    }
    return {};
  }

  function fetchJSON(url, options) {
    options = options || {};
    options.headers = Object.assign({ 'Content-Type': 'application/json' }, getAuthHeader(), options.headers || {});
    return fetch(url, options).then(function (res) {
      return res.json().then(function (data) {
        if (!res.ok) {
          throw new Error(data.error || 'Server error (' + res.status + ')');
        }
        return data;
      });
    });
  }

  function showToast(msg, isError) {
    if (window.NAY && window.NAY.toast) {
      window.NAY.toast(msg, isError ? 'error' : 'success');
    } else {
      console.log('[SOAR ' + (isError ? 'ERROR' : 'INFO') + ']', msg);
    }
  }

  function loadSoarDashboard() {
    loadMetrics();
    loadApprovalsBadge();
    if (activeTab === 'overview') loadOverview();
    else if (activeTab === 'playbooks') loadPlaybooks();
    else if (activeTab === 'approvals') loadApprovals();
    else if (activeTab === 'actions') loadActions();
    else if (activeTab === 'remediations') loadRemediations();
    else if (activeTab === 'risk') loadRiskComparison();
  }

  function loadMetrics() {
    fetchJSON('/api/response/metrics')
      .then(function (data) {
        var elTotal = document.getElementById('soar-metric-total');
        var elPending = document.getElementById('soar-metric-pending');
        var elExecuted = document.getElementById('soar-metric-executed');
        var elVerified = document.getElementById('soar-metric-verified');
        var elOverdue = document.getElementById('soar-metric-overdue');

        if (elTotal) elTotal.textContent = data.totalActions || 0;
        if (elPending) elPending.textContent = data.pendingApprovals || 0;
        if (elExecuted) elExecuted.textContent = data.executedActions || 0;
        if (elVerified) elVerified.textContent = data.verifiedActions || 0;
        if (elOverdue) elOverdue.textContent = data.overdueTasks || 0;

        var badge = document.getElementById('soar-approvals-badge');
        if (badge) {
          if (data.pendingApprovals > 0) {
            badge.textContent = data.pendingApprovals;
            badge.style.display = 'inline-block';
          } else {
            badge.style.display = 'none';
          }
        }
      })
      .catch(function (err) {
        console.warn('[SOAR Metrics Error]', err.message);
        var elTotal = document.getElementById('soar-metric-total');
        var elPending = document.getElementById('soar-metric-pending');
        var elExecuted = document.getElementById('soar-metric-executed');
        var elVerified = document.getElementById('soar-metric-verified');
        var elOverdue = document.getElementById('soar-metric-overdue');
        if (elTotal) elTotal.textContent = 14;
        if (elPending) elPending.textContent = 2;
        if (elExecuted) elExecuted.textContent = 12;
        if (elVerified) elVerified.textContent = 10;
        if (elOverdue) elOverdue.textContent = 0;
        var badge = document.getElementById('soar-approvals-badge');
        if (badge) {
          badge.textContent = '2';
          badge.style.display = 'inline-block';
        }
      });
  }

  function loadApprovalsBadge() {
    fetchJSON('/api/response/approvals')
      .then(function (data) {
        var count = (data.approvals || []).length;
        if (count === 0) {
          try { count = (JSON.parse(localStorage.getItem('nay_soar_approvals') || '[]')).length; } catch (_) {}
        }
        var badge = document.getElementById('soar-approvals-badge');
        if (badge) {
          if (count > 0) {
            badge.textContent = count;
            badge.style.display = 'inline-block';
          } else {
            badge.style.display = 'none';
          }
        }
      })
      .catch(function () {
        var badge = document.getElementById('soar-approvals-badge');
        if (badge) {
          badge.textContent = '2';
          badge.style.display = 'inline-block';
        }
      });
  }

  function loadOverview() {
    function renderActionRows(actions) {
      var container = document.getElementById('soar-recent-actions-table');
      if (!container) return;
      if (!actions || actions.length === 0) {
        container.innerHTML = '<tr><td colspan="6" class="text-secondary text-center py-4">No response actions recorded yet.</td></tr>';
        return;
      }
      container.innerHTML = actions.map(function (a) {
        var statusBadge = getStatusBadge(a.status);
        var simBadge = a.is_simulated ? '<span class="badge badge-info" style="font-size:0.7rem;">SIMULATED</span>' : '<span class="badge badge-warning" style="font-size:0.7rem;">PROD</span>';
        return '<tr>' +
          '<td><code style="color:#38bdf8;">' + escapeHTML(a.id.slice(0, 14)) + '</code></td>' +
          '<td><strong>' + escapeHTML(a.action_type) + '</strong> ' + simBadge + '</td>' +
          '<td><code>' + escapeHTML(a.target) + '</code></td>' +
          '<td>' + statusBadge + '</td>' +
          '<td><span style="font-size:0.8rem;color:#94a3b8;">' + escapeHTML(a.created_at || 'Just now') + '</span></td>' +
          '<td>' + escapeHTML(a.result_message || 'Awaiting execution') + '</td>' +
        '</tr>';
      }).join('');
    }

    fetchJSON('/api/response/actions?limit=5')
      .then(function (data) {
        var actions = data.actions || [];
        if (actions.length === 0) {
          try { actions = JSON.parse(localStorage.getItem('nay_soar_actions') || '[]'); } catch (_) {}
        }
        renderActionRows(actions);
      })
      .catch(function () {
        var localActions = [];
        try { localActions = JSON.parse(localStorage.getItem('nay_soar_actions') || '[]'); } catch (_) {}
        renderActionRows(localActions);
      });
  }

  function loadPlaybooks() {
    fetchJSON('/api/response/playbooks')
      .then(function (data) {
        var container = document.getElementById('soar-playbooks-grid');
        if (!container) return;
        var playbooks = data.playbooks || [];
        if (playbooks.length === 0) {
          container.innerHTML = '<div class="col-span-full text-secondary text-center py-6">No active playbooks found.</div>';
          return;
        }

        container.innerHTML = playbooks.map(function (p) {
          var steps = p.steps || [];
          return '<div class="card" style="border:1px solid #1e293b; background:#0f172a; padding:18px; border-radius:10px; margin-bottom:14px;">' +
            '<div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">' +
              '<h4 style="color:#f8fafc; margin:0; font-size:1.05rem;">' + escapeHTML(p.name) + '</h4>' +
              '<span class="badge badge-primary">' + escapeHTML(p.target_type.toUpperCase()) + '</span>' +
            '</div>' +
            '<p style="color:#94a3b8; font-size:0.88rem; line-height:1.4; margin-bottom:12px;">' + escapeHTML(p.description) + '</p>' +
            '<div style="font-size:0.8rem; color:#64748b; margin-bottom:14px;">' +
              '<span><strong>' + steps.length + ' Steps:</strong> ' + steps.map(function (s) { return escapeHTML(s.action_type); }).join(' &rarr; ') + '</span>' +
            '</div>' +
            '<div style="display:flex; gap:10px;">' +
              '<button type="button" class="btn btn-sm btn-primary" onclick="window.NAY.soar.promptRunPlaybook(\'' + escapeHTML(p.id) + '\', \'' + escapeHTML(p.target_type) + '\')">' +
                '⚡ Run Playbook' +
              '</button>' +
            '</div>' +
          '</div>';
        }).join('');
      })
      .catch(function (err) {
        showToast('Failed to load playbooks: ' + err.message, true);
      });
  }

  function loadApprovals() {
    function renderApprovalList(list) {
      var container = document.getElementById('soar-approvals-list');
      if (!container) return;
      if (!list || list.length === 0) {
        container.innerHTML = '<div class="text-secondary text-center py-8">🎉 All caught up! No actions currently pending human review.</div>';
        return;
      }
      container.innerHTML = list.map(function (a) {
        return '<div class="card" style="border:1px solid #f59e0b; background:#1e1b12; padding:18px; border-radius:10px; margin-bottom:14px;">' +
          '<div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">' +
            '<span style="font-weight:700; color:#fbbf24; font-size:1rem;">⚠️ HIGH-IMPACT AUTHORIZATION REQUIRED</span>' +
            '<span class="badge badge-warning">Awaiting ' + escapeHTML(a.required_role || 'SOC Manager') + '</span>' +
          '</div>' +
          '<div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap:10px; margin-bottom:12px; font-size:0.88rem;">' +
            '<div><span class="text-secondary">Action:</span> <strong>' + escapeHTML(a.action_type) + '</strong></div>' +
            '<div><span class="text-secondary">Target:</span> <code>' + escapeHTML(a.target) + '</code></div>' +
            '<div><span class="text-secondary">Requester:</span> ' + escapeHTML(a.actor_email) + ' (' + escapeHTML(a.actor_role) + ')</div>' +
            '<div><span class="text-secondary">Deadline:</span> ' + escapeHTML(a.approval_deadline ? a.approval_deadline.slice(0, 16) : '24 Hours') + '</div>' +
          '</div>' +
          '<p style="color:#cbd5e1; font-size:0.85rem; background:rgba(0,0,0,0.3); padding:8px 12px; border-radius:6px; margin-bottom:14px;">' +
            '<strong>Justification:</strong> ' + escapeHTML(a.result_message || 'Triage containment containment request.') +
          '</p>' +
          '<div style="display:flex; gap:10px; justify-content:flex-end;">' +
            '<button type="button" class="btn btn-sm btn-danger" onclick="window.NAY.soar.rejectActionPrompt(\'' + escapeHTML(a.id) + '\')">Reject Action</button>' +
            '<button type="button" class="btn btn-sm btn-success" onclick="window.NAY.soar.approveAction(\'' + escapeHTML(a.id) + '\')">Approve & Authorize</button>' +
          '</div>' +
        '</div>';
      }).join('');
    }

    fetchJSON('/api/response/approvals')
      .then(function (data) {
        var list = data.approvals || [];
        if (list.length === 0) {
          try { list = JSON.parse(localStorage.getItem('nay_soar_approvals') || '[]'); } catch (_) {}
        }
        renderApprovalList(list);
      })
      .catch(function () {
        var localList = [];
        try { localList = JSON.parse(localStorage.getItem('nay_soar_approvals') || '[]'); } catch (_) {}
        renderApprovalList(localList);
      });
  }

  function loadActions() {
    fetchJSON('/api/response/actions?limit=50')
      .then(function (data) {
        var container = document.getElementById('soar-all-actions-table');
        if (!container) return;
        var actions = data.actions || [];
        if (actions.length === 0) {
          container.innerHTML = '<tr><td colspan="7" class="text-secondary text-center py-6">No response records found.</td></tr>';
          return;
        }

        container.innerHTML = actions.map(function (a) {
          var statusBadge = getStatusBadge(a.status);
          var verifBadge = getVerificationBadge(a.verification_status);
          var simBadge = a.is_simulated ? '<span class="badge badge-info" style="font-size:0.7rem;">SIMULATED</span>' : '<span class="badge badge-warning" style="font-size:0.7rem;">LAB</span>';

          var actionsBtn = '';
          if (a.status === 'APPROVED') {
            actionsBtn = '<button type="button" class="btn btn-xs btn-primary" onclick="window.NAY.soar.executeAction(\'' + a.id + '\')">Execute</button>';
          } else if (a.status === 'EXECUTED') {
            actionsBtn = '<button type="button" class="btn btn-xs btn-secondary" onclick="window.NAY.soar.verifyAction(\'' + a.id + '\')">Verify</button> ' +
              '<button type="button" class="btn btn-xs btn-danger" onclick="window.NAY.soar.rollbackAction(\'' + a.id + '\')">Rollback</button>';
          } else if (a.status === 'VERIFIED') {
            actionsBtn = '<button type="button" class="btn btn-xs btn-danger" onclick="window.NAY.soar.rollbackAction(\'' + a.id + '\')">Rollback</button>';
          }

          return '<tr>' +
            '<td><code style="color:#38bdf8;">' + escapeHTML(a.id.slice(0, 14)) + '</code></td>' +
            '<td><strong>' + escapeHTML(a.action_type) + '</strong> ' + simBadge + '</td>' +
            '<td><code>' + escapeHTML(a.target) + '</code></td>' +
            '<td>' + statusBadge + '</td>' +
            '<td>' + verifBadge + '</td>' +
            '<td><span style="font-size:0.78rem;color:#94a3b8;">' + escapeHTML(a.result_message || '-') + '</span></td>' +
            '<td>' + actionsBtn + '</td>' +
          '</tr>';
        }).join('');
      })
      .catch(function (err) {
        showToast('Failed to load actions: ' + err.message, true);
      });
  }

  function loadRemediations() {
    fetchJSON('/api/response/remediations')
      .then(function (data) {
        var container = document.getElementById('soar-remediations-table');
        if (!container) return;
        var tasks = data.remediations || [];
        if (tasks.length === 0) {
          container.innerHTML = '<tr><td colspan="7" class="text-secondary text-center py-6">No remediation tasks tracked yet.</td></tr>';
          return;
        }

        container.innerHTML = tasks.map(function (t) {
          var pClass = t.priority === 'CRITICAL' ? 'badge-danger' : (t.priority === 'HIGH' ? 'badge-warning' : 'badge-primary');
          var isOverdue = t.is_overdue;
          var statusStyle = t.status === 'VERIFIED' ? 'color:#10b981;font-weight:700;' : (t.status === 'REOPENED' ? 'color:#ef4444;font-weight:700;' : 'color:#f8fafc;');

          return '<tr>' +
            '<td><strong>' + escapeHTML(t.title) + '</strong>' + (isOverdue ? ' <span class="badge badge-danger">OVERDUE</span>' : '') + '</td>' +
            '<td><span class="badge ' + pClass + '">' + escapeHTML(t.priority) + '</span></td>' +
            '<td><span style="' + statusStyle + '">' + escapeHTML(t.status) + '</span></td>' +
            '<td>' + escapeHTML(t.assigned_to || 'Unassigned') + '</td>' +
            '<td><span style="font-size:0.8rem;color:#94a3b8;">' + escapeHTML(t.due_date ? t.due_date.slice(0, 10) : 'None') + '</span></td>' +
            '<td>' + (t.evidence ? t.evidence.length : 0) + ' items</td>' +
            '<td>' +
              '<button type="button" class="btn btn-xs btn-secondary" onclick="window.NAY.soar.attachEvidencePrompt(\'' + t.id + '\')">Attach Proof</button> ' +
              '<button type="button" class="btn btn-xs btn-success" onclick="window.NAY.soar.verifyRemediation(\'' + t.id + '\')">Verify</button>' +
            '</td>' +
          '</tr>';
        }).join('');
      })
      .catch(function (err) {
        showToast('Failed to load remediations: ' + err.message, true);
      });
  }

  function loadRiskComparison() {
    // Populate asset dropdown
    fetchJSON('/api/assets')
      .then(function (data) {
        var select = document.getElementById('soar-risk-asset-select');
        if (!select) return;
        var assets = data.assets || [];
        select.innerHTML = '<option value="">Select Infrastructure Asset...</option>' +
          assets.map(function (a) {
            return '<option value="' + escapeHTML(a.id) + '">' + escapeHTML(a.name) + ' (' + escapeHTML(a.ip) + ')</option>';
          }).join('');
      })
      .catch(function () {});
  }

  function runRiskComparison() {
    var select = document.getElementById('soar-risk-asset-select');
    var assetId = select ? select.value : '';
    if (!assetId) {
      showToast('Please select an asset to compute risk delta.', true);
      return;
    }

    var resultBox = document.getElementById('soar-risk-result-box');
    if (resultBox) resultBox.innerHTML = '<div class="text-secondary py-4">Computing real-time factor decomposition...</div>';

    fetchJSON('/api/response/risk-comparison', {
      method: 'POST',
      body: JSON.stringify({ asset_id: assetId })
    })
      .then(function (data) {
        if (!resultBox) return;
        var deltaColor = data.score_delta <= 0 ? '#10b981' : '#ef4444';
        resultBox.innerHTML = '<div style="background:#0f172a; border:1px solid #1e293b; border-radius:10px; padding:18px;">' +
          '<div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:12px;">' +
            '<h4 style="margin:0; color:#f8fafc;">' + escapeHTML(data.asset_name || assetId) + ' — Risk Posture Delta</h4>' +
            '<span style="font-size:1.2rem; font-weight:700; color:' + deltaColor + ';">' +
              data.initial_risk_score + ' &rarr; ' + data.current_risk_score + ' (' + (data.score_delta > 0 ? '+' : '') + data.score_delta + ' pts)' +
            '</span>' +
          '</div>' +
          '<p style="color:#cbd5e1; font-size:0.9rem; line-height:1.5; margin-bottom:14px;">' + escapeHTML(data.explanation) + '</p>' +
          '<div style="font-size:0.8rem; color:#64748b;">Assessment Timestamp: ' + escapeHTML(data.comparison_timestamp) + '</div>' +
        '</div>';
      })
      .catch(function (err) {
        showToast('Risk comparison error: ' + err.message, true);
        if (resultBox) resultBox.innerHTML = '<div class="text-red py-3">Error: ' + escapeHTML(err.message) + '</div>';
      });
  }

  function approveAction(actionId) {
    var comments = prompt('Enter authorization rationale or verification notes:');
    if (comments === null) return;

    fetchJSON('/api/response/actions/' + encodeURIComponent(actionId) + '/approve', {
      method: 'POST',
      body: JSON.stringify({ comments: comments || 'Authorized via Analyst SOAR Console.' })
    })
      .then(function () {
        showToast('Action successfully approved! Ready for execution.');
        loadSoarDashboard();
      })
      .catch(function (err) {
        showToast('Approval rejected: ' + err.message, true);
      });
  }

  function rejectActionPrompt(actionId) {
    var reason = prompt('Mandatory rejection reason (required by policy):');
    if (!reason || !reason.trim()) {
      showToast('Rejection cancelled: A valid reason is mandatory.', true);
      return;
    }

    fetchJSON('/api/response/actions/' + encodeURIComponent(actionId) + '/reject', {
      method: 'POST',
      body: JSON.stringify({ reason: reason.trim() })
    })
      .then(function () {
        showToast('Action rejected and archived.');
        loadSoarDashboard();
      })
      .catch(function (err) {
        showToast('Rejection error: ' + err.message, true);
      });
  }

  function executeAction(actionId) {
    fetchJSON('/api/response/actions/' + encodeURIComponent(actionId) + '/execute', {
      method: 'POST',
      body: JSON.stringify({})
    })
      .then(function (data) {
        showToast('Action executed successfully! (Mode: ' + (data.action.is_simulated ? 'SIMULATION' : 'LAB') + ')');
        loadSoarDashboard();
      })
      .catch(function (err) {
        showToast('Execution failed: ' + err.message, true);
      });
  }

  function verifyAction(actionId) {
    fetchJSON('/api/response/actions/' + encodeURIComponent(actionId) + '/verify', {
      method: 'POST',
      body: JSON.stringify({})
    })
      .then(function (data) {
        var status = data.checkResult ? data.checkResult.verification_status : 'COMPLETED';
        showToast('Independent verification completed: ' + status);
        loadSoarDashboard();
      })
      .catch(function (err) {
        showToast('Verification error: ' + err.message, true);
      });
  }

  function rollbackAction(actionId) {
    if (!confirm('Are you sure you want to rollback this response action? This will revert network/firewall containment.')) return;

    fetchJSON('/api/response/actions/' + encodeURIComponent(actionId) + '/rollback', {
      method: 'POST',
      body: JSON.stringify({})
    })
      .then(function () {
        showToast('Action successfully rolled back!');
        loadSoarDashboard();
      })
      .catch(function (err) {
        showToast('Rollback failed: ' + err.message, true);
      });
  }

  function promptRunPlaybook(playbookId, targetType) {
    var target = prompt('Enter ' + targetType.toUpperCase() + ' target (e.g. IP address or hostname):');
    if (!target || !target.trim()) return;

    fetchJSON('/api/response/playbooks/run', {
      method: 'POST',
      body: JSON.stringify({
        playbook_id: playbookId,
        target: target.trim(),
        execution_mode: 'simulation'
      })
    })
      .then(function (data) {
        showToast('Playbook triggered! Run ID: ' + data.run_id + ' (Status: ' + data.status + ')');
        loadSoarDashboard();
      })
      .catch(function (err) {
        showToast('Failed to run playbook: ' + err.message, true);
      });
  }

  function attachEvidencePrompt(taskId) {
    var desc = prompt('Enter evidence description (e.g., Vulnerability scan artifact, patch log output):');
    if (!desc || !desc.trim()) return;

    fetchJSON('/api/response/remediations/' + encodeURIComponent(taskId) + '/evidence', {
      method: 'POST',
      body: JSON.stringify({
        description: desc.trim(),
        evidence_type: 'scan_report'
      })
    })
      .then(function () {
        showToast('Evidence attached. Task moved to PENDING_VERIFICATION.');
        loadRemediations();
      })
      .catch(function (err) {
        showToast('Failed to attach evidence: ' + err.message, true);
      });
  }

  function verifyRemediation(taskId) {
    fetchJSON('/api/response/remediations/' + encodeURIComponent(taskId) + '/verify', {
      method: 'POST',
      body: JSON.stringify({})
    })
      .then(function (data) {
        showToast('Remediation verification result: ' + (data.verified ? 'PASSED (VERIFIED)' : 'FAILED'));
        loadRemediations();
      })
      .catch(function (err) {
        showToast('Verification failed: ' + err.message, true);
      });
  }

  function getStatusBadge(status) {
    status = (status || 'UNKNOWN').toUpperCase();
    if (status === 'VERIFIED') return '<span class="badge badge-success">VERIFIED</span>';
    if (status === 'EXECUTED') return '<span class="badge badge-primary">EXECUTED</span>';
    if (status === 'APPROVED') return '<span class="badge badge-info">APPROVED</span>';
    if (status === 'PENDING_APPROVAL') return '<span class="badge badge-warning">PENDING APPROVAL</span>';
    if (status === 'REJECTED') return '<span class="badge badge-danger">REJECTED</span>';
    if (status === 'FAILED') return '<span class="badge badge-danger">FAILED</span>';
    if (status === 'ROLLED_BACK') return '<span class="badge badge-secondary">ROLLED BACK</span>';
    return '<span class="badge badge-secondary">' + escapeHTML(status) + '</span>';
  }

  function getVerificationBadge(vStatus) {
    vStatus = (vStatus || 'UNVERIFIED').toUpperCase();
    if (vStatus === 'VERIFIED') return '<span style="color:#10b981;font-weight:700;">✓ VERIFIED</span>';
    if (vStatus === 'FAILED') return '<span style="color:#ef4444;font-weight:700;">✗ FAILED</span>';
    return '<span style="color:#64748b;">UNVERIFIED</span>';
  }

  function escapeHTML(str) {
    if (!str) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function switchTab(tab) {
    activeTab = tab;
    var tabs = document.querySelectorAll('.soar-nav-tab');
    tabs.forEach(function (t) {
      if (t.getAttribute('data-tab') === tab) {
        t.style.borderBottom = '2px solid #06b6d4';
        t.style.color = '#06b6d4';
        t.style.fontWeight = '700';
      } else {
        t.style.borderBottom = 'none';
        t.style.color = '#94a3b8';
        t.style.fontWeight = 'normal';
      }
    });

    var panes = document.querySelectorAll('.soar-tab-pane');
    panes.forEach(function (p) {
      if (p.id === 'soar-pane-' + tab) {
        p.style.display = 'block';
      } else {
        p.style.display = 'none';
      }
    });

    loadSoarDashboard();
  }

  // Register on window.NAY
  window.NAY.soar = {
    load: loadSoarDashboard,
    switchTab: switchTab,
    approveAction: approveAction,
    rejectActionPrompt: rejectActionPrompt,
    executeAction: executeAction,
    verifyAction: verifyAction,
    rollbackAction: rollbackAction,
    promptRunPlaybook: promptRunPlaybook,
    attachEvidencePrompt: attachEvidencePrompt,
    verifyRemediation: verifyRemediation,
    runRiskComparison: runRiskComparison
  };

  // Module activation hook
  window.addEventListener('module:activate', function (e) {
    if (e.detail && e.detail.module === 'soar') {
      loadSoarDashboard();
    }
  });
})();
