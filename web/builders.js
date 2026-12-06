/**
 * Form-to-policy builders for the Quick Task Wizard and Single-Agent Editor.
 */

import { autoImportPolicy } from '/src/importers.js';
import { isHighImpactScope } from '/src/scopes.js';

const WIZARD_TASK_SCOPES = Object.freeze([
  ['wiz-task-email-read', ['email.read']],
  ['wiz-task-email-send', ['email.send']],
  ['wiz-task-web-browse', ['web.browse']],
  ['wiz-task-files', ['files.read', 'files.write', 'files.delete']],
  ['wiz-task-money', ['banking.read', 'payments.send']],
  ['wiz-task-health', ['health.read']],
  ['wiz-task-home', ['smarthome.control']],
  ['wiz-task-code', ['code.execute', 'shell.execute']],
]);

/**
 * Builds a policy object from the 3-step Quick Task Wizard form.
 * @returns {{ ok: true, policy: object } | { ok: false, error: string }}
 */
export function buildPolicyFromWizard() {
  const taskScopes = WIZARD_TASK_SCOPES.flatMap(([id, scopes]) =>
    document.getElementById(id).checked ? scopes : []
  );

  if (taskScopes.length === 0) {
    return { ok: false, error: 'Pick at least one task in the Quick Task Wizard.' };
  }

  const teamStyle = document.getElementById('wiz-team-style').value;
  const guardApproval = document.getElementById('wiz-guard-approval').checked;
  const guardSpend = document.getElementById('wiz-guard-spend').checked;
  const guardExpiry = document.getElementById('wiz-guard-expiry').checked;
  const guardAudit = document.getElementById('wiz-guard-audit').checked;

  const makeAgent = (name, scopes, delegatesTo = []) => {
    const highImpact = scopes.filter(isHighImpactScope);
    const hasMoney = scopes.some((s) => s === 'payments.send' || s === 'banking.transfer');
    return {
      name,
      scopes,
      requires_approval: guardApproval && highImpact.length > 0 ? highImpact : false,
      spend_limit_per_day: hasMoney && guardSpend ? 50 : null,
      scope_expiry_days: guardExpiry ? 30 : null,
      audit_log: guardAudit,
      third_party_sharing: false,
      data_retention_days: 30,
      delegates_to: delegatesTo,
    };
  };

  const readerScopes = taskScopes.filter((s) => !isHighImpactScope(s));
  const actionScopes = taskScopes.filter(isHighImpactScope);
  const agents =
    teamStyle !== 'all-in-one' && readerScopes.length > 0 && actionScopes.length > 0
      ? [
          makeAgent('reader-helper', readerScopes, teamStyle === 'connected' ? ['action-helper'] : []),
          makeAgent('action-helper', actionScopes),
        ]
      : [makeAgent(teamStyle === 'all-in-one' ? 'all-in-one-assistant' : 'my-ai-helper', taskScopes)];

  return { ok: true, policy: { owner: 'My AI Team', agents } };
}

/**
 * Merges or inserts a single agent configured in the Advanced Agent Builder into raw JSON.
 * @param {string} rawCurrent
 * @param {HTMLElement} scopesGrid
 * @returns {{ ok: true, name: string, policy: object } | { ok: false, error: string }}
 */
export function mergeAgentFromBuilder(rawCurrent, scopesGrid) {
  const name = document.getElementById('builder-name').value.trim();
  if (!name) {
    return { ok: false, error: 'Agent name is required.' };
  }

  let policyObj = { owner: 'Workspace', agents: [] };
  const trimmed = rawCurrent.trim();
  if (trimmed) {
    try {
      const imported = autoImportPolicy(trimmed).policy;
      if (imported && typeof imported === 'object' && !Array.isArray(imported)) {
        policyObj = {
          owner: typeof imported.owner === 'string' ? imported.owner : 'Workspace',
          agents: Array.isArray(imported.agents) ? [...imported.agents] : [],
        };
      }
    } catch {
      return { ok: false, error: 'Fix invalid JSON in the editor before applying builder changes.' };
    }
  }

  const selectedScopes = Array.from(
    scopesGrid.querySelectorAll('input[type="checkbox"]:checked')
  ).map((cb) => cb.value);

  const approvalMode = document.getElementById('builder-approval').value;
  const hiScopes = selectedScopes.filter(isHighImpactScope);
  const requiresApproval =
    approvalMode === 'all' ? true : approvalMode === 'high-impact' && hiScopes.length > 0 ? hiScopes : false;

  const spendRaw = document.getElementById('builder-spend').value.trim();
  const expiryRaw = document.getElementById('builder-expiry').value.trim();
  const retentionRaw = document.getElementById('builder-retention').value.trim();
  const delegatesRaw = document.getElementById('builder-delegates').value.trim();

  const agentEntry = {
    name,
    scopes: selectedScopes,
    requires_approval: requiresApproval,
    spend_limit_per_day: spendRaw === '' ? null : Number(spendRaw),
    scope_expiry_days: expiryRaw === '' ? null : Number.parseInt(expiryRaw, 10),
    audit_log: document.getElementById('builder-audit-log').checked,
    third_party_sharing: document.getElementById('builder-sharing').checked,
    data_retention_days: retentionRaw === '' ? null : Number.parseInt(retentionRaw, 10),
    delegates_to: delegatesRaw ? delegatesRaw.split(',').map((s) => s.trim()).filter(Boolean) : [],
  };

  const existingIndex = policyObj.agents.findIndex(
    (a) => a && typeof a.name === 'string' && a.name.toLowerCase() === name.toLowerCase()
  );
  if (existingIndex >= 0) {
    policyObj.agents[existingIndex] = agentEntry;
  } else {
    policyObj.agents.push(agentEntry);
  }

  return { ok: true, name, policy: policyObj };
}
