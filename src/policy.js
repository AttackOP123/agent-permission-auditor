/**
 * Generates an immutable tightened policy recommendation and a deduplicated,
 * severity-ordered remediation checklist.
 */

import {
  MONEY_SCOPES,
  isHighImpactScope,
  isKnownScope,
  isSensitiveScope,
  isWildcardScope,
} from './scopes.js';

export const SEVERITY_ORDER = Object.freeze({
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  minimal: 4,
});

/**
 * Builds a tightened copy of the validated policy without mutating the input.
 * @param {{ owner: string, agents: Array<object> }} policy
 * @returns {{ suggested_policy: object, removed_scopes: Array<object> }}
 */
export function buildSuggestedPolicy(policy) {
  const removed_scopes = [];

  const suggestedAgents = policy.agents.map((agent) => {
    const keptScopes = [];

    for (const scope of agent.scopes) {
      if (isWildcardScope(scope)) {
        removed_scopes.push({
          agent: agent.name,
          scope,
          reason: 'wildcard scope removed',
        });
        continue;
      }
      if (!isKnownScope(scope)) {
        removed_scopes.push({
          agent: agent.name,
          scope,
          reason: 'unknown scope removed',
        });
        continue;
      }
      keptScopes.push(scope);
    }

    const keptSet = new Set(keptScopes);

    // Add approval for every remaining high-impact scope
    let nextApproval;
    if (agent.requires_approval === true) {
      nextApproval = true;
    } else {
      const approvalSet = new Set();
      if (Array.isArray(agent.requires_approval)) {
        for (const item of agent.requires_approval) {
          if (keptSet.has(item)) {
            approvalSet.add(item);
          }
        }
      }
      for (const scope of keptScopes) {
        if (isHighImpactScope(scope)) {
          approvalSet.add(scope);
        }
      }
      nextApproval = approvalSet.size > 0 ? Array.from(approvalSet) : false;
    }

    const hasMoney = keptScopes.some((scope) => MONEY_SCOPES.has(scope));
    let nextSpendLimit = agent.spend_limit_per_day;
    if (hasMoney && (nextSpendLimit === null || nextSpendLimit > 500)) {
      nextSpendLimit = 50;
    }

    const nextExpiry =
      agent.scope_expiry_days === null || agent.scope_expiry_days > 30
        ? 30
        : agent.scope_expiry_days;

    const isSensitive = keptScopes.some(isSensitiveScope);
    let nextRetention = agent.data_retention_days;
    if (isSensitive) {
      if (nextRetention === null) {
        nextRetention = 30;
      } else if (nextRetention > 90) {
        nextRetention = 90;
      }
    }

    return {
      name: agent.name,
      scopes: keptScopes,
      requires_approval: nextApproval,
      spend_limit_per_day: nextSpendLimit,
      scope_expiry_days: nextExpiry,
      audit_log: true,
      third_party_sharing: agent.third_party_sharing,
      data_retention_days: nextRetention,
      delegates_to: [...agent.delegates_to],
    };
  });

  return {
    suggested_policy: {
      owner: policy.owner,
      agents: suggestedAgents,
    },
    removed_scopes,
  };
}

/**
 * Orders findings by severity and deduplicates identical remediation actions.
 * @param {Array<object>} findings
 * @returns {Array<object>}
 */
export function buildChecklist(findings) {
  const sorted = [...findings].sort((a, b) => {
    const sevDiff = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (sevDiff !== 0) return sevDiff;
    const agentDiff = a.agent.localeCompare(b.agent);
    if (agentDiff !== 0) return agentDiff;
    return a.id.localeCompare(b.id);
  });

  const byAction = new Map();

  for (const finding of sorted) {
    const key = finding.fix;
    if (!byAction.has(key)) {
      byAction.set(key, {
        severity: finding.severity,
        agent: finding.agent,
        agents: [finding.agent],
        action: finding.fix,
        finding_id: finding.id,
        scopes: [...finding.scopes],
      });
    } else {
      const existing = byAction.get(key);
      if (!existing.agents.includes(finding.agent)) {
        existing.agents.push(finding.agent);
      }
      for (const scope of finding.scopes) {
        if (!existing.scopes.includes(scope)) {
          existing.scopes.push(scope);
        }
      }
    }
  }

  return Array.from(byAction.values());
}
