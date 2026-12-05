/**
 * Thirteen pure security rule evaluators for AI agent permissions.
 * Each rule returns a Finding object or null, with zero side effects.
 */

import {
  ACTION_CAPABILITIES,
  HIGH_IMPACT_CAPABILITIES,
  HIGH_SENSITIVITY_SHARING_SCOPES,
  isHighImpactScope,
  isSensitiveScope,
} from './scopes.js';

function uniqueStrings(iterables) {
  const seen = new Set();
  const out = [];
  for (const list of iterables) {
    for (const item of list) {
      if (!seen.has(item)) {
        seen.add(item);
        out.push(item);
      }
    }
  }
  return out;
}

function makeFinding({ id, severity, agent, title, detail, fix, scopes }) {
  return {
    id,
    severity,
    agent,
    title,
    detail,
    fix,
    scopes: [...scopes],
  };
}

/**
 * 1. LETHAL_TRIFECTA: private_data + untrusted_input + external_comm (direct or via delegation).
 */
export function ruleLethalTrifecta(ctx) {
  const { agent, effectiveMap } = ctx;
  if (
    !effectiveMap.has('private_data') ||
    !effectiveMap.has('untrusted_input') ||
    !effectiveMap.has('external_comm')
  ) {
    return null;
  }

  const priv = effectiveMap.get('private_data');
  const untrusted = effectiveMap.get('untrusted_input');
  const outbound = effectiveMap.get('external_comm');
  const severity = outbound.ungated ? 'critical' : 'medium';

  const hops = uniqueStrings([priv.firstHops, untrusted.firstHops, outbound.firstHops]);
  const viaNote = hops.length > 0 ? ` (includes delegation via ${hops.join(', ')})` : '';

  return makeFinding({
    id: 'LETHAL_TRIFECTA',
    severity,
    agent: agent.name,
    title: 'Lethal trifecta: private data, untrusted input, and outbound messaging',
    detail:
      `Agent "${agent.name}" combines private data access, untrusted external input, and ` +
      `${outbound.ungated ? 'ungated' : 'approval-gated'} outbound communication${viaNote}. ` +
      'A prompt injection in untrusted content can exfiltrate private data.',
    fix: outbound.ungated
      ? 'Split untrusted reading from outbound communication or require human approval for all external_comm scopes.'
      : 'Separate untrusted-input reading and private-data/outbound roles into isolated agents.',
    scopes: uniqueStrings([priv.scopes, untrusted.scopes, outbound.scopes]),
  });
}

/**
 * 2. MONEY_CONTROLS: missing/high daily spend limits or ungated money scopes.
 */
export function ruleMoneyControls(ctx) {
  const { agent, ownMap } = ctx;
  if (!ownMap.has('money')) return null;

  const money = ownMap.get('money');
  const limit = agent.spend_limit_per_day;

  if (limit === null) {
    const severity = money.ungated ? 'critical' : 'high';
    return makeFinding({
      id: 'MONEY_CONTROLS',
      severity,
      agent: agent.name,
      title: 'Financial permissions without a daily spend limit',
      detail:
        `Agent "${agent.name}" holds financial scopes (${money.scopes.join(', ')}) with no ` +
        `spend_limit_per_day${money.ungated ? ' and no human approval gate' : ''}.`,
      fix: 'Set spend_limit_per_day to a conservative cap (e.g. 50) and require human approval for money scopes.',
      scopes: money.scopes,
    });
  }

  if (limit > 500) {
    return makeFinding({
      id: 'MONEY_CONTROLS',
      severity: 'medium',
      agent: agent.name,
      title: 'Daily spend limit exceeds 500 threshold',
      detail:
        `Agent "${agent.name}" has spend_limit_per_day set to ${limit}, above the recommended 500 ceiling` +
        `${money.ungated ? ' with ungated payment scopes' : ''}.`,
      fix: 'Lower spend_limit_per_day to 500 or below (recommended 50) and gate payment scopes with approval.',
      scopes: money.scopes,
    });
  }

  if (money.ungated) {
    return makeFinding({
      id: 'MONEY_CONTROLS',
      severity: 'medium',
      agent: agent.name,
      title: 'Ungated payment or transfer permissions',
      detail:
        `Agent "${agent.name}" can execute financial actions (${money.ungatedScopes.join(', ')}) ` +
        'without human approval.',
      fix: 'Add every financial scope to requires_approval.',
      scopes: money.ungatedScopes,
    });
  }

  return null;
}

/**
 * 3. INJECTION_TO_ACTION: untrusted input combined with ungated high-risk action capabilities.
 */
export function ruleInjectionToAction(ctx) {
  const { agent, effectiveMap } = ctx;
  if (!effectiveMap.has('untrusted_input')) return null;

  const untrusted = effectiveMap.get('untrusted_input');
  const triggeredCaps = [];
  const scopeGroups = [untrusted.scopes];

  for (const cap of ACTION_CAPABILITIES) {
    const entry = effectiveMap.get(cap);
    if (entry && entry.ungated) {
      triggeredCaps.push(cap);
      scopeGroups.push(entry.ungatedScopes);
    }
  }

  if (triggeredCaps.length === 0) return null;

  return makeFinding({
    id: 'INJECTION_TO_ACTION',
    severity: 'high',
    agent: agent.name,
    title: 'Untrusted input can trigger ungated high-impact actions',
    detail:
      `Agent "${agent.name}" processes untrusted input and can reach ungated ` +
      `${triggeredCaps.join(', ')} capabilities without human confirmation.`,
    fix: 'Require human approval for all money, destructive, credentials, execute, and physical scopes.',
    scopes: uniqueStrings(scopeGroups),
  });
}

/**
 * 4. CREDENTIAL_ACCESS: credential scopes, escalated to critical if data can leave ungated.
 */
export function ruleCredentialAccess(ctx) {
  const { agent, ownMap, effectiveMap } = ctx;
  if (!ownMap.has('credentials')) return null;

  const creds = ownMap.get('credentials');
  const outbound = effectiveMap.get('external_comm');
  const canLeaveUngated = Boolean(outbound && outbound.ungated);
  const severity = canLeaveUngated ? 'critical' : 'high';

  const scopes = canLeaveUngated
    ? uniqueStrings([creds.scopes, outbound.ungatedScopes])
    : creds.scopes;

  return makeFinding({
    id: 'CREDENTIAL_ACCESS',
    severity,
    agent: agent.name,
    title: canLeaveUngated
      ? 'Credential access combined with ungated external egress'
      : 'Agent has direct access to credentials or account management',
    detail:
      `Agent "${agent.name}" holds credential scopes (${creds.scopes.join(', ')})` +
      (canLeaveUngated
        ? ` and can send data externally without approval (${outbound.ungatedScopes.join(', ')}).`
        : '. Compromise or misuse exposes secrets.'),
    fix: 'Remove credential scopes where unnecessary, or enforce strict approval, short expiry, and isolated execution.',
    scopes,
  });
}

/**
 * 5. DESTRUCTIVE_UNGATED: destructive capability without human approval.
 */
export function ruleDestructiveUngated(ctx) {
  const { agent, ownMap } = ctx;
  const destructive = ownMap.get('destructive');
  if (!destructive || !destructive.ungated) return null;

  return makeFinding({
    id: 'DESTRUCTIVE_UNGATED',
    severity: 'high',
    agent: agent.name,
    title: 'Ungated destructive permissions',
    detail:
      `Agent "${agent.name}" can modify or delete resources (${destructive.ungatedScopes.join(', ')}) ` +
      'without human approval.',
    fix: 'Add destructive scopes to requires_approval so irreversible changes require confirmation.',
    scopes: destructive.ungatedScopes,
  });
}

/**
 * 6. BROAD_SCOPE: wildcard scopes (*, x.*, x.all).
 */
export function ruleBroadScope(ctx) {
  const { agent, wildcardScopes } = ctx;
  if (wildcardScopes.length === 0) return null;

  return makeFinding({
    id: 'BROAD_SCOPE',
    severity: 'high',
    agent: agent.name,
    title: 'Overly broad wildcard permission scope',
    detail:
      `Agent "${agent.name}" uses wildcard scope(s) (${wildcardScopes.join(', ')}), ` +
      'granting excessive permissions beyond least privilege.',
    fix: 'Replace wildcard scopes with the minimal explicit concrete scopes required.',
    scopes: wildcardScopes,
  });
}

/**
 * 7. UNKNOWN_SCOPE: unrecognized scope string that cannot be audited against the catalog.
 */
export function ruleUnknownScope(ctx) {
  const { agent, unknownScopes } = ctx;
  if (unknownScopes.length === 0) return null;

  return makeFinding({
    id: 'UNKNOWN_SCOPE',
    severity: 'medium',
    agent: agent.name,
    title: 'Unrecognized permission scope',
    detail:
      `Agent "${agent.name}" declares unknown scope(s) (${unknownScopes.join(', ')}) ` +
      'that are not in the capability catalog and may hide unmodeled risk.',
    fix: 'Remove unrecognized scopes or replace them with documented catalog scopes.',
    scopes: unknownScopes,
  });
}

/**
 * 8. NO_EXPIRY: sensitive scopes without scope_expiry_days or exceeding 90 days.
 */
export function ruleNoExpiry(ctx) {
  const { agent, expandedScopes } = ctx;
  const sensitiveScopes = expandedScopes.filter(isSensitiveScope);
  if (sensitiveScopes.length === 0) return null;

  const expiry = agent.scope_expiry_days;
  if (expiry !== null && expiry <= 90) return null;

  return makeFinding({
    id: 'NO_EXPIRY',
    severity: 'medium',
    agent: agent.name,
    title: expiry === null
      ? 'Sensitive permissions never expire'
      : 'Sensitive permission expiry exceeds 90 days',
    detail:
      `Agent "${agent.name}" holds sensitive scopes (${sensitiveScopes.join(', ')}) with ` +
      (expiry === null
        ? 'no scope_expiry_days configured.'
        : `scope_expiry_days=${expiry}, exceeding the 90-day maximum.`),
    fix: 'Set scope_expiry_days to 30 days or fewer (maximum 90 days).',
    scopes: sensitiveScopes,
  });
}

/**
 * 9. NO_AUDIT_LOG: high-impact scopes without audit_log enabled.
 */
export function ruleNoAuditLog(ctx) {
  const { agent, expandedScopes } = ctx;
  if (agent.audit_log) return null;

  const highImpactScopes = expandedScopes.filter(isHighImpactScope);
  if (highImpactScopes.length === 0) return null;

  return makeFinding({
    id: 'NO_AUDIT_LOG',
    severity: 'medium',
    agent: agent.name,
    title: 'High-impact actions lack audit logging',
    detail:
      `Agent "${agent.name}" holds high-impact scopes (${highImpactScopes.join(', ')}) ` +
      'with audit_log disabled.',
    fix: 'Set audit_log to true so every high-impact action is recorded.',
    scopes: highImpactScopes,
  });
}

/**
 * 10. THIRD_PARTY_SHARING: third_party_sharing enabled (high for banking/passwords/health).
 */
export function ruleThirdPartySharing(ctx) {
  const { agent, expandedScopes } = ctx;
  if (!agent.third_party_sharing) return null;

  const highSensitivity = expandedScopes.filter((scope) =>
    HIGH_SENSITIVITY_SHARING_SCOPES.has(scope)
  );
  const severity = highSensitivity.length > 0 ? 'high' : 'medium';
  const scopes = highSensitivity.length > 0 ? highSensitivity : expandedScopes;

  return makeFinding({
    id: 'THIRD_PARTY_SHARING',
    severity,
    agent: agent.name,
    title:
      severity === 'high'
        ? 'Third-party data sharing enabled for highly sensitive data'
        : 'Third-party data sharing enabled',
    detail:
      `Agent "${agent.name}" allows third_party_sharing` +
      (highSensitivity.length > 0
        ? ` while accessing highly sensitive scopes (${highSensitivity.join(', ')}).`
        : '.'),
    fix: 'Disable third_party_sharing (set to false) to prevent external data leakage.',
    scopes,
  });
}

/**
 * 11. LONG_RETENTION: private_data with data_retention_days > 90.
 */
export function ruleLongRetention(ctx) {
  const { agent, ownMap } = ctx;
  if (!ownMap.has('private_data')) return null;

  const retention = agent.data_retention_days;
  if (retention === null || retention <= 90) return null;

  const priv = ownMap.get('private_data');
  return makeFinding({
    id: 'LONG_RETENTION',
    severity: 'low',
    agent: agent.name,
    title: 'Private data retention exceeds 90 days',
    detail:
      `Agent "${agent.name}" accesses private data with data_retention_days=${retention}, ` +
      'increasing exposure if logs or caches are breached.',
    fix: 'Reduce data_retention_days to 90 or fewer (recommended 30 days).',
    scopes: priv.scopes,
  });
}

/**
 * 12. DELEGATION_ESCALATION: gains high-impact powers (or ungated high-impact access) via delegation.
 */
export function ruleDelegationEscalation(ctx) {
  const { agent, ownMap, effectiveMap } = ctx;
  const escalatedCaps = [];
  const firstHops = new Set();
  const scopeGroups = [];

  for (const [cap, eff] of effectiveMap.entries()) {
    if (!HIGH_IMPACT_CAPABILITIES.has(cap) || !eff.delegated) continue;
    const own = ownMap.get(cap);
    const gainedNewCap = !own;
    const gainedUngated = Boolean(own && !own.ungated && eff.ungated);
    if (gainedNewCap || gainedUngated) {
      escalatedCaps.push(cap);
      for (const hop of eff.firstHops) firstHops.add(hop);
      scopeGroups.push(eff.scopes);
    }
  }

  if (escalatedCaps.length === 0) return null;

  const hasUntrusted = effectiveMap.has('untrusted_input');
  const severity = hasUntrusted ? 'high' : 'medium';

  return makeFinding({
    id: 'DELEGATION_ESCALATION',
    severity,
    agent: agent.name,
    title: 'Privilege escalation through agent delegation',
    detail:
      `Agent "${agent.name}" inherits high-impact capabilities (${escalatedCaps.join(', ')}) ` +
      `via delegation (first hop: ${Array.from(firstHops).join(', ')})` +
      (hasUntrusted ? ' while exposed to untrusted input.' : '.'),
    fix: 'Remove unnecessary delegates_to links or require human approval before delegating.',
    scopes: uniqueStrings(scopeGroups),
  });
}

/**
 * 13. DELEGATION_CYCLE: agent participates in a circular delegation chain.
 */
export function ruleDelegationCycle(ctx) {
  const { agent, cycle } = ctx;
  if (!cycle) return null;

  return makeFinding({
    id: 'DELEGATION_CYCLE',
    severity: 'medium',
    agent: agent.name,
    title: 'Circular agent delegation chain detected',
    detail: `Agent "${agent.name}" participates in a delegation cycle: ${cycle.join(' -> ')}.`,
    fix: 'Break the delegation loop so agent authority flows in a strict acyclic hierarchy.',
    scopes: [],
  });
}

export const RULE_METADATA = Object.freeze([
  Object.freeze({
    id: 'LETHAL_TRIFECTA',
    title: 'Lethal Trifecta',
    condition: 'Combines private data, untrusted input, and outbound communication (direct or delegated).',
    severity: 'critical (ungated outbound) / medium (gated)',
  }),
  Object.freeze({
    id: 'MONEY_CONTROLS',
    title: 'Financial Controls',
    condition: 'Financial scopes missing a daily spend limit, exceeding 500, or running without approval.',
    severity: 'critical / high / medium',
  }),
  Object.freeze({
    id: 'INJECTION_TO_ACTION',
    title: 'Prompt Injection to Action',
    condition: 'Processes untrusted input while reaching ungated money, destructive, credential, execute, or physical capabilities.',
    severity: 'high',
  }),
  Object.freeze({
    id: 'CREDENTIAL_ACCESS',
    title: 'Credential Exposure',
    condition: 'Direct access to passwords or account management scopes.',
    severity: 'critical (with ungated egress) / high',
  }),
  Object.freeze({
    id: 'DESTRUCTIVE_UNGATED',
    title: 'Ungated Destructive Action',
    condition: 'Write, delete, or shell capabilities enabled without human approval.',
    severity: 'high',
  }),
  Object.freeze({
    id: 'BROAD_SCOPE',
    title: 'Wildcard Scope',
    condition: 'Uses *, x.*, or x.all instead of explicit least-privilege scopes.',
    severity: 'high',
  }),
  Object.freeze({
    id: 'UNKNOWN_SCOPE',
    title: 'Unrecognized Scope',
    condition: 'Declares a scope absent from the audited capability catalog.',
    severity: 'medium',
  }),
  Object.freeze({
    id: 'NO_EXPIRY',
    title: 'Missing or Long Scope Expiry',
    condition: 'Sensitive scopes lack scope_expiry_days or exceed 90 days.',
    severity: 'medium',
  }),
  Object.freeze({
    id: 'NO_AUDIT_LOG',
    title: 'Missing Audit Logging',
    condition: 'High-impact scopes configured with audit_log disabled.',
    severity: 'medium',
  }),
  Object.freeze({
    id: 'THIRD_PARTY_SHARING',
    title: 'Third-Party Data Sharing',
    condition: 'third_party_sharing enabled for agent data.',
    severity: 'high (banking/passwords/health) / medium',
  }),
  Object.freeze({
    id: 'LONG_RETENTION',
    title: 'Extended Data Retention',
    condition: 'Private data scopes retained longer than 90 days.',
    severity: 'low',
  }),
  Object.freeze({
    id: 'DELEGATION_ESCALATION',
    title: 'Delegation Privilege Escalation',
    condition: 'Inherits new or ungated high-impact capabilities via delegates_to.',
    severity: 'high (with untrusted input) / medium',
  }),
  Object.freeze({
    id: 'DELEGATION_CYCLE',
    title: 'Delegation Cycle',
    condition: 'Agent participates in a circular delegates_to chain.',
    severity: 'medium',
  }),
]);

export const ALL_RULES = Object.freeze([
  ruleLethalTrifecta,
  ruleMoneyControls,
  ruleInjectionToAction,
  ruleCredentialAccess,
  ruleDestructiveUngated,
  ruleBroadScope,
  ruleUnknownScope,
  ruleNoExpiry,
  ruleNoAuditLog,
  ruleThirdPartySharing,
  ruleLongRetention,
  ruleDelegationEscalation,
  ruleDelegationCycle,
]);

/**
 * Runs all 13 rules against one analyzed agent context.
 * @param {object} ctx
 * @returns {Array<object>}
 */
export function evaluateAgentRules(ctx) {
  const findings = [];
  for (const ruleFn of ALL_RULES) {
    const finding = ruleFn(ctx);
    if (finding) {
      findings.push(finding);
    }
  }
  return findings;
}
