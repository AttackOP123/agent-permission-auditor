/**
 * Least-privilege role-split recommender and single-finding policy fixer.
 * Never mutates input policy objects.
 */

import {
  ACTION_CAPABILITIES,
  expandScope,
  getScopeMeta,
  isHighImpactScope,
  isKnownScope,
  isSensitiveScope,
  isWildcardScope,
} from './scopes.js';
import { isScopeGated } from './capabilities.js';
import { buildSuggestedPolicy } from './policy.js';
import { MAX_AGENTS, MAX_NAME_LENGTH } from './validate.js';

function clonePolicy(policy) {
  return {
    owner: policy.owner,
    agents: policy.agents.map((a) => ({
      name: a.name,
      scopes: [...a.scopes],
      requires_approval: Array.isArray(a.requires_approval)
        ? [...a.requires_approval]
        : a.requires_approval,
      spend_limit_per_day: a.spend_limit_per_day,
      scope_expiry_days: a.scope_expiry_days,
      audit_log: a.audit_log,
      third_party_sharing: a.third_party_sharing,
      data_retention_days: a.data_retention_days,
      delegates_to: [...a.delegates_to],
    })),
  };
}

function makeUniqueName(baseName, suffix, usedLower) {
  const maxBase = Math.max(1, MAX_NAME_LENGTH - suffix.length - 4);
  let candidate = `${baseName.slice(0, maxBase)}${suffix}`;
  let counter = 2;
  while (usedLower.has(candidate.toLowerCase())) {
    const tag = `-${counter}`;
    candidate = `${baseName.slice(0, MAX_NAME_LENGTH - suffix.length - tag.length)}${suffix}${tag}`;
    counter += 1;
  }
  usedLower.add(candidate.toLowerCase());
  return candidate;
}

function addScopesToApproval(agent, scopesToGate) {
  if (agent.requires_approval === true) return true;
  const set = new Set(Array.isArray(agent.requires_approval) ? agent.requires_approval : []);
  for (const s of scopesToGate) {
    set.add(s);
  }
  return set.size > 0 ? Array.from(set) : false;
}

function splitAgentForLeastPrivilege(agent, usedLower, splitNotes) {
  const cleanScopes = [];
  for (const scope of agent.scopes) {
    const meta = getScopeMeta(scope);
    if (!meta) continue;
    if (meta.capabilities.includes('credentials')) {
      splitNotes.push(
        `Removed static credential scope "${scope}" from "${agent.name}" (use runtime vault/secret injection instead).`
      );
      continue;
    }
    cleanScopes.push(scope);
  }

  const readScopes = [];
  const actorScopes = [];
  let hasUntrusted = false;
  let hasActionOrOutbound = false;

  for (const scope of cleanScopes) {
    const caps = getScopeMeta(scope).capabilities;
    if (caps.includes('untrusted_input')) hasUntrusted = true;
    const isActionOrOutbound =
      caps.includes('external_comm') || caps.some((c) => ACTION_CAPABILITIES.has(c));
    if (isActionOrOutbound) {
      hasActionOrOutbound = true;
      actorScopes.push(scope);
    } else {
      readScopes.push(scope);
    }
  }

  if (hasUntrusted && hasActionOrOutbound && readScopes.length > 0 && actorScopes.length > 0) {
    const readerName = makeUniqueName(agent.name, '-reader', usedLower);
    const actorName = makeUniqueName(agent.name, '-actor', usedLower);

    splitNotes.push(
      `Split "${agent.name}" into isolated "${readerName}" (untrusted/read) and "${actorName}" (approval-gated actions/outbound) to eliminate prompt-injection escalation.`
    );

    const readerApprovals = readScopes.filter(isHighImpactScope);
    const actorApprovals = actorScopes.filter(isHighImpactScope);
    const readerSensitive = readScopes.some(isSensitiveScope);
    const actorSensitive = actorScopes.some(isSensitiveScope);

    return [
      {
        name: readerName,
        scopes: readScopes,
        requires_approval: readerApprovals.length > 0 ? readerApprovals : false,
        spend_limit_per_day: null,
        scope_expiry_days: agent.scope_expiry_days ?? 30,
        audit_log: true,
        third_party_sharing: false,
        data_retention_days: readerSensitive ? Math.min(agent.data_retention_days ?? 30, 90) : agent.data_retention_days,
        delegates_to: [],
      },
      {
        name: actorName,
        scopes: actorScopes,
        requires_approval: actorApprovals.length > 0 ? actorApprovals : false,
        spend_limit_per_day: agent.spend_limit_per_day,
        scope_expiry_days: agent.scope_expiry_days ?? 30,
        audit_log: true,
        third_party_sharing: false,
        data_retention_days: actorSensitive ? Math.min(agent.data_retention_days ?? 30, 90) : agent.data_retention_days,
        delegates_to: [],
      },
    ];
  }

  const singleApprovals = cleanScopes.filter(isHighImpactScope);
  return [
    {
      name: agent.name,
      scopes: cleanScopes,
      requires_approval:
        agent.requires_approval === true
          ? true
          : singleApprovals.length > 0
            ? singleApprovals
            : false,
      spend_limit_per_day: agent.spend_limit_per_day,
      scope_expiry_days: agent.scope_expiry_days ?? 30,
      audit_log: true,
      third_party_sharing: false,
      data_retention_days: agent.data_retention_days,
      delegates_to: [],
    },
  ];
}

/**
 * Generates an aggressive least-privilege split policy that breaks delegation escalation,
 * disables third-party sharing, replaces static credential scopes, and isolates untrusted-input
 * agents from outbound/action scopes.
 * @param {object} policy
 * @returns {{ split_policy: object, split_notes: string[] }}
 */
export function buildSplitPolicy(policy, precomputedSuggested = null) {
  const suggested_policy = precomputedSuggested || buildSuggestedPolicy(policy).suggested_policy;
  const splitNotes = [];
  const usedLower = new Set(suggested_policy.agents.map((a) => a.name.toLowerCase()));
  const nextAgents = [];
  let splitBudget = Math.max(0, MAX_AGENTS - suggested_policy.agents.length);

  for (const agent of suggested_policy.agents) {
    if (agent.delegates_to.length > 0) {
      splitNotes.push(
        `Removed delegation links (${agent.delegates_to.join(', ')}) from "${agent.name}" to prevent transitive privilege escalation.`
      );
    }
    if (agent.third_party_sharing) {
      splitNotes.push(`Disabled third_party_sharing on "${agent.name}".`);
    }

    if (splitBudget > 0) {
      const splitResult = splitAgentForLeastPrivilege(agent, usedLower, splitNotes);
      if (splitResult.length > 1) {
        splitBudget -= splitResult.length - 1;
      }
      nextAgents.push(...splitResult);
    } else {
      nextAgents.push({
        ...agent,
        third_party_sharing: false,
        delegates_to: [],
      });
    }
  }

  return {
    split_policy: {
      owner: suggested_policy.owner,
      agents: nextAgents,
    },
    split_notes: splitNotes,
  };
}

function collectReachableAgents(policy, startName) {
  const byName = new Map(policy.agents.map((a) => [a.name, a]));
  const visited = new Set([startName]);
  const queue = [startName];
  const out = [];
  for (let i = 0; i < queue.length; i += 1) {
    const current = byName.get(queue[i]);
    if (!current) continue;
    out.push(current);
    for (const nextName of current.delegates_to) {
      if (!visited.has(nextName)) {
        visited.add(nextName);
        queue.push(nextName);
      }
    }
  }
  return out;
}

function gateScopesAcrossReachable(policy, sourceName, actionScopes) {
  const targetConcrete = new Set();
  for (const s of actionScopes) {
    for (const concrete of expandScope(s).scopes) {
      if (isHighImpactScope(concrete)) targetConcrete.add(concrete);
    }
    if (isHighImpactScope(s)) targetConcrete.add(s);
  }

  for (const candidate of collectReachableAgents(policy, sourceName)) {
    const toGate = [];
    for (const rawScope of candidate.scopes) {
      for (const concrete of expandScope(rawScope).scopes) {
        if (targetConcrete.has(concrete)) toGate.push(concrete);
      }
    }
    if (toGate.length > 0) {
      candidate.requires_approval = addScopesToApproval(candidate, toGate);
    }
  }
}

/**
 * Applies a targeted remediation fix for one specific finding without mutating input.
 * @param {object} policy
 * @param {{ id: string, agent: string, scopes: string[] }} finding
 * @returns {object}
 */
export function applySingleFix(policy, finding) {
  const next = clonePolicy(policy);
  const idx = next.agents.findIndex((a) => a.name === finding.agent);
  if (idx < 0) return next;

  const agent = next.agents[idx];

  switch (finding.id) {
    case 'BROAD_SCOPE':
      agent.scopes = agent.scopes.filter((s) => !isWildcardScope(s));
      break;
    case 'UNKNOWN_SCOPE':
      agent.scopes = agent.scopes.filter((s) => isWildcardScope(s) || isKnownScope(s));
      break;
    case 'NO_EXPIRY':
      agent.scope_expiry_days = 30;
      break;
    case 'NO_AUDIT_LOG':
      agent.audit_log = true;
      break;
    case 'THIRD_PARTY_SHARING':
      agent.third_party_sharing = false;
      break;
    case 'LONG_RETENTION':
      agent.data_retention_days = 30;
      break;
    case 'MONEY_CONTROLS': {
      if (agent.spend_limit_per_day === null || agent.spend_limit_per_day > 500) {
        agent.spend_limit_per_day = 50;
      }
      const moneyScopes = agent.scopes.filter((s) => {
        const meta = getScopeMeta(s);
        return meta && meta.capabilities.includes('money');
      });
      agent.requires_approval = addScopesToApproval(agent, moneyScopes);
      break;
    }
    case 'DESTRUCTIVE_UNGATED':
    case 'INJECTION_TO_ACTION': {
      gateScopesAcrossReachable(next, agent.name, finding.scopes);
      break;
    }
    case 'CREDENTIAL_ACCESS': {
      const reachable = collectReachableAgents(next, agent.name);
      let gatedAnyOutbound = false;
      for (const candidate of reachable) {
        const ungatedOutbound = [];
        for (const raw of candidate.scopes) {
          for (const concrete of expandScope(raw).scopes) {
            if (
              getScopeMeta(concrete)?.capabilities.includes('external_comm') &&
              !isScopeGated(candidate, raw, concrete)
            ) {
              ungatedOutbound.push(concrete);
            }
          }
        }
        if (ungatedOutbound.length > 0) {
          candidate.requires_approval = addScopesToApproval(candidate, ungatedOutbound);
          gatedAnyOutbound = true;
        }
      }
      if (!gatedAnyOutbound) {
        agent.scopes = agent.scopes.filter(
          (s) => !getScopeMeta(s)?.capabilities.includes('credentials')
        );
        agent.delegates_to = [];
      }
      break;
    }
    case 'DELEGATION_ESCALATION':
    case 'DELEGATION_CYCLE':
      agent.delegates_to = [];
      break;
    case 'LETHAL_TRIFECTA': {
      const usedLower = new Set(next.agents.map((a) => a.name.toLowerCase()));
      const splitNotes = [];
      const splitAgents = splitAgentForLeastPrivilege(agent, usedLower, splitNotes);
      if (splitAgents.length > 1 && next.agents.length + splitAgents.length - 1 <= MAX_AGENTS) {
        const removedName = agent.name;
        next.agents.splice(idx, 1, ...splitAgents);
        for (const other of next.agents) {
          other.delegates_to = other.delegates_to.filter((target) => target !== removedName);
        }
      } else {
        const outbound = [];
        for (const raw of agent.scopes) {
          for (const concrete of expandScope(raw).scopes) {
            if (getScopeMeta(concrete)?.capabilities.includes('external_comm')) {
              outbound.push(concrete);
            }
          }
        }
        if (outbound.length > 0) {
          agent.requires_approval = addScopesToApproval(agent, outbound);
        }
        if (agent.delegates_to.length > 0) {
          agent.delegates_to = [];
        }
      }
      break;
    }
    default:
      break;
  }

  return next;
}
