/**
 * Deterministic scoring and orchestration engine for Agent Permission Auditor.
 */

import { validatePolicy } from './validate.js';
import { analyzeCapabilities } from './capabilities.js';
import { evaluateAgentRules } from './rules.js';
import { SEVERITY_ORDER, buildChecklist, buildSuggestedPolicy } from './policy.js';
import { buildDelegationGraph, compareReports, diffPolicies } from './diff.js';
import { traceAttackPaths } from './attack-paths.js';
import { buildSplitPolicy } from './split.js';

export const SEVERITY_WEIGHTS = Object.freeze({
  critical: 0.6,
  high: 0.3,
  medium: 0.1,
  low: 0.03,
});

/**
 * Computes a 0-100 risk score from findings: round(100 * (1 - product(1 - weight))).
 * @param {Array<{ severity: string }>} findings
 * @returns {number}
 */
export function scoreFindings(findings) {
  if (findings.length === 0) return 0;
  let survival = 1;
  for (const finding of findings) {
    const weight = SEVERITY_WEIGHTS[finding.severity] ?? 0;
    survival *= 1 - weight;
  }
  return Math.round(100 * (1 - survival));
}

/**
 * Computes severity counts for a list of findings.
 * @param {Array<{ severity: string }>} findings
 * @returns {{ critical: number, high: number, medium: number, low: number }}
 */
export function countSeverities(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const finding of findings) {
    if (Object.hasOwn(counts, finding.severity)) {
      counts[finding.severity] += 1;
    }
  }
  return counts;
}

/**
 * Determines rating from worst finding severity, escalated to "critical" at score >= 80,
 * or "minimal" when there are no findings.
 * @param {Array<{ severity: string }>} findings
 * @param {number} score
 * @returns {'minimal' | 'low' | 'medium' | 'high' | 'critical'}
 */
export function computeRating(findings, score) {
  if (findings.length === 0) return 'minimal';
  if (score >= 80) return 'critical';

  let worst = 'low';
  for (const finding of findings) {
    if (SEVERITY_ORDER[finding.severity] < SEVERITY_ORDER[worst]) {
      worst = finding.severity;
    }
  }
  return worst;
}

function evaluateCore(policy) {
  const capByAgent = analyzeCapabilities(policy);
  const agentResults = [];
  const allFindings = [];

  for (const agent of policy.agents) {
    const ctx = capByAgent.get(agent.name);
    const findings = evaluateAgentRules(ctx).sort((a, b) => {
      const sevDiff = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
      return sevDiff !== 0 ? sevDiff : a.id.localeCompare(b.id);
    });

    const score = scoreFindings(findings);
    const rating = computeRating(findings, score);
    const counts = countSeverities(findings);

    allFindings.push(...findings);
    agentResults.push({
      name: agent.name,
      score,
      rating,
      counts,
      controls: {
        requires_approval: agent.requires_approval,
        spend_limit_per_day: agent.spend_limit_per_day,
        scope_expiry_days: agent.scope_expiry_days,
        audit_log: agent.audit_log,
        third_party_sharing: agent.third_party_sharing,
        data_retention_days: agent.data_retention_days,
        delegates_to: agent.delegates_to,
      },
      own_capabilities: ctx.ownCapabilities,
      effective_capabilities: ctx.effectiveCapabilities,
      findings,
    });
  }

  const overall_score =
    agentResults.length > 0
      ? Math.max(...agentResults.map((agent) => agent.score))
      : 0;
  const rating = computeRating(allFindings, overall_score);
  const counts = countSeverities(allFindings);

  return {
    owner: policy.owner,
    overall_score,
    rating,
    counts,
    allFindings,
    agentResults,
    delegation_graph: buildDelegationGraph(policy, capByAgent),
    attack_paths: traceAttackPaths(policy, capByAgent, agentResults),
  };
}

/**
 * Validates, audits, suggests a tighter policy, computes least-privilege role splits,
 * and re-audits both recommendations. Deterministic: identical inputs produce identical outputs.
 * @param {string | object} raw
 * @returns {object}
 */
export function audit(raw) {
  const policy = validatePolicy(raw);
  const core = evaluateCore(policy);

  const { suggested_policy, removed_scopes } = buildSuggestedPolicy(policy);
  const validatedSuggested = validatePolicy(suggested_policy);
  const projectedCore = evaluateCore(validatedSuggested);

  const { split_policy, split_notes } = buildSplitPolicy(policy);
  const splitCore = evaluateCore(validatePolicy(split_policy));

  const checklist = buildChecklist(core.allFindings);
  const policy_diff = diffPolicies(policy, validatedSuggested);
  const comparison = compareReports(
    { summary: { overall_score: core.overall_score, rating: core.rating }, agents: core.agentResults },
    {
      summary: { overall_score: projectedCore.overall_score, rating: projectedCore.rating },
      agents: projectedCore.agentResults,
    }
  );

  return {
    owner: core.owner,
    summary: {
      overall_score: core.overall_score,
      rating: core.rating,
      agents: core.agentResults.length,
      findings: core.allFindings.length,
      counts: core.counts,
      projected_score: projectedCore.overall_score,
      projected_rating: projectedCore.rating,
      split_score: splitCore.overall_score,
      split_rating: splitCore.rating,
    },
    agents: core.agentResults,
    delegation_graph: core.delegation_graph,
    attack_paths: core.attack_paths,
    recommendations: {
      checklist,
      removed_scopes,
      policy_diff,
      resolved_findings: comparison.resolved,
      remaining_findings: projectedCore.allFindings,
      suggested_policy,
      split_policy,
      split_notes,
    },
  };
}
