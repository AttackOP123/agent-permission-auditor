/**
 * Deterministic policy diffing, delegation graph extraction, and audit report comparison.
 */

function findingKey(finding) {
  return `${finding.agent}::${finding.id}`;
}

function valuesEqual(a, b) {
  if (a === b) return true;
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i += 1) {
      if (a[i] !== b[i]) return false;
    }
    return true;
  }
  return false;
}

const TRACKED_FIELDS = Object.freeze([
  'scopes',
  'requires_approval',
  'spend_limit_per_day',
  'scope_expiry_days',
  'audit_log',
  'third_party_sharing',
  'data_retention_days',
  'delegates_to',
]);

/**
 * Computes field-level changes between two validated policies with matching agents.
 * @param {object} currentPolicy
 * @param {object} nextPolicy
 * @returns {Array<{ agent: string, changes: Array<{ field: string, before: unknown, after: unknown }> }>}
 */
export function diffPolicies(currentPolicy, nextPolicy) {
  const nextByName = new Map(nextPolicy.agents.map((a) => [a.name, a]));
  const diffs = [];

  for (const currentAgent of currentPolicy.agents) {
    const nextAgent = nextByName.get(currentAgent.name);
    if (!nextAgent) continue;

    const changes = [];
    for (const field of TRACKED_FIELDS) {
      if (!valuesEqual(currentAgent[field], nextAgent[field])) {
        changes.push({
          field,
          before: currentAgent[field],
          after: nextAgent[field],
        });
      }
    }

    if (changes.length > 0) {
      diffs.push({ agent: currentAgent.name, changes });
    }
  }

  return diffs;
}

/**
 * Builds an explicit delegation edge list with inherited capability summaries.
 * @param {object} policy
 * @param {Map<string, object>} capByAgent
 * @returns {Array<{ from: string, to: string, inherited_capabilities: string[], cycle: boolean }>}
 */
export function buildDelegationGraph(policy, capByAgent) {
  const edges = [];

  for (const agent of policy.agents) {
    const ctx = capByAgent.get(agent.name);
    const cycleSet = new Set(ctx && ctx.cycle ? ctx.cycle : []);

    for (const target of agent.delegates_to) {
      const targetCtx = capByAgent.get(target);
      const inherited = targetCtx
        ? targetCtx.effectiveCapabilities.map(
            (c) => `${c.capability}${c.ungated ? ' (ungated)' : ' (gated)'}`
          )
        : [];
      const inCycle = cycleSet.has(agent.name) && cycleSet.has(target);

      edges.push({
        from: agent.name,
        to: target,
        inherited_capabilities: inherited,
        cycle: inCycle,
      });
    }
  }

  return edges;
}

/**
 * Compares a baseline audit report against a current audit report.
 * @param {object} baselineReport
 * @param {object} currentReport
 * @returns {object}
 */
export function compareReports(baselineReport, currentReport) {
  const baselineFindings = baselineReport.agents.flatMap((a) => a.findings);
  const currentFindings = currentReport.agents.flatMap((a) => a.findings);

  const baselineMap = new Map(baselineFindings.map((f) => [findingKey(f), f]));
  const currentMap = new Map(currentFindings.map((f) => [findingKey(f), f]));

  const resolved = [];
  const added = [];
  const unchanged = [];

  for (const [key, finding] of baselineMap.entries()) {
    if (!currentMap.has(key)) {
      resolved.push(finding);
    }
  }

  for (const [key, finding] of currentMap.entries()) {
    const prev = baselineMap.get(key);
    if (!prev) {
      added.push(finding);
    } else if (prev.severity !== finding.severity) {
      added.push(finding);
      resolved.push(prev);
    } else {
      unchanged.push(finding);
    }
  }

  return {
    score_before: baselineReport.summary.overall_score,
    score_after: currentReport.summary.overall_score,
    score_delta: currentReport.summary.overall_score - baselineReport.summary.overall_score,
    rating_before: baselineReport.summary.rating,
    rating_after: currentReport.summary.rating,
    resolved,
    added,
    unchanged,
  };
}
