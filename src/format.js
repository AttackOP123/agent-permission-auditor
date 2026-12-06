/**
 * Pure text and Markdown report renderers shared by CLI and browser UI.
 */

function formatTextAgent(agent) {
  const lines = [`Agent: ${agent.name} — ${agent.score}/100 (${agent.rating.toUpperCase()})`];
  const capNames = agent.effective_capabilities.map(
    (c) => `${c.capability}${c.ungated ? '[ungated]' : '[gated]'}`
  );
  lines.push(`  Effective capabilities: ${capNames.length > 0 ? capNames.join(', ') : 'none'}`);

  if (agent.findings.length === 0) {
    lines.push('  Findings: none');
    lines.push('');
    return lines;
  }

  for (const f of agent.findings) {
    lines.push(`  - [${f.severity.toUpperCase()}] ${f.id}: ${f.title}`);
    lines.push(`    Detail: ${f.detail}`);
    lines.push(`    Fix: ${f.fix}`);
    if (f.scopes.length > 0) {
      lines.push(`    Scopes: ${f.scopes.join(', ')}`);
    }
  }
  lines.push('');
  return lines;
}

/**
 * Formats an audit report as a plain-text report.
 * @param {object} report
 * @returns {string}
 */
export function toText(report) {
  const { owner, summary, agents, recommendations } = report;
  const lines = [
    'AGENT PERMISSION AUDIT REPORT',
    '=============================',
    `Owner: ${owner}`,
    `Overall Risk: ${summary.overall_score}/100 (${summary.rating.toUpperCase()})`,
    `Projected After Tightening: ${summary.projected_score}/100 (${summary.projected_rating.toUpperCase()})`,
    ...(typeof summary.split_score === 'number'
      ? [`Projected After Role Split: ${summary.split_score}/100 (${summary.split_rating.toUpperCase()})`]
      : []),
    `Agents: ${summary.agents} | Findings: ${summary.findings} ` +
      `(critical: ${summary.counts.critical}, high: ${summary.counts.high}, ` +
      `medium: ${summary.counts.medium}, low: ${summary.counts.low})`,
    '',
  ];

  for (const agent of agents) {
    lines.push(...formatTextAgent(agent));
  }

  lines.push('Remediation Checklist');
  lines.push('---------------------');
  if (recommendations.checklist.length === 0) {
    lines.push('No actions required.');
  } else {
    recommendations.checklist.forEach((item, index) => {
      lines.push(
        `${index + 1}. [${item.severity.toUpperCase()}] (${item.agents.join(', ')}) ${item.action}`
      );
    });
  }

  if (recommendations.removed_scopes.length > 0) {
    lines.push('');
    lines.push('Removed Scopes');
    lines.push('--------------');
    for (const rem of recommendations.removed_scopes) {
      lines.push(`- ${rem.agent}: ${rem.scope} (${rem.reason})`);
    }
  }

  if (report.attack_paths && report.attack_paths.length > 0) {
    lines.push('');
    lines.push('Attack Paths');
    lines.push('------------');
    for (const ap of report.attack_paths) {
      lines.push(`- [${ap.severity.toUpperCase()}] ${ap.summary}`);
      for (const step of ap.steps) {
        lines.push(`  ${step.step}. (${step.actor}) ${step.action}`);
      }
    }
  }

  if (report.baseline_comparison) {
    lines.push('');
    lines.push(...formatBaselineLines(report.baseline_comparison));
  }

  return lines.join('\n');
}

function formatBaselineLines(cmp) {
  const deltaSign = cmp.score_delta > 0 ? '+' : '';
  const lines = [
    'Baseline Comparison',
    '-------------------',
    `Score Delta: ${cmp.score_before} (${cmp.rating_before.toUpperCase()}) -> ${cmp.score_after} (${cmp.rating_after.toUpperCase()}) [${deltaSign}${cmp.score_delta}]`,
    `Resolved findings: ${cmp.resolved.length} | New findings: ${cmp.added.length} | Unchanged: ${cmp.unchanged.length}`,
  ];
  for (const f of cmp.resolved) {
    lines.push(`  - [RESOLVED] ${f.agent} (${f.id})`);
  }
  for (const f of cmp.added) {
    lines.push(`  + [NEW ${f.severity.toUpperCase()}] ${f.agent} (${f.id}): ${f.title}`);
  }
  return lines;
}

const SARIF_LEVEL = Object.freeze({
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
});

/**
 * Formats an audit report as SARIF v2.1.0 JSON for CI/GitHub Code Scanning.
 * @param {object} report
 * @param {string} [targetUri]
 * @returns {object}
 */
export function toSarif(report, targetUri = 'policy.json') {
  const rulesMap = new Map();
  const results = [];

  for (const agent of report.agents) {
    for (const finding of agent.findings) {
      const level = SARIF_LEVEL[finding.severity] || 'warning';
      if (!rulesMap.has(finding.id)) {
        rulesMap.set(finding.id, {
          id: finding.id,
          name: finding.id,
          shortDescription: { text: finding.title },
          fullDescription: { text: finding.fix },
          defaultConfiguration: { level },
          properties: {
            tags: ['security', 'ai-agents', finding.severity],
          },
        });
      }

      results.push({
        ruleId: finding.id,
        level,
        message: {
          text: `[${finding.agent}] ${finding.detail} Fix: ${finding.fix}`,
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: targetUri },
            },
            logicalLocations: [
              {
                name: finding.agent,
                kind: 'agent',
              },
            ],
          },
        ],
        properties: {
          severity: finding.severity,
          agent: finding.agent,
          scopes: finding.scopes,
        },
      });
    }
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'Agent Permission Auditor',
            version: '1.0.0',
            rules: Array.from(rulesMap.values()),
          },
        },
        results,
      },
    ],
  };
}

function formatMarkdownAgent(agent) {
  const caps = agent.effective_capabilities.map(
    (c) => `\`${c.capability}\` (${c.ungated ? 'ungated' : 'gated'})`
  );
  const lines = [
    `### ${agent.name} — ${agent.score}/100 (${agent.rating.toUpperCase()})`,
    '',
    `**Effective capabilities:** ${caps.length > 0 ? caps.join(', ') : 'None'}`,
    '',
  ];

  if (agent.findings.length === 0) {
    lines.push('_No findings._', '');
    return lines;
  }

  for (const f of agent.findings) {
    lines.push(`- **[${f.severity.toUpperCase()}] ${f.id}** — ${f.title}`);
    lines.push(`  - **Detail:** ${f.detail}`);
    lines.push(`  - **Fix:** ${f.fix}`);
    if (f.scopes.length > 0) {
      lines.push(`  - **Scopes:** ${f.scopes.map((s) => `\`${s}\``).join(', ')}`);
    }
  }
  lines.push('');
  return lines;
}

/**
 * Formats an audit report as GitHub-flavored Markdown.
 * @param {object} report
 * @returns {string}
 */
export function toMarkdown(report) {
  const { owner, summary, agents, recommendations } = report;
  const lines = [
    '# Agent Permission Audit Report',
    '',
    `- **Owner:** ${owner}`,
    `- **Overall Risk:** **${summary.overall_score}/100** (${summary.rating.toUpperCase()})`,
    `- **Projected Risk (Suggested Policy):** **${summary.projected_score}/100** (${summary.projected_rating.toUpperCase()})`,
    ...(typeof summary.split_score === 'number'
      ? [`- **Projected Risk (Least-Privilege Split):** **${summary.split_score}/100** (${summary.split_rating.toUpperCase()})`]
      : []),
    `- **Agents Audited:** ${summary.agents}`,
    `- **Findings:** ${summary.findings} (Critical: ${summary.counts.critical}, High: ${summary.counts.high}, Medium: ${summary.counts.medium}, Low: ${summary.counts.low})`,
    '',
    '## Agent Breakdown',
    '',
  ];

  for (const agent of agents) {
    lines.push(...formatMarkdownAgent(agent));
  }

  lines.push('## Ordered Remediation Checklist');
  lines.push('');
  if (recommendations.checklist.length === 0) {
    lines.push('No remediation actions required.');
  } else {
    recommendations.checklist.forEach((item, index) => {
      lines.push(
        `${index + 1}. **[${item.severity.toUpperCase()}]** (${item.agents.join(', ')}) — ${item.action}`
      );
    });
  }

  if (recommendations.removed_scopes.length > 0) {
    lines.push('');
    lines.push('## Removed Scopes');
    lines.push('');
    for (const rem of recommendations.removed_scopes) {
      lines.push(`- **${rem.agent}:** \`${rem.scope}\` (${rem.reason})`);
    }
  }

  if (report.attack_paths && report.attack_paths.length > 0) {
    lines.push('');
    lines.push('## Attack Paths');
    lines.push('');
    for (const ap of report.attack_paths) {
      lines.push(`- **[${ap.severity.toUpperCase()}] ${ap.rule_id}** — ${ap.summary}`);
      for (const step of ap.steps) {
        lines.push(`  ${step.step}. **${step.actor}:** ${step.action} _(${step.detail})_`);
      }
    }
  }

  lines.push('');
  lines.push('## Suggested Tighter Policy');
  lines.push('');
  lines.push('```json');
  lines.push(JSON.stringify(recommendations.suggested_policy, null, 2));
  lines.push('```');
  lines.push('');

  return lines.join('\n');
}
