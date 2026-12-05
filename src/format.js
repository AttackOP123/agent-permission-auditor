/**
 * Pure text and Markdown report renderers shared by CLI and browser UI.
 */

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
    `Agents: ${summary.agents} | Findings: ${summary.findings} ` +
      `(critical: ${summary.counts.critical}, high: ${summary.counts.high}, ` +
      `medium: ${summary.counts.medium}, low: ${summary.counts.low})`,
    '',
  ];

  for (const agent of agents) {
    lines.push(`Agent: ${agent.name} — ${agent.score}/100 (${agent.rating.toUpperCase()})`);
    const capNames = agent.effective_capabilities.map(
      (c) => `${c.capability}${c.ungated ? '[ungated]' : '[gated]'}`
    );
    lines.push(`  Effective capabilities: ${capNames.length > 0 ? capNames.join(', ') : 'none'}`);

    if (agent.findings.length === 0) {
      lines.push('  Findings: none');
    } else {
      for (const f of agent.findings) {
        lines.push(`  - [${f.severity.toUpperCase()}] ${f.id}: ${f.title}`);
        lines.push(`    Detail: ${f.detail}`);
        lines.push(`    Fix: ${f.fix}`);
        if (f.scopes.length > 0) {
          lines.push(`    Scopes: ${f.scopes.join(', ')}`);
        }
      }
    }
    lines.push('');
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

  return lines.join('\n');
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
    `- **Agents Audited:** ${summary.agents}`,
    `- **Findings:** ${summary.findings} (Critical: ${summary.counts.critical}, High: ${summary.counts.high}, Medium: ${summary.counts.medium}, Low: ${summary.counts.low})`,
    '',
    '## Agent Breakdown',
    '',
  ];

  for (const agent of agents) {
    lines.push(`### ${agent.name} — ${agent.score}/100 (${agent.rating.toUpperCase()})`);
    lines.push('');
    const caps = agent.effective_capabilities.map(
      (c) => `\`${c.capability}\` (${c.ungated ? 'ungated' : 'gated'})`
    );
    lines.push(`**Effective capabilities:** ${caps.length > 0 ? caps.join(', ') : 'None'}`);
    lines.push('');

    if (agent.findings.length === 0) {
      lines.push('_No findings._');
      lines.push('');
      continue;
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

  lines.push('');
  lines.push('## Suggested Tighter Policy');
  lines.push('');
  lines.push('```json');
  lines.push(JSON.stringify(recommendations.suggested_policy, null, 2));
  lines.push('```');
  lines.push('');

  return lines.join('\n');
}
