/**
 * Safe DOM renderers for audit summary cards, plain-language storyboards, baseline diffs,
 * agent/finding lists, remediation checklists, and recommended policy views.
 */

import { compareReports } from '/src/diff.js';
import { EVERYDAY_RULE_LABELS, buildPlainLanguageStory, computeTrustGrade } from '/src/story.js';
import { clearNode, el, makeGradeBadge, makeRiskMeter, makeSeverityTag } from './dom.js';
import { renderDiffTable } from './render-graph.js';

function formatControlsLine(controls) {
  if (!controls) return '';
  const approval =
    controls.requires_approval === true
      ? 'all actions'
      : Array.isArray(controls.requires_approval) && controls.requires_approval.length > 0
        ? controls.requires_approval.join(', ')
        : 'none';
  const spend = controls.spend_limit_per_day === null ? 'unlimited' : `${controls.spend_limit_per_day}/day`;
  const expiry = controls.scope_expiry_days === null ? 'never expires' : `${controls.scope_expiry_days}d`;
  const retention = controls.data_retention_days === null ? 'unspecified' : `${controls.data_retention_days}d`;
  return (
    `Guardrails — Approval: ${approval} · Spend cap: ${spend} · ` +
    `Expiry: ${expiry} · Activity log: ${controls.audit_log ? 'on' : 'off'} · ` +
    `Retention: ${retention} · 3rd-party sharing: ${controls.third_party_sharing ? 'yes' : 'no'}`
  );
}

function matchesFindingFilter(agentName, finding, severityFilter, searchQuery) {
  if (severityFilter !== 'all' && finding.severity !== severityFilter) {
    return false;
  }
  if (!searchQuery) return true;
  const friendly = EVERYDAY_RULE_LABELS[finding.id]?.friendlyName.toLowerCase() || '';
  return (
    agentName.toLowerCase().includes(searchQuery) ||
    finding.id.toLowerCase().includes(searchQuery) ||
    friendly.includes(searchQuery) ||
    finding.title.toLowerCase().includes(searchQuery) ||
    finding.scopes.some((s) => s.toLowerCase().includes(searchQuery))
  );
}

function buildFindingRow(agentName, finding, isEveryday, onSingleFix) {
  const li = el('li', `finding-row sev-${finding.severity}`);
  const headRow = el('div', 'finding-head-row');
  const titleLine = el('div', 'finding-title-line');
  titleLine.appendChild(makeSeverityTag(finding.severity));

  const friendly = EVERYDAY_RULE_LABELS[finding.id];
  if (isEveryday && friendly) {
    titleLine.appendChild(el('strong', '', friendly.friendlyName));
    titleLine.appendChild(el('span', 'finding-code', `(${finding.id})`));
  } else {
    titleLine.appendChild(el('span', 'finding-code', finding.id));
    titleLine.appendChild(el('strong', '', finding.title));
  }
  headRow.appendChild(titleLine);

  const fixBtn = el('button', 'btn btn-quiet btn-compact', 'Apply fix');
  fixBtn.type = 'button';
  fixBtn.setAttribute('aria-label', `Apply fix for ${finding.id} on ${agentName}`);
  fixBtn.addEventListener('click', () => onSingleFix(finding));
  headRow.appendChild(fixBtn);

  li.appendChild(headRow);
  li.appendChild(
    el('p', 'finding-text', isEveryday && friendly ? `${friendly.analogy} ${finding.detail}` : finding.detail)
  );
  li.appendChild(el('p', 'finding-meta', `Fix: ${finding.fix}`));
  if (finding.scopes.length > 0) {
    li.appendChild(el('p', 'finding-meta', `Permissions: ${finding.scopes.join(', ')}`));
  }
  return li;
}

function buildAgentCard(agent, filteredFindings, isEveryday, isFiltered, onSingleFix) {
  const row = el('article', 'agent-row');
  const head = el('div', 'agent-head');
  const headLeft = el('div', 'agent-head-left');
  headLeft.appendChild(el('h3', 'agent-name', `${agent.name} — ${agent.score}/100`));
  headLeft.appendChild(makeRiskMeter(agent.score, agent.rating, 'agent-meter'));
  head.appendChild(headLeft);
  head.appendChild(
    isEveryday ? makeGradeBadge(agent.score, agent.rating) : makeSeverityTag(agent.rating)
  );
  row.appendChild(head);

  if (agent.controls) {
    row.appendChild(el('p', 'agent-controls', formatControlsLine(agent.controls)));
  }

  const capSummary =
    agent.effective_capabilities.length === 0
      ? 'Effective capabilities: none'
      : 'Effective capabilities: ' +
        agent.effective_capabilities
          .map((c) => {
            const via = c.delegated && !c.own ? ` via ${c.firstHops.join(', ')}` : '';
            return `${c.capability} [${c.ungated ? 'ungated' : 'gated'}${via}]`;
          })
          .join(', ');
  row.appendChild(el('p', 'agent-caps', capSummary));

  if (filteredFindings.length === 0) {
    row.appendChild(
      el('p', 'finding-text', isFiltered ? 'No findings match the current filter.' : 'No issues found.')
    );
    return row;
  }

  const list = el('ul', 'findings-table');
  for (const finding of filteredFindings) {
    list.appendChild(buildFindingRow(agent.name, finding, isEveryday, onSingleFix));
  }
  row.appendChild(list);
  return row;
}

/**
 * Renders top-level audit KPI summary cards with trust grades and risk meters.
 */
export function renderSummary(container, report, audienceMode) {
  clearNode(container);
  const { summary, owner } = report;
  const isEveryday = audienceMode === 'everyday';
  const currentGrade = computeTrustGrade(summary.overall_score);
  const splitGrade = computeTrustGrade(summary.split_score);

  const items = [
    {
      label: isEveryday ? 'Safety Grade' : 'Current risk',
      value: isEveryday ? `${currentGrade.label} ` : `${summary.overall_score} / 100 `,
      badge: isEveryday ? null : summary.rating,
      grade: isEveryday ? { score: summary.overall_score, rating: summary.rating } : null,
      meter: { score: summary.overall_score, rating: summary.rating },
      sub: isEveryday ? `Risk score: ${summary.overall_score}/100 · ${owner}` : `Owner: ${owner}`,
    },
    {
      label: 'With guardrails',
      value: `${summary.projected_score} / 100 `,
      badge: summary.projected_rating,
      meter: { score: summary.projected_score, rating: summary.projected_rating },
      sub: `${summary.overall_score - summary.projected_score} pt reduction`,
    },
    {
      label: 'With role split',
      value: isEveryday ? `${splitGrade.label} ` : `${summary.split_score} / 100 `,
      badge: isEveryday ? null : summary.split_rating,
      grade: isEveryday ? { score: summary.split_score, rating: summary.split_rating } : null,
      meter: { score: summary.split_score, rating: summary.split_rating },
      sub: `Risk score: ${summary.split_score}/100`,
    },
    {
      label: isEveryday ? 'Helpers & checks' : 'Agents & findings',
      value: `${summary.agents} ${isEveryday ? 'helpers' : 'agents'}`,
      sub: `${summary.findings} issue${summary.findings === 1 ? '' : 's'} (${summary.counts.critical}C / ${summary.counts.high}H / ${summary.counts.medium}M / ${summary.counts.low}L)`,
    },
  ];

  for (const item of items) {
    const group = el('div', 'summary-item');
    group.appendChild(el('dt', '', item.label));
    const dd = el('dd', '', item.value);
    if (item.grade) dd.appendChild(makeGradeBadge(item.grade.score, item.grade.rating));
    if (item.badge) dd.appendChild(makeSeverityTag(item.badge));
    if (item.meter) dd.appendChild(makeRiskMeter(item.meter.score, item.meter.rating));
    dd.appendChild(el('span', 'summary-sub', item.sub));
    group.appendChild(dd);
    container.appendChild(group);
  }
}

/**
 * Renders plain-language exploit storyboard cards for non-security audiences.
 */
export function renderStoryboard(sectionEl, cardsContainer, report) {
  clearNode(cardsContainer);
  const stories = buildPlainLanguageStory(report);
  sectionEl.hidden = stories.length === 0;

  for (const story of stories) {
    const card = el('article', `story-card sev-${story.severity}`);
    card.appendChild(el('h4', 'story-title', story.title));
    card.appendChild(el('p', 'story-text', story.scenario));
    card.appendChild(el('p', 'story-outcome', story.outcome));
    cardsContainer.appendChild(card);
  }
}

/**
 * Renders baseline score and finding comparison panel when a baseline report is active.
 */
export function renderBaselineComparison(dom, report, baselineReport) {
  if (!baselineReport) {
    dom.baselinePanel.hidden = true;
    dom.clearBaselineBtn.hidden = true;
    return;
  }

  dom.clearBaselineBtn.hidden = false;
  dom.baselinePanel.hidden = false;

  const cmp = compareReports(baselineReport, report);
  const sign = cmp.score_delta > 0 ? '+' : '';
  dom.baselineDeltaBadge.textContent = `${sign}${cmp.score_delta} pts`;
  dom.baselineDeltaBadge.className =
    'sev-tag ' + (cmp.score_delta < 0 ? 'sev-minimal' : cmp.score_delta > 0 ? 'sev-critical' : 'sev-low');

  dom.baselineSummaryText.textContent =
    `Score changed from ${cmp.score_before}/100 (${cmp.rating_before.toUpperCase()}) to ` +
    `${cmp.score_after}/100 (${cmp.rating_after.toUpperCase()}). ` +
    `${cmp.resolved.length} resolved, ${cmp.added.length} newly introduced, ${cmp.unchanged.length} unchanged.`;

  clearNode(dom.baselineChangesList);
  for (const f of cmp.resolved) {
    dom.baselineChangesList.appendChild(el('li', 'cell-gated', `Resolved: ${f.agent} (${f.id}) — ${f.title}`));
  }
  for (const f of cmp.added) {
    dom.baselineChangesList.appendChild(
      el('li', 'cell-ungated', `Added [${f.severity.toUpperCase()}]: ${f.agent} (${f.id}) — ${f.title}`)
    );
  }
}

/**
 * Renders filtered per-agent finding cards with one-click remediation buttons.
 */
export function renderAgents(container, report, { audienceMode, severityFilter, searchQuery }, onSingleFix) {
  clearNode(container);
  const isEveryday = audienceMode === 'everyday';
  const isFiltered = severityFilter !== 'all' || searchQuery.length > 0;
  let visibleCount = 0;

  for (const agent of report.agents) {
    const filteredFindings = agent.findings.filter((f) =>
      matchesFindingFilter(agent.name, f, severityFilter, searchQuery)
    );
    if (isFiltered && filteredFindings.length === 0 && !agent.name.toLowerCase().includes(searchQuery)) {
      continue;
    }

    visibleCount += 1;
    container.appendChild(buildAgentCard(agent, filteredFindings, isEveryday, isFiltered, onSingleFix));
  }

  if (visibleCount === 0) {
    container.appendChild(el('p', 'panel-note', 'No helpers or issues match the current filter.'));
  }
}

/**
 * Renders either the hardened or least-privilege role-split recommendation JSON and notes.
 */
export function renderRecommendedPolicyView(dom, report, recommendMode) {
  const { suggested_policy, split_policy, split_notes } = report.recommendations;
  const isSplit = recommendMode === 'split';
  dom.modeHardenedBtn.setAttribute('aria-pressed', String(!isSplit));
  dom.modeSplitBtn.setAttribute('aria-pressed', String(isSplit));

  clearNode(dom.splitNotesList);
  if (isSplit) {
    dom.suggestedModeNote.textContent =
      `Splits mixed untrusted-input/action roles and removes delegation chains ` +
      `(projected score: ${report.summary.split_score}/100 ${report.summary.split_rating.toUpperCase()}).`;
    if (split_notes && split_notes.length > 0) {
      dom.splitNotesList.hidden = false;
      for (const note of split_notes) {
        dom.splitNotesList.appendChild(el('li', '', note));
      }
    } else {
      dom.splitNotesList.hidden = true;
    }
    dom.suggestedPolicyCode.textContent = JSON.stringify(split_policy, null, 2);
    return;
  }

  dom.suggestedModeNote.textContent =
    `Preserves agent topology while adding approval gates, spend caps, expiry, logging, and retention caps ` +
    `(projected score: ${report.summary.projected_score}/100 ${report.summary.projected_rating.toUpperCase()}).`;
  dom.splitNotesList.hidden = true;
  dom.suggestedPolicyCode.textContent = JSON.stringify(suggested_policy, null, 2);
}

/**
 * Renders policy field diff table, resolved findings, checklist, and removed scopes.
 */
export function renderDiffAndChecklist(dom, report) {
  const { checklist, removed_scopes, policy_diff, resolved_findings } = report.recommendations;
  renderDiffTable(dom.diffContainer, policy_diff);

  clearNode(dom.resolvedList);
  if (!resolved_findings || resolved_findings.length === 0) {
    dom.resolvedList.appendChild(el('li', '', 'No additional findings resolved automatically.'));
  } else {
    for (const f of resolved_findings) {
      const li = el('li', '');
      li.appendChild(makeSeverityTag(f.severity));
      li.appendChild(document.createTextNode(` ${f.agent}: ${f.id} — ${f.title}`));
      dom.resolvedList.appendChild(li);
    }
  }

  clearNode(dom.checklistList);
  if (checklist.length === 0) {
    dom.checklistList.appendChild(el('li', 'checklist-item', 'No actions required.'));
  } else {
    for (const item of checklist) {
      const li = el('li', 'checklist-item');
      li.appendChild(makeSeverityTag(item.severity));
      li.appendChild(document.createTextNode(` (${item.agents.join(', ')}) — ${item.action}`));
      dom.checklistList.appendChild(li);
    }
  }

  clearNode(dom.removedScopesList);
  if (removed_scopes.length > 0) {
    dom.removedScopesBlock.hidden = false;
    for (const rem of removed_scopes) {
      dom.removedScopesList.appendChild(el('li', '', `${rem.agent}: ${rem.scope} (${rem.reason})`));
    }
  } else {
    dom.removedScopesBlock.hidden = true;
  }
}
