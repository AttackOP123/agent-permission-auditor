import { audit } from '/src/engine.js';
import { analyzeCapabilities } from '/src/capabilities.js';
import { compareReports } from '/src/diff.js';
import { toMarkdown, toSarif } from '/src/format.js';
import { autoImportPolicy } from '/src/importers.js';
import { RULE_METADATA } from '/src/rules.js';
import { KNOWN_SCOPES, SCOPE_CATALOG, isHighImpactScope } from '/src/scopes.js';
import { applySingleFix } from '/src/split.js';
import {
  EVERYDAY_RULE_LABELS,
  buildPlainLanguageStory,
  computeTrustGrade,
  simulateAttackScenario,
} from '/src/story.js';
import { MAX_INPUT_BYTES, ValidationError, validatePolicy } from '/src/validate.js';
import {
  clearNode,
  decodeBase64Url,
  el,
  encodeBase64Url,
  makeGradeBadge,
  makeRiskMeter,
  makeSeverityTag,
  populateTable,
} from '/web/dom.js';
import {
  renderAttackPaths,
  renderDiffTable,
  renderMatrixAndDelegation,
  renderTopologySvg,
} from '/web/render-graph.js';

const dom = {
  policyInput: document.getElementById('policy-input'),
  presetSelect: document.getElementById('preset-select'),
  fileInput: document.getElementById('file-input'),
  baselineFileInput: document.getElementById('baseline-file-input'),
  statusRegion: document.getElementById('status-region'),
  resultsSection: document.getElementById('results-section'),
  summaryCards: document.getElementById('summary-cards'),
  storyboardSection: document.getElementById('storyboard-section'),
  storyboardCards: document.getElementById('storyboard-cards'),
  baselinePanel: document.getElementById('baseline-panel'),
  baselineDeltaBadge: document.getElementById('baseline-delta-badge'),
  baselineSummaryText: document.getElementById('baseline-summary-text'),
  baselineChangesList: document.getElementById('baseline-changes-list'),
  agentsContainer: document.getElementById('agents-container'),
  graphWrap: document.getElementById('graph-wrap'),
  attackPathsContainer: document.getElementById('attack-paths-container'),
  matrixTable: document.getElementById('matrix-table'),
  delegationContainer: document.getElementById('delegation-container'),
  diffContainer: document.getElementById('diff-container'),
  resolvedList: document.getElementById('resolved-list'),
  checklistList: document.getElementById('checklist-list'),
  removedScopesBlock: document.getElementById('removed-scopes-block'),
  removedScopesList: document.getElementById('removed-scopes-list'),
  suggestedPolicyCode: document.getElementById('suggested-policy-code'),
  suggestedModeNote: document.getElementById('suggested-mode-note'),
  splitNotesList: document.getElementById('split-notes-list'),
  rulesRefTable: document.getElementById('rules-ref-table'),
  scopesRefTable: document.getElementById('scopes-ref-table'),
  taskWizardForm: document.getElementById('task-wizard-form'),
  wizardDetails: document.getElementById('wizard-details'),
  builderForm: document.getElementById('agent-builder-form'),
  builderScopesGrid: document.getElementById('builder-scopes-grid'),
  builderDetails: document.getElementById('agent-builder-details'),
  simTriggerSelect: document.getElementById('sim-trigger'),
  simOutput: document.getElementById('sim-output'),
  simVerdict: document.getElementById('sim-verdict'),
  simStepsList: document.getElementById('sim-steps-list'),
  simFixSplitBtn: document.getElementById('sim-fix-split-btn'),
  clearBaselineBtn: document.getElementById('clear-baseline'),
  modeHardenedBtn: document.getElementById('mode-hardened'),
  modeSplitBtn: document.getElementById('mode-split'),
  themeToggleBtn: document.getElementById('theme-toggle'),
  audienceEverydayBtn: document.getElementById('audience-everyday'),
  audienceEngineerBtn: document.getElementById('audience-engineer'),
  findingSearchInput: document.getElementById('finding-search'),
};

const tabButtons = Array.from(document.querySelectorAll('[role="tab"]'));
const tabPanels = Array.from(document.querySelectorAll('[role="tabpanel"]'));
const filterButtons = Array.from(document.querySelectorAll('.btn-filter[data-sev]'));

const state = {
  lastReport: null,
  lastValidatedPolicy: null,
  lastCapMap: null,
  baselineReport: null,
  audienceMode: 'everyday',
  severityFilter: 'all',
  searchQuery: '',
  recommendMode: 'hardened',
  simulation: null,
  simStepIndex: 0,
  simTimer: null,
};

function setStatus(message, isError = false) {
  dom.statusRegion.textContent = message;
  dom.statusRegion.classList.toggle('is-error', isError);
}

function applyTheme(dark) {
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  dom.themeToggleBtn.setAttribute('aria-pressed', String(dark));
  dom.themeToggleBtn.textContent = dark ? 'Light mode' : 'Dark mode';
}

function activateTab(targetTab) {
  for (const tab of tabButtons) {
    const selected = tab === targetTab;
    tab.setAttribute('aria-selected', String(selected));
    tab.tabIndex = selected ? 0 : -1;
    const panel = tabPanels.find((p) => p.id === tab.getAttribute('aria-controls'));
    if (panel) panel.hidden = !selected;
  }
}

function initBuilderScopes() {
  clearNode(dom.builderScopesGrid);
  for (const scope of KNOWN_SCOPES) {
    const safeId = `builder-scope-${scope.replace(/[^a-z0-9]/gi, '-')}`;
    const label = el('label', 'check-row');
    label.htmlFor = safeId;
    const cb = document.createElement('input');
    cb.type = 'checkbox';
    cb.id = safeId;
    cb.value = scope;
    cb.name = 'builder-scope';
    label.appendChild(cb);
    label.appendChild(document.createTextNode(scope));
    dom.builderScopesGrid.appendChild(label);
  }
}

function initReferenceTables() {
  populateTable(
    dom.rulesRefTable,
    ['Rule ID', 'Everyday Name', 'Severity', 'Trigger Condition'],
    RULE_METADATA.map((rule) => [
      { text: rule.id, className: 'finding-code' },
      { text: EVERYDAY_RULE_LABELS[rule.id]?.friendlyName || rule.title },
      { text: rule.severity },
      { text: rule.condition },
    ])
  );

  populateTable(
    dom.scopesRefTable,
    ['Scope', 'Capabilities', 'Sensitive', 'High-Impact'],
    KNOWN_SCOPES.map((scope) => {
      const meta = SCOPE_CATALOG[scope];
      return [
        { text: scope, className: 'finding-code' },
        { text: meta.capabilities.join(', ') },
        { text: meta.sensitive ? 'Yes' : 'No' },
        { text: isHighImpactScope(scope) ? 'Yes' : 'No' },
      ];
    })
  );
}

function renderSummary(report) {
  clearNode(dom.summaryCards);
  const { summary, owner } = report;
  const isEveryday = state.audienceMode === 'everyday';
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
    dom.summaryCards.appendChild(group);
  }
}

function renderStoryboard(report) {
  clearNode(dom.storyboardCards);
  const stories = buildPlainLanguageStory(report);
  dom.storyboardSection.hidden = stories.length === 0;

  for (const story of stories) {
    const card = el('article', `story-card sev-${story.severity}`);
    card.appendChild(el('h4', 'story-title', story.title));
    card.appendChild(el('p', 'story-text', story.scenario));
    card.appendChild(el('p', 'story-outcome', story.outcome));
    dom.storyboardCards.appendChild(card);
  }
}

function renderBaselineComparison(report) {
  if (!state.baselineReport) {
    dom.baselinePanel.hidden = true;
    dom.clearBaselineBtn.hidden = true;
    return;
  }

  dom.clearBaselineBtn.hidden = false;
  dom.baselinePanel.hidden = false;

  const cmp = compareReports(state.baselineReport, report);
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

function matchesFindingFilter(agentName, finding) {
  if (state.severityFilter !== 'all' && finding.severity !== state.severityFilter) {
    return false;
  }
  if (!state.searchQuery) return true;
  const q = state.searchQuery;
  const friendly = EVERYDAY_RULE_LABELS[finding.id]?.friendlyName.toLowerCase() || '';
  return (
    agentName.toLowerCase().includes(q) ||
    finding.id.toLowerCase().includes(q) ||
    friendly.includes(q) ||
    finding.title.toLowerCase().includes(q) ||
    finding.scopes.some((s) => s.toLowerCase().includes(q))
  );
}

function handleSingleFix(finding) {
  if (!state.lastValidatedPolicy) return;
  const prevScore = state.lastReport ? state.lastReport.summary.overall_score : 0;
  const updatedPolicy = applySingleFix(state.lastValidatedPolicy, finding);
  dom.policyInput.value = JSON.stringify(updatedPolicy, null, 2);
  runAudit(`Applied fix for ${finding.id} on ${finding.agent} (was ${prevScore}/100).`);
}

function renderAgents(report) {
  clearNode(dom.agentsContainer);
  const isEveryday = state.audienceMode === 'everyday';
  const isFiltered = state.severityFilter !== 'all' || state.searchQuery.length > 0;
  let visibleCount = 0;

  for (const agent of report.agents) {
    const filteredFindings = agent.findings.filter((f) => matchesFindingFilter(agent.name, f));
    if (isFiltered && filteredFindings.length === 0 && !agent.name.toLowerCase().includes(state.searchQuery)) {
      continue;
    }

    visibleCount += 1;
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
    } else {
      const list = el('ul', 'findings-table');
      for (const f of filteredFindings) {
        const li = el('li', `finding-row sev-${f.severity}`);
        const headRow = el('div', 'finding-head-row');
        const titleLine = el('div', 'finding-title-line');
        titleLine.appendChild(makeSeverityTag(f.severity));
        const friendly = EVERYDAY_RULE_LABELS[f.id];
        if (isEveryday && friendly) {
          titleLine.appendChild(el('strong', '', friendly.friendlyName));
          titleLine.appendChild(el('span', 'finding-code', `(${f.id})`));
        } else {
          titleLine.appendChild(el('span', 'finding-code', f.id));
          titleLine.appendChild(el('strong', '', f.title));
        }
        headRow.appendChild(titleLine);

        const fixBtn = el('button', 'btn btn-quiet btn-compact', 'Apply fix');
        fixBtn.type = 'button';
        fixBtn.setAttribute('aria-label', `Apply fix for ${f.id} on ${agent.name}`);
        fixBtn.addEventListener('click', () => handleSingleFix(f));
        headRow.appendChild(fixBtn);

        li.appendChild(headRow);
        li.appendChild(
          el('p', 'finding-text', isEveryday && friendly ? `${friendly.analogy} ${f.detail}` : f.detail)
        );
        li.appendChild(el('p', 'finding-meta', `Fix: ${f.fix}`));
        if (f.scopes.length > 0) {
          li.appendChild(el('p', 'finding-meta', `Permissions: ${f.scopes.join(', ')}`));
        }
        list.appendChild(li);
      }
      row.appendChild(list);
    }

    dom.agentsContainer.appendChild(row);
  }

  if (visibleCount === 0) {
    dom.agentsContainer.appendChild(el('p', 'panel-note', 'No helpers or issues match the current filter.'));
  }
}

function getActiveSimulationHighlights() {
  if (!state.simulation || state.simStepIndex <= 0) {
    return { hitNodes: new Set(), blockedNodes: new Set(), activeEdges: new Set() };
  }
  const hitNodes = new Set();
  const blockedNodes = new Set();
  const activeEdges = new Set();

  for (const step of state.simulation.steps.slice(0, state.simStepIndex)) {
    if (step.status === 'blocked') {
      if (step.actor !== 'Boundary Check') blockedNodes.add(step.actor);
    } else {
      hitNodes.add(step.actor);
    }
  }
  for (let i = 0; i < Math.min(state.simStepIndex - 1, state.simulation.compromisedEdges.length); i += 1) {
    activeEdges.add(state.simulation.compromisedEdges[i]);
  }
  return { hitNodes, blockedNodes, activeEdges };
}

function renderSimulationState() {
  if (!state.simulation) {
    dom.simOutput.hidden = true;
    clearNode(dom.simStepsList);
    dom.simFixSplitBtn.hidden = true;
    return;
  }

  dom.simOutput.hidden = false;
  clearNode(dom.simStepsList);
  const visibleSteps = state.simulation.steps.slice(0, state.simStepIndex);
  const isFinished = state.simStepIndex >= state.simulation.steps.length;

  if (!isFinished) {
    dom.simVerdict.textContent =
      `Replaying ${state.simulation.triggerLabel} (step ${state.simStepIndex}/${state.simulation.steps.length})...`;
    dom.simVerdict.className = '';
    dom.simFixSplitBtn.hidden = true;
  } else if (state.simulation.blocked) {
    dom.simVerdict.textContent =
      `BLOCKED: ${state.simulation.triggerLabel} could not trigger unconfirmed actions.`;
    dom.simVerdict.className = 'sim-step-blocked';
    dom.simFixSplitBtn.hidden = true;
  } else {
    dom.simVerdict.textContent =
      `COMPROMISED: ${state.simulation.triggerLabel} reached an unconfirmed action!`;
    dom.simVerdict.className = 'sim-step-impact';
    dom.simFixSplitBtn.hidden = false;
  }

  for (const step of visibleSteps) {
    const li = el(
      'li',
      step.status === 'blocked' ? 'sim-step-blocked' : step.status === 'impact' ? 'sim-step-impact' : ''
    );
    li.textContent = `${step.headline} — ${step.explanation}`;
    dom.simStepsList.appendChild(li);
  }

  if (state.lastReport) {
    renderTopologySvg(dom.graphWrap, state.lastReport, getActiveSimulationHighlights());
  }
}

function stopSimulationTimer() {
  if (state.simTimer !== null) {
    clearTimeout(state.simTimer);
    state.simTimer = null;
  }
}

function startAttackSimulation(autoAdvance = true) {
  if (!state.lastValidatedPolicy || !state.lastReport || !state.lastCapMap) return;
  stopSimulationTimer();
  state.simulation = simulateAttackScenario(
    state.lastValidatedPolicy,
    state.lastReport,
    dom.simTriggerSelect.value,
    state.lastCapMap
  );

  const reducedMotion =
    window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  if (!autoAdvance) {
    state.simStepIndex = 1;
    renderSimulationState();
    return;
  }

  if (reducedMotion) {
    state.simStepIndex = state.simulation.steps.length;
    renderSimulationState();
    setStatus(dom.simVerdict.textContent);
    return;
  }

  state.simStepIndex = 1;
  renderSimulationState();

  const advance = () => {
    if (!state.simulation || state.simStepIndex >= state.simulation.steps.length) {
      state.simTimer = null;
      if (state.simulation) setStatus(dom.simVerdict.textContent);
      return;
    }
    state.simStepIndex += 1;
    renderSimulationState();
    state.simTimer = setTimeout(advance, 700);
  };
  state.simTimer = setTimeout(advance, 700);
}

function renderRecommendedPolicyView(report) {
  const { suggested_policy, split_policy, split_notes } = report.recommendations;
  const isSplit = state.recommendMode === 'split';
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
  } else {
    dom.suggestedModeNote.textContent =
      `Preserves agent topology while adding approval gates, spend caps, expiry, logging, and retention caps ` +
      `(projected score: ${report.summary.projected_score}/100 ${report.summary.projected_rating.toUpperCase()}).`;
    dom.splitNotesList.hidden = true;
    dom.suggestedPolicyCode.textContent = JSON.stringify(suggested_policy, null, 2);
  }
}

function renderDiffAndChecklist(report) {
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

function rerenderAllViews() {
  if (!state.lastReport) return;
  renderSummary(state.lastReport);
  renderStoryboard(state.lastReport);
  renderBaselineComparison(state.lastReport);
  renderAgents(state.lastReport);
  renderTopologySvg(dom.graphWrap, state.lastReport, getActiveSimulationHighlights());
  renderAttackPaths(dom.attackPathsContainer, state.lastReport);
  renderMatrixAndDelegation(dom.matrixTable, dom.delegationContainer, state.lastReport);
  renderDiffAndChecklist(state.lastReport);
  renderRecommendedPolicyView(state.lastReport);
  renderSimulationState();
}

function runAudit(statusPrefix = '') {
  stopSimulationTimer();
  state.simulation = null;
  state.simStepIndex = 0;

  const raw = dom.policyInput.value.trim();
  if (!raw) {
    dom.resultsSection.hidden = true;
    state.lastReport = null;
    state.lastValidatedPolicy = null;
    state.lastCapMap = null;
    setStatus('Enter a policy JSON configuration or use the Quick Task Wizard.', true);
    return;
  }

  try {
    const imported = autoImportPolicy(raw);
    const normalized = validatePolicy(imported.policy);
    if (imported.format !== 'native') {
      dom.policyInput.value = JSON.stringify(normalized, null, 2);
    }

    const report = audit(normalized);
    state.lastReport = report;
    state.lastValidatedPolicy = normalized;
    state.lastCapMap = analyzeCapabilities(normalized);
    rerenderAllViews();
    dom.resultsSection.hidden = false;

    const grade = computeTrustGrade(report.summary.overall_score).grade;
    const importNote = imported.notes.length > 0 ? `${imported.notes.join(' ')} ` : '';
    setStatus(
      `${statusPrefix ? `${statusPrefix} ` : ''}${importNote}` +
        `Audit complete: Grade ${grade} (${report.summary.overall_score}/100 ${report.summary.rating.toUpperCase()}), ` +
        `hardened ${report.summary.projected_score}/100, role-split ${report.summary.split_score}/100.`
    );
  } catch (err) {
    dom.resultsSection.hidden = true;
    state.lastReport = null;
    state.lastValidatedPolicy = null;
    state.lastCapMap = null;
    setStatus(err instanceof ValidationError ? err.message : `Audit error: ${err.message}`, true);
  }
}

async function loadExample(path, label) {
  try {
    const res = await fetch(path);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    dom.policyInput.value = await res.text();
    runAudit(`Loaded ${label}.`);
  } catch (err) {
    setStatus(`Could not load ${label} (${err.message}).`, true);
  }
}

function triggerDownload(content, filename, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

function readLocalJsonFile(inputEl, onText) {
  const file = inputEl.files && inputEl.files[0];
  inputEl.value = '';
  if (!file) return;
  if (file.size > MAX_INPUT_BYTES) {
    setStatus(`Selected file exceeds the ${MAX_INPUT_BYTES} byte limit.`, true);
    return;
  }
  file
    .text()
    .then((text) => onText(file.name, text))
    .catch((err) => setStatus(`Could not read "${file.name}" (${err.message}).`, true));
}

function setupEventListeners() {
  dom.themeToggleBtn.addEventListener('click', () => {
    applyTheme(document.documentElement.dataset.theme !== 'dark');
  });

  const setAudience = (mode) => {
    state.audienceMode = mode;
    dom.audienceEverydayBtn.setAttribute('aria-pressed', String(mode === 'everyday'));
    dom.audienceEngineerBtn.setAttribute('aria-pressed', String(mode === 'engineer'));
    rerenderAllViews();
  };
  dom.audienceEverydayBtn.addEventListener('click', () => setAudience('everyday'));
  dom.audienceEngineerBtn.addEventListener('click', () => setAudience('engineer'));

  dom.presetSelect.addEventListener('change', () => {
    const option = dom.presetSelect.options[dom.presetSelect.selectedIndex];
    loadExample(dom.presetSelect.value, option ? option.textContent : 'preset');
  });

  document.getElementById('audit-btn').addEventListener('click', () => runAudit());
  document.getElementById('quick-sim-btn').addEventListener('click', () => {
    activateTab(tabButtons[1]);
    startAttackSimulation(true);
  });
  document.getElementById('sim-run-btn').addEventListener('click', () => startAttackSimulation(true));
  document.getElementById('sim-step-btn').addEventListener('click', () => {
    stopSimulationTimer();
    if (!state.simulation) {
      startAttackSimulation(false);
    } else if (state.simStepIndex < state.simulation.steps.length) {
      state.simStepIndex += 1;
      renderSimulationState();
    }
  });
  document.getElementById('sim-reset-btn').addEventListener('click', () => {
    stopSimulationTimer();
    state.simulation = null;
    state.simStepIndex = 0;
    renderSimulationState();
    if (state.lastReport) {
      renderTopologySvg(dom.graphWrap, state.lastReport, getActiveSimulationHighlights());
    }
  });
  dom.simFixSplitBtn.addEventListener('click', () => {
    if (!state.lastReport) return;
    dom.policyInput.value = JSON.stringify(state.lastReport.recommendations.split_policy, null, 2);
    runAudit('Applied Least-Privilege Role Split.');
    activateTab(tabButtons[1]);
    startAttackSimulation(true);
  });

  dom.taskWizardForm.addEventListener('submit', (event) => {
    event.preventDefault();
    const taskScopes = [
      ['wiz-task-email-read', ['email.read']],
      ['wiz-task-email-send', ['email.send']],
      ['wiz-task-web-browse', ['web.browse']],
      ['wiz-task-files', ['files.read', 'files.write', 'files.delete']],
      ['wiz-task-money', ['banking.read', 'payments.send']],
      ['wiz-task-health', ['health.read']],
      ['wiz-task-home', ['smarthome.control']],
      ['wiz-task-code', ['code.execute', 'shell.execute']],
    ].flatMap(([id, scopes]) => (document.getElementById(id).checked ? scopes : []));

    if (taskScopes.length === 0) {
      setStatus('Pick at least one task in the Quick Task Wizard.', true);
      return;
    }

    const teamStyle = document.getElementById('wiz-team-style').value;
    const guardApproval = document.getElementById('wiz-guard-approval').checked;
    const guardSpend = document.getElementById('wiz-guard-spend').checked;
    const guardExpiry = document.getElementById('wiz-guard-expiry').checked;
    const guardAudit = document.getElementById('wiz-guard-audit').checked;

    const buildAgent = (name, scopes, delegatesTo = []) => {
      const hi = scopes.filter(isHighImpactScope);
      const hasMoney = scopes.some((s) => s === 'payments.send' || s === 'banking.transfer');
      return {
        name,
        scopes,
        requires_approval: guardApproval && hi.length > 0 ? hi : false,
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
            buildAgent('reader-helper', readerScopes, teamStyle === 'connected' ? ['action-helper'] : []),
            buildAgent('action-helper', actionScopes),
          ]
        : [buildAgent(teamStyle === 'all-in-one' ? 'all-in-one-assistant' : 'my-ai-helper', taskScopes)];

    dom.policyInput.value = JSON.stringify({ owner: 'My AI Team', agents }, null, 2);
    dom.wizardDetails.open = false;
    runAudit('Built custom AI team from Task Wizard.');
  });

  document.getElementById('import-btn').addEventListener('click', () => dom.fileInput.click());
  dom.fileInput.addEventListener('change', () => {
    readLocalJsonFile(dom.fileInput, (name, text) => {
      dom.policyInput.value = text;
      runAudit(`Imported "${name}".`);
    });
  });

  document.getElementById('share-btn').addEventListener('click', async () => {
    const raw = dom.policyInput.value.trim();
    if (!raw) {
      setStatus('Enter a policy before generating a share link.', true);
      return;
    }
    try {
      validatePolicy(autoImportPolicy(raw).policy);
      window.location.hash = `policy=${encodeBase64Url(raw)}`;
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(window.location.href);
        setStatus('Copied shareable policy link to clipboard.');
      } else {
        setStatus('Updated URL hash with shareable policy link.');
      }
    } catch (err) {
      setStatus(`Cannot create share link (${err.message}).`, true);
    }
  });

  document.getElementById('set-baseline').addEventListener('click', () => {
    if (!state.lastReport) return;
    state.baselineReport = state.lastReport;
    renderBaselineComparison(state.lastReport);
    setStatus('Saved current audit result as baseline for comparison.');
  });

  document.getElementById('import-baseline').addEventListener('click', () => dom.baselineFileInput.click());
  dom.baselineFileInput.addEventListener('change', () => {
    readLocalJsonFile(dom.baselineFileInput, (name, text) => {
      try {
        state.baselineReport = audit(autoImportPolicy(text).policy);
        if (state.lastReport) renderBaselineComparison(state.lastReport);
        setStatus(`Loaded "${name}" as baseline.`);
      } catch (err) {
        setStatus(`Invalid baseline policy (${err.message}).`, true);
      }
    });
  });

  dom.clearBaselineBtn.addEventListener('click', () => {
    state.baselineReport = null;
    if (state.lastReport) renderBaselineComparison(state.lastReport);
    setStatus('Cleared baseline comparison.');
  });

  document.getElementById('format-btn').addEventListener('click', () => {
    try {
      dom.policyInput.value = JSON.stringify(JSON.parse(dom.policyInput.value), null, 2);
      setStatus('Formatted policy JSON.');
    } catch (err) {
      setStatus(`Cannot format invalid JSON (${err.message}).`, true);
    }
  });

  dom.builderForm.addEventListener('submit', (event) => {
    event.preventDefault();
    const name = document.getElementById('builder-name').value.trim();
    if (!name) {
      setStatus('Agent name is required.', true);
      return;
    }

    let policyObj = { owner: 'Workspace', agents: [] };
    const rawCurrent = dom.policyInput.value.trim();
    if (rawCurrent) {
      try {
        const parsed = JSON.parse(rawCurrent);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          policyObj = {
            owner: typeof parsed.owner === 'string' ? parsed.owner : 'Workspace',
            agents: Array.isArray(parsed.agents) ? [...parsed.agents] : [],
          };
        }
      } catch {
        setStatus('Fix invalid JSON in the editor before applying builder changes.', true);
        return;
      }
    }

    const selectedScopes = Array.from(
      dom.builderScopesGrid.querySelectorAll('input[type="checkbox"]:checked')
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

    dom.policyInput.value = JSON.stringify(policyObj, null, 2);
    dom.builderDetails.open = false;
    runAudit(`Applied agent "${name}".`);
  });

  document.getElementById('download-md').addEventListener('click', () => {
    if (!state.lastReport) return;
    triggerDownload(toMarkdown(state.lastReport), 'agent-permission-audit.md', 'text/markdown;charset=utf-8');
    setStatus('Exported Markdown report.');
  });

  document.getElementById('download-json').addEventListener('click', () => {
    if (!state.lastReport) return;
    triggerDownload(JSON.stringify(state.lastReport, null, 2), 'agent-permission-audit.json', 'application/json;charset=utf-8');
    setStatus('Exported JSON audit report.');
  });

  document.getElementById('download-sarif').addEventListener('click', () => {
    if (!state.lastReport) return;
    triggerDownload(JSON.stringify(toSarif(state.lastReport), null, 2), 'agent-permission-audit.sarif', 'application/sarif+json;charset=utf-8');
    setStatus('Exported SARIF report.');
  });

  const setRecommendMode = (mode) => {
    state.recommendMode = mode;
    if (state.lastReport) renderRecommendedPolicyView(state.lastReport);
  };
  dom.modeHardenedBtn.addEventListener('click', () => setRecommendMode('hardened'));
  dom.modeSplitBtn.addEventListener('click', () => setRecommendMode('split'));

  const getRecommendedTarget = () =>
    state.recommendMode === 'split'
      ? state.lastReport.recommendations.split_policy
      : state.lastReport.recommendations.suggested_policy;

  document.getElementById('copy-suggested').addEventListener('click', async () => {
    if (!state.lastReport) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(getRecommendedTarget(), null, 2));
      setStatus('Copied recommended policy JSON to clipboard.');
    } catch {
      setStatus('Clipboard unavailable; copy directly from the policy panel.', true);
    }
  });

  document.getElementById('use-suggested').addEventListener('click', () => {
    if (!state.lastReport) return;
    dom.policyInput.value = JSON.stringify(getRecommendedTarget(), null, 2);
    activateTab(tabButtons[0]);
    runAudit(`Applied ${state.recommendMode === 'split' ? 'least-privilege split' : 'hardened'} policy.`);
  });

  for (const btn of filterButtons) {
    btn.addEventListener('click', () => {
      state.severityFilter = btn.dataset.sev || 'all';
      for (const b of filterButtons) {
        b.setAttribute('aria-pressed', String(b === btn));
      }
      if (state.lastReport) renderAgents(state.lastReport);
    });
  }

  dom.findingSearchInput.addEventListener('input', () => {
    state.searchQuery = dom.findingSearchInput.value.trim().toLowerCase();
    if (state.lastReport) renderAgents(state.lastReport);
  });

  for (const tab of tabButtons) {
    tab.addEventListener('click', () => activateTab(tab));
    tab.addEventListener('keydown', (event) => {
      const idx = tabButtons.indexOf(tab);
      let nextIdx = -1;
      if (event.key === 'ArrowRight') nextIdx = (idx + 1) % tabButtons.length;
      if (event.key === 'ArrowLeft') nextIdx = (idx - 1 + tabButtons.length) % tabButtons.length;
      if (event.key === 'Home') nextIdx = 0;
      if (event.key === 'End') nextIdx = tabButtons.length - 1;
      if (nextIdx >= 0) {
        event.preventDefault();
        activateTab(tabButtons[nextIdx]);
        tabButtons[nextIdx].focus();
      }
    });
  }
}

function loadFromHashOrDefault() {
  if (window.location.hash && window.location.hash.startsWith('#policy=')) {
    try {
      const decoded = decodeBase64Url(window.location.hash.slice('#policy='.length));
      if (new TextEncoder().encode(decoded).length <= MAX_INPUT_BYTES) {
        dom.policyInput.value = decoded;
        runAudit('Loaded policy from shared link.');
        return;
      }
    } catch {
      // Ignore malformed URL hash and fall back to default preset
    }
  }
  loadExample('/examples/risky.json', 'Risky Workspace');
}

applyTheme(Boolean(window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches));
initBuilderScopes();
initReferenceTables();
setupEventListeners();
loadFromHashOrDefault();
