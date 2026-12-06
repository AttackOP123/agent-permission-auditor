import { audit } from '/src/engine.js';
import { analyzeCapabilities } from '/src/capabilities.js';
import { toMarkdown, toSarif } from '/src/format.js';
import { autoImportPolicy } from '/src/importers.js';
import { RULE_METADATA } from '/src/rules.js';
import { KNOWN_SCOPES, SCOPE_CATALOG, isHighImpactScope } from '/src/scopes.js';
import { applySingleFix } from '/src/split.js';
import {
  EVERYDAY_RULE_LABELS,
  computeTrustGrade,
  simulateAttackScenario,
} from '/src/story.js';
import { MAX_INPUT_BYTES, ValidationError, validatePolicy } from '/src/validate.js';
import { clearNode, decodeBase64Url, el, encodeBase64Url, populateTable } from './dom.js';
import {
  renderAttackPaths,
  renderMatrixAndDelegation,
  renderTopologySvg,
} from './render-graph.js';
import {
  renderAgents,
  renderBaselineComparison,
  renderDiffAndChecklist,
  renderRecommendedPolicyView,
  renderStoryboard,
  renderSummary,
} from './render-report.js';
import { buildPolicyFromWizard, mergeAgentFromBuilder } from './builders.js';

const THEME_STORAGE_KEY = 'apa-theme';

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
  jsonEditorDetails: document.getElementById('json-editor-details'),
  simTriggerSelect: document.getElementById('sim-trigger'),
  simOutput: document.getElementById('sim-output'),
  simVerdict: document.getElementById('sim-verdict'),
  simStepsList: document.getElementById('sim-steps-list'),
  simStepBtn: document.getElementById('sim-step-btn'),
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

function applyTheme(dark, persist = false) {
  const mode = dark ? 'dark' : 'light';
  document.documentElement.dataset.theme = mode;
  dom.themeToggleBtn.setAttribute('aria-pressed', String(dark));
  dom.themeToggleBtn.textContent = dark ? 'Light mode' : 'Dark mode';
  if (persist) {
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, mode);
    } catch {
      // Ignore storage failures in restricted browsing contexts
    }
  }
}

function initTheme() {
  let saved = null;
  try {
    saved = window.localStorage.getItem(THEME_STORAGE_KEY);
  } catch {
    saved = null;
  }
  const prefersDark =
    saved === 'dark' ||
    (saved === null && Boolean(window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches));
  applyTheme(prefersDark, false);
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

function handleSingleFix(finding) {
  if (!state.lastValidatedPolicy) return;
  const prevScore = state.lastReport ? state.lastReport.summary.overall_score : 0;
  const updatedPolicy = applySingleFix(state.lastValidatedPolicy, finding);
  dom.policyInput.value = JSON.stringify(updatedPolicy, null, 2);
  runAudit(`Applied fix for ${finding.id} on ${finding.agent} (was ${prevScore}/100).`);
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
    dom.simStepBtn.disabled = false;
    return;
  }

  dom.simOutput.hidden = false;
  clearNode(dom.simStepsList);
  const visibleSteps = state.simulation.steps.slice(0, state.simStepIndex);
  const isFinished = state.simStepIndex >= state.simulation.steps.length;
  dom.simStepBtn.disabled = isFinished;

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
  if (!state.lastValidatedPolicy || !state.lastReport) return;
  if (!state.lastCapMap) {
    state.lastCapMap = analyzeCapabilities(state.lastValidatedPolicy);
  }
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

  if (reducedMotion || state.simulation.steps.length <= 1) {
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

function rerenderAllViews() {
  if (!state.lastReport) return;
  renderSummary(dom.summaryCards, state.lastReport, state.audienceMode);
  renderStoryboard(dom.storyboardSection, dom.storyboardCards, state.lastReport);
  renderBaselineComparison(dom, state.lastReport, state.baselineReport);
  renderAgents(dom.agentsContainer, state.lastReport, state, handleSingleFix);
  renderTopologySvg(dom.graphWrap, state.lastReport, getActiveSimulationHighlights());
  renderAttackPaths(dom.attackPathsContainer, state.lastReport);
  renderMatrixAndDelegation(dom.matrixTable, dom.delegationContainer, state.lastReport);
  renderDiffAndChecklist(dom, state.lastReport);
  renderRecommendedPolicyView(dom, state.lastReport, state.recommendMode);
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
    state.lastCapMap = null;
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

function bindDownload(buttonId, filename, mimeType, statusLabel, buildContent) {
  document.getElementById(buttonId).addEventListener('click', () => {
    if (!state.lastReport) return;
    triggerDownload(buildContent(state.lastReport), filename, mimeType);
    setStatus(statusLabel);
  });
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

function bindHeaderControls() {
  dom.themeToggleBtn.addEventListener('click', () => {
    applyTheme(document.documentElement.dataset.theme !== 'dark', true);
  });

  const setAudience = (mode) => {
    state.audienceMode = mode;
    dom.audienceEverydayBtn.setAttribute('aria-pressed', String(mode === 'everyday'));
    dom.audienceEngineerBtn.setAttribute('aria-pressed', String(mode === 'engineer'));
    rerenderAllViews();
  };
  dom.audienceEverydayBtn.addEventListener('click', () => setAudience('everyday'));
  dom.audienceEngineerBtn.addEventListener('click', () => setAudience('engineer'));
}

function bindInputControls() {
  const loadSelectedPreset = () => {
    const option = dom.presetSelect.options[dom.presetSelect.selectedIndex];
    loadExample(dom.presetSelect.value, option ? option.textContent : 'preset');
  };
  dom.presetSelect.addEventListener('change', loadSelectedPreset);
  document.getElementById('load-preset-btn').addEventListener('click', loadSelectedPreset);
  document.getElementById('audit-btn').addEventListener('click', () => runAudit());
  document.getElementById('import-btn').addEventListener('click', () => dom.fileInput.click());

  dom.fileInput.addEventListener('change', () => {
    readLocalJsonFile(dom.fileInput, (name, text) => {
      dom.policyInput.value = text;
      runAudit(`Imported "${name}".`);
    });
  });

  document.getElementById('format-btn').addEventListener('click', () => {
    try {
      dom.policyInput.value = JSON.stringify(JSON.parse(dom.policyInput.value), null, 2);
      dom.jsonEditorDetails.open = true;
      setStatus('Formatted policy JSON.');
    } catch (err) {
      setStatus(`Cannot format invalid JSON (${err.message}).`, true);
    }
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
    } catch (err) {
      setStatus(`Cannot create share link (${err.message}).`, true);
      return;
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      try {
        await navigator.clipboard.writeText(window.location.href);
        setStatus('Copied shareable policy link to clipboard.');
        return;
      } catch {
        // Fall back to reporting hash update when clipboard write is blocked
      }
    }
    setStatus('Updated URL hash with shareable policy link.');
  });

  dom.taskWizardForm.addEventListener('submit', (event) => {
    event.preventDefault();
    const res = buildPolicyFromWizard();
    if (!res.ok) {
      setStatus(res.error, true);
      return;
    }
    dom.policyInput.value = JSON.stringify(res.policy, null, 2);
    dom.wizardDetails.open = false;
    runAudit('Built custom AI team from Task Wizard.');
  });

  dom.builderForm.addEventListener('submit', (event) => {
    event.preventDefault();
    const res = mergeAgentFromBuilder(dom.policyInput.value, dom.builderScopesGrid);
    if (!res.ok) {
      setStatus(res.error, true);
      return;
    }
    dom.policyInput.value = JSON.stringify(res.policy, null, 2);
    dom.builderDetails.open = false;
    runAudit(`Applied agent "${res.name}".`);
  });
}

function bindSimulationControls() {
  document.getElementById('quick-sim-btn').addEventListener('click', () => {
    activateTab(tabButtons[1]);
    startAttackSimulation(true);
  });
  document.getElementById('sim-run-btn').addEventListener('click', () => startAttackSimulation(true));
  dom.simTriggerSelect.addEventListener('change', () => {
    if (state.simulation) startAttackSimulation(true);
  });
  dom.simStepBtn.addEventListener('click', () => {
    stopSimulationTimer();
    if (!state.simulation) {
      startAttackSimulation(false);
    } else if (state.simStepIndex < state.simulation.steps.length) {
      state.simStepIndex += 1;
      renderSimulationState();
      if (state.simStepIndex >= state.simulation.steps.length) {
        setStatus(dom.simVerdict.textContent);
      }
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
}

function bindResultsAndExports() {
  document.getElementById('set-baseline').addEventListener('click', () => {
    if (!state.lastReport) return;
    state.baselineReport = state.lastReport;
    renderBaselineComparison(dom, state.lastReport, state.baselineReport);
    setStatus('Saved current audit result as baseline for comparison.');
  });

  document.getElementById('import-baseline').addEventListener('click', () => dom.baselineFileInput.click());
  dom.baselineFileInput.addEventListener('change', () => {
    readLocalJsonFile(dom.baselineFileInput, (name, text) => {
      try {
        state.baselineReport = audit(autoImportPolicy(text).policy);
        if (state.lastReport) renderBaselineComparison(dom, state.lastReport, state.baselineReport);
        setStatus(`Loaded "${name}" as baseline.`);
      } catch (err) {
        setStatus(`Invalid baseline policy (${err.message}).`, true);
      }
    });
  });

  dom.clearBaselineBtn.addEventListener('click', () => {
    state.baselineReport = null;
    if (state.lastReport) renderBaselineComparison(dom, state.lastReport, state.baselineReport);
    setStatus('Cleared baseline comparison.');
  });

  bindDownload('download-md', 'agent-permission-audit.md', 'text/markdown;charset=utf-8', 'Exported Markdown report.', toMarkdown);
  bindDownload('download-json', 'agent-permission-audit.json', 'application/json;charset=utf-8', 'Exported JSON audit report.', (r) =>
    JSON.stringify(r, null, 2)
  );
  bindDownload('download-sarif', 'agent-permission-audit.sarif', 'application/sarif+json;charset=utf-8', 'Exported SARIF report.', (r) =>
    JSON.stringify(toSarif(r), null, 2)
  );

  const setRecommendMode = (mode) => {
    state.recommendMode = mode;
    if (state.lastReport) renderRecommendedPolicyView(dom, state.lastReport, state.recommendMode);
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
}

function bindFiltersAndTabs() {
  for (const btn of filterButtons) {
    btn.addEventListener('click', () => {
      state.severityFilter = btn.dataset.sev || 'all';
      for (const b of filterButtons) {
        b.setAttribute('aria-pressed', String(b === btn));
      }
      if (state.lastReport) renderAgents(dom.agentsContainer, state.lastReport, state, handleSingleFix);
    });
  }

  dom.findingSearchInput.addEventListener('input', () => {
    state.searchQuery = dom.findingSearchInput.value.trim().toLowerCase();
    if (state.lastReport) renderAgents(dom.agentsContainer, state.lastReport, state, handleSingleFix);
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

function setupEventListeners() {
  bindHeaderControls();
  bindInputControls();
  bindSimulationControls();
  bindResultsAndExports();
  bindFiltersAndTabs();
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

initTheme();
initBuilderScopes();
initReferenceTables();
setupEventListeners();
loadFromHashOrDefault();
