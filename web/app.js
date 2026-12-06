import { audit } from '/src/engine.js';
import { analyzeCapabilities } from '/src/capabilities.js';
import { compareReports } from '/src/diff.js';
import { toMarkdown, toSarif } from '/src/format.js';
import { autoImportPolicy } from '/src/importers.js';
import { RULE_METADATA } from '/src/rules.js';
import { CAPABILITIES, KNOWN_SCOPES, SCOPE_CATALOG, isHighImpactScope } from '/src/scopes.js';
import { applySingleFix } from '/src/split.js';
import {
  EVERYDAY_RULE_LABELS,
  buildPlainLanguageStory,
  computeTrustGrade,
  simulateAttackScenario,
} from '/src/story.js';
import { MAX_INPUT_BYTES, ValidationError, validatePolicy } from '/src/validate.js';

const SVG_NS = 'http://www.w3.org/2000/svg';

const policyInput = document.getElementById('policy-input');
const presetSelect = document.getElementById('preset-select');
const fileInput = document.getElementById('file-input');
const baselineFileInput = document.getElementById('baseline-file-input');
const statusRegion = document.getElementById('status-region');
const resultsSection = document.getElementById('results-section');
const summaryCards = document.getElementById('summary-cards');
const storyboardSection = document.getElementById('storyboard-section');
const storyboardCards = document.getElementById('storyboard-cards');
const baselinePanel = document.getElementById('baseline-panel');
const baselineDeltaBadge = document.getElementById('baseline-delta-badge');
const baselineSummaryText = document.getElementById('baseline-summary-text');
const baselineChangesList = document.getElementById('baseline-changes-list');
const agentsContainer = document.getElementById('agents-container');
const graphWrap = document.getElementById('graph-wrap');
const attackPathsContainer = document.getElementById('attack-paths-container');
const matrixTable = document.getElementById('matrix-table');
const delegationContainer = document.getElementById('delegation-container');
const diffContainer = document.getElementById('diff-container');
const resolvedList = document.getElementById('resolved-list');
const checklistList = document.getElementById('checklist-list');
const removedScopesBlock = document.getElementById('removed-scopes-block');
const removedScopesList = document.getElementById('removed-scopes-list');
const suggestedPolicyCode = document.getElementById('suggested-policy-code');
const suggestedModeNote = document.getElementById('suggested-mode-note');
const splitNotesList = document.getElementById('split-notes-list');
const rulesRefTable = document.getElementById('rules-ref-table');
const scopesRefTable = document.getElementById('scopes-ref-table');
const taskWizardForm = document.getElementById('task-wizard-form');
const wizardDetails = document.getElementById('wizard-details');
const builderForm = document.getElementById('agent-builder-form');
const builderScopesGrid = document.getElementById('builder-scopes-grid');
const builderDetails = document.getElementById('agent-builder-details');

const audienceEverydayBtn = document.getElementById('audience-everyday');
const audienceEngineerBtn = document.getElementById('audience-engineer');
const importBtn = document.getElementById('import-btn');
const formatBtn = document.getElementById('format-btn');
const shareBtn = document.getElementById('share-btn');
const auditBtn = document.getElementById('audit-btn');
const quickSimBtn = document.getElementById('quick-sim-btn');
const simTriggerSelect = document.getElementById('sim-trigger');
const simRunBtn = document.getElementById('sim-run-btn');
const simStepBtn = document.getElementById('sim-step-btn');
const simResetBtn = document.getElementById('sim-reset-btn');
const simOutput = document.getElementById('sim-output');
const simVerdict = document.getElementById('sim-verdict');
const simStepsList = document.getElementById('sim-steps-list');
const simFixSplitBtn = document.getElementById('sim-fix-split-btn');
const setBaselineBtn = document.getElementById('set-baseline');
const importBaselineBtn = document.getElementById('import-baseline');
const clearBaselineBtn = document.getElementById('clear-baseline');
const downloadMdBtn = document.getElementById('download-md');
const downloadJsonBtn = document.getElementById('download-json');
const downloadSarifBtn = document.getElementById('download-sarif');
const modeHardenedBtn = document.getElementById('mode-hardened');
const modeSplitBtn = document.getElementById('mode-split');
const copySuggestedBtn = document.getElementById('copy-suggested');
const useSuggestedBtn = document.getElementById('use-suggested');
const themeToggleBtn = document.getElementById('theme-toggle');
const findingSearchInput = document.getElementById('finding-search');

const tabButtons = Array.from(document.querySelectorAll('[role="tab"]'));
const tabPanels = Array.from(document.querySelectorAll('[role="tabpanel"]'));
const filterButtons = Array.from(document.querySelectorAll('.btn-filter[data-sev]'));

let lastReport = null;
let lastValidatedPolicy = null;
let lastCapMap = null;
let baselineReport = null;
let activeAudienceMode = 'everyday';
let activeSeverityFilter = 'all';
let activeSearchQuery = '';
let activeRecommendMode = 'hardened';
let activeSimulation = null;
let simStepIndex = 0;
let simTimer = null;

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function svgEl(tag, attrs = {}, text) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    node.setAttribute(k, String(v));
  }
  if (text !== undefined) node.textContent = text;
  return node;
}

function clearNode(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function setStatus(message, isError = false) {
  statusRegion.textContent = message;
  statusRegion.classList.toggle('is-error', isError);
}

function applyTheme(dark) {
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  themeToggleBtn.setAttribute('aria-pressed', String(dark));
  themeToggleBtn.textContent = dark ? 'Light mode' : 'Dark mode';
}

function initTheme() {
  const prefersDark =
    window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
  applyTheme(prefersDark);
}

function makeSeverityTag(severity) {
  return el('span', `sev-tag sev-${severity}`, severity.toUpperCase());
}

function makeGradeBadge(score, rating) {
  const { grade } = computeTrustGrade(score);
  return el('span', `grade-badge sev-${rating}`, grade);
}

function makeRiskMeter(score, rating, extraClass = '') {
  const meter = document.createElement('progress');
  meter.max = 100;
  meter.value = score;
  meter.className = `risk-meter risk-meter-${rating} ${extraClass}`.trim();
  meter.setAttribute('aria-label', `Risk score ${score} out of 100`);
  return meter;
}

function activateTab(targetTab) {
  for (const tab of tabButtons) {
    const selected = tab === targetTab;
    tab.setAttribute('aria-selected', String(selected));
    tab.tabIndex = selected ? 0 : -1;
    const panelId = tab.getAttribute('aria-controls');
    const panel = tabPanels.find((p) => p.id === panelId);
    if (panel) panel.hidden = !selected;
  }
}

function encodeBase64Url(text) {
  const bytes = new TextEncoder().encode(text);
  let binary = '';
  for (const b of bytes) {
    binary += String.fromCharCode(b);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function decodeBase64Url(token) {
  const padded = token.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((token.length + 3) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder().decode(bytes);
}

function initBuilderScopes() {
  clearNode(builderScopesGrid);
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
    builderScopesGrid.appendChild(label);
  }
}

function initReferenceTables() {
  clearNode(rulesRefTable);
  const rHead = document.createElement('thead');
  const rRow = document.createElement('tr');
  for (const col of ['Rule ID', 'Everyday Name', 'Severity', 'Trigger Condition']) {
    const th = el('th', '', col);
    th.scope = 'col';
    rRow.appendChild(th);
  }
  rHead.appendChild(rRow);
  rulesRefTable.appendChild(rHead);

  const rBody = document.createElement('tbody');
  for (const rule of RULE_METADATA) {
    const tr = document.createElement('tr');
    const friendly = EVERYDAY_RULE_LABELS[rule.id]?.friendlyName || rule.title;
    tr.appendChild(el('td', 'finding-code', rule.id));
    tr.appendChild(el('td', '', friendly));
    tr.appendChild(el('td', '', rule.severity));
    tr.appendChild(el('td', '', rule.condition));
    rBody.appendChild(tr);
  }
  rulesRefTable.appendChild(rBody);

  clearNode(scopesRefTable);
  const sHead = document.createElement('thead');
  const sRow = document.createElement('tr');
  for (const col of ['Scope', 'Capabilities', 'Sensitive', 'High-Impact']) {
    const th = el('th', '', col);
    th.scope = 'col';
    sRow.appendChild(th);
  }
  sHead.appendChild(sRow);
  scopesRefTable.appendChild(sHead);

  const sBody = document.createElement('tbody');
  for (const scope of KNOWN_SCOPES) {
    const meta = SCOPE_CATALOG[scope];
    const tr = document.createElement('tr');
    tr.appendChild(el('td', 'finding-code', scope));
    tr.appendChild(el('td', '', meta.capabilities.join(', ')));
    tr.appendChild(el('td', '', meta.sensitive ? 'Yes' : 'No'));
    tr.appendChild(el('td', '', isHighImpactScope(scope) ? 'Yes' : 'No'));
    sBody.appendChild(tr);
  }
  scopesRefTable.appendChild(sBody);
}

function renderSummary(report) {
  clearNode(summaryCards);
  const { summary, owner } = report;
  const currentGrade = computeTrustGrade(summary.overall_score);
  const splitGrade = computeTrustGrade(summary.split_score);

  const items = [
    {
      label: activeAudienceMode === 'everyday' ? 'Safety Grade' : 'Current risk',
      value:
        activeAudienceMode === 'everyday'
          ? `${currentGrade.label} `
          : `${summary.overall_score} / 100 `,
      badge: activeAudienceMode === 'everyday' ? null : summary.rating,
      grade: activeAudienceMode === 'everyday' ? { score: summary.overall_score, rating: summary.rating } : null,
      meter: { score: summary.overall_score, rating: summary.rating },
      sub:
        activeAudienceMode === 'everyday'
          ? `Risk score: ${summary.overall_score}/100 · ${owner}`
          : `Owner: ${owner}`,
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
      value:
        activeAudienceMode === 'everyday'
          ? `${splitGrade.label} `
          : `${summary.split_score} / 100 `,
      badge: activeAudienceMode === 'everyday' ? null : summary.split_rating,
      grade: activeAudienceMode === 'everyday' ? { score: summary.split_score, rating: summary.split_rating } : null,
      meter: { score: summary.split_score, rating: summary.split_rating },
      sub: `Risk score: ${summary.split_score}/100`,
    },
    {
      label: activeAudienceMode === 'everyday' ? 'Helpers & checks' : 'Agents & findings',
      value: `${summary.agents} ${activeAudienceMode === 'everyday' ? 'helpers' : 'agents'}`,
      sub: `${summary.findings} issue${summary.findings === 1 ? '' : 's'} (${summary.counts.critical}C / ${summary.counts.high}H / ${summary.counts.medium}M / ${summary.counts.low}L)`,
    },
  ];

  for (const item of items) {
    const group = el('div', 'summary-item');
    group.appendChild(el('dt', '', item.label));
    const dd = el('dd', '', item.value);
    if (item.grade) {
      dd.appendChild(makeGradeBadge(item.grade.score, item.grade.rating));
    }
    if (item.badge) {
      dd.appendChild(makeSeverityTag(item.badge));
    }
    if (item.meter) {
      dd.appendChild(makeRiskMeter(item.meter.score, item.meter.rating));
    }
    dd.appendChild(el('span', 'summary-sub', item.sub));
    group.appendChild(dd);
    summaryCards.appendChild(group);
  }
}

function renderStoryboard(report) {
  clearNode(storyboardCards);
  const stories = buildPlainLanguageStory(report);
  storyboardSection.hidden = stories.length === 0;

  for (const story of stories) {
    const card = el('article', `story-card sev-${story.severity}`);
    card.appendChild(el('h4', 'story-title', story.title));
    card.appendChild(el('p', 'story-text', story.scenario));
    card.appendChild(el('p', 'story-outcome', story.outcome));
    storyboardCards.appendChild(card);
  }
}

function renderBaselineComparison(report) {
  if (!baselineReport) {
    baselinePanel.hidden = true;
    clearBaselineBtn.hidden = true;
    return;
  }

  clearBaselineBtn.hidden = false;
  baselinePanel.hidden = false;

  const cmp = compareReports(baselineReport, report);
  const sign = cmp.score_delta > 0 ? '+' : '';
  baselineDeltaBadge.textContent = `${sign}${cmp.score_delta} pts`;
  baselineDeltaBadge.className =
    'sev-tag ' + (cmp.score_delta < 0 ? 'sev-minimal' : cmp.score_delta > 0 ? 'sev-critical' : 'sev-low');

  baselineSummaryText.textContent =
    `Score changed from ${cmp.score_before}/100 (${cmp.rating_before.toUpperCase()}) to ` +
    `${cmp.score_after}/100 (${cmp.rating_after.toUpperCase()}). ` +
    `${cmp.resolved.length} resolved, ${cmp.added.length} newly introduced, ${cmp.unchanged.length} unchanged.`;

  clearNode(baselineChangesList);
  for (const f of cmp.resolved) {
    baselineChangesList.appendChild(
      el('li', 'cell-gated', `Resolved: ${f.agent} (${f.id}) — ${f.title}`)
    );
  }
  for (const f of cmp.added) {
    baselineChangesList.appendChild(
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
  if (activeSeverityFilter !== 'all' && finding.severity !== activeSeverityFilter) {
    return false;
  }
  if (!activeSearchQuery) return true;
  const q = activeSearchQuery;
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
  if (!lastValidatedPolicy) return;
  const prevScore = lastReport ? lastReport.summary.overall_score : 0;
  const updatedPolicy = applySingleFix(lastValidatedPolicy, finding);
  policyInput.value = JSON.stringify(updatedPolicy, null, 2);
  runAudit(`Applied fix for ${finding.id} on ${finding.agent} (was ${prevScore}/100).`);
}

function renderAgents(report) {
  clearNode(agentsContainer);
  let visibleCount = 0;

  for (const agent of report.agents) {
    const filteredFindings = agent.findings.filter((f) => matchesFindingFilter(agent.name, f));
    const isFiltered = activeSeverityFilter !== 'all' || activeSearchQuery.length > 0;
    if (
      isFiltered &&
      filteredFindings.length === 0 &&
      !agent.name.toLowerCase().includes(activeSearchQuery)
    ) {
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
      activeAudienceMode === 'everyday'
        ? makeGradeBadge(agent.score, agent.rating)
        : makeSeverityTag(agent.rating)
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
        if (activeAudienceMode === 'everyday' && friendly) {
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
          el(
            'p',
            'finding-text',
            activeAudienceMode === 'everyday' && friendly ? `${friendly.analogy} ${f.detail}` : f.detail
          )
        );
        li.appendChild(el('p', 'finding-meta', `Fix: ${f.fix}`));
        if (f.scopes.length > 0) {
          li.appendChild(el('p', 'finding-meta', `Permissions: ${f.scopes.join(', ')}`));
        }
        list.appendChild(li);
      }
      row.appendChild(list);
    }

    agentsContainer.appendChild(row);
  }

  if (visibleCount === 0) {
    agentsContainer.appendChild(el('p', 'panel-note', 'No helpers or issues match the current filter.'));
  }
}

function getActiveSimulationHighlights() {
  if (!activeSimulation || simStepIndex <= 0) {
    return { hitNodes: new Set(), blockedNodes: new Set(), activeEdges: new Set() };
  }
  const visibleSteps = activeSimulation.steps.slice(0, simStepIndex);
  const hitNodes = new Set();
  const blockedNodes = new Set();
  const activeEdges = new Set();

  for (const step of visibleSteps) {
    if (step.status === 'blocked') {
      if (step.actor !== 'Boundary Check') blockedNodes.add(step.actor);
    } else {
      hitNodes.add(step.actor);
    }
  }

  for (let i = 0; i < Math.min(simStepIndex - 1, activeSimulation.compromisedEdges.length); i += 1) {
    activeEdges.add(activeSimulation.compromisedEdges[i]);
  }

  return { hitNodes, blockedNodes, activeEdges };
}

function renderTopologySvg(report) {
  clearNode(graphWrap);
  const agents = report.agents;
  if (agents.length === 0) {
    graphWrap.appendChild(el('p', 'panel-note', 'No agents in policy.'));
    return;
  }

  const attackEdgeKeys = new Set();
  for (const ap of report.attack_paths || []) {
    for (let i = 0; i < ap.nodes.length - 1; i += 1) {
      attackEdgeKeys.add(`${ap.nodes[i]}->${ap.nodes[i + 1]}`);
    }
  }

  const simHighlights = getActiveSimulationHighlights();

  const cols = Math.min(3, agents.length);
  const nodeW = 190;
  const nodeH = 56;
  const gapX = 56;
  const gapY = 54;
  const padX = 24;
  const padY = 24;
  const rows = Math.ceil(agents.length / cols);
  const width = Math.max(540, padX * 2 + cols * nodeW + (cols - 1) * gapX);
  const height = padY * 2 + rows * nodeH + Math.max(0, rows - 1) * gapY;

  const svg = svgEl('svg', {
    class: 'topology-svg',
    viewBox: `0 0 ${width} ${height}`,
    role: 'img',
    'aria-label': `Delegation topology graph with ${agents.length} agents and ${(report.delegation_graph || []).length} delegation links`,
  });

  const defs = svgEl('defs');
  const markerStd = svgEl('marker', {
    id: 'arrow-std',
    viewBox: '0 0 10 10',
    refX: '9',
    refY: '5',
    markerWidth: '6',
    markerHeight: '6',
    orient: 'auto-start-reverse',
  });
  markerStd.appendChild(svgEl('path', { d: 'M 0 1 L 10 5 L 0 9 z', class: 'svg-arrow' }));
  defs.appendChild(markerStd);

  const markerAttack = svgEl('marker', {
    id: 'arrow-attack',
    viewBox: '0 0 10 10',
    refX: '9',
    refY: '5',
    markerWidth: '6',
    markerHeight: '6',
    orient: 'auto-start-reverse',
  });
  markerAttack.appendChild(svgEl('path', { d: 'M 0 1 L 10 5 L 0 9 z', class: 'svg-arrow-attack' }));
  defs.appendChild(markerAttack);
  svg.appendChild(defs);

  const positions = new Map();
  agents.forEach((agent, index) => {
    const col = index % cols;
    const row = Math.floor(index / cols);
    const x = padX + col * (nodeW + gapX);
    const y = padY + row * (nodeH + gapY);
    positions.set(agent.name, { x, y, cx: x + nodeW / 2, cy: y + nodeH / 2 });
  });

  for (const edge of report.delegation_graph || []) {
    const fromPos = positions.get(edge.from);
    const toPos = positions.get(edge.to);
    if (!fromPos || !toPos) continue;

    const dx = toPos.cx - fromPos.cx;
    const dy = toPos.cy - fromPos.cy;
    const dist = Math.hypot(dx, dy) || 1;
    const ux = dx / dist;
    const uy = dy / dist;

    const mx = (fromPos.cx + toPos.cx) / 2 - uy * 18;
    const my = (fromPos.cy + toPos.cy) / 2 + ux * 18;
    const x1 = fromPos.cx + ux * (nodeW * 0.42);
    const y1 = fromPos.cy + uy * (nodeH * 0.48);
    const x2 = toPos.cx - ux * (nodeW * 0.45);
    const y2 = toPos.cy - uy * (nodeH * 0.52);

    const edgeKey = `${edge.from}->${edge.to}`;
    const isSim = simHighlights.activeEdges.has(edgeKey);
    const isAttack = attackEdgeKeys.has(edgeKey);
    const edgeClass = [
      'svg-edge',
      isAttack ? 'svg-edge-attack' : '',
      edge.cycle ? 'svg-edge-cycle' : '',
      isSim ? 'svg-edge-sim' : '',
    ]
      .filter(Boolean)
      .join(' ');

    svg.appendChild(
      svgEl('path', {
        d: `M ${x1.toFixed(1)} ${y1.toFixed(1)} Q ${mx.toFixed(1)} ${my.toFixed(1)} ${x2.toFixed(1)} ${y2.toFixed(1)}`,
        class: edgeClass,
        'marker-end': isAttack || isSim ? 'url(#arrow-attack)' : 'url(#arrow-std)',
      })
    );
  }

  for (const agent of agents) {
    const pos = positions.get(agent.name);
    const g = svgEl('g');
    let nodeClass = `svg-node-box svg-node-${agent.rating}`;
    if (simHighlights.blockedNodes.has(agent.name)) {
      nodeClass = 'svg-node-box svg-node-sim-blocked';
    } else if (simHighlights.hitNodes.has(agent.name)) {
      nodeClass = 'svg-node-box svg-node-sim-hit';
    }

    g.appendChild(
      svgEl('rect', {
        x: pos.x,
        y: pos.y,
        width: nodeW,
        height: nodeH,
        rx: 4,
        class: nodeClass,
      })
    );
    const shortName = agent.name.length > 22 ? `${agent.name.slice(0, 20)}..` : agent.name;
    g.appendChild(svgEl('text', { x: pos.x + 12, y: pos.y + 23, class: 'svg-node-title' }, shortName));
    g.appendChild(
      svgEl(
        'text',
        { x: pos.x + 12, y: pos.y + 41, class: 'svg-node-sub' },
        `${agent.score}/100 ${agent.rating.toUpperCase()} (${agent.findings.length}f)`
      )
    );
    svg.appendChild(g);
  }

  graphWrap.appendChild(svg);
}

function renderSimulationState() {
  if (!activeSimulation) {
    simOutput.hidden = true;
    clearNode(simStepsList);
    simFixSplitBtn.hidden = true;
    return;
  }

  simOutput.hidden = false;
  clearNode(simStepsList);
  const visibleSteps = activeSimulation.steps.slice(0, simStepIndex);
  const isFinished = simStepIndex >= activeSimulation.steps.length;

  if (!isFinished) {
    simVerdict.textContent = `Replaying ${activeSimulation.triggerLabel} (step ${simStepIndex}/${activeSimulation.steps.length})...`;
    simVerdict.className = '';
    simFixSplitBtn.hidden = true;
  } else if (activeSimulation.blocked) {
    simVerdict.textContent = `BLOCKED: ${activeSimulation.triggerLabel} could not trigger unconfirmed actions.`;
    simVerdict.className = 'sim-step-blocked';
    simFixSplitBtn.hidden = true;
  } else {
    simVerdict.textContent = `COMPROMISED: ${activeSimulation.triggerLabel} reached an unconfirmed action!`;
    simVerdict.className = 'sim-step-impact';
    simFixSplitBtn.hidden = false;
  }

  for (const step of visibleSteps) {
    const li = el(
      'li',
      step.status === 'blocked' ? 'sim-step-blocked' : step.status === 'impact' ? 'sim-step-impact' : ''
    );
    li.textContent = `${step.headline} — ${step.explanation}`;
    simStepsList.appendChild(li);
  }

  if (lastReport) {
    renderTopologySvg(lastReport);
  }
}

function stopSimulationTimer() {
  if (simTimer !== null) {
    clearTimeout(simTimer);
    simTimer = null;
  }
}

function startAttackSimulation(autoAdvance = true) {
  if (!lastValidatedPolicy || !lastReport || !lastCapMap) return;
  stopSimulationTimer();
  activeSimulation = simulateAttackScenario(
    lastValidatedPolicy,
    lastReport,
    simTriggerSelect.value,
    lastCapMap
  );

  const reducedMotion =
    window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  if (!autoAdvance) {
    simStepIndex = 1;
    renderSimulationState();
    return;
  }

  if (reducedMotion) {
    simStepIndex = activeSimulation.steps.length;
    renderSimulationState();
    setStatus(simVerdict.textContent);
    return;
  }

  simStepIndex = 1;
  renderSimulationState();

  const advance = () => {
    if (!activeSimulation || simStepIndex >= activeSimulation.steps.length) {
      simTimer = null;
      if (activeSimulation) setStatus(simVerdict.textContent);
      return;
    }
    simStepIndex += 1;
    renderSimulationState();
    simTimer = setTimeout(advance, 700);
  };
  simTimer = setTimeout(advance, 700);
}

function renderAttackPaths(report) {
  clearNode(attackPathsContainer);
  const paths = report.attack_paths || [];
  if (paths.length === 0) {
    attackPathsContainer.appendChild(
      el('p', 'panel-note', 'No multi-step injection, trifecta, or delegation exploit paths detected.')
    );
    return;
  }

  const list = el('div', 'attack-list');
  for (const ap of paths) {
    const card = el('article', 'attack-card');
    const head = el('div', 'finding-title-line');
    head.appendChild(makeSeverityTag(ap.severity));
    head.appendChild(el('span', 'finding-code', ap.rule_id));
    head.appendChild(el('strong', '', ap.summary));
    card.appendChild(head);

    const ol = el('ol', 'attack-steps');
    for (const step of ap.steps) {
      ol.appendChild(el('li', '', `${step.actor}: ${step.action} (${step.detail})`));
    }
    card.appendChild(ol);
    list.appendChild(card);
  }
  attackPathsContainer.appendChild(list);
}

function renderMatrixAndDelegation(report) {
  clearNode(matrixTable);

  const thead = document.createElement('thead');
  const headRow = document.createElement('tr');
  const agentTh = el('th', '', 'Agent');
  agentTh.scope = 'col';
  headRow.appendChild(agentTh);
  for (const cap of CAPABILITIES) {
    const th = el('th', '', cap);
    th.scope = 'col';
    headRow.appendChild(th);
  }
  thead.appendChild(headRow);
  matrixTable.appendChild(thead);

  const tbody = document.createElement('tbody');
  for (const agent of report.agents) {
    const tr = document.createElement('tr');
    const rowTh = el('th', '', agent.name);
    rowTh.scope = 'row';
    tr.appendChild(rowTh);

    const capMap = new Map(agent.effective_capabilities.map((c) => [c.capability, c]));
    for (const cap of CAPABILITIES) {
      const entry = capMap.get(cap);
      if (!entry) {
        tr.appendChild(el('td', 'cell-empty', '—'));
      } else {
        const origin = entry.own ? 'Direct' : `Via ${entry.firstHops[0]}`;
        const gate = entry.ungated ? 'ungated' : 'gated';
        tr.appendChild(
          el('td', entry.ungated ? 'cell-ungated' : 'cell-gated', `${origin} (${gate})`)
        );
      }
    }
    tbody.appendChild(tr);
  }
  matrixTable.appendChild(tbody);

  clearNode(delegationContainer);
  const edges = report.delegation_graph || [];
  if (edges.length === 0) {
    delegationContainer.appendChild(el('p', 'panel-note', 'No delegation edges configured in this policy.'));
    return;
  }

  const wrap = el('div', 'table-wrap');
  const table = el('table', 'data-table');
  const dHead = document.createElement('thead');
  const dRow = document.createElement('tr');
  for (const label of ['From', 'To', 'Inherited Capabilities', 'Cycle']) {
    const th = el('th', '', label);
    th.scope = 'col';
    dRow.appendChild(th);
  }
  dHead.appendChild(dRow);
  table.appendChild(dHead);

  const dBody = document.createElement('tbody');
  for (const edge of edges) {
    const tr = document.createElement('tr');
    tr.appendChild(el('td', '', edge.from));
    tr.appendChild(el('td', '', edge.to));
    tr.appendChild(
      el(
        'td',
        '',
        edge.inherited_capabilities.length > 0 ? edge.inherited_capabilities.join(', ') : 'none'
      )
    );
    tr.appendChild(el('td', edge.cycle ? 'cell-ungated' : '', edge.cycle ? 'Yes (cycle)' : 'No'));
    dBody.appendChild(tr);
  }
  table.appendChild(dBody);
  wrap.appendChild(table);
  delegationContainer.appendChild(wrap);
}

function formatDiffValue(val) {
  if (val === null) return 'null';
  if (Array.isArray(val)) return val.length === 0 ? '[]' : val.join(', ');
  return String(val);
}

function renderRecommendedPolicyView(report) {
  const { suggested_policy, split_policy, split_notes } = report.recommendations;
  const isSplit = activeRecommendMode === 'split';
  modeHardenedBtn.setAttribute('aria-pressed', String(!isSplit));
  modeSplitBtn.setAttribute('aria-pressed', String(isSplit));

  clearNode(splitNotesList);
  if (isSplit) {
    suggestedModeNote.textContent =
      `Splits mixed untrusted-input/action roles and removes delegation chains ` +
      `(projected score: ${report.summary.split_score}/100 ${report.summary.split_rating.toUpperCase()}).`;
    if (split_notes && split_notes.length > 0) {
      splitNotesList.hidden = false;
      for (const note of split_notes) {
        splitNotesList.appendChild(el('li', '', note));
      }
    } else {
      splitNotesList.hidden = true;
    }
    suggestedPolicyCode.textContent = JSON.stringify(split_policy, null, 2);
  } else {
    suggestedModeNote.textContent =
      `Preserves agent topology while adding approval gates, spend caps, expiry, logging, and retention caps ` +
      `(projected score: ${report.summary.projected_score}/100 ${report.summary.projected_rating.toUpperCase()}).`;
    splitNotesList.hidden = true;
    suggestedPolicyCode.textContent = JSON.stringify(suggested_policy, null, 2);
  }
}

function renderDiffAndChecklist(report) {
  const { checklist, removed_scopes, policy_diff, resolved_findings } = report.recommendations;

  clearNode(diffContainer);
  if (!policy_diff || policy_diff.length === 0) {
    diffContainer.appendChild(el('p', 'panel-note', 'No configuration changes needed in suggested policy.'));
  } else {
    const wrap = el('div', 'table-wrap');
    const table = el('table', 'data-table');
    const thead = document.createElement('thead');
    const hr = document.createElement('tr');
    for (const label of ['Agent', 'Setting', 'Current', 'Suggested']) {
      const th = el('th', '', label);
      th.scope = 'col';
      hr.appendChild(th);
    }
    thead.appendChild(hr);
    table.appendChild(thead);

    const tbody = document.createElement('tbody');
    for (const item of policy_diff) {
      for (const ch of item.changes) {
        const tr = document.createElement('tr');
        tr.appendChild(el('td', '', item.agent));
        tr.appendChild(el('td', 'finding-code', ch.field));
        tr.appendChild(el('td', '', formatDiffValue(ch.before)));
        tr.appendChild(el('td', 'cell-gated', formatDiffValue(ch.after)));
        tbody.appendChild(tr);
      }
    }
    table.appendChild(tbody);
    wrap.appendChild(table);
    diffContainer.appendChild(wrap);
  }

  clearNode(resolvedList);
  if (!resolved_findings || resolved_findings.length === 0) {
    resolvedList.appendChild(el('li', '', 'No additional findings resolved automatically.'));
  } else {
    for (const f of resolved_findings) {
      const li = el('li', '');
      li.appendChild(makeSeverityTag(f.severity));
      li.appendChild(document.createTextNode(` ${f.agent}: ${f.id} — ${f.title}`));
      resolvedList.appendChild(li);
    }
  }

  clearNode(checklistList);
  if (checklist.length === 0) {
    checklistList.appendChild(el('li', 'checklist-item', 'No actions required.'));
  } else {
    for (const item of checklist) {
      const li = el('li', 'checklist-item');
      li.appendChild(makeSeverityTag(item.severity));
      li.appendChild(document.createTextNode(` (${item.agents.join(', ')}) — ${item.action}`));
      checklistList.appendChild(li);
    }
  }

  clearNode(removedScopesList);
  if (removed_scopes.length > 0) {
    removedScopesBlock.hidden = false;
    for (const rem of removed_scopes) {
      removedScopesList.appendChild(el('li', '', `${rem.agent}: ${rem.scope} (${rem.reason})`));
    }
  } else {
    removedScopesBlock.hidden = true;
  }
}

function rerenderAllViews() {
  if (!lastReport) return;
  renderSummary(lastReport);
  renderStoryboard(lastReport);
  renderBaselineComparison(lastReport);
  renderAgents(lastReport);
  renderTopologySvg(lastReport);
  renderAttackPaths(lastReport);
  renderMatrixAndDelegation(lastReport);
  renderDiffAndChecklist(lastReport);
  renderRecommendedPolicyView(lastReport);
  renderSimulationState();
}

function runAudit(statusPrefix = '') {
  stopSimulationTimer();
  activeSimulation = null;
  simStepIndex = 0;

  const raw = policyInput.value.trim();
  if (!raw) {
    resultsSection.hidden = true;
    lastReport = null;
    lastValidatedPolicy = null;
    lastCapMap = null;
    setStatus('Enter a policy JSON configuration or use the Quick Task Wizard.', true);
    return;
  }

  try {
    const imported = autoImportPolicy(raw);
    const normalized = validatePolicy(imported.policy);
    if (imported.format !== 'native') {
      policyInput.value = JSON.stringify(normalized, null, 2);
    }

    const report = audit(normalized);
    lastReport = report;
    lastValidatedPolicy = normalized;
    lastCapMap = analyzeCapabilities(normalized);
    rerenderAllViews();
    resultsSection.hidden = false;

    const grade = computeTrustGrade(report.summary.overall_score).grade;
    const importNote = imported.notes.length > 0 ? `${imported.notes.join(' ')} ` : '';
    setStatus(
      `${statusPrefix ? `${statusPrefix} ` : ''}${importNote}` +
        `Audit complete: Grade ${grade} (${report.summary.overall_score}/100 ${report.summary.rating.toUpperCase()}), ` +
        `hardened ${report.summary.projected_score}/100, role-split ${report.summary.split_score}/100.`
    );
  } catch (err) {
    resultsSection.hidden = true;
    lastReport = null;
    lastValidatedPolicy = null;
    lastCapMap = null;
    if (err instanceof ValidationError) {
      setStatus(err.message, true);
    } else {
      setStatus(`Audit error: ${err.message}`, true);
    }
  }
}

async function loadExample(path, label) {
  try {
    const res = await fetch(path);
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    const text = await res.text();
    policyInput.value = text;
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

themeToggleBtn.addEventListener('click', () => {
  const isDark = document.documentElement.dataset.theme === 'dark';
  applyTheme(!isDark);
});

audienceEverydayBtn.addEventListener('click', () => {
  activeAudienceMode = 'everyday';
  audienceEverydayBtn.setAttribute('aria-pressed', 'true');
  audienceEngineerBtn.setAttribute('aria-pressed', 'false');
  rerenderAllViews();
});

audienceEngineerBtn.addEventListener('click', () => {
  activeAudienceMode = 'engineer';
  audienceEverydayBtn.setAttribute('aria-pressed', 'false');
  audienceEngineerBtn.setAttribute('aria-pressed', 'true');
  rerenderAllViews();
});

presetSelect.addEventListener('change', () => {
  const option = presetSelect.options[presetSelect.selectedIndex];
  loadExample(presetSelect.value, option ? option.textContent : 'preset');
});

auditBtn.addEventListener('click', () => runAudit());

quickSimBtn.addEventListener('click', () => {
  activateTab(tabButtons[1]);
  startAttackSimulation(true);
});

simRunBtn.addEventListener('click', () => startAttackSimulation(true));

simStepBtn.addEventListener('click', () => {
  stopSimulationTimer();
  if (!activeSimulation) {
    startAttackSimulation(false);
    return;
  }
  if (simStepIndex < activeSimulation.steps.length) {
    simStepIndex += 1;
    renderSimulationState();
  }
});

simResetBtn.addEventListener('click', () => {
  stopSimulationTimer();
  activeSimulation = null;
  simStepIndex = 0;
  renderSimulationState();
  if (lastReport) renderTopologySvg(lastReport);
});

simFixSplitBtn.addEventListener('click', () => {
  if (!lastReport) return;
  policyInput.value = JSON.stringify(lastReport.recommendations.split_policy, null, 2);
  runAudit('Applied Least-Privilege Role Split.');
  activateTab(tabButtons[1]);
  startAttackSimulation(true);
});

taskWizardForm.addEventListener('submit', (event) => {
  event.preventDefault();
  const checked = {
    emailRead: document.getElementById('wiz-task-email-read').checked,
    emailSend: document.getElementById('wiz-task-email-send').checked,
    webBrowse: document.getElementById('wiz-task-web-browse').checked,
    files: document.getElementById('wiz-task-files').checked,
    money: document.getElementById('wiz-task-money').checked,
    health: document.getElementById('wiz-task-health').checked,
    home: document.getElementById('wiz-task-home').checked,
    code: document.getElementById('wiz-task-code').checked,
  };

  const allScopes = [];
  if (checked.emailRead) allScopes.push('email.read');
  if (checked.emailSend) allScopes.push('email.send');
  if (checked.webBrowse) allScopes.push('web.browse');
  if (checked.files) allScopes.push('files.read', 'files.write', 'files.delete');
  if (checked.money) allScopes.push('banking.read', 'payments.send');
  if (checked.health) allScopes.push('health.read');
  if (checked.home) allScopes.push('smarthome.control');
  if (checked.code) allScopes.push('code.execute', 'shell.execute');

  if (allScopes.length === 0) {
    setStatus('Pick at least one task in the Quick Task Wizard.', true);
    return;
  }

  const teamStyle = document.getElementById('wiz-team-style').value;
  const guardApproval = document.getElementById('wiz-guard-approval').checked;
  const guardSpend = document.getElementById('wiz-guard-spend').checked;
  const guardExpiry = document.getElementById('wiz-guard-expiry').checked;
  const guardAudit = document.getElementById('wiz-guard-audit').checked;

  const makeAgent = (name, scopes, delegatesTo = []) => {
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

  let agents;
  if (teamStyle === 'all-in-one') {
    agents = [makeAgent('all-in-one-assistant', allScopes)];
  } else {
    const readerScopes = allScopes.filter((s) => !isHighImpactScope(s));
    const actionScopes = allScopes.filter(isHighImpactScope);
    if (readerScopes.length > 0 && actionScopes.length > 0) {
      agents = [
        makeAgent('reader-helper', readerScopes, teamStyle === 'connected' ? ['action-helper'] : []),
        makeAgent('action-helper', actionScopes),
      ];
    } else {
      agents = [makeAgent('my-ai-helper', allScopes)];
    }
  }

  policyInput.value = JSON.stringify({ owner: 'My AI Team', agents }, null, 2);
  wizardDetails.open = false;
  runAudit('Built custom AI team from Task Wizard.');
});

importBtn.addEventListener('click', () => fileInput.click());
fileInput.addEventListener('change', async () => {
  const file = fileInput.files && fileInput.files[0];
  fileInput.value = '';
  if (!file) return;
  if (file.size > MAX_INPUT_BYTES) {
    setStatus(`Selected file exceeds the ${MAX_INPUT_BYTES} byte limit.`, true);
    return;
  }
  try {
    policyInput.value = await file.text();
    runAudit(`Imported "${file.name}".`);
  } catch (err) {
    setStatus(`Could not read "${file.name}" (${err.message}).`, true);
  }
});

shareBtn.addEventListener('click', async () => {
  const raw = policyInput.value.trim();
  if (!raw) {
    setStatus('Enter a policy before generating a share link.', true);
    return;
  }
  try {
    validatePolicy(autoImportPolicy(raw).policy);
    const encoded = encodeBase64Url(raw);
    window.location.hash = `policy=${encoded}`;
    const shareUrl = window.location.href;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(shareUrl);
      setStatus('Copied shareable policy link to clipboard.');
    } else {
      setStatus('Updated URL hash with shareable policy link.');
    }
  } catch (err) {
    setStatus(`Cannot create share link (${err.message}).`, true);
  }
});

setBaselineBtn.addEventListener('click', () => {
  if (!lastReport) return;
  baselineReport = lastReport;
  renderBaselineComparison(lastReport);
  setStatus('Saved current audit result as baseline for comparison.');
});

importBaselineBtn.addEventListener('click', () => baselineFileInput.click());
baselineFileInput.addEventListener('change', async () => {
  const file = baselineFileInput.files && baselineFileInput.files[0];
  baselineFileInput.value = '';
  if (!file) return;
  if (file.size > MAX_INPUT_BYTES) {
    setStatus(`Baseline file exceeds the ${MAX_INPUT_BYTES} byte limit.`, true);
    return;
  }
  try {
    const baseText = await file.text();
    baselineReport = audit(autoImportPolicy(baseText).policy);
    if (lastReport) {
      renderBaselineComparison(lastReport);
    }
    setStatus(`Loaded "${file.name}" as baseline.`);
  } catch (err) {
    setStatus(`Invalid baseline policy (${err.message}).`, true);
  }
});

clearBaselineBtn.addEventListener('click', () => {
  baselineReport = null;
  if (lastReport) renderBaselineComparison(lastReport);
  setStatus('Cleared baseline comparison.');
});

formatBtn.addEventListener('click', () => {
  try {
    const parsed = JSON.parse(policyInput.value);
    policyInput.value = JSON.stringify(parsed, null, 2);
    setStatus('Formatted policy JSON.');
  } catch (err) {
    setStatus(`Cannot format invalid JSON (${err.message}).`, true);
  }
});

builderForm.addEventListener('submit', (event) => {
  event.preventDefault();
  const name = document.getElementById('builder-name').value.trim();
  if (!name) {
    setStatus('Agent name is required.', true);
    return;
  }

  let policyObj = { owner: 'Workspace', agents: [] };
  const rawCurrent = policyInput.value.trim();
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
    builderScopesGrid.querySelectorAll('input[type="checkbox"]:checked')
  ).map((cb) => cb.value);

  const approvalMode = document.getElementById('builder-approval').value;
  let requiresApproval = false;
  if (approvalMode === 'all') {
    requiresApproval = true;
  } else if (approvalMode === 'high-impact') {
    const hi = selectedScopes.filter(isHighImpactScope);
    requiresApproval = hi.length > 0 ? hi : false;
  }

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
    delegates_to: delegatesRaw
      ? delegatesRaw.split(',').map((s) => s.trim()).filter(Boolean)
      : [],
  };

  const existingIndex = policyObj.agents.findIndex(
    (a) => a && typeof a.name === 'string' && a.name.toLowerCase() === name.toLowerCase()
  );
  if (existingIndex >= 0) {
    policyObj.agents[existingIndex] = agentEntry;
  } else {
    policyObj.agents.push(agentEntry);
  }

  policyInput.value = JSON.stringify(policyObj, null, 2);
  builderDetails.open = false;
  runAudit(`Applied agent "${name}".`);
});

downloadMdBtn.addEventListener('click', () => {
  if (!lastReport) return;
  triggerDownload(toMarkdown(lastReport), 'agent-permission-audit.md', 'text/markdown;charset=utf-8');
  setStatus('Exported Markdown report.');
});

downloadJsonBtn.addEventListener('click', () => {
  if (!lastReport) return;
  triggerDownload(
    JSON.stringify(lastReport, null, 2),
    'agent-permission-audit.json',
    'application/json;charset=utf-8'
  );
  setStatus('Exported JSON audit report.');
});

downloadSarifBtn.addEventListener('click', () => {
  if (!lastReport) return;
  triggerDownload(
    JSON.stringify(toSarif(lastReport), null, 2),
    'agent-permission-audit.sarif',
    'application/sarif+json;charset=utf-8'
  );
  setStatus('Exported SARIF report.');
});

modeHardenedBtn.addEventListener('click', () => {
  activeRecommendMode = 'hardened';
  if (lastReport) renderRecommendedPolicyView(lastReport);
});

modeSplitBtn.addEventListener('click', () => {
  activeRecommendMode = 'split';
  if (lastReport) renderRecommendedPolicyView(lastReport);
});

copySuggestedBtn.addEventListener('click', async () => {
  if (!lastReport) return;
  const target =
    activeRecommendMode === 'split'
      ? lastReport.recommendations.split_policy
      : lastReport.recommendations.suggested_policy;
  const text = JSON.stringify(target, null, 2);
  try {
    await navigator.clipboard.writeText(text);
    setStatus('Copied recommended policy JSON to clipboard.');
  } catch {
    setStatus('Clipboard unavailable; copy directly from the policy panel.', true);
  }
});

useSuggestedBtn.addEventListener('click', () => {
  if (!lastReport) return;
  const target =
    activeRecommendMode === 'split'
      ? lastReport.recommendations.split_policy
      : lastReport.recommendations.suggested_policy;
  policyInput.value = JSON.stringify(target, null, 2);
  activateTab(tabButtons[0]);
  runAudit(`Applied ${activeRecommendMode === 'split' ? 'least-privilege split' : 'hardened'} policy.`);
});

for (const btn of filterButtons) {
  btn.addEventListener('click', () => {
    activeSeverityFilter = btn.dataset.sev || 'all';
    for (const b of filterButtons) {
      b.setAttribute('aria-pressed', String(b === btn));
    }
    if (lastReport) renderAgents(lastReport);
  });
}

findingSearchInput.addEventListener('input', () => {
  activeSearchQuery = findingSearchInput.value.trim().toLowerCase();
  if (lastReport) renderAgents(lastReport);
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

function loadFromHashOrDefault() {
  if (window.location.hash && window.location.hash.startsWith('#policy=')) {
    try {
      const token = window.location.hash.slice('#policy='.length);
      const decoded = decodeBase64Url(token);
      if (new TextEncoder().encode(decoded).length <= MAX_INPUT_BYTES) {
        policyInput.value = decoded;
        runAudit('Loaded policy from shared link.');
        return;
      }
    } catch {
      // Fall through to default example if hash is malformed
    }
  }
  loadExample('/examples/risky.json', 'Risky Workspace');
}

initTheme();
initBuilderScopes();
initReferenceTables();
loadFromHashOrDefault();
