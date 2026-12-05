import { audit } from '/src/engine.js';
import { toMarkdown, toSarif } from '/src/format.js';
import { CAPABILITIES } from '/src/scopes.js';
import { MAX_INPUT_BYTES, ValidationError } from '/src/validate.js';

const policyInput = document.getElementById('policy-input');
const fileInput = document.getElementById('file-input');
const statusRegion = document.getElementById('status-region');
const resultsSection = document.getElementById('results-section');
const summaryCards = document.getElementById('summary-cards');
const agentsContainer = document.getElementById('agents-container');
const matrixTable = document.getElementById('matrix-table');
const delegationContainer = document.getElementById('delegation-container');
const diffContainer = document.getElementById('diff-container');
const resolvedList = document.getElementById('resolved-list');
const checklistList = document.getElementById('checklist-list');
const removedScopesBlock = document.getElementById('removed-scopes-block');
const removedScopesList = document.getElementById('removed-scopes-list');
const suggestedPolicyCode = document.getElementById('suggested-policy-code');

const loadRiskyBtn = document.getElementById('load-risky');
const loadSaferBtn = document.getElementById('load-safer');
const importBtn = document.getElementById('import-btn');
const formatBtn = document.getElementById('format-btn');
const auditBtn = document.getElementById('audit-btn');
const downloadMdBtn = document.getElementById('download-md');
const downloadJsonBtn = document.getElementById('download-json');
const downloadSarifBtn = document.getElementById('download-sarif');
const copySuggestedBtn = document.getElementById('copy-suggested');
const useSuggestedBtn = document.getElementById('use-suggested');
const themeToggleBtn = document.getElementById('theme-toggle');
const findingSearchInput = document.getElementById('finding-search');

const tabButtons = Array.from(document.querySelectorAll('[role="tab"]'));
const tabPanels = Array.from(document.querySelectorAll('[role="tabpanel"]'));
const filterButtons = Array.from(document.querySelectorAll('.btn-filter'));

let lastReport = null;
let activeSeverityFilter = 'all';
let activeSearchQuery = '';

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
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

function renderSummary(report) {
  clearNode(summaryCards);
  const { summary, owner } = report;

  const items = [
    {
      label: 'Current risk',
      value: `${summary.overall_score} / 100 `,
      badge: summary.rating,
      sub: `Owner: ${owner}`,
    },
    {
      label: 'After suggested fixes',
      value: `${summary.projected_score} / 100 `,
      badge: summary.projected_rating,
      sub: `${summary.overall_score - summary.projected_score} pt reduction`,
    },
    {
      label: 'Agents',
      value: String(summary.agents),
      sub: `${summary.findings} finding${summary.findings === 1 ? '' : 's'} total`,
    },
    {
      label: 'Severity counts',
      value: `${summary.counts.critical} critical, ${summary.counts.high} high`,
      sub: `${summary.counts.medium} medium, ${summary.counts.low} low`,
    },
  ];

  for (const item of items) {
    const group = el('div', 'summary-item');
    group.appendChild(el('dt', '', item.label));
    const dd = el('dd', '', item.value);
    if (item.badge) {
      dd.appendChild(makeSeverityTag(item.badge));
    }
    dd.appendChild(el('span', 'summary-sub', item.sub));
    group.appendChild(dd);
    summaryCards.appendChild(group);
  }
}

function matchesFindingFilter(agentName, finding) {
  if (activeSeverityFilter !== 'all' && finding.severity !== activeSeverityFilter) {
    return false;
  }
  if (!activeSearchQuery) return true;
  const q = activeSearchQuery;
  return (
    agentName.toLowerCase().includes(q) ||
    finding.id.toLowerCase().includes(q) ||
    finding.title.toLowerCase().includes(q) ||
    finding.scopes.some((s) => s.toLowerCase().includes(q))
  );
}

function renderAgents(report) {
  clearNode(agentsContainer);
  let visibleCount = 0;

  for (const agent of report.agents) {
    const filteredFindings = agent.findings.filter((f) => matchesFindingFilter(agent.name, f));
    const isFiltered = activeSeverityFilter !== 'all' || activeSearchQuery.length > 0;
    if (isFiltered && filteredFindings.length === 0 && !agent.name.toLowerCase().includes(activeSearchQuery)) {
      continue;
    }

    visibleCount += 1;
    const row = el('article', 'agent-row');

    const head = el('div', 'agent-head');
    head.appendChild(el('h3', 'agent-name', `${agent.name} — ${agent.score}/100`));
    head.appendChild(makeSeverityTag(agent.rating));
    row.appendChild(head);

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
        el('p', 'finding-text', isFiltered ? 'No findings match the current filter.' : 'No findings.')
      );
    } else {
      const list = el('ul', 'findings-table');
      for (const f of filteredFindings) {
        const li = el('li', `finding-row sev-${f.severity}`);
        const titleLine = el('div', 'finding-title-line');
        titleLine.appendChild(makeSeverityTag(f.severity));
        titleLine.appendChild(el('span', 'finding-code', f.id));
        titleLine.appendChild(el('strong', '', f.title));
        li.appendChild(titleLine);
        li.appendChild(el('p', 'finding-text', f.detail));
        li.appendChild(el('p', 'finding-meta', `Fix: ${f.fix}`));
        if (f.scopes.length > 0) {
          li.appendChild(el('p', 'finding-meta', `Scopes: ${f.scopes.join(', ')}`));
        }
        list.appendChild(li);
      }
      row.appendChild(list);
    }

    agentsContainer.appendChild(row);
  }

  if (visibleCount === 0) {
    agentsContainer.appendChild(el('p', 'panel-note', 'No agents or findings match the current filter.'));
  }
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

function renderDiffAndChecklist(report) {
  const { checklist, removed_scopes, policy_diff, resolved_findings, suggested_policy } =
    report.recommendations;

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

  suggestedPolicyCode.textContent = JSON.stringify(suggested_policy, null, 2);
}

function runAudit() {
  const raw = policyInput.value.trim();
  if (!raw) {
    resultsSection.hidden = true;
    lastReport = null;
    setStatus('Enter a policy JSON document or load an example before auditing.', true);
    return;
  }

  try {
    const report = audit(raw);
    lastReport = report;
    renderSummary(report);
    renderAgents(report);
    renderMatrixAndDelegation(report);
    renderDiffAndChecklist(report);
    resultsSection.hidden = false;
    setStatus(
      `Audit complete: ${report.summary.overall_score}/100 (${report.summary.rating.toUpperCase()}), ` +
        `projected ${report.summary.projected_score}/100 (${report.summary.projected_rating.toUpperCase()}).`
    );
  } catch (err) {
    resultsSection.hidden = true;
    lastReport = null;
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
    setStatus(`Loaded ${label} example.`);
    runAudit();
  } catch (err) {
    setStatus(`Could not load ${label} example (${err.message}).`, true);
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

loadRiskyBtn.addEventListener('click', () => loadExample('/examples/risky.json', 'risky'));
loadSaferBtn.addEventListener('click', () => loadExample('/examples/safer.json', 'safer'));
auditBtn.addEventListener('click', runAudit);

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
    setStatus(`Imported "${file.name}".`);
    runAudit();
  } catch (err) {
    setStatus(`Could not read "${file.name}" (${err.message}).`, true);
  }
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

downloadMdBtn.addEventListener('click', () => {
  if (!lastReport) return;
  triggerDownload(toMarkdown(lastReport), 'agent-permission-audit.md', 'text/markdown;charset=utf-8');
  setStatus('Downloaded Markdown report.');
});

downloadJsonBtn.addEventListener('click', () => {
  if (!lastReport) return;
  triggerDownload(
    JSON.stringify(lastReport, null, 2),
    'agent-permission-audit.json',
    'application/json;charset=utf-8'
  );
  setStatus('Downloaded JSON audit report.');
});

downloadSarifBtn.addEventListener('click', () => {
  if (!lastReport) return;
  triggerDownload(
    JSON.stringify(toSarif(lastReport), null, 2),
    'agent-permission-audit.sarif',
    'application/sarif+json;charset=utf-8'
  );
  setStatus('Downloaded SARIF v2.1.0 report.');
});

copySuggestedBtn.addEventListener('click', async () => {
  if (!lastReport) return;
  const text = JSON.stringify(lastReport.recommendations.suggested_policy, null, 2);
  try {
    await navigator.clipboard.writeText(text);
    setStatus('Copied suggested policy JSON to clipboard.');
  } catch {
    setStatus('Clipboard access denied; select and copy from the Suggested Policy box.', true);
  }
});

useSuggestedBtn.addEventListener('click', () => {
  if (!lastReport) return;
  policyInput.value = JSON.stringify(lastReport.recommendations.suggested_policy, null, 2);
  activateTab(tabButtons[0]);
  runAudit();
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

initTheme();
loadExample('/examples/risky.json', 'risky');
