import { audit } from '/src/engine.js';
import { toMarkdown } from '/src/format.js';
import { ValidationError } from '/src/validate.js';

const policyInput = document.getElementById('policy-input');
const statusRegion = document.getElementById('status-region');
const resultsSection = document.getElementById('results-section');
const summaryCards = document.getElementById('summary-cards');
const agentsContainer = document.getElementById('agents-container');
const checklistList = document.getElementById('checklist-list');
const removedScopesBlock = document.getElementById('removed-scopes-block');
const removedScopesList = document.getElementById('removed-scopes-list');
const suggestedPolicyCode = document.getElementById('suggested-policy-code');

const loadRiskyBtn = document.getElementById('load-risky');
const loadSaferBtn = document.getElementById('load-safer');
const auditBtn = document.getElementById('audit-btn');
const downloadMdBtn = document.getElementById('download-md');
const useSuggestedBtn = document.getElementById('use-suggested');
const themeToggleBtn = document.getElementById('theme-toggle');

let lastReport = null;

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
      label: 'Counts by severity',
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

function renderAgents(report) {
  clearNode(agentsContainer);

  for (const agent of report.agents) {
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

    if (agent.findings.length === 0) {
      row.appendChild(el('p', 'finding-text', 'No findings.'));
    } else {
      const list = el('ul', 'findings-table');
      for (const f of agent.findings) {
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
}

function renderRecommendations(report) {
  clearNode(checklistList);
  const { checklist, removed_scopes, suggested_policy } = report.recommendations;

  if (checklist.length === 0) {
    checklistList.appendChild(el('li', 'checklist-item', 'No actions required.'));
  } else {
    for (const item of checklist) {
      const li = el('li', 'checklist-item');
      li.appendChild(makeSeverityTag(item.severity));
      li.appendChild(
        document.createTextNode(` (${item.agents.join(', ')}) — ${item.action}`)
      );
      checklistList.appendChild(li);
    }
  }

  clearNode(removedScopesList);
  if (removed_scopes.length > 0) {
    removedScopesBlock.hidden = false;
    for (const rem of removed_scopes) {
      removedScopesList.appendChild(
        el('li', '', `${rem.agent}: ${rem.scope} (${rem.reason})`)
      );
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
    renderRecommendations(report);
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

function downloadMarkdown() {
  if (!lastReport) return;
  const markdown = toMarkdown(lastReport);
  const blob = new Blob([markdown], { type: 'text/markdown;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = 'agent-permission-audit.md';
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
  setStatus('Downloaded Markdown report.');
}

themeToggleBtn.addEventListener('click', () => {
  const isDark = document.documentElement.dataset.theme === 'dark';
  applyTheme(!isDark);
});

loadRiskyBtn.addEventListener('click', () => loadExample('/examples/risky.json', 'risky'));
loadSaferBtn.addEventListener('click', () => loadExample('/examples/safer.json', 'safer'));
auditBtn.addEventListener('click', runAudit);
downloadMdBtn.addEventListener('click', downloadMarkdown);
useSuggestedBtn.addEventListener('click', () => {
  if (!lastReport) return;
  policyInput.value = JSON.stringify(lastReport.recommendations.suggested_policy, null, 2);
  runAudit();
});

initTheme();
loadExample('/examples/risky.json', 'risky');
