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
  themeToggleBtn.textContent = dark ? 'Light theme' : 'Dark theme';
}

function initTheme() {
  const prefersDark =
    window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
  applyTheme(prefersDark);
}

function makeBadge(severity) {
  return el('span', `badge sev-${severity}`, severity.toUpperCase());
}

function renderSummary(report) {
  clearNode(summaryCards);
  const { summary, owner } = report;

  const cards = [
    {
      label: 'Overall Risk',
      value: `${summary.overall_score}/100`,
      badge: summary.rating,
      note: `Owner: ${owner}`,
    },
    {
      label: 'Projected After Tightening',
      value: `${summary.projected_score}/100`,
      badge: summary.projected_rating,
      note: `Score reduction: ${summary.overall_score - summary.projected_score} pts`,
    },
    {
      label: 'Agents Audited',
      value: String(summary.agents),
      note: `${summary.findings} total finding${summary.findings === 1 ? '' : 's'}`,
    },
    {
      label: 'Severity Breakdown',
      value: `${summary.counts.critical}C / ${summary.counts.high}H`,
      note: `${summary.counts.medium} Medium, ${summary.counts.low} Low`,
    },
  ];

  for (const item of cards) {
    const card = el('div', 'metric-card');
    card.appendChild(el('div', 'metric-label', item.label));
    const valRow = el('div', 'metric-value', `${item.value} `);
    if (item.badge) {
      valRow.appendChild(makeBadge(item.badge));
    }
    card.appendChild(valRow);
    card.appendChild(el('div', 'metric-note', item.note));
    summaryCards.appendChild(card);
  }
}

function renderAgents(report) {
  clearNode(agentsContainer);

  for (const agent of report.agents) {
    const card = el('article', 'agent-card');

    const header = el('div', 'agent-card-header');
    header.appendChild(el('h3', 'agent-title', `${agent.name} — ${agent.score}/100`));
    header.appendChild(makeBadge(agent.rating));
    card.appendChild(header);

    const capsWrap = el('div', 'cap-list');
    if (agent.effective_capabilities.length === 0) {
      capsWrap.appendChild(el('span', 'cap-chip', 'capabilities: none'));
    } else {
      for (const cap of agent.effective_capabilities) {
        const via = cap.delegated && !cap.own ? ` via ${cap.firstHops.join(', ')}` : '';
        capsWrap.appendChild(
          el('span', 'cap-chip', `${cap.capability} (${cap.ungated ? 'ungated' : 'gated'}${via})`)
        );
      }
    }
    card.appendChild(capsWrap);

    if (agent.findings.length === 0) {
      card.appendChild(el('p', 'finding-detail', 'No security findings for this agent.'));
    } else {
      const list = el('ul', 'findings-list');
      for (const f of agent.findings) {
        const li = el('li', `finding-item sev-${f.severity}`);
        const head = el('div', 'finding-head');
        head.appendChild(makeBadge(f.severity));
        head.appendChild(el('span', 'finding-id', f.id));
        head.appendChild(el('strong', '', f.title));
        li.appendChild(head);
        li.appendChild(el('p', 'finding-detail', f.detail));
        li.appendChild(el('p', 'finding-fix', `Fix: ${f.fix}`));
        if (f.scopes.length > 0) {
          li.appendChild(el('p', 'finding-scopes', `Scopes: ${f.scopes.join(', ')}`));
        }
        list.appendChild(li);
      }
      card.appendChild(list);
    }

    agentsContainer.appendChild(card);
  }
}

function renderRecommendations(report) {
  clearNode(checklistList);
  const { checklist, removed_scopes, suggested_policy } = report.recommendations;

  if (checklist.length === 0) {
    checklistList.appendChild(el('li', 'checklist-item', 'No remediation actions required.'));
  } else {
    for (const item of checklist) {
      const li = el('li', 'checklist-item');
      li.appendChild(makeBadge(item.severity));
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
    setStatus('Please enter a policy JSON document or load an example before auditing.', true);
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
      `Audit complete: overall risk ${report.summary.overall_score}/100 (${report.summary.rating.toUpperCase()}), ` +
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
    setStatus(`Loaded ${label} example. Running audit...`);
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
  setStatus('Downloaded Markdown audit report.');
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
