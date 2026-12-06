/**
 * SVG delegation topology, attack-path cards, capability matrix, and diff table renderers.
 */

import { CAPABILITIES } from '/src/scopes.js';
import { clearNode, el, makeSeverityTag, populateTable, svgEl } from './dom.js';

function createArrowMarker(id, className) {
  const marker = svgEl('marker', {
    id,
    viewBox: '0 0 10 10',
    refX: '9',
    refY: '5',
    markerWidth: '6',
    markerHeight: '6',
    orient: 'auto-start-reverse',
  });
  marker.appendChild(svgEl('path', { d: 'M 0 1 L 10 5 L 0 9 z', class: className }));
  return marker;
}

/**
 * Renders the delegation topology SVG diagram with optional live simulation highlights.
 */
export function renderTopologySvg(container, report, simHighlights) {
  clearNode(container);
  const agents = report.agents;
  if (agents.length === 0) {
    container.appendChild(el('p', 'panel-note', 'No agents in policy.'));
    return;
  }

  const attackEdgeKeys = new Set();
  for (const ap of report.attack_paths || []) {
    for (let i = 0; i < ap.nodes.length - 1; i += 1) {
      attackEdgeKeys.add(`${ap.nodes[i]}->${ap.nodes[i + 1]}`);
    }
  }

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

  const titleLabel = `Delegation topology graph with ${agents.length} agents and ${(report.delegation_graph || []).length} delegation links`;
  const svg = svgEl('svg', {
    class: 'topology-svg',
    viewBox: `0 0 ${width} ${height}`,
    role: 'img',
    'aria-label': titleLabel,
  });
  svg.appendChild(svgEl('title', {}, titleLabel));

  const defs = svgEl('defs');
  defs.appendChild(createArrowMarker('arrow-std', 'svg-arrow'));
  defs.appendChild(createArrowMarker('arrow-attack', 'svg-arrow-attack'));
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

    // Slight quadratic offset keeps bidirectional delegation arrows readable.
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

  container.appendChild(svg);
}

export function renderAttackPaths(container, report) {
  clearNode(container);
  const paths = report.attack_paths || [];
  if (paths.length === 0) {
    container.appendChild(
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
  container.appendChild(list);
}

export function renderMatrixAndDelegation(matrixTable, delegationContainer, report) {
  const matrixRows = report.agents.map((agent) => {
    const capMap = new Map(agent.effective_capabilities.map((c) => [c.capability, c]));
    return [
      { text: agent.name, isRowHeader: true },
      ...CAPABILITIES.map((cap) => {
        const entry = capMap.get(cap);
        if (!entry) return { text: '—', className: 'cell-empty' };
        const origin = entry.own ? 'Direct' : `Via ${entry.firstHops[0]}`;
        return {
          text: `${origin} (${entry.ungated ? 'ungated' : 'gated'})`,
          className: entry.ungated ? 'cell-ungated' : 'cell-gated',
        };
      }),
    ];
  });
  populateTable(matrixTable, ['Agent', ...CAPABILITIES], matrixRows);

  clearNode(delegationContainer);
  const edges = report.delegation_graph || [];
  if (edges.length === 0) {
    delegationContainer.appendChild(el('p', 'panel-note', 'No delegation edges configured in this policy.'));
    return;
  }

  const wrap = el('div', 'table-wrap');
  wrap.tabIndex = 0;
  wrap.setAttribute('aria-label', 'Delegation edges table');
  const table = el('table', 'data-table');
  const edgeRows = edges.map((edge) => [
    { text: edge.from },
    { text: edge.to },
    { text: edge.inherited_capabilities.length > 0 ? edge.inherited_capabilities.join(', ') : 'none' },
    { text: edge.cycle ? 'Yes (cycle)' : 'No', className: edge.cycle ? 'cell-ungated' : '' },
  ]);
  populateTable(table, ['From', 'To', 'Inherited Capabilities', 'Cycle'], edgeRows);
  wrap.appendChild(table);
  delegationContainer.appendChild(wrap);
}

function formatDiffValue(val) {
  if (val === null) return 'null';
  if (Array.isArray(val)) return val.length === 0 ? '[]' : val.join(', ');
  return String(val);
}

export function renderDiffTable(container, policyDiff) {
  clearNode(container);
  if (!policyDiff || policyDiff.length === 0) {
    container.appendChild(el('p', 'panel-note', 'No configuration changes needed in suggested policy.'));
    return;
  }

  const wrap = el('div', 'table-wrap');
  wrap.tabIndex = 0;
  wrap.setAttribute('aria-label', 'Suggested policy changes table');
  const table = el('table', 'data-table');
  const rows = [];
  for (const item of policyDiff) {
    for (const ch of item.changes) {
      rows.push([
        { text: item.agent },
        { text: ch.field, className: 'finding-code' },
        { text: formatDiffValue(ch.before) },
        { text: formatDiffValue(ch.after), className: 'cell-gated' },
      ]);
    }
  }
  populateTable(table, ['Agent', 'Setting', 'Current', 'Suggested'], rows);
  wrap.appendChild(table);
  container.appendChild(wrap);
}
