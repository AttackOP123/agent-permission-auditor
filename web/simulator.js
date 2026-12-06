/**
 * Interactive step-by-step attack simulation state controller and SVG highlight builder.
 */

import { analyzeCapabilities } from '/src/capabilities.js';
import { simulateAttackScenario } from '/src/story.js';
import { clearNode, el } from './dom.js';
import { renderTopologySvg } from './render-graph.js';

/**
 * Computes active node/edge highlight sets for the currently displayed simulation step.
 */
export function getActiveSimulationHighlights(state) {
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

/**
 * Renders current simulation steps, verdict banner, and highlighted SVG topology.
 */
export function renderSimulationState(dom, state) {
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
    renderTopologySvg(dom.graphWrap, state.lastReport, getActiveSimulationHighlights(state));
  }
}

export function stopSimulationTimer(state) {
  if (state.simTimer !== null) {
    clearTimeout(state.simTimer);
    state.simTimer = null;
  }
}

/**
 * Starts deterministic attack replay (animated unless reduced-motion or step mode).
 */
export function startAttackSimulation(dom, state, setStatus, autoAdvance = true) {
  if (!state.lastValidatedPolicy || !state.lastReport) return;
  if (!state.lastCapMap) {
    state.lastCapMap = analyzeCapabilities(state.lastValidatedPolicy);
  }
  stopSimulationTimer(state);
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
    renderSimulationState(dom, state);
    return;
  }

  if (reducedMotion || state.simulation.steps.length <= 1) {
    state.simStepIndex = state.simulation.steps.length;
    renderSimulationState(dom, state);
    setStatus(dom.simVerdict.textContent);
    return;
  }

  state.simStepIndex = 1;
  renderSimulationState(dom, state);

  const advance = () => {
    if (!state.simulation || state.simStepIndex >= state.simulation.steps.length) {
      state.simTimer = null;
      if (state.simulation) setStatus(dom.simVerdict.textContent);
      return;
    }
    state.simStepIndex += 1;
    renderSimulationState(dom, state);
    state.simTimer = setTimeout(advance, 700);
  };
  state.simTimer = setTimeout(advance, 700);
}
