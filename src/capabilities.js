/**
 * Capability extraction, gating analysis, transitive delegation resolution, and cycle detection.
 */

import { expandScope, getScopeMeta } from './scopes.js';

/**
 * Pre-expands an agent's `requires_approval` into `true`, `false`, or a Set of concrete/raw scopes
 * so gating lookups run in O(1) time per scope.
 * @param {object} agent
 * @returns {boolean | Set<string>}
 */
function buildApprovedScopeSet(agent) {
  if (agent.requires_approval === true) return true;
  if (!Array.isArray(agent.requires_approval) || agent.requires_approval.length === 0) {
    return false;
  }
  const approvedSet = new Set();
  for (const item of agent.requires_approval) {
    approvedSet.add(item);
    for (const concrete of expandScope(item).scopes) {
      approvedSet.add(concrete);
    }
  }
  return approvedSet;
}

/**
 * Checks whether a concrete scope (and its originating raw scope) is gated by human approval.
 * @param {object} agent
 * @param {string} rawScope
 * @param {string} concreteScope
 * @returns {boolean}
 */
export function isScopeGated(agent, rawScope, concreteScope) {
  const approved = buildApprovedScopeSet(agent);
  if (typeof approved === 'boolean') return approved;
  return approved.has(concreteScope) || approved.has(rawScope);
}

function buildOwnCapabilities(agent) {
  const expandedScopes = [];
  const expandedSet = new Set();
  const wildcardScopes = [];
  const unknownScopes = [];
  const scopeGating = new Map(); // concreteScope -> boolean (true if gated)
  const capMap = new Map(); // capability -> { capability, ungated, scopes: Set, ungatedScopes: Set }
  const approved = buildApprovedScopeSet(agent);

  for (const rawScope of agent.scopes) {
    const expanded = expandScope(rawScope);
    if (expanded.wildcard) {
      wildcardScopes.push(rawScope);
    }
    if (expanded.unknown) {
      unknownScopes.push(rawScope);
    }

    for (const concrete of expanded.scopes) {
      if (!expandedSet.has(concrete)) {
        expandedSet.add(concrete);
        expandedScopes.push(concrete);
      }

      const gated =
        typeof approved === 'boolean'
          ? approved
          : approved.has(concrete) || approved.has(rawScope);
      // If the same concrete scope appears via multiple entries, any ungated path makes it ungated
      const prevGated = scopeGating.has(concrete) ? scopeGating.get(concrete) : true;
      scopeGating.set(concrete, prevGated && gated);
    }
  }

  for (const concrete of expandedScopes) {
    const meta = getScopeMeta(concrete);
    if (!meta) continue;
    const isGated = scopeGating.get(concrete) === true;

    for (const cap of meta.capabilities) {
      if (!capMap.has(cap)) {
        capMap.set(cap, {
          capability: cap,
          ungated: false,
          scopes: new Set(),
          ungatedScopes: new Set(),
        });
      }
      const entry = capMap.get(cap);
      entry.scopes.add(concrete);
      if (!isGated) {
        entry.ungated = true;
        entry.ungatedScopes.add(concrete);
      }
    }
  }

  return {
    expandedScopes,
    wildcardScopes,
    unknownScopes,
    scopeGating,
    capMap,
  };
}

function reconstructPath(parentMap, startName, endName, extraSuffix = null) {
  const path = [];
  let cursor = endName;
  while (cursor !== undefined) {
    path.push(cursor);
    if (cursor === startName) break;
    cursor = parentMap.get(cursor);
  }
  path.reverse();
  if (extraSuffix !== null) path.push(extraSuffix);
  return path;
}

/**
 * Finds the shortest delegation cycle starting and ending at `startName`, or null if none.
 * Uses parent-pointer BFS in O(V + E) time without copying path arrays per edge.
 * @param {string} startName
 * @param {Map<string, object>} agentByName
 * @returns {string[] | null}
 */
function findCycleFrom(startName, agentByName) {
  const startAgent = agentByName.get(startName);
  if (!startAgent || startAgent.delegates_to.length === 0) return null;

  const parentMap = new Map();
  const queue = [];

  for (const hop of startAgent.delegates_to) {
    if (hop === startName) {
      return [startName, startName];
    }
    if (!parentMap.has(hop)) {
      parentMap.set(hop, startName);
      queue.push(hop);
    }
  }

  let head = 0;
  while (head < queue.length) {
    const current = queue[head];
    head += 1;
    const currentAgent = agentByName.get(current);
    if (!currentAgent) continue;

    for (const next of currentAgent.delegates_to) {
      if (next === startName) {
        return reconstructPath(parentMap, startName, current, startName);
      }
      if (!parentMap.has(next)) {
        parentMap.set(next, current);
        queue.push(next);
      }
    }
  }

  return null;
}

function serializeCapMap(capMap) {
  return Array.from(capMap.values());
}

function finalizeCapMap(capMap) {
  const finalized = new Map();
  for (const [cap, entry] of capMap.entries()) {
    finalized.set(cap, {
      capability: entry.capability,
      ungated: entry.ungated,
      scopes: Array.from(entry.scopes),
      ungatedScopes: Array.from(entry.ungatedScopes),
    });
  }
  return finalized;
}

/**
 * Computes own capabilities, transitive effective capabilities (with first-hop tracking),
 * and delegation cycles for every agent in a validated policy.
 * @param {{ owner: string, agents: Array<object> }} policy
 * @returns {Map<string, object>} Map keyed by canonical agent name
 */
export function analyzeCapabilities(policy) {
  const agentByName = new Map();
  const ownByName = new Map();

  for (const agent of policy.agents) {
    agentByName.set(agent.name, agent);
    ownByName.set(agent.name, buildOwnCapabilities(agent));
  }

  const results = new Map();

  for (const agent of policy.agents) {
    const own = ownByName.get(agent.name);
    const effectiveMap = new Map();

    // Seed effective capabilities with own capabilities
    for (const [cap, entry] of own.capMap.entries()) {
      effectiveMap.set(cap, {
        capability: cap,
        ungated: entry.ungated,
        scopes: new Set(entry.scopes),
        ungatedScopes: new Set(entry.ungatedScopes),
        own: true,
        delegated: false,
        firstHops: new Set(),
        sources: new Set([agent.name]),
      });
    }

    // BFS across delegation edges, recording the first hop for each reachable capability
    const visited = new Set([agent.name]);
    const queue = [];

    for (const hop of agent.delegates_to) {
      if (!visited.has(hop)) {
        visited.add(hop);
        queue.push({ targetName: hop, firstHop: hop });
      }
    }

    let head = 0;
    while (head < queue.length) {
      const { targetName, firstHop } = queue[head];
      head += 1;
      const targetAgent = agentByName.get(targetName);
      const targetOwn = ownByName.get(targetName);
      if (!targetAgent || !targetOwn) continue;

      for (const [cap, entry] of targetOwn.capMap.entries()) {
        if (!effectiveMap.has(cap)) {
          effectiveMap.set(cap, {
            capability: cap,
            ungated: entry.ungated,
            scopes: new Set(),
            ungatedScopes: new Set(),
            own: false,
            delegated: true,
            firstHops: new Set([firstHop]),
            sources: new Set([targetName]),
          });
        } else {
          const eff = effectiveMap.get(cap);
          eff.delegated = true;
          eff.firstHops.add(firstHop);
          eff.sources.add(targetName);
          if (entry.ungated) {
            eff.ungated = true;
          }
        }
        const eff = effectiveMap.get(cap);
        for (const s of entry.scopes) eff.scopes.add(s);
        for (const s of entry.ungatedScopes) eff.ungatedScopes.add(s);
      }

      for (const next of targetAgent.delegates_to) {
        if (!visited.has(next)) {
          visited.add(next);
          queue.push({ targetName: next, firstHop });
        }
      }
    }

    const cycle = findCycleFrom(agent.name, agentByName);

    const finalizedOwnMap = finalizeCapMap(own.capMap);
    const finalizedEffectiveMap = new Map();
    for (const [cap, entry] of effectiveMap.entries()) {
      finalizedEffectiveMap.set(cap, {
        capability: entry.capability,
        ungated: entry.ungated,
        own: entry.own,
        delegated: entry.delegated,
        firstHops: Array.from(entry.firstHops),
        sources: Array.from(entry.sources),
        scopes: Array.from(entry.scopes),
        ungatedScopes: Array.from(entry.ungatedScopes),
      });
    }

    const effectiveList = Array.from(finalizedEffectiveMap.values());

    results.set(agent.name, {
      agent,
      expandedScopes: own.expandedScopes,
      wildcardScopes: own.wildcardScopes,
      unknownScopes: own.unknownScopes,
      scopeGating: own.scopeGating,
      ownCapabilities: serializeCapMap(finalizedOwnMap),
      ownMap: finalizedOwnMap,
      effectiveCapabilities: effectiveList,
      effectiveMap: finalizedEffectiveMap,
      cycle,
    });
  }

  return results;
}

/**
 * Finds the shortest delegation path (array of agent names) starting from `startName`
 * to an agent context matching `predicate`, using O(V + E) parent-pointer BFS.
 * @param {string} startName
 * @param {Map<string, object>} capByAgent
 * @param {(ctx: object) => boolean} predicate
 * @returns {string[] | null}
 */
export function findShortestDelegationPath(startName, capByAgent, predicate) {
  const visited = new Set([startName]);
  const parentMap = new Map();
  const queue = [startName];
  let head = 0;

  while (head < queue.length) {
    const tail = queue[head];
    head += 1;
    const ctx = capByAgent.get(tail);
    if (!ctx) continue;

    if (predicate(ctx)) {
      return reconstructPath(parentMap, startName, tail);
    }

    for (const next of ctx.agent.delegates_to) {
      if (!visited.has(next)) {
        visited.add(next);
        parentMap.set(next, tail);
        queue.push(next);
      }
    }
  }

  return null;
}
