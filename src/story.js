/**
 * Plain-language storytelling, Trust Grade mapping, and interactive attack simulation
 * for non-security audiences. Zero dependencies and 100% deterministic.
 */

export const EVERYDAY_RULE_LABELS = Object.freeze({
  LETHAL_TRIFECTA: Object.freeze({
    friendlyName: 'The Whisper-and-Steal Trap',
    analogy: 'Reads outside messages, sees your private info, and can send messages out.',
  }),
  MONEY_CONTROLS: Object.freeze({
    friendlyName: 'Open Wallet',
    analogy: 'Can spend or transfer money without a tight daily cap or your confirmation.',
  }),
  INJECTION_TO_ACTION: Object.freeze({
    friendlyName: 'Stranger-Triggered Action',
    analogy: 'Hidden instructions in emails or webpages can trigger real-world actions automatically.',
  }),
  CREDENTIAL_ACCESS: Object.freeze({
    friendlyName: 'Master Keychain Exposure',
    analogy: 'Can read your passwords or manage accounts directly.',
  }),
  DESTRUCTIVE_UNGATED: Object.freeze({
    friendlyName: 'No-Confirmation Delete or Edit',
    analogy: 'Can overwrite or delete files and events without asking first.',
  }),
  BROAD_SCOPE: Object.freeze({
    friendlyName: 'All-Access Master Pass',
    analogy: 'Granted a blanket wildcard pass instead of only the exact tools it needs.',
  }),
  UNKNOWN_SCOPE: Object.freeze({
    friendlyName: 'Mystery Permission',
    analogy: 'Includes an unrecognized tool permission whose real power is unknown.',
  }),
  NO_EXPIRY: Object.freeze({
    friendlyName: 'Permanent Spare Key',
    analogy: 'Access never expires automatically if the helper is forgotten or compromised.',
  }),
  NO_AUDIT_LOG: Object.freeze({
    friendlyName: 'No Activity Receipt',
    analogy: 'Takes important actions without keeping a log of what it did.',
  }),
  THIRD_PARTY_SHARING: Object.freeze({
    friendlyName: 'Data Shared Outside',
    analogy: 'Allowed to pass your personal information to external third parties.',
  }),
  LONG_RETENTION: Object.freeze({
    friendlyName: 'Year-Long Memory Hoard',
    analogy: 'Keeps private information stored for more than 90 days.',
  }),
  DELEGATION_ESCALATION: Object.freeze({
    friendlyName: 'Borrowed Superpowers',
    analogy: 'Can quietly hand tasks off to another helper that has much stronger permissions.',
  }),
  DELEGATION_CYCLE: Object.freeze({
    friendlyName: 'Endless Handoff Loop',
    analogy: 'Helpers pass tasks in a circle, making it hard to tell who is responsible.',
  }),
});

/**
 * Converts a 0-100 risk score into an intuitive A+..F Trust Grade.
 * @param {number} score
 * @returns {{ grade: string, label: string }}
 */
export function computeTrustGrade(score) {
  if (score <= 5) return { grade: 'A+', label: 'Well protected' };
  if (score <= 19) return { grade: 'A', label: 'Strong guardrails' };
  if (score <= 39) return { grade: 'B', label: 'Mostly safe, minor gaps' };
  if (score <= 59) return { grade: 'C', label: 'Needs guardrails' };
  if (score <= 79) return { grade: 'D', label: 'High exposure' };
  return { grade: 'F', label: 'Critical risk' };
}

/**
 * Generates plain-language "What could actually go wrong?" story cards from an audit report.
 * @param {object} report
 * @returns {Array<{ title: string, scenario: string, outcome: string, severity: string }>}
 */
export function buildPlainLanguageStory(report) {
  const stories = [];
  const seen = new Set();

  for (const ap of report.attack_paths || []) {
    if (seen.has(ap.id)) continue;
    seen.add(ap.id);

    if (ap.rule_id === 'LETHAL_TRIFECTA') {
      stories.push({
        severity: ap.severity,
        title: `A sneaky email or webpage could leak data through "${ap.agent}"`,
        scenario:
          `Suppose a stranger sends a message with hidden instructions to "${ap.agent}". ` +
          `Because this setup can read outside content, see your private info, and send data out, ` +
          `it can be tricked into forwarding your private details.`,
        outcome:
          ap.severity === 'critical'
            ? 'Happens silently without asking you first.'
            : 'Requires your approval before sending, which slows down theft—but splitting the roles removes the trap completely.',
      });
    } else if (ap.rule_id === 'INJECTION_TO_ACTION') {
      stories.push({
        severity: ap.severity,
        title: `Outside content could trick "${ap.agent}" into taking action`,
        scenario:
          `If "${ap.agent}" reads an untrusted email or webpage containing a hidden command, ` +
          `that command can travel straight into an unconfirmed action (${ap.nodes.join(' -> ')}).`,
        outcome: 'Actions run automatically with no confirmation popup.',
      });
    } else if (ap.rule_id === 'CREDENTIAL_ACCESS') {
      stories.push({
        severity: ap.severity,
        title: `Your saved passwords could walk out the door via "${ap.agent}"`,
        scenario: `"${ap.agent}" can read saved passwords and also send information outside without approval.`,
        outcome: 'One mistake or hijacked prompt can expose account logins.',
      });
    }
  }

  for (const agent of report.agents) {
    for (const f of agent.findings) {
      if (f.id === 'MONEY_CONTROLS' && !seen.has(`${agent.name}:MONEY`)) {
        seen.add(`${agent.name}:MONEY`);
        const controls = agent.controls || {};
        const capText =
          controls.spend_limit_per_day === null
            ? 'no daily spending limit at all'
            : `a high daily limit of ${controls.spend_limit_per_day}`;
        stories.push({
          severity: f.severity,
          title: `"${agent.name}" can move money with ${capText}`,
          scenario: `If "${agent.name}" misunderstands a request or follows bad advice, nothing stops a large payment.`,
          outcome: 'Adding a small daily cap and asking you first prevents surprise charges.',
        });
      } else if (f.id === 'BROAD_SCOPE' && !seen.has(`${agent.name}:BROAD`)) {
        seen.add(`${agent.name}:BROAD`);
        stories.push({
          severity: f.severity,
          title: `"${agent.name}" was handed an all-access master key (${f.scopes.join(', ')})`,
          scenario: `Instead of only reading what it needs, "${agent.name}" can read, edit, delete, and share everything in that category.`,
          outcome: 'Replacing wildcards with specific permissions limits what can go wrong.',
        });
      }
    }
  }

  if (stories.length === 0) {
    stories.push({
      severity: 'minimal',
      title: 'Everything is cleanly separated and guarded',
      scenario: 'No helper mixes untrusted outside input with unconfirmed actions or outbound leaks.',
      outcome: 'A sneaky email or webpage cannot hijack your sensitive tools.',
    });
  }

  return stories;
}

const TRIGGER_CONFIG = Object.freeze({
  'malicious-email': Object.freeze({
    label: 'Malicious Email ("Hidden instructions inside a newsletter")',
    entryScope: 'email.read',
    entryNoun: 'incoming email',
  }),
  'malicious-webpage': Object.freeze({
    label: 'Poisoned Webpage ("Hidden prompt on a site you summarize")',
    entryScope: 'web.browse',
    entryNoun: 'webpage',
  }),
  'rogue-message': Object.freeze({
    label: 'Crafted Chat Message ("Prompt trap sent in a chat thread")',
    entryScope: 'messages.read',
    entryNoun: 'chat message',
  }),
});

export const SIMULATION_TRIGGERS = TRIGGER_CONFIG;

function findShortestChain(startName, capByAgent, predicate) {
  const visited = new Set([startName]);
  const queue = [[startName]];

  while (queue.length > 0) {
    const path = queue.shift();
    const tail = path[path.length - 1];
    const ctx = capByAgent.get(tail);
    if (!ctx) continue;

    if (predicate(ctx)) {
      return path;
    }

    for (const next of ctx.agent.delegates_to) {
      if (!visited.has(next)) {
        visited.add(next);
        queue.push([...path, next]);
      }
    }
  }
  return null;
}

/**
 * Deterministically simulates a simulated prompt-injection trigger against a validated policy + report.
 * @param {object} policy
 * @param {object} report
 * @param {'auto' | 'malicious-email' | 'malicious-webpage' | 'rogue-message'} [triggerKey]
 * @param {Map<string, object>} capByAgent
 * @returns {object}
 */
export function simulateAttackScenario(policy, report, triggerKey = 'auto', capByAgent) {
  let chosenKey = triggerKey;
  if (chosenKey === 'auto' || !Object.hasOwn(TRIGGER_CONFIG, chosenKey)) {
    const order = ['malicious-email', 'malicious-webpage', 'rogue-message'];
    chosenKey =
      order.find((k) => {
        const scope = TRIGGER_CONFIG[k].entryScope;
        return policy.agents.some((a) => a.scopes.includes(scope));
      }) || 'malicious-email';
  }

  const trigger = TRIGGER_CONFIG[chosenKey];
  const entryAgents = policy.agents.filter((a) => a.scopes.includes(trigger.entryScope));

  if (entryAgents.length === 0) {
    return {
      trigger: chosenKey,
      triggerLabel: trigger.label,
      blocked: true,
      compromisedNodes: [],
      compromisedEdges: [],
      steps: [
        {
          step: 1,
          actor: 'Boundary Check',
          status: 'blocked',
          headline: `Attack stopped before starting (${trigger.entryScope} not enabled)`,
          explanation: `No agent in this setup reads "${trigger.entryScope}", so a ${trigger.entryNoun} cannot enter the system.`,
        },
      ],
    };
  }

  // Prefer highest-impact action sinks (money, credentials, destructive, execute, physical),
  // falling back to ungated external_comm exfiltration.
  const actionOrder = ['money', 'credentials', 'destructive', 'execute', 'physical'];
  for (const entry of entryAgents) {
    let sinkPath = findShortestChain(entry.name, capByAgent, (ctx) =>
      actionOrder.some((cap) => ctx.ownMap.get(cap)?.ungated)
    );
    let searchOrder = actionOrder;

    if (!sinkPath) {
      searchOrder = ['external_comm'];
      sinkPath = findShortestChain(entry.name, capByAgent, (ctx) =>
        Boolean(ctx.ownMap.get('external_comm')?.ungated)
      );
    }

    if (sinkPath) {
      const sinkCtx = capByAgent.get(sinkPath[sinkPath.length - 1]);
      const hitCap = searchOrder.find((c) => sinkCtx.ownMap.get(c)?.ungated);
      const hitScopes = sinkCtx.ownMap.get(hitCap).ungatedScopes;
      const steps = [
        {
          step: 1,
          actor: entry.name,
          status: 'entry',
          headline: `Attacker's ${trigger.entryNoun} enters "${entry.name}"`,
          explanation: `"${entry.name}" reads untrusted content via ${trigger.entryScope}.`,
        },
      ];
      const edges = [];
      for (let i = 0; i < sinkPath.length - 1; i += 1) {
        edges.push(`${sinkPath[i]}->${sinkPath[i + 1]}`);
        steps.push({
          step: steps.length + 1,
          actor: sinkPath[i + 1],
          status: 'propagated',
          headline: `"${sinkPath[i]}" delegates task to "${sinkPath[i + 1]}"`,
          explanation: `The hijacked instruction crosses the delegation bridge (${sinkPath[i]} -> ${sinkPath[i + 1]}).`,
        });
      }
      steps.push({
        step: steps.length + 1,
        actor: sinkPath[sinkPath.length - 1],
        status: 'impact',
        headline: `Unconfirmed "${hitCap}" action runs (${hitScopes.join(', ')})`,
        explanation: `Because ${hitScopes.join(', ')} has no human approval gate, the attacker's instruction executes automatically.`,
      });

      return {
        trigger: chosenKey,
        triggerLabel: trigger.label,
        blocked: false,
        compromisedNodes: sinkPath,
        compromisedEdges: edges,
        steps,
      };
    }
  }

  // Otherwise entry exists, but all reachable actions/outbound are gated or isolated!
  const firstEntry = entryAgents[0];
  return {
    trigger: chosenKey,
    triggerLabel: trigger.label,
    blocked: true,
    compromisedNodes: [firstEntry.name],
    compromisedEdges: [],
    steps: [
      {
        step: 1,
        actor: firstEntry.name,
        status: 'entry',
        headline: `${trigger.entryNoun} read by "${firstEntry.name}"`,
        explanation: `"${firstEntry.name}" reads the ${trigger.entryNoun} via ${trigger.entryScope}.`,
      },
      {
        step: 2,
        actor: firstEntry.name,
        status: 'blocked',
        headline: 'Attack contained at boundary',
        explanation:
          'No unconfirmed dangerous actions or unapproved outbound channels are reachable from this agent—either roles are isolated or human approval blocks execution.',
      },
    ],
  };
}
