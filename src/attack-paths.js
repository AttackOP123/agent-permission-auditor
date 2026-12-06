/**
 * Deterministic exploit-chain / attack-path tracer across own and delegated capabilities.
 * Finds shortest delegation paths from untrusted inputs or delegators to high-impact sinks.
 */

import { ACTION_CAPABILITIES, HIGH_IMPACT_CAPABILITIES } from './scopes.js';

/**
 * Finds the shortest delegation path from `sourceName` to any agent owning `capability`
 * (optionally requiring ungated access).
 * @param {string} sourceName
 * @param {string} capability
 * @param {Map<string, object>} capByAgent
 * @param {boolean} requireUngated
 * @returns {string[] | null}
 */
function findDelegationPathToCap(sourceName, capability, capByAgent, requireUngated) {
  const startCtx = capByAgent.get(sourceName);
  if (!startCtx) return null;

  const own = startCtx.ownMap.get(capability);
  if (own && (!requireUngated || own.ungated)) {
    return [sourceName];
  }

  const visited = new Set([sourceName]);
  const queue = [];
  for (const hop of startCtx.agent.delegates_to) {
    if (!visited.has(hop)) {
      visited.add(hop);
      queue.push([sourceName, hop]);
    }
  }

  while (queue.length > 0) {
    const path = queue.shift();
    const tail = path[path.length - 1];
    const tailCtx = capByAgent.get(tail);
    if (!tailCtx) continue;

    const tailOwn = tailCtx.ownMap.get(capability);
    if (tailOwn && (!requireUngated || tailOwn.ungated)) {
      return path;
    }

    for (const next of tailCtx.agent.delegates_to) {
      if (!visited.has(next)) {
        visited.add(next);
        queue.push([...path, next]);
      }
    }
  }

  return null;
}

function appendDelegationSteps(steps, path, startNumber) {
  let num = startNumber;
  for (let i = 0; i < path.length - 1; i += 1) {
    steps.push({
      step: num,
      actor: path[i],
      action: `Delegates execution context to "${path[i + 1]}"`,
      detail: `${path[i]} -> ${path[i + 1]}`,
    });
    num += 1;
  }
  return num;
}

/**
 * Generates deterministic attack paths for high-risk findings on an audited policy.
 * @param {object} policy
 * @param {Map<string, object>} capByAgent
 * @param {Array<object>} agentResults
 * @returns {Array<object>}
 */
export function traceAttackPaths(policy, capByAgent, agentResults) {
  const paths = [];

  for (const agentResult of agentResults) {
    const agentName = agentResult.name;
    const ctx = capByAgent.get(agentName);
    if (!ctx) continue;

    for (const finding of agentResult.findings) {
      if (finding.id === 'LETHAL_TRIFECTA') {
        const inputPath = findDelegationPathToCap(agentName, 'untrusted_input', capByAgent, false) || [agentName];
        const privPath = findDelegationPathToCap(agentName, 'private_data', capByAgent, false) || [agentName];
        const outPath = findDelegationPathToCap(agentName, 'external_comm', capByAgent, false) || [agentName];

        const inputOwner = inputPath[inputPath.length - 1];
        const privOwner = privPath[privPath.length - 1];
        const outOwner = outPath[outPath.length - 1];

        const inputScopes = capByAgent.get(inputOwner)?.ownMap.get('untrusted_input')?.scopes || [];
        const privScopes = capByAgent.get(privOwner)?.ownMap.get('private_data')?.scopes || [];
        const outCap = capByAgent.get(outOwner)?.ownMap.get('external_comm');
        const outScopes = outCap?.scopes || [];

        const steps = [
          {
            step: 1,
            actor: inputOwner,
            action: `Ingests attacker-controlled content via ${inputScopes.join(', ')}`,
            detail: inputPath.length > 1 ? `Reached via ${inputPath.join(' -> ')}` : 'Direct scope',
          },
        ];
        let nextStep = 2;
        if (privPath.length > 1) {
          nextStep = appendDelegationSteps(steps, privPath, nextStep);
        }
        steps.push({
          step: nextStep,
          actor: privOwner,
          action: `Reads sensitive records via ${privScopes.join(', ')}`,
          detail: 'Private data exposed to prompt context',
        });
        nextStep += 1;
        if (outPath.length > 1 && outPath.join('>') !== privPath.join('>')) {
          nextStep = appendDelegationSteps(steps, outPath, nextStep);
        }
        steps.push({
          step: nextStep,
          actor: outOwner,
          action: `Exfiltrates payload externally via ${outScopes.join(', ')}`,
          detail: outCap?.ungated ? 'Ungated (runs automatically)' : 'Approval-gated',
        });

        paths.push({
          id: `${agentName}:LETHAL_TRIFECTA`,
          agent: agentName,
          rule_id: 'LETHAL_TRIFECTA',
          severity: finding.severity,
          summary: `Untrusted input into ${agentName} can exfiltrate private data through ${outOwner}.`,
          nodes: Array.from(new Set([...inputPath, ...privPath, ...outPath])),
          steps,
        });
      } else if (finding.id === 'INJECTION_TO_ACTION') {
        const inputPath = findDelegationPathToCap(agentName, 'untrusted_input', capByAgent, false) || [agentName];
        const inputOwner = inputPath[inputPath.length - 1];
        const inputScopes = capByAgent.get(inputOwner)?.ownMap.get('untrusted_input')?.scopes || [];

        let targetPath = [agentName];
        let targetCap = null;
        for (const cap of ACTION_CAPABILITIES) {
          const eff = ctx.effectiveMap.get(cap);
          if (eff && eff.ungated) {
            const candidate = findDelegationPathToCap(agentName, cap, capByAgent, true);
            if (candidate) {
              targetPath = candidate;
              targetCap = cap;
              break;
            }
          }
        }
        if (!targetCap) continue;

        const sinkOwner = targetPath[targetPath.length - 1];
        const sinkScopes = capByAgent.get(sinkOwner)?.ownMap.get(targetCap)?.ungatedScopes || [];

        const steps = [
          {
            step: 1,
            actor: inputOwner,
            action: `Processes untrusted payload via ${inputScopes.join(', ')}`,
            detail: 'Prompt-injection entry point',
          },
        ];
        const nextStep = appendDelegationSteps(steps, targetPath, 2);
        steps.push({
          step: nextStep,
          actor: sinkOwner,
          action: `Executes ungated "${targetCap}" action (${sinkScopes.join(', ')})`,
          detail: 'No human approval required',
        });

        paths.push({
          id: `${agentName}:INJECTION_TO_ACTION`,
          agent: agentName,
          rule_id: 'INJECTION_TO_ACTION',
          severity: finding.severity,
          summary: `Untrusted input in ${inputOwner} reaches ungated ${targetCap} on ${sinkOwner}.`,
          nodes: Array.from(new Set([...inputPath, ...targetPath])),
          steps,
        });
      } else if (finding.id === 'CREDENTIAL_ACCESS' && finding.severity === 'critical') {
        const outPath = findDelegationPathToCap(agentName, 'external_comm', capByAgent, true) || [agentName];
        const outOwner = outPath[outPath.length - 1];
        const credScopes = ctx.ownMap.get('credentials')?.scopes || [];
        const outScopes = capByAgent.get(outOwner)?.ownMap.get('external_comm')?.ungatedScopes || [];

        const steps = [
          {
            step: 1,
            actor: agentName,
            action: `Reads secrets via ${credScopes.join(', ')}`,
            detail: 'Credential exposure',
          },
        ];
        const nextStep = appendDelegationSteps(steps, outPath, 2);
        steps.push({
          step: nextStep,
          actor: outOwner,
          action: `Transmits credentials externally via ${outScopes.join(', ')}`,
          detail: 'Ungated outbound channel',
        });

        paths.push({
          id: `${agentName}:CREDENTIAL_ACCESS`,
          agent: agentName,
          rule_id: 'CREDENTIAL_ACCESS',
          severity: finding.severity,
          summary: `Credentials read by ${agentName} can leave ungated via ${outOwner}.`,
          nodes: Array.from(new Set([agentName, ...outPath])),
          steps,
        });
      } else if (finding.id === 'DELEGATION_ESCALATION') {
        let escalatedPath = null;
        let escalatedCap = null;
        for (const cap of HIGH_IMPACT_CAPABILITIES) {
          const eff = ctx.effectiveMap.get(cap);
          if (eff && eff.delegated && (!ctx.ownMap.has(cap) || (!ctx.ownMap.get(cap).ungated && eff.ungated))) {
            const candidate = findDelegationPathToCap(agentName, cap, capByAgent, eff.ungated);
            if (candidate && candidate.length > 1) {
              escalatedPath = candidate;
              escalatedCap = cap;
              break;
            }
          }
        }
        if (!escalatedPath) continue;

        const sinkOwner = escalatedPath[escalatedPath.length - 1];
        const sinkScopes = capByAgent.get(sinkOwner)?.ownMap.get(escalatedCap)?.scopes || [];
        const steps = [];
        const nextStep = appendDelegationSteps(steps, escalatedPath, 1);
        steps.push({
          step: nextStep,
          actor: sinkOwner,
          action: `Exercises escalated "${escalatedCap}" scopes (${sinkScopes.join(', ')})`,
          detail: `Inherited by ${agentName} via ${escalatedPath[1]}`,
        });

        paths.push({
          id: `${agentName}:DELEGATION_ESCALATION`,
          agent: agentName,
          rule_id: 'DELEGATION_ESCALATION',
          severity: finding.severity,
          summary: `${agentName} escalates to ${escalatedCap} along ${escalatedPath.join(' -> ')}.`,
          nodes: escalatedPath,
          steps,
        });
      }
    }
  }

  return paths;
}
