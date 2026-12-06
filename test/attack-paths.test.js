import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { validatePolicy } from '../src/validate.js';
import { analyzeCapabilities } from '../src/capabilities.js';
import { evaluateAgentRules } from '../src/rules.js';
import { traceAttackPaths } from '../src/attack-paths.js';

describe('attack-path tracer', () => {
  it('traces multi-hop delegation exploit chains for trifecta and injection-to-action', () => {
    const policy = validatePolicy({
      agents: [
        { name: 'inbox', scopes: ['email.read'], delegates_to: ['relay'] },
        { name: 'relay', scopes: ['files.read'], delegates_to: ['payer'] },
        { name: 'payer', scopes: ['payments.send', 'email.send'] },
      ],
    });
    const capByAgent = analyzeCapabilities(policy);
    const results = policy.agents.map((a) => ({
      name: a.name,
      findings: evaluateAgentRules(capByAgent.get(a.name)),
    }));

    const paths = traceAttackPaths(policy, capByAgent, results);
    const trifecta = paths.find((p) => p.id === 'inbox:LETHAL_TRIFECTA');
    assert.ok(trifecta);
    assert.deepEqual(trifecta.nodes, ['inbox', 'relay', 'payer']);
    assert.ok(trifecta.steps.length >= 3);

    const inj = paths.find((p) => p.id === 'inbox:INJECTION_TO_ACTION');
    assert.ok(inj);
    assert.deepEqual(inj.nodes, ['inbox', 'relay', 'payer']);
  });
});
