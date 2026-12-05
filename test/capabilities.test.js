import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { validatePolicy } from '../src/validate.js';
import { analyzeCapabilities } from '../src/capabilities.js';

describe('analyzeCapabilities', () => {
  it('tracks own gated vs ungated capabilities for boolean and scope-list approvals', () => {
    const policy = validatePolicy({
      agents: [
        {
          name: 'partial',
          scopes: ['files.write', 'files.delete'],
          requires_approval: ['files.write'],
        },
        {
          name: 'full',
          scopes: ['files.delete', 'payments.send'],
          requires_approval: true,
        },
      ],
    });

    const analyzed = analyzeCapabilities(policy);
    const partialDestructive = analyzed.get('partial').ownMap.get('destructive');
    assert.equal(partialDestructive.ungated, true);
    assert.deepEqual(Array.from(partialDestructive.ungatedScopes), ['files.delete']);

    const fullDestructive = analyzed.get('full').ownMap.get('destructive');
    assert.equal(fullDestructive.ungated, false);
    assert.deepEqual(Array.from(fullDestructive.ungatedScopes), []);
  });

  it('resolves transitive delegation and records the first hop', () => {
    const policy = validatePolicy({
      agents: [
        { name: 'entry', scopes: ['email.read'], delegates_to: ['middle'] },
        { name: 'middle', scopes: ['files.read'], delegates_to: ['vault'] },
        { name: 'vault', scopes: ['payments.send'] },
      ],
    });

    const analyzed = analyzeCapabilities(policy);
    const entryEff = analyzed.get('entry').effectiveMap;

    assert.equal(entryEff.has('money'), true);
    const money = entryEff.get('money');
    assert.equal(money.own, false);
    assert.equal(money.delegated, true);
    assert.equal(money.ungated, true);
    assert.deepEqual(Array.from(money.firstHops), ['middle']);
    assert.deepEqual(Array.from(money.sources), ['vault']);
  });

  it('handles delegation cycles safely and reports cycle paths', () => {
    const policy = validatePolicy({
      agents: [
        { name: 'A', scopes: ['email.read'], delegates_to: ['B'] },
        { name: 'B', scopes: ['files.read'], delegates_to: ['C'] },
        { name: 'C', scopes: ['payments.send'], delegates_to: ['A'] },
        { name: 'D', scopes: ['web.browse'], delegates_to: ['A'] },
      ],
    });

    const analyzed = analyzeCapabilities(policy);
    assert.deepEqual(analyzed.get('A').cycle, ['A', 'B', 'C', 'A']);
    assert.deepEqual(analyzed.get('B').cycle, ['B', 'C', 'A', 'B']);
    assert.deepEqual(analyzed.get('C').cycle, ['C', 'A', 'B', 'C']);
    assert.equal(analyzed.get('D').cycle, null);
    assert.equal(analyzed.get('D').effectiveMap.has('money'), true);
  });
});
