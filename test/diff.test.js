import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { validatePolicy } from '../src/validate.js';
import { analyzeCapabilities } from '../src/capabilities.js';
import { audit } from '../src/engine.js';
import { diffPolicies, buildDelegationGraph, compareReports } from '../src/diff.js';

describe('policy diff, delegation graph, and report comparison', () => {
  it('computes field-level changes between current and suggested policy', () => {
    const current = validatePolicy({
      agents: [
        { name: 'mailer', scopes: ['email.send', 'files.*'] },
      ],
    });
    const report = audit(current);
    const diffs = diffPolicies(current, validatePolicy(report.recommendations.suggested_policy));

    assert.equal(diffs.length, 1);
    assert.equal(diffs[0].agent, 'mailer');
    const fields = diffs[0].changes.map((c) => c.field);
    assert.deepEqual(fields, [
      'scopes',
      'requires_approval',
      'scope_expiry_days',
      'audit_log',
      'data_retention_days',
    ]);
  });

  it('builds explicit delegation graph with inherited capabilities and cycle markers', () => {
    const policy = validatePolicy({
      agents: [
        { name: 'a', scopes: ['email.read'], delegates_to: ['b'] },
        { name: 'b', scopes: ['payments.send'], delegates_to: ['a'] },
      ],
    });
    const capMap = analyzeCapabilities(policy);
    const graph = buildDelegationGraph(policy, capMap);

    assert.equal(graph.length, 2);
    assert.equal(graph[0].from, 'a');
    assert.equal(graph[0].to, 'b');
    assert.equal(graph[0].cycle, true);
    assert.ok(graph[0].inherited_capabilities.some((c) => c.includes('money')));
  });

  it('compares baseline and current reports to identify resolved and added findings', () => {
    const risky = audit({
      agents: [{ name: 'bot', scopes: ['email.read', 'email.send', 'files.*'] }],
    });
    const hardened = audit(risky.recommendations.suggested_policy);

    const cmp = compareReports(risky, hardened);
    assert.ok(cmp.score_delta < 0);
    assert.ok(cmp.resolved.length > 0);
    assert.ok(cmp.resolved.some((f) => f.id === 'BROAD_SCOPE'));
  });
});
