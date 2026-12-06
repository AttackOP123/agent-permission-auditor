import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { KNOWN_SCOPES } from '../src/scopes.js';
import { audit } from '../src/engine.js';
import { ValidationError } from '../src/validate.js';

function createRng(seed) {
  let state = seed >>> 0;
  return () => {
    state = (state * 1664525 + 1013904223) >>> 0;
    return state / 0x100000000;
  };
}

describe('deterministic property & fuzz tests', () => {
  it('handles 120 randomized multi-agent policies with cycles, wildcards, and prototype keys safely', () => {
    const rand = createRng(0xdecafbad);
    const scopePool = [...KNOWN_SCOPES, '*', 'files.*', 'email.all', 'unknown.custom', '__proto__'];

    for (let trial = 0; trial < 120; trial += 1) {
      const agentCount = 1 + Math.floor(rand() * 20);
      const names = Array.from({ length: agentCount }, (_, i) => `agent-${trial}-${i}`);
      const agents = names.map((name, idx) => {
        const scopeCount = Math.floor(rand() * 8);
        const scopes = Array.from(
          { length: scopeCount },
          () => scopePool[Math.floor(rand() * scopePool.length)]
        );
        const delegates = [];
        for (let d = 0; d < 2; d += 1) {
          const target = names[Math.floor(rand() * names.length)];
          if (target !== name && !delegates.includes(target)) {
            delegates.push(target);
          }
        }
        return {
          name,
          scopes,
          requires_approval: rand() < 0.3 ? true : rand() < 0.5 ? scopes.slice(0, 1) : false,
          spend_limit_per_day: rand() < 0.4 ? null : Math.floor(rand() * 1000),
          scope_expiry_days: rand() < 0.4 ? null : 1 + Math.floor(rand() * 180),
          audit_log: rand() < 0.5,
          third_party_sharing: rand() < 0.3,
          data_retention_days: rand() < 0.4 ? null : Math.floor(rand() * 365),
          delegates_to: delegates,
          ...(idx === 0 ? { extraIgnored: { nested: trial } } : {}),
        };
      });

      const policy = { owner: `org-${trial}`, agents };
      const snapshot = JSON.stringify(policy);

      const report = audit(policy);
      assert.equal(JSON.stringify(policy), snapshot);
      assert.ok(report.summary.overall_score >= 0 && report.summary.overall_score <= 100);
      assert.ok(report.summary.projected_score <= report.summary.overall_score);
      assert.ok(report.summary.split_score <= report.summary.overall_score);
      assert.equal(({}).polluted, undefined);
    }
  });

  it('rejects malformed randomized inputs strictly with ValidationError and stays fast at 50-agent scale', () => {
    const rand = createRng(0x12345678);
    const badInputs = [
      null,
      42,
      [],
      'not json',
      '{"agents": "nope"}',
      { agents: [{ name: '' }] },
      { agents: [{ name: 'a', delegates_to: ['a'] }] },
      { agents: [{ name: 'a', spend_limit_per_day: -10 }] },
      { agents: [{ name: 'a', scope_expiry_days: 1.25 }] },
    ];

    for (const bad of badInputs) {
      assert.throws(() => audit(bad), (err) => err instanceof ValidationError);
    }

    // 50-agent dense cyclic graph benchmark
    const names = Array.from({ length: 50 }, (_, i) => `node-${i}`);
    const dense = {
      agents: names.map((name, i) => ({
        name,
        scopes: [KNOWN_SCOPES[i % KNOWN_SCOPES.length], KNOWN_SCOPES[(i + 5) % KNOWN_SCOPES.length]],
        delegates_to: [names[(i + 1) % 50], names[(i + 7) % 50]].filter((t) => t !== name && rand() >= 0),
      })),
    };

    const start = performance.now();
    const report = audit(dense);
    const elapsedMs = performance.now() - start;
    assert.equal(report.summary.agents, 50);
    assert.ok(elapsedMs < 500, `Expected 50-agent audit < 500ms, got ${elapsedMs.toFixed(1)}ms`);
  });
});
