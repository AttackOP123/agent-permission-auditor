import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  validatePolicy,
  ValidationError,
  MAX_INPUT_BYTES,
  MAX_AGENTS,
  MAX_SCOPES_PER_AGENT,
} from '../src/validate.js';

describe('validatePolicy', () => {
  it('defaults missing safety settings to not protected and ignores unknown keys', () => {
    const policy = validatePolicy({
      unknownRoot: 'ignored',
      agents: [
        {
          name: 'assistant',
          scopes: ['email.read'],
          extraField: 123,
        },
      ],
    });

    assert.equal(policy.owner, 'default');
    assert.equal(policy.agents.length, 1);
    assert.deepEqual(policy.agents[0], {
      name: 'assistant',
      scopes: ['email.read'],
      requires_approval: false,
      spend_limit_per_day: null,
      scope_expiry_days: null,
      audit_log: false,
      third_party_sharing: false,
      data_retention_days: null,
      delegates_to: [],
    });
  });

  it('rejects bad, empty, too-long, duplicate (case-insensitive), and control-char names', () => {
    assert.throws(
      () =>
        validatePolicy({
          agents: [
            { name: '' },
            { name: 'a'.repeat(81) },
            { name: 'bad\nname' },
            { name: 'Alpha' },
            { name: 'alpha' },
          ],
        }),
      (err) => {
        assert.ok(err instanceof ValidationError);
        assert.equal(err.errors.length, 4);
        assert.match(err.message, /must not be empty/);
        assert.match(err.message, /at most 80 characters/);
        assert.match(err.message, /control characters/);
        assert.match(err.message, /duplicate agent name/);
        return true;
      }
    );
  });

  it('validates scopes, numbers, integers, and booleans strictly', () => {
    assert.throws(
      () =>
        validatePolicy({
          agents: [
            {
              name: 'bad-types',
              scopes: [123, '', 'ok.scope'],
              requires_approval: 'yes',
              spend_limit_per_day: -5,
              scope_expiry_days: 1.5,
              audit_log: 'true',
              third_party_sharing: 1,
              data_retention_days: -1,
            },
          ],
        }),
      (err) => {
        assert.ok(err instanceof ValidationError);
        assert.equal(err.errors.length, 8);
        return true;
      }
    );
  });

  it('rejects unknown delegation targets and self-delegation while normalizing case', () => {
    const ok = validatePolicy({
      agents: [
        { name: 'Inbox', delegates_to: ['finance'] },
        { name: 'Finance', scopes: ['banking.read'] },
      ],
    });
    assert.deepEqual(ok.agents[0].delegates_to, ['Finance']);

    assert.throws(
      () =>
        validatePolicy({
          agents: [
            { name: 'A', delegates_to: ['a', 'ghost'] },
          ],
        }),
      (err) => {
        assert.ok(err instanceof ValidationError);
        assert.equal(err.errors.length, 2);
        assert.match(err.message, /cannot delegate to itself/);
        assert.match(err.message, /unknown delegation target/);
        return true;
      }
    );
  });

  it('enforces 256 KB input size, 50 agent limit, and 40 scopes per agent limit', () => {
    const oversized = ' '.repeat(MAX_INPUT_BYTES + 1);
    assert.throws(
      () => validatePolicy(oversized),
      (err) => err instanceof ValidationError && /maximum size/.test(err.message)
    );

    const tooManyAgents = Array.from({ length: MAX_AGENTS + 1 }, (_, i) => ({
      name: `agent-${i}`,
    }));
    assert.throws(
      () => validatePolicy({ agents: tooManyAgents }),
      (err) => err instanceof ValidationError && /at most 50 agents/.test(err.message)
    );

    const tooManyScopes = Array.from({ length: MAX_SCOPES_PER_AGENT + 1 }, (_, i) => `s.${i}`);
    assert.throws(
      () => validatePolicy({ agents: [{ name: 'greedy', scopes: tooManyScopes }] }),
      (err) => err instanceof ValidationError && /at most 40 items/.test(err.message)
    );
  });

  it('rejects invalid JSON cleanly', () => {
    assert.throws(
      () => validatePolicy('{ not valid json'),
      (err) => err instanceof ValidationError && /invalid JSON/.test(err.message)
    );
  });

  it('is immune to __proto__ and constructor prototype pollution', () => {
    const payload = JSON.stringify({
      '__proto__': { polluted: true },
      'constructor': { prototype: { polluted: true } },
      owner: 'Alice',
      agents: [
        {
          name: 'safe',
          '__proto__': { admin: true },
          scopes: ['email.read'],
        },
      ],
    });

    const result = validatePolicy(payload);
    assert.equal(({}).polluted, undefined);
    assert.equal(({}).admin, undefined);
    assert.equal(result.owner, 'Alice');
    assert.equal(result.agents[0].admin, undefined);
  });

  it('collects all problems across multiple agents into one ValidationError', () => {
    assert.throws(
      () =>
        validatePolicy({
          owner: 'bad\u0007owner',
          agents: [
            { name: '', audit_log: 'no' },
            { name: 'ok', delegates_to: ['missing'], scope_expiry_days: 0 },
          ],
        }),
      (err) => {
        assert.ok(err instanceof ValidationError);
        assert.equal(err.errors.length, 5);
        return true;
      }
    );

    const circular = { agents: [{ name: 'loop', scopes: [] }] };
    circular.self = circular;
    assert.throws(
      () => validatePolicy(circular),
      (err) => err instanceof ValidationError && /circular/i.test(err.message)
    );

    assert.throws(
      () => validatePolicy({ agents: [{ name: 'bad-list', scopes: 'not-an-array', delegates_to: ['a\u0001b'] }] }),
      (err) => err instanceof ValidationError && err.errors.length === 2
    );
  });
});
