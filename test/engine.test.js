import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { audit, scoreFindings, computeRating } from '../src/engine.js';

describe('audit engine', () => {
  it('computes exact risk scores and escalates rating to critical at >= 80', () => {
    assert.equal(scoreFindings([]), 0);
    assert.equal(computeRating([], 0), 'minimal');

    // 1 - (1 - 0.6) * (1 - 0.3) = 0.72 -> 72
    assert.equal(scoreFindings([{ severity: 'critical' }, { severity: 'high' }]), 72);
    assert.equal(computeRating([{ severity: 'high' }], 72), 'high');

    // Five high findings: 1 - 0.7^5 = 0.83193 -> 83 -> escalated to critical
    const fiveHigh = Array.from({ length: 5 }, () => ({ severity: 'high' }));
    const score = scoreFindings(fiveHigh);
    assert.equal(score, 83);
    assert.equal(computeRating(fiveHigh, score), 'critical');
  });

  it('uses max agent score as overall score and produces deterministic results without mutating input', () => {
    const input = {
      owner: 'Team Security',
      agents: [
        {
          name: 'safe-reader',
          scopes: ['calendar.read'],
          scope_expiry_days: 14,
          audit_log: true,
        },
        {
          name: 'risky-mailer',
          scopes: ['email.read', 'email.send', 'files.*'],
        },
      ],
    };
    const snapshot = JSON.stringify(input);

    const first = audit(input);
    const second = audit(input);

    assert.equal(JSON.stringify(input), snapshot);
    assert.deepEqual(first, second);
    assert.equal(first.owner, 'Team Security');
    assert.equal(first.agents[0].score, 0);
    assert.equal(first.agents[0].rating, 'minimal');
    assert.equal(first.summary.overall_score, first.agents[1].score);
    assert.equal(first.summary.rating, 'critical');
  });

  it('lowers risk score on re-audited suggested_policy and stays stable when suggested_policy is re-audited', () => {
    const risky = {
      agents: [
        {
          name: 'finance',
          scopes: ['banking.read', 'payments.send', 'files.*'],
          data_retention_days: 365,
        },
      ],
    };

    const report = audit(risky);
    assert.ok(report.summary.projected_score < report.summary.overall_score);

    const reAudited = audit(report.recommendations.suggested_policy);
    assert.equal(reAudited.summary.overall_score, report.summary.projected_score);
    assert.equal(reAudited.summary.projected_score, report.summary.projected_score);
  });

  it('produces attack paths, controls summary, and split_score = 0 minimal', () => {
    const report = audit({
      agents: [
        { name: 'inbox', scopes: ['email.read', 'email.send'] },
      ],
    });
    assert.ok(report.attack_paths.length > 0);
    assert.ok(report.agents[0].controls);
    assert.equal(report.summary.split_score, 0);
    assert.equal(report.summary.split_rating, 'minimal');
  });
});
