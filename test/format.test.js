import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { audit } from '../src/engine.js';
import { toMarkdown, toSarif, toText } from '../src/format.js';

describe('report formatters', () => {
  it('renders plain text and markdown reports with scores, findings, checklist, and policy', () => {
    const report = audit({
      owner: 'Security Ops',
      agents: [
        {
          name: 'mailer',
          scopes: ['email.read', 'email.send', 'files.*'],
        },
      ],
    });

    const text = toText(report);
    assert.match(text, /AGENT PERMISSION AUDIT REPORT/);
    assert.match(text, /Owner: Security Ops/);
    assert.match(text, /LETHAL_TRIFECTA/);
    assert.match(text, /Remediation Checklist/);
    assert.match(text, /Removed Scopes/);

    const md = toMarkdown(report);
    assert.match(md, /^# Agent Permission Audit Report/);
    assert.match(md, /Projected Risk \(Suggested Policy\):/);
    assert.match(md, /## Suggested Tighter Policy/);
    assert.match(md, /```json/);
  });

  it('renders clean reports with minimal rating cleanly', () => {
    const report = audit({
      agents: [
        {
          name: 'clean-agent',
          scopes: ['calendar.read'],
          scope_expiry_days: 14,
          audit_log: true,
        },
      ],
    });

    const text = toText(report);
    assert.match(text, /0\/100 \(MINIMAL\)/);
    assert.match(text, /No actions required\./);

    const md = toMarkdown(report);
    assert.match(md, /_No findings\._/);
    assert.match(md, /No remediation actions required\./);
  });

  it('renders SARIF v2.1.0 output with rules, levels, and locations', () => {
    const report = audit({
      agents: [{ name: 'risky', scopes: ['email.read', 'email.send'] }],
    });
    const sarif = toSarif(report, 'examples/risky.json');
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs.length, 1);
    assert.ok(sarif.runs[0].tool.driver.rules.length > 0);
    assert.ok(sarif.runs[0].results.some((r) => r.ruleId === 'LETHAL_TRIFECTA' && r.level === 'error'));
  });

  it('formats baseline comparison deltas with resolved and newly added findings', () => {
    const safer = audit({ agents: [{ name: 'worker', scopes: ['calendar.read'], scope_expiry_days: 30, audit_log: true }] });
    const risky = audit({ agents: [{ name: 'worker', scopes: ['email.read', 'email.send'] }] });
    risky.baseline_comparison = {
      score_before: safer.summary.overall_score,
      score_after: risky.summary.overall_score,
      score_delta: risky.summary.overall_score - safer.summary.overall_score,
      rating_before: safer.summary.rating,
      rating_after: risky.summary.rating,
      resolved: [{ agent: 'old', id: 'NO_EXPIRY' }],
      added: [risky.agents[0].findings[0]],
      unchanged: [],
    };
    const text = toText(risky);
    assert.match(text, /Baseline Comparison/);
    assert.match(text, /\[RESOLVED\] old \(NO_EXPIRY\)/);
    assert.match(text, /\[NEW CRITICAL\]/);
  });
});
