import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { audit } from '../src/engine.js';
import { toMarkdown, toText } from '../src/format.js';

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
});
