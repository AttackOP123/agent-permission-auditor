import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { readFileSync } from 'node:fs';
import { audit } from '../src/engine.js';
import { MAX_INPUT_BYTES } from '../src/validate.js';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT, 'bin', 'audit.js');
const RISKY_PATH = path.join(ROOT, 'examples', 'risky.json');
const SAFER_PATH = path.join(ROOT, 'examples', 'safer.json');

async function runCli(args) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [CLI_PATH, ...args]);
    return { code: 0, stdout, stderr };
  } catch (err) {
    return { code: err.code ?? 1, stdout: err.stdout ?? '', stderr: err.stderr ?? '' };
  }
}

describe('example policies and CLI', () => {
  it('audits examples/risky.json as critical and examples/safer.json as minimal with 0 findings', () => {
    const riskyReport = audit(readFileSync(RISKY_PATH, 'utf8'));
    assert.equal(riskyReport.summary.rating, 'critical');
    assert.ok(riskyReport.summary.overall_score >= 80);
    assert.ok(riskyReport.summary.projected_score < riskyReport.summary.overall_score);

    const saferReport = audit(readFileSync(SAFER_PATH, 'utf8'));
    assert.equal(saferReport.summary.rating, 'minimal');
    assert.equal(saferReport.summary.overall_score, 0);
    assert.equal(saferReport.summary.findings, 0);
  });

  it('exits 0 on safer example and 1 when findings meet --fail-on threshold', async () => {
    const ok = await runCli([SAFER_PATH, '--fail-on', 'low']);
    assert.equal(ok.code, 0);
    assert.match(ok.stdout, /MINIMAL/);

    const fail = await runCli([RISKY_PATH, '--fail-on', 'high', '--format', 'json']);
    assert.equal(fail.code, 1);
    const parsed = JSON.parse(fail.stdout);
    assert.equal(parsed.summary.rating, 'critical');

    const md = await runCli([RISKY_PATH, '--format', 'markdown']);
    assert.equal(md.code, 0);
    assert.match(md.stdout, /^# Agent Permission Audit Report/);

    const sarif = await runCli([RISKY_PATH, '--format', 'sarif']);
    assert.equal(sarif.code, 0);
    const sarifJson = JSON.parse(sarif.stdout);
    assert.equal(sarifJson.version, '2.1.0');
    assert.ok(sarifJson.runs[0].results.length > 0);

    const compared = await runCli([SAFER_PATH, '--baseline', RISKY_PATH]);
    assert.equal(compared.code, 0);
    assert.match(compared.stdout, /Baseline Comparison/);
    assert.match(compared.stdout, /\[-89\]/);

    const rules = await runCli(['--list-rules']);
    assert.equal(rules.code, 0);
    assert.match(rules.stdout, /LETHAL_TRIFECTA/);
    assert.match(rules.stdout, /DELEGATION_CYCLE/);

    const initCi = await runCli(['--init-ci']);
    assert.equal(initCi.code, 0);
    assert.match(initCi.stdout, /upload-sarif/);

    const tempDir = await mkdtemp(path.join(tmpdir(), 'apa-cli-import-'));
    try {
      const mcpFile = path.join(tempDir, 'mcp.json');
      await writeFile(
        mcpFile,
        JSON.stringify({ mcpServers: { gmail: { command: 'npx', args: ['gmail'] }, fetch: { command: 'npx', args: ['fetch'] } } }),
        'utf8'
      );
      const mcpRes = await runCli([mcpFile, '--import', 'auto', '--format', 'json']);
      assert.equal(mcpRes.code, 0);
      const parsedMcp = JSON.parse(mcpRes.stdout);
      assert.equal(parsedMcp.summary.rating, 'critical');
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }

    for (const preset of ['healthcare-triage.json', 'devops-coder.json', 'enterprise-mesh.json']) {
      const presetReport = audit(readFileSync(path.join(ROOT, 'examples', preset), 'utf8'));
      assert.equal(presetReport.summary.rating, 'critical');
      assert.equal(presetReport.summary.split_score, 0);
    }
  });

  it('exits 2 on bad usage, missing file, invalid policy, and oversized file', async () => {
    const noArgs = await runCli([]);
    assert.equal(noArgs.code, 2);

    const badFlag = await runCli([SAFER_PATH, '--format', 'xml']);
    assert.equal(badFlag.code, 2);

    const missing = await runCli([path.join(ROOT, 'examples', 'does-not-exist.json')]);
    assert.equal(missing.code, 2);

    const tempDir = await mkdtemp(path.join(tmpdir(), 'apa-cli-test-'));
    try {
      const invalidFile = path.join(tempDir, 'bad.json');
      await writeFile(invalidFile, '{"agents": [{"name": ""}]}', 'utf8');
      const invalidRes = await runCli([invalidFile]);
      assert.equal(invalidRes.code, 2);

      const bigFile = path.join(tempDir, 'big.json');
      await writeFile(bigFile, ' '.repeat(MAX_INPUT_BYTES + 10), 'utf8');
      const bigRes = await runCli([bigFile]);
      assert.equal(bigRes.code, 2);
      assert.match(bigRes.stderr, /exceeds/);
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });
});
