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
    const tempDir = await mkdtemp(path.join(tmpdir(), 'apa-cli-import-'));
    try {
      const mcpFile = path.join(tempDir, 'mcp.json');
      await writeFile(
        mcpFile,
        JSON.stringify({ mcpServers: { gmail: { command: 'npx', args: ['gmail'] }, fetch: { command: 'npx', args: ['fetch'] } } }),
        'utf8'
      );

      const [ok, fail, md, sarif, compared, rules, initCi, mcpRes] = await Promise.all([
        runCli([SAFER_PATH, '--fail-on', 'low']),
        runCli([RISKY_PATH, '--fail-on', 'high', '--format', 'json']),
        runCli([RISKY_PATH, '--format', 'markdown']),
        runCli([RISKY_PATH, '--format', 'sarif']),
        runCli([SAFER_PATH, '--baseline', RISKY_PATH]),
        runCli(['--list-rules']),
        runCli(['--init-ci']),
        runCli([mcpFile, '--import', 'auto', '--format', 'json']),
      ]);

      assert.equal(ok.code, 0);
      assert.match(ok.stdout, /MINIMAL/);

      assert.equal(fail.code, 1);
      assert.equal(JSON.parse(fail.stdout).summary.rating, 'critical');

      assert.equal(md.code, 0);
      assert.match(md.stdout, /^# Agent Permission Audit Report/);

      assert.equal(sarif.code, 0);
      const sarifJson = JSON.parse(sarif.stdout);
      assert.equal(sarifJson.version, '2.1.0');
      assert.ok(sarifJson.runs[0].results.length > 0);

      assert.equal(compared.code, 0);
      assert.match(compared.stdout, /Baseline Comparison/);
      assert.match(compared.stdout, /\[-89\]/);

      assert.equal(rules.code, 0);
      assert.match(rules.stdout, /LETHAL_TRIFECTA/);
      assert.match(rules.stdout, /DELEGATION_CYCLE/);

      assert.equal(initCi.code, 0);
      assert.match(initCi.stdout, /upload-sarif/);

      assert.equal(mcpRes.code, 0);
      assert.equal(JSON.parse(mcpRes.stdout).summary.rating, 'critical');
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
    const tempDir = await mkdtemp(path.join(tmpdir(), 'apa-cli-test-'));
    try {
      const invalidFile = path.join(tempDir, 'bad.json');
      await writeFile(invalidFile, '{"agents": [{"name": ""}]}', 'utf8');

      const bigFile = path.join(tempDir, 'big.json');
      await writeFile(bigFile, ' '.repeat(MAX_INPUT_BYTES + 10), 'utf8');

      const [noArgs, badFlag, badFailOn, badImport, missingBaseline, eqJson, missing, invalidRes, bigRes] =
        await Promise.all([
          runCli([]),
          runCli([SAFER_PATH, '--format', 'xml']),
          runCli([SAFER_PATH, '--fail-on=extreme']),
          runCli([SAFER_PATH, '--import=unknown']),
          runCli([SAFER_PATH, '--baseline']),
          runCli([SAFER_PATH, '--format=json']),
          runCli([path.join(ROOT, 'examples', 'does-not-exist.json')]),
          runCli([invalidFile]),
          runCli([bigFile]),
        ]);

      assert.equal(noArgs.code, 2);
      assert.equal(badFlag.code, 2);
      assert.equal(badFailOn.code, 2);
      assert.equal(badImport.code, 2);
      assert.equal(missingBaseline.code, 2);
      assert.equal(eqJson.code, 0);
      assert.equal(JSON.parse(eqJson.stdout).summary.overall_score, 0);
      assert.equal(missing.code, 2);
      assert.equal(invalidRes.code, 2);
      assert.equal(bigRes.code, 2);
      assert.match(bigRes.stderr, /exceeds/);
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });
});
