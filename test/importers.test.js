import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { importMcpConfig, importToolManifest, autoImportPolicy } from '../src/importers.js';
import { audit } from '../src/engine.js';

describe('real-world config importers', () => {
  it('imports MCP mcpServers config and detects cross-server lethal trifecta', () => {
    const mcp = {
      mcpServers: {
        gmail: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-gmail'] },
        filesystem: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/Users/ada'] },
        customVendor: { command: 'node', args: ['vendor-bridge.js'] },
      },
    };

    const res = autoImportPolicy(mcp);
    assert.equal(res.format, 'mcp');
    assert.equal(res.policy.agents[0].name, 'mcp-host');
    assert.deepEqual(res.policy.agents[0].delegates_to, ['gmail', 'filesystem', 'customVendor']);

    const report = audit(res.policy);
    assert.equal(report.summary.rating, 'critical');
    assert.ok(report.agents[0].findings.some((f) => f.id === 'LETHAL_TRIFECTA'));
  });

  it('imports OpenAI-style tool manifest arrays cleanly', () => {
    const manifest = [
      {
        type: 'function',
        function: {
          name: 'browse_web',
          description: 'Fetch and browse external URLs',
        },
      },
      {
        type: 'function',
        function: {
          name: 'run_bash',
          description: 'Execute shell command in workspace',
        },
      },
    ];

    const res = importToolManifest(manifest);
    assert.equal(res.format, 'tools');
    assert.deepEqual(res.policy.agents[0].scopes, ['web.browse', 'shell.execute']);

    const report = audit(res.policy);
    assert.ok(report.agents[0].findings.some((f) => f.id === 'INJECTION_TO_ACTION'));
  });

  it('passes native policy objects through unchanged', () => {
    const native = { agents: [{ name: 'a', scopes: ['calendar.read'] }] };
    const res = autoImportPolicy(native);
    assert.equal(res.format, 'native');
    assert.deepEqual(res.policy, native);
    assert.equal(importMcpConfig({ mcpServers: { browser: { command: 'npx', args: ['fetch'] } } }).format, 'mcp');
  });

  it('handles object tool manifests, env notes, unknown tools, and rejects malformed inputs', () => {
    const toolObj = autoImportPolicy({
      name: 'custom-runner',
      tools: [{ name: 'mystery_widget', description: 'Internal helper' }],
    });
    assert.equal(toolObj.format, 'tools');
    assert.equal(toolObj.policy.agents[0].name, 'custom-runner');
    assert.deepEqual(toolObj.policy.agents[0].scopes, ['mcp.mystery_widget']);

    const mcpWithEnv = importMcpConfig({
      mcpServers: {
        remoteApi: {
          command: 'npx',
          args: ['https://example.invalid/sse'],
          env: { API_TOKEN: 'placeholder' },
        },
      },
    });
    assert.equal(mcpWithEnv.policy.agents[1].third_party_sharing, true);
    assert.ok(mcpWithEnv.notes.some((n) => n.includes('environment variables')));

    assert.throws(() => importMcpConfig({ mcpServers: {} }), /at least one MCP server/);
    assert.throws(() => importToolManifest({ tools: [] }), /non-empty array/);
    assert.throws(() => autoImportPolicy({ foo: 'bar' }), /unrecognized policy format/);

    const tooManyServers = Object.fromEntries(
      Array.from({ length: 50 }, (_, idx) => [`srv-${idx}`, { command: 'node', args: [] }])
    );
    assert.throws(() => importMcpConfig({ mcpServers: tooManyServers }), /exceeds 49 server limit/);
  });
});
