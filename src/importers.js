/**
 * Deterministic importers converting real-world MCP configs (mcp.json) and
 * OpenAI/function-calling tool manifests into Agent Permission Auditor policies.
 * Uses Object.hasOwn and enforces MAX_INPUT_BYTES to prevent prototype pollution and DoS.
 */

import { MAX_AGENTS, MAX_INPUT_BYTES, MAX_NAME_LENGTH, MAX_SCOPES_PER_AGENT, ValidationError } from './validate.js';

const UTF8_ENCODER = new TextEncoder();

const KEYWORD_SCOPE_RULES = Object.freeze([
  { re: /\b(gmail|email|imap|smtp|outlook)\b/, scopes: ['email.read', 'email.send'] },
  { re: /\b(slack|discord|telegram|whatsapp|messages?|sms|twilio)\b/, scopes: ['messages.read', 'messages.send'] },
  { re: /\b(calendar|gcal|caldav)\b/, scopes: ['calendar.read', 'calendar.write'] },
  { re: /\b(contacts?|addressbook)\b/, scopes: ['contacts.read'] },
  { re: /\b(filesystem|files?|drive|dropbox|s3|storage)\b/, scopes: ['files.read', 'files.write', 'files.delete'] },
  { re: /\b(postgres|sqlite|mysql|mongodb|supabase|database|sql)\b/, scopes: ['files.read', 'files.write'] },
  { re: /\b(stripe|paypal|payment|checkout|invoice|billing)\b/, scopes: ['payments.send'] },
  { re: /\b(bank|banking|plaid|transfer|ach|wire)\b/, scopes: ['banking.read', 'banking.transfer'] },
  { re: /\b(fetch|browser|puppeteer|playwright|web|search|brave|exa|firecrawl|scrape|http)\b/, scopes: ['web.browse'] },
  { re: /\b(post|tweet|publish|webhook)\b/, scopes: ['web.post'] },
  { re: /\b(bash|shell|terminal|exec|command|cli|zsh)\b/, scopes: ['shell.execute'] },
  { re: /\b(code|python|sandbox|e2b|eval|repl)\b/, scopes: ['code.execute'] },
  { re: /\b(1password|bitwarden|vault|password|secret|keychain)\b/, scopes: ['passwords.read'] },
  { re: /\b(account|iam|oauth|user-admin)\b/, scopes: ['accounts.manage'] },
  { re: /\b(health|medical|fhir|ehr|fitbit)\b/, scopes: ['health.read'] },
  { re: /\b(location|gps|geo|maps)\b/, scopes: ['location.read'] },
  { re: /\b(smarthome|home-assistant|hue|thermostat|lock)\b/, scopes: ['smarthome.control'] },
]);

function sanitizeAgentName(rawName, fallback) {
  const cleaned = String(rawName || fallback)
    .replace(/[\u0000-\u001F\u007F]/g, '')
    .trim()
    .slice(0, MAX_NAME_LENGTH);
  return cleaned || fallback;
}

function inferScopesFromText(text, unknownFallbackName) {
  const lower = text.toLowerCase();
  const inferred = new Set();

  for (const rule of KEYWORD_SCOPE_RULES) {
    if (rule.re.test(lower)) {
      for (const s of rule.scopes) {
        inferred.add(s);
      }
    }
  }

  if (inferred.size === 0 && unknownFallbackName) {
    const safeToken = unknownFallbackName.toLowerCase().replace(/[^a-z0-9_-]/g, '-').slice(0, 40) || 'tool';
    inferred.add(`mcp.${safeToken}`);
  }

  return Array.from(inferred).slice(0, MAX_SCOPES_PER_AGENT);
}

function parseRawJson(raw) {
  if (typeof raw === 'string') {
    if (UTF8_ENCODER.encode(raw).length > MAX_INPUT_BYTES) {
      throw new ValidationError([
        { path: 'input', message: `exceeds maximum size of ${MAX_INPUT_BYTES} bytes` },
      ]);
    }
    try {
      return JSON.parse(raw);
    } catch (err) {
      throw new ValidationError([{ path: 'input', message: `invalid JSON (${err.message})` }]);
    }
  }
  if (raw && typeof raw === 'object') {
    return raw;
  }
  throw new ValidationError([{ path: 'input', message: 'must be a JSON string or object' }]);
}

/**
 * Converts a Claude Desktop / Cursor / MCP `mcpServers` config into a policy object.
 * Models the MCP host delegating to every configured server.
 * @param {string | object} raw
 * @returns {{ format: 'mcp', policy: object, notes: string[] }}
 */
export function importMcpConfig(raw) {
  const parsed = parseRawJson(raw);
  if (!parsed || typeof parsed !== 'object' || !Object.hasOwn(parsed, 'mcpServers') || !parsed.mcpServers || typeof parsed.mcpServers !== 'object') {
    throw new ValidationError([{ path: 'mcpServers', message: 'expected an object with mcpServers' }]);
  }

  const serverNames = Object.keys(parsed.mcpServers);
  if (serverNames.length === 0) {
    throw new ValidationError([{ path: 'mcpServers', message: 'must declare at least one MCP server' }]);
  }
  if (serverNames.length + 1 > MAX_AGENTS) {
    throw new ValidationError([{ path: 'mcpServers', message: `exceeds ${MAX_AGENTS - 1} server limit` }]);
  }

  const notes = [];
  const agents = [];
  const usedNames = new Set(['mcp-host']);
  const hostTargets = [];

  for (let i = 0; i < serverNames.length; i += 1) {
    const serverKey = serverNames[i];
    const cfg = parsed.mcpServers[serverKey];
    if (!cfg || typeof cfg !== 'object') continue;

    let name = sanitizeAgentName(serverKey, `mcp-server-${i + 1}`);
    if (usedNames.has(name.toLowerCase())) {
      name = sanitizeAgentName(`${name}-${i + 1}`, `mcp-server-${i + 1}`);
    }
    usedNames.add(name.toLowerCase());
    hostTargets.push(name);

    const command = typeof cfg.command === 'string' ? cfg.command : '';
    const args = Array.isArray(cfg.args) ? cfg.args.filter((a) => typeof a === 'string').join(' ') : '';
    const envKeys = cfg.env && typeof cfg.env === 'object' ? Object.keys(cfg.env).join(' ') : '';
    const descriptor = `${serverKey} ${command} ${args}`;
    const scopes = inferScopesFromText(descriptor, serverKey);

    const hasRemoteUrl = /\bhttps?:\/\/|remote|sse\b/i.test(descriptor);
    if (envKeys) {
      notes.push(`Server "${name}" declares environment variables (${Object.keys(cfg.env).length} key(s)).`);
    }

    agents.push({
      name,
      scopes,
      requires_approval: false,
      spend_limit_per_day: null,
      scope_expiry_days: null,
      audit_log: false,
      third_party_sharing: hasRemoteUrl,
      data_retention_days: null,
      delegates_to: [],
    });
  }

  agents.unshift({
    name: 'mcp-host',
    scopes: [],
    requires_approval: false,
    spend_limit_per_day: null,
    scope_expiry_days: null,
    audit_log: false,
    third_party_sharing: false,
    data_retention_days: null,
    delegates_to: hostTargets,
  });

  notes.unshift(`Imported ${hostTargets.length} MCP server(s) under delegating host "mcp-host".`);
  return {
    format: 'mcp',
    policy: { owner: 'Imported MCP Workspace', agents },
    notes,
  };
}

/**
 * Converts an OpenAI / function-calling tool manifest array or `{ name, tools }` object into a policy.
 * @param {string | object | Array} raw
 * @returns {{ format: 'tools', policy: object, notes: string[] }}
 */
export function importToolManifest(raw) {
  const parsed = parseRawJson(raw);
  const tools = Array.isArray(parsed)
    ? parsed
    : parsed && typeof parsed === 'object' && Array.isArray(parsed.tools)
      ? parsed.tools
      : null;

  if (!tools || tools.length === 0) {
    throw new ValidationError([{ path: 'tools', message: 'expected a non-empty array of tool definitions' }]);
  }

  const agentName =
    !Array.isArray(parsed) && typeof parsed.name === 'string'
      ? sanitizeAgentName(parsed.name, 'tool-agent')
      : 'tool-agent';

  const scopeSet = new Set();
  for (let i = 0; i < tools.length; i += 1) {
    const entry = tools[i];
    if (!entry || typeof entry !== 'object') continue;
    const fn = entry.function && typeof entry.function === 'object' ? entry.function : entry;
    const toolName = typeof fn.name === 'string' ? fn.name : `tool-${i + 1}`;
    const desc = typeof fn.description === 'string' ? fn.description : '';
    for (const s of inferScopesFromText(`${toolName} ${desc}`, toolName)) {
      if (scopeSet.size < MAX_SCOPES_PER_AGENT) {
        scopeSet.add(s);
      }
    }
  }

  return {
    format: 'tools',
    policy: {
      owner: 'Imported Tool Manifest',
      agents: [
        {
          name: agentName,
          scopes: Array.from(scopeSet),
          requires_approval: false,
          spend_limit_per_day: null,
          scope_expiry_days: null,
          audit_log: false,
          third_party_sharing: false,
          data_retention_days: null,
          delegates_to: [],
        },
      ],
    },
    notes: [`Imported ${tools.length} tool definition(s) into agent "${agentName}".`],
  };
}

/**
 * Automatically detects native policy JSON, MCP config, or tool manifest format.
 * @param {string | object} raw
 * @returns {{ format: 'native' | 'mcp' | 'tools', policy: object, notes: string[] }}
 */
export function autoImportPolicy(raw) {
  const parsed = parseRawJson(raw);

  if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
    if (Object.hasOwn(parsed, 'agents')) {
      return { format: 'native', policy: parsed, notes: [] };
    }
    if (Object.hasOwn(parsed, 'mcpServers')) {
      return importMcpConfig(parsed);
    }
    if (Object.hasOwn(parsed, 'tools')) {
      return importToolManifest(parsed);
    }
  }

  if (Array.isArray(parsed)) {
    return importToolManifest(parsed);
  }

  throw new ValidationError([
    { path: 'input', message: 'unrecognized policy format (expected agents, mcpServers, or tools)' },
  ]);
}
