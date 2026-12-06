/**
 * Scope-to-capability catalog and wildcard expansion helpers.
 * Uses Object.hasOwn for all catalog lookups to avoid prototype pollution.
 */

export const CAPABILITIES = Object.freeze([
  'private_data',
  'untrusted_input',
  'external_comm',
  'money',
  'destructive',
  'credentials',
  'execute',
  'physical',
]);

export const ACTION_CAPABILITIES = Object.freeze(
  new Set(['money', 'destructive', 'credentials', 'execute', 'physical'])
);

export const HIGH_IMPACT_CAPABILITIES = Object.freeze(
  new Set(['money', 'destructive', 'credentials', 'execute', 'physical', 'external_comm'])
);

export const MONEY_SCOPES = Object.freeze(
  new Set(['banking.transfer', 'payments.send'])
);

export const HIGH_SENSITIVITY_SHARING_SCOPES = Object.freeze(
  new Set([
    'banking.read',
    'banking.transfer',
    'passwords.read',
    'accounts.manage',
    'health.read',
  ])
);

const RAW_CATALOG = {
  'email.read': { capabilities: ['private_data', 'untrusted_input'], sensitive: true },
  'email.send': { capabilities: ['external_comm'], sensitive: true },
  'calendar.read': { capabilities: ['private_data'], sensitive: true },
  'calendar.write': { capabilities: ['destructive'], sensitive: false },
  'contacts.read': { capabilities: ['private_data'], sensitive: true },
  'files.read': { capabilities: ['private_data'], sensitive: true },
  'files.write': { capabilities: ['destructive'], sensitive: false },
  'files.delete': { capabilities: ['destructive'], sensitive: true },
  'files.share': { capabilities: ['external_comm'], sensitive: true },
  'messages.read': { capabilities: ['private_data', 'untrusted_input'], sensitive: true },
  'messages.send': { capabilities: ['external_comm'], sensitive: true },
  'web.browse': { capabilities: ['untrusted_input'], sensitive: false },
  'web.post': { capabilities: ['external_comm'], sensitive: false },
  'code.execute': { capabilities: ['execute'], sensitive: true },
  'shell.execute': { capabilities: ['execute', 'destructive'], sensitive: true },
  'banking.read': { capabilities: ['private_data'], sensitive: true },
  'banking.transfer': { capabilities: ['money'], sensitive: true },
  'payments.send': { capabilities: ['money'], sensitive: true },
  'passwords.read': { capabilities: ['credentials'], sensitive: true },
  'accounts.manage': { capabilities: ['credentials', 'destructive'], sensitive: true },
  'health.read': { capabilities: ['private_data'], sensitive: true },
  'location.read': { capabilities: ['private_data'], sensitive: true },
  'smarthome.control': { capabilities: ['physical'], sensitive: true },
};

export const SCOPE_CATALOG = Object.freeze(
  Object.fromEntries(
    Object.entries(RAW_CATALOG).map(([scope, meta]) => [
      scope,
      Object.freeze({
        capabilities: Object.freeze([...meta.capabilities]),
        sensitive: meta.sensitive,
      }),
    ])
  )
);

export const KNOWN_SCOPES = Object.freeze(Object.keys(SCOPE_CATALOG));

const WILDCARD_RE = /^([a-z0-9_-]+)\.(?:\*|all)$/;

const WILDCARD_PREFIX_MAP = new Map();
const HIGH_IMPACT_SCOPE_SET = new Set();
const SENSITIVE_SCOPE_SET = new Set();

for (const [scope, meta] of Object.entries(SCOPE_CATALOG)) {
  const dotIdx = scope.indexOf('.');
  if (dotIdx > 0) {
    const prefix = scope.slice(0, dotIdx);
    if (!WILDCARD_PREFIX_MAP.has(prefix)) {
      WILDCARD_PREFIX_MAP.set(prefix, []);
    }
    WILDCARD_PREFIX_MAP.get(prefix).push(scope);
  }
  const isHigh = meta.capabilities.some((cap) => HIGH_IMPACT_CAPABILITIES.has(cap));
  if (isHigh) {
    HIGH_IMPACT_SCOPE_SET.add(scope);
  }
  if (meta.sensitive || isHigh) {
    SENSITIVE_SCOPE_SET.add(scope);
  }
}

for (const [prefix, scopes] of WILDCARD_PREFIX_MAP.entries()) {
  WILDCARD_PREFIX_MAP.set(prefix, Object.freeze(scopes));
}

/**
 * Checks whether a scope exists in the catalog safely.
 * @param {string} scope
 * @returns {boolean}
 */
export function isKnownScope(scope) {
  return typeof scope === 'string' && Object.hasOwn(SCOPE_CATALOG, scope);
}

/**
 * Checks whether a scope string uses a wildcard pattern (*, x.*, x.all).
 * @param {string} scope
 * @returns {boolean}
 */
export function isWildcardScope(scope) {
  if (typeof scope !== 'string') return false;
  return scope === '*' || WILDCARD_RE.test(scope);
}

/**
 * Returns frozen metadata for a concrete catalog scope, or null if unknown.
 * @param {string} scope
 * @returns {{ capabilities: readonly string[], sensitive: boolean } | null}
 */
export function getScopeMeta(scope) {
  if (!isKnownScope(scope)) return null;
  return SCOPE_CATALOG[scope];
}

/**
 * Expands a single scope (concrete, wildcard, or unknown) into concrete scopes.
 * Unknown scopes expand to an empty array.
 * @param {string} scope
 * @returns {{ scopes: string[], wildcard: boolean, unknown: boolean }}
 */
export function expandScope(scope) {
  if (typeof scope !== 'string') {
    return { scopes: [], wildcard: false, unknown: true };
  }

  if (scope === '*') {
    return { scopes: [...KNOWN_SCOPES], wildcard: true, unknown: false };
  }

  const match = WILDCARD_RE.exec(scope);
  if (match) {
    const matched = WILDCARD_PREFIX_MAP.get(match[1]) || [];
    return {
      scopes: [...matched],
      wildcard: true,
      unknown: matched.length === 0,
    };
  }

  if (isKnownScope(scope)) {
    return { scopes: [scope], wildcard: false, unknown: false };
  }

  return { scopes: [], wildcard: false, unknown: true };
}

/**
 * Returns true if a concrete scope grants any high-impact capability in O(1).
 * @param {string} scope
 * @returns {boolean}
 */
export function isHighImpactScope(scope) {
  return HIGH_IMPACT_SCOPE_SET.has(scope);
}

/**
 * Returns true if a concrete scope accesses sensitive data or high-impact actions in O(1).
 * @param {string} scope
 * @returns {boolean}
 */
export function isSensitiveScope(scope) {
  return SENSITIVE_SCOPE_SET.has(scope);
}
