/**
 * Allowlist-based input parser and validator for agent permission policies.
 * Immune to prototype pollution and collects all validation errors into one ValidationError.
 */

export const MAX_INPUT_BYTES = 256 * 1024;
export const MAX_AGENTS = 50;
export const MAX_SCOPES_PER_AGENT = 40;
export const MAX_NAME_LENGTH = 80;

// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_RE = /[\u0000-\u001F\u007F]/;
const UTF8_ENCODER = new TextEncoder();

export class ValidationError extends Error {
  /**
   * @param {Array<{ path: string, message: string }>} errors
   */
  constructor(errors) {
    const list = errors.map((e) => `${e.path}: ${e.message}`);
    super(`Validation failed (${errors.length} issue${errors.length === 1 ? '' : 's'}):\n- ${list.join('\n- ')}`);
    this.name = 'ValidationError';
    this.errors = Object.freeze(errors.map((e) => Object.freeze({ ...e })));
  }
}

function isPlainObject(value) {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function own(obj, key) {
  return Object.hasOwn(obj, key) ? obj[key] : undefined;
}

function hasControlChars(str) {
  return CONTROL_CHAR_RE.test(str);
}

function validateStringList(value, path, errors, maxItems = Infinity) {
  if (value === undefined) return [];
  if (!Array.isArray(value)) {
    errors.push({ path, message: 'must be an array of strings' });
    return [];
  }
  if (value.length > maxItems) {
    errors.push({ path, message: `must contain at most ${maxItems} items` });
  }
  const out = [];
  const seen = new Set();
  for (let i = 0; i < value.length; i += 1) {
    const item = value[i];
    const itemPath = `${path}[${i}]`;
    if (typeof item !== 'string') {
      errors.push({ path: itemPath, message: 'must be a string' });
      continue;
    }
    const trimmed = item.trim();
    if (trimmed.length === 0) {
      errors.push({ path: itemPath, message: 'must not be empty' });
      continue;
    }
    if (hasControlChars(trimmed)) {
      errors.push({ path: itemPath, message: 'must not contain control characters' });
      continue;
    }
    if (!seen.has(trimmed)) {
      seen.add(trimmed);
      out.push(trimmed);
    }
  }
  return out;
}

function validateBoolean(value, path, defaultValue, errors) {
  if (value === undefined) return defaultValue;
  if (typeof value !== 'boolean') {
    errors.push({ path, message: 'must be a boolean' });
    return defaultValue;
  }
  return value;
}

function validateNullableNonNegativeNumber(value, path, errors) {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
    errors.push({ path, message: 'must be a finite non-negative number or null' });
    return null;
  }
  return value;
}

function validateNullableInteger(value, path, minValue, errors) {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'number' || !Number.isInteger(value) || value < minValue) {
    errors.push({ path, message: `must be an integer >= ${minValue} or null` });
    return null;
  }
  return value;
}

function validateRequiresApproval(value, path, errors) {
  if (value === undefined) return false;
  if (typeof value === 'boolean') return value;
  if (Array.isArray(value)) {
    return validateStringList(value, path, errors, MAX_SCOPES_PER_AGENT);
  }
  errors.push({ path, message: 'must be a boolean or an array of scope strings' });
  return false;
}

/**
 * Parses a JSON string or validates an object against MAX_INPUT_BYTES.
 * @param {string | object} raw
 * @returns {unknown}
 * @throws {ValidationError}
 */
export function parseBoundedJson(raw) {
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
    if (isPlainObject(raw)) {
      let serialized;
      try {
        serialized = JSON.stringify(raw);
      } catch (err) {
        throw new ValidationError([
          { path: 'input', message: `cannot serialize input (${err.message})` },
        ]);
      }
      if (UTF8_ENCODER.encode(serialized).length > MAX_INPUT_BYTES) {
        throw new ValidationError([
          { path: 'input', message: `exceeds maximum size of ${MAX_INPUT_BYTES} bytes` },
        ]);
      }
    }
    return raw;
  }
  throw new ValidationError([
    { path: 'input', message: 'must be a JSON string or plain object' },
  ]);
}

/**
 * Parses (if JSON string) and validates/normalizes a policy document using an allowlist.
 * @param {string | object} raw
 * @returns {{ owner: string, agents: Array<object> }}
 * @throws {ValidationError}
 */
export function validatePolicy(raw) {
  const errors = [];
  if (typeof raw !== 'string' && !isPlainObject(raw)) {
    throw new ValidationError([
      { path: 'input', message: 'must be a JSON string or plain object' },
    ]);
  }
  const parsed = parseBoundedJson(raw);

  if (!isPlainObject(parsed)) {
    throw new ValidationError([
      { path: 'root', message: 'policy must be a JSON object' },
    ]);
  }

  // Validate optional owner field
  let owner = 'default';
  const rawOwner = own(parsed, 'owner');
  if (rawOwner !== undefined && rawOwner !== null) {
    if (typeof rawOwner !== 'string') {
      errors.push({ path: 'owner', message: 'must be a string' });
    } else {
      const trimmedOwner = rawOwner.trim();
      if (trimmedOwner.length === 0) {
        errors.push({ path: 'owner', message: 'must not be empty' });
      } else if (trimmedOwner.length > MAX_NAME_LENGTH) {
        errors.push({ path: 'owner', message: `must be at most ${MAX_NAME_LENGTH} characters` });
      } else if (hasControlChars(trimmedOwner)) {
        errors.push({ path: 'owner', message: 'must not contain control characters' });
      } else {
        owner = trimmedOwner;
      }
    }
  }

  // Validate agents array
  const rawAgents = own(parsed, 'agents');
  if (!Array.isArray(rawAgents)) {
    errors.push({ path: 'agents', message: 'is required and must be an array' });
    throw new ValidationError(errors);
  }

  if (rawAgents.length > MAX_AGENTS) {
    errors.push({ path: 'agents', message: `must contain at most ${MAX_AGENTS} agents` });
  }

  const normalizedAgents = [];
  const seenNames = new Map(); // lowerName -> canonical name

  for (let i = 0; i < rawAgents.length; i += 1) {
    const rawAgent = rawAgents[i];
    const agentPath = `agents[${i}]`;
    if (!isPlainObject(rawAgent)) {
      errors.push({ path: agentPath, message: 'must be an object' });
      continue;
    }

    // Name validation
    const rawName = own(rawAgent, 'name');
    let canonicalName = '';
    if (typeof rawName !== 'string') {
      errors.push({ path: `${agentPath}.name`, message: 'is required and must be a string' });
    } else {
      const trimmedName = rawName.trim();
      if (trimmedName.length === 0) {
        errors.push({ path: `${agentPath}.name`, message: 'must not be empty' });
      } else if (trimmedName.length > MAX_NAME_LENGTH) {
        errors.push({
          path: `${agentPath}.name`,
          message: `must be at most ${MAX_NAME_LENGTH} characters`,
        });
      } else if (hasControlChars(trimmedName)) {
        errors.push({
          path: `${agentPath}.name`,
          message: 'must not contain control characters',
        });
      } else {
        const lower = trimmedName.toLowerCase();
        if (seenNames.has(lower)) {
          errors.push({
            path: `${agentPath}.name`,
            message: `duplicate agent name "${trimmedName}" (case-insensitive)`,
          });
        } else {
          seenNames.set(lower, trimmedName);
          canonicalName = trimmedName;
        }
      }
    }

    const scopes = validateStringList(
      own(rawAgent, 'scopes'),
      `${agentPath}.scopes`,
      errors,
      MAX_SCOPES_PER_AGENT
    );

    const requires_approval = validateRequiresApproval(
      own(rawAgent, 'requires_approval'),
      `${agentPath}.requires_approval`,
      errors
    );

    const spend_limit_per_day = validateNullableNonNegativeNumber(
      own(rawAgent, 'spend_limit_per_day'),
      `${agentPath}.spend_limit_per_day`,
      errors
    );

    const scope_expiry_days = validateNullableInteger(
      own(rawAgent, 'scope_expiry_days'),
      `${agentPath}.scope_expiry_days`,
      1,
      errors
    );

    const audit_log = validateBoolean(
      own(rawAgent, 'audit_log'),
      `${agentPath}.audit_log`,
      false,
      errors
    );

    const third_party_sharing = validateBoolean(
      own(rawAgent, 'third_party_sharing'),
      `${agentPath}.third_party_sharing`,
      false,
      errors
    );

    const data_retention_days = validateNullableInteger(
      own(rawAgent, 'data_retention_days'),
      `${agentPath}.data_retention_days`,
      0,
      errors
    );

    const rawDelegates = validateStringList(
      own(rawAgent, 'delegates_to'),
      `${agentPath}.delegates_to`,
      errors,
      MAX_AGENTS
    );

    normalizedAgents.push({
      index: i,
      name: canonicalName,
      scopes,
      requires_approval,
      spend_limit_per_day,
      scope_expiry_days,
      audit_log,
      third_party_sharing,
      data_retention_days,
      rawDelegates,
    });
  }

  // Second pass: validate delegation targets after all names are collected
  const finalAgents = normalizedAgents.map((agent) => {
    const agentPath = `agents[${agent.index}]`;
    const delegates_to = [];
    const seenTargets = new Set();

    for (let j = 0; j < agent.rawDelegates.length; j += 1) {
      const target = agent.rawDelegates[j];
      const targetLower = target.toLowerCase();
      const targetPath = `${agentPath}.delegates_to[${j}]`;

      if (agent.name && targetLower === agent.name.toLowerCase()) {
        errors.push({ path: targetPath, message: 'agent cannot delegate to itself' });
        continue;
      }

      if (!seenNames.has(targetLower)) {
        errors.push({
          path: targetPath,
          message: `unknown delegation target "${target}"`,
        });
        continue;
      }

      const canonicalTarget = seenNames.get(targetLower);
      if (!seenTargets.has(canonicalTarget)) {
        seenTargets.add(canonicalTarget);
        delegates_to.push(canonicalTarget);
      }
    }

    return {
      name: agent.name,
      scopes: agent.scopes,
      requires_approval: agent.requires_approval,
      spend_limit_per_day: agent.spend_limit_per_day,
      scope_expiry_days: agent.scope_expiry_days,
      audit_log: agent.audit_log,
      third_party_sharing: agent.third_party_sharing,
      data_retention_days: agent.data_retention_days,
      delegates_to,
    };
  });

  if (errors.length > 0) {
    throw new ValidationError(errors);
  }

  return {
    owner,
    agents: finalAgents,
  };
}
