/**
 * Dependency-free hardened HTTP static server for Agent Permission Auditor.
 * Serves only web/, src/, and examples/ over GET/HEAD with strict security headers.
 */

import http from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_ROOT_DIR = path.resolve(__dirname, '..');

export const ALLOWED_EXTENSIONS = Object.freeze({
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
});

export const SECURITY_HEADERS = Object.freeze({
  'Content-Security-Policy':
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Resource-Policy': 'same-origin',
});

const WEB_ROOT_EXTENSIONS = new Set(['.html', '.js', '.css']);
const HEALTH_BODY = Buffer.from('{"status":"ok"}\n', 'utf8');
const HEALTH_HEADERS = Object.freeze({
  ...SECURITY_HEADERS,
  'Content-Type': 'application/json; charset=utf-8',
  'Content-Length': String(HEALTH_BODY.length),
  'Cache-Control': 'no-store',
});

// eslint-disable-next-line no-control-regex
const CONTROL_OR_NULL_RE = /[\u0000-\u001F\u007F]/;

/**
 * Resolves a request URL path safely into one of web/, src/, or examples/.
 * Returns `{ ok: true, filePath, contentType }` or `{ ok: false, status, reason }`.
 * @param {string} rawUrl
 * @param {string} [rootDir]
 */
export function resolvePublicPath(rawUrl, rootDir = DEFAULT_ROOT_DIR) {
  if (typeof rawUrl !== 'string' || rawUrl.length === 0) {
    return { ok: false, status: 400, reason: 'Invalid request path' };
  }

  const queryIndex = rawUrl.indexOf('?');
  const rawPath = queryIndex >= 0 ? rawUrl.slice(0, queryIndex) : rawUrl;

  // Reject encoded null bytes, backslashes, or traversal sequences before decoding
  if (
    rawPath.includes('\0') ||
    rawPath.includes('\\') ||
    /%00/i.test(rawPath) ||
    /%5c/i.test(rawPath) ||
    /%2e/i.test(rawPath) ||
    rawPath.includes('..')
  ) {
    return { ok: false, status: 403, reason: 'Blocked path sequence' };
  }

  let decoded;
  try {
    decoded = decodeURIComponent(rawPath);
  } catch {
    return { ok: false, status: 400, reason: 'Malformed URL encoding' };
  }

  if (
    CONTROL_OR_NULL_RE.test(decoded) ||
    decoded.includes('\\') ||
    decoded.includes('..') ||
    !decoded.startsWith('/')
  ) {
    return { ok: false, status: 403, reason: 'Blocked path traversal or control character' };
  }

  let targetRoot;
  let relativePath;

  if (decoded === '/') {
    targetRoot = path.resolve(rootDir, 'web');
    relativePath = 'index.html';
  } else if (decoded.startsWith('/web/')) {
    targetRoot = path.resolve(rootDir, 'web');
    relativePath = decoded.slice('/web/'.length);
  } else if (decoded.startsWith('/src/')) {
    targetRoot = path.resolve(rootDir, 'src');
    relativePath = decoded.slice('/src/'.length);
  } else if (decoded.startsWith('/examples/')) {
    targetRoot = path.resolve(rootDir, 'examples');
    relativePath = decoded.slice('/examples/'.length);
  } else {
    const candidate = decoded.slice(1);
    const candidateExt = path.extname(candidate).toLowerCase();
    if (!candidate.includes('/') && WEB_ROOT_EXTENSIONS.has(candidateExt)) {
      targetRoot = path.resolve(rootDir, 'web');
      relativePath = candidate;
    } else {
      return { ok: false, status: 403, reason: 'Directory not public' };
    }
  }

  if (!relativePath || relativePath.endsWith('/')) {
    return { ok: false, status: 403, reason: 'Directory listing not allowed' };
  }

  const ext = path.extname(relativePath).toLowerCase();
  if (!Object.hasOwn(ALLOWED_EXTENSIONS, ext)) {
    return { ok: false, status: 403, reason: 'Unsupported file extension' };
  }

  const resolvedPath = path.resolve(targetRoot, relativePath);
  if (!resolvedPath.startsWith(targetRoot + path.sep)) {
    return { ok: false, status: 403, reason: 'Resolved path escapes allowed directory' };
  }

  return {
    ok: true,
    filePath: resolvedPath,
    contentType: ALLOWED_EXTENSIONS[ext],
  };
}

function sendText(res, status, message, extraHeaders = {}) {
  const body = Buffer.from(message, 'utf8');
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    'Content-Type': 'text/plain; charset=utf-8',
    'Content-Length': String(body.length),
    ...extraHeaders,
  });
  res.end(body);
}

/**
 * Creates the static HTTP server instance.
 * @param {string} [rootDir]
 * @returns {http.Server}
 */
export function createServer(rootDir = DEFAULT_ROOT_DIR) {
  return http.createServer(async (req, res) => {
    const method = (req.method || 'GET').toUpperCase();
    if (method !== 'GET' && method !== 'HEAD') {
      sendText(res, 405, 'Method Not Allowed', { Allow: 'GET, HEAD' });
      return;
    }

    if ((req.url || '').split('?')[0] === '/healthz') {
      res.writeHead(200, HEALTH_HEADERS);
      if (method === 'HEAD') {
        res.end();
      } else {
        res.end(HEALTH_BODY);
      }
      return;
    }

    const resolved = resolvePublicPath(req.url || '/', rootDir);
    if (!resolved.ok) {
      sendText(res, resolved.status, resolved.reason);
      return;
    }

    let fileStats;
    try {
      fileStats = await stat(resolved.filePath);
    } catch {
      sendText(res, 404, 'Not Found');
      return;
    }

    if (!fileStats.isFile()) {
      sendText(res, 404, 'Not Found');
      return;
    }

    try {
      const etag = `W/"${fileStats.size}-${Math.trunc(fileStats.mtimeMs).toString(36)}"`;
      const baseHeaders = {
        ...SECURITY_HEADERS,
        'Content-Type': resolved.contentType,
        'Content-Length': String(fileStats.size),
        'Cache-Control': 'no-cache',
        ETag: etag,
      };

      if (req.headers['if-none-match'] === etag) {
        res.writeHead(304, baseHeaders);
        res.end();
        return;
      }

      const content = method === 'HEAD' ? null : await readFile(resolved.filePath);
      res.writeHead(200, baseHeaders);
      if (method === 'HEAD') {
        res.end();
      } else {
        res.end(content);
      }
    } catch {
      sendText(res, 500, 'Internal Server Error');
    }
  });
}

function isMainModule() {
  if (!process.argv[1]) return false;
  return path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
}

if (isMainModule()) {
  const port = Number.parseInt(process.env.PORT || '8080', 10);
  const host = process.env.HOST || '127.0.0.1';
  const server = createServer(DEFAULT_ROOT_DIR);

  server.listen(port, host, () => {
    process.stdout.write(`Agent Permission Auditor listening on http://${host}:${port}\n`);
  });
}
