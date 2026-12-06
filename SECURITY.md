# Security Policy & Threat Model

## Scope & Architecture

Agent Permission Auditor is a zero-dependency ES module static analysis engine shared between a local Node.js CLI (`bin/audit.js`) and a client-side browser application (`web/`). **No user policy JSON is ever transmitted to a remote server, database, or external LLM API.**

---

## Trust Boundaries & Mitigations

| Threat / Attack Vector | Trust Boundary | Mitigation & Verification |
| --- | --- | --- |
| **Prototype pollution** (`__proto__`, `constructor`, `prototype`) | Untrusted policy JSON input | `src/validate.js` copies only allowlisted own keys via `Object.hasOwn`; `src/scopes.js` uses `Object.hasOwn(SCOPE_CATALOG, scope)`. Tested in `test/validate.test.js`, `test/scopes.test.js`, and `test/fuzz.test.js`. |
| **Denial of Service / Memory Exhaustion** (huge files, deep graphs, cyclic delegation) | CLI, browser input, and URL hash | Enforces `256 KB` byte limit (`stat()` pre-check in `bin/audit.js`, `TextEncoder` check in `src/validate.js`, `File.size` check in `web/app.js`), `50` agents max, `40` scopes/agent max, and `visited`-set BFS loop protection in `src/capabilities.js` and `src/attack-paths.js`. |
| **Cross-Site Scripting (XSS)** via agent names, scope strings, or shared links | Browser DOM rendering | `web/app.js` uses **only** `textContent`, `createTextNode`, and `document.createElementNS` (zero `innerHTML`, `outerHTML`, or `insertAdjacentHTML`). Enforced by strict CSP (`default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`) and tested in `test/a11y-csp.test.js`. |
| **Path Traversal & Arbitrary File Read** (`../`, `%2e%2e%2f`, `%00`, unsupported extensions) | Static HTTP server (`server/serve.js`) | `resolvePublicPath` rejects encoded/decoded traversal, backslashes, null bytes, control chars, unknown extensions, and non-`GET`/`HEAD` requests, serving only `web/`, `src/`, and `examples/` with `nosniff`, `no-referrer`, and `same-origin` CORP headers. Tested in `test/server.test.js`. |
| **Container Privilege Escalation** | Cloud Run / Docker image (`Dockerfile`) | Runs as unprivileged `USER node` on `node:22-alpine` with only runtime assets copied (`.dockerignore` excludes `.git`, tests, and dev files). |

---

## Reporting a Vulnerability

If you discover a security issue in Agent Permission Auditor, please open an issue with minimal reproduction details or report it privately to the repository maintainer before public disclosure.
