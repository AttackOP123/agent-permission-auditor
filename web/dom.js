/**
 * Shared safe DOM, SVG, table-building, and URL-hash encoding helpers for the browser UI.
 * Uses only textContent and createElement/createElementNS for XSS-safe DOM updates.
 */

import { computeTrustGrade } from '/src/story.js';

export const SVG_NS = 'http://www.w3.org/2000/svg';

export function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

export function svgEl(tag, attrs = {}, text) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    node.setAttribute(k, String(v));
  }
  if (text !== undefined) node.textContent = text;
  return node;
}

export function clearNode(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

export function makeSeverityTag(severity) {
  return el('span', `sev-tag sev-${severity}`, severity.toUpperCase());
}

export function makeGradeBadge(score, rating) {
  const { grade } = computeTrustGrade(score);
  return el('span', `grade-badge sev-${rating}`, grade);
}

export function makeRiskMeter(score, rating, extraClass = '') {
  const meter = document.createElement('progress');
  meter.max = 100;
  meter.value = score;
  meter.className = `risk-meter risk-meter-${rating} ${extraClass}`.trim();
  meter.setAttribute('aria-label', `Risk score ${score} out of 100`);
  meter.setAttribute('aria-valuemin', '0');
  meter.setAttribute('aria-valuemax', '100');
  meter.setAttribute('aria-valuenow', String(score));
  meter.textContent = `${score} out of 100`;
  return meter;
}

/**
 * Populates an accessible <table> element with semantic <th scope="col|row"> headers.
 * @param {HTMLTableElement} table
 * @param {string[]} headers
 * @param {Array<Array<{ text: string, className?: string, isRowHeader?: boolean }>>} rows
 */
export function populateTable(table, headers, rows) {
  clearNode(table);

  const thead = document.createElement('thead');
  const headRow = document.createElement('tr');
  for (const label of headers) {
    const th = el('th', '', label);
    th.scope = 'col';
    headRow.appendChild(th);
  }
  thead.appendChild(headRow);
  table.appendChild(thead);

  const tbody = document.createElement('tbody');
  for (const rowCells of rows) {
    const tr = document.createElement('tr');
    for (const cell of rowCells) {
      if (cell.isRowHeader) {
        const th = el('th', cell.className || '', cell.text);
        th.scope = 'row';
        tr.appendChild(th);
      } else {
        tr.appendChild(el('td', cell.className || '', cell.text));
      }
    }
    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
}

export function encodeBase64Url(text) {
  const bytes = new TextEncoder().encode(text);
  const chunks = [];
  for (let i = 0; i < bytes.length; i += 8192) {
    chunks.push(String.fromCharCode(...bytes.subarray(i, i + 8192)));
  }
  return btoa(chunks.join('')).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function decodeBase64Url(token) {
  const padded = token.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((token.length + 3) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder().decode(bytes);
}
