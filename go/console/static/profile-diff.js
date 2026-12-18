// Copyright 2026 Under Protection. SPDX-License-Identifier: AGPL-3.0-only
'use strict';
(function (root) {
  const maxBytes = 2 * 1024 * 1024;
  const maxLines = 25000;
  const maxShown = 100;
  const title = /^profile possessio\.([a-z0-9][a-z0-9_-]{0,31})(?:\s|\{)/;
  function fail(kind) { throw new Error(kind); }

  function profileLines(text, subject) {
    if (typeof text !== 'string') fail('invalid');
    if (text.length > maxBytes || new TextEncoder().encode(text).byteLength > maxBytes) fail('large');
    // Normalize line endings and blank lines only. Do not interpret AppArmor
    // syntax, alter indentation, strip includes, or infer policy equivalence.
    const lines = text.replace(/\r\n/g, '\n').split('\n');
    if (lines.length > maxLines) fail('large');
    const result = lines.filter(line => line.trim() !== '');
    if (result.some(line => /[\x00-\x08\x0b-\x1f\u007f\ufffd]/.test(line))) fail('invalid');
    const declarations = result.map(line => title.exec(line)).filter(Boolean);
    if (declarations.length !== 1 || declarations[0][1] !== subject ||
        result[result.length - 1]?.trim() !== '}') fail('profile');
    return result;
  }

  function counts(lines) {
    const out = new Map();
    for (const line of lines) out.set(line, (out.get(line) || 0) + 1);
    return out;
  }
  function sharedInOrder(lines, shared) {
    const remaining = new Map(shared);
    return lines.filter(line => {
      const count = remaining.get(line) || 0;
      if (!count) return false;
      remaining.set(line, count - 1);
      return true;
    });
  }
  function difference(lines, counterpart) {
    const remaining = new Map(counterpart);
    const examples = [];
    let total = 0;
    for (const line of lines) {
      const count = remaining.get(line) || 0;
      if (count) remaining.set(line, count - 1);
      else {
        total++;
        if (examples.length < maxShown) examples.push(line);
      }
    }
    return { total, examples };
  }

  function compare(baseline, candidate, subject) {
    const prev = profileLines(baseline, subject);
    const next = profileLines(candidate, subject);
    const prevCounts = counts(prev), nextCounts = counts(next), shared = new Map();
    for (const [line, n] of prevCounts) {
      const common = Math.min(n, nextCounts.get(line) || 0);
      if (common) shared.set(line, common);
    }
    const before = sharedInOrder(prev, shared), after = sharedInOrder(next, shared);
    const reordered = before.some((line, i) => line !== after[i]);
    const removed = difference(prev, nextCounts), added = difference(next, prevCounts);
    return { added, removed, reordered, identical: !reordered && !added.total && !removed.total };
  }

  const api = Object.freeze({ compare, maxBytes, maxShown });
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.PossessioProfileDiff = api;
})(globalThis);
