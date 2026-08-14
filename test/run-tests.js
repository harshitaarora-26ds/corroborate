const assert = require('node:assert');
const { evaluate } = require('../policy');

let passed = 0;

function check(body, expected, label) {
  const result = evaluate(body);
  assert.deepStrictEqual(result, expected, `${label}: got ${JSON.stringify(result)}`);
  passed += 1;
}

const ASOF = '2026-08-01T00:00:00Z';
const STALENESS = 120;
const FRESH_OBSERVED = '2026-07-30T00:00:00Z'; // 2 days before asOf
const STALE_OBSERVED = '2025-01-01T00:00:00Z'; // ~578 days before asOf, well past 120

function baseClaim(overrides = {}) {
  return {
    claim: { subject: '4d3rlf.example', predicate: 'resolves_to', value: '203.0.113.20' },
    asOf: ASOF,
    stalenessDays: STALENESS,
    sources: [],
    ...overrides,
  };
}

function src(overrides = {}) {
  return {
    id: 's1',
    type: 'dns',
    origin: 'resolver-a',
    observedAt: FRESH_OBSERVED,
    value: '203.0.113.20',
    authoritative: false,
    ...overrides,
  };
}

const UNVERIFIED = { verdict: 'unverified', confidence: 'low', corroboratingSources: [] };
const INVALID = { verdict: 'invalid', confidence: 'low', corroboratingSources: [] };

// --- INVALID_SCHEMA-equivalent (invalid verdict) ---

check(null, INVALID, 'body not an object');
check([], INVALID, 'body is array');
check(baseClaim({ claim: { predicate: 'resolves_to' } }), INVALID, 'claim.value missing');
check(baseClaim({ claim: { value: 42 } }), INVALID, 'claim.value not a string');
check(baseClaim({ asOf: undefined }), INVALID, 'asOf missing');
check(baseClaim({ asOf: 'not-a-date' }), INVALID, 'asOf unparseable');
check(baseClaim({ stalenessDays: '120' }), INVALID, 'stalenessDays not a number');
check(baseClaim({ sources: 'nope' }), INVALID, 'sources not an array');

// --- No sources / single source / mirrors -> unverified ---

check(baseClaim({ sources: [] }), UNVERIFIED, 'no sources');

check(baseClaim({ sources: [src({ id: 's1', origin: 'resolver-a' })] }), UNVERIFIED, 'single independent source');

check(
  baseClaim({
    sources: [
      src({ id: 's1', origin: 'resolver-a', type: 'dns' }),
      src({ id: 's2', origin: 'resolver-a', type: 'ct_log' }),
    ],
  }),
  UNVERIFIED,
  'two sources but same origin (mirrors) count as one'
);

// --- Supported: two independent fresh sources agree ---

check(
  baseClaim({
    sources: [
      src({ id: 's1', origin: 'resolver-a', type: 'dns' }),
      src({ id: 's2', origin: 'resolver-b', type: 'ct_log' }),
    ],
  }),
  { verdict: 'supported', confidence: 'high', corroboratingSources: ['s1', 's2'] },
  'two independent sources, different types -> high confidence'
);

check(
  baseClaim({
    sources: [
      src({ id: 's1', origin: 'resolver-a', type: 'dns' }),
      src({ id: 's2', origin: 'resolver-b', type: 'dns' }),
    ],
  }),
  { verdict: 'supported', confidence: 'medium', corroboratingSources: ['s1', 's2'] },
  'two independent sources, same type -> medium confidence'
);

// corroboratingSources must be sorted ascending regardless of input order.
check(
  baseClaim({
    sources: [
      src({ id: 's9', origin: 'resolver-b', type: 'dns' }),
      src({ id: 's2', origin: 'resolver-a', type: 'dns' }),
    ],
  }),
  { verdict: 'supported', confidence: 'medium', corroboratingSources: ['s2', 's9'] },
  'corroboratingSources sorted ascending'
);

// Representative selection: smallest id per origin.
check(
  baseClaim({
    sources: [
      src({ id: 's5', origin: 'resolver-a', type: 'dns' }),
      src({ id: 's1', origin: 'resolver-a', type: 'dns' }), // smaller id, same origin -> this one wins
      src({ id: 's3', origin: 'resolver-b', type: 'archive' }),
    ],
  }),
  { verdict: 'supported', confidence: 'high', corroboratingSources: ['s1', 's3'] },
  'representative is the lexicographically smallest id per origin'
);

// --- Contradicted ---

check(
  baseClaim({
    sources: [src({ id: 's1', origin: 'resolver-a', value: '198.51.100.9', authoritative: true })],
  }),
  { verdict: 'contradicted', confidence: 'low', corroboratingSources: ['s1'] },
  'single fresh authoritative disagreement'
);

check(
  baseClaim({
    sources: [
      src({ id: 's2', origin: 'resolver-b', value: '198.51.100.9', authoritative: true }),
      src({ id: 's1', origin: 'resolver-a', value: '198.51.100.8', authoritative: true }),
    ],
  }),
  { verdict: 'contradicted', confidence: 'low', corroboratingSources: ['s1', 's2'] },
  'multiple contradicting sources, ids sorted ascending'
);

// Non-authoritative disagreement neither contradicts nor supports -> falls through.
check(
  baseClaim({
    sources: [src({ id: 's1', origin: 'resolver-a', value: '198.51.100.9', authoritative: false })],
  }),
  UNVERIFIED,
  'non-authoritative disagreement is simply not counted'
);

// A stale authoritative disagreement does not contradict a fresh, well-corroborated claim.
check(
  baseClaim({
    sources: [
      src({ id: 's1', origin: 'resolver-a', type: 'dns', value: '198.51.100.9', authoritative: true, observedAt: STALE_OBSERVED }),
      src({ id: 's2', origin: 'resolver-b', type: 'dns' }),
      src({ id: 's3', origin: 'resolver-c', type: 'ct_log' }),
    ],
  }),
  { verdict: 'supported', confidence: 'high', corroboratingSources: ['s2', 's3'] },
  'stale authoritative disagreement does not block support from fresh agreeing sources'
);

// Contradicted still wins over supported when a *fresh* authoritative disagreement exists,
// even alongside otherwise-sufficient agreeing sources.
check(
  baseClaim({
    sources: [
      src({ id: 's1', origin: 'resolver-a', type: 'dns', value: '198.51.100.9', authoritative: true }),
      src({ id: 's2', origin: 'resolver-b', type: 'dns' }),
      src({ id: 's3', origin: 'resolver-c', type: 'ct_log' }),
    ],
  }),
  { verdict: 'contradicted', confidence: 'low', corroboratingSources: ['s1'] },
  'a fresh authoritative disagreement contradicts even when other sources agree'
);

// --- Agreement entirely stale -> unverified ---

check(
  baseClaim({
    sources: [
      src({ id: 's1', origin: 'resolver-a', observedAt: STALE_OBSERVED }),
      src({ id: 's2', origin: 'resolver-b', observedAt: STALE_OBSERVED }),
    ],
  }),
  UNVERIFIED,
  'agreement that is entirely stale is unverified'
);

// --- Staleness boundary: diffDays === stalenessDays is still fresh (inclusive) ---

check(
  baseClaim({
    asOf: '2026-08-01T00:00:00Z',
    stalenessDays: 2,
    sources: [
      src({ id: 's1', origin: 'resolver-a', observedAt: '2026-07-30T00:00:00Z' }), // exactly 2 days
      src({ id: 's2', origin: 'resolver-b', observedAt: '2026-07-30T00:00:00Z' }),
    ],
  }),
  { verdict: 'supported', confidence: 'medium', corroboratingSources: ['s1', 's2'] },
  'exactly at the staleness boundary counts as fresh'
);

check(
  baseClaim({
    asOf: '2026-08-01T00:00:00Z',
    stalenessDays: 2,
    sources: [
      src({ id: 's1', origin: 'resolver-a', observedAt: '2026-07-29T23:59:59Z' }), // just over 2 days
      src({ id: 's2', origin: 'resolver-b', observedAt: '2026-07-29T23:59:59Z' }),
    ],
  }),
  UNVERIFIED,
  'just past the staleness boundary is stale'
);

// --- Invalid-shaped sources are ignored entirely, not fatal ---

check(
  baseClaim({
    sources: [
      { id: 's1', origin: 'resolver-a', value: '203.0.113.20', observedAt: FRESH_OBSERVED, type: 'not-a-real-type' },
      { id: 's2', origin: 'resolver-b', value: 42, observedAt: FRESH_OBSERVED, type: 'dns' }, // value not a string
      src({ id: 's3', origin: 'resolver-c', type: 'dns' }),
      src({ id: 's4', origin: 'resolver-d', type: 'registry' }),
    ],
  }),
  { verdict: 'supported', confidence: 'high', corroboratingSources: ['s3', 's4'] },
  'malformed sources are ignored entirely; valid ones still decide the verdict'
);

console.log(`${passed} assertions passed.`);
