// Deterministic evidence-corroboration engine. Decides whether open-source
// records actually support a claim, how confident that makes us, and which
// sources justify it. Every timestamp comparison uses only the `asOf` and
// `observedAt` values supplied in the request — this module never reads the
// wall clock (no bare `new Date()` / `Date.now()` anywhere below).

const VALID_TYPES = ['dns', 'ct_log', 'registry', 'archive', 'scan'];
const MS_PER_DAY = 24 * 60 * 60 * 1000;

function isPlainObject(v) {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function parseDate(value) {
  if (typeof value !== 'string') return null;
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? null : d;
}

// ---- Schema validation ----

function validateSchema(body) {
  if (!isPlainObject(body)) return false;
  if (typeof (body.claim && body.claim.value) !== 'string') return false;
  if (parseDate(body.asOf) === null) return false;
  if (typeof body.stalenessDays !== 'number' || !Number.isFinite(body.stalenessDays)) return false;
  if (!Array.isArray(body.sources)) return false;
  return true;
}

// ---- Source validity + freshness ----

function isValidSource(s) {
  if (!isPlainObject(s)) return false;
  if (typeof s.id !== 'string') return false;
  if (typeof s.origin !== 'string') return false;
  if (typeof s.value !== 'string') return false;
  if (typeof s.observedAt !== 'string') return false;
  if (!VALID_TYPES.includes(s.type)) return false;
  return true;
}

function isFresh(source, asOfDate, stalenessDays) {
  const observedDate = parseDate(source.observedAt);
  if (observedDate === null) return false;
  const diffDays = (asOfDate.getTime() - observedDate.getTime()) / MS_PER_DAY;
  return diffDays <= stalenessDays;
}

// ---- Independence: one representative per origin, smallest id wins ----

function pickRepresentatives(sources) {
  const byOrigin = new Map();
  for (const s of sources) {
    const existing = byOrigin.get(s.origin);
    if (!existing || s.id < existing.id) {
      byOrigin.set(s.origin, s);
    }
  }
  return Array.from(byOrigin.values());
}

function sortedIds(sources) {
  return sources.map((s) => s.id).sort();
}

function evaluate(body) {
  // 1. Schema.
  if (!validateSchema(body)) {
    return { verdict: 'invalid', confidence: 'low', corroboratingSources: [] };
  }

  const claimValue = body.claim.value;
  const asOfDate = parseDate(body.asOf);
  const stalenessDays = body.stalenessDays;

  const validSources = body.sources.filter(isValidSource);
  const freshSources = validSources.filter((s) => isFresh(s, asOfDate, stalenessDays));

  // 2. Contradicted: at least one fresh, authoritative source disagrees.
  const contradicting = freshSources.filter(
    (s) => s.authoritative === true && s.value !== claimValue
  );
  if (contradicting.length > 0) {
    return {
      verdict: 'contradicted',
      confidence: 'low',
      corroboratingSources: sortedIds(contradicting),
    };
  }

  // 3. Supported: >=2 independent (per-origin) fresh sources agree.
  const agreeing = freshSources.filter((s) => s.value === claimValue);
  const representatives = pickRepresentatives(agreeing);
  if (representatives.length >= 2) {
    const distinctTypes = new Set(representatives.map((r) => r.type));
    const confidence = distinctTypes.size >= 2 ? 'high' : 'medium';
    return {
      verdict: 'supported',
      confidence,
      corroboratingSources: sortedIds(representatives),
    };
  }

  // 4. Unverified: everything else.
  return { verdict: 'unverified', confidence: 'low', corroboratingSources: [] };
}

module.exports = { evaluate };
