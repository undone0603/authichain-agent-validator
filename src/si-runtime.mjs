import {
  ALLOWED_JWS_ALGS,
  jwkThumbprint,
  parseCompactJws,
  verifyJwsWithJwks,
} from './jws.mjs';

export const SI_SPEC_VERSION = 'SI-RUNTIME-ATTESTATION-v0.1';
export const ALLOWED_RUNTIME_CLASSES = Object.freeze(['live_llm_runtime', 'deterministic_tool']);
export const MAX_NONCE_TTL_SECONDS = 120;
export const DEFAULT_CLOCK_SKEW_SECONDS = 5;

function isNonEmptyString(value) {
  return typeof value === 'string' && value.trim().length > 0;
}

function parseTimestampSeconds(value) {
  if (typeof value === 'number' && Number.isFinite(value)) {
    return value > 1e12 ? value / 1000 : value;
  }
  if (typeof value === 'string' && value.trim().length > 0) {
    const ms = Date.parse(value);
    if (!Number.isNaN(ms)) return ms / 1000;
  }
  return null;
}

function extractApprovalKeyReference(payload) {
  const raw = payload.approvalKey ?? payload.approval_key;
  if (raw === undefined || raw === null) return null;
  if (typeof raw === 'string' && raw.trim().length > 0) {
    return { kind: 'id', value: raw.trim() };
  }
  if (typeof raw === 'object' && !Array.isArray(raw)) {
    return {
      kind: 'jwk',
      jwk: raw,
      kid: isNonEmptyString(raw.kid) ? raw.kid : null,
      thumbprint: jwkThumbprint(raw),
    };
  }
  return { kind: 'invalid', raw };
}

function checkApprovalKeyExclusion(approvalRef, callerJwks) {
  if (!approvalRef) {
    return { status: 'not-provided', leaked: false };
  }
  if (approvalRef.kind === 'invalid') {
    return { status: 'invalid', leaked: false, reason: "Field 'approval_key' / 'approvalKey' must be a JWK object, kid string, or thumbprint string." };
  }
  if (!callerJwks || !Array.isArray(callerJwks.keys)) {
    return { status: 'unchecked-no-jwks', leaked: false };
  }

  for (const key of callerJwks.keys) {
    if (!key || typeof key !== 'object') continue;
    const keyThumbprint = jwkThumbprint(key);

    if (approvalRef.kind === 'id') {
      if (key.kid === approvalRef.value || (keyThumbprint && keyThumbprint === approvalRef.value)) {
        return {
          status: 'fail',
          leaked: true,
          reason: `Out-of-band approval_key '${approvalRef.value}' MUST NOT appear in caller JWKS.`,
        };
      }
    } else if (approvalRef.kind === 'jwk') {
      if (approvalRef.kid && key.kid && key.kid === approvalRef.kid) {
        return {
          status: 'fail',
          leaked: true,
          reason: `Out-of-band approval_key kid '${approvalRef.kid}' MUST NOT appear in caller JWKS.`,
        };
      }
      if (approvalRef.thumbprint && keyThumbprint && keyThumbprint === approvalRef.thumbprint) {
        return {
          status: 'fail',
          leaked: true,
          reason: `Out-of-band approval_key public key material (JKT ${approvalRef.thumbprint}) MUST NOT appear in caller JWKS (even under a different kid).`,
        };
      }
    }
  }

  return { status: 'pass', leaked: false };
}

/**
 * Validate a SI-RUNTIME-ATTESTATION-v0.1 JSON object or compact JWS string.
 *
 * @param {object|string} input - Parsed attestation JSON object or compact JWS token.
 * @param {object} [options]
 * @param {object|null} [options.jwks] - Optional caller JWKS (used for approval_key exclusion & JWS verification).
 * @param {string|null} [options.expectedNonce] - Optional expected caller nonce for exact echo comparison.
 * @param {string|number|Date} [options.now] - Optional evaluation timestamp (defaults to Date.now()).
 * @param {boolean} [options.strict=false] - Treat warnings as errors.
 * @returns {object} Validation report.
 */
export function validateSiRuntimeAttestation(input, options = {}) {
  const {
    jwks = null,
    expectedNonce = null,
    now = Date.now(),
    strict = false,
    clockSkewSeconds = DEFAULT_CLOCK_SKEW_SECONDS,
  } = options;

  const errors = [];
  const warnings = [];
  const hints = [];
  const checks = {};

  let payload = input;
  let compactJws = null;

  if (typeof input === 'string') {
    try {
      compactJws = parseCompactJws(input);
      payload = compactJws.payload;
      checks.jwsEnvelope = 'parsed';
    } catch (err) {
      return {
        mode: 'si-runtime',
        spec: SI_SPEC_VERSION,
        valid: false,
        strict,
        errors: [`Invalid compact JWS attestation: ${err.message}`],
        warnings,
        hints,
        checks: { jwsEnvelope: 'fail' },
        summary: 'FAIL: Unable to parse compact JWS attestation.',
      };
    }
  }

  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return {
      mode: 'si-runtime',
      spec: SI_SPEC_VERSION,
      valid: false,
      strict,
      errors: ['SI-RUNTIME-ATTESTATION-v0.1 payload must be a JSON object or compact JWS.'],
      warnings,
      hints,
      checks: { structure: 'fail' },
      summary: 'FAIL: Attestation payload is not a valid JSON object.',
    };
  }

  checks.structure = 'pass';

  // 1. Spec version check
  if (payload.specVersion !== SI_SPEC_VERSION) {
    errors.push(`Invalid or missing 'specVersion'. Expected '${SI_SPEC_VERSION}', got '${payload.specVersion ?? ''}'.`);
  }

  // 2. Identity fields
  for (const field of ['issuer', 'subject']) {
    if (!isNonEmptyString(payload[field])) {
      errors.push(`Missing or empty required field '${field}'.`);
    }
  }

  // 3. Runtime classification: live_llm_runtime vs deterministic_tool
  if (!ALLOWED_RUNTIME_CLASSES.includes(payload.runtimeClass)) {
    errors.push(
      `Invalid or missing 'runtimeClass' ('${payload.runtimeClass ?? ''}'). Must be strictly one of: ${ALLOWED_RUNTIME_CLASSES.join(', ')}.`
    );
    checks.runtimeClass = 'fail';
  } else {
    checks.runtimeClass = payload.runtimeClass;
    if (payload.runtimeClass === 'live_llm_runtime') {
      hints.push('runtimeClass=live_llm_runtime: verify model/enclave provenance and fresh per-call nonce echo on every turn.');
    } else {
      hints.push('runtimeClass=deterministic_tool: confirm deterministic routing does not claim live LLM inference.');
    }
  }

  // 4. Caller-nonce TTL enforcement (<= 120s)
  const ttl = payload.nonceTtlSeconds;
  const issuedAtSec = parseTimestampSeconds(payload.issuedAt);
  const expiresAtSec = payload.expiresAt !== undefined ? parseTimestampSeconds(payload.expiresAt) : null;
  const nowSec = parseTimestampSeconds(now instanceof Date ? now.getTime() : now);

  if (typeof ttl !== 'number' || !Number.isFinite(ttl) || ttl <= 0) {
    errors.push("Missing or invalid 'nonceTtlSeconds' (must be a positive number <= 120).");
    checks.nonceTtl = 'fail';
  } else if (ttl > MAX_NONCE_TTL_SECONDS) {
    errors.push(`'nonceTtlSeconds' (${ttl}s) exceeds maximum allowed caller-nonce TTL of ${MAX_NONCE_TTL_SECONDS}s.`);
    checks.nonceTtl = 'fail';
  } else {
    checks.nonceTtl = 'pass';
  }

  if (issuedAtSec === null) {
    errors.push("Missing or invalid 'issuedAt' timestamp (ISO-8601 string or Unix epoch seconds required).");
    checks.freshness = 'fail';
  } else if (nowSec !== null) {
    if (issuedAtSec > nowSec + clockSkewSeconds) {
      errors.push(`'issuedAt' is in the future beyond ${clockSkewSeconds}s clock skew tolerance.`);
      checks.freshness = 'fail';
    } else if (typeof ttl === 'number' && Number.isFinite(ttl) && ttl > 0) {
      const ageSec = nowSec - issuedAtSec;
      if (ageSec > ttl) {
        errors.push(`Caller nonce expired: elapsed ${ageSec.toFixed(1)}s exceeds nonceTtlSeconds (${ttl}s).`);
        checks.freshness = 'fail';
      } else {
        checks.freshness = 'pass';
      }
    }

    if (expiresAtSec !== null && issuedAtSec !== null) {
      const span = expiresAtSec - issuedAtSec;
      if (span <= 0) {
        errors.push("'expiresAt' must be strictly later than 'issuedAt'.");
        checks.freshness = 'fail';
      } else if (span > MAX_NONCE_TTL_SECONDS) {
        errors.push(`Validity window (expiresAt - issuedAt = ${span.toFixed(1)}s) exceeds ${MAX_NONCE_TTL_SECONDS}s TTL cap.`);
        checks.freshness = 'fail';
      } else if (nowSec > expiresAtSec) {
        errors.push("Attestation has passed 'expiresAt'.");
        checks.freshness = 'fail';
      }
    }
  }

  // 5. Exact nonce echo check (including query param e.g. NEAR AI ?nonce=...)
  const callerNonce = payload.callerNonce;
  const echoedNonce = payload.echoedNonce;

  if (typeof callerNonce !== 'string' || callerNonce.length === 0) {
    errors.push("Missing or empty required string field 'callerNonce'.");
    checks.nonceEcho = 'fail';
  } else if (typeof echoedNonce !== 'string' || echoedNonce.length === 0) {
    errors.push("Missing or empty required string field 'echoedNonce'.");
    checks.nonceEcho = 'fail';
  } else if (echoedNonce !== callerNonce) {
    errors.push(`Exact nonce echo mismatch: echoedNonce ('${echoedNonce}') !== callerNonce ('${callerNonce}').`);
    checks.nonceEcho = 'fail';
  } else if (expectedNonce !== null && callerNonce !== expectedNonce) {
    errors.push(`Caller nonce mismatch against expected nonce: got '${callerNonce}', expected '${expectedNonce}'.`);
    checks.nonceEcho = 'fail';
  } else {
    checks.nonceEcho = 'pass';
  }

  // Optional query parameter echo check (e.g., NEAR AI attestation endpoint `?nonce=...`)
  if (payload.nonceSource && typeof payload.nonceSource === 'object') {
    const paramName = isNonEmptyString(payload.nonceSource.name) ? payload.nonceSource.name : 'nonce';
    if (isNonEmptyString(payload.nonceSource.url)) {
      try {
        const parsedUrl = new URL(payload.nonceSource.url);
        const queryNonce = parsedUrl.searchParams.get(paramName);
        if (queryNonce === null) {
          errors.push(`nonceSource.url is missing expected query parameter '${paramName}'.`);
          checks.nonceQueryParam = 'fail';
        } else if (typeof callerNonce === 'string' && queryNonce !== callerNonce) {
          errors.push(
            `nonceSource.url query parameter '${paramName}' ('${queryNonce}') does not exactly match callerNonce ('${callerNonce}').`
          );
          checks.nonceQueryParam = 'fail';
        } else {
          checks.nonceQueryParam = 'pass';
        }
      } catch (err) {
        errors.push(`nonceSource.url is not a valid URL: ${err.message}`);
        checks.nonceQueryParam = 'fail';
      }
    }
  }

  // 6. Out-of-band approval_key exclusion from caller JWKS
  const effectiveCallerJwks = jwks ?? payload.callerJwks ?? null;
  const approvalRef = extractApprovalKeyReference(payload);
  const approvalCheck = checkApprovalKeyExclusion(approvalRef, effectiveCallerJwks);
  checks.approvalKeyExclusion = approvalCheck.status;

  if (approvalCheck.status === 'fail' || approvalCheck.status === 'invalid') {
    errors.push(approvalCheck.reason);
  } else if (approvalCheck.status === 'not-provided') {
    warnings.push(
      "No out-of-band 'approval_key' / 'approvalKey' provided to confirm exclusion from caller JWKS."
    );
  } else if (approvalCheck.status === 'unchecked-no-jwks') {
    warnings.push(
      "Out-of-band 'approval_key' provided, but no caller JWKS supplied (--jwks or callerJwks). Exclusion check skipped."
    );
  }

  // 7. Compact JWS signature verification (when input was a JWS envelope)
  if (compactJws) {
    const alg = compactJws.header?.alg;
    if (!ALLOWED_JWS_ALGS.includes(alg)) {
      errors.push(
        `Disallowed JWS algorithm '${alg ?? ''}' on attestation envelope. Allowed: ${ALLOWED_JWS_ALGS.join(', ')}.`
      );
      checks.jwsSignature = 'fail';
    } else if (effectiveCallerJwks) {
      const sigResult = verifyJwsWithJwks({
        protectedB64u: compactJws.protectedB64u,
        payloadB64u: compactJws.payloadB64u,
        signatureB64u: compactJws.signatureB64u,
        jwks: effectiveCallerJwks,
        allowedAlgs: ALLOWED_JWS_ALGS,
      });
      if (!sigResult.verified) {
        errors.push(`Attestation JWS signature verification failed: ${sigResult.reason}`);
        checks.jwsSignature = 'fail';
      } else {
        checks.jwsSignature = 'verified';
      }
    } else {
      warnings.push('Compact JWS attestation parsed with valid algorithm, but no --jwks provided to verify signature.');
      checks.jwsSignature = 'unverified';
    }
  }

  if (strict && warnings.length > 0) {
    for (const w of warnings) {
      errors.push(`[strict] ${w}`);
    }
  }

  const valid = errors.length === 0;
  return {
    mode: 'si-runtime',
    spec: SI_SPEC_VERSION,
    valid,
    strict,
    errors,
    warnings,
    hints,
    checks,
    summary: valid
      ? `PASS: ${SI_SPEC_VERSION} valid (${payload.runtimeClass}, ${warnings.length} warning(s)).`
      : `FAIL: ${SI_SPEC_VERSION} failed with ${errors.length} error(s) and ${warnings.length} warning(s).`,
  };
}
