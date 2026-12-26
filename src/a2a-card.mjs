import {
  ALLOWED_JWS_ALGS,
  base64UrlDecode,
  base64UrlEncode,
  canonicalJson,
  resolveDidKeyJwk,
  verifyJwsWithJwks,
} from './jws.mjs';

const LEGACY_V03_FIELDS = [
  {
    name: 'url',
    guidance: "Legacy A2A v0.3.x field 'url' detected. Migrate endpoint URLs into 'supportedInterfaces[].url' for A2A v1.0.",
  },
  {
    name: 'protocolVersion',
    guidance: "Legacy A2A v0.3.x top-level field 'protocolVersion' detected. Move version declarations into 'supportedInterfaces[].protocolVersion'.",
  },
  {
    name: 'additionalInterfaces',
    guidance: "Legacy A2A v0.3.x field 'additionalInterfaces' detected. Consolidate all bindings into 'supportedInterfaces[]'.",
  },
  {
    name: 'preferredTransport',
    guidance: "Legacy A2A v0.2.x/v0.3.x field 'preferredTransport' detected. Express primary binding via 'supportedInterfaces[0].protocolBinding' in A2A v1.0.",
  },
  {
    name: 'security',
    guidance: "Legacy A2A v0.3.x field 'security' detected. A2A v1.0 renames this field to 'securityRequirements'.",
  },
];

const KNOWN_BINDINGS = new Set(['JSONRPC', 'GRPC', 'HTTP+JSON']);

function isValidHttpUrl(value) {
  if (typeof value !== 'string' || value.trim().length === 0) return false;
  try {
    const parsed = new URL(value);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

function isNonEmptyString(value) {
  return typeof value === 'string' && value.trim().length > 0;
}

function isLegacyVersion(version) {
  return typeof version === 'string' && /^0\.[23](\.|$)/.test(version);
}

function detectCardProtocolVersion(card, foundLegacy) {
  const hasV1Interfaces =
    Array.isArray(card.supportedInterfaces) &&
    card.supportedInterfaces.some(
      (i) => i && typeof i === 'object' && isNonEmptyString(i.protocolBinding) && isNonEmptyString(i.protocolVersion)
    );
  if (hasV1Interfaces && foundLegacy.length === 0) return '1.0';
  if (hasV1Interfaces && foundLegacy.length > 0) return 'mixed-v1.0-with-legacy';
  if (isNonEmptyString(card.protocolVersion)) return card.protocolVersion;
  return 'unknown';
}

/**
 * Validate an A2A Agent Card (/.well-known/agent-card.json).
 *
 * In standard mode (`strict: false`, `targetVersion: 'auto'`), legacy 0.3.x / 0.2.x
 * cards with a valid top-level `url` pass structurally with v1.0 migration warnings
 * for missing `supportedInterfaces`, legacy fields, and missing JWS signatures.
 * Under `strict: true` or `targetVersion: '1.0'`, full A2A v1.0 compliance is enforced.
 *
 * @param {object} card - Parsed Agent Card JSON object.
 * @param {object} [options]
 * @param {object|null} [options.jwks] - Optional JWKS object for cryptographic JWS verification.
 * @param {boolean} [options.strict=false] - Treat warnings (legacy fields, missing signature/interfaces) as errors.
 * @param {'auto'|'1.0'} [options.targetVersion='auto'] - Target A2A schema version ('auto' or '1.0').
 * @returns {object} Validation report.
 */
export function validateA2ACard(card, options = {}) {
  const { jwks = null, strict = false, targetVersion = 'auto' } = options;
  const requireV1 = strict || targetVersion === '1.0';
  const errors = [];
  const warnings = [];
  const hints = [];
  const checks = {};

  if (!card || typeof card !== 'object' || Array.isArray(card)) {
    return {
      mode: 'a2a-card',
      spec: 'A2A v1.0',
      targetVersion,
      detectedVersion: 'invalid',
      valid: false,
      strict,
      errors: ['Agent Card must be a JSON object.'],
      warnings,
      hints,
      checks: { structure: 'fail' },
      summary: 'FAIL: Agent Card is not a valid JSON object.',
    };
  }

  checks.structure = 'pass';

  // Identify legacy top-level fields up front so version detection can guide structural checks
  const foundLegacy = [];
  for (const item of LEGACY_V03_FIELDS) {
    if (Object.prototype.hasOwnProperty.call(card, item.name)) {
      foundLegacy.push(item.name);
    }
  }
  const detectedVersion = detectCardProtocolVersion(card, foundLegacy);

  // 1. Required metadata fields (shared across v0.2.x / v0.3.x / v1.0)
  for (const field of ['name', 'description', 'version']) {
    if (!isNonEmptyString(card[field])) {
      errors.push(`Missing or empty required A2A field '${field}'.`);
    }
  }

  // 2. supportedInterfaces (required in v1.0; warning with valid legacy `url` in auto mode for 0.3.x / 0.2.x)
  if (!Array.isArray(card.supportedInterfaces) || card.supportedInterfaces.length === 0) {
    if (!requireV1 && isLegacyVersion(detectedVersion) && isValidHttpUrl(card.url)) {
      warnings.push(
        `Missing A2A v1.0 field 'supportedInterfaces' on ${detectedVersion} card (using valid legacy 'url' in standard mode). Migrate to 'supportedInterfaces[]' for A2A v1.0.`
      );
      checks.supportedInterfaces = 'legacy-url-fallback';
    } else {
      errors.push("Missing or empty required A2A v1.0 field 'supportedInterfaces' (must be a non-empty array).");
      checks.supportedInterfaces = 'fail';
    }
  } else {
    let interfacesOk = true;
    card.supportedInterfaces.forEach((iface, idx) => {
      if (!iface || typeof iface !== 'object' || Array.isArray(iface)) {
        errors.push(`supportedInterfaces[${idx}] must be an object.`);
        interfacesOk = false;
        return;
      }
      if (!isValidHttpUrl(iface.url)) {
        errors.push(`supportedInterfaces[${idx}].url must be a valid http(s) URL.`);
        interfacesOk = false;
      }
      if (!isNonEmptyString(iface.protocolBinding)) {
        if (isNonEmptyString(iface.transport)) {
          const msg = `supportedInterfaces[${idx}].protocolBinding is required (found legacy field 'transport': '${iface.transport}' — rename to 'protocolBinding' for A2A v1.0).`;
          if (!requireV1 && isLegacyVersion(detectedVersion)) {
            warnings.push(msg);
          } else {
            errors.push(msg);
            interfacesOk = false;
          }
        } else {
          errors.push(`supportedInterfaces[${idx}].protocolBinding is required (e.g., JSONRPC, GRPC, HTTP+JSON).`);
          interfacesOk = false;
        }
      } else if (!KNOWN_BINDINGS.has(iface.protocolBinding)) {
        warnings.push(
          `supportedInterfaces[${idx}].protocolBinding '${iface.protocolBinding}' is non-standard. Known bindings: JSONRPC, GRPC, HTTP+JSON.`
        );
      }
      if (iface.protocolVersion !== undefined && !isNonEmptyString(iface.protocolVersion)) {
        errors.push(`supportedInterfaces[${idx}].protocolVersion must be a non-empty string when present.`);
        interfacesOk = false;
      }
    });
    checks.supportedInterfaces = interfacesOk ? 'pass' : 'fail';
  }

  // 3. capabilities (required object)
  if (!card.capabilities || typeof card.capabilities !== 'object' || Array.isArray(card.capabilities)) {
    errors.push("Missing required A2A field 'capabilities' (must be a JSON object).");
    checks.capabilities = 'fail';
  } else {
    checks.capabilities = 'pass';
  }

  // 4. skills (required array)
  if (!Array.isArray(card.skills)) {
    errors.push("Missing required A2A field 'skills' (must be an array).");
    checks.skills = 'fail';
  } else {
    let skillsOk = true;
    if (card.skills.length === 0) {
      warnings.push("Field 'skills' is empty; publish at least one skill descriptor for agent discovery.");
    }
    card.skills.forEach((skill, idx) => {
      if (!skill || typeof skill !== 'object' || Array.isArray(skill)) {
        errors.push(`skills[${idx}] must be an object.`);
        skillsOk = false;
        return;
      }
      for (const field of ['id', 'name', 'description']) {
        if (!isNonEmptyString(skill[field])) {
          errors.push(`skills[${idx}] is missing required string field '${field}'.`);
          skillsOk = false;
        }
      }
    });
    checks.skills = skillsOk ? 'pass' : 'fail';
  }

  // 5. Optional iconUrl sanity check
  if (card.iconUrl !== undefined && !isValidHttpUrl(card.iconUrl)) {
    errors.push("Optional field 'iconUrl' is present but is not a valid http(s) URL.");
  }

  // 6. Optional input/output mode arrays
  for (const modeField of ['defaultInputModes', 'defaultOutputModes']) {
    if (card[modeField] !== undefined) {
      if (!Array.isArray(card[modeField]) || !card[modeField].every((m) => isNonEmptyString(m))) {
        errors.push(`Optional field '${modeField}' must be an array of non-empty strings.`);
      }
    }
  }

  // 7. Record legacy A2A v0.2.x / v0.3.x warnings
  for (const item of LEGACY_V03_FIELDS) {
    if (foundLegacy.includes(item.name)) {
      warnings.push(item.guidance);
    }
  }
  checks.legacyV03Fields = foundLegacy.length === 0 ? 'clean' : `flagged:${foundLegacy.join(',')}`;

  // 8. JWS signatures presence, algorithm allowlist (EdDSA, ES256), and JWKS / did:key verification
  if (!Array.isArray(card.signatures) || card.signatures.length === 0) {
    warnings.push(
      `No JWS 'signatures' array present. Signed A2A v1.0 Agent Cards should use ${ALLOWED_JWS_ALGS.join(' or ')}.`
    );
    checks.jwsSignature = 'missing';
  } else {
    const { signatures, ...unsignedCard } = card;
    const payloadB64u = base64UrlEncode(canonicalJson(unsignedCard));
    let allSigsStructValid = true;
    let verifiedViaJwks = 0;
    let verifiedViaDidKey = 0;

    signatures.forEach((sigEntry, idx) => {
      if (!sigEntry || typeof sigEntry !== 'object' || Array.isArray(sigEntry)) {
        errors.push(`signatures[${idx}] must be an object with 'protected' and 'signature'.`);
        allSigsStructValid = false;
        return;
      }
      if (!isNonEmptyString(sigEntry.protected) || !isNonEmptyString(sigEntry.signature)) {
        errors.push(`signatures[${idx}] is missing required base64url 'protected' or 'signature' field.`);
        allSigsStructValid = false;
        return;
      }

      let protectedHeader;
      try {
        protectedHeader = JSON.parse(base64UrlDecode(sigEntry.protected).toString('utf8'));
      } catch (err) {
        errors.push(`signatures[${idx}].protected is not valid base64url-encoded JSON: ${err.message}`);
        allSigsStructValid = false;
        return;
      }

      const alg = protectedHeader?.alg;
      if (!ALLOWED_JWS_ALGS.includes(alg)) {
        errors.push(
          `signatures[${idx}] uses disallowed JWS algorithm '${alg ?? ''}'. Allowed algorithms: ${ALLOWED_JWS_ALGS.join(', ')}.`
        );
        allSigsStructValid = false;
        return;
      }

      const canVerifyDidKey = alg === 'EdDSA' && resolveDidKeyJwk(protectedHeader?.kid) !== null;
      if (jwks || canVerifyDidKey) {
        const result = verifyJwsWithJwks({
          protectedB64u: sigEntry.protected,
          payloadB64u,
          signatureB64u: sigEntry.signature,
          jwks,
          allowDidKey: true,
          allowedAlgs: ALLOWED_JWS_ALGS,
        });
        if (!result.verified) {
          errors.push(`signatures[${idx}] cryptographic verification failed: ${result.reason}`);
          allSigsStructValid = false;
        } else if (result.keySource === 'did:key') {
          verifiedViaDidKey += 1;
        } else {
          verifiedViaJwks += 1;
        }
      }
    });

    if (!allSigsStructValid) {
      checks.jwsSignature = 'fail';
    } else if (verifiedViaJwks === signatures.length) {
      checks.jwsSignature = 'verified';
    } else if (verifiedViaDidKey > 0 && verifiedViaJwks + verifiedViaDidKey === signatures.length) {
      checks.jwsSignature = 'verified-did-key';
    } else {
      checks.jwsSignature = 'present-alg-ok-unverified';
      hints.push('Supply --jwks (or sign with an Ed25519 did:key kid) to cryptographically verify Agent Card JWS signature(s).');
    }
  }

  // 9. GetTask / tasks/get conformance hints
  const bindings = Array.isArray(card.supportedInterfaces)
    ? card.supportedInterfaces.map((i) => i?.protocolBinding).filter(Boolean)
    : [];

  hints.push(
    'Task polling conformance: A2A v1.0 standardizes task retrieval as GetTask (JSON-RPC method "GetTask" or HTTP+JSON GET /tasks/{id}). Legacy v0.3.x servers often expose "tasks/get"; verify client/server alias behavior.'
  );
  if (foundLegacy.length > 0 && bindings.includes('JSONRPC')) {
    hints.push(
      'Mixed v0.3.x/v1.0 card detected with JSONRPC binding: test both "GetTask" and "tasks/get" to avoid interoperability failures.'
    );
  }
  if (card.capabilities && card.capabilities.streaming === true) {
    hints.push(
      'capabilities.streaming=true: verify SSE/streaming reconnect falls back cleanly to GetTask / tasks/get polling.'
    );
  }
  if (card.capabilities && card.capabilities.pushNotifications === true) {
    hints.push(
      'capabilities.pushNotifications=true: pair webhook delivery with authenticated GetTask / tasks/get verification.'
    );
  }

  // Strict mode promotes warnings to errors
  if (strict && warnings.length > 0) {
    for (const w of warnings) {
      errors.push(`[strict] ${w}`);
    }
  }

  const valid = errors.length === 0;
  return {
    mode: 'a2a-card',
    spec: 'A2A v1.0',
    targetVersion,
    detectedVersion,
    valid,
    strict,
    errors,
    warnings,
    hints,
    checks,
    summary: valid
      ? `PASS: A2A Agent Card valid [${detectedVersion}] (${warnings.length} warning(s), ${hints.length} conformance hint(s)).`
      : `FAIL: A2A Agent Card failed [${detectedVersion}] with ${errors.length} error(s) and ${warnings.length} warning(s).`,
  };
}
