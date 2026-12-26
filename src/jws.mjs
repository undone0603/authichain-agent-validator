import crypto from 'node:crypto';

export const ALLOWED_JWS_ALGS = Object.freeze(['EdDSA', 'ES256']);

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

/**
 * Decode a base64url string into a UTF-8 Buffer.
 * @param {string} input
 * @returns {Buffer}
 */
export function base64UrlDecode(input) {
  if (typeof input !== 'string' || !/^[A-Za-z0-9_-]*$/.test(input)) {
    throw new Error('Invalid base64url encoding');
  }
  return Buffer.from(input, 'base64url');
}

/**
 * Encode a Buffer or string as base64url without padding.
 * @param {Buffer|string} input
 * @returns {string}
 */
export function base64UrlEncode(input) {
  return Buffer.from(input).toString('base64url');
}

/**
 * Decode a base58btc string into raw bytes (zero-dependency, BigInt).
 * @param {string} input
 * @returns {Buffer}
 */
export function decodeBase58Btc(input) {
  if (typeof input !== 'string' || input.length === 0) {
    throw new Error('Base58btc input must be a non-empty string');
  }
  let num = 0n;
  for (const ch of input) {
    const idx = BASE58_ALPHABET.indexOf(ch);
    if (idx < 0) {
      throw new Error(`Invalid base58btc character '${ch}'`);
    }
    num = num * 58n + BigInt(idx);
  }
  const bytes = [];
  while (num > 0n) {
    bytes.push(Number(num & 0xffn));
    num >>= 8n;
  }
  bytes.reverse();
  let leadingZeros = 0;
  for (const ch of input) {
    if (ch === '1') leadingZeros += 1;
    else break;
  }
  return Buffer.concat([Buffer.alloc(leadingZeros), Buffer.from(bytes)]);
}

/**
 * Resolve an Ed25519 did:key (multicodec prefix 0xed 0x01) into a public OKP JWK.
 * Returns null if the identifier is not a supported Ed25519 did:key.
 * @param {string} did
 * @returns {object|null}
 */
export function resolveDidKeyJwk(did) {
  if (typeof did !== 'string' || !did.startsWith('did:key:z')) {
    return null;
  }
  let decoded;
  try {
    decoded = decodeBase58Btc(did.slice('did:key:z'.length));
  } catch {
    return null;
  }
  // Ed25519 public key multicodec: 0xed 0x01 followed by 32-byte raw key
  if (decoded.length === 34 && decoded[0] === 0xed && decoded[1] === 0x01) {
    return {
      kty: 'OKP',
      crv: 'Ed25519',
      x: decoded.subarray(2).toString('base64url'),
      kid: did,
      alg: 'EdDSA',
      use: 'sig',
    };
  }
  return null;
}

/**
 * Deterministic key-sorted JSON serialization for JWS signing inputs.
 * Note: For strict RFC 8785 JCS interoperability with arbitrary IEEE-754 floats,
 * signers should canonicalize numeric formatting per RFC 8785 §3.2.2.3.
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  const entries = keys
    .filter((k) => value[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`);
  return `{${entries.join(',')}}`;
}

/**
 * Parse a compact JWS string (header.payload.signature).
 * @param {string} token
 * @returns {{ protectedB64u: string, payloadB64u: string, signatureB64u: string, header: object, payload: object }}
 */
export function parseCompactJws(token) {
  if (typeof token !== 'string') {
    throw new Error('Compact JWS must be a string');
  }
  const parts = token.trim().split('.');
  if (parts.length !== 3) {
    throw new Error(`Invalid compact JWS format: expected 3 segments, got ${parts.length}`);
  }
  const [protectedB64u, payloadB64u, signatureB64u] = parts;
  const header = JSON.parse(base64UrlDecode(protectedB64u).toString('utf8'));
  const payload = JSON.parse(base64UrlDecode(payloadB64u).toString('utf8'));
  return { protectedB64u, payloadB64u, signatureB64u, header, payload };
}

/**
 * Compute RFC 7638 SHA-256 JWK Thumbprint (base64url) for EC, OKP, or RSA public JWKs.
 * @param {object} jwk
 * @returns {string|null}
 */
export function jwkThumbprint(jwk) {
  if (!jwk || typeof jwk !== 'object' || typeof jwk.kty !== 'string') {
    return null;
  }
  let canonical;
  if (jwk.kty === 'OKP' && jwk.crv && jwk.x) {
    canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x });
  } else if (jwk.kty === 'EC' && jwk.crv && jwk.x && jwk.y) {
    canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
  } else if (jwk.kty === 'RSA' && jwk.e && jwk.n) {
    canonical = JSON.stringify({ e: jwk.e, kty: jwk.kty, n: jwk.n });
  } else {
    return null;
  }
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('base64url');
}

/**
 * Find matching public JWK(s) in a JWKS object for a given protected header.
 * @param {object} jwks
 * @param {object} header
 * @returns {object[]}
 */
export function selectCandidateJwks(jwks, header) {
  if (!jwks || !Array.isArray(jwks.keys)) {
    return [];
  }
  if (header && typeof header.kid === 'string' && header.kid.length > 0) {
    return jwks.keys.filter((k) => k && k.kid === header.kid);
  }
  return jwks.keys.filter((k) => {
    if (!k) return false;
    if (header?.alg === 'EdDSA') return k.kty === 'OKP' && k.crv === 'Ed25519';
    if (header?.alg === 'ES256') return k.kty === 'EC' && k.crv === 'P-256';
    return false;
  });
}

/**
 * Verify a detached or attached JWS signature against a JWKS or self-contained Ed25519 did:key.
 * Strictly allows only EdDSA (Ed25519) and ES256 (P-256).
 *
 * @param {object} params
 * @param {string} params.protectedB64u
 * @param {string} params.payloadB64u
 * @param {string} params.signatureB64u
 * @param {object|null} [params.jwks]
 * @param {boolean} [params.allowDidKey=true]
 * @param {readonly string[]} [params.allowedAlgs]
 * @returns {{ verified: boolean, alg?: string, kid?: string, keySource?: string, reason?: string }}
 */
export function verifyJwsWithJwks({
  protectedB64u,
  payloadB64u,
  signatureB64u,
  jwks = null,
  allowDidKey = true,
  allowedAlgs = ALLOWED_JWS_ALGS,
}) {
  let header;
  try {
    header = JSON.parse(base64UrlDecode(protectedB64u).toString('utf8'));
  } catch (err) {
    return { verified: false, reason: `Malformed JWS protected header: ${err.message}` };
  }

  const alg = header?.alg;
  if (!allowedAlgs.includes(alg)) {
    return {
      verified: false,
      alg,
      kid: header?.kid,
      reason: `Disallowed or missing JWS algorithm '${alg ?? ''}'. Allowed: ${allowedAlgs.join(', ')}`,
    };
  }

  let candidates = selectCandidateJwks(jwks, header).map((jwk) => ({ jwk, source: 'jwks' }));

  if (candidates.length === 0 && allowDidKey && alg === 'EdDSA' && typeof header?.kid === 'string') {
    const didJwk = resolveDidKeyJwk(header.kid);
    if (didJwk) {
      candidates = [{ jwk: didJwk, source: 'did:key' }];
    }
  }

  if (candidates.length === 0) {
    return {
      verified: false,
      alg,
      kid: header?.kid,
      reason: header?.kid
        ? `No matching key found in JWKS for kid '${header.kid}'`
        : `No compatible key found in JWKS for alg '${alg}'`,
    };
  }

  let signatureBuf;
  try {
    signatureBuf = base64UrlDecode(signatureB64u);
  } catch (err) {
    return { verified: false, alg, kid: header?.kid, reason: `Invalid JWS signature base64url: ${err.message}` };
  }

  const signingInput = Buffer.from(`${protectedB64u}.${payloadB64u}`, 'utf8');

  for (const { jwk, source } of candidates) {
    try {
      const publicKey = crypto.createPublicKey({ key: jwk, format: 'jwk' });
      let ok = false;
      if (alg === 'EdDSA') {
        if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519') continue;
        ok = crypto.verify(null, signingInput, publicKey, signatureBuf);
      } else if (alg === 'ES256') {
        if (jwk.kty !== 'EC' || jwk.crv !== 'P-256') continue;
        ok = crypto.verify('sha256', signingInput, { key: publicKey, dsaEncoding: 'ieee-p1363' }, signatureBuf);
      }
      if (ok) {
        return { verified: true, alg, kid: header?.kid ?? jwk.kid, keySource: source };
      }
    } catch {
      // Try next candidate key if malformed or incompatible
    }
  }

  return {
    verified: false,
    alg,
    kid: header?.kid,
    reason: 'JWS cryptographic signature verification failed against candidate key(s)',
  };
}
