import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  validateA2ACard,
  validateSiRuntimeAttestation,
  canonicalJson,
  jwkThumbprint,
  resolveDidKeyJwk,
} from '../src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, '../bin/validate.mjs');
const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

function encodeBase58Btc(buffer) {
  let num = 0n;
  for (const b of buffer) num = (num << 8n) + BigInt(b);
  let out = '';
  while (num > 0n) {
    out = BASE58_ALPHABET[Number(num % 58n)] + out;
    num /= 58n;
  }
  for (const b of buffer) {
    if (b === 0) out = '1' + out;
    else break;
  }
  return out;
}

// Generate ephemeral TEST-ONLY keys in memory (never persisted, zero real keys)
function createEphemeralEd25519(kid) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicJwk = { ...publicKey.export({ format: 'jwk' }), kid, alg: 'EdDSA', use: 'sig' };
  const rawPub = Buffer.from(publicJwk.x, 'base64url');
  const didKey = `did:key:z${encodeBase58Btc(Buffer.concat([Buffer.from([0xed, 0x01]), rawPub]))}`;
  return { publicKey, privateKey, publicJwk, didKey };
}

function createEphemeralEs256(kid) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const publicJwk = { ...publicKey.export({ format: 'jwk' }), kid, alg: 'ES256', use: 'sig' };
  return { publicKey, privateKey, publicJwk };
}

function signDetachedCardEd25519(card, keyObj, kidOverride = null) {
  const kid = kidOverride ?? keyObj.publicJwk.kid;
  const protectedB64u = Buffer.from(JSON.stringify({ alg: 'EdDSA', kid, typ: 'JOSE' })).toString('base64url');
  const payloadB64u = Buffer.from(canonicalJson(card), 'utf8').toString('base64url');
  const signingInput = Buffer.from(`${protectedB64u}.${payloadB64u}`, 'utf8');
  const signatureB64u = crypto.sign(null, signingInput, keyObj.privateKey).toString('base64url');
  return {
    ...card,
    signatures: [{ protected: protectedB64u, signature: signatureB64u }],
  };
}

function signDetachedCardEs256(card, keyObj) {
  const protectedB64u = Buffer.from(JSON.stringify({ alg: 'ES256', kid: keyObj.publicJwk.kid, typ: 'JWS' })).toString('base64url');
  const payloadB64u = Buffer.from(canonicalJson(card), 'utf8').toString('base64url');
  const signingInput = Buffer.from(`${protectedB64u}.${payloadB64u}`, 'utf8');
  const signatureB64u = crypto
    .sign('sha256', signingInput, { key: keyObj.privateKey, dsaEncoding: 'ieee-p1363' })
    .toString('base64url');
  return {
    ...card,
    signatures: [{ protected: protectedB64u, signature: signatureB64u }],
  };
}

function signCompactJwsEd25519(payload, keyObj) {
  const protectedB64u = Buffer.from(JSON.stringify({ alg: 'EdDSA', kid: keyObj.publicJwk.kid, typ: 'JWT' })).toString('base64url');
  const payloadB64u = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const signingInput = Buffer.from(`${protectedB64u}.${payloadB64u}`, 'utf8');
  const signatureB64u = crypto.sign(null, signingInput, keyObj.privateKey).toString('base64url');
  return `${protectedB64u}.${payloadB64u}.${signatureB64u}`;
}

function baseValidV1Card() {
  return {
    name: 'AuthiChain Test Verification Agent',
    description: 'TEST-ONLY fixture agent card for A2A v1.0 conformance checks.',
    version: '1.0.0',
    iconUrl: 'https://authichain.example/icon.png',
    supportedInterfaces: [
      {
        url: 'https://authichain.example/a2a',
        protocolBinding: 'JSONRPC',
        protocolVersion: '1.0',
      },
    ],
    capabilities: {
      streaming: true,
      pushNotifications: false,
    },
    defaultInputModes: ['text/plain', 'application/json'],
    defaultOutputModes: ['application/json'],
    skills: [
      {
        id: 'verify-agent-card',
        name: 'Verify Agent Card',
        description: 'Validates A2A v1.0 cards and JWS signatures.',
      },
    ],
  };
}

// --- A2A v1.0 Agent Card Validator Tests ---

test('A2A v1.0: valid EdDSA-signed Agent Card passes strict verification', () => {
  const key = createEphemeralEd25519('test-ed25519-1');
  const signedCard = signDetachedCardEd25519(baseValidV1Card(), key);
  const report = validateA2ACard(signedCard, { jwks: { keys: [key.publicJwk] }, strict: true });

  assert.equal(report.valid, true);
  assert.equal(report.detectedVersion, '1.0');
  assert.equal(report.errors.length, 0);
  assert.equal(report.checks.jwsSignature, 'verified');
  assert.equal(report.checks.legacyV03Fields, 'clean');
  assert.ok(report.hints.some((h) => h.includes('GetTask') && h.includes('tasks/get')));
});

test('A2A v1.0: self-contained did:key Ed25519 signature verifies without external JWKS', () => {
  const key = createEphemeralEd25519('ignored-kid');
  const resolved = resolveDidKeyJwk(key.didKey);
  assert.equal(resolved.x, key.publicJwk.x);

  const signedCard = signDetachedCardEd25519(baseValidV1Card(), key, key.didKey);
  const report = validateA2ACard(signedCard, { strict: true });

  assert.equal(report.valid, true);
  assert.equal(report.detectedVersion, '1.0');
  assert.equal(report.checks.jwsSignature, 'verified-did-key');
});

test('A2A v1.0: valid ES256-signed Agent Card passes cryptographic verification', () => {
  const key = createEphemeralEs256('test-es256-1');
  const signedCard = signDetachedCardEs256(baseValidV1Card(), key);
  const report = validateA2ACard(signedCard, { jwks: { keys: [key.publicJwk] }, strict: true });

  assert.equal(report.valid, true);
  assert.equal(report.checks.jwsSignature, 'verified');
});

test('A2A v1.0: missing required v1.0 fields fails validation', () => {
  const broken = { name: 'Incomplete Agent' };
  const report = validateA2ACard(broken);

  assert.equal(report.valid, false);
  assert.ok(report.errors.some((e) => e.includes('supportedInterfaces')));
  assert.ok(report.errors.some((e) => e.includes('capabilities')));
  assert.ok(report.errors.some((e) => e.includes('skills')));
});

test('A2A v1.0: legacy v0.3.x mixed fields warn in standard mode, report mixed version, and fail in strict mode', () => {
  const mixedCard = {
    ...baseValidV1Card(),
    url: 'https://legacy.example/a2a',
    protocolVersion: '1.0',
    additionalInterfaces: [{ url: 'https://legacy.example/grpc', transport: 'GRPC' }],
    security: [{ bearerAuth: [] }],
  };

  const standard = validateA2ACard(mixedCard, { strict: false });
  assert.equal(standard.valid, true);
  assert.equal(standard.detectedVersion, 'mixed-v1.0-with-legacy');
  assert.equal(standard.checks.legacyV03Fields, 'flagged:url,protocolVersion,additionalInterfaces,security');
  assert.ok(standard.hints.some((h) => h.includes('GetTask') && h.includes('tasks/get')));

  const strict = validateA2ACard(mixedCard, { strict: true });
  assert.equal(strict.valid, false);
  assert.ok(strict.errors.some((e) => e.includes('[strict]') && e.includes('url')));
});

test('A2A v0.1.2 regression: v0.2.5 preferredTransport + supportedInterfaces[].transport PASSES standard mode, FAILS strict and targetVersion=1.0', () => {
  const v025Card = {
    ...baseValidV1Card(),
    protocolVersion: '0.2.5',
    url: 'https://example.test/a2a',
    preferredTransport: 'JSONRPC',
    additionalInterfaces: [{ url: 'https://example.test/a2a', transport: 'JSONRPC' }],
    supportedInterfaces: [{ url: 'https://example.test/a2a', transport: 'JSONRPC' }],
  };

  const std = validateA2ACard(v025Card);
  assert.equal(std.valid, true);
  assert.equal(std.detectedVersion, '0.2.5');
  assert.ok(std.warnings.some((w) => w.includes("found legacy field 'transport'") && w.includes('protocolBinding')));
  assert.ok(std.warnings.some((w) => w.includes('preferredTransport')));
  assert.ok(std.warnings.some((w) => w.includes('additionalInterfaces')));
  assert.ok(std.warnings.some((w) => w.includes("'url'")));
  assert.ok(std.warnings.some((w) => w.includes("'protocolVersion'")));
  assert.ok(std.warnings.some((w) => w.includes("No JWS 'signatures'")));

  const targetV1 = validateA2ACard(v025Card, { targetVersion: '1.0' });
  assert.equal(targetV1.valid, false);
  assert.ok(targetV1.errors.some((e) => e.includes("found legacy field 'transport'")));

  const strict = validateA2ACard(v025Card, { strict: true });
  assert.equal(strict.valid, false);
  assert.equal(strict.checks.supportedInterfaces, 'fail');
});

test('A2A v0.1.2 regression: valid v0.3.0 card with top-level url PASSES standard mode, FAILS strict and targetVersion=1.0', () => {
  const { supportedInterfaces, ...rest } = baseValidV1Card();
  const v030Card = {
    ...rest,
    protocolVersion: '0.3.0',
    url: 'https://example.test/a2a',
  };

  const std = validateA2ACard(v030Card);
  assert.equal(std.valid, true);
  assert.equal(std.detectedVersion, '0.3.0');
  assert.equal(std.checks.supportedInterfaces, 'legacy-url-fallback');
  assert.ok(std.warnings.some((w) => w.includes('supportedInterfaces')));
  assert.ok(std.warnings.some((w) => w.includes("'url'")));
  assert.ok(std.warnings.some((w) => w.includes("'protocolVersion'")));
  assert.ok(std.warnings.some((w) => w.includes("No JWS 'signatures'")));

  const targetV1 = validateA2ACard(v030Card, { targetVersion: '1.0' });
  assert.equal(targetV1.valid, false);
  assert.ok(targetV1.errors.some((e) => e.includes('supportedInterfaces')));

  const strict = validateA2ACard(v030Card, { strict: true });
  assert.equal(strict.valid, false);
  assert.equal(strict.checks.supportedInterfaces, 'fail');
});

test('A2A v1.0: disallowed JWS algorithm (HS256) fails validation', () => {
  const badSigCard = {
    ...baseValidV1Card(),
    signatures: [
      {
        protected: Buffer.from(JSON.stringify({ alg: 'HS256', kid: 'bad' })).toString('base64url'),
        signature: Buffer.from('not-allowed').toString('base64url'),
      },
    ],
  };
  const report = validateA2ACard(badSigCard);

  assert.equal(report.valid, false);
  assert.equal(report.checks.jwsSignature, 'fail');
  assert.ok(report.errors.some((e) => e.includes('HS256')));
});

// --- SI-RUNTIME-ATTESTATION-v0.1 Validator Tests ---

test('SI-RUNTIME-ATTESTATION-v0.1: valid live_llm_runtime JWS passes all checks', () => {
  const callerKey = createEphemeralEd25519('caller-key-1');
  const approvalKey = createEphemeralEd25519('approval-oob-1');
  const nowSec = Math.floor(Date.now() / 1000);
  const nonce = 'n_9f8e7d6c5b4a3210';

  const payload = {
    specVersion: 'SI-RUNTIME-ATTESTATION-v0.1',
    issuer: 'https://attest.authichain.example',
    subject: 'agent:authichain-verifier',
    runtimeClass: 'live_llm_runtime',
    issuedAt: new Date(nowSec * 1000).toISOString(),
    expiresAt: new Date((nowSec + 120) * 1000).toISOString(),
    callerNonce: nonce,
    nonceTtlSeconds: 120,
    echoedNonce: nonce,
    nonceSource: {
      name: 'nonce',
      url: `https://cloud-api.near.ai/v1/attestation/report?nonce=${nonce}`,
    },
    approval_key: approvalKey.publicJwk,
  };

  const token = signCompactJwsEd25519(payload, callerKey);
  const report = validateSiRuntimeAttestation(token, {
    jwks: { keys: [callerKey.publicJwk] },
    expectedNonce: nonce,
    now: nowSec + 30,
    strict: true,
  });

  assert.equal(report.valid, true);
  assert.equal(report.checks.runtimeClass, 'live_llm_runtime');
  assert.equal(report.checks.nonceTtl, 'pass');
  assert.equal(report.checks.freshness, 'pass');
  assert.equal(report.checks.nonceEcho, 'pass');
  assert.equal(report.checks.nonceQueryParam, 'pass');
  assert.equal(report.checks.approvalKeyExclusion, 'pass');
  assert.equal(report.checks.jwsSignature, 'verified');
});

test('SI-RUNTIME-ATTESTATION-v0.1: valid deterministic_tool payload passes', () => {
  const callerKey = createEphemeralEd25519('caller-det-1');
  const approvalKey = createEphemeralEd25519('approval-det-1');
  const nowSec = Math.floor(Date.now() / 1000);
  const nonce = 'det_nonce_42';

  const payload = {
    specVersion: 'SI-RUNTIME-ATTESTATION-v0.1',
    issuer: 'https://router.authichain.example',
    subject: 'agent:deterministic-router',
    runtimeClass: 'deterministic_tool',
    issuedAt: nowSec,
    callerNonce: nonce,
    nonceTtlSeconds: 60,
    echoedNonce: nonce,
    approval_key: approvalKey.publicJwk,
  };

  const report = validateSiRuntimeAttestation(payload, {
    jwks: { keys: [callerKey.publicJwk] },
    now: nowSec + 10,
    strict: true,
  });

  assert.equal(report.valid, true);
  assert.equal(report.checks.runtimeClass, 'deterministic_tool');
  assert.equal(report.checks.approvalKeyExclusion, 'pass');
});

test('SI-RUNTIME-ATTESTATION-v0.1: rejects invalid runtimeClass and TTL > 120s', () => {
  const nowSec = Math.floor(Date.now() / 1000);
  const payload = {
    specVersion: 'SI-RUNTIME-ATTESTATION-v0.1',
    issuer: 'https://attest.authichain.example',
    subject: 'agent:bad',
    runtimeClass: 'hybrid_unknown',
    issuedAt: nowSec,
    callerNonce: 'abc',
    nonceTtlSeconds: 300,
    echoedNonce: 'abc',
  };

  const report = validateSiRuntimeAttestation(payload, { now: nowSec });
  assert.equal(report.valid, false);
  assert.equal(report.checks.runtimeClass, 'fail');
  assert.equal(report.checks.nonceTtl, 'fail');
});

test('SI-RUNTIME-ATTESTATION-v0.1: rejects expired caller nonce', () => {
  const nowSec = Math.floor(Date.now() / 1000);
  const payload = {
    specVersion: 'SI-RUNTIME-ATTESTATION-v0.1',
    issuer: 'https://attest.authichain.example',
    subject: 'agent:stale',
    runtimeClass: 'live_llm_runtime',
    issuedAt: nowSec - 125,
    callerNonce: 'stale_1',
    nonceTtlSeconds: 120,
    echoedNonce: 'stale_1',
  };

  const report = validateSiRuntimeAttestation(payload, { now: nowSec });
  assert.equal(report.valid, false);
  assert.equal(report.checks.freshness, 'fail');
});

test('SI-RUNTIME-ATTESTATION-v0.1: rejects mismatched nonce echo and NEAR AI query param', () => {
  const nowSec = Math.floor(Date.now() / 1000);
  const payload = {
    specVersion: 'SI-RUNTIME-ATTESTATION-v0.1',
    issuer: 'https://attest.authichain.example',
    subject: 'agent:mismatch',
    runtimeClass: 'live_llm_runtime',
    issuedAt: nowSec,
    callerNonce: 'expected_nonce_ABC',
    nonceTtlSeconds: 120,
    echoedNonce: 'expected_nonce_abc',
    nonceSource: {
      name: 'nonce',
      url: 'https://cloud-api.near.ai/v1/attestation/report?nonce=wrong_query_nonce',
    },
  };

  const report = validateSiRuntimeAttestation(payload, { now: nowSec });
  assert.equal(report.valid, false);
  assert.equal(report.checks.nonceEcho, 'fail');
  assert.equal(report.checks.nonceQueryParam, 'fail');
});

test('SI-RUNTIME-ATTESTATION-v0.1: rejects out-of-band approval_key leaked into caller JWKS (even with renamed kid)', () => {
  const approvalKey = createEphemeralEd25519('approval-oob-real');
  const renamedLeakJwk = { ...approvalKey.publicJwk, kid: 'disguised-caller-kid' };
  const nowSec = Math.floor(Date.now() / 1000);

  const payload = {
    specVersion: 'SI-RUNTIME-ATTESTATION-v0.1',
    issuer: 'https://attest.authichain.example',
    subject: 'agent:key-leak',
    runtimeClass: 'live_llm_runtime',
    issuedAt: nowSec,
    callerNonce: 'nonce_leak',
    nonceTtlSeconds: 120,
    echoedNonce: 'nonce_leak',
    approval_key: approvalKey.publicJwk,
  };

  const report = validateSiRuntimeAttestation(payload, {
    jwks: { keys: [renamedLeakJwk] },
    now: nowSec,
  });

  assert.equal(report.valid, false);
  assert.equal(report.checks.approvalKeyExclusion, 'fail');
  assert.ok(report.errors.some((e) => e.includes(jwkThumbprint(approvalKey.publicJwk))));
});

test('CLI smoke test: runs bin/validate.mjs v0.1.2 with JSON output and --url alias support', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'ac-validator-test-'));
  try {
    const key = createEphemeralEd25519('cli-ed25519');
    const cardPath = path.join(tmpDir, 'agent-card.json');
    const jwksPath = path.join(tmpDir, 'jwks.json');

    await fs.writeFile(cardPath, JSON.stringify(signDetachedCardEd25519(baseValidV1Card(), key)));
    await fs.writeFile(jwksPath, JSON.stringify({ keys: [key.publicJwk] }));

    const out = execFileSync(
      process.execPath,
      [CLI_PATH, '--mode', 'a2a-card', '--input', cardPath, '--jwks', jwksPath, '--strict', '--format', 'json'],
      { encoding: 'utf8' }
    );
    const parsed = JSON.parse(out);
    assert.equal(parsed.valid, true);
    assert.equal(parsed.checks.jwsSignature, 'verified');

    const ver = execFileSync(process.execPath, [CLI_PATH, '--version'], { encoding: 'utf8' }).trim();
    assert.equal(ver, '0.1.2');

    const help = execFileSync(process.execPath, [CLI_PATH, '--help'], { encoding: 'utf8' });
    assert.ok(help.includes('--url <url>'));
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});
