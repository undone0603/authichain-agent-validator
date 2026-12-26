# `@authichain/agent-validator`

Zero-dependency Node 18+ CLI, library, and composite GitHub Action for AuthiChain's open agent verification layer (`$0` spend, Node built-ins only, zero external packages).

## Validation Modes

1. **`a2a-card` — A2A v1.0 Agent Card (`/.well-known/agent-card.json`)**
   - Checks required v1.0 fields (`name`, `description`, `version`, `supportedInterfaces[]`, `capabilities`, `skills[]`).
   - Validates `iconUrl` and input/output mode arrays when present.
   - Flags legacy v0.3.x top-level fields (`url`, `protocolVersion`, `additionalInterfaces`) as warnings (or errors under `--strict`).
   - Verifies JWS `signatures[]` presence and algorithm allowlist (`EdDSA`, `ES256`), plus full cryptographic verification when `--jwks` is supplied.
   - Emits `GetTask` / `tasks/get` conformance hints for JSON-RPC, HTTP+JSON, streaming, and push notification setups.

2. **`si-runtime` — `SI-RUNTIME-ATTESTATION-v0.1`**
   - Enforces `runtimeClass` strictly as `live_llm_runtime` or `deterministic_tool`.
   - Enforces the `<= 120s` caller-nonce TTL cap and freshness window against `issuedAt` / `expiresAt`.
   - Verifies exact, case-sensitive `echoedNonce === callerNonce` matching (plus query-param echo such as NEAR AI `?nonce=...` when `nonceSource.url` is present).
   - Verifies out-of-band `approval_key` exclusion from caller JWKS by both `kid` and RFC 7638 SHA-256 JWK thumbprint (catching key reuse even under a renamed `kid`).
   - Supports compact JWS verification (`EdDSA`, `ES256`) when `--jwks` is supplied.

## Quick Start (CLI)

```bash
cd authichain-agent-validator

# Run self-tests (ephemeral TEST-ONLY keys generated in memory)
node --test test/self-test.mjs

# Validate an A2A v1.0 Agent Card
node bin/validate.mjs --mode a2a-card --input https://example.com/.well-known/agent-card.json --strict

# Validate a local Agent Card with JWKS cryptographic verification
node bin/validate.mjs --mode a2a-card --input ./agent-card.json --jwks ./jwks.json --format json

# Validate a SI-RUNTIME-ATTESTATION-v0.1 payload
node bin/validate.mjs \
  --mode si-runtime \
  --input ./attestation.json \
  --jwks ./caller-jwks.json \
  --expected-nonce "$CALLER_NONCE"
```

Exit codes: `0` = valid, `1` = validation failure, `2` = CLI / input error.

## GitHub Action Usage

```yaml
name: Verify Agent Layer
on: [push, pull_request]

jobs:
  validate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "20"
      - uses: ./
        with:
          mode: a2a-card
          input: ./path/to/.well-known/agent-card.json
          strict: "true"
```

## Programmatic Usage

```js
import { validateA2ACard, validateSiRuntimeAttestation } from '@authichain/agent-validator';

const cardReport = validateA2ACard(cardJson, { jwks, strict: true });
const runtimeReport = validateSiRuntimeAttestation(attestationJson, { jwks, expectedNonce });
```

## Security Notes

- Zero runtime or dev dependencies (`dependencies: {}`, `devDependencies: {}`).
- Uses only Node 18+ built-in modules (`node:crypto`, `node:fs/promises`, `node:path`, `fetch`).
- No real private keys are included anywhere in this repository. All test suites generate ephemeral TEST-ONLY Ed25519 and P-256 keys in memory and discard them on exit.
