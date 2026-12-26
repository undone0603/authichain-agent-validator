# `SI-RUNTIME-ATTESTATION-v0.1` Specification

**Status:** Draft v0.1 (`$0` open verification layer)  
**Maintainer:** AuthiChain  
**Dependencies:** None (JSON + JWS with `EdDSA` or `ES256`, Node 18+ built-in `crypto`)

## Purpose

`SI-RUNTIME-ATTESTATION-v0.1` provides a lightweight, verifiable runtime attestation envelope that distinguishes live LLM inference endpoints from deterministic tool routers, prevents replay attacks with short-lived caller nonces, and enforces strict key separation between caller signing keys and out-of-band approval keys.

## Payload Schema

| Field | Type | Required | Rule |
| :--- | :--- | :--- | :--- |
| `specVersion` | string | Yes | Must equal `"SI-RUNTIME-ATTESTATION-v0.1"`. |
| `issuer` | string | Yes | Non-empty issuer URI or DID. |
| `subject` | string | Yes | Non-empty target agent identifier. |
| `runtimeClass` | string | Yes | Strictly `"live_llm_runtime"` or `"deterministic_tool"`. |
| `issuedAt` | string \| number | Yes | ISO-8601 timestamp or Unix epoch seconds (max 5s future skew). |
| `expiresAt` | string \| number | No | If present, must satisfy `0 < (expiresAt - issuedAt) <= 120s` and `now <= expiresAt`. |
| `callerNonce` | string | Yes | Cryptographically random nonce supplied by the caller. |
| `nonceTtlSeconds` | number | Yes | Positive number, strictly `<= 120`. |
| `echoedNonce` | string | Yes | Exact, case-sensitive match to `callerNonce`. |
| `nonceSource` | object | No | Optional `{ name, url }` for query-param nonce echo checks (e.g., NEAR AI `?nonce=<value>`). |
| `approval_key` / `approvalKey` | object \| string | Recommended | Out-of-band approval JWK, `kid`, or RFC 7638 SHA-256 thumbprint (`jkt`). |
| `callerJwks` | object | No | Caller JWKS object (or pass separately via `--jwks`). |

## Security Requirements

1. **Runtime Classification Integrity:** Endpoints MUST declare either `live_llm_runtime` or `deterministic_tool`. Hybrid, async-CRM, or ambiguous strings fail validation.
2. **120-Second Caller-Nonce TTL Cap:** `nonceTtlSeconds` MUST be `<= 120`. Stale attestations where `(now - issuedAt) > nonceTtlSeconds` fail validation.
3. **Exact Nonce Echo:** `echoedNonce === callerNonce` with zero trimming or case-folding. When `nonceSource.url` is provided (for example, NEAR AI attestation URLs carrying `?nonce=...`), the query parameter value MUST also equal `callerNonce` verbatim.
4. **Out-of-Band `approval_key` Exclusion:** The `approval_key` MUST NOT appear inside the caller JWKS—neither by matching `kid` nor by matching public key material (RFC 7638 SHA-256 JWK thumbprint, even if assigned a different `kid`).
5. **JWS Envelope Algorithms:** Signed compact JWS envelopes MUST use `EdDSA` (Ed25519) or `ES256` (P-256). Algorithms such as `none` and `HS256` are rejected.
