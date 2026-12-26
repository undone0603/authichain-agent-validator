#!/usr/bin/env node
import fs from 'node:fs/promises';
import path from 'node:path';
import { validateA2ACard, validateSiRuntimeAttestation } from '../src/index.mjs';

const VERSION = '0.1.2';
const FETCH_TIMEOUT_MS = 15000;

const HELP_TEXT = `authichain-validate v${VERSION} — Zero-dependency A2A v1.0 & SI-RUNTIME-ATTESTATION-v0.1 validator

Usage:
  node bin/validate.mjs --mode <a2a-card|si-runtime> --input <path|url> [options]

Options:
  --mode <mode>              Validation mode: 'a2a-card' or 'si-runtime' (required)
  --input <path|url>         Local JSON/JWS file path or HTTP(S) URL (required unless --url used)
  --url <url>                Convenience alias for --input <url>
  --jwks <path|url>          Optional caller JWKS for JWS verification and approval_key exclusion
  --expected-nonce <val>     Optional expected caller nonce (exact echo check, si-runtime only)
  --target-version <v>       Target A2A card version: 'auto' (default) or '1.0'
  --now <iso|epoch>          Optional reference timestamp for deterministic TTL evaluation
  --strict                   Promote warnings (legacy v0.3.x fields, missing signature) to errors
  --format <text|json>       Output format (default: text)
  --version                  Print version and exit
  --help                     Print this help message and exit
`;

function parseArgs(argv) {
  const args = {
    mode: null,
    input: null,
    jwks: null,
    expectedNonce: null,
    targetVersion: 'auto',
    now: null,
    strict: false,
    format: 'text',
    help: false,
    version: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token === '--help' || token === '-h') args.help = true;
    else if (token === '--version' || token === '-v') args.version = true;
    else if (token === '--strict') args.strict = true;
    else if (token === '--mode') args.mode = argv[++i];
    else if (token === '--input' || token === '--url') args.input = argv[++i];
    else if (token === '--jwks') args.jwks = argv[++i];
    else if (token === '--expected-nonce') args.expectedNonce = argv[++i];
    else if (token === '--target-version') args.targetVersion = argv[++i];
    else if (token === '--now') args.now = argv[++i];
    else if (token === '--format') args.format = argv[++i];
    else throw new Error(`Unknown option: ${token}`);
  }
  return args;
}

function isHttpUrl(target) {
  return typeof target === 'string' && (target.startsWith('https://') || target.startsWith('http://'));
}

async function readTargetText(target) {
  if (isHttpUrl(target)) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
    try {
      const res = await fetch(target, {
        headers: {
          Accept: 'application/a2a+json, application/json, application/jose, text/plain;q=0.9',
        },
        signal: controller.signal,
        redirect: 'follow',
      });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status} fetching ${target}`);
      }
      return await res.text();
    } finally {
      clearTimeout(timer);
    }
  }
  const resolved = path.resolve(process.cwd(), target);
  return await fs.readFile(resolved, 'utf8');
}

function parseInputPayload(rawText) {
  const trimmed = rawText.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    return JSON.parse(trimmed);
  }
  // Treat non-JSON text as compact JWS envelope
  return trimmed;
}

function formatTextReport(report) {
  const lines = [report.summary];
  if (report.detectedVersion) {
    lines.push(`Detected version: ${report.detectedVersion}`);
  }
  if (report.checks && Object.keys(report.checks).length > 0) {
    lines.push('Checks:');
    for (const [k, v] of Object.entries(report.checks)) {
      lines.push(`  - ${k}: ${v}`);
    }
  }
  if (report.errors.length > 0) {
    lines.push('Errors:');
    for (const err of report.errors) lines.push(`  [ERROR] ${err}`);
  }
  if (report.warnings.length > 0) {
    lines.push('Warnings:');
    for (const warn of report.warnings) lines.push(`  [WARN]  ${warn}`);
  }
  if (report.hints.length > 0) {
    lines.push('Hints:');
    for (const hint of report.hints) lines.push(`  [HINT]  ${hint}`);
  }
  return lines.join('\n');
}

async function emitGitHubAnnotations(report) {
  if (process.env.GITHUB_ACTIONS !== 'true') return;
  for (const err of report.errors) {
    process.stderr.write(`::error::${err.replace(/\r?\n/g, ' ')}\n`);
  }
  for (const warn of report.warnings) {
    process.stderr.write(`::warning::${warn.replace(/\r?\n/g, ' ')}\n`);
  }
  const summaryPath = process.env.GITHUB_STEP_SUMMARY;
  if (summaryPath) {
    const md = [
      `### AuthiChain Agent Validator — \`${report.mode}\``,
      '',
      `**Result:** ${report.valid ? 'PASS' : 'FAIL'}`,
      '',
      report.errors.length ? `**Errors (${report.errors.length}):**\n${report.errors.map((e) => `- ${e}`).join('\n')}` : '',
      report.warnings.length ? `**Warnings (${report.warnings.length}):**\n${report.warnings.map((w) => `- ${w}`).join('\n')}` : '',
      report.hints.length ? `**Hints (${report.hints.length}):**\n${report.hints.map((h) => `- ${h}`).join('\n')}` : '',
      '',
    ]
      .filter(Boolean)
      .join('\n');
    await fs.appendFile(summaryPath, `${md}\n`, 'utf8');
  }
}

async function main() {
  let args;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`${err.message}\n\n${HELP_TEXT}`);
    process.exit(2);
  }

  if (args.help) {
    process.stdout.write(HELP_TEXT);
    return;
  }
  if (args.version) {
    process.stdout.write(`${VERSION}\n`);
    return;
  }

  if (!args.mode || !['a2a-card', 'si-runtime'].includes(args.mode)) {
    process.stderr.write(`Missing or invalid --mode. Use 'a2a-card' or 'si-runtime'.\n\n${HELP_TEXT}`);
    process.exit(2);
  }
  if (!args.input) {
    process.stderr.write(`Missing required --input <path|url> (or --url <url>).\n\n${HELP_TEXT}`);
    process.exit(2);
  }
  if (!['text', 'json'].includes(args.format)) {
    process.stderr.write(`Invalid --format '${args.format}'. Use 'text' or 'json'.\n`);
    process.exit(2);
  }
  if (!['auto', '1.0'].includes(args.targetVersion)) {
    process.stderr.write(`Invalid --target-version '${args.targetVersion}'. Use 'auto' or '1.0'.\n`);
    process.exit(2);
  }

  let inputData;
  let jwksData = null;
  try {
    const raw = await readTargetText(args.input);
    inputData = parseInputPayload(raw);
    if (args.jwks) {
      const rawJwks = await readTargetText(args.jwks);
      jwksData = JSON.parse(rawJwks);
    }
  } catch (err) {
    process.stderr.write(`Input error: ${err.message}\n`);
    process.exit(2);
  }

  const report =
    args.mode === 'a2a-card'
      ? validateA2ACard(inputData, {
          jwks: jwksData,
          strict: args.strict,
          targetVersion: args.targetVersion,
        })
      : validateSiRuntimeAttestation(inputData, {
          jwks: jwksData,
          expectedNonce: args.expectedNonce,
          now: args.now ?? Date.now(),
          strict: args.strict,
        });

  await emitGitHubAnnotations(report);

  if (args.format === 'json') {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    process.stdout.write(`${formatTextReport(report)}\n`);
  }

  process.exit(report.valid ? 0 : 1);
}

main();
