// Attestation array parsing and signature verification per A2A-IDF §1.
//
// An attestation is an Ed25519-signed claim made by one identity (`issuer`)
// about another (`subject`). Verifiers stack attestations to assemble a
// Level 2 verification result.
//
// Payload canonicalization uses RFC 8785 JCS so the same claim shape
// produces the same signing input across implementations.
//
// Two signed structures are read:
//
//   - `Attestation`, the claim form: string `issuer` and `subject` keyids, a
//     `claim` object and Unix-second `issuedAt` / `expiresAt`. The issuer
//     signs the JCS form of those five members; the signature is base64.
//
//   - `RegistryAttestation`, the Level 2 organization attestation of the
//     conformance suite (opena2a-org/a2a-idf-conformance, fixtures/levels):
//     `type: "organization"`, object `issuer` and `subject`, and
//     `verifiedAt` / `expiresAt` timestamps. The issuer signs the JCS form of
//     the whole attestation minus `signature`; the signature is base64url.
//
// An entry is read as the first form when its `issuer` is a string and as
// the second otherwise, so neither form can be taken for the other.
//
// A `RegistryAttestation` is published by its registry, so anyone can copy
// one. It verifies only against `expectedSubject`, the agent the caller says
// it has to be about; without that option it fails with `subject-unbound`.

import * as ed25519 from "@noble/ed25519";
import { canonicalize, hasLoneSurrogate } from "./canonical-json.js";
import { isTimestamp, timestampOf } from "./timestamps.js";

export interface Attestation {
  /** keyid URL (the issuer's public-key document). */
  issuer: string;
  /** keyid URL or address the issuer is attesting about. */
  subject: string;
  /** Free-form claim object (e.g., { type: "domain-control", domain: "acme.com" }). */
  claim: Record<string, unknown>;
  /** Unix seconds at which the attestation was issued. */
  issuedAt: number;
  /** Unix seconds after which this attestation is no longer valid. */
  expiresAt: number;
  /** Ed25519 signature, base64 (standard, with padding). */
  signature: string;
}

/**
 * Level 2 organization attestation as the conformance suite signs it. Members
 * other than the ones named here are allowed and are covered by the
 * signature.
 */
export interface RegistryAttestation {
  type: "organization";
  /** The registry that vouches for the subject. `kid` names its signing key. */
  issuer: { name: string; kid: string; url: string };
  /** The agent vouched for: its organization, agentId URN and key id. */
  subject: { organization: string; agentId: string; kid: string };
  /** `YYYY-MM-DDTHH:MM:SSZ`; the attestation is not valid before it. */
  verifiedAt: string;
  /** `YYYY-MM-DDTHH:MM:SSZ`; the attestation is not valid after it. */
  expiresAt: string;
  /** Ed25519 signature, base64url without padding. */
  signature: string;
  [member: string]: unknown;
}

export type AnyAttestation = Attestation | RegistryAttestation;

export interface VerifyAttestationOptions {
  /**
   * Resolver that turns an attestation's issuer into a raw 32-byte Ed25519
   * public key. It is called with the `issuer` keyid of an `Attestation`
   * (typically a thin wrapper around `resolveKeyid`) and with `issuer.kid`
   * of a `RegistryAttestation`. `issuer.url` of the latter is not signed
   * evidence of who holds the key, so resolve a kid to a key pinned for it.
   */
  resolveIssuerKey: (issuerKeyid: string) => Promise<Uint8Array>;
  /** Wall-clock seconds; defaults to `Date.now()/1000`. */
  nowSeconds?: number;
  /**
   * The agent a `RegistryAttestation` must be about: the `agentId` and the
   * public-key `kid` its AgentCard declares. Required for that structure: no
   * `RegistryAttestation` verifies without it (`subject-unbound`), and one
   * issued to another agent or key fails with `subject-mismatch`. An
   * `Attestation` is not checked against it.
   */
  expectedSubject?: { agentId: string; kid: string };
}

export type AttestationVerifyResult =
  | { ok: true; attestation: AnyAttestation }
  | { ok: false; reason: AttestationFailureReason; attestation: AnyAttestation };

export type AttestationFailureReason =
  | "expired"
  | "issued-in-future"
  | "issuer-key-unresolvable"
  | "signature-invalid"
  | "subject-mismatch"
  | "subject-unbound"
  | "malformed";

const SKEW_SECONDS = 60;

export async function verifyAttestation(
  raw: unknown,
  opts: VerifyAttestationOptions,
): Promise<AttestationVerifyResult> {
  if (!isClaimShaped(raw)) return verifyRegistryAttestation(raw, opts);

  const att = parseAttestation(raw);
  if (att === null) {
    return {
      ok: false,
      reason: "malformed",
      attestation: raw as Attestation,
    };
  }

  const now = opts.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (att.expiresAt <= now) {
    return { ok: false, reason: "expired", attestation: att };
  }
  if (att.issuedAt - now > SKEW_SECONDS) {
    return { ok: false, reason: "issued-in-future", attestation: att };
  }

  let issuerKey: Uint8Array;
  try {
    issuerKey = await opts.resolveIssuerKey(att.issuer);
  } catch {
    return { ok: false, reason: "issuer-key-unresolvable", attestation: att };
  }

  const signingInput = new TextEncoder().encode(canonicalizeForSigning(att));
  const sigBytes = new Uint8Array(Buffer.from(att.signature, "base64"));
  const ok = ed25519.verify(sigBytes, signingInput, issuerKey);
  if (!ok) return { ok: false, reason: "signature-invalid", attestation: att };

  return { ok: true, attestation: att };
}

// The checks and their order are those of the conformance suite's Level 2
// list (fixtures/levels/README.md, steps 7 to 12), so an attestation with
// more than one defect fails for the same reason here as it does there.
// The subject check is not optional: the caller names the agent, or nothing
// verifies.
async function verifyRegistryAttestation(
  raw: unknown,
  opts: VerifyAttestationOptions,
): Promise<AttestationVerifyResult> {
  const att = parseRegistryAttestation(raw);
  if (att === null) {
    return {
      ok: false,
      reason: "malformed",
      attestation: raw as AnyAttestation,
    };
  }
  const fail = (reason: AttestationFailureReason): AttestationVerifyResult => ({
    ok: false,
    reason,
    attestation: att,
  });

  const expected: unknown = opts.expectedSubject;
  if (
    !isRecord(expected) ||
    !isNonEmptyString(expected["agentId"]) ||
    !isNonEmptyString(expected["kid"])
  ) {
    return fail("subject-unbound");
  }
  if (
    att.subject.agentId !== expected["agentId"] ||
    att.subject.kid !== expected["kid"]
  ) {
    return fail("subject-mismatch");
  }

  let issuerKey: Uint8Array;
  try {
    issuerKey = await opts.resolveIssuerKey(att.issuer.kid);
  } catch {
    return fail("issuer-key-unresolvable");
  }

  let signingInput: string;
  try {
    signingInput = canonicalizeRegistryAttestation(att);
  } catch {
    // A member the canonical form cannot hold, or nesting too deep to walk.
    return fail("malformed");
  }
  const sigBytes = new Uint8Array(Buffer.from(att.signature, "base64url"));
  let ok = false;
  try {
    ok =
      sigBytes.length === 64 &&
      ed25519.verify(sigBytes, new TextEncoder().encode(signingInput), issuerKey);
  } catch {
    ok = false;
  }
  if (!ok) return fail("signature-invalid");

  // Valid from `verifiedAt` through `expiresAt`, both ends included.
  const now = timestampOf(opts.nowSeconds ?? Math.floor(Date.now() / 1000));
  if (now < att.verifiedAt) return fail("issued-in-future");
  if (now > att.expiresAt) return fail("expired");

  return { ok: true, attestation: att };
}

/**
 * The string `trustedIssuers` and `resolveIssuerKey` know an attestation's
 * issuer by: the `issuer` keyid of an `Attestation`, `issuer.kid` of a
 * `RegistryAttestation`.
 */
export function attestationIssuerId(att: AnyAttestation): string {
  return typeof att.issuer === "string" ? att.issuer : att.issuer.kid;
}

/**
 * Verify every attestation in an array. Returns the subset that passed
 * along with per-failure reasons. Order is preserved; callers can compute
 * Level 2 status by aggregating the passing subset by `claim.type`.
 */
export async function verifyAttestations(
  raw: unknown,
  opts: VerifyAttestationOptions,
): Promise<{
  passing: AnyAttestation[];
  results: AttestationVerifyResult[];
}> {
  if (!Array.isArray(raw)) {
    throw new Error("attestation array must be a JSON array");
  }
  const results: AttestationVerifyResult[] = [];
  const passing: AnyAttestation[] = [];
  for (const entry of raw) {
    const r = await verifyAttestation(entry, opts);
    results.push(r);
    if (r.ok) passing.push(r.attestation);
  }
  return { passing, results };
}

// -----------------------------------------------------------------------------
// Parsing.
// -----------------------------------------------------------------------------

function isClaimShaped(raw: unknown): boolean {
  return (
    typeof raw !== "object" ||
    raw === null ||
    typeof (raw as Record<string, unknown>)["issuer"] === "string"
  );
}

function isNonEmptyString(v: unknown): v is string {
  return typeof v === "string" && v.length > 0;
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function parseRegistryAttestation(raw: unknown): RegistryAttestation | null {
  if (!isRecord(raw)) return null;
  const { issuer, subject } = raw;
  if (
    raw["type"] !== "organization" ||
    !isRecord(issuer) ||
    !isNonEmptyString(issuer["name"]) ||
    !isNonEmptyString(issuer["kid"]) ||
    !isNonEmptyString(issuer["url"]) ||
    !isRecord(subject) ||
    !isNonEmptyString(subject["organization"]) ||
    !isNonEmptyString(subject["agentId"]) ||
    !isNonEmptyString(subject["kid"]) ||
    !isTimestamp(raw["verifiedAt"]) ||
    !isTimestamp(raw["expiresAt"]) ||
    !isNonEmptyString(raw["signature"])
  ) {
    return null;
  }
  // JSON.stringify writes a lone surrogate as an escape, so a signature over
  // the escaped bytes would verify. The canonical form cannot hold one.
  if (hasLoneSurrogate(raw)) return null;
  return raw as RegistryAttestation;
}

function parseAttestation(raw: unknown): Attestation | null {
  if (typeof raw !== "object" || raw === null) return null;
  const r = raw as Record<string, unknown>;
  if (
    typeof r["issuer"] !== "string" ||
    typeof r["subject"] !== "string" ||
    typeof r["claim"] !== "object" ||
    r["claim"] === null ||
    Array.isArray(r["claim"]) ||
    typeof r["issuedAt"] !== "number" ||
    typeof r["expiresAt"] !== "number" ||
    typeof r["signature"] !== "string"
  ) {
    return null;
  }
  return {
    issuer: r["issuer"],
    subject: r["subject"],
    claim: r["claim"] as Record<string, unknown>,
    issuedAt: r["issuedAt"],
    expiresAt: r["expiresAt"],
    signature: r["signature"],
  };
}

// -----------------------------------------------------------------------------
// Canonical signing input (exposed for cross-impl fixture generation).
// -----------------------------------------------------------------------------

export function canonicalizeForSigning(att: Attestation): string {
  return canonicalize({
    claim: att.claim,
    expiresAt: att.expiresAt,
    issuedAt: att.issuedAt,
    issuer: att.issuer,
    subject: att.subject,
  });
}

/**
 * Signing input of a `RegistryAttestation`: the JCS form of every member
 * but `signature`. Throws on a member the canonical form cannot hold.
 */
export function canonicalizeRegistryAttestation(att: RegistryAttestation): string {
  const { signature: _signature, ...unsigned } = att;
  return canonicalize(unsigned);
}
