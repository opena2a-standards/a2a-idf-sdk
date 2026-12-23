// Delegation chain validation per A2A-IDF §5.
//
// A delegation chain is an ordered list of links. The first link is the
// root delegation, signed by the root delegator (an agent). Each subsequent
// link is signed by the previous link's `delegateKeyid` and binds the
// previous link by carrying its signature in `previousSignature`.
//
// Validation rules enforced here:
//   1. First entry payload shape vs subsequent-entry payload shape differ
//      (the first establishes the root; subsequent narrow scope and inherit
//      the previous signature).
//   2. Each link's signature verifies against the *previous* link's
//      `delegateKeyid` resolved public key (for first link: the root key
//      supplied by the caller).
//   3. Scope narrows monotonically. `scope` is an array of opaque strings;
//      every subsequent link's scope MUST be a subset of its predecessor's.
//   4. `expiresAt` is monotonically non-increasing.
//   5. Depth ≤ `maxDepth` (default 4).
//   6. None of the links have expired at `nowSeconds`.
//
// Two link families are read, and a chain holds links of one family only:
//
//   - `RootDelegationLink` / `DerivedDelegationLink`: `rootKeyid` and
//     `delegateKeyid`, Unix-second times, and `previousSignature` carried in
//     the derived link itself.
//
//   - `ApsDelegationLink`, the link of the conformance suite's
//     `aps-delegation-chain-v1` envelope (opena2a-org/a2a-idf-conformance,
//     fixtures/composition/SCHEMA.md): `issuerKeyid` and `subjectKeyid` on
//     every link and `YYYY-MM-DDTHH:MM:SSZ` times. `previousSignature` is
//     not a member of the link: it is the `signature` of the link before it
//     and enters the signed payload of a derived link from there. Pass the
//     envelope's `links` array.
//
// The family is decided by the first link: one that names an `issuerKeyid`
// or a `subjectKeyid` and no `rootKeyid` starts an `ApsDelegationLink` chain.
//
// A chain says who may act, not who is acting. An `ApsDelegationLink` chain
// verifies only against `expectedSubjectKeyid`, the keyid that signed the
// request it is presented with; without that option it fails with
// `subject-unbound`.

import * as ed25519 from "@noble/ed25519";
import { canonicalize, hasLoneSurrogate } from "./canonical-json.js";
import { isTimestamp, timestampOf } from "./timestamps.js";

export interface RootDelegationLink {
  /** First-entry marker. */
  type: "root";
  /** keyid URL of the root delegator (typically a user/operator agent). */
  rootKeyid: string;
  /** keyid URL of the immediate delegate (the next link's signer). */
  delegateKeyid: string;
  /** Set of opaque scope tokens this root permits. */
  scope: string[];
  /** Unix seconds at which this link was issued. */
  issuedAt: number;
  /** Unix seconds after which this link is no longer valid. */
  expiresAt: number;
  /** Ed25519 signature by the root over the canonicalized payload. */
  signature: string;
}

export interface DerivedDelegationLink {
  type: "derived";
  /** Base64 signature of the link this entry extends. Binds the chain. */
  previousSignature: string;
  /** keyid URL of the agent this link delegates to. */
  delegateKeyid: string;
  /** Scope tokens this link permits (MUST be a subset of the previous link's). */
  scope: string[];
  issuedAt: number;
  expiresAt: number;
  /** Ed25519 signature by the previous link's `delegateKeyid` over the canonical payload. */
  signature: string;
}

export type DelegationLink = RootDelegationLink | DerivedDelegationLink;

/** A link of an `aps-delegation-chain-v1` envelope. */
export interface ApsDelegationLink {
  /** `root` for the first link of a chain, `derived` for every other. */
  type: "root" | "derived";
  /** keyid of the signer: for a derived link, the subject of the link before it. */
  issuerKeyid: string;
  /** keyid this link delegates to. */
  subjectKeyid: string;
  /** Scope tokens this link permits. Signed in the order given. */
  scope: string[];
  /** `YYYY-MM-DDTHH:MM:SSZ`. */
  issuedAt: string;
  /** `YYYY-MM-DDTHH:MM:SSZ`. */
  expiresAt: string;
  /** Ed25519 signature by `issuerKeyid`, base64 (standard, with padding). */
  signature: string;
  /** Position in the chain. Not signed; when present it must be the position. */
  index?: number;
  /**
   * `links[<index - 1>].signature` on a derived link. Not signed; when
   * present it must name the link before this one.
   */
  previousSignatureRef?: string;
}

export interface VerifyDelegationOptions {
  /** Resolves a keyid into the raw 32-byte Ed25519 public key. */
  resolveKey: (keyid: string) => Promise<Uint8Array>;
  /** Wall-clock seconds; defaults to `Date.now()/1000`. */
  nowSeconds?: number;
  /** Max chain length permitted. Defaults to 4. */
  maxDepth?: number;
  /**
   * The keyid the chain must end at: the one that signed the request the
   * chain is presented with. Required for an `ApsDelegationLink` chain: none
   * verifies without it (`subject-unbound`), and one whose last link has
   * another `subjectKeyid` fails with `subject-mismatch`. When set, a
   * `DelegationLink` chain is held to it as well, by the `delegateKeyid` of
   * its last link.
   */
  expectedSubjectKeyid?: string;
}

export type DelegationVerifyResult =
  | {
      ok: true;
      chain: DelegationLink[] | ApsDelegationLink[];
      effectiveScope: string[];
    }
  | { ok: false; reason: DelegationFailureReason; failedAt: number };

export type DelegationFailureReason =
  | "empty-chain"
  | "depth-exceeded"
  | "first-link-not-root"
  | "subsequent-link-not-derived"
  | "previous-signature-mismatch"
  | "issuer-not-previous-subject"
  | "scope-widened"
  | "expiry-widened"
  | "expired"
  | "issued-after-expiry"
  | "subject-mismatch"
  | "subject-unbound"
  | "key-unresolvable"
  | "signature-invalid"
  | "malformed";

const MAX_DEPTH_DEFAULT = 4;

export async function verifyDelegationChain(
  raw: unknown,
  opts: VerifyDelegationOptions,
): Promise<DelegationVerifyResult> {
  if (!Array.isArray(raw)) {
    return { ok: false, reason: "malformed", failedAt: -1 };
  }
  if (raw.length === 0) {
    return { ok: false, reason: "empty-chain", failedAt: -1 };
  }
  const maxDepth = opts.maxDepth ?? MAX_DEPTH_DEFAULT;
  if (raw.length > maxDepth) {
    return { ok: false, reason: "depth-exceeded", failedAt: maxDepth };
  }
  const now = opts.nowSeconds ?? Math.floor(Date.now() / 1000);

  if (startsApsChain(raw[0])) return verifyApsChain(raw, opts, now);

  const chain: DelegationLink[] = [];

  // First link MUST be a root.
  const firstRaw = raw[0];
  const first = parseRootLink(firstRaw);
  if (first === null) {
    return { ok: false, reason: "first-link-not-root", failedAt: 0 };
  }
  const firstCheck = checkTimeWindow(first, now);
  if (firstCheck !== null) return { ok: false, reason: firstCheck, failedAt: 0 };

  let rootKey: Uint8Array;
  try {
    rootKey = await opts.resolveKey(first.rootKeyid);
  } catch {
    return { ok: false, reason: "key-unresolvable", failedAt: 0 };
  }
  if (!verifySignature(canonicalizeRoot(first), first.signature, rootKey)) {
    return { ok: false, reason: "signature-invalid", failedAt: 0 };
  }
  chain.push(first);

  let prevDelegateKeyid = first.delegateKeyid;
  let prevSignature = first.signature;
  let prevScope = new Set(first.scope);
  let prevExpiresAt = first.expiresAt;

  for (let i = 1; i < raw.length; i++) {
    const link = parseDerivedLink(raw[i]);
    if (link === null) {
      return { ok: false, reason: "subsequent-link-not-derived", failedAt: i };
    }

    if (link.previousSignature !== prevSignature) {
      return { ok: false, reason: "previous-signature-mismatch", failedAt: i };
    }
    for (const tok of link.scope) {
      if (!prevScope.has(tok)) {
        return { ok: false, reason: "scope-widened", failedAt: i };
      }
    }
    if (link.expiresAt > prevExpiresAt) {
      return { ok: false, reason: "expiry-widened", failedAt: i };
    }
    const tw = checkTimeWindow(link, now);
    if (tw !== null) return { ok: false, reason: tw, failedAt: i };

    let signerKey: Uint8Array;
    try {
      signerKey = await opts.resolveKey(prevDelegateKeyid);
    } catch {
      return { ok: false, reason: "key-unresolvable", failedAt: i };
    }
    if (!verifySignature(canonicalizeDerived(link), link.signature, signerKey)) {
      return { ok: false, reason: "signature-invalid", failedAt: i };
    }

    chain.push(link);
    prevDelegateKeyid = link.delegateKeyid;
    prevSignature = link.signature;
    prevScope = new Set(link.scope);
    prevExpiresAt = link.expiresAt;
  }

  const expected: unknown = opts.expectedSubjectKeyid;
  if (
    expected !== undefined &&
    (!isNonEmptyString(expected) || prevDelegateKeyid !== expected)
  ) {
    return { ok: false, reason: "subject-mismatch", failedAt: chain.length - 1 };
  }

  return {
    ok: true,
    chain,
    effectiveScope: Array.from(prevScope),
  };
}

// -----------------------------------------------------------------------------
// `aps-delegation-chain-v1` links.
// -----------------------------------------------------------------------------

// Per link the checks run in the conformance suite's order (issuer, signature,
// scope, expiry), so a link with more than one defect fails for the same
// reason here as it does there. The suite pins no clock; the time window is
// this SDK's rule 6 and runs last.
async function verifyApsChain(
  raw: unknown[],
  opts: VerifyDelegationOptions,
  nowSeconds: number,
): Promise<DelegationVerifyResult> {
  const chain: ApsDelegationLink[] = [];
  for (let i = 0; i < raw.length; i++) {
    const link = parseApsLink(raw[i], i);
    if (typeof link === "string") {
      return { ok: false, reason: link, failedAt: i };
    }
    chain.push(link);
  }

  const now = timestampOf(nowSeconds);
  for (let i = 0; i < chain.length; i++) {
    const link = chain[i]!;
    const previous = i === 0 ? undefined : chain[i - 1]!;
    const fail = (reason: DelegationFailureReason): DelegationVerifyResult => ({
      ok: false,
      reason,
      failedAt: i,
    });

    if (previous !== undefined && link.issuerKeyid !== previous.subjectKeyid) {
      return fail("issuer-not-previous-subject");
    }

    let signerKey: Uint8Array;
    try {
      signerKey = await opts.resolveKey(link.issuerKeyid);
    } catch {
      return fail("key-unresolvable");
    }
    const message = canonicalizeApsLink(link, previous?.signature);
    if (!verifyStrictSignature(message, link.signature, signerKey)) {
      return fail("signature-invalid");
    }

    if (previous !== undefined) {
      const granted = new Set(previous.scope);
      if (link.scope.some((tok) => !granted.has(tok))) {
        return fail("scope-widened");
      }
      if (link.expiresAt > previous.expiresAt) return fail("expiry-widened");
    }
    if (link.expiresAt <= link.issuedAt) return fail("issued-after-expiry");
    if (link.expiresAt <= now) return fail("expired");
  }

  // The suite also requires the chain to end at the key that signed the
  // request. Not optional: the caller names that key, or no chain verifies.
  const last = chain.length - 1;
  const expected: unknown = opts.expectedSubjectKeyid;
  if (!isNonEmptyString(expected)) {
    return { ok: false, reason: "subject-unbound", failedAt: last };
  }
  if (chain[last]!.subjectKeyid !== expected) {
    return { ok: false, reason: "subject-mismatch", failedAt: last };
  }

  return {
    ok: true,
    chain,
    effectiveScope: Array.from(new Set(chain[chain.length - 1]!.scope)),
  };
}

function startsApsChain(first: unknown): boolean {
  if (typeof first !== "object" || first === null) return false;
  const r = first as Record<string, unknown>;
  return (
    r["rootKeyid"] === undefined &&
    (r["issuerKeyid"] !== undefined || r["subjectKeyid"] !== undefined)
  );
}

// The link at position `i`, or the reason it cannot be read.
function parseApsLink(
  raw: unknown,
  i: number,
): ApsDelegationLink | DelegationFailureReason {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return "malformed";
  }
  const r = raw as Record<string, unknown>;
  if (i === 0 && r["type"] !== "root") return "first-link-not-root";
  if (i > 0 && r["type"] !== "derived") return "subsequent-link-not-derived";
  const index = r["index"];
  const ref = r["previousSignatureRef"];
  if (
    !isNonEmptyString(r["issuerKeyid"]) ||
    !isNonEmptyString(r["subjectKeyid"]) ||
    !isStringArray(r["scope"]) ||
    !isTimestamp(r["issuedAt"]) ||
    !isTimestamp(r["expiresAt"]) ||
    typeof r["signature"] !== "string" ||
    (index !== undefined && index !== i) ||
    (i > 0 && ref !== undefined && ref !== `links[${i - 1}].signature`) ||
    // A link is signed over its JCS form, which a lone surrogate cannot enter.
    hasLoneSurrogate(raw)
  ) {
    return "malformed";
  }
  return {
    type: i === 0 ? "root" : "derived",
    issuerKeyid: r["issuerKeyid"],
    subjectKeyid: r["subjectKeyid"],
    scope: r["scope"],
    issuedAt: r["issuedAt"],
    expiresAt: r["expiresAt"],
    signature: r["signature"],
    ...(typeof index === "number" && { index }),
    ...(typeof ref === "string" && { previousSignatureRef: ref }),
  };
}

function isNonEmptyString(v: unknown): v is string {
  return typeof v === "string" && v.length > 0;
}

// -----------------------------------------------------------------------------
// Parsing.
// -----------------------------------------------------------------------------

function parseRootLink(raw: unknown): RootDelegationLink | null {
  if (typeof raw !== "object" || raw === null) return null;
  const r = raw as Record<string, unknown>;
  if (
    r["type"] !== "root" ||
    typeof r["rootKeyid"] !== "string" ||
    typeof r["delegateKeyid"] !== "string" ||
    !isStringArray(r["scope"]) ||
    typeof r["issuedAt"] !== "number" ||
    typeof r["expiresAt"] !== "number" ||
    typeof r["signature"] !== "string"
  ) {
    return null;
  }
  return {
    type: "root",
    rootKeyid: r["rootKeyid"],
    delegateKeyid: r["delegateKeyid"],
    scope: r["scope"],
    issuedAt: r["issuedAt"],
    expiresAt: r["expiresAt"],
    signature: r["signature"],
  };
}

function parseDerivedLink(raw: unknown): DerivedDelegationLink | null {
  if (typeof raw !== "object" || raw === null) return null;
  const r = raw as Record<string, unknown>;
  if (
    r["type"] !== "derived" ||
    typeof r["previousSignature"] !== "string" ||
    typeof r["delegateKeyid"] !== "string" ||
    !isStringArray(r["scope"]) ||
    typeof r["issuedAt"] !== "number" ||
    typeof r["expiresAt"] !== "number" ||
    typeof r["signature"] !== "string"
  ) {
    return null;
  }
  return {
    type: "derived",
    previousSignature: r["previousSignature"],
    delegateKeyid: r["delegateKeyid"],
    scope: r["scope"],
    issuedAt: r["issuedAt"],
    expiresAt: r["expiresAt"],
    signature: r["signature"],
  };
}

function isStringArray(v: unknown): v is string[] {
  return Array.isArray(v) && v.every((x) => typeof x === "string");
}

// -----------------------------------------------------------------------------
// Canonical signing inputs (exposed for cross-impl fixture authoring).
// -----------------------------------------------------------------------------

export function canonicalizeRoot(link: RootDelegationLink): string {
  return canonicalize({
    delegateKeyid: link.delegateKeyid,
    expiresAt: link.expiresAt,
    issuedAt: link.issuedAt,
    rootKeyid: link.rootKeyid,
    scope: [...link.scope].sort(),
    type: "root",
  });
}

export function canonicalizeDerived(link: DerivedDelegationLink): string {
  return canonicalize({
    delegateKeyid: link.delegateKeyid,
    expiresAt: link.expiresAt,
    issuedAt: link.issuedAt,
    previousSignature: link.previousSignature,
    scope: [...link.scope].sort(),
    type: "derived",
  });
}

/**
 * Signing input of an `ApsDelegationLink`: the JCS form of
 * `{type, issuerKeyid, subjectKeyid, scope, issuedAt, expiresAt}` and, for a
 * derived link, `previousSignature`, the `signature` of the link before it.
 * `scope` is signed in the order the link gives it.
 */
export function canonicalizeApsLink(
  link: ApsDelegationLink,
  previousSignature?: string,
): string {
  return canonicalize({
    type: link.type,
    issuerKeyid: link.issuerKeyid,
    subjectKeyid: link.subjectKeyid,
    scope: link.scope,
    issuedAt: link.issuedAt,
    expiresAt: link.expiresAt,
    ...(previousSignature !== undefined && { previousSignature }),
  });
}

// -----------------------------------------------------------------------------
// Helpers.
// -----------------------------------------------------------------------------

function checkTimeWindow(
  link: DelegationLink,
  now: number,
):
  | null
  | "expired"
  | "issued-after-expiry" {
  if (link.expiresAt <= link.issuedAt) return "issued-after-expiry";
  if (link.expiresAt <= now) return "expired";
  return null;
}

function verifySignature(
  message: string,
  base64Sig: string,
  publicKey: Uint8Array,
): boolean {
  const sig = new Uint8Array(Buffer.from(base64Sig, "base64"));
  return ed25519.verify(sig, new TextEncoder().encode(message), publicKey);
}

// As verifySignature, and false (never a throw) for text that is not exactly
// the base64 encoding of 64 bytes. A derived link signs the signature text of
// the link before it, so one signature must have one spelling.
function verifyStrictSignature(
  message: string,
  base64Sig: string,
  publicKey: Uint8Array,
): boolean {
  const sig = Buffer.from(base64Sig, "base64");
  if (sig.length !== 64 || sig.toString("base64") !== base64Sig) return false;
  try {
    return ed25519.verify(
      new Uint8Array(sig),
      new TextEncoder().encode(message),
      publicKey,
    );
  } catch {
    return false;
  }
}
