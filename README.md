# @opena2a/a2a-idf

Reference TypeScript SDK for **A2A-IDF** — the Agent-to-Agent Identity Framework specified in [a2aproject/A2A#1496](https://github.com/a2aproject/A2A/pull/1496).

- **Spec:** A2A-IDF (PR #1496)
- **Conformance suite:** [`opena2a-org/a2a-idf-conformance`](https://github.com/opena2a-org/a2a-idf-conformance)
- **Reference implementation:** [AIM](https://github.com/opena2a-org/agent-identity-management)
- **Identity home:** https://opena2a.org/identity
- **License:** Apache-2.0
- **Runtime:** Node.js ≥ 24

## What this package does

Verifier-side first. Given a signed A2A request (RFC 9421 over Ed25519), this SDK answers four questions:

1. Is the signature valid against the keyid's published public key?
2. Has the request been replayed (stale `created`, seen `nonce`)?
3. What verification level applies (0 self-asserted / 1 domain-verified / 2 organization-verified)?
4. If the requesting agent is acting on behalf of someone else, does the delegation chain check out?

Signer-side is supported via a minimal `sign()` for clients that need to produce request signatures or build test fixtures.

## Install

```bash
npm install @opena2a/a2a-idf
```

Runtime dependencies are exactly two: [`@noble/ed25519`](https://github.com/paulmillr/noble-ed25519) and [`@noble/hashes`](https://github.com/paulmillr/noble-hashes). No transitive cryptography deps; nothing pulls in OpenSSL FFI or `node-forge`.

## Quick start

```ts
import {
  sign,
  verify,
  resolveKeyid,
  ReplayCache,
} from "@opena2a/a2a-idf";

// 1. Sign an outbound request.
const signed = sign({
  method: "POST",
  path: "/api/task",
  body: new TextEncoder().encode(JSON.stringify({ task: "summarize" })),
  params: {
    keyid: "https://acme.example/keys/agent-1",
    created: Math.floor(Date.now() / 1000),
    nonce: crypto.randomUUID().replace(/-/g, ""),
  },
  privateKey, // 32-byte Ed25519 seed
});

// 2. Verify an inbound request.
const { publicKey } = await resolveKeyid(
  "https://acme.example/keys/agent-1",
);
const replay = new ReplayCache();
const result = verify({
  method: "POST",
  path: "/api/task",
  body: requestBody,
  headers: {
    "content-digest": headers["content-digest"],
    "signature-input": headers["signature-input"],
    signature: headers["signature"],
  },
  publicKey,
  checkNonce: replay.check.bind(replay),
});
if (!result.ok) {
  // result.reason is one of:
  //   missing-headers, malformed-signature-input, malformed-signature,
  //   unsupported-component, content-digest-mismatch, content-digest-missing,
  //   content-digest-unsupported-algorithm,
  //   timestamp-too-old, timestamp-future-skew,
  //   replay-detected, signature-invalid
}
```

## Cross-implementation byte-match

This SDK byte-matches the Envoys signature/v1 §13 test vectors (spec v1.4.0, sha256 `5dcc855e…c21b2e9`). The vectors are vendored in [`vectors/rfc8032-7-1.json`](vectors/rfc8032-7-1.json), whose `envoysSpec` field records the specification URL, version, sha256 and fetch date.

| Vector | Method | Path | Body | Status |
|---|---|---|---|---|
| 1 | GET | `/api/health` | empty | ✓ matches `XUpjUHt36NbHgAZrQkFY2fSNUR19tgmRlGO1dBhaZDgBv4wb55qgJf2buv3wgnTYwtT+1sH2jzSbcgG6FLGKCA==` |
| 2 | POST | `/api/task` | summarize JSON | ✓ matches `i5tKcOHKhRTCztR2cazuzNAg9rPiRf47MKTOGve92Rs43gNmltuN5LVScedR6C08MGsQykMc7txJ21KCG8SEBQ==` |
| 3 | POST | `/api/echo` | `{}` | ✓ matches `m2besJKk6Q0MIwFoTENobvvHxFan1fUTv7bzY4EB6OjfIlktqwKa7r/Ab0tDDWFGjQ0CbALgvWGcQfzDr/GeBQ==` |

See [`test/rfc9421.test.ts`](test/rfc9421.test.ts). The keypair is RFC 8032 §7.1 Test 1, fixed for reproducibility across implementations.

## Usage

### Verification levels

```ts
import { level1, level2 } from "@opena2a/a2a-idf";

// Level 1 — domain-verified
const l1 = await level1({
  signatureVerified: result.ok,
  domain: "acme.example",
  expectedToken: "https://acme.example/keys/agent-1",
  dns: yourDnsResolver, // implements resolveTxt(name) → { records, ttlSeconds }
});
// l1.warnings includes "dns-ttl-above-cap:<n>s > 300s" when the
// `_a2a-identity` record TTL exceeds the cap.

// Level 2 — organization-verified (Level 1 + trusted attestations)
const l2 = await level2({
  ...l1Inputs,
  attestationArray: agentCard.attestations,
  attestationOpts: {
    resolveIssuerKey: async (issuerKeyid) =>
      (await resolveKeyid(issuerKeyid)).publicKey,
  },
  trustedIssuers: new Set(["https://attestor.example/keys/issuer-1"]),
});
```

### Delegation chains

```ts
import { verifyDelegationChain } from "@opena2a/a2a-idf";

const r = await verifyDelegationChain(agentCard.delegationChain, {
  resolveKey: async (keyid) => (await resolveKeyid(keyid)).publicKey,
  nowSeconds: Math.floor(Date.now() / 1000),
  maxDepth: 4,
});
if (r.ok) {
  console.log("effective scope:", r.effectiveScope);
}
```

Chain rules enforced: first link is a root (signed by the originating delegator); each subsequent link carries the previous link's `previousSignature`; scope narrows monotonically; expiry never widens; depth ≤ `maxDepth`; signing keys resolve through the same `resolveKey` callback.

### Conformance-suite structures

`verifyAttestation()` and `verifyDelegationChain()` also read the signed structures of the [conformance suite](https://github.com/opena2a-org/a2a-idf-conformance), as they are signed there:

- **Level 2 organization attestation** (`RegistryAttestation`): `type: "organization"`, an `issuer` object `{ name, kid, url }`, a `subject` object `{ organization, agentId, kid }`, `verifiedAt` and `expiresAt` as `YYYY-MM-DDTHH:MM:SSZ`, and a base64url `signature` over the JCS form of the whole attestation minus `signature`. `resolveIssuerKey` and `trustedIssuers` see the issuer as `issuer.kid`. `expectedSubject: { agentId, kid }` in the attestation options is required: it names the agent the AgentCard declares, and the attestation verifies, and counts toward Level 2 in `level2()`, only when its `subject` is that agent and key. Without it the result is `subject-unbound`; for another agent or key it is `subject-mismatch`.
- **`aps-delegation-chain-v1` link** (`ApsDelegationLink`): `issuerKeyid`, `subjectKeyid`, `scope`, and `issuedAt` / `expiresAt` as `YYYY-MM-DDTHH:MM:SSZ`. Pass the envelope's `links` array. A derived link must be issued by the subject of the link before it (`issuer-not-previous-subject` otherwise), and its signed payload takes `previousSignature` from that link's `signature`. `expectedSubjectKeyid` in the options is required: it is the keyid that signed the request, and the chain verifies only when its last link's `subjectKeyid` is that keyid (`subject-unbound` without the option, `subject-mismatch` for another keyid).

```ts
const l2 = await level2({
  ...l1Inputs,
  attestationArray: agentCard.attestations,
  attestationOpts: {
    resolveIssuerKey: async (kid) => pinnedRegistryKey(kid), // throws for a kid you have not pinned
    expectedSubject: { agentId: agentCard.agentId, kid: agentCardKid },
  },
  trustedIssuers: new Set(["registry-key-1"]),
});

const r = await verifyDelegationChain(envelope.links, {
  resolveKey: async (keyid) => (await resolveKeyid(keyid)).publicKey,
  expectedSubjectKeyid: requestKeyid, // the keyid of the verified request signature
});
```

Each function decides the structure from the input: an attestation by whether `issuer` is a string, a chain by its first link. The suite's three positive Level 2 samples, seven of its negative ones and its 3-link chain are vendored unchanged in [`vectors/conformance-profile.json`](vectors/conformance-profile.json) and verified in [`test/conformance-profile.test.ts`](test/conformance-profile.test.ts).

The suite checks more than these two functions do. Left to the caller: the AgentCard declaration checks of its Level 0 and Level 1 lists, and, for a chain, that the returned `effectiveScope` grants the request.

The two structures this SDK had before are not bound in this way. An `Attestation` (string `issuer` and `subject`) is not checked against `expectedSubject`, so compare its `subject` with the agent yourself before relying on it. A `rootKeyid` / `delegateKeyid` chain is held to `expectedSubjectKeyid` only when you pass it.

### Dual-shape keyid resolution

`resolveKeyid()` dispatches on `Content-Type`:

- `application/did+json` → W3C DID Document with an Ed25519 verification method (`publicKeyMultibase` or `publicKeyJwk` with `crv: "Ed25519"`).
- anything else → Envoys §6 compact form `{ address, public_key: <PEM SPKI> }`.

Both shapes return the same 32-byte raw Ed25519 key, so callers can pass it directly to `verify({ publicKey })`.

## What this SDK does **not** ship at MVP

- Algorithm agility (Ed25519 only — the spec reserves the field).
- HTTP transport (consumers pass already-fetched bodies and headers).
- Key generation / persistence (use a platform keychain or [`@opena2a/secretless`](https://github.com/opena2a-org/secretless)).
- Browser bundle (Node 24+ only at v0.1).
- CLI verb wrappers.

These are scoped for `v0.2` and onward.

## Status

`v0.1` — MVP. Not yet published to npm. All acceptance criteria from the [A2A-IDF SDK pickup doc](https://github.com/opena2a-org/a2a-idf-conformance) are met locally; npm publication follows the canonical-suite composition fixture (`fixtures/composition/aim-did-rfc9421/signature-alone.json`) landing in `opena2a-org/a2a-idf-conformance` and an `opena2a.org/identity` page going live.

## Documentation

- [Contributing](docs/CONTRIBUTING.md): where byte-match fixtures and cross-implementation behavior changes are proposed.
