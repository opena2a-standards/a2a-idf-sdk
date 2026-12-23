// The SDK as a consumer of the conformance suite's signed structures.
//
// vectors/conformance-profile.json holds the suite's Level 2 organization
// attestations and its 3-link delegation chain, copied unchanged. Nothing in
// this file re-signs them: the positive samples must verify as they are.

import { describe, it, expect } from "vitest";
import * as ed25519 from "@noble/ed25519";
import { sha512 } from "@noble/hashes/sha512";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

import {
  verifyAttestation,
  verifyAttestations,
  type AttestationFailureReason,
  type VerifyAttestationOptions,
} from "../src/attestations.js";
import {
  canonicalizeApsLink,
  verifyDelegationChain,
  type ApsDelegationLink,
} from "../src/delegation.js";
import { level2 } from "../src/levels.js";

ed25519.etc.sha512Sync = (...m: Uint8Array[]): Uint8Array =>
  sha512(ed25519.etc.concatBytes(...m));

const hexToBytes = (hex: string): Uint8Array => {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
};

interface AttestationCase {
  name: string;
  agentId: string;
  agentKid: string;
  attestation: Record<string, unknown>;
  validationTime: string;
  expected: "ACCEPT" | "REJECT";
  rejectCategory?: string;
}

interface Profile {
  attestations: {
    issuerKid: string;
    issuerPublicKeyRawHex: string;
    cases: AttestationCase[];
  };
  delegationChain: {
    maxDepth: number;
    requestKeyid: string;
    publicKeysRawHex: Record<string, string>;
    links: ApsDelegationLink[];
  };
}

const __dirname = dirname(fileURLToPath(import.meta.url));
const profile: Profile = JSON.parse(
  readFileSync(resolve(__dirname, "../vectors/conformance-profile.json"), "utf-8"),
);

const seconds = (timestamp: string): number => Date.parse(timestamp) / 1000;

// -----------------------------------------------------------------------------
// Level 2 organization attestations.
// -----------------------------------------------------------------------------

const { issuerKid, issuerPublicKeyRawHex, cases } = profile.attestations;
const issuerKey = hexToBytes(issuerPublicKeyRawHex);

const resolveIssuerKey = async (kid: string): Promise<Uint8Array> => {
  if (kid !== issuerKid) throw new Error(`unknown issuer ${kid}`);
  return issuerKey;
};

// The suite's reject category, as the SDK names it.
const REASON: Record<string, AttestationFailureReason> = {
  SHAPE_INVALID: "malformed",
  SUBJECT_MISMATCH: "subject-mismatch",
  SIGNATURE_INVALID: "signature-invalid",
  NOT_YET_VALID: "issued-in-future",
  EXPIRED: "expired",
};

const positive = cases[0]!;

describe("conformance profile — Level 2 organization attestations", () => {
  it("vendors the three positive samples", () => {
    expect(cases.filter((c) => c.expected === "ACCEPT")).toHaveLength(3);
  });

  for (const c of cases) {
    const verdict =
      c.expected === "ACCEPT" ? "accepts" : `rejects [${c.rejectCategory}]`;
    it(`${verdict} ${c.name}`, async () => {
      const r = await verifyAttestation(c.attestation, {
        resolveIssuerKey,
        nowSeconds: seconds(c.validationTime),
        expectedSubject: { agentId: c.agentId, kid: c.agentKid },
      });
      if (c.expected === "ACCEPT") {
        expect(r).toMatchObject({ ok: true });
      } else {
        expect(r).toMatchObject({
          ok: false,
          reason: REASON[c.rejectCategory ?? ""],
        });
      }
    });
  }

  const expectedSubject = { agentId: positive.agentId, kid: positive.agentKid };

  it("holds an attestation valid through its expiresAt second, not after", async () => {
    const expiresAt = seconds(positive.attestation["expiresAt"] as string);
    const at = (nowSeconds: number) =>
      verifyAttestation(positive.attestation, {
        resolveIssuerKey,
        nowSeconds,
        expectedSubject,
      });
    expect(await at(expiresAt)).toMatchObject({ ok: true });
    expect(await at(expiresAt + 1)).toMatchObject({ ok: false, reason: "expired" });
  });

  it("rejects a signature that is not 64 bytes without throwing", async () => {
    const r = await verifyAttestation(
      { ...positive.attestation, signature: "AAAA" },
      {
        resolveIssuerKey,
        nowSeconds: seconds(positive.validationTime),
        expectedSubject,
      },
    );
    expect(r).toMatchObject({ ok: false, reason: "signature-invalid" });
  });

  it("reaches Level 2 through level2() when the issuer kid is trusted", async () => {
    const inputs = {
      signatureVerified: true,
      domain: "example.com",
      expectedToken: positive.agentKid,
      dns: {
        async resolveTxt() {
          return { records: [`kid=${positive.agentKid}`], ttlSeconds: 60 };
        },
      },
      attestationArray: [positive.attestation],
      attestationOpts: {
        resolveIssuerKey,
        nowSeconds: seconds(positive.validationTime),
        expectedSubject: { agentId: positive.agentId, kid: positive.agentKid },
      },
    };
    const trusted = await level2({
      ...inputs,
      trustedIssuers: new Set([issuerKid]),
    });
    expect(trusted.level).toBe(2);
    expect(trusted.provenance.attestations).toHaveLength(1);

    const untrusted = await level2({
      ...inputs,
      trustedIssuers: new Set(["some-other-registry"]),
    });
    expect(untrusted.level).toBe(1);
  });
});

// -----------------------------------------------------------------------------
// Subject binding of an organization attestation.
//
// A registry's attestations are published, so anyone can copy one. It counts
// only for the agent it names, and only when the caller says which agent that
// has to be.
// -----------------------------------------------------------------------------

describe("conformance profile — an organization attestation is bound to its subject", () => {
  const positives = cases.filter((c) => c.expected === "ACCEPT");
  const mismatch = cases.find((c) => c.name === "levels/level-2-subject-mismatch")!;

  // The attestation options of the README's Level 2 example: no subject named.
  const unbound = (c: AttestationCase) => ({
    resolveIssuerKey,
    nowSeconds: seconds(c.validationTime),
  });

  for (const c of positives) {
    it(`does not verify ${c.name} when no expected subject is given`, async () => {
      const r = await verifyAttestation(c.attestation, unbound(c));
      expect(r).toMatchObject({ ok: false, reason: "subject-unbound" });
    });
  }

  it("rejects the suite's subject-mismatch sample when no expected subject is given", async () => {
    const r = await verifyAttestation(mismatch.attestation, unbound(mismatch));
    expect(r.ok).toBe(false);
  });

  it("keeps an unbound attestation out of verifyAttestations' passing subset", async () => {
    const { passing, results } = await verifyAttestations(
      positives.map((c) => c.attestation),
      unbound(positive),
    );
    expect(passing).toEqual([]);
    expect(results.map((r) => r.ok)).toEqual([false, false, false]);
  });

  it("does not take an expected subject with a member missing as a match", async () => {
    for (const expectedSubject of [
      {},
      { agentId: positive.agentId },
      { kid: positive.agentKid },
      { agentId: "", kid: "" },
      null,
    ]) {
      const r = await verifyAttestation(positive.attestation, {
        ...unbound(positive),
        expectedSubject,
      } as unknown as VerifyAttestationOptions);
      expect(r.ok).toBe(false);
    }
  });

  it("rejects an attestation issued to another agent or to another key", async () => {
    const other = [
      { agentId: "urn:a2a:agent:example.org:copycat:v1", kid: positive.agentKid },
      { agentId: positive.agentId, kid: "agent-ffffffff" },
    ];
    for (const expectedSubject of other) {
      const r = await verifyAttestation(positive.attestation, {
        ...unbound(positive),
        expectedSubject,
      });
      expect(r).toMatchObject({ ok: false, reason: "subject-mismatch" });
    }
  });

  // Another agent, Level 1 on a domain of its own, presents the attestation
  // the trusted registry published for the suite's agent.
  const copycat = {
    signatureVerified: true,
    domain: "copycat.example",
    expectedToken: "agent-ffffffff",
    dns: {
      async resolveTxt() {
        return { records: ["kid=agent-ffffffff"], ttlSeconds: 60 };
      },
    },
    attestationArray: [positive.attestation],
    trustedIssuers: new Set([issuerKid]),
  };

  it("leaves an agent that copies another agent's attestation at Level 1", async () => {
    const r = await level2({
      ...copycat,
      attestationOpts: {
        ...unbound(positive),
        expectedSubject: {
          agentId: "urn:a2a:agent:copycat.example:copycat:v1",
          kid: "agent-ffffffff",
        },
      },
    });
    expect(r.level).toBe(1);
    expect(r.provenance.attestations).toEqual([]);
    expect(r.warnings).toContain("no-trusted-attestations");
  });

  it("leaves it at Level 1 when level2() is given no expected subject", async () => {
    const r = await level2({ ...copycat, attestationOpts: unbound(positive) });
    expect(r.level).toBe(1);
    expect(r.provenance.attestations).toEqual([]);
    expect(r.warnings).toContain("no-trusted-attestations");
  });

  it("does not count the subject-mismatch sample toward Level 2 either way", async () => {
    for (const attestationOpts of [
      unbound(mismatch),
      {
        ...unbound(mismatch),
        expectedSubject: { agentId: mismatch.agentId, kid: mismatch.agentKid },
      },
    ]) {
      const r = await level2({
        ...copycat,
        attestationArray: [mismatch.attestation],
        attestationOpts,
      });
      expect(r.level).toBe(1);
    }
  });
});

// -----------------------------------------------------------------------------
// Delegation chain.
// -----------------------------------------------------------------------------

const chain = profile.delegationChain;

const resolveKey = async (keyid: string): Promise<Uint8Array> => {
  const hex = chain.publicKeysRawHex[keyid];
  if (hex === undefined) throw new Error(`unknown keyid ${keyid}`);
  return hexToBytes(hex);
};

// Inside every link's validity window.
const chainNow = seconds("2026-05-15T00:00:00Z");
const chainOpts = {
  resolveKey,
  nowSeconds: chainNow,
  maxDepth: chain.maxDepth,
  expectedSubjectKeyid: chain.requestKeyid,
};
// The options of the README's delegation example: no request keyid named.
const unboundChainOpts = { resolveKey, nowSeconds: chainNow, maxDepth: chain.maxDepth };

const clone = (): ApsDelegationLink[] =>
  JSON.parse(JSON.stringify(chain.links)) as ApsDelegationLink[];

// RFC 8032 §7.1 Test 2 seed: the key the two delegate keyids resolve to.
const delegateSeed = hexToBytes(
  "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
);

// Re-sign link `i` of `links` as its issuer, so that a test reaches the rule
// that follows the signature check.
function resign(links: ApsDelegationLink[], i: number): void {
  const message = canonicalizeApsLink(links[i]!, links[i - 1]?.signature);
  links[i]!.signature = Buffer.from(
    ed25519.sign(new TextEncoder().encode(message), delegateSeed),
  ).toString("base64");
}

describe("conformance profile — delegation chain", () => {
  it("accepts the 3-link chain with its signed links unchanged", async () => {
    const r = await verifyDelegationChain(chain.links, chainOpts);
    expect(r).toMatchObject({ ok: true });
    if (r.ok) {
      expect(r.chain).toHaveLength(3);
      expect(r.effectiveScope).toEqual(["POST /api/echo"]);
      expect(r.chain[2]).toMatchObject({ subjectKeyid: chain.requestKeyid });
    }
  });

  it("does not verify the chain when the request's keyid is not given", async () => {
    const r = await verifyDelegationChain(chain.links, unboundChainOpts);
    expect(r).toMatchObject({ ok: false, reason: "subject-unbound", failedAt: 2 });
    const empty = await verifyDelegationChain(chain.links, {
      ...unboundChainOpts,
      expectedSubjectKeyid: "",
    });
    expect(empty.ok).toBe(false);
  });

  it("rejects the chain for a request signed by a key it does not delegate to", async () => {
    const r = await verifyDelegationChain(chain.links, {
      ...chainOpts,
      expectedSubjectKeyid: "did:web:counterparty.example:agents:someone-else",
    });
    expect(r).toMatchObject({ ok: false, reason: "subject-mismatch", failedAt: 2 });
  });

  it("rejects a shorter cut of the chain that ends at another delegate", async () => {
    // Links 0 and 1 are validly signed, but they delegate to delegate-level-2.
    const r = await verifyDelegationChain(chain.links.slice(0, 2), chainOpts);
    expect(r).toMatchObject({ ok: false, reason: "subject-mismatch", failedAt: 1 });
  });

  it("rejects a link whose signed scope was altered", async () => {
    const links = clone();
    links[1]!.scope = ["POST /api/echo"];
    const r = await verifyDelegationChain(links, chainOpts);
    expect(r).toMatchObject({ ok: false, reason: "signature-invalid", failedAt: 1 });
  });

  it("rejects a root link that was altered", async () => {
    const links = clone();
    links[0]!.expiresAt = "2027-12-31T00:00:00Z";
    const r = await verifyDelegationChain(links, chainOpts);
    expect(r).toMatchObject({ ok: false, reason: "signature-invalid", failedAt: 0 });
  });

  it("rejects a link that is not issued by the delegate before it", async () => {
    const links = clone();
    links[2]!.issuerKeyid = links[1]!.issuerKeyid;
    const r = await verifyDelegationChain(links, chainOpts);
    expect(r).toMatchObject({
      ok: false,
      reason: "issuer-not-previous-subject",
      failedAt: 2,
    });
  });

  it("rejects a link moved under another parent", async () => {
    // The third link is signed over the second link's signature, so it does
    // not verify directly under the root.
    const links = clone();
    const moved = [links[0]!, { ...links[2]!, index: 1, previousSignatureRef: "links[0].signature" }];
    moved[1]!.issuerKeyid = links[0]!.subjectKeyid;
    const r = await verifyDelegationChain(moved, chainOpts);
    expect(r).toMatchObject({ ok: false, reason: "signature-invalid", failedAt: 1 });
  });

  it("rejects a validly signed link that widens scope", async () => {
    const links = clone();
    links[1]!.scope = [...links[1]!.scope, "DELETE /api/echo"];
    resign(links, 1);
    const r = await verifyDelegationChain(links.slice(0, 2), chainOpts);
    expect(r).toMatchObject({ ok: false, reason: "scope-widened", failedAt: 1 });
  });

  it("rejects a validly signed link that extends expiry", async () => {
    const links = clone();
    links[1]!.expiresAt = "2027-01-01T00:00:00Z";
    resign(links, 1);
    const r = await verifyDelegationChain(links.slice(0, 2), chainOpts);
    expect(r).toMatchObject({ ok: false, reason: "expiry-widened", failedAt: 1 });
  });

  it("rejects the chain past maxDepth", async () => {
    const r = await verifyDelegationChain(chain.links, { ...chainOpts, maxDepth: 2 });
    expect(r).toMatchObject({ ok: false, reason: "depth-exceeded" });
  });

  it("rejects the chain once a link has expired", async () => {
    const r = await verifyDelegationChain(chain.links, {
      ...chainOpts,
      nowSeconds: seconds("2026-07-01T00:00:00Z"),
    });
    expect(r).toMatchObject({ ok: false, reason: "expired", failedAt: 2 });
  });

  it("still requires the first link to be a root", async () => {
    const links = clone();
    const r = await verifyDelegationChain([links[1]!], chainOpts);
    expect(r).toMatchObject({ ok: false, reason: "first-link-not-root", failedAt: 0 });
  });

  it("rejects a link whose index or previousSignatureRef names another position", async () => {
    const wrongIndex = clone();
    wrongIndex[1]!.index = 2;
    expect(await verifyDelegationChain(wrongIndex, chainOpts)).toMatchObject({
      ok: false,
      reason: "malformed",
      failedAt: 1,
    });
    const wrongRef = clone();
    wrongRef[2]!.previousSignatureRef = "links[0].signature";
    expect(await verifyDelegationChain(wrongRef, chainOpts)).toMatchObject({
      ok: false,
      reason: "malformed",
      failedAt: 2,
    });
  });

  it("rejects a timestamp that is not in YYYY-MM-DDTHH:MM:SSZ form", async () => {
    const links = clone();
    (links[0] as unknown as Record<string, unknown>)["issuedAt"] = 1_777_593_600;
    const r = await verifyDelegationChain(links, chainOpts);
    expect(r).toMatchObject({ ok: false, reason: "malformed", failedAt: 0 });
  });

  it("does not mix the two link families in one chain", async () => {
    const links: unknown[] = clone();
    links[1] = {
      type: "derived",
      previousSignature: chain.links[0]!.signature,
      delegateKeyid: chain.links[1]!.subjectKeyid,
      scope: ["POST /api/echo"],
      issuedAt: chainNow - 10,
      expiresAt: chainNow + 10,
      signature: chain.links[1]!.signature,
    };
    const r = await verifyDelegationChain(links.slice(0, 2), chainOpts);
    expect(r).toMatchObject({ ok: false, failedAt: 1 });
  });
});
