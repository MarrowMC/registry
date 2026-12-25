import { describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  DEFAULT_TTL_SECS,
  deriveEd25519PublicKey,
  deriveKeyId,
  isCanonicalEd25519Scalar,
  isCanonicalNonSmallOrderPoint,
  parseEd25519SeedHex,
  parsePubkeySpec,
  parseUtcRfc3339,
  signFeedDir,
  verifyEd25519Strict,
} from "./sign-feed";
import { verifyFeedDir } from "./verify-feed";

const NOW_MS = Date.parse("2026-12-25T12:00:00Z");

function makeFeed(): string {
  const dir = mkdtempSync(join(tmpdir(), "marrow-sign-feed-"));
  mkdirSync(join(dir, "mods"), { recursive: true });
  mkdirSync(join(dir, "packs"), { recursive: true });
  mkdirSync(join(dir, "shaders"), { recursive: true });
  writeFileSync(
    join(dir, "index.json"),
    JSON.stringify({
      schema: 1,
      mc: "26.4.1",
      mods: [{ id: "demo" }],
      packs: [{ id: "starter" }],
      shaders: [{ id: "solstice", kind: "signature", latest: "0.0.1" }],
    })
  );
  writeFileSync(join(dir, "runtime.json"), JSON.stringify({ schema: 1, mc: "26.4.1" }));
  writeFileSync(join(dir, "mods", "demo.json"), JSON.stringify({ schema: 1, id: "demo" }));
  writeFileSync(join(dir, "packs", "starter.json"), JSON.stringify({ schema: 1, id: "starter" }));
  writeFileSync(join(dir, "shaders", "solstice.json"), JSON.stringify({ schema: 1, id: "solstice", kind: "signature", latest: "0.0.1" }));
  return dir;
}

function ephemeralKey() {
  const seed = new Uint8Array(randomBytes(32));
  const pub = deriveEd25519PublicKey(seed);
  const pubHex = Buffer.from(pub).toString("hex");
  const keyId = deriveKeyId(pub);
  return { seed, pub, pubHex, keyId, spec: `${keyId}:${pubHex}` };
}

describe("sign-feed and verify-feed Ed25519 snapshots", () => {
  test("signs and verifies a feed with ephemeral key and derived key_id", () => {
    const dir = makeFeed();
    const k = ephemeralKey();
    try {
      // Unsigned feed passes by default, fails when requireSignature is set.
      expect(verifyFeedDir(dir, { nowMs: NOW_MS }).ok).toBe(true);
      expect(verifyFeedDir(dir, { requireSignature: true, nowMs: NOW_MS }).ok).toBe(false);
      expect(verifyFeedDir(dir, { pubkeys: [k.spec], nowMs: NOW_MS }).ok).toBe(false);

      const res = signFeedDir({ outDir: dir, seed: k.seed, nowMs: NOW_MS });
      expect(res.reused).toBe(false);
      expect(res.serial).toBe(1);
      expect(res.keyId).toBe(k.keyId);
      expect(res.fileCount).toBe(5);
      expect(res.timestamp).toBe("2026-12-25T12:00:00Z");
      expect(res.expiresAt).toBe("2027-01-01T12:00:00Z");

      // Snapshot file keys are sorted in strict ASCII order.
      const snap = JSON.parse(readFileSync(join(dir, "snapshot.json"), "utf8"));
      expect(Object.keys(snap.files)).toEqual([
        "index.json",
        "mods/demo.json",
        "packs/starter.json",
        "runtime.json",
        "shaders/solstice.json",
      ]);

      // Verifies with full spec and bare 64-hex pubkey.
      const v1 = verifyFeedDir(dir, { requireSignature: true, pubkeys: [k.spec], nowMs: NOW_MS });
      expect(v1.ok).toBe(true);
      expect(v1.signed).toBe(true);
      expect(v1.fileCount).toBe(7);
      expect(verifyFeedDir(dir, { pubkeys: [k.pubHex], nowMs: NOW_MS }).ok).toBe(true);

      // --require-signature without any pubkey fails closed.
      const noKey = verifyFeedDir(dir, { requireSignature: true, nowMs: NOW_MS });
      expect(noKey.ok).toBe(false);
      expect(noKey.errors.join("\n")).toContain("requires at least one --pubkey");
    } finally {
      k.seed.fill(0);
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("reuses unchanged fresh snapshot, increments serial on change, near-expiry, and rotation", () => {
    const prev = makeFeed();
    const next = makeFeed();
    const k1 = ephemeralKey();
    const k2 = ephemeralKey();
    try {
      const r1 = signFeedDir({ outDir: prev, seed: k1.seed, keyId: "root-1", nowMs: NOW_MS });
      expect(r1.serial).toBe(1);
      const prevSnap = readFileSync(join(prev, "snapshot.json"));
      const prevSig = readFileSync(join(prev, "snapshot.sig"));

      // 1 hour later, unchanged -> exact byte-for-byte reuse.
      const rReuse = signFeedDir({ outDir: next, prevDir: prev, seed: k1.seed, keyId: "root-1", nowMs: NOW_MS + 3600_000 });
      expect(rReuse.reused).toBe(true);
      expect(rReuse.serial).toBe(1);
      expect(Buffer.compare(readFileSync(join(next, "snapshot.json")), prevSnap)).toBe(0);
      expect(Buffer.compare(readFileSync(join(next, "snapshot.sig")), prevSig)).toBe(0);

      // 5 days later (2 days left < 3 day refresh window), unchanged -> re-signed at serial 2.
      const rRefresh = signFeedDir({
        outDir: next,
        prevDir: prev,
        seed: k1.seed,
        keyId: "root-1",
        nowMs: NOW_MS + (DEFAULT_TTL_SECS - 2 * 86_400) * 1000,
      });
      expect(rRefresh.reused).toBe(false);
      expect(rRefresh.serial).toBe(2);

      // Copy serial 2 as prev, change a mod file -> serial 3.
      cpSync(join(next, "snapshot.json"), join(prev, "snapshot.json"));
      cpSync(join(next, "snapshot.sig"), join(prev, "snapshot.sig"));
      writeFileSync(join(next, "mods", "demo.json"), JSON.stringify({ schema: 1, id: "demo", name: "Demo 2" }));
      const rChange = signFeedDir({
        outDir: next,
        prevDir: prev,
        seed: k1.seed,
        keyId: "root-1",
        nowMs: NOW_MS + 6 * 86_400_000,
      });
      expect(rChange.reused).toBe(false);
      expect(rChange.serial).toBe(3);

      // Rotate to k2 and revoke root-1 -> serial 4; revocations carry forward on serial 5.
      cpSync(join(next, "snapshot.json"), join(prev, "snapshot.json"));
      cpSync(join(next, "snapshot.sig"), join(prev, "snapshot.sig"));
      const rRot = signFeedDir({
        outDir: next,
        prevDir: prev,
        seed: k2.seed,
        keyId: "root-2",
        revokedKeyIds: ["root-1"],
        nowMs: NOW_MS + 6 * 86_400_000,
      });
      expect(rRot.serial).toBe(4);
      expect(verifyFeedDir(next, { pubkeys: [`root-1:${k1.pubHex}`, `root-2:${k2.pubHex}`], nowMs: NOW_MS + 6 * 86_400_000 }).ok).toBe(true);

      cpSync(join(next, "snapshot.json"), join(prev, "snapshot.json"));
      cpSync(join(next, "snapshot.sig"), join(prev, "snapshot.sig"));
      writeFileSync(join(next, "mods", "demo.json"), JSON.stringify({ schema: 1, id: "demo", name: "Demo 3" }));
      const r5 = signFeedDir({
        outDir: next,
        prevDir: prev,
        seed: k2.seed,
        keyId: "root-2",
        nowMs: NOW_MS + 6 * 86_400_000 + 1000,
      });
      expect(r5.serial).toBe(5);
      const snap5 = JSON.parse(readFileSync(join(next, "snapshot.json"), "utf8"));
      expect(snap5.revoked_key_ids).toEqual(["root-1"]);

      // Refuses to sign with a revoked key_id.
      expect(() =>
        signFeedDir({ outDir: next, prevDir: prev, seed: k1.seed, keyId: "root-1", nowMs: NOW_MS + 7 * 86_400_000 })
      ).toThrow("revoked");

      // Fails closed on corrupt previous snapshot.json (never resets serial to 1).
      writeFileSync(join(prev, "snapshot.json"), "{corrupt");
      expect(() =>
        signFeedDir({ outDir: next, prevDir: prev, seed: k2.seed, keyId: "root-2", nowMs: NOW_MS + 7 * 86_400_000 })
      ).toThrow("previous snapshot.json");
    } finally {
      k1.seed.fill(0);
      k2.seed.fill(0);
      rmSync(prev, { recursive: true, force: true });
      rmSync(next, { recursive: true, force: true });
    }
  });

  test("rejects half-signed, tampered, wrong-key, expired, and future snapshots", () => {
    const k = ephemeralKey();
    const other = ephemeralKey();
    const check = (mutate: (dir: string) => void, needle: string, nowMs = NOW_MS, pubkeys = [k.spec]) => {
      const dir = makeFeed();
      try {
        signFeedDir({ outDir: dir, seed: k.seed, nowMs: NOW_MS });
        mutate(dir);
        const res = verifyFeedDir(dir, { pubkeys, nowMs });
        expect(res.ok).toBe(false);
        expect(res.errors.join("\n")).toContain(needle);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    };
    try {
      check((d) => rmSync(join(d, "snapshot.sig")), "snapshot.sig: missing");
      check((d) => rmSync(join(d, "snapshot.json")), "snapshot.json: missing");
      check((d) => writeFileSync(join(d, "snapshot.json"), readFileSync(join(d, "snapshot.json"), "utf8") + "\n"), "invalid Ed25519 signature");
      check((d) => writeFileSync(join(d, "mods", "demo.json"), JSON.stringify({ schema: 1, id: "demo", x: 1 })), "size mismatch");
      check(
        (d) => {
          const orig = readFileSync(join(d, "runtime.json"), "utf8");
          writeFileSync(join(d, "runtime.json"), orig.replace("26.4.1", "26.4.2"));
        },
        "blake3 mismatch"
      );
      check(() => {}, "unknown signing key_id", NOW_MS, [other.spec]);
      check(() => {}, "invalid Ed25519 signature", NOW_MS, [`${k.keyId}:${other.pubHex}`]);
      check(() => {}, "expired", NOW_MS + DEFAULT_TTL_SECS * 1000);
      check(() => {}, "in the future", NOW_MS - 301_000);
      check((d) => {
        const snap = JSON.parse(readFileSync(join(d, "snapshot.json"), "utf8"));
        delete snap.files["mods/demo.json"];
        writeFileSync(join(d, "snapshot.json"), JSON.stringify(snap));
      }, "missing digest entry");
      check((d) => {
        const sig = JSON.parse(readFileSync(join(d, "snapshot.sig"), "utf8"));
        // Set S = L (non-canonical scalar).
        sig.signature = sig.signature.slice(0, 64) + "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010";
        writeFileSync(join(d, "snapshot.sig"), JSON.stringify(sig));
      }, "S >= L");
    } finally {
      k.seed.fill(0);
      other.seed.fill(0);
    }
  });

  test("rejects non-canonical scalars, small-order points, invalid dates, and never leaks bad seed", () => {
    const lMinus1 = new Uint8Array(Buffer.from("ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010", "hex"));
    const lExact = new Uint8Array(Buffer.from("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010", "hex"));
    expect(isCanonicalEd25519Scalar(lMinus1)).toBe(true);
    expect(isCanonicalEd25519Scalar(lExact)).toBe(false);

    const small = [
      "01" + "00".repeat(31),
      "ec" + "ff".repeat(30) + "7f",
      "00".repeat(32),
      "00".repeat(31) + "80",
      "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
      "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
      "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
      "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
      "ed" + "ff".repeat(30) + "7f",
    ];
    for (const h of small) {
      expect(isCanonicalNonSmallOrderPoint(new Uint8Array(Buffer.from(h, "hex")))).toBe(false);
      expect(() => parsePubkeySpec(h)).toThrow("small-order");
    }

    // RFC 8032 TEST 1 + S+L malleation.
    const pub1 = new Uint8Array(Buffer.from("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "hex"));
    const sig1 = new Uint8Array(Buffer.from("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b", "hex"));
    const sig1Mal = new Uint8Array(Buffer.from("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901554c8c7872aa064e049dbb3013fbf29380d25bf5f0595bbe24655141438e7a101b", "hex"));
    expect(verifyEd25519Strict(pub1, new Uint8Array(0), sig1)).toBe(true);
    expect(verifyEd25519Strict(pub1, new Uint8Array(0), sig1Mal)).toBe(false);

    expect(parseUtcRfc3339("2026-02-30T00:00:00Z")).toBeNull();
    expect(parseUtcRfc3339("2026-12-25T00:00:00.000Z")).toBeNull();
    expect(parseUtcRfc3339("2026-12-25T00:00:00+00:00")).toBeNull();
    expect(parseUtcRfc3339("2026-12-25T00:00:00Z")).toBe(Date.parse("2026-12-25T00:00:00Z"));

    const secretMarker = "SUPER_SECRET_SENTINEL_VALUE";
    try {
      parseEd25519SeedHex(secretMarker);
      throw new Error("expected throw");
    } catch (e: any) {
      expect(String(e.message)).not.toContain(secretMarker);
    }
    expect(() => parseEd25519SeedHex("00".repeat(32))).toThrow("all zeros");
  });

  test("CLI --print-pubkey prints only key_id:pubkey and publish-feed.yml avoids raw expressions in run:", () => {
    const k = ephemeralKey();
    const seedHex = Buffer.from(k.seed).toString("hex");
    try {
      const proc = Bun.spawnSync(["bun", resolve(import.meta.dir, "sign-feed.ts"), "--print-pubkey"], {
        env: { ...process.env, REGISTRY_ED25519_PRIVATE_KEY: seedHex, REGISTRY_ED25519_KEY_ID: "" },
      });
      expect(proc.exitCode).toBe(0);
      const out = proc.stdout.toString("utf8").trim();
      expect(out).toBe(k.spec);
      expect(out).not.toContain(seedHex);
    } finally {
      k.seed.fill(0);
    }

    const wf = readFileSync(resolve(import.meta.dir, "..", ".github", "workflows", "publish-feed.yml"), "utf8");
    const lines = wf.split(/\r?\n/);
    let inRun = false;
    let runIndent = 0;
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]!;
      const m = /^(\s*)run:\s*\|?\s*$/.exec(line);
      if (m) {
        inRun = true;
        runIndent = m[1]!.length;
        continue;
      }
      if (inRun) {
        if (line.trim().length === 0) continue;
        const indent = line.length - line.trimStart().length;
        if (indent <= runIndent) {
          inRun = false;
        } else {
          expect(line).not.toContain("${{");
        }
      }
    }
    expect(wf).toContain("REGISTRY_ED25519_PRIVATE_KEY: ${{ secrets.REGISTRY_ED25519_PRIVATE_KEY }}");
  });
});
