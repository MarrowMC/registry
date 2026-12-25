#!/usr/bin/env bun
/**
 * Deterministic Ed25519 signer and strict verifier helpers for /registry/v1/
 * snapshot.json and snapshot.sig.
 *
 * Reads the 32-byte RFC 8032 Ed25519 private seed (64 hex chars) strictly from
 * the REGISTRY_ED25519_PRIVATE_KEY environment variable. Never prints secrets.
 *
 * Usage:
 *   bun scripts/sign-feed.ts <out-dir> [--prev-dir <dir>] [--key-id <id>]
 *     [--revoked-key-ids <csv>] [--ttl-secs <n>] [--refresh-before-secs <n>]
 *   bun scripts/sign-feed.ts --print-pubkey [--key-id <id>]
 */
import { createPrivateKey, createPublicKey, sign as cryptoSign, verify as cryptoVerify } from "node:crypto";
import { existsSync, lstatSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { blake3Hex } from "./validate";

export const SNAPSHOT_FILENAME = "snapshot.json";
export const SNAPSHOT_SIG_FILENAME = "snapshot.sig";
export const SNAPSHOT_KIND = "marrow-registry-snapshot";
export const SNAPSHOT_ALGO = "ed25519";

export const ALLOWED_FEED_DIRS = new Set(["mods", "packs", "shaders"]);
export const ALLOWED_CONTENT_FILE_RE =
  /^(?:(?:index|runtime)\.json|(?:mods|packs|shaders)\/[a-z][a-z0-9-]{1,62}\.json)$/;
export const MAX_FEED_FILE_BYTES = 4 * 1024 * 1024;
export const MAX_SIG_FILE_BYTES = 16 * 1024;
export const MAX_SNAPSHOT_FILES = 16_384;
export const MAX_REVOKED_KEYS = 128;

export const DEFAULT_TTL_SECS = 7 * 86_400; // 7 days
export const DEFAULT_REFRESH_BEFORE_SECS = 3 * 86_400; // 3 days
export const MAX_SNAPSHOT_TTL_SECS = 90 * 86_400; // 90 days
export const MAX_CLOCK_SKEW_SECS = 300; // 5 minutes

export const KEY_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
export const HEX64_LOWER_RE = /^[0-9a-f]{64}$/;
export const HEX64_ANY_RE = /^[0-9a-fA-F]{64}$/;
export const HEX128_LOWER_RE = /^[0-9a-f]{128}$/;
export const UTC_RFC3339_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;

const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_ED25519_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const UTF8_FATAL = new TextDecoder("utf-8", { fatal: true });

// Ed25519 field prime p = 2^255 - 19 and subgroup order L.
const ED25519_P = (1n << 255n) - 19n;
const ED25519_L = (1n << 252n) + 27742317777372353535851937790883648493n;
const ED25519_ORD8_Y_A = 0x7a03ac9277fdc74ec6cc392cfa53202a0f67100d760b3cba4fd84d3d706a17c7n;
const ED25519_ORD8_Y_B = 0x05fc536d880238b13933c6d305acdfd5f098eff289f4c345b027b2c28f95e826n;

export interface SnapshotFileEntry {
  blake3: string;
  size: number;
}

export interface SnapshotDoc {
  schema: 1;
  kind: typeof SNAPSHOT_KIND;
  key_id: string;
  serial: number;
  timestamp: string;
  expires_at: string;
  revoked_key_ids: string[];
  files: Record<string, SnapshotFileEntry>;
}

export interface SnapshotSigDoc {
  schema: 1;
  algorithm: typeof SNAPSHOT_ALGO;
  key_id: string;
  signature: string;
}

export interface ParsedPubkey {
  keyId: string;
  pubkey: Uint8Array;
}

export interface SignFeedOptions {
  outDir: string;
  seed: Uint8Array;
  prevDir?: string;
  keyId?: string;
  revokedKeyIds?: string[];
  ttlSecs?: number;
  refreshBeforeSecs?: number;
  nowMs?: number;
}

export interface SignFeedResult {
  reused: boolean;
  keyId: string;
  pubkeyHex: string;
  serial: number;
  timestamp: string;
  expiresAt: string;
  fileCount: number;
}

export function compareAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function readU256Le(bytes: Uint8Array, offset: number, maskTopBit: boolean): bigint {
  let v = 0n;
  for (let i = 31; i >= 0; i--) {
    const b = i === 31 && maskTopBit ? bytes[offset + i]! & 0x7f : bytes[offset + i]!;
    v = (v << 8n) | BigInt(b);
  }
  return v;
}

export function isCanonicalEd25519Scalar(bytes: Uint8Array, offset = 0): boolean {
  if (offset < 0 || bytes.length < offset + 32) return false;
  return readU256Le(bytes, offset, false) < ED25519_L;
}

export function isCanonicalNonSmallOrderPoint(bytes: Uint8Array, offset = 0): boolean {
  if (offset < 0 || bytes.length < offset + 32) return false;
  const y = readU256Le(bytes, offset, true);
  if (y >= ED25519_P) return false;
  if (y === 0n || y === 1n || y === ED25519_P - 1n) return false;
  if (y === ED25519_ORD8_Y_A || y === ED25519_ORD8_Y_B) return false;
  return true;
}

function makePrivateKey(seed: Uint8Array) {
  if (seed.length !== 32) {
    throw new Error("Ed25519 private seed must be exactly 32 bytes");
  }
  const der = Buffer.concat([PKCS8_ED25519_PREFIX, Buffer.from(seed)]);
  try {
    return createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  } finally {
    der.fill(0);
  }
}

function makePublicKey(pubkey: Uint8Array) {
  if (pubkey.length !== 32) {
    throw new Error("Ed25519 public key must be exactly 32 bytes");
  }
  const der = Buffer.concat([SPKI_ED25519_PREFIX, Buffer.from(pubkey)]);
  return createPublicKey({ key: der, format: "der", type: "spki" });
}

/** Parses a 64-hex Ed25519 seed without ever echoing input characters in errors. */
export function parseEd25519SeedHex(raw: string): Uint8Array {
  const trimmed = raw.trim();
  if (!HEX64_ANY_RE.test(trimmed)) {
    throw new Error("REGISTRY_ED25519_PRIVATE_KEY must be a 64-character hex 32-byte Ed25519 seed");
  }
  const buf = Buffer.from(trimmed, "hex");
  let any = 0;
  for (let i = 0; i < buf.length; i++) any |= buf[i]!;
  if (any === 0) {
    buf.fill(0);
    throw new Error("REGISTRY_ED25519_PRIVATE_KEY must not be all zeros");
  }
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

export function deriveEd25519PublicKey(seed: Uint8Array): Uint8Array {
  const priv = makePrivateKey(seed);
  const spki = createPublicKey(priv).export({ format: "der", type: "spki" }) as Buffer;
  const raw = new Uint8Array(spki.subarray(SPKI_ED25519_PREFIX.length));
  if (raw.length !== 32 || !isCanonicalNonSmallOrderPoint(raw)) {
    throw new Error("derived Ed25519 public key is invalid");
  }
  return raw;
}

export function deriveKeyId(pubkey: Uint8Array): string {
  if (pubkey.length !== 32) {
    throw new Error("Ed25519 public key must be 32 bytes");
  }
  return blake3Hex(pubkey).slice(0, 16);
}

export function parsePubkeySpec(spec: string): ParsedPubkey {
  const trimmed = spec.trim();
  if (!trimmed) {
    throw new Error("empty public key spec (expected <64-hex> or <key_id>:<64-hex>)");
  }
  const firstColon = trimmed.indexOf(":");
  let explicitId: string | null = null;
  let hexPart = trimmed;
  if (firstColon !== -1) {
    if (trimmed.indexOf(":", firstColon + 1) !== -1) {
      throw new Error("invalid public key spec: unexpected extra ':'");
    }
    explicitId = trimmed.slice(0, firstColon);
    hexPart = trimmed.slice(firstColon + 1);
    if (!KEY_ID_RE.test(explicitId)) {
      throw new Error(`invalid key_id '${explicitId}' (expected [a-z0-9][a-z0-9._-]{0,63})`);
    }
  }
  if (!HEX64_ANY_RE.test(hexPart)) {
    throw new Error("invalid Ed25519 public key (expected 64 hex characters)");
  }
  const pubkey = new Uint8Array(Buffer.from(hexPart, "hex"));
  if (!isCanonicalNonSmallOrderPoint(pubkey)) {
    throw new Error("refusing non-canonical or small-order Ed25519 public key");
  }
  return { keyId: explicitId ?? deriveKeyId(pubkey), pubkey };
}

export function signEd25519(seed: Uint8Array, message: Uint8Array): Uint8Array {
  const priv = makePrivateKey(seed);
  return new Uint8Array(cryptoSign(null, message, priv));
}

export function verifyEd25519Strict(pubkey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  if (pubkey.length !== 32 || signature.length !== 64) return false;
  if (!isCanonicalEd25519Scalar(signature, 32)) return false;
  if (!isCanonicalNonSmallOrderPoint(pubkey, 0)) return false;
  if (!isCanonicalNonSmallOrderPoint(signature, 0)) return false;
  try {
    return cryptoVerify(null, message, makePublicKey(pubkey), signature);
  } catch {
    return false;
  }
}

export function formatUtcRfc3339(epochMs: number): string {
  const wholeSecMs = Math.floor(epochMs / 1000) * 1000;
  return new Date(wholeSecMs).toISOString().replace(/\.\d{3}Z$/, "Z");
}

export function parseUtcRfc3339(value: unknown): number | null {
  if (typeof value !== "string" || !UTC_RFC3339_RE.test(value)) return null;
  const ms = Date.parse(value);
  if (!Number.isFinite(ms) || ms < 0) return null;
  if (formatUtcRfc3339(ms) !== value) return null;
  return ms;
}

export function parseRevokedKeyIds(raw: string): string[] {
  const trimmed = raw.trim();
  if (!trimmed) return [];
  const seen = new Set<string>();
  for (const part of trimmed.split(",")) {
    const id = part.trim();
    if (!KEY_ID_RE.test(id)) {
      throw new Error(`invalid revoked key_id '${id}'`);
    }
    seen.add(id);
  }
  if (seen.size > MAX_REVOKED_KEYS) {
    throw new Error(`revoked_key_ids exceeds maximum of ${MAX_REVOKED_KEYS}`);
  }
  return Array.from(seen).sort(compareAscii);
}

function hasExactKeys(obj: Record<string, unknown>, expected: readonly string[]): boolean {
  const keys = Object.keys(obj);
  if (keys.length !== expected.length) return false;
  for (const k of expected) {
    if (!Object.prototype.hasOwnProperty.call(obj, k)) return false;
  }
  return true;
}

export function validateSnapshotObject(parsed: unknown): { ok: true; doc: SnapshotDoc; tsMs: number; expMs: number } | { ok: false; error: string } {
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, error: "snapshot.json: root must be a JSON object" };
  }
  const obj = parsed as Record<string, unknown>;
  const expectedKeys = ["schema", "kind", "key_id", "serial", "timestamp", "expires_at", "revoked_key_ids", "files"];
  if (!hasExactKeys(obj, expectedKeys)) {
    return { ok: false, error: `snapshot.json: keys must be exactly ${expectedKeys.join(", ")}` };
  }
  if (obj.schema !== 1) return { ok: false, error: "snapshot.json: schema must be 1" };
  if (obj.kind !== SNAPSHOT_KIND) return { ok: false, error: `snapshot.json: kind must be '${SNAPSHOT_KIND}'` };
  if (typeof obj.key_id !== "string" || !KEY_ID_RE.test(obj.key_id)) {
    return { ok: false, error: "snapshot.json: invalid key_id" };
  }
  if (typeof obj.serial !== "number" || !Number.isSafeInteger(obj.serial) || obj.serial < 1) {
    return { ok: false, error: "snapshot.json: serial must be a safe integer >= 1" };
  }
  const tsMs = parseUtcRfc3339(obj.timestamp);
  if (tsMs === null) {
    return { ok: false, error: "snapshot.json: timestamp must be canonical UTC RFC 3339 (YYYY-MM-DDTHH:MM:SSZ)" };
  }
  const expMs = parseUtcRfc3339(obj.expires_at);
  if (expMs === null) {
    return { ok: false, error: "snapshot.json: expires_at must be canonical UTC RFC 3339 (YYYY-MM-DDTHH:MM:SSZ)" };
  }
  if (expMs <= tsMs) {
    return { ok: false, error: "snapshot.json: expires_at must be after timestamp" };
  }
  if (expMs - tsMs > MAX_SNAPSHOT_TTL_SECS * 1000) {
    return { ok: false, error: `snapshot.json: validity window exceeds ${MAX_SNAPSHOT_TTL_SECS} seconds` };
  }
  if (!Array.isArray(obj.revoked_key_ids)) {
    return { ok: false, error: "snapshot.json: revoked_key_ids must be an array" };
  }
  if (obj.revoked_key_ids.length > MAX_REVOKED_KEYS) {
    return { ok: false, error: `snapshot.json: revoked_key_ids exceeds ${MAX_REVOKED_KEYS}` };
  }
  const revSeen = new Set<string>();
  for (const r of obj.revoked_key_ids) {
    if (typeof r !== "string" || !KEY_ID_RE.test(r)) {
      return { ok: false, error: "snapshot.json: revoked_key_ids contains invalid key_id" };
    }
    if (revSeen.has(r)) {
      return { ok: false, error: `snapshot.json: duplicate revoked key_id '${r}'` };
    }
    revSeen.add(r);
  }
  if (revSeen.has(obj.key_id)) {
    return { ok: false, error: `snapshot.json: signing key_id '${obj.key_id}' is listed in revoked_key_ids` };
  }
  if (obj.files === null || typeof obj.files !== "object" || Array.isArray(obj.files)) {
    return { ok: false, error: "snapshot.json: files must be a JSON object" };
  }
  const filesObj = obj.files as Record<string, unknown>;
  const fileKeys = Object.keys(filesObj);
  if (fileKeys.length === 0 || fileKeys.length > MAX_SNAPSHOT_FILES) {
    return { ok: false, error: `snapshot.json: files count must be in 1..${MAX_SNAPSHOT_FILES}` };
  }
  if (!Object.prototype.hasOwnProperty.call(filesObj, "index.json")) {
    return { ok: false, error: "snapshot.json: files must include index.json" };
  }
  for (const rel of fileKeys) {
    if (!ALLOWED_CONTENT_FILE_RE.test(rel)) {
      return { ok: false, error: `snapshot.json: disallowed file path '${rel}'` };
    }
    const entry = filesObj[rel];
    if (entry === null || typeof entry !== "object" || Array.isArray(entry)) {
      return { ok: false, error: `snapshot.json: entry '${rel}' must be an object` };
    }
    const eo = entry as Record<string, unknown>;
    if (!hasExactKeys(eo, ["blake3", "size"])) {
      return { ok: false, error: `snapshot.json: entry '${rel}' must have exact keys blake3, size` };
    }
    if (typeof eo.blake3 !== "string" || !HEX64_LOWER_RE.test(eo.blake3)) {
      return { ok: false, error: `snapshot.json: entry '${rel}' blake3 must be 64 lowercase hex chars` };
    }
    if (typeof eo.size !== "number" || !Number.isSafeInteger(eo.size) || eo.size < 1 || eo.size > MAX_FEED_FILE_BYTES) {
      return { ok: false, error: `snapshot.json: entry '${rel}' size out of range (1..${MAX_FEED_FILE_BYTES})` };
    }
  }
  return { ok: true, doc: obj as unknown as SnapshotDoc, tsMs, expMs };
}

export function validateSnapshotSigObject(parsed: unknown): { ok: true; doc: SnapshotSigDoc; sigBytes: Uint8Array } | { ok: false; error: string } {
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, error: "snapshot.sig: root must be a JSON object" };
  }
  const obj = parsed as Record<string, unknown>;
  const expectedKeys = ["schema", "algorithm", "key_id", "signature"];
  if (!hasExactKeys(obj, expectedKeys)) {
    return { ok: false, error: `snapshot.sig: keys must be exactly ${expectedKeys.join(", ")}` };
  }
  if (obj.schema !== 1) return { ok: false, error: "snapshot.sig: schema must be 1" };
  if (obj.algorithm !== SNAPSHOT_ALGO) return { ok: false, error: `snapshot.sig: algorithm must be '${SNAPSHOT_ALGO}'` };
  if (typeof obj.key_id !== "string" || !KEY_ID_RE.test(obj.key_id)) {
    return { ok: false, error: "snapshot.sig: invalid key_id" };
  }
  if (typeof obj.signature !== "string" || !HEX128_LOWER_RE.test(obj.signature)) {
    return { ok: false, error: "snapshot.sig: signature must be 128 lowercase hex chars" };
  }
  const sigBytes = new Uint8Array(Buffer.from(obj.signature, "hex"));
  if (!isCanonicalEd25519Scalar(sigBytes, 32)) {
    return { ok: false, error: "snapshot.sig: non-canonical Ed25519 scalar (S >= L)" };
  }
  if (!isCanonicalNonSmallOrderPoint(sigBytes, 0)) {
    return { ok: false, error: "snapshot.sig: non-canonical or small-order Ed25519 R point" };
  }
  return { ok: true, doc: obj as unknown as SnapshotSigDoc, sigBytes };
}

function readRegularBounded(path: string, maxBytes: number, label: string): Uint8Array {
  const st = lstatSync(path);
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(`${label}: must be a regular file (not a symlink)`);
  }
  if (st.size <= 0 || st.size > maxBytes) {
    throw new Error(`${label}: size ${st.size} out of range (1..${maxBytes})`);
  }
  return new Uint8Array(readFileSync(path));
}

export function collectFeedFileDigests(rootDir: string): Record<string, SnapshotFileEntry> {
  const rootStat = lstatSync(rootDir);
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    throw new Error("feed root must be a real directory (not a symlink)");
  }
  const entries: Array<[string, SnapshotFileEntry]> = [];
  const walk = (absDir: string, relPrefix: string) => {
    for (const name of readdirSync(absDir).sort(compareAscii)) {
      const abs = join(absDir, name);
      const rel = relPrefix ? `${relPrefix}/${name}` : name;
      if (rel === SNAPSHOT_FILENAME || rel === SNAPSHOT_SIG_FILENAME) continue;
      const st = lstatSync(abs);
      if (st.isSymbolicLink()) throw new Error(`${rel}: symlink is not allowed`);
      if (st.isDirectory()) {
        if (!ALLOWED_FEED_DIRS.has(rel)) throw new Error(`${rel}: unexpected directory`);
        walk(abs, rel);
        continue;
      }
      if (!st.isFile()) throw new Error(`${rel}: non-regular file is not allowed`);
      if (!ALLOWED_CONTENT_FILE_RE.test(rel)) throw new Error(`${rel}: path is outside the /registry/v1/ allowlist`);
      if (st.size <= 0 || st.size > MAX_FEED_FILE_BYTES) {
        throw new Error(`${rel}: file size ${st.size} out of range (1..${MAX_FEED_FILE_BYTES})`);
      }
      const bytes = new Uint8Array(readFileSync(abs));
      entries.push([rel, { blake3: blake3Hex(bytes), size: bytes.byteLength }]);
    }
  };
  walk(rootDir, "");
  entries.sort((a, b) => compareAscii(a[0], b[0]));
  if (entries.length === 0 || entries.length > MAX_SNAPSHOT_FILES) {
    throw new Error(`feed file count ${entries.length} out of range (1..${MAX_SNAPSHOT_FILES})`);
  }
  const out: Record<string, SnapshotFileEntry> = {};
  for (const [rel, meta] of entries) out[rel] = meta;
  if (!Object.prototype.hasOwnProperty.call(out, "index.json")) {
    throw new Error("index.json is required to sign a registry feed");
  }
  return out;
}

function filesEqual(a: Record<string, SnapshotFileEntry>, b: Record<string, SnapshotFileEntry>): boolean {
  const ak = Object.keys(a).sort(compareAscii);
  const bk = Object.keys(b).sort(compareAscii);
  if (ak.length !== bk.length) return false;
  for (let i = 0; i < ak.length; i++) {
    const k = ak[i]!;
    if (k !== bk[i]) return false;
    if (a[k]!.size !== b[k]!.size || a[k]!.blake3 !== b[k]!.blake3) return false;
  }
  return true;
}

function strArraysEqual(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export function signFeedDir(opts: SignFeedOptions): SignFeedResult {
  const outDir = resolve(opts.outDir);
  const pubkey = deriveEd25519PublicKey(opts.seed);
  const pubkeyHex = Buffer.from(pubkey).toString("hex");
  const keyId = (opts.keyId?.trim() || deriveKeyId(pubkey));
  if (!KEY_ID_RE.test(keyId)) {
    throw new Error(`invalid key_id '${keyId}' (expected [a-z0-9][a-z0-9._-]{0,63})`);
  }
  const ttlSecs = opts.ttlSecs ?? DEFAULT_TTL_SECS;
  const refreshBeforeSecs = opts.refreshBeforeSecs ?? DEFAULT_REFRESH_BEFORE_SECS;
  if (!Number.isSafeInteger(ttlSecs) || ttlSecs < 60 || ttlSecs > MAX_SNAPSHOT_TTL_SECS) {
    throw new Error(`ttlSecs must be an integer in 60..${MAX_SNAPSHOT_TTL_SECS}`);
  }
  if (!Number.isSafeInteger(refreshBeforeSecs) || refreshBeforeSecs < 0 || refreshBeforeSecs >= ttlSecs) {
    throw new Error(`refreshBeforeSecs must be an integer in 0..${ttlSecs - 1}`);
  }
  const nowMs = Math.floor((opts.nowMs ?? Date.now()) / 1000) * 1000;
  if (!Number.isFinite(nowMs) || nowMs <= 0) {
    throw new Error("invalid current wall-clock time");
  }

  const revokedSet = new Set<string>();
  for (const r of opts.revokedKeyIds ?? []) {
    if (!KEY_ID_RE.test(r)) throw new Error(`invalid revoked key_id '${r}'`);
    revokedSet.add(r);
  }

  const files = collectFeedFileDigests(outDir);
  const fileCount = Object.keys(files).length;

  let prevSerial = 0;
  let prevTsMs = 0;
  let prevSnapBytes: Uint8Array | null = null;
  let prevSigBytes: Uint8Array | null = null;
  let prevDoc: SnapshotDoc | null = null;
  let prevExpMs = 0;

  if (opts.prevDir) {
    const prevSnapPath = join(resolve(opts.prevDir), SNAPSHOT_FILENAME);
    const prevSigPath = join(resolve(opts.prevDir), SNAPSHOT_SIG_FILENAME);
    if (existsSync(prevSnapPath)) {
      // Fail closed on a corrupt previous snapshot so serial never resets to 1.
      prevSnapBytes = readRegularBounded(prevSnapPath, MAX_FEED_FILE_BYTES, "previous snapshot.json");
      let prevParsed: unknown;
      try {
        prevParsed = JSON.parse(UTF8_FATAL.decode(prevSnapBytes));
      } catch (e: any) {
        throw new Error(`previous snapshot.json is invalid JSON: ${e?.message ?? e}`);
      }
      const checked = validateSnapshotObject(prevParsed);
      if (!checked.ok) {
        throw new Error(`previous ${checked.error}`);
      }
      prevDoc = checked.doc;
      prevSerial = checked.doc.serial;
      prevTsMs = checked.tsMs;
      prevExpMs = checked.expMs;
      for (const r of checked.doc.revoked_key_ids) revokedSet.add(r);
      if (existsSync(prevSigPath)) {
        prevSigBytes = readRegularBounded(prevSigPath, MAX_SIG_FILE_BYTES, "previous snapshot.sig");
      }
    }
  }

  if (revokedSet.size > MAX_REVOKED_KEYS) {
    throw new Error(`merged revoked_key_ids exceeds maximum of ${MAX_REVOKED_KEYS}`);
  }
  const revoked = Array.from(revokedSet).sort(compareAscii);
  if (revokedSet.has(keyId)) {
    throw new Error(`refusing to sign with revoked key_id '${keyId}'`);
  }

  const snapPath = join(outDir, SNAPSHOT_FILENAME);
  const sigPath = join(outDir, SNAPSHOT_SIG_FILENAME);

  // Reuse the previous snapshot verbatim when content, key, and revocations are
  // unchanged and plenty of validity remains, keeping idle cron runs as no-ops.
  if (
    prevDoc &&
    prevSnapBytes &&
    prevSigBytes &&
    prevDoc.key_id === keyId &&
    prevExpMs - nowMs > refreshBeforeSecs * 1000 &&
    prevTsMs <= nowMs + MAX_CLOCK_SKEW_SECS * 1000 &&
    strArraysEqual([...prevDoc.revoked_key_ids].sort(compareAscii), revoked) &&
    filesEqual(prevDoc.files, files)
  ) {
    let canReuse = false;
    try {
      const sigParsed = JSON.parse(UTF8_FATAL.decode(prevSigBytes));
      const sigChk = validateSnapshotSigObject(sigParsed);
      if (sigChk.ok && sigChk.doc.key_id === keyId && verifyEd25519Strict(pubkey, prevSnapBytes, sigChk.sigBytes)) {
        canReuse = true;
      }
    } catch {
      canReuse = false;
    }
    if (canReuse) {
      writeFileSync(snapPath, prevSnapBytes);
      writeFileSync(sigPath, prevSigBytes);
      return {
        reused: true,
        keyId,
        pubkeyHex,
        serial: prevDoc.serial,
        timestamp: prevDoc.timestamp,
        expiresAt: prevDoc.expires_at,
        fileCount,
      };
    }
  }

  if (prevSerial >= Number.MAX_SAFE_INTEGER) {
    throw new Error("previous snapshot serial reached MAX_SAFE_INTEGER");
  }
  const serial = prevSerial + 1;
  const tsMs = Math.max(nowMs, prevTsMs);
  const expMs = tsMs + ttlSecs * 1000;
  const timestamp = formatUtcRfc3339(tsMs);
  const expiresAt = formatUtcRfc3339(expMs);

  const doc: SnapshotDoc = {
    schema: 1,
    kind: SNAPSHOT_KIND,
    key_id: keyId,
    serial,
    timestamp,
    expires_at: expiresAt,
    revoked_key_ids: revoked,
    files,
  };
  const snapBytes = new Uint8Array(Buffer.from(JSON.stringify(doc), "utf8"));
  if (snapBytes.byteLength > MAX_FEED_FILE_BYTES) {
    throw new Error(`snapshot.json size ${snapBytes.byteLength} exceeds ${MAX_FEED_FILE_BYTES} bytes`);
  }
  const rawSig = signEd25519(opts.seed, snapBytes);
  if (!verifyEd25519Strict(pubkey, snapBytes, rawSig)) {
    throw new Error("self-verification of freshly generated Ed25519 signature failed");
  }
  const sigDoc: SnapshotSigDoc = {
    schema: 1,
    algorithm: SNAPSHOT_ALGO,
    key_id: keyId,
    signature: Buffer.from(rawSig).toString("hex"),
  };
  const sigBytes = new Uint8Array(Buffer.from(JSON.stringify(sigDoc), "utf8"));
  if (sigBytes.byteLength > MAX_SIG_FILE_BYTES) {
    throw new Error(`snapshot.sig size ${sigBytes.byteLength} exceeds ${MAX_SIG_FILE_BYTES} bytes`);
  }

  writeFileSync(snapPath, snapBytes);
  writeFileSync(sigPath, sigBytes);
  return {
    reused: false,
    keyId,
    pubkeyHex,
    serial,
    timestamp,
    expiresAt,
    fileCount,
  };
}

function parseIntFlag(raw: string, flag: string): number {
  if (!/^\d+$/.test(raw)) throw new Error(`${flag} must be a non-negative integer`);
  const n = Number(raw);
  if (!Number.isSafeInteger(n)) throw new Error(`${flag} is out of range`);
  return n;
}

if (import.meta.main) {
  let seed: Uint8Array | null = null;
  try {
    const argv = process.argv.slice(2);
    let printPubkey = false;
    let outDir = "";
    let prevDir: string | undefined;
    let keyId = process.env.REGISTRY_ED25519_KEY_ID ?? "";
    let revokedRaw = process.env.REGISTRY_REVOKED_KEY_IDS ?? "";
    let ttlSecs: number | undefined;
    let refreshBeforeSecs: number | undefined;

    for (let i = 0; i < argv.length; i++) {
      const a = argv[i]!;
      const take = () => {
        if (i + 1 >= argv.length) throw new Error(`missing value for ${a}`);
        return argv[++i]!;
      };
      if (a === "--print-pubkey") printPubkey = true;
      else if (a === "--prev-dir") prevDir = take();
      else if (a === "--key-id") keyId = take();
      else if (a === "--revoked-key-ids") revokedRaw = take();
      else if (a === "--ttl-secs") ttlSecs = parseIntFlag(take(), a);
      else if (a === "--refresh-before-secs") refreshBeforeSecs = parseIntFlag(take(), a);
      else if (!a.startsWith("-") && !outDir) outDir = a;
      else throw new Error(`unexpected argument '${a}'`);
    }

    const rawKey = process.env.REGISTRY_ED25519_PRIVATE_KEY ?? "";
    if (!rawKey.trim()) {
      throw new Error("REGISTRY_ED25519_PRIVATE_KEY is not set");
    }
    seed = parseEd25519SeedHex(rawKey);

    if (printPubkey) {
      const pub = deriveEd25519PublicKey(seed);
      const id = keyId.trim() || deriveKeyId(pub);
      if (!KEY_ID_RE.test(id)) throw new Error(`invalid key_id '${id}'`);
      console.log(`${id}:${Buffer.from(pub).toString("hex")}`);
    } else {
      if (!outDir) {
        throw new Error("usage: bun scripts/sign-feed.ts <out-dir> [--prev-dir <dir>] [--key-id <id>] [--revoked-key-ids <csv>]");
      }
      const res = signFeedDir({
        outDir,
        seed,
        prevDir,
        keyId: keyId.trim() || undefined,
        revokedKeyIds: parseRevokedKeyIds(revokedRaw),
        ttlSecs,
        refreshBeforeSecs,
      });
      const action = res.reused ? "reused" : "signed";
      console.log(
        `ok: ${action} snapshot.json (serial=${res.serial}, key_id=${res.keyId}, files=${res.fileCount}, expires_at=${res.expiresAt})`
      );
    }
  } catch (e: any) {
    console.error(`error: ${e?.message ?? e}`);
    process.exitCode = 1;
  } finally {
    if (seed) seed.fill(0);
  }
}
