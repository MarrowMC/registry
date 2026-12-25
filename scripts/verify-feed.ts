#!/usr/bin/env bun
/**
 * Fail-closed verifier for a generated /registry/v1/ output directory before
 * publishing it to the feed/v1 branch.
 *
 * Usage:
 *   bun scripts/verify-feed.ts <out-dir> [--require-signature] [--pubkey <[key_id:]64-hex>]...
 */
import { lstatSync, readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { blake3Hex } from "./validate";
import {
  ALLOWED_CONTENT_FILE_RE,
  ALLOWED_FEED_DIRS,
  MAX_CLOCK_SKEW_SECS,
  MAX_FEED_FILE_BYTES,
  MAX_SIG_FILE_BYTES,
  SNAPSHOT_FILENAME,
  SNAPSHOT_SIG_FILENAME,
  parsePubkeySpec,
  validateSnapshotObject,
  validateSnapshotSigObject,
  verifyEd25519Strict,
  type ParsedPubkey,
} from "./sign-feed";

export { ALLOWED_CONTENT_FILE_RE, ALLOWED_FEED_DIRS, MAX_FEED_FILE_BYTES, MAX_SIG_FILE_BYTES };
export const ALLOWED_FEED_FILE_RE =
  /^(?:(?:index|runtime|snapshot)\.json|snapshot\.sig|(?:mods|packs|shaders)\/[a-z][a-z0-9-]{1,62}\.json)$/;
export const MAX_FEED_TOTAL_BYTES = 16 * 1024 * 1024;

const UTF8_FATAL = new TextDecoder("utf-8", { fatal: true });

export interface VerifyFeedOptions {
  requireSignature?: boolean;
  pubkeys?: string[];
  nowMs?: number;
}

export interface VerifyFeedResult {
  ok: boolean;
  fileCount: number;
  totalBytes: number;
  signed: boolean;
  errors: string[];
}

export function verifyFeedDir(rootDir: string, opts: VerifyFeedOptions = {}): VerifyFeedResult {
  const errors: string[] = [];
  const files = new Map<string, any>();
  const rawFiles = new Map<string, Uint8Array>();
  let totalBytes = 0;

  const parsedKeys = new Map<string, ParsedPubkey>();
  for (const spec of opts.pubkeys ?? []) {
    try {
      const pk = parsePubkeySpec(spec);
      const prev = parsedKeys.get(pk.keyId);
      if (prev && Buffer.compare(prev.pubkey, pk.pubkey) !== 0) {
        errors.push(`conflicting public keys provided for key_id '${pk.keyId}'`);
      } else {
        parsedKeys.set(pk.keyId, pk);
      }
    } catch (e: any) {
      errors.push(`invalid --pubkey: ${e?.message ?? e}`);
    }
  }
  const requireSignature = Boolean(opts.requireSignature) || (opts.pubkeys?.length ?? 0) > 0;

  let rootStat;
  try {
    rootStat = lstatSync(rootDir);
  } catch (e: any) {
    return { ok: false, fileCount: 0, totalBytes: 0, signed: false, errors: [`missing feed directory: ${e?.message ?? e}`] };
  }
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    return { ok: false, fileCount: 0, totalBytes: 0, signed: false, errors: ["feed root must be a real directory (not a symlink)"] };
  }

  let sawSnapshot = false;
  let sawSnapshotSig = false;

  const walk = (absDir: string, relPrefix: string) => {
    const names = readdirSync(absDir).sort();
    for (const name of names) {
      const abs = join(absDir, name);
      const rel = relPrefix ? `${relPrefix}/${name}` : name;
      if (rel === SNAPSHOT_FILENAME) sawSnapshot = true;
      if (rel === SNAPSHOT_SIG_FILENAME) sawSnapshotSig = true;
      const st = lstatSync(abs);
      if (st.isSymbolicLink()) {
        errors.push(`${rel}: symlink is not allowed`);
        continue;
      }
      if (st.isDirectory()) {
        if (!ALLOWED_FEED_DIRS.has(rel)) {
          errors.push(`${rel}: unexpected directory`);
          continue;
        }
        walk(abs, rel);
        continue;
      }
      if (!st.isFile()) {
        errors.push(`${rel}: non-regular file is not allowed`);
        continue;
      }
      if (!ALLOWED_FEED_FILE_RE.test(rel)) {
        errors.push(`${rel}: path is outside the /registry/v1/ allowlist`);
        continue;
      }
      if (st.size <= 0) {
        errors.push(`${rel}: file is empty`);
        continue;
      }
      const maxBytes = rel === SNAPSHOT_SIG_FILENAME ? MAX_SIG_FILE_BYTES : MAX_FEED_FILE_BYTES;
      if (st.size > maxBytes) {
        errors.push(`${rel}: file size ${st.size} exceeds ${maxBytes} bytes`);
        continue;
      }
      totalBytes += st.size;
      if (totalBytes >= MAX_FEED_TOTAL_BYTES) {
        errors.push(`total feed size ${totalBytes} must be strictly less than ${MAX_FEED_TOTAL_BYTES} bytes`);
        return;
      }
      const bytes = new Uint8Array(readFileSync(abs));
      let text: string;
      try {
        text = UTF8_FATAL.decode(bytes);
      } catch {
        errors.push(`${rel}: invalid UTF-8`);
        continue;
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(text);
      } catch (e: any) {
        errors.push(`${rel}: invalid JSON (${e?.message ?? e})`);
        continue;
      }
      if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
        errors.push(`${rel}: root JSON value must be an object`);
        continue;
      }
      if ((parsed as any).schema !== 1) {
        errors.push(`${rel}: schema must be 1`);
        continue;
      }
      files.set(rel, parsed);
      rawFiles.set(rel, bytes);
    }
  };

  walk(rootDir, "");

  const index = files.get("index.json");
  if (!index) {
    errors.push("index.json: missing or invalid");
  } else {
    if (!Array.isArray(index.mods) || index.mods.length === 0) {
      errors.push("index.json: mods must be a non-empty array");
    }
    if (!Array.isArray(index.packs)) {
      errors.push("index.json: packs must be an array");
    }
    if (!Array.isArray(index.shaders)) {
      errors.push("index.json: shaders must be an array");
    }
    for (const kind of ["mods", "packs", "shaders"] as const) {
      const list = index[kind];
      if (!Array.isArray(list)) continue;
      const expected = new Set<string>();
      for (const item of list) {
        const id = item?.id;
        if (typeof id !== "string") {
          errors.push(`index.json: ${kind} entry missing string id`);
          continue;
        }
        const rel = `${kind}/${id}.json`;
        if (expected.has(rel)) {
          errors.push(`index.json: duplicate ${kind} id '${id}'`);
          continue;
        }
        expected.add(rel);
        const doc = files.get(rel);
        if (!doc) {
          errors.push(`index.json: ${kind} entry '${id}' is missing ${rel}`);
        } else if (doc.id !== id) {
          errors.push(`${rel}: id '${String(doc.id)}' does not match filename '${id}'`);
        }
        if (kind === "mods") {
          for (const [label, target] of [
            [`index.json: mods entry '${id}'`, item],
            [rel, doc],
          ] as const) {
            if (!target) continue;
            if (target.categories !== undefined) {
              if (
                !Array.isArray(target.categories) ||
                target.categories.length === 0 ||
                target.categories.some((c: unknown) => typeof c !== "string" || c.trim().length === 0)
              ) {
                errors.push(`${label}: categories must be a non-empty array of non-empty strings`);
              } else if (new Set(target.categories).size !== target.categories.length) {
                errors.push(`${label}: categories must not contain duplicates`);
              } else if (typeof target.category === "string" && target.categories[0] !== target.category) {
                errors.push(`${label}: categories must list primary category '${target.category}' first`);
              }
            }
            if (target.mc_versions !== undefined) {
              if (
                !Array.isArray(target.mc_versions) ||
                target.mc_versions.some((v: unknown) => typeof v !== "string" || v.trim().length === 0)
              ) {
                errors.push(`${label}: mc_versions must be an array of non-empty strings`);
              } else if (new Set(target.mc_versions).size !== target.mc_versions.length) {
                errors.push(`${label}: mc_versions must not contain duplicates`);
              }
            }
          }
        }
        if (kind === "shaders" && (item?.kind === "signature" || doc?.kind === "signature")) {
          if (item?.versions !== undefined || item?.params !== undefined || doc?.versions !== undefined || doc?.params !== undefined) {
            errors.push(`${rel}: signature shader must not include versions or params`);
          }
          if (typeof item?.latest !== "string" || item.latest.length === 0) {
            errors.push(`index.json: signature shader '${id}' missing string latest`);
          }
        }
      }
      for (const rel of files.keys()) {
        if (rel.startsWith(`${kind}/`) && !expected.has(rel)) {
          errors.push(`${rel}: orphan file not listed in index.json ${kind}`);
        }
      }
    }
  }

  const runtime = files.get("runtime.json");
  if (!runtime) {
    errors.push("runtime.json: missing or invalid");
  } else if (typeof runtime.mc !== "string" || runtime.mc.trim().length === 0) {
    errors.push("runtime.json: missing mc version");
  }

  // Optional (or required) Ed25519 snapshot.json + snapshot.sig verification.
  let signed = false;
  if (sawSnapshot !== sawSnapshotSig) {
    errors.push(
      sawSnapshot
        ? "snapshot.sig: missing (snapshot.json is present without snapshot.sig)"
        : "snapshot.json: missing (snapshot.sig is present without snapshot.json)"
    );
  } else if (!sawSnapshot) {
    if (requireSignature) {
      errors.push("snapshot.json and snapshot.sig are required but missing");
    }
  } else {
    const snapParsed = files.get(SNAPSHOT_FILENAME);
    const sigParsed = files.get(SNAPSHOT_SIG_FILENAME);
    const snapRaw = rawFiles.get(SNAPSHOT_FILENAME);
    if (snapParsed && sigParsed && snapRaw) {
      const snapChk = validateSnapshotObject(snapParsed);
      const sigChk = validateSnapshotSigObject(sigParsed);
      if (!snapChk.ok) errors.push(snapChk.error);
      if (!sigChk.ok) errors.push(sigChk.error);
      if (snapChk.ok && sigChk.ok) {
        const nowMs = opts.nowMs ?? Date.now();
        if (snapChk.doc.key_id !== sigChk.doc.key_id) {
          errors.push(`snapshot.sig: key_id '${sigChk.doc.key_id}' does not match snapshot.json key_id '${snapChk.doc.key_id}'`);
        }
        if (snapChk.tsMs > nowMs + MAX_CLOCK_SKEW_SECS * 1000) {
          errors.push(`snapshot.json: timestamp ${snapChk.doc.timestamp} is in the future`);
        }
        if (nowMs >= snapChk.expMs) {
          errors.push(`snapshot.json: snapshot expired at ${snapChk.doc.expires_at}`);
        }
        // Verify exact 1:1 coverage and BLAKE3-256 + size of every content file.
        for (const [rel, bytes] of rawFiles.entries()) {
          if (rel === SNAPSHOT_FILENAME || rel === SNAPSHOT_SIG_FILENAME) continue;
          const entry = snapChk.doc.files[rel];
          if (!entry) {
            errors.push(`snapshot.json: missing digest entry for '${rel}'`);
            continue;
          }
          if (entry.size !== bytes.byteLength) {
            errors.push(`snapshot.json: size mismatch for '${rel}' (expected ${entry.size}, got ${bytes.byteLength})`);
          } else {
            const got = blake3Hex(bytes);
            if (got !== entry.blake3) {
              errors.push(`snapshot.json: blake3 mismatch for '${rel}' (expected ${entry.blake3}, got ${got})`);
            }
          }
        }
        for (const rel of Object.keys(snapChk.doc.files)) {
          if (!rawFiles.has(rel)) {
            errors.push(`snapshot.json: lists missing file '${rel}'`);
          }
        }
        if (parsedKeys.size > 0) {
          const pk = parsedKeys.get(sigChk.doc.key_id);
          if (!pk) {
            errors.push(`snapshot.sig: unknown signing key_id '${sigChk.doc.key_id}'`);
          } else if (!verifyEd25519Strict(pk.pubkey, snapRaw, sigChk.sigBytes)) {
            errors.push(`snapshot.sig: invalid Ed25519 signature for key_id '${sigChk.doc.key_id}'`);
          } else {
            signed = true;
          }
        } else if (opts.requireSignature && (opts.pubkeys?.length ?? 0) === 0) {
          errors.push("snapshot.sig: --require-signature requires at least one --pubkey to verify the signature");
        } else {
          signed = true;
        }
      }
    }
  }

  return { ok: errors.length === 0, fileCount: files.size, totalBytes, signed: signed && errors.length === 0, errors };
}

if (import.meta.main) {
  const argv = process.argv.slice(2);
  let target = "";
  let requireSignature = false;
  const pubkeys: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === "--require-signature") {
      requireSignature = true;
    } else if (a === "--pubkey") {
      if (i + 1 >= argv.length) {
        console.error("error: missing value for --pubkey");
        process.exit(1);
      }
      pubkeys.push(argv[++i]!);
    } else if (!a.startsWith("-") && !target) {
      target = a;
    } else {
      console.error(`error: unexpected argument '${a}'`);
      process.exit(1);
    }
  }
  if (!target) {
    console.error("usage: bun scripts/verify-feed.ts <out-dir> [--require-signature] [--pubkey <[key_id:]64-hex>]...");
    process.exit(1);
  }
  const res = verifyFeedDir(resolve(target), { requireSignature, pubkeys });
  if (!res.ok) {
    for (const err of res.errors) console.error(`error: ${err}`);
    process.exit(1);
  }
  const sigNote = res.signed ? (pubkeys.length > 0 ? ", signature verified" : ", snapshot present") : "";
  console.log(`ok: verified ${res.fileCount} feed files (${res.totalBytes} bytes${sigNote})`);
}
