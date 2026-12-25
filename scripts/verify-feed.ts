#!/usr/bin/env bun
/**
 * Fail-closed verifier for a generated /registry/v1/ output directory before
 * publishing it to the feed/v1 branch.
 *
 * Usage:
 *   bun scripts/verify-feed.ts <out-dir>
 */
import { lstatSync, readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";

export const ALLOWED_FEED_DIRS = new Set(["mods", "packs", "shaders"]);
export const ALLOWED_FEED_FILE_RE =
  /^(?:(?:index|runtime)\.json|(?:mods|packs|shaders)\/[a-z][a-z0-9-]{1,62}\.json)$/;
// Matches the 4 MiB metadata cap in the Marrow CLI and launcher.
export const MAX_FEED_FILE_BYTES = 4 * 1024 * 1024;
export const MAX_FEED_TOTAL_BYTES = 16 * 1024 * 1024;

const UTF8_FATAL = new TextDecoder("utf-8", { fatal: true });

export interface VerifyFeedResult {
  ok: boolean;
  fileCount: number;
  totalBytes: number;
  errors: string[];
}

export function verifyFeedDir(rootDir: string): VerifyFeedResult {
  const errors: string[] = [];
  const files = new Map<string, any>();
  let totalBytes = 0;

  let rootStat;
  try {
    rootStat = lstatSync(rootDir);
  } catch (e: any) {
    return { ok: false, fileCount: 0, totalBytes: 0, errors: [`missing feed directory: ${e?.message ?? e}`] };
  }
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    return { ok: false, fileCount: 0, totalBytes: 0, errors: ["feed root must be a real directory (not a symlink)"] };
  }

  const walk = (absDir: string, relPrefix: string) => {
    const names = readdirSync(absDir).sort();
    for (const name of names) {
      const abs = join(absDir, name);
      const rel = relPrefix ? `${relPrefix}/${name}` : name;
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
      if (st.size > MAX_FEED_FILE_BYTES) {
        errors.push(`${rel}: file size ${st.size} exceeds ${MAX_FEED_FILE_BYTES} bytes`);
        continue;
      }
      totalBytes += st.size;
      if (totalBytes >= MAX_FEED_TOTAL_BYTES) {
        errors.push(`total feed size ${totalBytes} must be strictly less than ${MAX_FEED_TOTAL_BYTES} bytes`);
        return;
      }
      let text: string;
      try {
        text = UTF8_FATAL.decode(readFileSync(abs));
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

  return { ok: errors.length === 0, fileCount: files.size, totalBytes, errors };
}

if (import.meta.main) {
  const target = process.argv[2];
  if (!target) {
    console.error("usage: bun scripts/verify-feed.ts <out-dir>");
    process.exit(1);
  }
  const res = verifyFeedDir(resolve(target));
  if (!res.ok) {
    for (const err of res.errors) console.error(`error: ${err}`);
    process.exit(1);
  }
  console.log(`ok: verified ${res.fileCount} feed files (${res.totalBytes} bytes)`);
}
