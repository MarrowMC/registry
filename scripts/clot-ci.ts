#!/usr/bin/env bun
/**
 * Zero-dependency CI helper for building and publishing registry-owned .clot layers.
 *
 * Subcommands:
 *   plan             -> outputs JSON plan for missing clot-* layers (reads env: MOD_ID, MOD_VERSION, MARROW_VERSION, TARGET)
 *   fetch-extract    -> downloads, verifies (size + BLAKE3 + scanZipSafety), and safely extracts source layers
 *                       (args: <mod_id> <version> <out_dir>)
 *   stage-lib-deps   -> resolves, verifies, and stages declared pure Library (caps: [], hooks: []) deps into a
 *                       per-job Marrow SDK workspace copy for compile-time resolution (args: <mod_id> <version> <sdk_dir>)
 *   record           -> verifies a built .clot with scanClotBinary and writes <meta.json>
 *                       (args: <clot_path> <meta_path> <mod_id> <version> <target> <marrow_version> <sdk_schema_hash> [release_json])
 *   prepare-publish  -> re-verifies downloaded .clot artifacts, writes release notes + manifest.json
 *                       (args: <artifacts_dir> <out_dir> <marrow_version> <sdk_schema_hash> [target])
 *   apply            -> additively appends verified clot-* layers from manifest.json to mods/<id>.json
 *                       (args: <manifest_json>)
 *   fuse-policy      -> decides whether marrow fuse should pass --allow-external-deps (prints JSON)
 *                       (args: <mod_id> <version> <marrow_version>)
 *   fuzz-policy      -> decides whether and how to run marrow fuzz for a built .clot (prints JSON)
 *                       (args: <mod_id> <version> <target> <marrow_version>)
 *   fetch-fuzz-deps  -> resolves, downloads, and verifies official transitive dep .clot files for marrow fuzz
 *                       (args: <mod_id> <version> <target> <marrow_version> <sdk_schema_hash> <out_dir>)
 *   fuzz-check       -> validates a marrow fuzz --json report and emits CI summary/outputs
 *                       (args: <report_json> <exit_code> <enforce|advisory> <mod_id> <version>)
 *   self-test        -> runs unit checks for plan, safe ZIP extraction, and additive apply
 */
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve, sep } from "node:path";
import { tmpdir } from "node:os";
import {
  allowedPrefixesForLayer,
  LANG_AUDIO_LAYER_PREFIXES,
  blake3Hex,
  CLOT_LAYER_KINDS,
  crc32,
  fetchAllowedSource,
  inspectZipCentralDirectory,
  isAllowedDownloadUrl,
  isSdkDepId,
  isTrustedClotUrl,
  isValidBmodAbi,
  isValidCompatSchemaHashes,
  isValidDepId,
  isValidDepReq,
  isValidSdkOpCounts,
  MAX_CLOT_BYTES,
  MAX_CODE_BYTES,
  MAX_CODE_ZIP_ENTRIES,
  MAX_LAYER_BYTES,
  MAX_MOD_DEPS,
  MAX_ZIP_ENTRIES,
  maxZipEntriesForLayer,
  type ModDepSpec,
  readResponseBytesBounded,
  readZipEntryBytesSafe,
  scanClotBinary,
  SDK_SCHEMA_HASH_RE,
  TRUSTED_CLOT_URL_PREFIX,
  verifyCodeArchive,
} from "./validate.ts";

const ID_RE = /^[a-z][a-z0-9-]{1,62}$/;
const SEMVER_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const SAFE_TAG_VER_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?$/;
const EXTRACT_LAYER_KINDS = new Set(["code", "assets", "lang", "audio"]);
const MAX_TOTAL_UNCOMP = 256 * 1024 * 1024;
/** GitHub Actions hard limit on jobs per strategy matrix. */
export const MAX_MATRIX_JOBS = 256;

/** Parses an optional `max_jobs` cap (`1..=MAX_MATRIX_JOBS`), defaulting to `MAX_MATRIX_JOBS`. */
export function parseMaxJobs(raw: string | undefined): number {
  const trimmed = (raw ?? "").trim();
  if (!trimmed) return MAX_MATRIX_JOBS;
  if (!/^[0-9]+$/.test(trimmed)) {
    throw new Error(`invalid max_jobs '${trimmed}' (expected integer 1..${MAX_MATRIX_JOBS})`);
  }
  const n = Number(trimmed);
  if (!Number.isSafeInteger(n) || n < 1 || n > MAX_MATRIX_JOBS) {
    throw new Error(`invalid max_jobs '${trimmed}' (expected integer 1..${MAX_MATRIX_JOBS})`);
  }
  return n;
}

function compareVersionDesc(a: string, b: string): number {
  const sv = compareSemver(a, b);
  if (sv !== null && sv !== 0) return -sv;
  if (a === b) return 0;
  return a > b ? -1 : 1;
}

function findLatestBuildableVersion(mod: any): string | null {
  let best: string | null = null;
  for (const v of mod?.versions ?? []) {
    if (v?.yanked) continue;
    if (typeof v?.version !== "string" || !SAFE_TAG_VER_RE.test(v.version)) continue;
    const layers: any[] = Array.isArray(v.layers) ? v.layers : [];
    if (!layers.some((l) => l?.kind === "code")) continue;
    if (best === null) {
      best = v.version;
    } else {
      const sv = compareSemver(v.version, best);
      if (sv !== null ? sv > 0 : true) {
        best = v.version;
      }
    }
  }
  return best;
}

/**
 * Collects `"<mod_id>@<version>"` keys pinned by the latest non-yanked version of every
 * `official: true` pack so `buildPlan` can prioritize unlocking official packs first.
 */
export function collectOfficialPackPinnedKeys(packs: any[]): Set<string> {
  const pinned = new Set<string>();
  for (const pack of packs ?? []) {
    if (!pack || typeof pack !== "object" || pack.official !== true) continue;
    let latest: any = null;
    for (const v of pack.versions ?? []) {
      if (v?.yanked) continue;
      if (typeof v?.version !== "string" || !SAFE_TAG_VER_RE.test(v.version)) continue;
      if (latest === null) {
        latest = v;
      } else {
        const sv = compareSemver(v.version, latest.version);
        if (sv !== null ? sv > 0 : true) {
          latest = v;
        }
      }
    }
    if (!latest || !Array.isArray(latest.mods)) continue;
    for (const m of latest.mods) {
      if (
        m &&
        typeof m.id === "string" &&
        ID_RE.test(m.id) &&
        typeof m.version === "string" &&
        SAFE_TAG_VER_RE.test(m.version)
      ) {
        pinned.add(`${m.id}@${m.version}`);
      }
    }
  }
  return pinned;
}

function loadRegistryPacks(packsDir = "packs"): any[] {
  if (!existsSync(packsDir)) return [];
  const files = readdirSync(packsDir).filter((f) => f.endsWith(".json")).sort();
  return files.map((f) => JSON.parse(readFileSync(join(packsDir, f), "utf8")));
}

function planPriorityTier(
  isPackPinned: boolean,
  isLatest: boolean,
  hasCompatClot: boolean,
  isOfficial: boolean
): number {
  // Tier 0: pinned by the latest non-yanked version of an official pack with zero compatible .clot on this target.
  if (isPackPinned && !hasCompatClot) return 0;
  // Tiers 1-2: other latest non-yanked versions with zero compatible .clot on this target (official first).
  if (isLatest && !hasCompatClot) return isOfficial ? 1 : 2;
  // Tiers 3-4: latest non-yanked versions missing the current runtime.json .clot (official first).
  if (isLatest) return isOfficial ? 3 : 4;
  // Tiers 5-6: older non-yanked versions (official first).
  return isOfficial ? 5 : 6;
}
const HEX64_RE = /^[0-9a-f]{64}$/;
const ZERO_SDK_HASH = "0x0000000000000000";
const MAX_CLOT_REDIRECT_HOPS = 5;
const TRUSTED_CLOT_REDIRECT_HOSTS = new Set([
  "objects.githubusercontent.com",
  "release-assets.githubusercontent.com",
  "github-releases.githubusercontent.com",
]);

/** First Marrow release shipping `marrow fuse --allow-external-deps` (MarrowMC/marrow#879). */
export const MIN_EXTERNAL_DEPS_MARROW_VERSION = "0.3.10";
/** Maximum transitive dependency depth (both BFS and longest DAG path) for `marrow fuzz`. */
export const MAX_FUZZ_DEP_DEPTH = 32;
/** Maximum transitive dependency `.clot` count mounted alongside a fuzzed `.clot` (below FZ_MAX_REPRO_CLOTS=256). */
export const MAX_FUZZ_DEP_COUNT = 64;
/** Maximum combined byte size of transitive dependency `.clot` files fetched for `marrow fuzz`. */
export const MAX_FUZZ_DEPS_TOTAL_BYTES = 512 * 1024 * 1024;
/** Maximum combined byte size of transitive pure Library source archives staged into the build SDK. */
export const MAX_LIB_DEPS_TOTAL_BYTES = 64 * 1024 * 1024;

interface TargetSpec {
  target: "linux-x86_64" | "windows-x86_64" | "macos-arm64";
  kind: string;
  os: string;
  ext: "tar.gz" | "zip";
  cli_name: string;
}

const TARGETS: readonly TargetSpec[] = [
  { target: "linux-x86_64", kind: "clot-linux-x86_64", os: "ubuntu-latest", ext: "tar.gz", cli_name: "marrow" },
  { target: "windows-x86_64", kind: "clot-windows-x86_64", os: "windows-latest", ext: "zip", cli_name: "marrow.exe" },
  { target: "macos-arm64", kind: "clot-macos-arm64", os: "macos-15", ext: "tar.gz", cli_name: "marrow" },
];
const VALID_TARGETS = new Set<string>(TARGETS.map((t) => t.target));

export function shortSdkHash(sdkHash: string): string {
  return sdkHash.slice(2, 14).toLowerCase();
}

export interface CompatMetadata {
  bmod_abi?: number;
  sdk_op_counts?: number[];
}

function sameOpCounts(a: number[], b: number[]): boolean {
  return a.length === b.length && a.every((n, i) => n === b[i]);
}

function extractEntryCompat(src: any, label: string): CompatMetadata {
  const out: CompatMetadata = {};
  if (!src || typeof src !== "object") return out;
  if (src.bmod_abi !== undefined && !isValidBmodAbi(src.bmod_abi)) {
    throw new Error(`invalid bmod_abi in ${label}`);
  }
  if (src.marrow_abi !== undefined && !isValidBmodAbi(src.marrow_abi)) {
    throw new Error(`invalid marrow_abi in ${label}`);
  }
  if (src.bmod_abi !== undefined && src.marrow_abi !== undefined && src.bmod_abi !== src.marrow_abi) {
    throw new Error(`bmod_abi (${src.bmod_abi}) does not match marrow_abi (${src.marrow_abi}) in ${label}`);
  }
  const abi = src.bmod_abi ?? src.marrow_abi;
  if (abi !== undefined) out.bmod_abi = abi;
  if (src.sdk_op_counts !== undefined) {
    if (!isValidSdkOpCounts(src.sdk_op_counts)) {
      throw new Error(`invalid sdk_op_counts in ${label}`);
    }
    out.sdk_op_counts = [...src.sdk_op_counts];
  }
  return out;
}

export interface RuntimeTarget {
  marrow_version: string;
  sdk_schema_hash: string;
  blood_version: string;
  mc: string;
  bmod_abi?: number;
  sdk_op_counts?: number[];
  compatible_sdk_schema_hashes?: string[];
}

export function resolveRuntimeTarget(runtime: any, requestedMarrowVer: string): RuntimeTarget {
  const cleanReq = requestedMarrowVer.trim().replace(/^v/, "");
  const wanted = cleanReq || String(runtime?.latest?.stable ?? "");
  if (!SEMVER_RE.test(wanted)) {
    throw new Error(`invalid marrow_version '${requestedMarrowVer}'`);
  }
  const releases: any[] = Array.isArray(runtime?.releases) ? runtime.releases : [];
  const rel = releases.find((r) => r?.version === wanted || r?.tag === `v${wanted}`);
  if (!rel && cleanReq) {
    throw new Error(`marrow_version '${wanted}' not found in runtime.json releases`);
  }
  const sdkHash = String(rel?.sdk_schema_hash ?? runtime?.sdk_schema_hash ?? "");
  if (!SDK_SCHEMA_HASH_RE.test(sdkHash)) {
    throw new Error(`invalid sdk_schema_hash '${sdkHash}' in runtime.json for ${wanted}`);
  }
  const bloodVer = String(rel?.blood ?? runtime?.blood ?? "").trim().replace(/^v/, "");
  if (!SAFE_TAG_VER_RE.test(bloodVer)) {
    throw new Error(`invalid blood version '${bloodVer}' in runtime.json for ${wanted}`);
  }
  const mc = String(rel?.mc ?? runtime?.mc ?? "26.4.1");
  // Never inherit top-level bmod_abi, sdk_op_counts, or compatible_sdk_schema_hashes onto a distinct older release entry.
  const compatSrc = rel ?? runtime;
  const compat = extractEntryCompat(compatSrc, `runtime.json for ${wanted}`);
  const out: RuntimeTarget = { marrow_version: wanted, sdk_schema_hash: sdkHash, blood_version: bloodVer, mc, ...compat };
  if (compatSrc?.compatible_sdk_schema_hashes !== undefined) {
    if (!isValidCompatSchemaHashes(compatSrc.compatible_sdk_schema_hashes)) {
      throw new Error(`invalid compatible_sdk_schema_hashes in runtime.json for ${wanted}`);
    }
    out.compatible_sdk_schema_hashes = [...compatSrc.compatible_sdk_schema_hashes];
  }
  return out;
}

export function resolveCompatMetadata(
  marrowVersion: string,
  sdkSchemaHash: string,
  releaseJsonPath = "",
  runtimePath = "runtime.json"
): CompatMetadata {
  let rtCompat: CompatMetadata = {};
  let rtBlood: string | undefined;
  if (runtimePath && existsSync(runtimePath)) {
    const runtime = JSON.parse(readFileSync(runtimePath, "utf8"));
    const releases: any[] = Array.isArray(runtime?.releases) ? runtime.releases : [];
    const hasRel = releases.some((r) => r?.version === marrowVersion || r?.tag === `v${marrowVersion}`);
    if (hasRel) {
      const rt = resolveRuntimeTarget(runtime, marrowVersion);
      if (rt.sdk_schema_hash.toLowerCase() !== sdkSchemaHash.toLowerCase()) {
        throw new Error(
          `runtime.json sdk_schema_hash '${rt.sdk_schema_hash}' does not match planned '${sdkSchemaHash}' for ${marrowVersion}`
        );
      }
      rtCompat = { bmod_abi: rt.bmod_abi, sdk_op_counts: rt.sdk_op_counts };
      rtBlood = rt.blood_version;
    }
  }
  let bmodAbi = rtCompat.bmod_abi;
  let sdkOpCounts = rtCompat.sdk_op_counts;
  if (releaseJsonPath) {
    const relMeta = JSON.parse(readFileSync(releaseJsonPath, "utf8"));
    const relHash = String(relMeta?.sdk_schema_hash ?? "");
    if (relHash.toLowerCase() !== sdkSchemaHash.toLowerCase()) {
      throw new Error(`release.json sdk_schema_hash '${relHash}' does not match planned '${sdkSchemaHash}'`);
    }
    if (relMeta?.blood !== undefined) {
      const relBlood = String(relMeta.blood).trim().replace(/^v/, "");
      if (!SAFE_TAG_VER_RE.test(relBlood)) {
        throw new Error(`invalid blood version '${relBlood}' in release.json`);
      }
      if (rtBlood !== undefined && relBlood !== rtBlood) {
        throw new Error(`release.json blood (${relBlood}) does not match runtime.json (${rtBlood})`);
      }
    }
    if (relMeta?.bmod_abi !== undefined) {
      if (!isValidBmodAbi(relMeta.bmod_abi)) {
        throw new Error("invalid bmod_abi in release.json");
      }
      if (bmodAbi !== undefined && relMeta.bmod_abi !== bmodAbi) {
        throw new Error(`release.json bmod_abi (${relMeta.bmod_abi}) does not match runtime.json (${bmodAbi})`);
      }
      bmodAbi = relMeta.bmod_abi;
    }
    if (relMeta?.sdk_op_counts !== undefined) {
      if (!isValidSdkOpCounts(relMeta.sdk_op_counts)) {
        throw new Error("invalid sdk_op_counts in release.json");
      }
      if (sdkOpCounts !== undefined && !sameOpCounts(relMeta.sdk_op_counts, sdkOpCounts)) {
        throw new Error("release.json sdk_op_counts does not match runtime.json");
      }
      sdkOpCounts = [...relMeta.sdk_op_counts];
    }
  }
  const out: CompatMetadata = {};
  if (bmodAbi !== undefined) out.bmod_abi = bmodAbi;
  if (sdkOpCounts !== undefined) out.sdk_op_counts = sdkOpCounts;
  return out;
}

export interface SkippedDepEntry {
  mod_id: string;
  version: string;
  target?: string;
  deps: ModDepSpec[];
  reason: string;
}

export interface FusePolicy {
  allow_external_deps: boolean;
  external_deps: ModDepSpec[];
  reason: string;
}

export interface SelectedClotLayer {
  kind: string;
  blake3: string;
  size: number;
  sdk_schema_hash: string;
  bmod_abi?: number;
  marrow_version: string;
  urls: string[];
  exact: boolean;
}

export interface ResolvedFuzzDep {
  mod_id: string;
  version: string;
  layer: SelectedClotLayer;
}

export type FuzzDepsFailureKind =
  | "missing_clot"
  | "non_official_dep"
  | "missing_mod"
  | "no_matching_version"
  | "version_conflict"
  | "cycle"
  | "depth_exceeded"
  | "count_exceeded"
  | "size_exceeded";

export type FuzzDepsResolution =
  | { ok: true; deps: ResolvedFuzzDep[] }
  | { ok: false; kind: FuzzDepsFailureKind; reason: string };

interface ParsedSemver {
  major: number;
  minor: number;
  patch: number;
  pre: string;
}

const NUMERIC_IDENT_RE = /^\d+$/;
const PRE_IDENT_RE = /^[0-9A-Za-z-]+$/;
const CMP_WILDCARD_PARTS_RE = /^(?:([*xX])|(0|[1-9]\d*)\.[*xX](?:\.[*xX])?|(0|[1-9]\d*)\.(0|[1-9]\d*)\.[*xX])$/;
const CMP_VER_PARTS_RE =
  /^(>=|<=|>|<|=|\^|~)? *(0|[1-9]\d*)(?:\.(0|[1-9]\d*)(?:\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?)?)?$/;

function cmpAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function isValidPrerelease(pre: string): boolean {
  if (pre.length === 0) return true;
  for (const part of pre.split(".")) {
    if (!part || !PRE_IDENT_RE.test(part)) return false;
    if (NUMERIC_IDENT_RE.test(part) && part.length > 1 && part.startsWith("0")) return false;
  }
  return true;
}

function parseSemver(raw: string): ParsedSemver | null {
  if (typeof raw !== "string") return null;
  const m = SEMVER_PARTS_RE.exec(raw);
  if (!m) return null;
  const major = Number(m[1]);
  const minor = Number(m[2]);
  const patch = Number(m[3]);
  const pre = m[4] ?? "";
  if (
    !Number.isSafeInteger(major) ||
    !Number.isSafeInteger(minor) ||
    !Number.isSafeInteger(patch) ||
    major > 0xffffffff ||
    minor > 0xffffffff ||
    patch > 0xffffffff ||
    !isValidPrerelease(pre)
  ) {
    return null;
  }
  return { major, minor, patch, pre };
}

function comparePrerelease(a: string, b: string): number {
  if (a === b) return 0;
  if (a.length === 0) return 1;
  if (b.length === 0) return -1;
  const ap = a.split(".");
  const bp = b.split(".");
  const n = Math.min(ap.length, bp.length);
  for (let i = 0; i < n; i++) {
    const ai = ap[i];
    const bi = bp[i];
    if (ai === bi) continue;
    const aNum = NUMERIC_IDENT_RE.test(ai);
    const bNum = NUMERIC_IDENT_RE.test(bi);
    if (aNum && bNum) {
      if (ai.length !== bi.length) return ai.length < bi.length ? -1 : 1;
      return cmpAscii(ai, bi);
    }
    if (aNum) return -1;
    if (bNum) return 1;
    return cmpAscii(ai, bi);
  }
  return ap.length < bp.length ? -1 : ap.length > bp.length ? 1 : 0;
}

/** Compares two SemVer 2.0.0 strings by precedence, returning -1, 0, 1, or null if either is invalid. */
export function compareSemver(a: string, b: string): number | null {
  const va = parseSemver(a);
  const vb = parseSemver(b);
  if (!va || !vb) return null;
  if (va.major !== vb.major) return va.major < vb.major ? -1 : 1;
  if (va.minor !== vb.minor) return va.minor < vb.minor ? -1 : 1;
  if (va.patch !== vb.patch) return va.patch < vb.patch ? -1 : 1;
  return comparePrerelease(va.pre, vb.pre);
}

function isNewerMarrow(a: string, b: string): boolean {
  const va = parseSemver(a);
  if (!va) return false;
  const vb = parseSemver(b);
  if (!vb) return true;
  if (va.major !== vb.major) return va.major > vb.major;
  if (va.minor !== vb.minor) return va.minor > vb.minor;
  if (va.patch !== vb.patch) return va.patch > vb.patch;
  return comparePrerelease(va.pre, vb.pre) > 0;
}

interface ParsedComparator {
  op: "*" | "=" | ">" | ">=" | "<" | "<=" | "~" | "^";
  major?: number;
  minor?: number;
  patch?: number;
  pre: string;
}

function parseComparator(raw: string): ParsedComparator | null {
  const wm = CMP_WILDCARD_PARTS_RE.exec(raw);
  if (wm) {
    if (wm[1] !== undefined) return { op: "*", pre: "" };
    if (wm[2] !== undefined) {
      const major = Number(wm[2]);
      return major <= 0xffffffff ? { op: "*", major, pre: "" } : null;
    }
    const major = Number(wm[3]);
    const minor = Number(wm[4]);
    return major <= 0xffffffff && minor <= 0xffffffff ? { op: "*", major, minor, pre: "" } : null;
  }
  const vm = CMP_VER_PARTS_RE.exec(raw);
  if (!vm) return null;
  const op = (vm[1] ?? "^") as ParsedComparator["op"];
  const major = Number(vm[2]);
  const minor = vm[3] !== undefined ? Number(vm[3]) : undefined;
  const patch = vm[4] !== undefined ? Number(vm[4]) : undefined;
  const pre = vm[5] ?? "";
  if (
    major > 0xffffffff ||
    (minor !== undefined && minor > 0xffffffff) ||
    (patch !== undefined && patch > 0xffffffff) ||
    !isValidPrerelease(pre)
  ) {
    return null;
  }
  return { op, major, minor, patch, pre };
}

function matchesComparator(c: ParsedComparator, v: ParsedSemver): boolean {
  switch (c.op) {
    case "*":
      if (c.major === undefined) return true;
      if (v.major !== c.major) return false;
      if (c.minor !== undefined && v.minor !== c.minor) return false;
      if (c.patch !== undefined) return v.patch === c.patch;
      return true;
    case "=":
      if (c.major === undefined || v.major !== c.major) return false;
      if (c.minor === undefined) return true;
      if (v.minor !== c.minor) return false;
      if (c.patch === undefined) return true;
      return v.patch === c.patch && comparePrerelease(v.pre, c.pre) === 0;
    case ">":
      if (c.major === undefined) return false;
      if (v.major !== c.major) return v.major > c.major;
      if (c.minor === undefined) return false;
      if (v.minor !== c.minor) return v.minor > c.minor;
      if (c.patch === undefined) return false;
      if (v.patch !== c.patch) return v.patch > c.patch;
      return comparePrerelease(v.pre, c.pre) > 0;
    case ">=":
      if (c.major === undefined) return false;
      if (v.major !== c.major) return v.major > c.major;
      if (c.minor === undefined) return true;
      if (v.minor !== c.minor) return v.minor > c.minor;
      if (c.patch === undefined) return true;
      if (v.patch !== c.patch) return v.patch > c.patch;
      return comparePrerelease(v.pre, c.pre) >= 0;
    case "<":
      if (c.major === undefined) return false;
      if (v.major !== c.major) return v.major < c.major;
      if (c.minor === undefined) return false;
      if (v.minor !== c.minor) return v.minor < c.minor;
      if (c.patch === undefined) return false;
      if (v.patch !== c.patch) return v.patch < c.patch;
      return comparePrerelease(v.pre, c.pre) < 0;
    case "<=":
      if (c.major === undefined) return false;
      if (v.major !== c.major) return v.major < c.major;
      if (c.minor === undefined) return true;
      if (v.minor !== c.minor) return v.minor < c.minor;
      if (c.patch === undefined) return true;
      if (v.patch !== c.patch) return v.patch < c.patch;
      return comparePrerelease(v.pre, c.pre) <= 0;
    case "~":
      if (c.major === undefined || v.major !== c.major) return false;
      if (c.minor === undefined) return true;
      if (v.minor !== c.minor) return false;
      if (c.patch === undefined) return true;
      if (v.patch !== c.patch) return v.patch > c.patch;
      return comparePrerelease(v.pre, c.pre) >= 0;
    case "^":
      if (c.major === undefined || v.major !== c.major) return false;
      if (c.minor === undefined) return true;
      if (c.patch !== undefined) {
        if (c.major > 0) {
          if (v.minor !== c.minor) return v.minor > c.minor;
          if (v.patch !== c.patch) return v.patch > c.patch;
          return comparePrerelease(v.pre, c.pre) >= 0;
        }
        if (c.minor > 0) {
          if (v.minor !== c.minor) return false;
          if (v.patch !== c.patch) return v.patch > c.patch;
          return comparePrerelease(v.pre, c.pre) >= 0;
        }
        if (v.minor !== 0 || v.patch !== c.patch) return false;
        return comparePrerelease(v.pre, c.pre) >= 0;
      }
      return c.major > 0 ? v.minor >= c.minor : v.minor === c.minor;
  }
}

/**
 * Evaluates a Marrow SemVer requirement against `version`, mirroring
 * `packages/core/semver/req.blood` (Cargo caret/tilde and prerelease gating).
 * Fails closed (`false`) on invalid versions or requirements.
 */
export function matchesSemverReq(version: string, req: string): boolean {
  if (!isValidDepReq(req)) return false;
  const v = parseSemver(version);
  if (!v) return false;
  for (const rawSet of req.split("||")) {
    const cmps: ParsedComparator[] = [];
    let ok = true;
    for (const rawCmp of rawSet.split(",")) {
      const c = parseComparator(rawCmp.replace(/^ +| +$/g, ""));
      if (!c) return false;
      cmps.push(c);
      if (!matchesComparator(c, v)) ok = false;
    }
    if (!ok) continue;
    if (v.pre.length === 0) return true;
    if (cmps.some((c) => c.pre.length > 0 && c.major === v.major && c.minor === v.minor && c.patch === v.patch)) {
      return true;
    }
  }
  return false;
}

/**
 * Validates and returns the external (non-`marrow/*`) required dependencies
 * declared on a mod version entry. Fails closed (throws) on malformed `deps`.
 * SDK-bundled `marrow/*` dependencies are resolved from `--sdk` by `marrow fuse`.
 */
export function extractExternalRequiredDeps(versionEntry: any, label = "version"): ModDepSpec[] {
  const raw = versionEntry?.deps;
  if (raw === undefined) return [];
  if (!Array.isArray(raw)) {
    throw new Error(`${label}: deps must be an array of { id, req } objects`);
  }
  if (raw.length > MAX_MOD_DEPS) {
    throw new Error(`${label}: deps exceeds max length (${raw.length} > ${MAX_MOD_DEPS})`);
  }
  const seen = new Set<string>();
  const out: ModDepSpec[] = [];
  for (const d of raw) {
    if (!d || typeof d !== "object" || Array.isArray(d)) {
      throw new Error(`${label}: each deps entry must be an { id, req } object`);
    }
    const extraKeys = Object.keys(d).filter((k) => k !== "id" && k !== "req");
    if (extraKeys.length > 0) {
      throw new Error(`${label}: deps entry contains unknown field(s): ${extraKeys.sort().join(", ")}`);
    }
    if (typeof d.id !== "string" || !isValidDepId(d.id)) {
      throw new Error(`${label}: invalid dependency id`);
    }
    if (typeof d.req !== "string" || !isValidDepReq(d.req)) {
      throw new Error(`${label}: invalid dependency req for '${d.id}'`);
    }
    if (seen.has(d.id)) {
      throw new Error(`${label}: duplicate dependency '${d.id}'`);
    }
    seen.add(d.id);
    if (!isSdkDepId(d.id)) {
      out.push({ id: d.id, req: d.req });
    }
  }
  return out;
}

/**
 * Resolves whether `marrow fuse` should receive `--allow-external-deps`.
 * Only returns `allow_external_deps: true` when the version declares non-empty
 * external required `deps` AND `marrowVersion >= 0.3.10`. Fails closed (throws)
 * on malformed inputs, self-deps, yanked/missing versions, or external deps on
 * Marrow `< 0.3.10`.
 */
export function resolveFusePolicy(mod: any, modId: string, version: string, marrowVersion: string): FusePolicy {
  if (!ID_RE.test(modId)) throw new Error(`invalid mod_id '${modId}'`);
  if (!SAFE_TAG_VER_RE.test(version)) throw new Error(`invalid version '${version}'`);
  if (!SEMVER_RE.test(marrowVersion)) throw new Error(`invalid marrow_version '${marrowVersion}'`);
  if (!mod || typeof mod !== "object" || mod.id !== modId) {
    throw new Error(`mod metadata id mismatch for '${modId}'`);
  }
  const v = Array.isArray(mod.versions) ? mod.versions.find((x: any) => x?.version === version) : undefined;
  if (!v) throw new Error(`${modId}@${version} not found in mod metadata`);
  if (v.yanked) throw new Error(`${modId}@${version} is yanked`);
  const extDeps = extractExternalRequiredDeps(v, `${modId}@${version}`);
  if (extDeps.some((d) => d.id === modId)) {
    throw new Error(`${modId}@${version}: mod cannot depend on itself`);
  }
  if (extDeps.length === 0) {
    return { allow_external_deps: false, external_deps: [], reason: "no external required deps" };
  }
  if (!supportsExternalDeps(marrowVersion)) {
    const depSummary = extDeps.map((d) => `${d.id} ${d.req}`).join(", ");
    throw new Error(
      `${modId}@${version}: declares required external deps (${depSummary}); requires Marrow >= v${MIN_EXTERNAL_DEPS_MARROW_VERSION} (got v${marrowVersion})`
    );
  }
  return {
    allow_external_deps: true,
    external_deps: extDeps,
    reason: `declares ${extDeps.length} external required dep(s) on Marrow v${marrowVersion}`,
  };
}

/**
 * Selects the best compatible `clot-<target>` layer on `versionEntry` for `rt`.
 * Prefers the first exact `sdk_schema_hash` match (layer override, else version
 * hash). Otherwise, when `rt.bmod_abi >= 4` and `rt.compatible_sdk_schema_hashes`
 * is present, selects the newest matching ABI-compatible layer by `marrow_version`
 * SemVer (empty/unreadable counts as oldest; ties keep the first seen).
 * Fails closed on missing/zero hashes, ABI mismatch, or untrusted URLs.
 */
export function selectCompatibleClotLayer(
  versionEntry: any,
  target: string,
  rt: Pick<RuntimeTarget, "sdk_schema_hash" | "bmod_abi" | "sdk_op_counts" | "compatible_sdk_schema_hashes">
): SelectedClotLayer | null {
  const kind = `clot-${target}`;
  if (!CLOT_LAYER_KINDS.has(kind)) return null;
  if (typeof rt.sdk_schema_hash !== "string" || !SDK_SCHEMA_HASH_RE.test(rt.sdk_schema_hash)) return null;
  const wantHashLower = rt.sdk_schema_hash.toLowerCase();
  if (wantHashLower === ZERO_SDK_HASH) return null;

  const compatSet = new Set<string>();
  if (
    rt.bmod_abi !== undefined &&
    isValidBmodAbi(rt.bmod_abi) &&
    rt.bmod_abi >= 4 &&
    Array.isArray(rt.compatible_sdk_schema_hashes)
  ) {
    for (const h of rt.compatible_sdk_schema_hashes) {
      if (typeof h === "string" && SDK_SCHEMA_HASH_RE.test(h) && h.toLowerCase() !== ZERO_SDK_HASH) {
        compatSet.add(h.toLowerCase());
      }
    }
  }

  const vHash =
    typeof versionEntry?.sdk_schema_hash === "string" && SDK_SCHEMA_HASH_RE.test(versionEntry.sdk_schema_hash)
      ? versionEntry.sdk_schema_hash
      : "";
  const layers: any[] = Array.isArray(versionEntry?.layers) ? versionEntry.layers : [];
  let best: SelectedClotLayer | null = null;

  for (const l of layers) {
    if (!l || typeof l !== "object" || l.kind !== kind) continue;
    if (typeof l.blake3 !== "string" || !HEX64_RE.test(l.blake3)) continue;
    if (!Number.isSafeInteger(l.size) || l.size <= 0 || l.size > MAX_CLOT_BYTES) continue;
    if (!Array.isArray(l.urls) || l.urls.length === 0 || !l.urls.every((u: unknown) => isTrustedClotUrl(u))) continue;

    let layerAbi: number | undefined;
    if (l.bmod_abi !== undefined) {
      if (!isValidBmodAbi(l.bmod_abi)) continue;
      if (rt.bmod_abi !== undefined && l.bmod_abi !== rt.bmod_abi) continue;
      layerAbi = l.bmod_abi;
    }

    let effHash = vHash;
    if (l.sdk_schema_hash !== undefined) {
      if (typeof l.sdk_schema_hash !== "string" || !SDK_SCHEMA_HASH_RE.test(l.sdk_schema_hash)) continue;
      effHash = l.sdk_schema_hash;
    }
    if (!effHash) continue;
    const effLower = effHash.toLowerCase();
    if (effLower === ZERO_SDK_HASH) continue;

    const mver = typeof l.marrow_version === "string" ? l.marrow_version : "";
    const candidate: SelectedClotLayer = {
      kind,
      blake3: l.blake3,
      size: l.size,
      sdk_schema_hash: effHash,
      ...(layerAbi !== undefined ? { bmod_abi: layerAbi } : {}),
      marrow_version: mver,
      urls: [...l.urls],
      exact: effLower === wantHashLower,
    };

    if (candidate.exact) return candidate;
    if (!compatSet.has(effLower)) continue;
    if (l.sdk_op_counts !== undefined) {
      if (!isValidSdkOpCounts(l.sdk_op_counts)) continue;
      if (rt.sdk_op_counts !== undefined) {
        if (l.sdk_op_counts.length > rt.sdk_op_counts.length) continue;
        if (!l.sdk_op_counts.every((n: number, i: number) => n <= rt.sdk_op_counts![i])) continue;
      }
    }
    if (!best || isNewerMarrow(mver, best.marrow_version)) {
      best = candidate;
    }
  }
  return best;
}

function findCyclePath(adj: ReadonlyMap<string, ReadonlySet<string>>, start: string, target: string): string | null {
  if (start === target) return `${start} -> ${start}`;
  const parent = new Map<string, string | null>([[start, null]]);
  const queue = [start];
  for (let qi = 0; qi < queue.length; qi++) {
    const cur = queue[qi];
    for (const next of adj.get(cur) ?? []) {
      if (parent.has(next)) continue;
      parent.set(next, cur);
      if (next === target) {
        const rev = [target];
        let p: string | null = cur;
        while (p !== null) {
          rev.push(p);
          p = parent.get(p) ?? null;
        }
        rev.reverse();
        rev.push(start);
        return rev.join(" -> ");
      }
      queue.push(next);
    }
  }
  return null;
}

function buildModsById(mods: ReadonlyArray<any>): Map<string, any> {
  const map = new Map<string, any>();
  for (const mod of mods) {
    if (!mod || typeof mod !== "object" || typeof mod.id !== "string") continue;
    if (!isValidDepId(mod.id) || isSdkDepId(mod.id)) continue;
    if (map.has(mod.id)) {
      throw new Error(`duplicate mod entry '${mod.id}'`);
    }
    map.set(mod.id, mod);
  }
  return map;
}

function loadRegistryMods(modsDir = "mods"): any[] {
  if (!existsSync(modsDir)) return [];
  const files = readdirSync(modsDir).filter((f) => f.endsWith(".json")).sort();
  return files.map((f) => {
    const stem = f.slice(0, -".json".length);
    if (!isValidDepId(stem) || isSdkDepId(stem)) {
      throw new Error(`invalid mod filename '${f}' in ${modsDir}`);
    }
    const mod = JSON.parse(readFileSync(join(modsDir, f), "utf8"));
    if (!mod || typeof mod !== "object" || mod.id !== stem) {
      throw new Error(`${join(modsDir, f)}: id '${String(mod?.id)}' does not match filename '${stem}'`);
    }
    return mod;
  });
}

/**
 * Resolves required transitive external dependencies of an `official: true` mod
 * version strictly from `modsById` for `marrow fuzz` on `linux-x86_64`.
 * Returns dependencies in deterministic dependency-first topological order
 * (lexicographic tie-break), excluding `rootModId`. Every resolved dependency
 * must be `official: true`, non-yanked, match the root Minecraft version, and
 * carry a compatible `clot-linux-x86_64` layer on a trusted registry URL.
 */
export function resolveFuzzDeps(
  modsById: ReadonlyMap<string, any>,
  rootModId: string,
  rootVersion: string,
  rt: RuntimeTarget,
  target = "linux-x86_64"
): FuzzDepsResolution {
  if (!isValidDepId(rootModId) || isSdkDepId(rootModId)) {
    throw new Error(`invalid root mod_id '${rootModId}'`);
  }
  if (!SAFE_TAG_VER_RE.test(rootVersion)) {
    throw new Error(`invalid root version '${rootVersion}'`);
  }
  if (target !== "linux-x86_64") {
    throw new Error(`resolveFuzzDeps only supports linux-x86_64 (got '${target}')`);
  }
  const rootMod = modsById.get(rootModId);
  if (!rootMod || rootMod.id !== rootModId) {
    throw new Error(`root mod '${rootModId}' not found in registry`);
  }
  if (rootMod.official !== true) {
    throw new Error(`refusing to resolve fuzz deps for non-official mod '${rootModId}'`);
  }
  const rootVer = Array.isArray(rootMod.versions)
    ? rootMod.versions.find((x: any) => x?.version === rootVersion)
    : undefined;
  if (!rootVer) throw new Error(`${rootModId}@${rootVersion} not found in mod metadata`);
  if (rootVer.yanked) throw new Error(`${rootModId}@${rootVersion} is yanked`);

  const rootMc = typeof rootVer.mc === "string" && rootVer.mc.trim() ? rootVer.mc.trim() : rt.mc;
  const rootDeps = extractExternalRequiredDeps(rootVer, `${rootModId}@${rootVersion}`);
  if (rootDeps.length === 0) return { ok: true, deps: [] };

  const selected = new Map<string, { version: string; layer: SelectedClotLayer | null; deps: ModDepSpec[] }>();
  selected.set(rootModId, { version: rootVersion, layer: null, deps: rootDeps });
  const adj = new Map<string, Set<string>>([[rootModId, new Set()]]);
  const queue: Array<{ id: string; depth: number }> = [{ id: rootModId, depth: 0 }];
  let totalBytes = 0;

  for (let qi = 0; qi < queue.length; qi++) {
    const cur = queue[qi];
    const curNode = selected.get(cur.id)!;
    const sortedDeps = [...curNode.deps].sort((a, b) => cmpAscii(a.id, b.id));
    for (const dep of sortedDeps) {
      if (dep.id === cur.id) {
        return { ok: false, kind: "cycle", reason: `dependency cycle detected (${cur.id} -> ${dep.id})` };
      }
      const nextDepth = cur.depth + 1;
      if (nextDepth > MAX_FUZZ_DEP_DEPTH) {
        return {
          ok: false,
          kind: "depth_exceeded",
          reason: `dependency depth exceeds max ${MAX_FUZZ_DEP_DEPTH} at ${cur.id} -> ${dep.id}`,
        };
      }
      const existing = selected.get(dep.id);
      if (existing) {
        const cycle = findCyclePath(adj, dep.id, cur.id);
        if (cycle) {
          return { ok: false, kind: "cycle", reason: `dependency cycle detected (${cycle})` };
        }
        if (!matchesSemverReq(existing.version, dep.req)) {
          return {
            ok: false,
            kind: "version_conflict",
            reason: `dependency conflict for ${dep.id}: ${cur.id}@${curNode.version} requires ${dep.req}, already selected ${existing.version}`,
          };
        }
        adj.get(cur.id)!.add(dep.id);
        continue;
      }

      if (selected.size - 1 >= MAX_FUZZ_DEP_COUNT) {
        return {
          ok: false,
          kind: "count_exceeded",
          reason: `transitive dependency count exceeds max ${MAX_FUZZ_DEP_COUNT}`,
        };
      }
      const depMod = modsById.get(dep.id);
      if (!depMod || depMod.id !== dep.id) {
        return {
          ok: false,
          kind: "missing_mod",
          reason: `required dependency '${dep.id}' (from ${cur.id}@${curNode.version}) is not in mods/`,
        };
      }
      if (depMod.official !== true) {
        return {
          ok: false,
          kind: "non_official_dep",
          reason: `required dependency '${dep.id}' is not official: true (refusing to load into marrow fuzz)`,
        };
      }

      const rawVers: any[] = Array.isArray(depMod.versions) ? depMod.versions : [];
      const cands: Array<{ v: any; idx: number }> = [];
      for (let i = 0; i < rawVers.length; i++) {
        const cv = rawVers[i];
        if (!cv || typeof cv !== "object" || cv.yanked) continue;
        if (typeof cv.version !== "string" || !SAFE_TAG_VER_RE.test(cv.version)) continue;
        if (!parseSemver(cv.version)) continue;
        const cvMc = typeof cv.mc === "string" && cv.mc.trim() ? cv.mc.trim() : rt.mc;
        if (cvMc !== rootMc) continue;
        if (!matchesSemverReq(cv.version, dep.req)) continue;
        cands.push({ v: cv, idx: i });
      }
      if (cands.length === 0) {
        return {
          ok: false,
          kind: "no_matching_version",
          reason: `required dependency ${dep.id} (${dep.req}) has no non-yanked version for Minecraft ${rootMc}`,
        };
      }
      cands.sort((a, b) => {
        const c = compareSemver(b.v.version, a.v.version) ?? 0;
        return c !== 0 ? c : b.idx - a.idx;
      });

      let chosenVer: any = null;
      let chosenLayer: SelectedClotLayer | null = null;
      for (const cand of cands) {
        const layer = selectCompatibleClotLayer(cand.v, target, rt);
        if (layer) {
          chosenVer = cand.v;
          chosenLayer = layer;
          break;
        }
      }
      if (!chosenVer || !chosenLayer) {
        return {
          ok: false,
          kind: "missing_clot",
          reason: `required dependency ${dep.id} (${dep.req}, newest matching ${cands[0].v.version}) has no compatible clot-${target} layer for Marrow v${rt.marrow_version} (${rt.sdk_schema_hash}) yet`,
        };
      }
      if (totalBytes + chosenLayer.size > MAX_FUZZ_DEPS_TOTAL_BYTES) {
        return {
          ok: false,
          kind: "size_exceeded",
          reason: `transitive dependency .clot total size exceeds max ${MAX_FUZZ_DEPS_TOTAL_BYTES} bytes`,
        };
      }
      const subDeps = extractExternalRequiredDeps(chosenVer, `${dep.id}@${chosenVer.version}`);
      totalBytes += chosenLayer.size;
      selected.set(dep.id, { version: chosenVer.version, layer: chosenLayer, deps: subDeps });
      adj.set(dep.id, new Set());
      adj.get(cur.id)!.add(dep.id);
      queue.push({ id: dep.id, depth: nextDepth });
    }
  }

  // Deterministic Kahn topological sort: dependencies before dependents, ASCII tie-break.
  const inDegree = new Map<string, number>();
  const dependents = new Map<string, string[]>();
  for (const id of selected.keys()) {
    inDegree.set(id, adj.get(id)!.size);
    dependents.set(id, []);
  }
  for (const [u, deps] of adj.entries()) {
    for (const d of deps) dependents.get(d)!.push(u);
  }
  const ready = [...selected.keys()].filter((id) => inDegree.get(id) === 0).sort(cmpAscii);
  const order: string[] = [];
  while (ready.length > 0) {
    const id = ready.shift()!;
    order.push(id);
    for (const parent of dependents.get(id)!) {
      const nextDeg = inDegree.get(parent)! - 1;
      inDegree.set(parent, nextDeg);
      if (nextDeg === 0) {
        ready.push(parent);
        ready.sort(cmpAscii);
      }
    }
  }
  if (order.length !== selected.size) {
    return { ok: false, kind: "cycle", reason: "dependency cycle detected" };
  }

  // Also enforce MAX_FUZZ_DEP_DEPTH on the longest DAG path from rootModId (catches shortcut edges).
  const longest = new Map<string, number>([[rootModId, 0]]);
  for (let i = order.length - 1; i >= 0; i--) {
    const u = order[i];
    const du = longest.get(u);
    if (du === undefined) continue;
    for (const d of adj.get(u)!) {
      const cand = du + 1;
      if (cand > MAX_FUZZ_DEP_DEPTH) {
        return {
          ok: false,
          kind: "depth_exceeded",
          reason: `longest dependency path exceeds max ${MAX_FUZZ_DEP_DEPTH} at ${u} -> ${d}`,
        };
      }
      if (cand > (longest.get(d) ?? -1)) longest.set(d, cand);
    }
  }

  const deps: ResolvedFuzzDep[] = [];
  for (const id of order) {
    if (id === rootModId) continue;
    const node = selected.get(id)!;
    deps.push({ mod_id: id, version: node.version, layer: node.layer! });
  }
  return { ok: true, deps };
}

function isTrustedClotRedirectUrl(raw: string): boolean {
  if (isTrustedClotUrl(raw)) return true;
  try {
    const u = new URL(raw);
    return (
      u.protocol === "https:" &&
      !u.port &&
      !u.username &&
      !u.password &&
      TRUSTED_CLOT_REDIRECT_HOSTS.has(u.hostname.toLowerCase())
    );
  } catch {
    return false;
  }
}

async function readResponseExactBounded(res: Response, expectedSize: number): Promise<Uint8Array> {
  if (!res.body) {
    const buf = new Uint8Array(await res.arrayBuffer());
    if (buf.length !== expectedSize) {
      throw new Error(`size mismatch (expected ${expectedSize}, got ${buf.length})`);
    }
    return buf;
  }
  const reader = res.body.getReader();
  const out = new Uint8Array(expectedSize);
  let offset = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      if (offset + value.byteLength > expectedSize) {
        try {
          await reader.cancel();
        } catch {
          // Ignore stream cancellation error on oversized response.
        }
        throw new Error(`size mismatch (exceeded expected ${expectedSize} bytes)`);
      }
      out.set(value, offset);
      offset += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }
  if (offset !== expectedSize) {
    throw new Error(`size mismatch (expected ${expectedSize}, got ${offset})`);
  }
  return out;
}

/**
 * Downloads a `.clot` from trusted registry release URLs with manual redirect
 * host allowlisting, streaming byte-size enforcement, and BLAKE3-256 verification.
 */
export async function fetchTrustedClotBytes(
  urls: readonly string[],
  expectedSize: number,
  expectedBlake3: string,
  label: string,
  fetchFn: typeof fetch = fetch
): Promise<Uint8Array> {
  if (!Number.isSafeInteger(expectedSize) || expectedSize <= 0 || expectedSize > MAX_CLOT_BYTES) {
    throw new Error(`${label}: invalid expected .clot size ${String(expectedSize)}`);
  }
  if (typeof expectedBlake3 !== "string" || !HEX64_RE.test(expectedBlake3)) {
    throw new Error(`${label}: invalid expected .clot blake3`);
  }
  let lastErr = "no mirror URL";
  for (const startUrl of urls) {
    if (!isTrustedClotUrl(startUrl)) {
      lastErr = `refusing untrusted clot URL`;
      continue;
    }
    try {
      let current = startUrl;
      let res: Response | null = null;
      for (let hop = 0; hop <= MAX_CLOT_REDIRECT_HOPS; hop++) {
        const r = await fetchFn(current, {
          redirect: "manual",
          headers: { "Accept-Encoding": "identity" },
          signal: AbortSignal.timeout(120_000),
        });
        if (r.status >= 300 && r.status < 400) {
          const loc = r.headers.get("location");
          try {
            await r.body?.cancel();
          } catch {
            // Ignore cancellation errors on redirect responses.
          }
          if (!loc) throw new Error("redirect missing Location header");
          const next = new URL(loc, current).toString();
          if (!isTrustedClotRedirectUrl(next)) {
            throw new Error("refusing clot redirect to untrusted URL");
          }
          current = next;
          continue;
        }
        res = r;
        break;
      }
      if (!res) throw new Error("too many redirects");
      if (!res.ok) {
        try {
          await res.body?.cancel();
        } catch {
          // Ignore cancellation errors on failed responses.
        }
        throw new Error(`HTTP ${res.status}`);
      }
      const ceHeader = (res.headers.get("content-encoding") ?? "").trim().toLowerCase();
      const clHeader = res.headers.get("content-length");
      if ((!ceHeader || ceHeader === "identity") && clHeader !== null && clHeader.trim() !== "") {
        const cl = Number(clHeader);
        if (!Number.isSafeInteger(cl) || cl !== expectedSize) {
          try {
            await res.body?.cancel();
          } catch {
            // Ignore cancellation errors on mismatched responses.
          }
          throw new Error(`content-length mismatch (expected ${expectedSize}, got ${sanitizeLine(clHeader, 32)})`);
        }
      }
      const buf = await readResponseExactBounded(res, expectedSize);
      const got = blake3Hex(buf);
      if (got !== expectedBlake3) {
        throw new Error(`blake3 mismatch (expected ${expectedBlake3}, got ${got})`);
      }
      return buf;
    } catch (e: any) {
      lastErr = sanitizeLine(e?.message ?? String(e), 300);
    }
  }
  throw new Error(`failed to fetch verified .clot for ${label}: ${lastErr}`);
}

/**
 * Fetches and statically verifies resolved `official: true` dependency `.clot`
 * files into `outDir` (confined to `outDir`, exact size + BLAKE3-256 + `scanClotBinary`).
 * Returns written absolute paths in the same dependency-first order as `deps`.
 */
export async function fetchFuzzDeps(
  deps: readonly ResolvedFuzzDep[],
  outDir: string,
  fetchFn: typeof fetch = fetch,
  expectedBmodAbi?: number
): Promise<string[]> {
  if (deps.length === 0) return [];
  if (deps.length > MAX_FUZZ_DEP_COUNT) {
    throw new Error(`dependency .clot count exceeds max ${MAX_FUZZ_DEP_COUNT}`);
  }
  const root = resolve(outDir);
  mkdirSync(root, { recursive: true });
  const seen = new Set<string>();
  const paths: string[] = [];
  let totalBytes = 0;

  for (const dep of deps) {
    if (!isValidDepId(dep.mod_id) || isSdkDepId(dep.mod_id) || !SAFE_TAG_VER_RE.test(dep.version)) {
      throw new Error("invalid dependency mod_id or version");
    }
    if (dep.layer.kind !== "clot-linux-x86_64") {
      throw new Error(`unexpected dependency layer kind '${dep.layer.kind}'`);
    }
    if (!Number.isSafeInteger(dep.layer.size) || dep.layer.size <= 0 || dep.layer.size > MAX_CLOT_BYTES) {
      throw new Error(`invalid dependency .clot size for ${dep.mod_id}@${dep.version}`);
    }
    totalBytes += dep.layer.size;
    if (totalBytes > MAX_FUZZ_DEPS_TOTAL_BYTES) {
      throw new Error(`transitive dependency .clot total size exceeds max ${MAX_FUZZ_DEPS_TOTAL_BYTES} bytes`);
    }
    const fileName = `${dep.mod_id}-${dep.version}-linux-x86_64.clot`;
    const dst = resolve(root, fileName);
    if (!dst.startsWith(root + sep)) {
      throw new Error(`dependency .clot path escapes output directory: ${fileName}`);
    }
    if (seen.has(dst)) {
      throw new Error(`duplicate dependency .clot destination: ${fileName}`);
    }
    seen.add(dst);

    const label = `${dep.mod_id}@${dep.version}`;
    const bytes = await fetchTrustedClotBytes(dep.layer.urls, dep.layer.size, dep.layer.blake3, label, fetchFn);
    const errs = scanClotBinary(bytes, {
      expectedModId: dep.mod_id,
      expectedVersion: dep.version,
      expectedSdkSchemaHash: dep.layer.sdk_schema_hash,
      expectedBmodAbi: dep.layer.bmod_abi ?? expectedBmodAbi,
    });
    if (errs.length > 0) {
      throw new Error(`dependency .clot ${label} failed verification: ${errs.join("; ")}`);
    }
    writeFileSync(dst, bytes);
    paths.push(dst);
    console.error(
      `fetched fuzz dep ${label} (${bytes.length} B, sdk=${dep.layer.sdk_schema_hash}, blake3=${dep.layer.blake3})`
    );
  }
  return paths;
}

export function buildPlan(
  mods: any[],
  rt: RuntimeTarget,
  filterModId: string,
  filterVersion: string,
  filterTarget = "",
  maxJobs = MAX_MATRIX_JOBS,
  packPinned: ReadonlySet<string> = new Set()
) {
  if (filterModId && !ID_RE.test(filterModId)) {
    throw new Error(`invalid mod_id '${filterModId}'`);
  }
  if (filterVersion && !SAFE_TAG_VER_RE.test(filterVersion)) {
    throw new Error(`invalid version '${filterVersion}'`);
  }
  if (filterTarget && !VALID_TARGETS.has(filterTarget)) {
    throw new Error(`invalid target '${filterTarget}' (expected linux-x86_64, windows-x86_64, or macos-arm64)`);
  }
  if (!Number.isSafeInteger(maxJobs) || maxJobs < 1 || maxJobs > MAX_MATRIX_JOBS) {
    throw new Error(`invalid max_jobs '${maxJobs}' (expected integer 1..${MAX_MATRIX_JOBS})`);
  }
  const activeTargets = filterTarget ? TARGETS.filter((t) => t.target === filterTarget) : TARGETS;
  const wantHashLower = rt.sdk_schema_hash.toLowerCase();
  const canExternalDeps = supportsExternalDeps(rt.marrow_version);
  const modsById = buildModsById(mods);
  const candidates: Array<{ tier: number; job: any }> = [];
  const skippedDeps: SkippedDepEntry[] = [];
  for (const mod of mods) {
    if (!mod || typeof mod.id !== "string" || !ID_RE.test(mod.id)) continue;
    if (filterModId && mod.id !== filterModId) continue;
    const latestVersion = findLatestBuildableVersion(mod);
    const isOfficial = mod.official === true;
    for (const v of mod.versions ?? []) {
      if (v?.yanked) continue;
      if (typeof v?.version !== "string" || !SAFE_TAG_VER_RE.test(v.version)) continue;
      if (filterVersion && v.version !== filterVersion) continue;
      const layers: any[] = Array.isArray(v.layers) ? v.layers : [];
      if (!layers.some((l) => l?.kind === "code")) continue;
      const extDeps = extractExternalRequiredDeps(v, `${mod.id}@${v.version}`);
      if (extDeps.some((d) => d.id === mod.id)) {
        throw new Error(`${mod.id}@${v.version}: mod cannot depend on itself`);
      }
      const vHash = typeof v.sdk_schema_hash === "string" ? v.sdk_schema_hash.toLowerCase() : "";
      const present = new Set<string>();
      for (const l of layers) {
        if (!CLOT_LAYER_KINDS.has(l?.kind)) continue;
        const eff = typeof l.sdk_schema_hash === "string" ? l.sdk_schema_hash.toLowerCase() : vHash;
        if (eff === wantHashLower) present.add(l.kind);
      }
      const missingTargets = activeTargets.filter((t) => !present.has(t.kind));
      if (missingTargets.length === 0) continue;
      // Marrow < v0.3.10 lacks `marrow fuse --allow-external-deps`, so older
      // backfills keep skipping standalone builds for mods with external deps.
      if (extDeps.length > 0 && !canExternalDeps) {
        const depSummary = extDeps.map((d) => `${d.id} ${d.req}`).join(", ");
        skippedDeps.push({
          mod_id: mod.id,
          version: v.version,
          deps: extDeps,
          reason: sanitizeLine(
            `declares required external deps (${depSummary}); standalone single-mod .clot builds require Marrow >= v${MIN_EXTERNAL_DEPS_MARROW_VERSION} (got v${rt.marrow_version})`,
            500
          ),
        });
        continue;
      }
      for (const t of missingTargets) {
        if (extDeps.length > 0 && t.target === "linux-x86_64") {
          const fuzzPolicy = resolveFuzzPolicy(mod, mod.id, v.version, t.target, rt.marrow_version);
          if (fuzzPolicy.run) {
            const depRes = resolveFuzzDeps(modsById, mod.id, v.version, rt, t.target);
            if (!depRes.ok) {
              if (
                depRes.kind === "cycle" ||
                depRes.kind === "depth_exceeded" ||
                depRes.kind === "count_exceeded" ||
                depRes.kind === "size_exceeded" ||
                depRes.kind === "missing_mod"
              ) {
                throw new Error(`${mod.id}@${v.version}: ${depRes.reason}`);
              }
              skippedDeps.push({
                mod_id: mod.id,
                version: v.version,
                target: t.target,
                deps: extDeps,
                reason: sanitizeLine(`[${t.target}] ${depRes.reason}`, 500),
              });
              continue;
            }
          }
        }
        const hasCompat = selectCompatibleClotLayer(v, t.target, rt) !== null;
        const isPackPinned = packPinned.has(`${mod.id}@${v.version}`);
        const tier = planPriorityTier(isPackPinned, v.version === latestVersion, hasCompat, isOfficial);
        candidates.push({
          tier,
          job: {
            mod_id: mod.id,
            version: v.version,
            mc: typeof v.mc === "string" && v.mc.trim() ? v.mc.trim() : rt.mc,
            target: t.target,
            os: t.os,
            ext: t.ext,
            cli_name: t.cli_name,
            marrow_version: rt.marrow_version,
            sdk_schema_hash: rt.sdk_schema_hash,
            blood_version: rt.blood_version,
            allow_external_deps: extDeps.length > 0,
          },
        });
      }
    }
  }
  const selectForTarget = (targetName: string) => {
    const sorted = candidates
      .filter((c) => c.job.target === targetName)
      .sort((a, b) => {
        if (a.tier !== b.tier) return a.tier - b.tier;
        if (a.job.mod_id !== b.job.mod_id) return a.job.mod_id < b.job.mod_id ? -1 : 1;
        return compareVersionDesc(a.job.version, b.job.version);
      });
    const totalMissing = sorted.length;
    const packBlocking = sorted.filter((c) => c.tier === 0).length;
    const selected = sorted.slice(0, maxJobs).map((c) => c.job);
    return {
      selected,
      count: {
        selected: selected.length,
        total_missing: totalMissing,
        remaining: totalMissing - selected.length,
        pack_blocking: packBlocking,
      },
    };
  };
  const lin = selectForTarget("linux-x86_64");
  const win = selectForTarget("windows-x86_64");
  const mac = selectForTarget("macos-arm64");
  const linuxInclude = lin.selected;
  const windowsInclude = win.selected;
  const macosInclude = mac.selected;
  const include = [...linuxInclude, ...windowsInclude, ...macosInclude];
  const counts = {
    "linux-x86_64": lin.count,
    "windows-x86_64": win.count,
    "macos-arm64": mac.count,
  };
  const truncated = lin.count.remaining > 0 || win.count.remaining > 0 || mac.count.remaining > 0;
  return {
    has_work: include.length > 0,
    has_work_linux: linuxInclude.length > 0,
    has_work_windows: windowsInclude.length > 0,
    has_work_macos: macosInclude.length > 0,
    marrow_version: rt.marrow_version,
    sdk_schema_hash: rt.sdk_schema_hash,
    blood_version: rt.blood_version,
    max_jobs: maxJobs,
    truncated,
    counts,
    skipped_deps: skippedDeps,
    matrix: { include },
    matrix_linux: { include: linuxInclude },
    matrix_windows: { include: windowsInclude },
    matrix_macos: { include: macosInclude },
  };
}

export function extractZipSafe(
  buf: Uint8Array,
  outDir: string,
  requireManifest: boolean,
  maxEntries: number = requireManifest ? MAX_CODE_ZIP_ENTRIES : MAX_ZIP_ENTRIES,
  allowedPrefixes?: readonly string[]
): number {
  // Reuse validate.ts's exact EOCD, central-directory, LFH, and CRC-32 parser so
  // extraction can never diverge from the validated archive view.
  const { errs, cdOff, entries } = inspectZipCentralDirectory(buf, requireManifest, maxEntries, allowedPrefixes);
  if (errs.length > 0) {
    throw new Error(`ZIP safety scan failed: ${errs.join("; ")}`);
  }
  const root = resolve(outDir);
  mkdirSync(root, { recursive: true });
  let totalWritten = 0;
  let filesWritten = 0;

  for (const entry of entries) {
    const name = entry.name;
    if (allowedPrefixes && allowedPrefixes.length > 0 && !allowedPrefixes.some((p) => name.startsWith(p))) {
      throw new Error(`disallowed ZIP entry path: ${name}`);
    }
    const cleanRel = entry.isDir ? name.slice(0, -1) : name;
    if (!cleanRel) continue;
    const dest = resolve(root, cleanRel);
    if (!dest.startsWith(root + sep)) {
      throw new Error(`ZIP path escapes target directory: ${name}`);
    }
    if (entry.isDir) {
      mkdirSync(dest, { recursive: true });
      continue;
    }
    totalWritten += entry.uncompSize;
    if (totalWritten > MAX_TOTAL_UNCOMP) {
      throw new Error("ZIP total uncompressed bytes exceed cap");
    }
    const read = readZipEntryBytesSafe(buf, cdOff, entry, MAX_TOTAL_UNCOMP);
    if (!read.ok) {
      throw new Error(read.error);
    }
    mkdirSync(dirname(dest), { recursive: true });
    writeFileSync(dest, read.data);
    filesWritten++;
  }
  return filesWritten;
}

async function fetchVerifiedLayerBytes(
  layer: any,
  label: string,
  maxBytes: number,
  fetchImpl: typeof fetch = fetch
): Promise<Uint8Array> {
  if (!Number.isSafeInteger(layer?.size) || layer.size <= 0 || layer.size > maxBytes) {
    throw new Error(`invalid ${String(layer?.kind)} layer size: ${String(layer?.size)}`);
  }
  if (typeof layer?.blake3 !== "string" || !/^[0-9a-f]{64}$/.test(layer.blake3)) {
    throw new Error(`invalid ${String(layer?.kind)} layer blake3 for ${label}`);
  }
  let lastErr = "no mirror URL";
  for (const url of layer.urls ?? []) {
    if (!isAllowedDownloadUrl(url)) {
      lastErr = `disallowed URL ${url}`;
      continue;
    }
    const fetchErrs: string[] = [];
    const res = await fetchAllowedSource(url, label, fetchErrs, fetchImpl, 120_000);
    if (!res) {
      lastErr = fetchErrs.join("; ") || `failed to fetch ${url}`;
      continue;
    }
    if (!res.ok) {
      try {
        await res.body?.cancel();
      } catch {
        // Ignore cancellation errors on error responses.
      }
      lastErr = `HTTP ${res.status} from ${url}`;
      continue;
    }
    if (new URL(res.url || url).protocol !== "https:") {
      try {
        await res.body?.cancel();
      } catch {
        // Ignore cancellation errors.
      }
      lastErr = `redirect downgraded from HTTPS for ${url}`;
      continue;
    }
    const readRes = await readResponseBytesBounded(res, maxBytes);
    if (!readRes.ok) {
      lastErr = `downloaded layer exceeds size cap (${readRes.observedBytes} > ${maxBytes})`;
      continue;
    }
    const buf = readRes.bytes;
    if (buf.length !== layer.size) {
      lastErr = `size mismatch for ${url} (expected ${layer.size}, got ${buf.length})`;
      continue;
    }
    const got = blake3Hex(buf);
    if (got !== layer.blake3) {
      lastErr = `blake3 mismatch for ${url} (expected ${layer.blake3}, got ${got})`;
      continue;
    }
    return buf;
  }
  throw new Error(`failed to fetch ${String(layer?.kind)} layer: ${lastErr}`);
}

export interface ResolvedLibraryDep {
  mod_id: string;
  version: string;
  mc: string;
  side: string;
  layer: { kind: "code"; blake3: string; size: number; urls: string[] };
}

export interface StagedLibraryDep {
  mod_id: string;
  version: string;
  rel: string;
  pkg_name: string;
  blake3: string;
  size: number;
}

function stripBloodComments(src: string): string {
  return src.replace(/^\uFEFF/, "").replace(/\/\/[^\r\n]*/g, "");
}

/** Returns true when a marrow.blood manifest is a pure Library with no runtime hooks. */
export function isPureLibraryManifest(marrowBlood: string): { isLibrary: boolean; error?: string } {
  const clean = stripBloodComments(marrowBlood).trimStart();
  const head = clean.match(/^([A-Za-z_][A-Za-z0-9_]*)\s*\{/);
  if (!head) return { isLibrary: false, error: "missing manifest root keyword" };
  if (head[1] !== "Library") return { isLibrary: false };
  const hooksMatch = clean.match(/\bhooks\s*:\s*\[([^\]]*)\]/);
  if (hooksMatch && hooksMatch[1].trim().length > 0) {
    return { isLibrary: true, error: "Library manifest must not declare runtime hooks" };
  }
  return { isLibrary: true };
}

function parsePackageBloodName(pkgBlood: string): string {
  const clean = stripBloodComments(pkgBlood);
  const m = clean.match(/\bname\s*:\s*"([^"]+)"/);
  return m ? m[1].trim() : "";
}

function parseWorkspaceMembers(wsText: string): string[] {
  const clean = stripBloodComments(wsText);
  const m = clean.match(/\bmembers\s*:\s*\[([\s\S]*?)\]/);
  if (!m) throw new Error("workspace.blood is missing a members: [...] list");
  return [...m[1].matchAll(/"([^"]+)"/g)].map((x) => x[1].replace(/\\/g, "/"));
}

const LIB_MEMBER_REL_RE = /^packages\/[a-z][a-z0-9-]{1,62}$/;

/**
 * Appends validated `packages/<id>` entries to a Marrow SDK `workspace.blood`
 * `members: [...]` list, preserving line endings and inserting a trailing comma
 * after the previous last member if absent.
 */
export function appendSdkWorkspaceMembers(wsText: string, rels: readonly string[]): string {
  if (rels.length === 0) return wsText;
  const existing = new Set(parseWorkspaceMembers(wsText).map((r) => r.toLowerCase()));
  const seen = new Set<string>();
  for (const rel of rels) {
    if (!LIB_MEMBER_REL_RE.test(rel)) {
      throw new Error(`invalid SDK library member path '${rel}'`);
    }
    const lo = rel.toLowerCase();
    if (existing.has(lo) || seen.has(lo)) {
      throw new Error(`SDK workspace.blood already contains member '${rel}'`);
    }
    seen.add(lo);
  }
  const eol = wsText.includes("\r\n") ? "\r\n" : "\n";
  const mIdx = wsText.search(/\bmembers\s*:\s*\[/);
  if (mIdx < 0) throw new Error("workspace.blood is missing a members: [...] list");
  const openIdx = wsText.indexOf("[", mIdx);
  let closeIdx = -1;
  let inStr = false;
  for (let i = openIdx + 1; i < wsText.length; i++) {
    const ch = wsText[i];
    if (inStr) {
      if (ch === "\\") i++;
      else if (ch === '"') inStr = false;
      continue;
    }
    if (ch === "/" && wsText[i + 1] === "/") {
      while (i < wsText.length && wsText[i] !== "\n") i++;
      continue;
    }
    if (ch === '"') {
      inStr = true;
    } else if (ch === "]") {
      closeIdx = i;
      break;
    }
  }
  if (closeIdx < 0) throw new Error("unterminated members: [...] list in workspace.blood");
  let before = wsText.slice(0, closeIdx);
  const after = wsText.slice(closeIdx);
  // Ensure the preceding member has a trailing comma if the list is non-empty.
  const trimmedEnd = before.replace(/[\s]+$/, "");
  if (trimmedEnd.endsWith('"')) {
    before = trimmedEnd + "," + before.slice(trimmedEnd.length);
  }
  const lineStart = before.lastIndexOf("\n") + 1;
  const closeIndent = /^[ \t]*$/.test(before.slice(lineStart)) ? before.slice(lineStart) : "    ";
  const prefix = /^[ \t]*$/.test(before.slice(lineStart)) ? before.slice(0, lineStart) : before + eol;
  const added = rels.map((r) => `        "${r}",${eol}`).join("");
  return prefix + added + closeIndent + after;
}

/**
 * Resolves transitive candidate pure-library compile dependencies declared in
 * `mods/<id>.json` (`category === "library"`, `caps: []`, `!needs_pc_access`).
 * Runtime-only mod dependencies (non-library or non-empty `caps`, such as
 * `accessories`) are skipped. Official root mods fail closed on non-official
 * library dependencies so `content_exporter` never imports third-party code.
 */
export function resolveLibraryDeps(
  modsById: ReadonlyMap<string, any>,
  rootModId: string,
  rootVersion: string
): ResolvedLibraryDep[] {
  if (!isValidDepId(rootModId) || isSdkDepId(rootModId)) {
    throw new Error(`invalid root mod_id '${rootModId}'`);
  }
  if (!SAFE_TAG_VER_RE.test(rootVersion)) {
    throw new Error(`invalid root version '${rootVersion}'`);
  }
  const rootMod = modsById.get(rootModId);
  if (!rootMod || rootMod.id !== rootModId) {
    throw new Error(`root mod '${rootModId}' not found in registry`);
  }
  const rootVer = Array.isArray(rootMod.versions)
    ? rootMod.versions.find((x: any) => x?.version === rootVersion)
    : undefined;
  if (!rootVer) throw new Error(`${rootModId}@${rootVersion} not found in mod metadata`);
  if (rootVer.yanked) throw new Error(`${rootModId}@${rootVersion} is yanked`);
  const rootMc = typeof rootVer.mc === "string" ? rootVer.mc.trim() : "";
  if (!rootMc) throw new Error(`${rootModId}@${rootVersion} is missing mc version`);
  const rootOfficial = rootMod.official === true;

  const rootDeps = extractExternalRequiredDeps(rootVer, `${rootModId}@${rootVersion}`);
  if (rootDeps.length === 0) return [];

  const selected = new Map<string, { dep: ResolvedLibraryDep | null; deps: ModDepSpec[] }>();
  selected.set(rootModId, { dep: null, deps: rootDeps });
  const adj = new Map<string, Set<string>>([[rootModId, new Set()]]);
  const queue: Array<{ id: string; depth: number }> = [{ id: rootModId, depth: 0 }];
  const out: ResolvedLibraryDep[] = [];
  let totalBytes = 0;

  for (let qi = 0; qi < queue.length; qi++) {
    const cur = queue[qi];
    const curNode = selected.get(cur.id)!;
    const sortedDeps = [...curNode.deps].sort((a, b) => cmpAscii(a.id, b.id));
    for (const dep of sortedDeps) {
      if (dep.id === cur.id) {
        throw new Error(`dependency cycle detected (${cur.id} -> ${dep.id})`);
      }
      const nextDepth = cur.depth + 1;
      if (nextDepth > MAX_FUZZ_DEP_DEPTH) {
        throw new Error(`library dependency depth exceeds max ${MAX_FUZZ_DEP_DEPTH} at ${cur.id} -> ${dep.id}`);
      }
      const existing = selected.get(dep.id);
      if (existing) {
        const cycle = findCyclePath(adj, dep.id, cur.id);
        if (cycle) throw new Error(`dependency cycle detected (${cycle})`);
        if (existing.dep && !matchesSemverReq(existing.dep.version, dep.req)) {
          throw new Error(
            `library dependency conflict for ${dep.id}: ${cur.id} requires ${dep.req}, already selected ${existing.dep.version}`
          );
        }
        adj.get(cur.id)!.add(dep.id);
        continue;
      }
      const depMod = modsById.get(dep.id);
      if (!depMod || depMod.id !== dep.id) {
        throw new Error(`required dependency '${dep.id}' (from ${cur.id}) is not in mods/`);
      }
      // Only pure library entries are candidates for compile-time SDK staging.
      if (depMod.category !== "library" || depMod.needs_pc_access === true) {
        continue;
      }
      const rawVers: any[] = Array.isArray(depMod.versions) ? depMod.versions : [];
      const cands: Array<{ v: any; idx: number }> = [];
      for (let i = 0; i < rawVers.length; i++) {
        const cv = rawVers[i];
        if (!cv || typeof cv !== "object" || cv.yanked) continue;
        if (typeof cv.version !== "string" || !SAFE_TAG_VER_RE.test(cv.version)) continue;
        if (!parseSemver(cv.version)) continue;
        const cvMc = typeof cv.mc === "string" ? cv.mc.trim() : "";
        if (cvMc !== rootMc) continue;
        if (!matchesSemverReq(cv.version, dep.req)) continue;
        cands.push({ v: cv, idx: i });
      }
      if (cands.length === 0) {
        throw new Error(`required library dependency ${dep.id} (${dep.req}) has no non-yanked version for Minecraft ${rootMc}`);
      }
      cands.sort((a, b) => {
        const c = compareSemver(b.v.version, a.v.version) ?? 0;
        return c !== 0 ? c : b.idx - a.idx;
      });
      const chosen = cands[0].v;
      const caps = Array.isArray(chosen.caps) ? chosen.caps : [];
      // Runtime library mods with capabilities (e.g. accessories) are never staged as compile-time SDK libs.
      if (caps.length > 0 || chosen.needs_pc_access === true) {
        continue;
      }
      if (rootOfficial && depMod.official !== true) {
        throw new Error(`refusing to stage non-official library dependency '${dep.id}' for official mod '${rootModId}'`);
      }
      if (out.length >= MAX_FUZZ_DEP_COUNT) {
        throw new Error(`transitive library dependency count exceeds max ${MAX_FUZZ_DEP_COUNT}`);
      }
      const codeLayer = (chosen.layers ?? []).find((l: any) => l?.kind === "code");
      if (!codeLayer) {
        throw new Error(`library dependency ${dep.id}@${chosen.version} is missing a code layer`);
      }
      if (!Number.isSafeInteger(codeLayer.size) || codeLayer.size <= 0 || codeLayer.size > MAX_CODE_BYTES) {
        throw new Error(`library dependency ${dep.id}@${chosen.version} has invalid code layer size`);
      }
      if (totalBytes + codeLayer.size > MAX_LIB_DEPS_TOTAL_BYTES) {
        throw new Error(`transitive library dependency code size exceeds max ${MAX_LIB_DEPS_TOTAL_BYTES} bytes`);
      }
      const urls = Array.isArray(codeLayer.urls) ? codeLayer.urls.filter((u: unknown): u is string => typeof u === "string") : [];
      if (urls.length === 0 || !urls.some((u) => isAllowedDownloadUrl(u))) {
        throw new Error(`library dependency ${dep.id}@${chosen.version} has no allowed download URL`);
      }
      totalBytes += codeLayer.size;
      const resolved: ResolvedLibraryDep = {
        mod_id: dep.id,
        version: chosen.version,
        mc: rootMc,
        side: typeof depMod.side === "string" ? depMod.side : "both",
        layer: { kind: "code", blake3: String(codeLayer.blake3), size: codeLayer.size, urls },
      };
      const subDeps = extractExternalRequiredDeps(chosen, `${dep.id}@${chosen.version}`);
      selected.set(dep.id, { dep: resolved, deps: subDeps });
      adj.set(dep.id, new Set());
      adj.get(cur.id)!.add(dep.id);
      queue.push({ id: dep.id, depth: nextDepth });
      out.push(resolved);
    }
  }
  return out;
}

/**
 * Downloads, verifies (allowlisted URL, HTTPS, exact size, BLAKE3-256,
 * `verifyCodeArchive`, pure `Library` manifest with `caps: []` and no hooks,
 * and zero collision with existing SDK workspace packages), and extracts each
 * resolved library's `code` layer into `<sdkDir>/packages/<id>`, registering
 * it in `<sdkDir>/workspace.blood`.
 *
 * Staging into the ephemeral per-job SDK workspace lets `marrow fuse` resolve
 * compile-time `Dep { name: "<lib>" }` edges offline without bundling a second
 * runtime mod slot into the consumer's `.clot`.
 */
export async function stageLibraryDeps(
  deps: readonly ResolvedLibraryDep[],
  sdkDir: string,
  fetchImpl: typeof fetch = fetch
): Promise<StagedLibraryDep[]> {
  if (deps.length === 0) return [];
  const absSdk = resolve(sdkDir);
  const wsPath = join(absSdk, "workspace.blood");
  if (!existsSync(wsPath) || !existsSync(join(absSdk, "packages", "sdk", "package.blood"))) {
    throw new Error(`invalid Marrow SDK directory '${sdkDir}'`);
  }
  const wsText = readFileSync(wsPath, "utf8");
  const existingMembers = parseWorkspaceMembers(wsText);
  const takenPkgNames = new Set<string>();
  for (const mrel of existingMembers) {
    const p = join(absSdk, mrel, "package.blood");
    if (existsSync(p)) {
      const n = parsePackageBloodName(readFileSync(p, "utf8"));
      if (n) takenPkgNames.add(n.toLowerCase());
    }
  }

  const pkgsRoot = resolve(absSdk, "packages");
  const staged: StagedLibraryDep[] = [];
  for (const dep of deps) {
    if (!isValidDepId(dep.mod_id) || isSdkDepId(dep.mod_id)) {
      throw new Error(`refusing to stage invalid or SDK-reserved library id '${dep.mod_id}'`);
    }
    const rel = `packages/${dep.mod_id}`;
    const dstDir = resolve(pkgsRoot, dep.mod_id);
    if (!dstDir.startsWith(pkgsRoot + sep)) {
      throw new Error(`library destination escapes SDK packages directory: ${dep.mod_id}`);
    }
    if (existsSync(dstDir)) {
      throw new Error(`SDK directory already contains '${rel}'; refusing to overwrite`);
    }
    const label = `${dep.mod_id}@${dep.version}`;
    const bytes = await fetchVerifiedLayerBytes(dep.layer, label, MAX_CODE_BYTES, fetchImpl);
    const codeErrs = verifyCodeArchive(bytes, {
      id: dep.mod_id,
      version: dep.version,
      side: dep.side,
      mc: dep.mc,
      caps: [],
      needsPcAccess: false,
    });
    if (codeErrs.length > 0) {
      throw new Error(`library ${label} failed code archive verification: ${codeErrs.join("; ")}`);
    }
    const cd = inspectZipCentralDirectory(bytes, true, MAX_CODE_ZIP_ENTRIES);
    if (cd.errs.length > 0) {
      throw new Error(`library ${label} failed ZIP scan: ${cd.errs.join("; ")}`);
    }
    const mbEntry = cd.entries.find((e) => e.name === "marrow.blood");
    if (!mbEntry) throw new Error(`library ${label} is missing root marrow.blood`);
    const mbRes = readZipEntryBytesSafe(bytes, cd.cdOff, mbEntry, 256 * 1024);
    if (!mbRes.ok) throw new Error(`library ${label}: ${mbRes.error}`);
    const libCheck = isPureLibraryManifest(Buffer.from(mbRes.data).toString("utf8"));
    if (libCheck.error) {
      throw new Error(`library ${label}: ${libCheck.error}`);
    }
    if (!libCheck.isLibrary) {
      // A caps: [] runtime Mod (not a Library manifest) is not a compile-time SDK library.
      continue;
    }
    const pkgEntry = cd.entries.find((e) => e.name === "package.blood");
    if (!pkgEntry) throw new Error(`library ${label} is missing root package.blood`);
    const pkgRes = readZipEntryBytesSafe(bytes, cd.cdOff, pkgEntry, 256 * 1024);
    if (!pkgRes.ok) throw new Error(`library ${label}: ${pkgRes.error}`);
    const pkgName = parsePackageBloodName(Buffer.from(pkgRes.data).toString("utf8"));
    if (!pkgName || isSdkDepId(pkgName.toLowerCase()) || takenPkgNames.has(pkgName.toLowerCase())) {
      throw new Error(`library ${label} package name '${pkgName}' is empty or collides with an existing SDK package`);
    }
    takenPkgNames.add(pkgName.toLowerCase());
    mkdirSync(dstDir, { recursive: true });
    extractZipSafe(bytes, dstDir, true, maxZipEntriesForLayer("code"));
    staged.push({
      mod_id: dep.mod_id,
      version: dep.version,
      rel,
      pkg_name: pkgName,
      blake3: dep.layer.blake3,
      size: bytes.length,
    });
  }

  if (staged.length > 0) {
    const nextWs = appendSdkWorkspaceMembers(wsText, staged.map((s) => s.rel));
    writeFileSync(wsPath, nextWs, "utf8");
  }
  return staged;
}

async function cmdStageLibDeps(modId: string, version: string, sdkDir: string): Promise<void> {
  const modsById = buildModsById(loadRegistryMods("mods"));
  const deps = resolveLibraryDeps(modsById, modId, version);
  const staged = await stageLibraryDeps(deps, sdkDir);
  console.log(JSON.stringify({ staged }));
}

async function cmdFetchExtract(modId: string, version: string, outDir: string): Promise<void> {
  if (!ID_RE.test(modId) || !SAFE_TAG_VER_RE.test(version)) {
    throw new Error("invalid mod_id or version");
  }
  const modPath = join("mods", `${modId}.json`);
  const mod = JSON.parse(readFileSync(modPath, "utf8"));
  const v = (mod.versions ?? []).find((x: any) => x?.version === version);
  if (!v) throw new Error(`${modId}@${version} not found in ${modPath}`);
  if (v.yanked) throw new Error(`${modId}@${version} is yanked`);

  const layers = (v.layers ?? []).filter((l: any) => EXTRACT_LAYER_KINDS.has(l?.kind));
  if (!layers.some((l: any) => l.kind === "code")) {
    throw new Error(`${modId}@${version} is missing a code layer`);
  }
  // Extract code first, then optional assets/lang/audio.
  layers.sort((a: any, b: any) => (a.kind === "code" ? -1 : b.kind === "code" ? 1 : 0));

  for (const layer of layers) {
    const isCode = layer.kind === "code";
    const maxBytes = isCode ? MAX_CODE_BYTES : MAX_LAYER_BYTES;
    if (!Number.isSafeInteger(layer.size) || layer.size <= 0 || layer.size > maxBytes) {
      throw new Error(`invalid ${layer.kind} layer size: ${String(layer.size)}`);
    }
    const bytes = await fetchVerifiedLayerBytes(layer, `${modId}@${version}`, maxBytes);
    // Restrict non-code layers to their allowed asset prefixes (assets/, data/, and
    // resourcepacks/ for assets layers) so they can never overwrite marrow.blood,
    // package.blood, mods/, src/, import.bcfg, or .blood sources from the code layer.
    const allowedPrefixes = isCode ? undefined : (allowedPrefixesForLayer(layer.kind) ?? LANG_AUDIO_LAYER_PREFIXES);
    const n = extractZipSafe(bytes, outDir, isCode, maxZipEntriesForLayer(layer.kind), allowedPrefixes);
    console.log(`extracted ${layer.kind} (${n} files, ${bytes.length} B, blake3=${layer.blake3})`);
  }
}

function cmdRecord(
  clotPath: string,
  metaPath: string,
  modId: string,
  version: string,
  target: string,
  marrowVersion: string,
  sdkSchemaHash: string,
  releaseJsonPath = "",
  runtimePath = "runtime.json"
): void {
  const kind = `clot-${target}`;
  if (!ID_RE.test(modId) || !SAFE_TAG_VER_RE.test(version) || !CLOT_LAYER_KINDS.has(kind)) {
    throw new Error("invalid mod_id, version, or target");
  }
  if (!SEMVER_RE.test(marrowVersion) || !SDK_SCHEMA_HASH_RE.test(sdkSchemaHash)) {
    throw new Error("invalid marrow_version or sdk_schema_hash");
  }
  const compat = resolveCompatMetadata(marrowVersion, sdkSchemaHash, releaseJsonPath, runtimePath);
  const bytes = new Uint8Array(readFileSync(clotPath));
  if (bytes.length === 0 || bytes.length > MAX_CLOT_BYTES) {
    throw new Error(`.clot size ${bytes.length} out of range (1..${MAX_CLOT_BYTES})`);
  }
  const errs = scanClotBinary(bytes, {
    expectedModId: modId,
    expectedVersion: version,
    expectedSdkSchemaHash: sdkSchemaHash,
    expectedBmodAbi: compat.bmod_abi,
  });
  if (errs.length > 0) {
    throw new Error(`built .clot failed verification: ${errs.join("; ")}`);
  }
  const meta: Record<string, unknown> = {
    mod_id: modId,
    version,
    target,
    kind,
    file: `${modId}-${version}-${target}.clot`,
    size: bytes.length,
    blake3: blake3Hex(bytes),
    marrow_version: marrowVersion,
    sdk_schema_hash: sdkSchemaHash,
  };
  if (compat.sdk_op_counts !== undefined) meta.sdk_op_counts = compat.sdk_op_counts;
  if (compat.bmod_abi !== undefined) meta.bmod_abi = compat.bmod_abi;
  writeFileSync(metaPath, JSON.stringify(meta, null, 2) + "\n", "utf8");
  console.log(`recorded ${meta.file} (${meta.size} B, blake3=${meta.blake3})`);
}

function cmdPreparePublish(
  artifactsDir: string,
  outDir: string,
  marrowVersion: string,
  sdkSchemaHash: string,
  expectedTarget = "",
  runtimePath = "runtime.json"
): void {
  if (!SEMVER_RE.test(marrowVersion) || !SDK_SCHEMA_HASH_RE.test(sdkSchemaHash)) {
    throw new Error("invalid marrow_version or sdk_schema_hash");
  }
  if (expectedTarget && !VALID_TARGETS.has(expectedTarget)) {
    throw new Error(`invalid target '${expectedTarget}'`);
  }
  mkdirSync(outDir, { recursive: true });
  const metaFiles = existsSync(artifactsDir)
    ? readdirSync(artifactsDir).filter((f) => f.endsWith(".json")).sort()
    : [];
  if (metaFiles.length === 0) {
    const manifestPath = resolve(outDir, "manifest.json");
    writeFileSync(manifestPath, JSON.stringify({ releases: [] }, null, 2) + "\n", "utf8");
    console.log(`prepared 0 release(s) -> ${manifestPath}`);
    return;
  }

  const rtCompat = resolveCompatMetadata(marrowVersion, sdkSchemaHash, "", runtimePath);
  const shortHash = shortSdkHash(sdkSchemaHash);
  const byRelease = new Map<string, {
    tag: string;
    mod_id: string;
    version: string;
    marrow_version: string;
    sdk_schema_hash: string;
    sdk_op_counts?: number[];
    bmod_abi?: number;
    notes_file: string;
    assets: Array<{ kind: string; target: string; file: string; path: string; size: number; blake3: string; url: string }>;
  }>();

  for (const mf of metaFiles) {
    const meta = JSON.parse(readFileSync(join(artifactsDir, mf), "utf8"));
    const modId = String(meta.mod_id ?? "");
    const version = String(meta.version ?? "");
    const target = String(meta.target ?? "");
    const kind = `clot-${target}`;
    if (!ID_RE.test(modId) || !SAFE_TAG_VER_RE.test(version) || !CLOT_LAYER_KINDS.has(kind)) {
      throw new Error(`invalid metadata in ${mf}`);
    }
    if (expectedTarget && target !== expectedTarget) {
      throw new Error(`artifact ${mf} has target '${target}', expected '${expectedTarget}'`);
    }
    if (meta.marrow_version !== marrowVersion || String(meta.sdk_schema_hash).toLowerCase() !== sdkSchemaHash.toLowerCase()) {
      throw new Error(`artifact ${mf} does not match planned marrow_version/sdk_schema_hash`);
    }
    if (meta.bmod_abi !== undefined) {
      if (!isValidBmodAbi(meta.bmod_abi)) throw new Error(`invalid bmod_abi in ${mf}`);
      if (rtCompat.bmod_abi !== undefined && meta.bmod_abi !== rtCompat.bmod_abi) {
        throw new Error(`artifact ${mf} bmod_abi (${meta.bmod_abi}) does not match runtime.json (${rtCompat.bmod_abi})`);
      }
    }
    if (meta.sdk_op_counts !== undefined) {
      if (!isValidSdkOpCounts(meta.sdk_op_counts)) throw new Error(`invalid sdk_op_counts in ${mf}`);
      if (rtCompat.sdk_op_counts !== undefined && !sameOpCounts(meta.sdk_op_counts, rtCompat.sdk_op_counts)) {
        throw new Error(`artifact ${mf} sdk_op_counts does not match runtime.json`);
      }
    }
    const effBmodAbi: number | undefined = rtCompat.bmod_abi ?? meta.bmod_abi;
    const effOpCounts: number[] | undefined = rtCompat.sdk_op_counts ?? (meta.sdk_op_counts ? [...meta.sdk_op_counts] : undefined);
    const expectedFile = `${modId}-${version}-${target}.clot`;
    if (meta.file !== expectedFile) throw new Error(`unexpected artifact filename '${meta.file}' in ${mf}`);
    const clotPath = resolve(artifactsDir, expectedFile);
    if (!existsSync(clotPath)) throw new Error(`missing .clot file ${clotPath}`);
    const bytes = new Uint8Array(readFileSync(clotPath));
    if (bytes.length !== meta.size || bytes.length > MAX_CLOT_BYTES) {
      throw new Error(`size mismatch for ${expectedFile}`);
    }
    const gotB3 = blake3Hex(bytes);
    if (gotB3 !== meta.blake3) {
      throw new Error(`blake3 mismatch for ${expectedFile} (expected ${meta.blake3}, got ${gotB3})`);
    }
    const errs = scanClotBinary(bytes, {
      expectedModId: modId,
      expectedVersion: version,
      expectedSdkSchemaHash: sdkSchemaHash,
      expectedBmodAbi: effBmodAbi,
    });
    if (errs.length > 0) {
      throw new Error(`re-verification failed for ${expectedFile}: ${errs.join("; ")}`);
    }

    const tag = `clots-${modId}-${version}-${shortHash}`;
    let rel = byRelease.get(tag);
    if (!rel) {
      rel = {
        tag,
        mod_id: modId,
        version,
        marrow_version: marrowVersion,
        sdk_schema_hash: sdkSchemaHash,
        ...(effOpCounts !== undefined ? { sdk_op_counts: effOpCounts } : {}),
        ...(effBmodAbi !== undefined ? { bmod_abi: effBmodAbi } : {}),
        notes_file: resolve(outDir, `${tag}.md`),
        assets: [],
      };
      byRelease.set(tag, rel);
    } else {
      if (rel.bmod_abi !== effBmodAbi) {
        throw new Error(`artifact ${mf} bmod_abi disagrees with sibling artifact for ${tag}`);
      }
      const bothUndefined = rel.sdk_op_counts === undefined && effOpCounts === undefined;
      const bothSame = rel.sdk_op_counts !== undefined && effOpCounts !== undefined && sameOpCounts(rel.sdk_op_counts, effOpCounts);
      if (!bothUndefined && !bothSame) {
        throw new Error(`artifact ${mf} sdk_op_counts disagrees with sibling artifact for ${tag}`);
      }
    }
    rel.assets.push({
      kind,
      target,
      file: expectedFile,
      path: clotPath,
      size: bytes.length,
      blake3: gotB3,
      url: `${TRUSTED_CLOT_URL_PREFIX}${tag}/${expectedFile}`,
    });
  }

  const releases = [...byRelease.values()].sort((a, b) => a.tag.localeCompare(b.tag));
  for (const rel of releases) {
    rel.assets.sort((a, b) => a.target.localeCompare(b.target));
    const lines = [
      "### Highlights",
      "",
      `- **Ready-built `.concat("`", ".clot", "`", " files:** Compiled by `MarrowMC/registry` CI from the reviewed, BLAKE3-verified source layers of `", rel.mod_id, "@", rel.version, "`."),
      `- **Runtime target:** Marrow \`v${rel.marrow_version}\` (\`sdk_schema_hash\`: \`${rel.sdk_schema_hash}\`).`,
      "",
      "### Artifacts",
      "",
      "| Layer kind | File | Size (bytes) | BLAKE3-256 |",
      "| --- | --- | ---: | --- |",
      ...rel.assets.map((a) => `| \`${a.kind}\` | \`${a.file}\` | ${a.size} | \`${a.blake3}\` |`),
      "",
    ];
    writeFileSync(rel.notes_file, lines.join("\n"), "utf8");
  }
  const manifestPath = resolve(outDir, "manifest.json");
  writeFileSync(manifestPath, JSON.stringify({ releases }, null, 2) + "\n", "utf8");
  console.log(`prepared ${releases.length} release(s) -> ${manifestPath}`);
}

export function applyManifestToMod(mod: any, rel: any): number {
  const v = (mod.versions ?? []).find((x: any) => x?.version === rel.version);
  if (!v) throw new Error(`${rel.mod_id}@${rel.version} not found`);
  if (rel.sdk_op_counts !== undefined && !isValidSdkOpCounts(rel.sdk_op_counts)) {
    throw new Error(`invalid sdk_op_counts for ${rel.mod_id}@${rel.version}`);
  }
  if (rel.bmod_abi !== undefined && !isValidBmodAbi(rel.bmod_abi)) {
    throw new Error(`invalid bmod_abi for ${rel.mod_id}@${rel.version}`);
  }
  if (v.sdk_schema_hash === undefined) {
    v.sdk_schema_hash = rel.sdk_schema_hash;
  }
  const vHash = String(v.sdk_schema_hash ?? "").toLowerCase();
  const layers: any[] = Array.isArray(v.layers) ? v.layers : [];
  let added = 0;
  for (const a of rel.assets) {
    const exists = layers.some((l) => {
      if (l?.kind !== a.kind) return false;
      const eff = String(l.sdk_schema_hash ?? vHash).toLowerCase();
      return eff === String(rel.sdk_schema_hash).toLowerCase();
    });
    if (exists) continue;
    const layer: Record<string, unknown> = {
      kind: a.kind,
      blake3: a.blake3,
      size: a.size,
      sdk_schema_hash: rel.sdk_schema_hash,
    };
    if (rel.sdk_op_counts !== undefined) layer.sdk_op_counts = [...rel.sdk_op_counts];
    if (rel.bmod_abi !== undefined) layer.bmod_abi = rel.bmod_abi;
    layer.marrow_version = rel.marrow_version;
    layer.urls = [a.url];
    layers.push(layer);
    added++;
  }
  v.layers = layers;
  return added;
}

function cmdApply(manifestPath: string): void {
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  let totalAdded = 0;
  for (const rel of manifest.releases ?? []) {
    if (!ID_RE.test(rel.mod_id)) throw new Error(`invalid mod_id '${rel.mod_id}'`);
    const modPath = join("mods", `${rel.mod_id}.json`);
    const raw = readFileSync(modPath, "utf8");
    const eol = raw.includes("\r\n") ? "\r\n" : "\n";
    const mod = JSON.parse(raw);
    const added = applyManifestToMod(mod, rel);
    if (added > 0) {
      const text = (JSON.stringify(mod, null, 2) + "\n").replace(/\n/g, eol);
      writeFileSync(modPath, text, "utf8");
      totalAdded += added;
      console.log(`updated ${modPath}: +${added} clot layer(s) for ${rel.version}`);
    }
  }
  console.log(`total added: ${totalAdded}`);
}

/** First Marrow release shipping `marrow fuzz` with the #528 and #593 harness fixes. */
export const MIN_FUZZ_MARROW_VERSION = "0.3.8";

/**
 * Exact, already-published immutable mod versions tagged before their item
 * conservation fixes or `marrow fuzz` oracle fixes landed. `marrow fuzz` still
 * runs and uploads `report.json` plus any shrunk `repro-*.json` on violations,
 * but conservation failures (exit 1) emit a warning instead of blocking `.clot`
 * rebuilds. Harness errors (exit 2, crashes, or malformed reports) still fail
 * closed. Newer versions are always strictly enforced.
 */
export const FUZZ_LEGACY_ADVISORY_VERSIONS: ReadonlyMap<string, string> = new Map([
  ["enderio@0.0.4", "immutable release before MarrowMC/enderio#20 and #19 (fixed for 0.0.7+)"],
  ["enderio@0.0.5", "immutable release before MarrowMC/enderio#20 and #19 (fixed for 0.0.7+)"],
  ["enderio@0.0.6", "immutable release before MarrowMC/enderio#20 and #19 (fixed for 0.0.7+)"],
  ["farmersdelight@0.0.1", "immutable release tracked in MarrowMC/registry#100 (enforced for 0.0.2+)"],
  ["functionalstorage@0.0.1", "immutable release tracked in MarrowMC/registry#100 (enforced for 0.0.2+)"],
  ["fwaystones@0.0.1", "immutable release tracked in MarrowMC/registry#100 (enforced for 0.0.2+)"],
  ["laserio@0.0.3", "immutable release before MarrowMC/laserio#10, #11, and #13 (fixed in 0.0.5)"],
  ["laserio@0.0.4", "immutable release before MarrowMC/laserio#10, #11, and #13 (fixed in 0.0.5)"],
  ["mekanism@0.0.4", "immutable release before MarrowMC/mekanism#12 and #13 (fixed in 0.0.6)"],
  ["mekanism@0.0.5", "immutable release before MarrowMC/mekanism#12 and #13 (fixed in 0.0.6)"],
  ["refinedstorage@0.0.3", "immutable release before MarrowMC/refinedstorage#11 and #12 (fixed in 0.0.5)"],
  ["refinedstorage@0.0.4", "immutable release before MarrowMC/refinedstorage#11 and #12 (fixed in 0.0.5)"],
  ["storagedrawers@0.0.1", "immutable release tracked in MarrowMC/registry#100 (enforced for 0.0.2+)"],
  ["theoneprobe@0.0.1", "immutable release tracked in MarrowMC/registry#100 (enforced for 0.0.2+)"],
  ["tomsstorage@0.0.1", "immutable release tracked in MarrowMC/registry#100 (enforced for 0.0.2+)"],
]);

const SEMVER_PARTS_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/;
const MAX_SAMPLE_VIOLATIONS = 10;

function semverAtLeast(version: string, minMajor: number, minMinor: number, minPatch: number): boolean {
  const v = parseSemver(version);
  if (!v) return false;
  if (v.major !== minMajor) return v.major > minMajor;
  if (v.minor !== minMinor) return v.minor > minMinor;
  if (v.patch !== minPatch) return v.patch > minPatch;
  return v.pre.length === 0;
}

/** Returns true when `marrowVersion` is valid SemVer >= `MIN_FUZZ_MARROW_VERSION` (0.3.8). */
export function supportsMarrowFuzz(marrowVersion: string): boolean {
  return semverAtLeast(marrowVersion, 0, 3, 8);
}

/** Returns true when `marrowVersion` is valid SemVer >= `MIN_EXTERNAL_DEPS_MARROW_VERSION` (0.3.10). */
export function supportsExternalDeps(marrowVersion: string): boolean {
  return semverAtLeast(marrowVersion, 0, 3, 10);
}

export type FuzzMode = "skip" | "enforce" | "advisory";

export interface FuzzPolicy {
  run: boolean;
  mode: FuzzMode;
  reason: string;
}

/**
 * Resolves whether `marrow fuzz` should run on a built `.clot`.
 * Fails closed (throws) on malformed identifiers or missing mod/version entries,
 * and strictly gates execution to `official === true` on `linux-x86_64`.
 */
export function resolveFuzzPolicy(
  mod: any,
  modId: string,
  version: string,
  target: string,
  marrowVersion: string
): FuzzPolicy {
  if (!ID_RE.test(modId)) throw new Error(`invalid mod_id '${modId}'`);
  if (!SAFE_TAG_VER_RE.test(version)) throw new Error(`invalid version '${version}'`);
  if (!VALID_TARGETS.has(target)) throw new Error(`invalid target '${target}'`);
  if (!SEMVER_RE.test(marrowVersion)) throw new Error(`invalid marrow_version '${marrowVersion}'`);
  if (!mod || typeof mod !== "object" || mod.id !== modId) {
    throw new Error(`mod metadata id mismatch for '${modId}'`);
  }
  const hasVersion = Array.isArray(mod.versions) && mod.versions.some((v: any) => v?.version === version);
  if (!hasVersion) {
    throw new Error(`${modId}@${version} not found in mod metadata`);
  }

  if (target !== "linux-x86_64") {
    return { run: false, mode: "skip", reason: `target is ${target} (linux-x86_64 only)` };
  }
  if (mod.official !== true) {
    return { run: false, mode: "skip", reason: "non-official mod (official: true only)" };
  }
  if (!supportsMarrowFuzz(marrowVersion)) {
    return {
      run: false,
      mode: "skip",
      reason: `Marrow v${marrowVersion} is older than v${MIN_FUZZ_MARROW_VERSION}`,
    };
  }
  if (mod.side === "client") {
    return { run: false, mode: "skip", reason: "client-only mod (side=client)" };
  }
  const advisoryReason = FUZZ_LEGACY_ADVISORY_VERSIONS.get(`${modId}@${version}`);
  if (advisoryReason !== undefined) {
    return { run: true, mode: "advisory", reason: advisoryReason };
  }
  return { run: true, mode: "enforce", reason: "official mod on linux-x86_64" };
}

function sanitizeLine(raw: unknown, maxLen = 240): string {
  const s = String(raw ?? "")
    .replace(/[\x00-\x1f\x7f]+/g, " ")
    .trim();
  return s.length > maxLen ? `${s.slice(0, maxLen - 3)}...` : s;
}

function escapeWorkflowCommand(raw: string): string {
  return sanitizeLine(raw, 1000)
    .replace(/%/g, "%25")
    .replace(/\r/g, "%0D")
    .replace(/\n/g, "%0A");
}

function escapeMarkdownInline(raw: string): string {
  return sanitizeLine(raw, 300).replace(/[`|<>]/g, "_");
}

function isNonNegSafeInt(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
}

export type FuzzOutcome = "pass" | "fail" | "advisory-fail" | "error";

export interface FuzzCheckResult {
  outcome: FuzzOutcome;
  should_fail: boolean;
  upload_artifact: boolean;
  summary: string;
  blocks_discovered: number;
  blocks_fuzzed: number;
  traps: number;
  violations_count: number;
  violation_kinds: Record<string, number>;
  sample_violations: string[];
}

/**
 * Evaluates a `marrow fuzz --json` (schema 1) report alongside the process exit code.
 * Exit codes from `marrow fuzz`: 0 = pass, 1 = conservation failure, 2 = harness error.
 */
export function evaluateFuzzReport(
  reportRaw: string,
  exitCode: number,
  mode: "enforce" | "advisory",
  label: string,
  advisoryReason = ""
): FuzzCheckResult {
  if (mode !== "enforce" && mode !== "advisory") {
    throw new Error(`invalid fuzz mode '${String(mode)}' (expected enforce or advisory)`);
  }
  if (!Number.isSafeInteger(exitCode)) {
    throw new Error(`invalid fuzz exit code '${String(exitCode)}'`);
  }
  const safeLabel = sanitizeLine(label, 128);
  const makeError = (msg: string, partial?: Partial<FuzzCheckResult>): FuzzCheckResult => ({
    outcome: "error",
    should_fail: true,
    upload_artifact: true,
    summary: `${safeLabel}: marrow fuzz error (exit ${exitCode}): ${sanitizeLine(msg, 400)}`,
    blocks_discovered: partial?.blocks_discovered ?? 0,
    blocks_fuzzed: partial?.blocks_fuzzed ?? 0,
    traps: partial?.traps ?? 0,
    violations_count: partial?.violations_count ?? 0,
    violation_kinds: partial?.violation_kinds ?? {},
    sample_violations: partial?.sample_violations ?? [],
  });

  if (!reportRaw || !reportRaw.trim()) {
    return makeError("missing or empty report.json");
  }
  let rep: any;
  try {
    rep = JSON.parse(reportRaw);
  } catch (e: any) {
    return makeError(`invalid JSON in report.json (${e?.message ?? "parse error"})`);
  }
  if (
    !rep ||
    typeof rep !== "object" ||
    rep.schema !== 1 ||
    typeof rep.ok !== "boolean" ||
    (rep.status !== "pass" && rep.status !== "fail" && rep.status !== "error") ||
    !isNonNegSafeInt(rep.runs) ||
    !isNonNegSafeInt(rep.total_steps) ||
    !isNonNegSafeInt(rep.blocks_discovered) ||
    !isNonNegSafeInt(rep.blocks_fuzzed) ||
    !isNonNegSafeInt(rep.traps) ||
    !Array.isArray(rep.violations)
  ) {
    return makeError("report.json does not match marrow fuzz schema 1");
  }

  const kinds: Record<string, number> = {};
  const samples: string[] = [];
  for (const v of rep.violations) {
    const kind = sanitizeLine(v?.kind ?? "unknown", 64) || "unknown";
    kinds[kind] = (kinds[kind] ?? 0) + 1;
    if (samples.length < MAX_SAMPLE_VIOLATIONS) {
      const blockId = sanitizeLine(v?.block_id ?? "<unknown>", 96);
      const ep = isNonNegSafeInt(v?.episode) ? String(v.episode) : "?";
      const seed = sanitizeLine(v?.episode_seed_hex ?? "?", 32);
      const rawSteps = isNonNegSafeInt(v?.raw_steps) ? String(v.raw_steps) : "?";
      const shrunkSteps = isNonNegSafeInt(v?.shrunk_steps) ? String(v.shrunk_steps) : "?";
      samples.push(`[${kind}] block=${blockId} ep=${ep} seed=${seed} steps=${rawSteps}->${shrunkSteps}`);
    }
  }
  const kindSummary = Object.entries(kinds)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, n]) => `${k}=${n}`)
    .join(", ");
  const counts = {
    blocks_discovered: rep.blocks_discovered,
    blocks_fuzzed: rep.blocks_fuzzed,
    traps: rep.traps,
    violations_count: rep.violations.length,
    violation_kinds: kinds,
    sample_violations: samples,
  };

  if (rep.status === "error" || (exitCode !== 0 && exitCode !== 1)) {
    const detail = typeof rep.error === "string" && rep.error.trim()
      ? rep.error
      : `unexpected status=${rep.status} exit=${exitCode}`;
    return makeError(detail, counts);
  }

  if (exitCode === 0 && rep.ok === true && rep.status === "pass" && rep.traps === 0) {
    const notes: string[] = [];
    if (rep.blocks_fuzzed === 0) notes.push("no target blocks fuzzed");
    if (rep.violations.length > 0) notes.push(`non-failing: ${kindSummary}`);
    const suffix = notes.length > 0 ? ` (${notes.join("; ")})` : "";
    return {
      outcome: "pass",
      should_fail: false,
      upload_artifact: false,
      summary: `${safeLabel}: marrow fuzz passed: ${rep.blocks_fuzzed}/${rep.blocks_discovered} blocks fuzzed, ${rep.runs} runs, ${rep.total_steps} steps, 0 traps${suffix}`,
      ...counts,
    };
  }

  if (exitCode === 1 && rep.ok === false && rep.status === "fail") {
    const detail = `${rep.violations.length} violation(s)${kindSummary ? ` (${kindSummary})` : ""}, ${rep.traps} trap(s), ${rep.blocks_fuzzed}/${rep.blocks_discovered} blocks fuzzed`;
    if (mode === "advisory") {
      const why = advisoryReason ? ` [${sanitizeLine(advisoryReason, 200)}]` : "";
      return {
        outcome: "advisory-fail",
        should_fail: false,
        upload_artifact: true,
        summary: `${safeLabel}: marrow fuzz found ${detail}; allowed in advisory mode${why}`,
        ...counts,
      };
    }
    return {
      outcome: "fail",
      should_fail: true,
      upload_artifact: true,
      summary: `${safeLabel}: marrow fuzz failed: ${detail}`,
      ...counts,
    };
  }

  return makeError(
    `inconsistent report state (exit=${exitCode}, ok=${rep.ok}, status=${rep.status}, traps=${rep.traps})`,
    counts
  );
}

function cmdFusePolicy(modId: string, version: string, marrowVersion: string): void {
  if (!ID_RE.test(modId)) throw new Error(`invalid mod_id '${modId}'`);
  const modPath = join("mods", `${modId}.json`);
  if (!existsSync(modPath)) throw new Error(`missing ${modPath}`);
  const mod = JSON.parse(readFileSync(modPath, "utf8"));
  const policy = resolveFusePolicy(mod, modId, version, marrowVersion);
  console.log(JSON.stringify(policy));
}

function cmdFuzzPolicy(modId: string, version: string, target: string, marrowVersion: string): void {
  if (!ID_RE.test(modId)) throw new Error(`invalid mod_id '${modId}'`);
  const modPath = join("mods", `${modId}.json`);
  if (!existsSync(modPath)) throw new Error(`missing ${modPath}`);
  const mod = JSON.parse(readFileSync(modPath, "utf8"));
  const policy = resolveFuzzPolicy(mod, modId, version, target, marrowVersion);
  console.log(JSON.stringify(policy));
}

async function cmdFetchFuzzDeps(
  modId: string,
  version: string,
  target: string,
  marrowVersion: string,
  sdkSchemaHash: string,
  outDir: string
): Promise<void> {
  if (!isValidDepId(modId) || isSdkDepId(modId) || !SAFE_TAG_VER_RE.test(version)) {
    throw new Error("invalid mod_id or version");
  }
  if (target !== "linux-x86_64") {
    throw new Error(`fetch-fuzz-deps only supports linux-x86_64 (got '${target}')`);
  }
  if (!SEMVER_RE.test(marrowVersion) || !SDK_SCHEMA_HASH_RE.test(sdkSchemaHash)) {
    throw new Error("invalid marrow_version or sdk_schema_hash");
  }
  const runtime = JSON.parse(readFileSync("runtime.json", "utf8"));
  const rt = resolveRuntimeTarget(runtime, marrowVersion);
  if (rt.sdk_schema_hash.toLowerCase() !== sdkSchemaHash.toLowerCase()) {
    throw new Error(
      `runtime.json sdk_schema_hash '${rt.sdk_schema_hash}' does not match planned '${sdkSchemaHash}' for ${marrowVersion}`
    );
  }
  const modsById = buildModsById(loadRegistryMods("mods"));
  const rootMod = modsById.get(modId);
  if (!rootMod) throw new Error(`missing mods/${modId}.json`);
  const policy = resolveFuzzPolicy(rootMod, modId, version, target, marrowVersion);
  if (!policy.run) {
    throw new Error(`refusing to fetch fuzz deps for ${modId}@${version}: ${policy.reason}`);
  }
  const resolved = resolveFuzzDeps(modsById, modId, version, rt, target);
  if (!resolved.ok) {
    throw new Error(`${modId}@${version}: ${resolved.reason}`);
  }
  const paths = await fetchFuzzDeps(resolved.deps, outDir, fetch, rt.bmod_abi);
  const clots = resolved.deps.map((d, i) => ({
    mod_id: d.mod_id,
    version: d.version,
    blake3: d.layer.blake3,
    size: d.layer.size,
    sdk_schema_hash: d.layer.sdk_schema_hash,
    path: paths[i],
  }));
  console.log(JSON.stringify({ clots }));
}

function cmdFuzzCheck(
  reportPath: string,
  exitCodeRaw: string,
  modeRaw: string,
  modId: string,
  version: string
): number {
  if (!ID_RE.test(modId) || !SAFE_TAG_VER_RE.test(version)) {
    throw new Error("invalid mod_id or version");
  }
  if (!/^-?\d+$/.test(exitCodeRaw)) {
    throw new Error(`invalid exit_code '${exitCodeRaw}'`);
  }
  if (modeRaw !== "enforce" && modeRaw !== "advisory") {
    throw new Error(`invalid mode '${modeRaw}' (expected enforce or advisory)`);
  }
  const label = `${modId}@${version}`;
  const raw = existsSync(reportPath) ? readFileSync(reportPath, "utf8") : "";
  const advisoryReason = FUZZ_LEGACY_ADVISORY_VERSIONS.get(label) ?? "";
  const res = evaluateFuzzReport(raw, Number(exitCodeRaw), modeRaw, label, advisoryReason);

  if (res.outcome === "advisory-fail") {
    console.log(`::warning::${escapeWorkflowCommand(res.summary)}`);
  } else if (res.should_fail) {
    console.log(`::error::${escapeWorkflowCommand(res.summary)}`);
  } else {
    console.log(res.summary);
  }
  for (const s of res.sample_violations) {
    console.log(`  ${s}`);
  }
  if (res.violations_count > res.sample_violations.length) {
    console.log(`  ... and ${res.violations_count - res.sample_violations.length} more (see report.json artifact)`);
  }

  const ghOut = process.env.GITHUB_OUTPUT;
  if (ghOut) {
    appendFileSync(
      ghOut,
      `outcome=${res.outcome}\nupload_artifact=${res.upload_artifact ? "true" : "false"}\n`,
      "utf8"
    );
  }
  const ghSummary = process.env.GITHUB_STEP_SUMMARY;
  if (ghSummary) {
    const lines = [
      `### Conservation fuzz: \`${escapeMarkdownInline(label)}\``,
      "",
      `- **Outcome:** \`${res.outcome}\` (mode: \`${modeRaw}\`)`,
      `- **Result:** ${escapeMarkdownInline(res.summary)}`,
    ];
    if (res.sample_violations.length > 0) {
      lines.push("", "Sample findings:");
      for (const s of res.sample_violations) {
        lines.push(`- \`${escapeMarkdownInline(s)}\``);
      }
    }
    lines.push("");
    appendFileSync(ghSummary, lines.join("\n") + "\n", "utf8");
  }

  return res.should_fail ? 1 : 0;
}

function makeStoredZip(entries: Array<{ name: string; data: Uint8Array; symlink?: boolean }>): Uint8Array {
  const enc = new TextEncoder();
  const lfhParts: Uint8Array[] = [];
  const cdParts: Uint8Array[] = [];
  let off = 0;
  for (const e of entries) {
    const nb = enc.encode(e.name);
    const dataCrc = crc32(e.data);
    const lfh = new Uint8Array(30 + nb.length + e.data.length);
    const ldv = new DataView(lfh.buffer);
    ldv.setUint32(0, 0x04034b50, true);
    ldv.setUint16(4, 20, true);
    ldv.setUint16(8, 0, true);
    ldv.setUint32(14, dataCrc, true);
    ldv.setUint32(18, e.data.length, true);
    ldv.setUint32(22, e.data.length, true);
    ldv.setUint16(26, nb.length, true);
    lfh.set(nb, 30);
    lfh.set(e.data, 30 + nb.length);
    lfhParts.push(lfh);

    const cd = new Uint8Array(46 + nb.length);
    const cdv = new DataView(cd.buffer);
    cdv.setUint32(0, 0x02014b50, true);
    cdv.setUint16(4, 0x0314, true);
    cdv.setUint16(6, 20, true);
    cdv.setUint16(10, 0, true);
    cdv.setUint32(16, dataCrc, true);
    cdv.setUint32(20, e.data.length, true);
    cdv.setUint32(24, e.data.length, true);
    cdv.setUint16(28, nb.length, true);
    cdv.setUint32(38, (e.symlink ? 0xa1ff : 0x81a4) << 16, true);
    cdv.setUint32(42, off, true);
    cd.set(nb, 46);
    cdParts.push(cd);
    off += lfh.length;
  }
  const cdLen = cdParts.reduce((s, p) => s + p.length, 0);
  const eocd = new Uint8Array(22);
  const edv = new DataView(eocd.buffer);
  edv.setUint32(0, 0x06054b50, true);
  edv.setUint16(8, entries.length, true);
  edv.setUint16(10, entries.length, true);
  edv.setUint32(12, cdLen, true);
  edv.setUint32(16, off, true);
  const out = new Uint8Array(off + cdLen + 22);
  let cur = 0;
  for (const p of [...lfhParts, ...cdParts, eocd]) {
    out.set(p, cur);
    cur += p.length;
  }
  return out;
}

export function runSelfTest(): void {
  const rt = { marrow_version: "0.3.3", sdk_schema_hash: "0x8609CD4896C848AF", blood_version: "0.0.22", mc: "26.4.1" };
  const mod = {
    id: "demo",
    versions: [
      {
        version: "0.0.1",
        mc: "26.4.1",
        sdk_schema_hash: "0x8609cd4896c848af",
        layers: [
          { kind: "code", blake3: "a".repeat(64), size: 10, urls: ["https://github.com/a/b/releases/download/v1/a.marrow"] },
          { kind: "clot-linux-x86_64", blake3: "b".repeat(64), size: 320, urls: ["https://github.com/MarrowMC/registry/releases/download/t/a.clot"] },
        ],
      },
      {
        version: "0.0.2",
        mc: "26.4.1",
        yanked: true,
        layers: [{ kind: "code", blake3: "c".repeat(64), size: 10, urls: ["https://github.com/a/b/releases/download/v2/a.marrow"] }],
      },
    ],
  };
  const plan = buildPlan([mod], rt, "", "");
  if (!plan.has_work || plan.matrix.include.length !== 2) {
    throw new Error(`expected 2 missing targets, got ${plan.matrix.include.length}`);
  }
  const targets = plan.matrix.include.map((x: any) => x.target).sort();
  if (targets.join(",") !== "macos-arm64,windows-x86_64") {
    throw new Error(`unexpected planned targets: ${targets.join(",")}`);
  }
  if (plan.has_work_linux || !plan.has_work_windows || !plan.has_work_macos) {
    throw new Error("unexpected per-target has_work flags");
  }
  if (plan.matrix_linux.include.length !== 0 || plan.matrix_windows.include.length !== 1 || plan.matrix_macos.include.length !== 1) {
    throw new Error("unexpected per-target matrix lengths");
  }
  const winOnly = buildPlan([mod], rt, "", "", "windows-x86_64");
  if (!winOnly.has_work || !winOnly.has_work_windows || winOnly.has_work_macos || winOnly.has_work_linux || winOnly.matrix.include.length !== 1) {
    throw new Error("expected windows-x86_64 target filter to isolate windows");
  }
  const linOnly = buildPlan([mod], rt, "", "", "linux-x86_64");
  if (linOnly.has_work || linOnly.has_work_linux || linOnly.has_work_windows || linOnly.has_work_macos) {
    throw new Error("expected linux-x86_64 target filter to have no work when already present");
  }
  let threwTarget = false;
  try { buildPlan([mod], rt, "", "", "freebsd-x86_64"); } catch { threwTarget = true; }
  if (!threwTarget) throw new Error("expected invalid target to be rejected");

  // Safe ZIP extraction tests.
  const tmp = mkdtempSync(join(tmpdir(), "marrow-clot-ci-test-"));
  try {
    const enc = new TextEncoder();
    const okZip = makeStoredZip([
      { name: "marrow.blood", data: enc.encode("Mod {}") },
      { name: "src/lib.blood", data: enc.encode("namespace demo\n") },
    ]);
    const okDir = join(tmp, "ok");
    if (extractZipSafe(okZip, okDir, true) !== 2) throw new Error("expected 2 extracted files");
    if (readFileSync(join(okDir, "marrow.blood"), "utf8") !== "Mod {}") throw new Error("extracted content mismatch");

    const slipZip = makeStoredZip([
      { name: "marrow.blood", data: enc.encode("Mod {}") },
      { name: "../escape.txt", data: enc.encode("no") },
    ]);
    let threwSlip = false;
    try { extractZipSafe(slipZip, join(tmp, "slip"), true); } catch { threwSlip = true; }
    if (!threwSlip) throw new Error("expected zip-slip to be rejected");

    const symZip = makeStoredZip([
      { name: "marrow.blood", data: enc.encode("Mod {}") },
      { name: "link", data: enc.encode("/etc/passwd"), symlink: true },
    ]);
    let threwSym = false;
    try { extractZipSafe(symZip, join(tmp, "sym"), true); } catch { threwSym = true; }
    if (!threwSym) throw new Error("expected symlink ZIP entry to be rejected");

    // Empty and missing artifact directories produce an empty manifest cleanly.
    const missingOut = join(tmp, "pub-missing");
    cmdPreparePublish(join(tmp, "does-not-exist"), missingOut, rt.marrow_version, rt.sdk_schema_hash, "linux-x86_64");
    const missingManifest = JSON.parse(readFileSync(join(missingOut, "manifest.json"), "utf8"));
    if (!Array.isArray(missingManifest.releases) || missingManifest.releases.length !== 0) {
      throw new Error("expected empty manifest for missing artifacts dir");
    }
    const emptyArt = join(tmp, "art-empty");
    mkdirSync(emptyArt, { recursive: true });
    const emptyOut = join(tmp, "pub-empty");
    cmdPreparePublish(emptyArt, emptyOut, rt.marrow_version, rt.sdk_schema_hash, "windows-x86_64");
    const emptyManifest = JSON.parse(readFileSync(join(emptyOut, "manifest.json"), "utf8"));
    if (!Array.isArray(emptyManifest.releases) || emptyManifest.releases.length !== 0) {
      throw new Error("expected empty manifest for empty artifacts dir");
    }
    let threwBadPubTarget = false;
    try { cmdPreparePublish(emptyArt, emptyOut, rt.marrow_version, rt.sdk_schema_hash, "bad-target"); } catch { threwBadPubTarget = true; }
    if (!threwBadPubTarget) throw new Error("expected invalid prepare-publish target to be rejected");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }

  // Additive apply test.
  const added = applyManifestToMod(mod, {
    mod_id: "demo",
    version: "0.0.1",
    marrow_version: "0.3.3",
    sdk_schema_hash: "0x8609CD4896C848AF",
    assets: [
      { kind: "clot-linux-x86_64", blake3: "b".repeat(64), size: 320, url: "https://github.com/MarrowMC/registry/releases/download/t/l.clot" },
      { kind: "clot-windows-x86_64", blake3: "d".repeat(64), size: 320, url: "https://github.com/MarrowMC/registry/releases/download/t/w.clot" },
    ],
  });
  if (added !== 1 || mod.versions[0].layers.length !== 3) {
    throw new Error(`expected 1 new layer added, got ${added}`);
  }
  const addedMac = applyManifestToMod(mod, {
    mod_id: "demo",
    version: "0.0.1",
    marrow_version: "0.3.3",
    sdk_schema_hash: "0x8609CD4896C848AF",
    assets: [
      { kind: "clot-macos-arm64", blake3: "e".repeat(64), size: 320, url: "https://github.com/MarrowMC/registry/releases/download/t/m.clot" },
    ],
  });
  if (addedMac !== 1 || mod.versions[0].layers.length !== 4) {
    throw new Error(`expected 1 macos layer added, got ${addedMac}`);
  }
  if ("sdk_op_counts" in mod.versions[0].layers[3] || "bmod_abi" in mod.versions[0].layers[3]) {
    throw new Error("expected omitted sdk_op_counts/bmod_abi not to be written");
  }

  // Runtime & release.json sdk_op_counts / bmod_abi resolution and additive apply.
  const c034 = [17, 12, 3, 4, 4, 43, 24, 20, 30, 5, 5, 3, 4];
  const c035 = [17, 12, 3, 4, 4, 43, 24, 23, 30, 5, 5, 3, 4, 5, 5];
  const sampleRt = {
    latest: { stable: "0.3.4" },
    marrow_abi: 4,
    bmod_abi: 4,
    sdk_schema_hash: "0xB0DCC11B2FC9317A",
    sdk_op_counts: c034,
    blood: "0.0.22",
    mc: "26.4.1",
    releases: [
      { tag: "v0.3.4", version: "0.3.4", marrow_abi: 4, bmod_abi: 4, sdk_schema_hash: "0xB0DCC11B2FC9317A", sdk_op_counts: c034 },
      { tag: "v0.3.3", version: "0.3.3", marrow_abi: 3, sdk_schema_hash: "0x8609CD4896C848AF" },
    ],
  };
  const rt034 = resolveRuntimeTarget(sampleRt, "0.3.4");
  if (rt034.bmod_abi !== 4 || !rt034.sdk_op_counts || !sameOpCounts(rt034.sdk_op_counts, c034)) {
    throw new Error("expected resolveRuntimeTarget to return v0.3.4 bmod_abi and sdk_op_counts");
  }
  const rt033 = resolveRuntimeTarget(sampleRt, "0.3.3");
  if (rt033.bmod_abi !== 3 || rt033.sdk_op_counts !== undefined) {
    throw new Error("expected older v0.3.3 release not to inherit top-level sdk_op_counts or bmod_abi");
  }
  let threwAbiConflict = false;
  try {
    resolveRuntimeTarget({ ...sampleRt, releases: [{ tag: "v0.3.4", version: "0.3.4", marrow_abi: 4, bmod_abi: 3, sdk_schema_hash: "0xB0DCC11B2FC9317A" }] }, "0.3.4");
  } catch { threwAbiConflict = true; }
  if (!threwAbiConflict) throw new Error("expected mismatched bmod_abi/marrow_abi to throw");

  const compatTmp = mkdtempSync(join(tmpdir(), "clot-ci-compat-"));
  try {
    const rtPath = join(compatTmp, "runtime.json");
    writeFileSync(rtPath, JSON.stringify(sampleRt), "utf8");
    // v0.3.4-style release.json (has bmod_abi, omits sdk_op_counts -> falls back to runtime.json).
    const rel034Path = join(compatTmp, "rel-034.json");
    writeFileSync(rel034Path, JSON.stringify({ sdk_schema_hash: "0xb0dcc11b2fc9317a", bmod_abi: 4 }), "utf8");
    const got034 = resolveCompatMetadata("0.3.4", "0xB0DCC11B2FC9317A", rel034Path, rtPath);
    if (got034.bmod_abi !== 4 || !got034.sdk_op_counts || !sameOpCounts(got034.sdk_op_counts, c034)) {
      throw new Error("expected v0.3.4 compat to combine release.json bmod_abi and runtime.json sdk_op_counts");
    }
    // v0.3.5-style release.json (supplies both when runtime.json does not list sdk_op_counts yet).
    const rel035Path = join(compatTmp, "rel-035.json");
    writeFileSync(rel035Path, JSON.stringify({ sdk_schema_hash: "0x445ABFAD2B0A9CFA", bmod_abi: 4, sdk_op_counts: c035 }), "utf8");
    const got035 = resolveCompatMetadata("0.3.5", "0x445ABFAD2B0A9CFA", rel035Path, rtPath);
    if (got035.bmod_abi !== 4 || !got035.sdk_op_counts || !sameOpCounts(got035.sdk_op_counts, c035)) {
      throw new Error("expected v0.3.5 compat from release.json");
    }
    // Mismatched sdk_op_counts or bmod_abi between release.json and runtime.json fails closed.
    const relBadCounts = join(compatTmp, "rel-bad-counts.json");
    writeFileSync(relBadCounts, JSON.stringify({ sdk_schema_hash: "0xB0DCC11B2FC9317A", bmod_abi: 4, sdk_op_counts: c035 }), "utf8");
    let threwCounts = false;
    try { resolveCompatMetadata("0.3.4", "0xB0DCC11B2FC9317A", relBadCounts, rtPath); } catch { threwCounts = true; }
    if (!threwCounts) throw new Error("expected release.json vs runtime.json sdk_op_counts mismatch to throw");

    const relBadAbi = join(compatTmp, "rel-bad-abi.json");
    writeFileSync(relBadAbi, JSON.stringify({ sdk_schema_hash: "0xB0DCC11B2FC9317A", bmod_abi: 3 }), "utf8");
    let threwAbi = false;
    try { resolveCompatMetadata("0.3.4", "0xB0DCC11B2FC9317A", relBadAbi, rtPath); } catch { threwAbi = true; }
    if (!threwAbi) throw new Error("expected release.json vs runtime.json bmod_abi mismatch to throw");

    const relBadBlood = join(compatTmp, "rel-bad-blood.json");
    writeFileSync(relBadBlood, JSON.stringify({ sdk_schema_hash: "0xB0DCC11B2FC9317A", bmod_abi: 4, blood: "0.0.23" }), "utf8");
    let threwBlood = false;
    try { resolveCompatMetadata("0.3.4", "0xB0DCC11B2FC9317A", relBadBlood, rtPath); } catch { threwBlood = true; }
    if (!threwBlood) throw new Error("expected release.json vs runtime.json blood mismatch to throw");

    // Per-release Blood selection keeps older backfills on their pinned compiler and fails closed when missing.
    const mixedBloodRt = {
      latest: { stable: "0.3.12" },
      blood: "0.0.23",
      sdk_schema_hash: "0x1111222233334444",
      mc: "26.4.1",
      releases: [
        { tag: "v0.3.12", version: "0.3.12", blood: "0.0.23", sdk_schema_hash: "0x1111222233334444" },
        { tag: "v0.3.10", version: "0.3.10", blood: "0.0.22", sdk_schema_hash: "0xAB1CF759741AB108" },
        { tag: "v0.3.2", version: "0.3.2", blood: "0.0.19", sdk_schema_hash: "0x8609CD4896C848AF" },
      ],
    };
    if (resolveRuntimeTarget(mixedBloodRt, "").blood_version !== "0.0.23") {
      throw new Error("expected latest v0.3.12 to resolve Blood 0.0.23");
    }
    if (resolveRuntimeTarget(mixedBloodRt, "0.3.10").blood_version !== "0.0.22") {
      throw new Error("expected v0.3.10 backfill to keep Blood 0.0.22");
    }
    if (resolveRuntimeTarget(mixedBloodRt, "0.3.2").blood_version !== "0.0.19") {
      throw new Error("expected v0.3.2 backfill to keep Blood 0.0.19");
    }
    let threwMissingBlood = false;
    try {
      resolveRuntimeTarget({ latest: { stable: "0.3.12" }, sdk_schema_hash: "0x1111222233334444", releases: [] }, "");
    } catch { threwMissingBlood = true; }
    if (!threwMissingBlood) throw new Error("expected missing blood version in runtime.json to fail closed");

    // Minimal valid CLOTIMG1 with MMET bmod_abi=4 to verify record -> prepare-publish -> apply.
    const makeClot = (bmodAbi: number, sdkHash: bigint): Uint8Array => {
      const enc = new TextEncoder();
      const idB = enc.encode("demo");
      const verB = enc.encode("0.0.1");
      const total = 640;
      const buf = new Uint8Array(total);
      const dv = new DataView(buf.buffer);
      buf.set(enc.encode("CLOTIMG1"), 0);
      dv.setUint32(8, 1, true);
      dv.setUint32(12, 1, true);
      dv.setBigUint64(16, BigInt(total), true);
      dv.setUint32(24, 1, true);
      dv.setUint32(28, 10, true);
      const putDir = (idx: number, off: number, elems: number, len: number) => {
        const b = 64 + idx * 16;
        dv.setUint32(b, off / 64, true);
        dv.setUint32(b + 4, elems, true);
        dv.setBigUint64(b + 8, BigInt(len), true);
      };
      putDir(0, 320, 1, 32);
      putDir(3, 384, 1, 8);
      putDir(5, 448, 1, 80);
      putDir(9, 576, idB.length + verB.length, 64);
      dv.setUint32(320, 0, true);
      dv.setUint16(324, idB.length, true);
      buf[326] = 2;
      dv.setUint32(328, idB.length, true);
      dv.setUint32(332, verB.length, true);
      dv.setUint32(448, 1, true);
      dv.setUint32(464, 0x54454d4d, true);
      dv.setUint32(468, 32, true);
      dv.setUint32(472, 48, true);
      dv.setUint32(480, 0x54454d4d, true);
      dv.setUint32(484, 1, true);
      dv.setUint32(488, 260401, true);
      dv.setUint32(492, bmodAbi, true);
      dv.setUint32(496, 3, true);
      dv.setUint32(500, 1, true);
      dv.setBigUint64(504, sdkHash, true);
      buf.set(idB, 576);
      buf.set(verB, 576 + idB.length);
      const di = new Uint8Array(total - 32);
      di.set(buf.subarray(0, 32), 0);
      di.set(buf.subarray(64, total), 32);
      const hex = blake3Hex(di);
      for (let i = 0; i < 32; i++) buf[32 + i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
      return buf;
    };
    const artDir = join(compatTmp, "art");
    const pubDir = join(compatTmp, "pub");
    mkdirSync(artDir, { recursive: true });
    const clotPath = join(artDir, "demo-0.0.1-linux-x86_64.clot");
    const metaPath = join(artDir, "demo-0.0.1-linux-x86_64.json");
    writeFileSync(clotPath, makeClot(3, 0xb0dcc11b2fc9317an));
    let threwMmetAbi = false;
    try {
      cmdRecord(clotPath, metaPath, "demo", "0.0.1", "linux-x86_64", "0.3.4", "0xB0DCC11B2FC9317A", rel034Path, rtPath);
    } catch { threwMmetAbi = true; }
    if (!threwMmetAbi) throw new Error("expected cmdRecord to reject MMET bmod_abi mismatch");

    writeFileSync(clotPath, makeClot(4, 0xb0dcc11b2fc9317an));
    cmdRecord(clotPath, metaPath, "demo", "0.0.1", "linux-x86_64", "0.3.4", "0xB0DCC11B2FC9317A", rel034Path, rtPath);
    cmdPreparePublish(artDir, pubDir, "0.3.4", "0xB0DCC11B2FC9317A", "linux-x86_64", rtPath);
    const manifest = JSON.parse(readFileSync(join(pubDir, "manifest.json"), "utf8"));
    const addedV4 = applyManifestToMod(mod, manifest.releases[0]);
    const lastLayer = mod.versions[0].layers[mod.versions[0].layers.length - 1];
    if (addedV4 !== 1 || lastLayer.bmod_abi !== 4 || !sameOpCounts(lastLayer.sdk_op_counts, c034)) {
      throw new Error("expected record -> prepare-publish -> apply to persist sdk_op_counts and bmod_abi");
    }
    const keys = Object.keys(lastLayer).join(",");
    if (keys !== "kind,blake3,size,sdk_schema_hash,sdk_op_counts,bmod_abi,marrow_version,urls") {
      throw new Error(`unexpected layer key order: ${keys}`);
    }
    // Tampered meta.sdk_op_counts is rejected by prepare-publish against runtime.json.
    const tampered = JSON.parse(readFileSync(metaPath, "utf8"));
    tampered.sdk_op_counts = c035;
    writeFileSync(metaPath, JSON.stringify(tampered), "utf8");
    let threwTamper = false;
    try {
      cmdPreparePublish(artDir, join(compatTmp, "pub-bad"), "0.3.4", "0xB0DCC11B2FC9317A", "linux-x86_64", rtPath);
    } catch { threwTamper = true; }
    if (!threwTamper) throw new Error("expected prepare-publish to reject tampered meta sdk_op_counts");
  } finally {
    rmSync(compatTmp, { recursive: true, force: true });
  }
  console.log("clot-ci self-test ok");
}

async function main(): Promise<void> {
  const [cmd, ...rest] = process.argv.slice(2);
  if (cmd === "self-test") {
    runSelfTest();
    return;
  }
  if (cmd === "plan") {
    let maxJobsRaw: string | undefined = process.env.MAX_JOBS;
    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i];
      if (arg === "--max-jobs") {
        if (i + 1 >= rest.length) throw new Error("usage: plan [--max-jobs <1..256>]");
        maxJobsRaw = rest[++i];
      } else if (arg.startsWith("--max-jobs=")) {
        maxJobsRaw = arg.slice("--max-jobs=".length);
      } else {
        throw new Error(`unknown plan argument '${arg}' (usage: plan [--max-jobs <1..256>])`);
      }
    }
    const maxJobs = parseMaxJobs(maxJobsRaw);
    const runtime = JSON.parse(readFileSync("runtime.json", "utf8"));
    const rt = resolveRuntimeTarget(runtime, process.env.MARROW_VERSION ?? "");
    const mods = loadRegistryMods("mods");
    const packPinned = collectOfficialPackPinnedKeys(loadRegistryPacks("packs"));
    const plan = buildPlan(
      mods,
      rt,
      (process.env.MOD_ID ?? "").trim(),
      (process.env.MOD_VERSION ?? "").trim(),
      (process.env.TARGET ?? "").trim(),
      maxJobs,
      packPinned
    );
    console.log(JSON.stringify(plan));
    return;
  }
  if (cmd === "fetch-extract") {
    if (rest.length !== 3) throw new Error("usage: fetch-extract <mod_id> <version> <out_dir>");
    await cmdFetchExtract(rest[0], rest[1], rest[2]);
    return;
  }
  if (cmd === "stage-lib-deps") {
    if (rest.length !== 3) throw new Error("usage: stage-lib-deps <mod_id> <version> <sdk_dir>");
    await cmdStageLibDeps(rest[0], rest[1], rest[2]);
    return;
  }
  if (cmd === "record") {
    if (rest.length !== 7 && rest.length !== 8) {
      throw new Error("usage: record <clot> <meta> <mod_id> <version> <target> <marrow_version> <sdk_schema_hash> [release_json]");
    }
    cmdRecord(rest[0], rest[1], rest[2], rest[3], rest[4], rest[5], rest[6], (rest[7] ?? "").trim());
    return;
  }
  if (cmd === "prepare-publish") {
    if (rest.length !== 4 && rest.length !== 5) {
      throw new Error("usage: prepare-publish <artifacts_dir> <out_dir> <marrow_version> <sdk_schema_hash> [target]");
    }
    cmdPreparePublish(rest[0], rest[1], rest[2], rest[3], (rest[4] ?? "").trim());
    return;
  }
  if (cmd === "apply") {
    if (rest.length !== 1) throw new Error("usage: apply <manifest.json>");
    cmdApply(rest[0]);
    return;
  }
  if (cmd === "fuse-policy") {
    if (rest.length !== 3) throw new Error("usage: fuse-policy <mod_id> <version> <marrow_version>");
    cmdFusePolicy(rest[0], rest[1], rest[2]);
    return;
  }
  if (cmd === "fuzz-policy") {
    if (rest.length !== 4) throw new Error("usage: fuzz-policy <mod_id> <version> <target> <marrow_version>");
    cmdFuzzPolicy(rest[0], rest[1], rest[2], rest[3]);
    return;
  }
  if (cmd === "fetch-fuzz-deps") {
    if (rest.length !== 6) {
      throw new Error("usage: fetch-fuzz-deps <mod_id> <version> <target> <marrow_version> <sdk_schema_hash> <out_dir>");
    }
    await cmdFetchFuzzDeps(rest[0], rest[1], rest[2], rest[3], rest[4], rest[5]);
    return;
  }
  if (cmd === "fuzz-check") {
    if (rest.length !== 5) {
      throw new Error("usage: fuzz-check <report_json> <exit_code> <enforce|advisory> <mod_id> <version>");
    }
    const rc = cmdFuzzCheck(rest[0], rest[1], rest[2], rest[3], rest[4]);
    if (rc !== 0) process.exit(rc);
    return;
  }
  throw new Error(`unknown subcommand '${cmd ?? ""}'`);
}

if (import.meta.main) {
  main().catch((e) => {
    console.error(`fatal: ${e?.message ?? e}`);
    process.exit(1);
  });
}
