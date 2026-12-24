#!/usr/bin/env bun
/**
 * Zero-dependency validator for MarrowMC/registry.
 *
 * Usage:
 *   bun scripts/validate.ts                    # validate all entries + self-test BLAKE3
 *   bun scripts/validate.ts --self-test        # run BLAKE3 + ZIP + policy unit checks
 *   bun scripts/validate.ts --base <git-ref> [--author <github-login>] [--fetch-new] [--json]
 *
 * Exit 0 on valid. When --json is set, prints:
 *   { "ok": true, "auto_merge_eligible": boolean, "reason": string, "checked": number }
 */
import { readdirSync, readFileSync, existsSync } from "node:fs";
import { join, basename } from "node:path";
import { execFileSync } from "node:child_process";

const ALLOWED_HOSTS = new Set(["github.com", "codeberg.org", "gitlab.com"]);
const ALLOWED_CATEGORIES = new Set(["tech", "visuals", "utility", "library"]);
const ALLOWED_SIDES = new Set(["both", "client", "server"]);
export const SOURCE_LAYER_KINDS = new Set(["code", "assets", "lang", "audio", "overrides"]);
export const CLOT_LAYER_KINDS = new Set(["clot-windows-x86_64", "clot-linux-x86_64", "clot-macos-arm64"]);
const ALLOWED_LAYER_KINDS = new Set([...SOURCE_LAYER_KINDS, ...CLOT_LAYER_KINDS]);
export const TRUSTED_CLOT_URL_PREFIX = "https://github.com/MarrowMC/registry/releases/download/";
const TRUSTED_CLOT_REDIRECT_HOSTS = new Set([
  "objects.githubusercontent.com",
  "release-assets.githubusercontent.com",
  "github-releases.githubusercontent.com",
]);
export const SDK_SCHEMA_HASH_RE = /^0x[0-9A-Fa-f]{16}$/;
export const MAX_SDK_SERVICES = 64;
export const MAX_SDK_OP_COUNT = 255;
export const MAX_BMOD_ABI = 1024;
export const MAX_COMPAT_SCHEMA_HASHES = 256;
export const MAX_CLOT_BYTES = 128 * 1024 * 1024;
const CLOT_MAGIC = "CLOTIMG1";
const CLOT_FORMAT_VERSION = 1;
const CLOT_FLAGS_LE_ALIGN64 = 1;
const CLOT_HEADER_BYTES = 64;
const CLOT_DIR_ENTRY_BYTES = 16;
const CLOT_MIN_SECTIONS = 10;
const CLOT_MAX_SECTIONS = 16;
const CLOT_HEADER_AND_DIR_BYTES = 320;
const CLOT_MOD_ENTRY_BYTES = 32;
const CLOT_SECT_MOD_TABLE = 0;
const CLOT_SECT_TOPO_ORDER = 1;
const CLOT_SECT_HOOK_TABLES = 2;
const CLOT_SECT_CAP_BITMAP = 3;
const CLOT_SECT_ASSET_VFS = 4;
const CLOT_SECT_BIN_TABLES = 5;
const CLOT_SECT_CLASS_PATCHES = 6;
const CLOT_SECT_TEX_ATLAS = 7;
const CLOT_SECT_SHADER_CACHE = 8;
const CLOT_SECT_DATA_ARENA = 9;
const CLOT_SECT_CONTENT_DEFS = 10;
const CLOT_SECT_WORLDGEN_DIMS = 15;
const FOURCC_MMET = 0x54454d4d;
const MMET_FORMAT_VERSION = 1;
const MMET_HEADER_BYTES = 48;
const ALLOWED_LICENSES = new Set([
  "MIT",
  "Apache-2.0",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "CC0-1.0",
  "Unlicense",
  "ISC",
  "Zlib",
  "MPL-2.0",
  "LGPL-3.0-only",
  "LGPL-3.0-or-later",
  "GPL-3.0-only",
  "GPL-3.0-or-later",
  "MIT / CC0-1.0",
  "MIT OR Apache-2.0",
  "MIT AND CC0-1.0",
]);
const HOST_CAPS = new Set(["Fs", "NetRaw", "Process"]);
const ID_RE = /^[a-z][a-z0-9-]{1,62}$/;
const SEMVER_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const LOGIN_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/;
const MAX_LAYER_BYTES = 128 * 1024 * 1024;
const MAX_CODE_BYTES = 64 * 1024 * 1024;
const MAX_ZIP_ENTRIES = 16384;
const MAX_ZIP_RATIO = 100;
const FORBIDDEN_EXTS = [".dll", ".so", ".dylib", ".exe", ".class", ".jar", ".wasm"];
const ALLOWED_TONEMAPS = new Set([
  "aces",
  "agx",
  "agx-punchy",
  "pbr-neutral",
  "uncharted2",
  "neutral",
  "reinhard",
  "reinhard-jodie",
]);
const ALLOWED_LOOK_BASE_PACKS = new Set([
  "complementary-reimagined", "complementary-unbound", "bsl-shaders", "photon-shader",
  "solas-shader", "bliss-shader", "makeup-ultra-fast-shaders", "rethinking-voxels",
  "mellow", "super-duper-vanilla", "insanity-shader", "astralex", "miniature-shader",
  "pastel-shaders", "nostalgia-shader", "hysteria-shaders", "potato-shaders",
  "kappa-shader", "spooklementary", "vanillaa", "i-like-vanilla", "vanilla-plus-shader",
  "visual-vibrance", "noble", "bsl-shaders-classic", "shrimple", "bloop-shaders",
  "fastpbr", "lite-shaders", "clarityshader",
  "solstice", "aetherblock", "sunlit-meadow", "neon-rain", "sumi-e", "borealis",
  "cathode-98", "ashen-hollow", "halcyon-35", "diorama", "comic-pop", "prism",
  "mirage", "flashline",
]);
const ALLOWED_LOOK_STYLES = new Set([
  "pbr", "cel-painterly", "sunlit-meadow", "neon-rain", "sumi-e", "borealis",
  "cathode-98", "ashen-hollow", "halcyon-35", "diorama", "comic-pop", "prism", "mirage",
]);
const ALLOWED_LOOK_CLOUD_MODES = new Set(["off", "blocky", "nubis", "painterly", "storm"]);
const ALLOWED_LOOK_SKY_MODES = new Set([
  "physical", "vivid", "pastel", "blood-moon", "arctic-aurora", "smog-noir", "woodblock", "desert-dust",
]);
const ALLOWED_LOOK_WATER_MODES = new Set(["realistic", "stylized", "anime", "woodblock", "iridescent", "icy"]);
const LOOK_ENUM_PARAMS: Record<string, Set<string>> = {
  tonemap: ALLOWED_TONEMAPS,
  base_pack: ALLOWED_LOOK_BASE_PACKS,
  style: ALLOWED_LOOK_STYLES,
  cloud_mode: ALLOWED_LOOK_CLOUD_MODES,
  sky_mode: ALLOWED_LOOK_SKY_MODES,
  water_mode: ALLOWED_LOOK_WATER_MODES,
};
// Bounds mirror packages/engine/gpu/shader_looks.blood in MarrowMC/marrow.
const LOOK_PARAM_BOUNDS: Record<string, [number, number]> = {
  warmth: [-0.8, 0.8],
  exposure: [0.5, 2.0],
  bloom: [0.0, 1.5],
  contrast: [0.7, 1.5],
  saturation: [0.0, 1.8],
  fog: [0.0, 1.5],
  vignette: [0.0, 1.0],
  clouds: [0.0, 2.0],
  godrays: [0.0, 1.0],
  ao: [0.0, 2.0],
  shadows: [0.0, 1.0],
  aurora: [0.0, 2.0],
  wetness: [-1.0, 1.0],
  outline: [0.0, 2.0],
  halation: [0.0, 2.0],
  grain: [0.0, 2.0],
  iridescence: [0.0, 2.0],
  heat_haze: [0.0, 2.0],
  tilt_shift: [0.0, 1.0],
  sharpen: [0.0, 2.0],
  colored_light: [0.0, 3.0],
  emissive: [0.0, 3.0],
};
// Gate full native shader packs until the Vulkan/Metal bloodstream-v1 format is locked.
const NATIVE_SHADER_PACKS_OPEN = false;

export function isLegacyIrisShaderPath(name: string): boolean {
  const lower = name.toLowerCase();
  const base = lower.slice(lower.lastIndexOf("/") + 1);
  if (base === "shaders.properties" || base === "block.properties" || base === "entity.properties") return true;
  if (/^(gbuffers_[a-z0-9_]+|composited*|deferredd*|final|shadow|shadowcompd*|prepared*).(vsh|fsh|gsh|csh)$/.test(base)) {
    return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Minimal, exact BLAKE3-256 (standard unkeyed mode, zero dependencies)
// ---------------------------------------------------------------------------
const IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);
const MSG_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const CHUNK_START = 1;
const CHUNK_END = 2;
const PARENT = 4;
const ROOT = 8;

function rotr(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

function g(s: Uint32Array, a: number, b: number, c: number, d: number, mx: number, my: number): void {
  s[a] = (s[a] + s[b] + mx) | 0;
  s[d] = rotr(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) | 0;
  s[b] = rotr(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b] + my) | 0;
  s[d] = rotr(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) | 0;
  s[b] = rotr(s[b] ^ s[c], 7);
}

function round(s: Uint32Array, m: Uint32Array): void {
  g(s, 0, 4, 8, 12, m[0], m[1]);
  g(s, 1, 5, 9, 13, m[2], m[3]);
  g(s, 2, 6, 10, 14, m[4], m[5]);
  g(s, 3, 7, 11, 15, m[6], m[7]);
  g(s, 0, 5, 10, 15, m[8], m[9]);
  g(s, 1, 6, 11, 12, m[10], m[11]);
  g(s, 2, 7, 8, 13, m[12], m[13]);
  g(s, 3, 4, 9, 14, m[14], m[15]);
}

function compress(
  cv: Uint32Array,
  block: Uint32Array,
  counter: number,
  blockLen: number,
  flags: number
): Uint32Array {
  const s = new Uint32Array(16);
  for (let i = 0; i < 8; i++) s[i] = cv[i];
  s[8] = IV[0]; s[9] = IV[1]; s[10] = IV[2]; s[11] = IV[3];
  s[12] = counter >>> 0;
  s[13] = Math.floor(counter / 0x100000000) >>> 0;
  s[14] = blockLen >>> 0;
  s[15] = flags >>> 0;
  const m = new Uint32Array(block);
  const tmp = new Uint32Array(16);
  for (let r = 0; r < 7; r++) {
    round(s, m);
    if (r < 6) {
      for (let i = 0; i < 16; i++) tmp[i] = m[MSG_PERM[i]];
      m.set(tmp);
    }
  }
  for (let i = 0; i < 8; i++) {
    s[i] ^= s[i + 8];
    s[i + 8] ^= cv[i];
  }
  return s;
}

function wordsFromBytes(buf: Uint8Array, off: number, len: number): Uint32Array {
  const w = new Uint32Array(16);
  for (let i = 0; i < len; i++) {
    w[i >> 2] |= buf[off + i] << ((i & 3) * 8);
  }
  return w;
}

interface B3Out {
  cv: Uint32Array;
  block: Uint32Array;
  counter: number;
  blockLen: number;
  flags: number;
}

function chunkOutput(input: Uint8Array, off: number, len: number, counter: number): B3Out {
  let cv = new Uint32Array(IV);
  let pos = 0;
  let blocks = 0;
  while (len - pos > 64) {
    const bw = wordsFromBytes(input, off + pos, 64);
    cv = compress(cv, bw, counter, 64, blocks === 0 ? CHUNK_START : 0).subarray(0, 8);
    pos += 64;
    blocks++;
  }
  const rem = len - pos;
  const bw = wordsFromBytes(input, off + pos, rem);
  const flags = (blocks === 0 ? CHUNK_START : 0) | CHUNK_END;
  return { cv, block: bw, counter, blockLen: rem, flags };
}

function parentOutput(left: Uint32Array, right: Uint32Array): B3Out {
  const block = new Uint32Array(16);
  block.set(left, 0);
  block.set(right, 8);
  return { cv: IV, block, counter: 0, blockLen: 64, flags: PARENT };
}

function chainingValue(o: B3Out): Uint32Array {
  return compress(o.cv, o.block, o.counter, o.blockLen, o.flags).subarray(0, 8);
}

export function blake3Hex(input: Uint8Array): string {
  const stack: Uint32Array[] = [];
  let pos = 0;
  let chunkIdx = 0;
  while (input.length - pos > 1024) {
    let newCv = chainingValue(chunkOutput(input, pos, 1024, chunkIdx));
    let total = chunkIdx + 1;
    while ((total & 1) === 0) {
      newCv = chainingValue(parentOutput(stack.pop()!, newCv));
      total >>>= 1;
    }
    stack.push(newCv);
    pos += 1024;
    chunkIdx++;
  }
  let out = chunkOutput(input, pos, input.length - pos, chunkIdx);
  while (stack.length > 0) {
    out = parentOutput(stack.pop()!, chainingValue(out));
  }
  const root = compress(out.cv, out.block, 0, out.blockLen, out.flags | ROOT);
  let hex = "";
  for (let i = 0; i < 8; i++) {
    const w = root[i];
    for (let b = 0; b < 4; b++) {
      hex += ((w >>> (b * 8)) & 0xff).toString(16).padStart(2, "0");
    }
  }
  return hex;
}

// ---------------------------------------------------------------------------
// ZIP Central Directory safety scan (no extraction, no execution)
// ---------------------------------------------------------------------------
export function hasForbiddenBinaryExt(name: string): boolean {
  const trimmed = name.replace(/[. ]+$/, "").toLowerCase();
  for (const ext of FORBIDDEN_EXTS) {
    if (trimmed.endsWith(ext)) return true;
  }
  const base = trimmed.slice(trimmed.lastIndexOf("/") + 1);
  return /\.so\.\d+(?:\.\d+)*$/.test(base);
}

export function scanZipSafety(buf: Uint8Array, requireManifest: boolean): string[] {
  const errs: string[] = [];
  if (buf.length < 22) return ["archive too small to be a ZIP"];
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let eocd = -1;
  const minOff = Math.max(0, buf.length - 65557);
  for (let i = buf.length - 22; i >= minOff; i--) {
    if (dv.getUint32(i, true) === 0x06054b50) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) return ["missing ZIP end-of-central-directory record"];
  const count = dv.getUint16(eocd + 10, true);
  const cdOff = dv.getUint32(eocd + 16, true);
  if (count > MAX_ZIP_ENTRIES) return [`too many ZIP entries (${count} > ${MAX_ZIP_ENTRIES})`];
  if (cdOff >= buf.length) return ["invalid ZIP central directory offset"];

  let pos = cdOff;
  let totalUncomp = 0;
  let sawManifest = false;
  const dec = new TextDecoder("utf-8", { fatal: true });
  for (let i = 0; i < count; i++) {
    if (pos + 46 > buf.length || dv.getUint32(pos, true) !== 0x02014b50) {
      errs.push(`corrupt ZIP central directory header at entry ${i}`);
      break;
    }
    const flags = dv.getUint16(pos + 8, true);
    const method = dv.getUint16(pos + 10, true);
    const compSize = dv.getUint32(pos + 20, true);
    const uncompSize = dv.getUint32(pos + 24, true);
    const nameLen = dv.getUint16(pos + 28, true);
    const extraLen = dv.getUint16(pos + 30, true);
    const commentLen = dv.getUint16(pos + 32, true);
    const extAttrs = dv.getUint32(pos + 38, true);
    if (flags & 0x0001) errs.push(`encrypted ZIP entry ${i} is not allowed`);
    if (method !== 0 && method !== 8) errs.push(`unsupported ZIP method ${method} at entry ${i}`);
    const unixMode = (extAttrs >>> 16) & 0xf000;
    if (unixMode === 0xa000) errs.push(`symlink ZIP entry ${i} is not allowed`);
    if (pos + 46 + nameLen > buf.length) {
      errs.push(`truncated ZIP filename at entry ${i}`);
      break;
    }
    let name = "";
    try {
      name = dec.decode(buf.subarray(pos + 46, pos + 46 + nameLen));
    } catch {
      errs.push(`non-UTF-8 ZIP filename at entry ${i}`);
      break;
    }
    if (
      name.startsWith("/") ||
      name.includes("\\") ||
      name.includes(":") ||
      name.includes("\0") ||
      name.split("/").some((s) => s === ".." || s === ".")
    ) {
      errs.push(`unsafe ZIP path: ${name}`);
    }
    if (hasForbiddenBinaryExt(name)) {
      errs.push(`forbidden binary in archive (source-only policy): ${name}`);
    }
    if (compSize > 0 && uncompSize > compSize * MAX_ZIP_RATIO) {
      errs.push(`ZIP expansion ratio exceeds ${MAX_ZIP_RATIO}x: ${name}`);
    }
    totalUncomp += uncompSize;
    if (totalUncomp > MAX_LAYER_BYTES * 2) {
      errs.push(`ZIP total uncompressed size exceeds cap`);
      break;
    }
    if (name === "marrow.blood") sawManifest = true;
    pos += 46 + nameLen + extraLen + commentLen;
  }
  if (requireManifest && !sawManifest) {
    errs.push("code layer is missing root marrow.blood");
  }
  return errs;
}

// ---------------------------------------------------------------------------
// .clot binary header, section table, digest, and metadata check (no execution)
// ---------------------------------------------------------------------------
export interface ClotScanOptions {
  expectedModId?: string;
  expectedVersion?: string;
  expectedSdkSchemaHash?: string;
  expectedBmodAbi?: number;
}

function alignUp64(n: number): number {
  const rem = n % 64;
  return rem === 0 ? n : n + (64 - rem);
}

function clotDirEntryLayoutOk(
  sectIdx: number,
  off: number,
  elemCount: number,
  byteLen: number,
  headerModCount: number,
  total: number
): boolean {
  if (off % 64 !== 0) return false;
  if (byteLen === 0) {
    if (elemCount !== 0 || (off !== 0 && (off < CLOT_HEADER_AND_DIR_BYTES || off > total))) {
      return false;
    }
  } else if (
    off < CLOT_HEADER_AND_DIR_BYTES ||
    off > total ||
    byteLen > total - off ||
    (elemCount === 0 && !(sectIdx >= CLOT_SECT_CONTENT_DEFS && sectIdx <= CLOT_SECT_WORLDGEN_DIMS))
  ) {
    return false;
  }
  if (sectIdx === CLOT_SECT_MOD_TABLE) {
    return elemCount === headerModCount && elemCount * CLOT_MOD_ENTRY_BYTES === byteLen;
  }
  if (sectIdx === CLOT_SECT_TOPO_ORDER) {
    return elemCount * 2 === byteLen;
  }
  if (sectIdx === CLOT_SECT_HOOK_TABLES) {
    if (byteLen === 0) return elemCount === 0;
    const hdrBytes = elemCount * 8;
    return elemCount >= 20 && elemCount <= 64 && byteLen >= hdrBytes && (byteLen - hdrBytes) % 2 === 0;
  }
  if (sectIdx === CLOT_SECT_CAP_BITMAP) {
    return elemCount === headerModCount && elemCount * 8 === byteLen;
  }
  if (sectIdx === CLOT_SECT_ASSET_VFS) {
    return elemCount * 32 === byteLen;
  }
  if (sectIdx === CLOT_SECT_BIN_TABLES) {
    return byteLen === 0 || elemCount > 0;
  }
  if (sectIdx === CLOT_SECT_CLASS_PATCHES) {
    return elemCount * 28 === byteLen;
  }
  if (sectIdx === CLOT_SECT_TEX_ATLAS) {
    return elemCount * 24 === byteLen;
  }
  if (sectIdx === CLOT_SECT_SHADER_CACHE) {
    return elemCount * 28 === byteLen;
  }
  if (sectIdx === CLOT_SECT_DATA_ARENA) {
    return byteLen % 64 === 0 && (byteLen === 0 || elemCount > 0);
  }
  return sectIdx >= CLOT_SECT_CONTENT_DEFS && sectIdx <= CLOT_SECT_WORLDGEN_DIMS;
}

export function scanClotBinary(buf: Uint8Array, opts: ClotScanOptions = {}): string[] {
  if (buf.length > MAX_CLOT_BYTES) {
    return [`.clot exceeds maximum size (${buf.length} > ${MAX_CLOT_BYTES})`];
  }
  if (buf.length < 8) return [".clot truncated: shorter than 8-byte magic"];
  for (let i = 0; i < 8; i++) {
    if (buf[i] !== CLOT_MAGIC.charCodeAt(i)) {
      return [".clot bad magic (expected CLOTIMG1)"];
    }
  }
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  if (buf.length < 12) return [".clot truncated: missing format version"];
  const ver = dv.getUint32(8, true);
  if (ver !== CLOT_FORMAT_VERSION) {
    return [`.clot unsupported format version ${ver} (expected ${CLOT_FORMAT_VERSION})`];
  }
  if (buf.length < CLOT_HEADER_AND_DIR_BYTES) {
    return [`.clot truncated: ${buf.length} bytes (need at least ${CLOT_HEADER_AND_DIR_BYTES})`];
  }
  const flags = dv.getUint32(12, true);
  if (flags !== CLOT_FLAGS_LE_ALIGN64) {
    return [`.clot unsupported header flags ${flags} (expected ${CLOT_FLAGS_LE_ALIGN64})`];
  }
  const totalBig = dv.getBigUint64(16, true);
  if (totalBig < BigInt(CLOT_HEADER_AND_DIR_BYTES) || (totalBig & 63n) !== 0n) {
    return [`.clot invalid total_bytes ${totalBig.toString()} (must be >= 320 and 64-byte aligned)`];
  }
  if (totalBig > BigInt(buf.length)) {
    return [`.clot truncated: header declares ${totalBig.toString()} bytes, got ${buf.length}`];
  }
  if (totalBig !== BigInt(buf.length)) {
    return [`.clot trailing bytes: header declares ${totalBig.toString()} bytes, got ${buf.length}`];
  }
  const total = Number(totalBig);
  const modCount = dv.getUint32(24, true);
  const sectCount = dv.getUint32(28, true);
  if (sectCount < CLOT_MIN_SECTIONS || sectCount > CLOT_MAX_SECTIONS) {
    return [`.clot section_count ${sectCount} out of range (${CLOT_MIN_SECTIONS}..${CLOT_MAX_SECTIONS})`];
  }

  const starts = new Array<number>(CLOT_MAX_SECTIONS).fill(0);
  const ends = new Array<number>(CLOT_MAX_SECTIONS).fill(0);
  const offs = new Array<number>(CLOT_MAX_SECTIONS).fill(0);
  const lens = new Array<number>(CLOT_MAX_SECTIONS).fill(0);

  for (let i = 0; i < CLOT_MAX_SECTIONS; i++) {
    const base = CLOT_HEADER_BYTES + i * CLOT_DIR_ENTRY_BYTES;
    const offG = dv.getUint32(base, true);
    const elemCount = dv.getUint32(base + 4, true);
    const byteLenBig = dv.getBigUint64(base + 8, true);
    if (i >= sectCount) {
      if (offG !== 0 || elemCount !== 0 || byteLenBig !== 0n) {
        return [`.clot reserved section slot ${i} must be zeroed`];
      }
      continue;
    }
    if (byteLenBig > BigInt(total)) {
      return [`.clot section ${i} length exceeds total_bytes`];
    }
    const off = offG * 64;
    const byteLen = Number(byteLenBig);
    if (!clotDirEntryLayoutOk(i, off, elemCount, byteLen, modCount, total)) {
      return [`.clot section ${i} has invalid offset, stride, or bounds`];
    }
    offs[i] = off;
    lens[i] = byteLen;
    if (byteLen > 0) {
      const paddedEnd = alignUp64(off + byteLen);
      if (paddedEnd > total) {
        return [`.clot section ${i} padded end exceeds total_bytes`];
      }
      for (let j = 0; j < i; j++) {
        if (ends[j] > 0 && off < ends[j] && starts[j] < paddedEnd) {
          return [`.clot section ${i} overlaps section ${j}`];
        }
      }
      starts[i] = off;
      ends[i] = paddedEnd;
    }
  }

  // Verify embedded BLAKE3-256 digest over header[0..32] + image[64..total].
  let wantDigest = "";
  for (let i = 32; i < 64; i++) wantDigest += buf[i].toString(16).padStart(2, "0");
  const digestInput = new Uint8Array(total - 32);
  digestInput.set(buf.subarray(0, 32), 0);
  digestInput.set(buf.subarray(64, total), 32);
  const gotDigest = blake3Hex(digestInput);
  if (gotDigest !== wantDigest) {
    return [`.clot embedded header digest mismatch (expected ${wantDigest}, got ${gotDigest})`];
  }

  const errs: string[] = [];
  if (modCount === 0) {
    errs.push(".clot contains zero mods in SECT_MOD_TABLE");
    return errs;
  }

  // Inspect SECT_MOD_TABLE records against SECT_DATA_ARENA (strict UTF-8, no execution).
  const modOff = offs[CLOT_SECT_MOD_TABLE];
  const arenaOff = offs[CLOT_SECT_DATA_ARENA];
  const arenaLen = lens[CLOT_SECT_DATA_ARENA];
  const dec = new TextDecoder("utf-8", { fatal: true });
  let matchedMod = false;
  let matchedVer: string | null = null;
  for (let i = 0; i < modCount; i++) {
    const rec = modOff + i * CLOT_MOD_ENTRY_BYTES;
    const idOff = dv.getUint32(rec, true);
    const idLen = dv.getUint16(rec + 4, true);
    const verOff = dv.getUint32(rec + 8, true);
    const verLen = dv.getUint32(rec + 12, true);
    if (idOff > arenaLen || idLen > arenaLen - idOff) {
      errs.push(`.clot mod record ${i} id slice out of SECT_DATA_ARENA bounds`);
      continue;
    }
    if (verOff > arenaLen || verLen > arenaLen - verOff) {
      errs.push(`.clot mod record ${i} version slice out of SECT_DATA_ARENA bounds`);
      continue;
    }
    let id = "";
    let mver = "";
    try {
      id = dec.decode(buf.subarray(arenaOff + idOff, arenaOff + idOff + idLen));
      mver = dec.decode(buf.subarray(arenaOff + verOff, arenaOff + verOff + verLen));
    } catch {
      errs.push(`.clot mod record ${i} has non-UTF-8 id or version`);
      continue;
    }
    if (opts.expectedModId && id === opts.expectedModId) {
      matchedMod = true;
      matchedVer = mver;
    }
  }
  if (opts.expectedModId && !matchedMod) {
    errs.push(`.clot SECT_MOD_TABLE does not contain expected mod id '${opts.expectedModId}'`);
  } else if (opts.expectedModId && opts.expectedVersion && matchedVer !== opts.expectedVersion) {
    errs.push(`.clot mod '${opts.expectedModId}' version mismatch (expected '${opts.expectedVersion}', got '${matchedVer}')`);
  }

  // If SECT_BIN_TABLES carries an MMET metadata subtable, verify its format and sdk_schema_hash.
  const binOff = offs[CLOT_SECT_BIN_TABLES];
  const binLen = lens[CLOT_SECT_BIN_TABLES];
  if (binLen >= 16) {
    const subCount = dv.getUint32(binOff, true);
    if (subCount > 0 && subCount <= 1024 && subCount * 16 <= binLen - 16) {
      for (let i = 0; i < subCount; i++) {
        const e = binOff + 16 + i * 16;
        if (dv.getUint32(e, true) !== FOURCC_MMET) continue;
        const sOff = dv.getUint32(e + 4, true);
        const sLen = dv.getUint32(e + 8, true);
        if (sOff > binLen || sLen > binLen - sOff || sLen < MMET_HEADER_BYTES) {
          errs.push(".clot MMET subtable is truncated or out of bounds");
          break;
        }
        const mBase = binOff + sOff;
        if (dv.getUint32(mBase, true) !== FOURCC_MMET || dv.getUint32(mBase + 4, true) !== MMET_FORMAT_VERSION) {
          errs.push(".clot MMET subtable has invalid magic or format version");
          break;
        }
        const mmetBmodAbi = dv.getUint32(mBase + 12, true);
        if (opts.expectedBmodAbi !== undefined && mmetBmodAbi !== opts.expectedBmodAbi) {
          errs.push(`.clot MMET bmod_abi mismatch (expected ${opts.expectedBmodAbi}, got ${mmetBmodAbi})`);
        }
        const mmetHash = "0x" + dv.getBigUint64(mBase + 24, true).toString(16).padStart(16, "0");
        if (opts.expectedSdkSchemaHash && mmetHash.toLowerCase() !== opts.expectedSdkSchemaHash.toLowerCase()) {
          errs.push(`.clot MMET sdk_schema_hash mismatch (expected ${opts.expectedSdkSchemaHash}, got ${mmetHash})`);
        }
        break;
      }
    }
  }
  return errs;
}

// ---------------------------------------------------------------------------
// Schema & policy checks
// ---------------------------------------------------------------------------
export function isValidSdkOpCounts(raw: unknown): raw is number[] {
  return (
    Array.isArray(raw) &&
    raw.length >= 1 &&
    raw.length <= MAX_SDK_SERVICES &&
    raw.every((n) => typeof n === "number" && Number.isInteger(n) && n >= 0 && n <= MAX_SDK_OP_COUNT)
  );
}

export function isValidBmodAbi(raw: unknown): raw is number {
  return typeof raw === "number" && Number.isInteger(raw) && raw >= 1 && raw <= MAX_BMOD_ABI;
}

export function isValidCompatSchemaHashes(raw: unknown): raw is string[] {
  if (!Array.isArray(raw) || raw.length > MAX_COMPAT_SCHEMA_HASHES) return false;
  const seen = new Set<string>();
  for (const h of raw) {
    if (typeof h !== "string" || !SDK_SCHEMA_HASH_RE.test(h)) return false;
    const low = h.toLowerCase();
    if (low === "0x0000000000000000" || seen.has(low)) return false;
    seen.add(low);
  }
  return true;
}

export function isAllowedDownloadUrl(raw: unknown): boolean {
  if (typeof raw !== "string") return false;
  try {
    const u = new URL(raw);
    return u.protocol === "https:" && !u.username && !u.password && ALLOWED_HOSTS.has(u.hostname.toLowerCase());
  } catch {
    return false;
  }
}

export function isTrustedClotUrl(raw: unknown): boolean {
  if (typeof raw !== "string") return false;
  if (!raw.startsWith(TRUSTED_CLOT_URL_PREFIX)) return false;
  if (raw.includes("?") || raw.includes("#") || raw.includes("\\") || raw.includes("..") || raw.includes("%")) {
    return false;
  }
  for (let i = 0; i < raw.length; i++) {
    const c = raw.charCodeAt(i);
    if (c <= 0x20 || c === 0x7f) return false;
  }
  try {
    const u = new URL(raw);
    if (u.protocol !== "https:" || u.hostname !== "github.com" || u.port || u.username || u.password) return false;
    if (u.search || u.hash || u.href !== raw) return false;
  } catch {
    return false;
  }
  const rest = raw.slice(TRUSTED_CLOT_URL_PREFIX.length);
  const parts = rest.split("/");
  if (parts.length !== 2) return false;
  const [tag, file] = parts;
  if (!tag || !file || tag === "." || file === ".") return false;
  return file.endsWith(".clot");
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

function isHttpsUrl(raw: unknown): boolean {
  if (typeof raw !== "string") return false;
  try {
    const u = new URL(raw);
    return u.protocol === "https:" && !u.username && !u.password;
  } catch {
    return false;
  }
}

function validateOwners(owners: unknown, ctx: string, errs: string[]): void {
  if (!Array.isArray(owners) || owners.length === 0) {
    errs.push(`${ctx}: owners must be a non-empty array of GitHub usernames`);
    return;
  }
  for (const o of owners) {
    if (typeof o !== "string" || !LOGIN_RE.test(o)) {
      errs.push(`${ctx}: invalid GitHub username in owners: ${String(o)}`);
    }
  }
}

export function validateMod(obj: any, fileId: string, errs: string[]): void {
  const ctx = `mods/${fileId}.json`;
  if (!obj || typeof obj !== "object") { errs.push(`${ctx}: must be a JSON object`); return; }
  if (obj.schema !== 1) errs.push(`${ctx}: schema must be 1`);
  if (obj.id !== fileId || !ID_RE.test(obj.id)) errs.push(`${ctx}: id must match filename and ${ID_RE}`);
  if (typeof obj.name !== "string" || obj.name.trim().length < 2 || obj.name.length > 64) {
    errs.push(`${ctx}: name must be 2..64 chars`);
  }
  if (typeof obj.summary !== "string" || obj.summary.trim().length < 8 || obj.summary.length > 160) {
    errs.push(`${ctx}: summary must be 8..160 chars`);
  }
  if (!ALLOWED_CATEGORIES.has(obj.category)) errs.push(`${ctx}: invalid category '${obj.category}'`);
  if (!ALLOWED_SIDES.has(obj.side)) errs.push(`${ctx}: invalid side '${obj.side}'`);
  if (!ALLOWED_LICENSES.has(obj.license)) errs.push(`${ctx}: unsupported SPDX license '${obj.license}'`);
  if (typeof obj.author !== "string" || !obj.author.trim()) errs.push(`${ctx}: missing author`);
  if (typeof obj.official !== "boolean") errs.push(`${ctx}: official must be boolean`);
  if (typeof obj.needs_pc_access !== "boolean") errs.push(`${ctx}: needs_pc_access must be boolean`);
  if (!isAllowedDownloadUrl(obj.repo)) errs.push(`${ctx}: repo must be an HTTPS URL on github.com, codeberg.org, or gitlab.com`);
  if (obj.cover !== undefined && obj.cover !== null && !isHttpsUrl(obj.cover)) {
    errs.push(`${ctx}: cover must be an HTTPS URL or null`);
  }
  validateOwners(obj.owners, ctx, errs);
  if (!Array.isArray(obj.versions)) { errs.push(`${ctx}: versions must be an array`); return; }

  const seen = new Set<string>();
  for (const v of obj.versions) {
    const vc = `${ctx}@${v?.version}`;
    if (!v || typeof v !== "object") { errs.push(`${ctx}: invalid version entry`); continue; }
    if (typeof v.version !== "string" || !SEMVER_RE.test(v.version)) errs.push(`${vc}: invalid semver`);
    if (seen.has(v.version)) errs.push(`${vc}: duplicate version`);
    seen.add(v.version);
    if (typeof v.mc !== "string" || !v.mc.trim()) errs.push(`${vc}: missing mc version`);
    if (typeof v.released !== "string" || !DATE_RE.test(v.released)) errs.push(`${vc}: released must be YYYY-MM-DD`);
    if (v.yanked !== undefined && typeof v.yanked !== "boolean") errs.push(`${vc}: yanked must be boolean`);
    if (!Array.isArray(v.caps) || v.caps.some((c: unknown) => typeof c !== "string")) {
      errs.push(`${vc}: caps must be an array of strings`);
    } else if (v.caps.some((c: string) => HOST_CAPS.has(c)) && !v.needs_pc_access) {
      errs.push(`${vc}: declares host capability (Fs/NetRaw/Process) so needs_pc_access must be true`);
    }
    let versionSdkHash = "";
    if (v.sdk_schema_hash !== undefined) {
      if (typeof v.sdk_schema_hash !== "string" || !SDK_SCHEMA_HASH_RE.test(v.sdk_schema_hash)) {
        errs.push(`${vc}: sdk_schema_hash must match 0x followed by 16 hex digits`);
      } else {
        versionSdkHash = v.sdk_schema_hash;
      }
    }
    if (!Array.isArray(v.layers) || v.layers.length === 0) {
      errs.push(`${vc}: layers must be a non-empty array`);
      continue;
    }
    let hasCode = false;
    const seenClot = new Set<string>();
    for (const l of v.layers) {
      const isClot = typeof l?.kind === "string" && CLOT_LAYER_KINDS.has(l.kind);
      if (!ALLOWED_LAYER_KINDS.has(l?.kind)) errs.push(`${vc}: invalid layer kind '${l?.kind}'`);
      if (l?.kind === "code") hasCode = true;
      if (typeof l?.blake3 !== "string" || !HEX64_RE.test(l.blake3)) {
        errs.push(`${vc}: layer blake3 must be 64 lowercase hex chars`);
      }
      const cap = l?.kind === "code" ? MAX_CODE_BYTES : isClot ? MAX_CLOT_BYTES : MAX_LAYER_BYTES;
      if (!Number.isSafeInteger(l?.size) || l.size <= 0 || l.size > cap) {
        errs.push(`${vc}: layer size must be 1..${cap}`);
      }
      if (isClot) {
        if (!Array.isArray(l?.urls) || l.urls.length === 0 || !l.urls.every(isTrustedClotUrl)) {
          errs.push(
            `${vc}: clot layer '${l.kind}' urls must be non-empty HTTPS URLs starting with ${TRUSTED_CLOT_URL_PREFIX} (registry CI is the only trusted builder; no '..', query, or fragment)`
          );
        }
        let layerSdkHash = "";
        let layerSdkInvalid = false;
        if (l.sdk_schema_hash !== undefined) {
          if (typeof l.sdk_schema_hash !== "string" || !SDK_SCHEMA_HASH_RE.test(l.sdk_schema_hash)) {
            errs.push(`${vc}: clot layer '${l.kind}' sdk_schema_hash must match 0x followed by 16 hex digits`);
            layerSdkInvalid = true;
          } else {
            layerSdkHash = l.sdk_schema_hash;
          }
        }
        if (l.sdk_op_counts !== undefined && !isValidSdkOpCounts(l.sdk_op_counts)) {
          errs.push(`${vc}: clot layer '${l.kind}' sdk_op_counts must be an array of 1..${MAX_SDK_SERVICES} integers in 0..${MAX_SDK_OP_COUNT}`);
        }
        if (l.bmod_abi !== undefined && !isValidBmodAbi(l.bmod_abi)) {
          errs.push(`${vc}: clot layer '${l.kind}' bmod_abi must be an integer in 1..${MAX_BMOD_ABI}`);
        }
        if (l.marrow_version !== undefined && (typeof l.marrow_version !== "string" || !SEMVER_RE.test(l.marrow_version))) {
          errs.push(`${vc}: clot layer '${l.kind}' marrow_version must be valid semver`);
        }
        const effectiveHash = layerSdkHash || (layerSdkInvalid ? "" : versionSdkHash);
        if (!effectiveHash) {
          if (!layerSdkInvalid) {
            errs.push(`${vc}: clot layer '${l.kind}' requires sdk_schema_hash on the layer or version`);
          }
        } else {
          const key = `${l.kind}:${effectiveHash.toLowerCase()}`;
          if (seenClot.has(key)) {
            errs.push(`${vc}: duplicate clot layer for (${l.kind}, ${effectiveHash})`);
          }
          seenClot.add(key);
        }
      } else {
        if (
          l?.sdk_schema_hash !== undefined ||
          l?.sdk_op_counts !== undefined ||
          l?.bmod_abi !== undefined ||
          l?.marrow_version !== undefined
        ) {
          errs.push(`${vc}: only clot-* layers may set sdk_schema_hash, sdk_op_counts, bmod_abi, or marrow_version`);
        }
        if (!Array.isArray(l?.urls) || l.urls.length === 0 || !l.urls.every(isAllowedDownloadUrl)) {
          errs.push(`${vc}: layer urls must be non-empty HTTPS URLs on github.com, codeberg.org, or gitlab.com`);
        }
      }
    }
    if (!hasCode) errs.push(`${vc}: must include a 'code' layer`);
  }
}

function validateLookParams(params: any, ctx: string, errs: string[]): void {
  if (!params || typeof params !== "object" || Array.isArray(params)) {
    errs.push(`${ctx}: params must be an object`);
    return;
  }
  for (const [k, val] of Object.entries(params)) {
    const enumSet = LOOK_ENUM_PARAMS[k];
    if (enumSet) {
      if (typeof val !== "string" || !enumSet.has(val)) {
        errs.push(`${ctx}: invalid ${k} '${String(val)}'`);
      }
      continue;
    }
    const bounds = LOOK_PARAM_BOUNDS[k];
    if (!bounds) {
      errs.push(`${ctx}: unknown look param '${k}'`);
      continue;
    }
    if (typeof val !== "number" || !Number.isFinite(val) || val < bounds[0] || val > bounds[1]) {
      errs.push(`${ctx}: param '${k}' must be a finite number in [${bounds[0]}, ${bounds[1]}]`);
    }
  }
}

function validateShader(obj: any, fileId: string, errs: string[]): void {
  const ctx = `shaders/${fileId}.json`;
  if (!obj || typeof obj !== "object") { errs.push(`${ctx}: must be a JSON object`); return; }
  if (obj.schema !== 1) errs.push(`${ctx}: schema must be 1`);
  if (obj.id !== fileId || !ID_RE.test(obj.id)) errs.push(`${ctx}: id must match filename and ${ID_RE}`);
  if (typeof obj.name !== "string" || obj.name.trim().length < 2 || obj.name.length > 64) {
    errs.push(`${ctx}: name must be 2..64 chars`);
  }
  if (typeof obj.summary !== "string" || obj.summary.trim().length < 8 || obj.summary.length > 160) {
    errs.push(`${ctx}: summary must be 8..160 chars`);
  }
  if (obj.kind !== "look" && obj.kind !== "pack") {
    errs.push(`${ctx}: kind must be 'look' or 'pack'`);
  }
  if (obj.kind === "pack" && !NATIVE_SHADER_PACKS_OPEN) {
    errs.push(`${ctx}: full native shader packs (bloodstream-v1) are not open yet; submit a 'look' for now`);
  }
  if (typeof obj.author !== "string" || !obj.author.trim()) errs.push(`${ctx}: missing author`);
  if (typeof obj.official !== "boolean") errs.push(`${ctx}: official must be boolean`);
  if (!ALLOWED_LICENSES.has(obj.license)) errs.push(`${ctx}: unsupported SPDX license '${obj.license}'`);
  if (obj.requires !== "bloodstream") errs.push(`${ctx}: requires must be 'bloodstream'`);
  if (obj.before !== undefined && obj.before !== null && !isHttpsUrl(obj.before)) {
    errs.push(`${ctx}: before must be an HTTPS URL or null`);
  }
  if (obj.after !== undefined && obj.after !== null && !isHttpsUrl(obj.after)) {
    errs.push(`${ctx}: after must be an HTTPS URL or null`);
  }
  validateOwners(obj.owners, ctx, errs);
  if (!Array.isArray(obj.versions) || obj.versions.length === 0) {
    errs.push(`${ctx}: versions must be a non-empty array`);
    return;
  }
  const seen = new Set<string>();
  for (const v of obj.versions) {
    const vc = `${ctx}@${v?.version}`;
    if (typeof v?.version !== "string" || !SEMVER_RE.test(v.version)) errs.push(`${vc}: invalid semver`);
    if (seen.has(v.version)) errs.push(`${vc}: duplicate version`);
    seen.add(v.version);
    if (typeof v.released !== "string" || !DATE_RE.test(v.released)) errs.push(`${vc}: released must be YYYY-MM-DD`);
    if (obj.kind === "look") {
      if (v.layers !== undefined) errs.push(`${vc}: looks are pure inline params and cannot have external layers`);
      validateLookParams(v.params, vc, errs);
    } else if (obj.kind === "pack") {
      if (v.format !== "bloodstream-v1") errs.push(`${vc}: shader pack format must be 'bloodstream-v1' (no legacy Iris/OptiFine zips)`);
    }
  }
}

function validatePack(obj: any, fileId: string, modIds: Set<string>, shaderIds: Set<string>, errs: string[]): void {
  const ctx = `packs/${fileId}.json`;
  if (!obj || typeof obj !== "object") { errs.push(`${ctx}: must be a JSON object`); return; }
  if (obj.schema !== 1) errs.push(`${ctx}: schema must be 1`);
  if (obj.id !== fileId || !ID_RE.test(obj.id)) errs.push(`${ctx}: id must match filename and ${ID_RE}`);
  if (typeof obj.name !== "string" || obj.name.trim().length < 2 || obj.name.length > 64) {
    errs.push(`${ctx}: name must be 2..64 chars`);
  }
  if (typeof obj.summary !== "string" || obj.summary.trim().length < 8 || obj.summary.length > 160) {
    errs.push(`${ctx}: summary must be 8..160 chars`);
  }
  if (typeof obj.author !== "string" || !obj.author.trim()) errs.push(`${ctx}: missing author`);
  if (typeof obj.official !== "boolean") errs.push(`${ctx}: official must be boolean`);
  if (typeof obj.mc !== "string" || !obj.mc.trim()) errs.push(`${ctx}: missing mc`);
  if (obj.banner !== undefined && obj.banner !== null && !isHttpsUrl(obj.banner)) {
    errs.push(`${ctx}: banner must be an HTTPS URL or null`);
  }
  if (obj.recommended_shader !== undefined && obj.recommended_shader !== null) {
    if (typeof obj.recommended_shader !== "string" || !shaderIds.has(obj.recommended_shader)) {
      errs.push(`${ctx}: recommended_shader '${String(obj.recommended_shader)}' does not exist in shaders/`);
    }
  }
  validateOwners(obj.owners, ctx, errs);
  if (!Array.isArray(obj.versions)) { errs.push(`${ctx}: versions must be an array`); return; }
  const seen = new Set<string>();
  for (const v of obj.versions) {
    const vc = `${ctx}@${v?.version}`;
    if (typeof v?.version !== "string" || !SEMVER_RE.test(v.version)) errs.push(`${vc}: invalid semver`);
    if (seen.has(v.version)) errs.push(`${vc}: duplicate version`);
    seen.add(v.version);
    if (typeof v.released !== "string" || !DATE_RE.test(v.released)) errs.push(`${vc}: released must be YYYY-MM-DD`);
    if (!Array.isArray(v.mods) || v.mods.length === 0) {
      errs.push(`${vc}: mods must be a non-empty array`);
      continue;
    }
    const seenMods = new Set<string>();
    for (const m of v.mods) {
      if (typeof m?.id !== "string" || !modIds.has(m.id)) {
        errs.push(`${vc}: references unknown mod '${m?.id}'`);
      }
      if (seenMods.has(m?.id)) errs.push(`${vc}: duplicate mod '${m?.id}'`);
      seenMods.add(m?.id);
      if (typeof m?.version !== "string" || !SEMVER_RE.test(m.version)) {
        errs.push(`${vc}: invalid version for mod '${m?.id}'`);
      }
    }
  }
}

function stableStringify(val: unknown): string {
  if (val === null || typeof val !== "object") return JSON.stringify(val);
  if (Array.isArray(val)) return `[${val.map(stableStringify).join(",")}]`;
  const rec = val as Record<string, unknown>;
  const keys = Object.keys(rec).filter((k) => rec[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify(rec[k])}`).join(",")}}`;
}

function stripYanked(v: any): string {
  const copy = { ...v };
  delete copy.yanked;
  return JSON.stringify(copy);
}

function stripModVersionMutable(v: any): string {
  const copy = { ...v };
  delete copy.yanked;
  delete copy.sdk_schema_hash;
  delete copy.layers;
  return stableStringify(copy);
}

function versionHasClotOrSchema(v: any): boolean {
  if (v?.sdk_schema_hash !== undefined) return true;
  if (!Array.isArray(v?.layers)) return false;
  return v.layers.some(
    (l: any) =>
      (typeof l?.kind === "string" && CLOT_LAYER_KINDS.has(l.kind)) ||
      l?.sdk_schema_hash !== undefined ||
      l?.sdk_op_counts !== undefined ||
      l?.bmod_abi !== undefined
  );
}

export interface PublishedModVersionDiff {
  errors: string[];
  addedClotLayers: any[];
  touchedClotOrSchema: boolean;
}

/**
 * Enforces immutability for an already-published mod version while permitting:
 *   - toggling `yanked`
 *   - setting version-level `sdk_schema_hash` if previously unset
 *   - strictly appending new `clot-*` layers after all existing layers
 */
export function diffPublishedModVersion(pv: any, cv: any, file: string, ver: string): PublishedModVersionDiff {
  const errors: string[] = [];
  const addedClotLayers: any[] = [];
  let touchedClotOrSchema = false;

  if (stripModVersionMutable(pv) !== stripModVersionMutable(cv)) {
    errors.push(`${file}: published version ${ver} is immutable (only 'yanked', unset 'sdk_schema_hash', and appended clot-* layers may change)`);
  }

  if (pv?.sdk_schema_hash === undefined && cv?.sdk_schema_hash !== undefined) {
    touchedClotOrSchema = true;
  } else if (pv?.sdk_schema_hash !== undefined && cv?.sdk_schema_hash !== pv.sdk_schema_hash) {
    touchedClotOrSchema = true;
    errors.push(`${file}: published version ${ver} cannot modify or remove sdk_schema_hash`);
  }

  const prevLayers: any[] = Array.isArray(pv?.layers) ? pv.layers : [];
  const curLayers: any[] = Array.isArray(cv?.layers) ? cv.layers : [];

  if (curLayers.length < prevLayers.length) {
    for (let i = curLayers.length; i < prevLayers.length; i++) {
      if (CLOT_LAYER_KINDS.has(prevLayers[i]?.kind)) touchedClotOrSchema = true;
    }
    errors.push(`${file}: published version ${ver} cannot remove existing layers`);
  }

  const shared = Math.min(prevLayers.length, curLayers.length);
  for (let i = 0; i < shared; i++) {
    if (stableStringify(prevLayers[i]) !== stableStringify(curLayers[i])) {
      if (CLOT_LAYER_KINDS.has(prevLayers[i]?.kind) || CLOT_LAYER_KINDS.has(curLayers[i]?.kind)) {
        touchedClotOrSchema = true;
      }
      errors.push(`${file}: published version ${ver} cannot edit or reorder existing layer ${i} ('${prevLayers[i]?.kind}')`);
    }
  }

  for (let i = prevLayers.length; i < curLayers.length; i++) {
    const l = curLayers[i];
    if (typeof l?.kind === "string" && CLOT_LAYER_KINDS.has(l.kind)) {
      touchedClotOrSchema = true;
      addedClotLayers.push(l);
    } else {
      errors.push(`${file}: published version ${ver} cannot append non-clot layer '${String(l?.kind)}'`);
    }
  }

  return { errors, addedClotLayers, touchedClotOrSchema };
}

export interface ModDiffResult {
  autoMerge: boolean;
  reason: string;
  errors: string[];
  layersToFetch: Array<{ layer: any; version: any; ctx: string }>;
}

export function evaluateModDiff(prev: any, cur: any, file: string, prAuthor: string): ModDiffResult {
  let autoMerge = Boolean(prAuthor);
  let reason = "owner update with no widened permissions";
  const errors: string[] = [];
  const layersToFetch: Array<{ layer: any; version: any; ctx: string }> = [];

  const prevOwners = (prev.owners ?? []).map((o: string) => o.toLowerCase());
  const curOwners = (cur.owners ?? []).map((o: string) => o.toLowerCase());
  if (prAuthor && !prevOwners.includes(prAuthor.toLowerCase())) {
    autoMerge = false;
    reason = `author '${prAuthor}' is not a listed owner of ${file}`;
  }
  if (JSON.stringify(prevOwners) !== JSON.stringify(curOwners) || prev.official !== cur.official) {
    autoMerge = false;
    reason = `owners or official flag changed in ${file}`;
  }
  if (cur.needs_pc_access && !prev.needs_pc_access) {
    autoMerge = false;
    reason = `requests PC access in ${file}`;
  }

  const prevVers = new Map<string, any>((prev.versions ?? []).map((v: any) => [v.version, v]));
  const curVers = new Map<string, any>((cur.versions ?? []).map((v: any) => [v.version, v]));
  for (const [ver, pv] of prevVers) {
    const cv = curVers.get(ver);
    if (!cv) {
      errors.push(`${file}: cannot delete published version ${ver} (set yanked: true instead)`);
      if (versionHasClotOrSchema(pv)) {
        autoMerge = false;
        reason = `${file}@${ver} removes clot-* layer or sdk_schema_hash`;
      }
      continue;
    }
    const d = diffPublishedModVersion(pv, cv, file, ver);
    for (const e of d.errors) errors.push(e);
    if (d.touchedClotOrSchema) {
      autoMerge = false;
      reason = `${file}@${ver} touches clot-* layers or sdk_schema_hash (manual review required)`;
    }
    for (const l of d.addedClotLayers) {
      layersToFetch.push({ layer: l, version: cv, ctx: `${file}@${ver}` });
    }
  }

  const prevCaps = new Set<string>();
  for (const pv of prev.versions ?? []) {
    for (const c of pv.caps ?? []) prevCaps.add(c);
  }
  for (const [ver, cv] of curVers) {
    if (prevVers.has(ver)) continue;
    if (cv.needs_pc_access) {
      autoMerge = false;
      reason = `new version ${file}@${ver} requests PC access`;
    }
    if (prevCaps.size > 0 && (cv.caps ?? []).some((c: string) => !prevCaps.has(c))) {
      autoMerge = false;
      reason = `new version ${file}@${ver} adds new capabilities`;
    }
    if (versionHasClotOrSchema(cv)) {
      autoMerge = false;
      reason = `new version ${file}@${ver} includes clot-* layers or sdk_schema_hash (manual review required)`;
    }
    for (const l of cv.layers ?? []) {
      layersToFetch.push({ layer: l, version: cv, ctx: `${file}@${ver}` });
    }
  }

  if (errors.length > 0) {
    autoMerge = false;
  }
  return { autoMerge, reason, errors, layersToFetch };
}

function validateRuntimeCompat(entry: any, label: string, errs: string[]): void {
  if (entry.sdk_op_counts !== undefined && !isValidSdkOpCounts(entry.sdk_op_counts)) {
    errs.push(`${label}: sdk_op_counts must be an array of 1..${MAX_SDK_SERVICES} integers in 0..${MAX_SDK_OP_COUNT}`);
  }
  if (entry.compatible_sdk_schema_hashes !== undefined && !isValidCompatSchemaHashes(entry.compatible_sdk_schema_hashes)) {
    errs.push(
      `${label}: compatible_sdk_schema_hashes must be an array of 0..${MAX_COMPAT_SCHEMA_HASHES} unique non-zero 0x-prefixed 16-hex hashes`
    );
  }
  const hasBmod = entry.bmod_abi !== undefined;
  const hasMarrow = entry.marrow_abi !== undefined;
  const bmodOk = !hasBmod || isValidBmodAbi(entry.bmod_abi);
  const marrowOk = !hasMarrow || isValidBmodAbi(entry.marrow_abi);
  if (!bmodOk) {
    errs.push(`${label}: bmod_abi must be an integer in 1..${MAX_BMOD_ABI}`);
  }
  if (!marrowOk) {
    errs.push(`${label}: marrow_abi must be an integer in 1..${MAX_BMOD_ABI}`);
  }
  if (hasBmod && hasMarrow && bmodOk && marrowOk && entry.bmod_abi !== entry.marrow_abi) {
    errs.push(`${label}: bmod_abi (${entry.bmod_abi}) must match marrow_abi (${entry.marrow_abi})`);
  }
}

function validateRuntime(obj: any, errs: string[]): void {
  const ctx = "runtime.json";
  if (!obj || typeof obj !== "object") {
    errs.push(`${ctx}: must be a JSON object`);
    return;
  }
  if (typeof obj.sdk_schema_hash !== "string" || !SDK_SCHEMA_HASH_RE.test(obj.sdk_schema_hash)) {
    errs.push(`${ctx}: sdk_schema_hash must match 0x followed by 16 hex digits`);
  }
  validateRuntimeCompat(obj, ctx, errs);
  if (Array.isArray(obj.releases)) {
    for (const r of obj.releases) {
      const label = `${ctx} (${r?.tag ?? "release"})`;
      if (r?.sdk_schema_hash !== undefined && (typeof r.sdk_schema_hash !== "string" || !SDK_SCHEMA_HASH_RE.test(r.sdk_schema_hash))) {
        errs.push(`${label}: sdk_schema_hash must match 0x followed by 16 hex digits`);
      }
      if (r && typeof r === "object") {
        validateRuntimeCompat(r, label, errs);
      }
    }
  }
}

async function fetchTrustedClot(startUrl: string, ctx: string, errs: string[]): Promise<Response | null> {
  if (!isTrustedClotUrl(startUrl)) {
    errs.push(`${ctx}: refusing untrusted clot URL ${startUrl}`);
    return null;
  }
  let current = startUrl;
  for (let hop = 0; hop <= 5; hop++) {
    const res = await fetch(current, { redirect: "manual", signal: AbortSignal.timeout(60_000) });
    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get("location");
      if (!loc) {
        errs.push(`${ctx}: redirect from ${current} missing Location header`);
        return null;
      }
      const next = new URL(loc, current).toString();
      if (!isTrustedClotRedirectUrl(next)) {
        errs.push(`${ctx}: refusing clot redirect to untrusted URL ${next}`);
        return null;
      }
      current = next;
      continue;
    }
    return res;
  }
  errs.push(`${ctx}: too many redirects fetching ${startUrl}`);
  return null;
}

async function fetchAndVerifyLayer(
  layer: any,
  ctx: string,
  errs: string[],
  clotOpts: ClotScanOptions = {}
): Promise<void> {
  const isClot = typeof layer?.kind === "string" && CLOT_LAYER_KINDS.has(layer.kind);
  const url = layer.urls[0];
  let res: Response | null;
  if (isClot) {
    if (layer.size > MAX_CLOT_BYTES) {
      errs.push(`${ctx}: clot layer exceeds MAX_CLOT_BYTES (${layer.size} > ${MAX_CLOT_BYTES})`);
      return;
    }
    res = await fetchTrustedClot(url, ctx, errs);
    if (!res) return;
  } else {
    res = await fetch(url, { redirect: "follow", signal: AbortSignal.timeout(60_000) });
  }
  if (!res.ok) {
    errs.push(`${ctx}: failed to fetch ${url} (HTTP ${res.status})`);
    return;
  }
  const finalUrl = new URL(res.url || url);
  if (finalUrl.protocol !== "https:") {
    errs.push(`${ctx}: redirect downgraded from HTTPS to ${finalUrl.protocol}`);
    return;
  }
  const bytes = new Uint8Array(await res.arrayBuffer());
  if (isClot && bytes.length > MAX_CLOT_BYTES) {
    errs.push(`${ctx}: downloaded clot exceeds MAX_CLOT_BYTES (${bytes.length} > ${MAX_CLOT_BYTES})`);
    return;
  }
  if (bytes.length !== layer.size) {
    errs.push(`${ctx}: size mismatch for ${url} (expected ${layer.size}, got ${bytes.length})`);
    return;
  }
  const actual = blake3Hex(bytes);
  if (actual !== layer.blake3) {
    errs.push(`${ctx}: blake3 mismatch for ${url} (expected ${layer.blake3}, got ${actual})`);
    return;
  }
  if (isClot) {
    const clotErrs = scanClotBinary(bytes, clotOpts);
    for (const ce of clotErrs) errs.push(`${ctx}: ${ce}`);
    return;
  }
  const zipErrs = scanZipSafety(bytes, layer.kind === "code");
  for (const ze of zipErrs) errs.push(`${ctx}: ${ze}`);
}

function runSelfTest(): void {
  // Official BLAKE3 test vectors (input[i] = i % 251, single and multi-chunk).
  const seq = (n: number) => Uint8Array.from({ length: n }, (_, i) => i % 251);
  const cases: [Uint8Array, string][] = [
    [seq(0), "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"],
    [seq(1), "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213"],
    [seq(63), "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b"],
    [seq(64), "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98"],
    [seq(65), "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee"],
    [seq(1024), "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"],
    [seq(1025), "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"],
    [seq(2048), "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"],
    [seq(2049), "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030"],
  ];
  for (const [input, want] of cases) {
    const got = blake3Hex(input);
    if (got !== want) throw new Error(`BLAKE3 vector len=${input.length} failed: got ${got}, want ${want}`);
  }
  if (!hasForbiddenBinaryExt("evil.DLL ")) throw new Error("expected evil.DLL to be rejected");
  if (!hasForbiddenBinaryExt("libfoo.so.1.2")) throw new Error("expected libfoo.so.1.2 to be rejected");
  if (hasForbiddenBinaryExt("src/lib.blood")) throw new Error("expected src/lib.blood to be allowed");
  if (isAllowedDownloadUrl("http://github.com/a/b")) throw new Error("expected http:// to be rejected");
  if (isAllowedDownloadUrl("https://evil.example/a")) throw new Error("expected unknown host to be rejected");
  if (!isAllowedDownloadUrl("https://github.com/MarrowMC/laserio/releases/download/v0.1.0/a.marrow")) {
    throw new Error("expected github.com release URL to be allowed");
  }
  if (!isLegacyIrisShaderPath("shaders/gbuffers_terrain.fsh")) throw new Error("expected gbuffers_terrain.fsh rejected");
  if (!isLegacyIrisShaderPath("shaders/shaders.properties")) throw new Error("expected shaders.properties rejected");
  if (isLegacyIrisShaderPath("shader.blood")) throw new Error("expected shader.blood allowed");

  // Trusted .clot URL and redirect checks.
  const goodClotUrl = "https://github.com/MarrowMC/registry/releases/download/clots-demo-0.0.1-8609cd4896c8/demo-0.0.1-linux-x86_64.clot";
  if (!isTrustedClotUrl(goodClotUrl)) throw new Error("expected trusted registry clot URL to be allowed");
  const badClotUrls = [
    "https://github.com/MarrowMC/laserio/releases/download/v0.0.1/a.clot",
    "https://github.com/evil/registry/releases/download/v0.0.1/a.clot",
    "https://codeberg.org/MarrowMC/registry/releases/download/v0.0.1/a.clot",
    "http://github.com/MarrowMC/registry/releases/download/v0.0.1/a.clot",
    "https://github.com/MarrowMC/registry/releases/download/v0.0.1/../evil/a.clot",
    "https://github.com/MarrowMC/registry/releases/download/v0.0.1/%2e%2e/a.clot",
    "https://github.com/MarrowMC/registry/releases/download/v0.0.1/a.clot?token=1",
    "https://github.com/MarrowMC/registry/releases/download/v0.0.1/a.clot#frag",
    "https://github.com/MarrowMC/registry/releases/download/v0.0.1/sub/a.clot",
    "https://github.com/MarrowMC/registry/releases/download/v0.0.1/a.zip",
  ];
  for (const u of badClotUrls) {
    if (isTrustedClotUrl(u)) throw new Error(`expected untrusted clot URL to be rejected: ${u}`);
  }
  if (!isTrustedClotRedirectUrl("https://objects.githubusercontent.com/github-production-release-asset/1/2?sig=x")) {
    throw new Error("expected GitHub release-asset CDN redirect to be allowed");
  }
  if (isTrustedClotRedirectUrl("https://evil.example/a.clot")) {
    throw new Error("expected untrusted clot redirect host to be rejected");
  }
  if (isTrustedClotRedirectUrl("https://github.com/evil/repo/releases/download/v1/a.clot")) {
    throw new Error("expected redirect to another github.com repo to be rejected");
  }

  // Helper building a minimal valid CLOTIMG1 image (with 1 mod + optional MMET).
  const makeTestClot = (modId: string, modVer: string, sdkHash?: bigint): Uint8Array => {
    const enc = new TextEncoder();
    const idBytes = enc.encode(modId);
    const verBytes = enc.encode(modVer);
    const arenaRawLen = idBytes.length + verBytes.length;
    const arenaLen = alignUp64(Math.max(1, arenaRawLen));
    const modOff = 320; // 32 B -> padded 64 B (320..384)
    const capOff = 384; // 8 B -> padded 64 B (384..448)
    const binOff = 448;
    const binLen = sdkHash !== undefined ? 16 + 16 + MMET_HEADER_BYTES : 0; // 80 B -> padded 128 B
    const arenaOff = sdkHash !== undefined ? binOff + alignUp64(binLen) : 448;
    const total = arenaOff + arenaLen;
    const buf = new Uint8Array(total);
    const dv = new DataView(buf.buffer);
    for (let i = 0; i < 8; i++) buf[i] = CLOT_MAGIC.charCodeAt(i);
    dv.setUint32(8, CLOT_FORMAT_VERSION, true);
    dv.setUint32(12, CLOT_FLAGS_LE_ALIGN64, true);
    dv.setBigUint64(16, BigInt(total), true);
    dv.setUint32(24, 1, true); // mod_count
    dv.setUint32(28, 10, true); // sect_count
    const putDir = (idx: number, off: number, elems: number, len: number) => {
      const b = 64 + idx * 16;
      dv.setUint32(b, off / 64, true);
      dv.setUint32(b + 4, elems, true);
      dv.setBigUint64(b + 8, BigInt(len), true);
    };
    putDir(CLOT_SECT_MOD_TABLE, modOff, 1, 32);
    putDir(CLOT_SECT_CAP_BITMAP, capOff, 1, 8);
    if (sdkHash !== undefined) {
      putDir(CLOT_SECT_BIN_TABLES, binOff, 1, binLen);
      dv.setUint32(binOff, 1, true);
      dv.setUint32(binOff + 16, FOURCC_MMET, true);
      dv.setUint32(binOff + 20, 32, true);
      dv.setUint32(binOff + 24, MMET_HEADER_BYTES, true);
      const mBase = binOff + 32;
      dv.setUint32(mBase, FOURCC_MMET, true);
      dv.setUint32(mBase + 4, MMET_FORMAT_VERSION, true);
      dv.setUint32(mBase + 8, 260401, true);
      dv.setUint32(mBase + 12, 3, true);
      dv.setUint32(mBase + 16, 3, true);
      dv.setUint32(mBase + 20, 1, true);
      dv.setBigUint64(mBase + 24, sdkHash, true);
    }
    putDir(CLOT_SECT_DATA_ARENA, arenaOff, arenaRawLen, arenaLen);
    dv.setUint32(modOff, 0, true);
    dv.setUint16(modOff + 4, idBytes.length, true);
    buf[modOff + 6] = 2;
    dv.setUint32(modOff + 8, idBytes.length, true);
    dv.setUint32(modOff + 12, verBytes.length, true);
    buf.set(idBytes, arenaOff);
    buf.set(verBytes, arenaOff + idBytes.length);
    const di = new Uint8Array(total - 32);
    di.set(buf.subarray(0, 32), 0);
    di.set(buf.subarray(64, total), 32);
    const hex = blake3Hex(di);
    for (let i = 0; i < 32; i++) buf[32 + i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    return buf;
  };

  const validClot = makeTestClot("demo", "0.0.1", 0x8609cd4896c848afn);
  if (scanClotBinary(validClot, { expectedModId: "demo", expectedVersion: "0.0.1", expectedSdkSchemaHash: "0x8609CD4896C848AF" }).length !== 0) {
    throw new Error("expected valid .clot to pass scanClotBinary");
  }
  if (scanClotBinary(validClot, { expectedModId: "other" }).length === 0) {
    throw new Error("expected .clot mod id mismatch to be rejected");
  }
  if (scanClotBinary(validClot, { expectedModId: "demo", expectedVersion: "0.0.2" }).length === 0) {
    throw new Error("expected .clot mod version mismatch to be rejected");
  }
  if (scanClotBinary(validClot, { expectedSdkSchemaHash: "0x0000000000000001" }).length === 0) {
    throw new Error("expected .clot MMET sdk_schema_hash mismatch to be rejected");
  }
  if (scanClotBinary(validClot, { expectedBmodAbi: 3 }).length !== 0) {
    throw new Error("expected matching .clot MMET bmod_abi to pass");
  }
  if (scanClotBinary(validClot, { expectedBmodAbi: 4 }).length === 0) {
    throw new Error("expected .clot MMET bmod_abi mismatch to be rejected");
  }
  const badMagic = new Uint8Array(validClot);
  badMagic[0] = 0x50;
  if (scanClotBinary(badMagic).length === 0) throw new Error("expected bad .clot magic to be rejected");
  if (scanClotBinary(validClot.subarray(0, 100)).length === 0) throw new Error("expected truncated .clot header to be rejected");
  const badDigest = new Uint8Array(validClot);
  badDigest[badDigest.length - 1] ^= 0xff;
  if (scanClotBinary(badDigest).length === 0) throw new Error("expected tampered .clot digest to be rejected");
  const badSect = new Uint8Array(validClot);
  new DataView(badSect.buffer).setUint32(64, 9999, true);
  if (scanClotBinary(badSect).length === 0) throw new Error("expected out-of-bounds .clot section to be rejected");

  // Mod schema validation for clot-* layers.
  const h1 = "a".repeat(64);
  const h2 = "b".repeat(64);
  const h3 = "c".repeat(64);
  const codeLayer = { kind: "code", blake3: h1, size: 123, urls: ["https://github.com/alice/demo/releases/download/v0.0.1/demo.marrow"] };
  const clotLayer = { kind: "clot-linux-x86_64", blake3: h2, size: 512, urls: [goodClotUrl], marrow_version: "0.3.3" };
  const mkMod = (versions: any[]) => ({
    schema: 1,
    id: "demo",
    name: "Demo",
    summary: "A small demo mod for validator self-tests.",
    category: "utility",
    owners: ["alice"],
    author: "Alice",
    official: false,
    license: "MIT",
    side: "both",
    repo: "https://github.com/alice/demo",
    cover: null,
    needs_pc_access: false,
    versions,
  });
  const mkVer = (extra: Record<string, unknown>) => ({
    version: "0.0.1",
    mc: "26.4.1",
    released: "2026-12-24",
    caps: [],
    needs_pc_access: false,
    ...extra,
  });
  const checkMod = (versions: any[]) => {
    const e: string[] = [];
    validateMod(mkMod(versions), "demo", e);
    return e;
  };

  if (checkMod([mkVer({ sdk_schema_hash: "0x8609CD4896C848AF", layers: [codeLayer, clotLayer] })]).length !== 0) {
    throw new Error("expected valid clot-* with version sdk_schema_hash to pass");
  }
  if (checkMod([mkVer({ layers: [codeLayer, { ...clotLayer, sdk_schema_hash: "0x8609cd4896c848af" }] })]).length !== 0) {
    throw new Error("expected valid clot-* with per-layer sdk_schema_hash to pass");
  }
  if (checkMod([mkVer({ sdk_schema_hash: "0x8609CD4896C848AF", layers: [codeLayer, { ...clotLayer, urls: ["https://github.com/alice/demo/releases/download/v0.0.1/demo.clot"] }] })]).length === 0) {
    throw new Error("expected third-party clot-* URL to be rejected");
  }
  if (checkMod([mkVer({ sdk_schema_hash: "0x8609CD4896C848AF", layers: [clotLayer] })]).length === 0) {
    throw new Error("expected missing code layer to be rejected");
  }
  if (checkMod([mkVer({ layers: [codeLayer, clotLayer] })]).length === 0) {
    throw new Error("expected missing sdk_schema_hash to be rejected");
  }
  if (checkMod([mkVer({ sdk_schema_hash: "0x8609CD4896C848AF", layers: [codeLayer, clotLayer, { ...clotLayer, blake3: h3, sdk_schema_hash: "0x8609cd4896c848af" }] })]).length === 0) {
    throw new Error("expected duplicate (kind, sdk_schema_hash) to be rejected");
  }
  const clotLayerNewSchema = {
    kind: "clot-linux-x86_64",
    blake3: h3,
    size: 512,
    sdk_schema_hash: "0xCB01C6DB2DD78A1C",
    marrow_version: "0.3.4",
    urls: ["https://github.com/MarrowMC/registry/releases/download/clots-demo-0.0.1-cb01c6db2dd7/demo-0.0.1-linux-x86_64.clot"],
  };
  if (checkMod([mkVer({ sdk_schema_hash: "0x8609CD4896C848AF", layers: [codeLayer, clotLayer, clotLayerNewSchema] })]).length !== 0) {
    throw new Error("expected second clot-* with different sdk_schema_hash to be allowed");
  }

  // Immutability & auto-merge policy tests.
  const baseMod = mkMod([mkVer({ layers: [codeLayer] })]);
  const withClot = mkMod([mkVer({ sdk_schema_hash: "0x8609CD4896C848AF", layers: [codeLayer, clotLayer] })]);
  const addDiff = evaluateModDiff(baseMod, withClot, "mods/demo.json", "alice");
  if (addDiff.errors.length !== 0) throw new Error(`expected additive clot append allowed, got: ${addDiff.errors.join("; ")}`);
  if (addDiff.autoMerge !== false) throw new Error("expected auto_merge_eligible === false when clot-* is added");
  if (addDiff.layersToFetch.length !== 1) throw new Error("expected newly appended clot-* layer queued for fetch verification");

  const withSecondClot = mkMod([mkVer({ sdk_schema_hash: "0x8609CD4896C848AF", layers: [codeLayer, clotLayer, clotLayerNewSchema] })]);
  const rebuildDiff = evaluateModDiff(withClot, withSecondClot, "mods/demo.json", "alice");
  if (rebuildDiff.errors.length !== 0 || rebuildDiff.autoMerge !== false) {
    throw new Error("expected additive clot rebuild for new sdk_schema_hash allowed with autoMerge=false");
  }

  const editedCode = mkMod([mkVer({ sdk_schema_hash: "0x8609CD4896C848AF", layers: [{ ...codeLayer, blake3: h3 }, clotLayer] })]);
  if (evaluateModDiff(withClot, editedCode, "mods/demo.json", "alice").errors.length === 0) {
    throw new Error("expected editing existing code layer to be rejected");
  }
  const editedClot = mkMod([mkVer({ sdk_schema_hash: "0x8609CD4896C848AF", layers: [codeLayer, { ...clotLayer, blake3: h3 }] })]);
  if (evaluateModDiff(withClot, editedClot, "mods/demo.json", "alice").errors.length === 0) {
    throw new Error("expected editing existing clot-* layer to be rejected");
  }
  const removedClot = mkMod([mkVer({ sdk_schema_hash: "0x8609CD4896C848AF", layers: [codeLayer] })]);
  if (evaluateModDiff(withClot, removedClot, "mods/demo.json", "alice").errors.length === 0) {
    throw new Error("expected removing existing clot-* layer to be rejected");
  }
  const changedHash = mkMod([mkVer({ sdk_schema_hash: "0xCB01C6DB2DD78A1C", layers: [codeLayer, clotLayer] })]);
  if (evaluateModDiff(withClot, changedHash, "mods/demo.json", "alice").errors.length === 0) {
    throw new Error("expected changing published version sdk_schema_hash to be rejected");
  }
  const newVerWithClot = mkMod([mkVer({ layers: [codeLayer] }), mkVer({ version: "0.0.2", sdk_schema_hash: "0x8609CD4896C848AF", layers: [codeLayer, clotLayer] })]);
  if (evaluateModDiff(baseMod, newVerWithClot, "mods/demo.json", "alice").autoMerge !== false) {
    throw new Error("expected new version with clot-* to disable auto-merge");
  }
  const newVerSourceOnly = mkMod([mkVer({ layers: [codeLayer] }), mkVer({ version: "0.0.2", layers: [codeLayer] })]);
  const srcDiff = evaluateModDiff(baseMod, newVerSourceOnly, "mods/demo.json", "alice");
  if (srcDiff.errors.length !== 0 || srcDiff.autoMerge !== true) {
    throw new Error("expected source-only owner update to remain auto-merge eligible");
  }

  // sdk_op_counts and bmod_abi validation on clot-* layers, source layers, and runtime.json.
  const v034Counts = [17, 12, 3, 4, 4, 43, 24, 20, 30, 5, 5, 3, 4];
  const clotV4 = { ...clotLayerNewSchema, sdk_op_counts: v034Counts, bmod_abi: 4 };
  if (checkMod([mkVer({ layers: [codeLayer, clotV4] })]).length !== 0) {
    throw new Error("expected valid clot-* with sdk_op_counts and bmod_abi to pass");
  }
  const maxCounts = Array.from({ length: MAX_SDK_SERVICES }, (_, i) => (i === 0 ? 0 : MAX_SDK_OP_COUNT));
  if (checkMod([mkVer({ layers: [codeLayer, { ...clotLayerNewSchema, sdk_op_counts: maxCounts, bmod_abi: MAX_BMOD_ABI }] })]).length !== 0) {
    throw new Error("expected boundary sdk_op_counts (64 entries, 0..255) and bmod_abi (1024) to pass");
  }
  for (const badCounts of [[], Array(MAX_SDK_SERVICES + 1).fill(1), [-1], [256], [1.5], ["17"], "17", null]) {
    if (checkMod([mkVer({ layers: [codeLayer, { ...clotLayerNewSchema, sdk_op_counts: badCounts }] })]).length === 0) {
      throw new Error(`expected invalid sdk_op_counts ${JSON.stringify(badCounts)} to be rejected`);
    }
  }
  for (const badAbi of [0, -1, MAX_BMOD_ABI + 1, 4.5, "4", null]) {
    if (checkMod([mkVer({ layers: [codeLayer, { ...clotLayerNewSchema, bmod_abi: badAbi }] })]).length === 0) {
      throw new Error(`expected invalid bmod_abi ${JSON.stringify(badAbi)} to be rejected`);
    }
  }
  if (checkMod([mkVer({ layers: [{ ...codeLayer, sdk_op_counts: v034Counts }] })]).length === 0) {
    throw new Error("expected sdk_op_counts on non-clot layer to be rejected");
  }
  if (checkMod([mkVer({ layers: [{ ...codeLayer, bmod_abi: 4 }] })]).length === 0) {
    throw new Error("expected bmod_abi on non-clot layer to be rejected");
  }
  const editedClotCompat = mkMod([mkVer({ sdk_schema_hash: "0x8609CD4896C848AF", layers: [codeLayer, { ...clotLayer, bmod_abi: 3 }] })]);
  if (evaluateModDiff(withClot, editedClotCompat, "mods/demo.json", "alice").errors.length === 0) {
    throw new Error("expected editing existing clot-* layer to add bmod_abi to be rejected");
  }
  const newVerSneakyCompat = mkMod([mkVer({ layers: [codeLayer] }), mkVer({ version: "0.0.2", layers: [{ ...codeLayer, bmod_abi: 4 }] })]);
  if (evaluateModDiff(baseMod, newVerSneakyCompat, "mods/demo.json", "alice").autoMerge !== false) {
    throw new Error("expected layer bmod_abi to disable auto-merge");
  }
  const checkRt = (rt: any): string[] => {
    const e: string[] = [];
    validateRuntime(rt, e);
    return e;
  };
  const goodRt = {
    sdk_schema_hash: "0xB0DCC11B2FC9317A",
    marrow_abi: 4,
    bmod_abi: 4,
    sdk_op_counts: v034Counts,
    releases: [
      {
        tag: "v0.3.4",
        version: "0.3.4",
        marrow_abi: 4,
        bmod_abi: 4,
        sdk_schema_hash: "0xB0DCC11B2FC9317A",
        sdk_op_counts: v034Counts,
        compatible_sdk_schema_hashes: ["0xADA51886094E9D5D"],
      },
      { tag: "v0.3.3", version: "0.3.3", marrow_abi: 3, sdk_schema_hash: "0x8609CD4896C848AF" },
    ],
  };
  if (checkRt(goodRt).length !== 0) {
    throw new Error(`expected valid runtime.json with sdk_op_counts/bmod_abi to pass: ${checkRt(goodRt).join("; ")}`);
  }
  if (checkRt({ ...goodRt, compatible_sdk_schema_hashes: [] }).length !== 0) {
    throw new Error("expected empty compatible_sdk_schema_hashes (explicit disable) to pass");
  }
  const tooManyCompat = Array.from({ length: MAX_COMPAT_SCHEMA_HASHES + 1 }, (_, i) => "0x" + (i + 1).toString(16).padStart(16, "0"));
  for (const badRt of [
    { ...goodRt, sdk_op_counts: [] },
    { ...goodRt, sdk_op_counts: [256] },
    { ...goodRt, bmod_abi: 0 },
    { ...goodRt, marrow_abi: 1025 },
    { ...goodRt, bmod_abi: 3 },
    { ...goodRt, compatible_sdk_schema_hashes: "0xADA51886094E9D5D" },
    { ...goodRt, compatible_sdk_schema_hashes: ["0xBAD"] },
    { ...goodRt, compatible_sdk_schema_hashes: ["0x0000000000000000"] },
    { ...goodRt, compatible_sdk_schema_hashes: ["0xADA51886094E9D5D", "0xada51886094e9d5d"] },
    { ...goodRt, compatible_sdk_schema_hashes: tooManyCompat },
    { ...goodRt, releases: [{ tag: "v0.3.4", marrow_abi: 4, bmod_abi: 3 }] },
    { ...goodRt, releases: [{ tag: "v0.3.4", sdk_op_counts: [-1] }] },
    { ...goodRt, releases: [{ tag: "v0.3.4", compatible_sdk_schema_hashes: [123] }] },
  ]) {
    if (checkRt(badRt).length === 0) {
      throw new Error(`expected invalid runtime.json to be rejected: ${JSON.stringify(badRt)}`);
    }
  }

  // Bloodstream v2 Look parameter validation (backwards-compatible with v1 8-param Looks).
  const checkLook = (p: any): string[] => {
    const e: string[] = [];
    validateLookParams(p, "test", e);
    return e;
  };
  const goodV2Look = {
    base_pack: "solstice",
    style: "borealis",
    cloud_mode: "nubis",
    sky_mode: "arctic-aurora",
    water_mode: "realistic",
    tonemap: "agx-punchy",
    warmth: -0.1,
    exposure: 1.05,
    bloom: 0.35,
    contrast: 1.08,
    saturation: 1.12,
    fog: 0.3,
    vignette: 0.15,
    clouds: 1.1,
    godrays: 0.4,
    ao: 1.0,
    shadows: 0.6,
    aurora: 1.4,
    wetness: -1.0,
    outline: 0.0,
    halation: 0.2,
    grain: 0.05,
    iridescence: 0.0,
    heat_haze: 0.0,
    tilt_shift: 0.0,
    sharpen: 0.4,
    colored_light: 1.5,
    emissive: 1.2,
  };
  if (checkLook(goodV2Look).length !== 0) {
    throw new Error(`expected valid v2 look params to pass: ${checkLook(goodV2Look).join("; ")}`);
  }
  for (const badLook of [
    { base_pack: "not-a-pack" },
    { style: "unknown-style" },
    { cloud_mode: "volumetric" },
    { sky_mode: "neon" },
    { water_mode: "lava" },
    { tonemap: "filmic-x" },
    { aurora: 2.5 },
    { wetness: -1.5 },
    { colored_light: 3.1 },
    { tilt_shift: 1.2 },
    { unknown_knob: 0.5 },
    { exposure: Number.NaN },
  ]) {
    if (checkLook(badLook).length === 0) {
      throw new Error(`expected invalid v2 look params to be rejected: ${JSON.stringify(badLook)}`);
    }
  }
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const jsonMode = args.includes("--json");
  const fetchNew = args.includes("--fetch-new");
  const selfTestOnly = args.includes("--self-test");
  const baseIdx = args.indexOf("--base");
  const baseRef = baseIdx >= 0 ? args[baseIdx + 1] : "";
  const authorIdx = args.indexOf("--author");
  const prAuthor = authorIdx >= 0 ? (args[authorIdx + 1] ?? "").toLowerCase() : "";

  runSelfTest();
  if (selfTestOnly) {
    console.log("self-test ok");
    return;
  }

  const errs: string[] = [];
  const modsDir = "mods";
  const packsDir = "packs";
  const shadersDir = "shaders";
  const modFiles = existsSync(modsDir) ? readdirSync(modsDir).filter((f) => f.endsWith(".json")).sort() : [];
  const packFiles = existsSync(packsDir) ? readdirSync(packsDir).filter((f) => f.endsWith(".json")).sort() : [];
  const shaderFiles = existsSync(shadersDir) ? readdirSync(shadersDir).filter((f) => f.endsWith(".json")).sort() : [];
  const modIds = new Set(modFiles.map((f) => basename(f, ".json")));
  const shaderIds = new Set(shaderFiles.map((f) => basename(f, ".json")));

  for (const f of modFiles) {
    const raw = readFileSync(join(modsDir, f), "utf8");
    if (raw.includes("\u2014")) errs.push(`mods/${f}: contains em dash (U+2014)`);
    try {
      validateMod(JSON.parse(raw), basename(f, ".json"), errs);
    } catch (e: any) {
      errs.push(`mods/${f}: invalid JSON (${e.message})`);
    }
  }
  for (const f of packFiles) {
    const raw = readFileSync(join(packsDir, f), "utf8");
    if (raw.includes("\u2014")) errs.push(`packs/${f}: contains em dash (U+2014)`);
    try {
      validatePack(JSON.parse(raw), basename(f, ".json"), modIds, shaderIds, errs);
    } catch (e: any) {
      errs.push(`packs/${f}: invalid JSON (${e.message})`);
    }
  }

  for (const f of shaderFiles) {
    const raw = readFileSync(join(shadersDir, f), "utf8");
    if (raw.includes("\u2014")) errs.push(`shaders/${f}: contains em dash (U+2014)`);
    try {
      validateShader(JSON.parse(raw), basename(f, ".json"), errs);
    } catch (e: any) {
      errs.push(`shaders/${f}: invalid JSON (${e.message})`);
    }
  }
  if (existsSync("runtime.json")) {
    const raw = readFileSync("runtime.json", "utf8");
    if (raw.includes("\u2014")) errs.push("runtime.json: contains em dash (U+2014)");
    try {
      validateRuntime(JSON.parse(raw), errs);
    } catch (e: any) {
      errs.push(`runtime.json: invalid JSON (${e.message})`);
    }
  }

  let autoMerge = Boolean(baseRef && prAuthor);
  let reason = "owner update with no widened permissions";

  if (baseRef) {
    const diffOut = execFileSync("git", ["diff", "--name-status", `${baseRef}...HEAD`], { encoding: "utf8" }).trim();
    const lines = diffOut ? diffOut.split("\n") : [];
    if (lines.length === 0) {
      autoMerge = false;
      reason = "no changed files";
    }
    for (const line of lines) {
      const [status, file] = line.split("\t");
      const isEntry = /^(mods|packs|shaders)\/[a-z][a-z0-9-]{1,62}\.json$/.test(file ?? "");
      if (!isEntry) {
        autoMerge = false;
        reason = `touches non-entry file: ${file}`;
        continue;
      }
      if (status !== "M") {
        autoMerge = false;
        reason = status === "A" ? `new entry requires manual review: ${file}` : `deletion/rename requires manual review: ${file}`;
        if (status === "A" && fetchNew && file.startsWith("mods/")) {
          const cur = JSON.parse(readFileSync(file, "utf8"));
          for (const v of cur.versions ?? []) {
            for (const l of v.layers ?? []) {
              await fetchAndVerifyLayer(l, `${file}@${v.version}`, errs, {
                expectedModId: cur.id,
                expectedVersion: v.version,
                expectedSdkSchemaHash: l?.sdk_schema_hash ?? v?.sdk_schema_hash,
                expectedBmodAbi: typeof l?.bmod_abi === "number" ? l.bmod_abi : undefined,
              });
            }
          }
        }
        continue;
      }

      const prev = JSON.parse(execFileSync("git", ["show", `${baseRef}:${file}`], { encoding: "utf8" }));
      const cur = JSON.parse(readFileSync(file, "utf8"));

      if (file.startsWith("mods/")) {
        const md = evaluateModDiff(prev, cur, file, prAuthor);
        for (const e of md.errors) errs.push(e);
        if (!md.autoMerge) {
          autoMerge = false;
          reason = md.reason;
        }
        if (fetchNew) {
          for (const item of md.layersToFetch) {
            await fetchAndVerifyLayer(item.layer, item.ctx, errs, {
              expectedModId: cur.id,
              expectedVersion: item.version.version,
              expectedSdkSchemaHash: item.layer?.sdk_schema_hash ?? item.version?.sdk_schema_hash,
              expectedBmodAbi: typeof item.layer?.bmod_abi === "number" ? item.layer.bmod_abi : undefined,
            });
          }
        }
        continue;
      }

      const prevOwners = (prev.owners ?? []).map((o: string) => o.toLowerCase());
      const curOwners = (cur.owners ?? []).map((o: string) => o.toLowerCase());

      if (prAuthor && !prevOwners.includes(prAuthor)) {
        autoMerge = false;
        reason = `author '${prAuthor}' is not a listed owner of ${file}`;
      }
      if (JSON.stringify(prevOwners) !== JSON.stringify(curOwners) || prev.official !== cur.official) {
        autoMerge = false;
        reason = `owners or official flag changed in ${file}`;
      }
      if (cur.needs_pc_access && !prev.needs_pc_access) {
        autoMerge = false;
        reason = `requests PC access in ${file}`;
      }

      const prevVers = new Map<string, any>((prev.versions ?? []).map((v: any) => [v.version, v]));
      const curVers = new Map<string, any>((cur.versions ?? []).map((v: any) => [v.version, v]));
      for (const [ver, pv] of prevVers) {
        const cv = curVers.get(ver);
        if (!cv) {
          errs.push(`${file}: cannot delete published version ${ver} (set yanked: true instead)`);
        } else if (stripYanked(pv) !== stripYanked(cv)) {
          errs.push(`${file}: published version ${ver} is immutable (only 'yanked' may change)`);
        }
      }

      for (const [ver, cv] of curVers) {
        if (prevVers.has(ver)) continue;
        if (cv.needs_pc_access) {
          autoMerge = false;
          reason = `new version ${file}@${ver} requests PC access`;
        }
      }
    }
  }

  const ok = errs.length === 0;
  if (!ok) {
    autoMerge = false;
    reason = "validation failed";
  }

  if (jsonMode) {
    console.log(JSON.stringify({ ok, auto_merge_eligible: autoMerge, reason, checked: modFiles.length + packFiles.length + shaderFiles.length, errors: errs }));
  } else if (ok) {
    console.log(`ok: validated ${modFiles.length} mods, ${packFiles.length} packs, and ${shaderFiles.length} shaders (auto_merge_eligible=${autoMerge}: ${reason})`);
  } else {
    for (const e of errs) console.error(`error: ${e}`);
  }
  process.exit(ok ? 0 : 1);
}

if (import.meta.main) {
  main().catch((e) => {
    console.error(`fatal: ${e?.message ?? e}`);
    process.exit(1);
  });
}