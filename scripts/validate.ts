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
 *   { "ok": true, "auto_merge_eligible": boolean, "reason": string, "checked": number, "errors": string[], "warnings": string[] }
 */
import { readdirSync, readFileSync, existsSync } from "node:fs";
import { join, basename } from "node:path";
import { execFileSync } from "node:child_process";
import { inflateRawSync } from "node:zlib";

const ALLOWED_HOSTS = new Set(["github.com", "codeberg.org", "gitlab.com"]);
export const ALLOWED_CATEGORIES = new Set([
  "tech",
  "visuals",
  "utility",
  "library",
  "social",
  "world",
  "gameplay",
  "decoration",
]);
export const MAX_CATEGORIES = 4;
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
const ALLOWED_SOURCE_REDIRECT_HOSTS = new Set([
  ...ALLOWED_HOSTS,
  ...TRUSTED_CLOT_REDIRECT_HOSTS,
  "raw.githubusercontent.com",
  "codeload.github.com",
  "cdn.gitlab-static.net",
]);
const MAX_REDIRECT_HOPS = 5;
export const ASSET_LAYER_KINDS = new Set(["assets", "lang", "audio"]);
// Matches is_pack_asset_file in MarrowMC/marrow cli/cmd_registry.blood (built-in resource packs and optional data_packs).
export const ASSET_LAYER_PREFIXES = ["assets/", "data/", "resourcepacks/"] as const;
export const LANG_AUDIO_LAYER_PREFIXES = ["assets/", "data/"] as const;

export function allowedPrefixesForLayer(kind: string): readonly string[] | undefined {
  if (kind === "assets") return ASSET_LAYER_PREFIXES;
  if (kind === "lang" || kind === "audio") return LANG_AUDIO_LAYER_PREFIXES;
  return undefined;
}
export const SDK_SCHEMA_HASH_RE = /^0x[0-9A-Fa-f]{16}$/;
export const MAX_SDK_SERVICES = 64;
export const MAX_SDK_OP_COUNT = 65535;
export const MAX_BMOD_ABI = 1024;
export const MAX_COMPAT_SCHEMA_HASHES = 1024;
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
export const ALLOWED_LICENSES = new Set([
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
  "CC-BY-NC-SA-4.0",
  "MIT / CC0-1.0",
  "MIT OR Apache-2.0",
  "MIT AND CC0-1.0",
  "MIT AND Apache-2.0",
  "MIT AND LGPL-3.0-only",
  "MIT AND LGPL-3.0-or-later",
]);
export const COMMUNITY_ONLY_LICENSES = new Set([
  "CC-BY-NC-SA-4.0",
]);
const ALLOWED_LICENSES_BY_LOWER = new Map(
  [...ALLOWED_LICENSES].map((id) => [id.toLowerCase(), id]),
);
const LICENSE_HINTS: Readonly<Record<string, readonly string[]>> = {
  "lgpl-3.0": ["LGPL-3.0-only", "LGPL-3.0-or-later"],
  "lgpl-3": ["LGPL-3.0-only", "LGPL-3.0-or-later"],
  lgpl3: ["LGPL-3.0-only", "LGPL-3.0-or-later"],
  lgplv3: ["LGPL-3.0-only", "LGPL-3.0-or-later"],
  "lgpl-3.0+": ["LGPL-3.0-or-later"],
  "lgpl-3+": ["LGPL-3.0-or-later"],
  "lgpl3+": ["LGPL-3.0-or-later"],
  "lgplv3+": ["LGPL-3.0-or-later"],
  "gpl-3.0": ["GPL-3.0-only", "GPL-3.0-or-later"],
  "gpl-3": ["GPL-3.0-only", "GPL-3.0-or-later"],
  gpl3: ["GPL-3.0-only", "GPL-3.0-or-later"],
  gplv3: ["GPL-3.0-only", "GPL-3.0-or-later"],
  "gpl-3.0+": ["GPL-3.0-or-later"],
  "gpl-3+": ["GPL-3.0-or-later"],
  "gpl3+": ["GPL-3.0-or-later"],
  "gplv3+": ["GPL-3.0-or-later"],
  cc0: ["CC0-1.0"],
  "cc-0": ["CC0-1.0"],
  "cc0-1": ["CC0-1.0"],
  "cc by-nc-sa 4.0": ["CC-BY-NC-SA-4.0"],
  "cc-by-nc-sa 4.0": ["CC-BY-NC-SA-4.0"],
  "cc by-nc-sa-4.0": ["CC-BY-NC-SA-4.0"],
  "cc by-nc-sa": ["CC-BY-NC-SA-4.0"],
  "cc-by-nc-sa": ["CC-BY-NC-SA-4.0"],
  "cc-by-nc-sa-4": ["CC-BY-NC-SA-4.0"],
  apache: ["Apache-2.0"],
  "apache-2": ["Apache-2.0"],
  apache2: ["Apache-2.0"],
  "apache 2.0": ["Apache-2.0"],
  bsd: ["BSD-2-Clause", "BSD-3-Clause"],
  "bsd-2": ["BSD-2-Clause"],
  "bsd-3": ["BSD-3-Clause"],
  mpl: ["MPL-2.0"],
  "mpl-2": ["MPL-2.0"],
  mpl2: ["MPL-2.0"],
  "mit / cc0": ["MIT / CC0-1.0"],
  "mit/cc0": ["MIT / CC0-1.0"],
  "mit/cc0-1.0": ["MIT / CC0-1.0"],
  "mit/apache-2.0": ["MIT OR Apache-2.0"],
  "mit / apache-2.0": ["MIT OR Apache-2.0"],
  "apache-2.0 or mit": ["MIT OR Apache-2.0"],
  "apache-2.0 and mit": ["MIT AND Apache-2.0"],
  "mit and apache 2.0": ["MIT AND Apache-2.0"],
  "mit and apache-2": ["MIT AND Apache-2.0"],
  "mit and lgpl-3.0": ["MIT AND LGPL-3.0-only", "MIT AND LGPL-3.0-or-later"],
  "mit and lgpl-3": ["MIT AND LGPL-3.0-only", "MIT AND LGPL-3.0-or-later"],
  "mit and lgpl-3.0+": ["MIT AND LGPL-3.0-or-later"],
  "mit and lgpl-3+": ["MIT AND LGPL-3.0-or-later"],
  "lgpl-3.0-only and mit": ["MIT AND LGPL-3.0-only"],
  "lgpl-3.0-or-later and mit": ["MIT AND LGPL-3.0-or-later"],
};

function formatUnsupportedLicenseError(ctx: string, license: unknown): string {
  const base = `${ctx}: unsupported SPDX license '${String(license)}'`;
  if (typeof license === "string") {
    const normalized = license.trim().replace(/\s+/g, " ").toLowerCase();
    const exact = ALLOWED_LICENSES_BY_LOWER.get(normalized);
    if (exact) return `${base}; use exact SPDX ID '${exact}'`;
    const hints = Object.hasOwn(LICENSE_HINTS, normalized) ? LICENSE_HINTS[normalized] : undefined;
    if (hints && hints.length > 0) {
      return `${base}; use exact SPDX ID ${hints.map((h) => `'${h}'`).join(" or ")}`;
    }
  }
  return `${base}; allowed: ${[...ALLOWED_LICENSES].join(", ")}`;
}

function isMarrowMcRepoUrl(raw: unknown): boolean {
  if (typeof raw !== "string") return false;
  const trimmed = raw.trim();
  try {
    const u = new URL(trimmed);
    const host = u.hostname.toLowerCase();
    if (host !== "github.com" && host !== "www.github.com") return false;
    const first = u.pathname.split("/").find((s) => s.length > 0);
    if (!first) return false;
    return decodeURIComponent(first).toLowerCase() === "marrowmc";
  } catch {
    return /^(?:www\.)?github\.com\/marrowmc(?:\/|$)/i.test(trimmed);
  }
}

function validateEntryLicense(obj: any, ctx: string, errs: string[]): void {
  if (typeof obj.license !== "string" || !ALLOWED_LICENSES.has(obj.license)) {
    errs.push(formatUnsupportedLicenseError(ctx, obj.license));
    return;
  }
  if (COMMUNITY_ONLY_LICENSES.has(obj.license)) {
    if (obj.official === true) {
      errs.push(
        `${ctx}: license '${obj.license}' is only allowed for non-official, community-hosted entries (official must be false)`
      );
    }
    if (isMarrowMcRepoUrl(obj.repo)) {
      errs.push(
        `${ctx}: license '${obj.license}' is only allowed for non-official, community-hosted entries (repo must not be under github.com/MarrowMC/)`
      );
    }
  }
}
// Canonical player-facing permission labels for all 17 engine capabilities (bits 0..15 and 19)
// and 3 privileged host capabilities (bits 16..18), mirroring
// packages/core/manifest/caps.blood in MarrowMC/marrow.
export const ENGINE_CAP_PERMISSIONS = Object.freeze({
  Render: "Graphics & effects",
  WorldRead: "Read nearby world",
  WorldWrite: "Change blocks & world",
  Input: "Keyboard & mouse input",
  Hud: "On-screen UI",
  Assets: "Read mod assets",
  Net: "Multiplayer sync",
  Gen: "World generation",
  Machine: "Machines & automation",
  Host: "Manage server & mods",
  InputWrite: "Control player input",
  MenuWrite: "Interact with open menus",
  Save: "Save mod data",
  Audio: "Play sound",
  Mic: "Use your microphone",
  Files: "Read mod config & read/write mod exports",
  Cache: "Store local cache data",
} as const satisfies Record<string, string>);

export const HOST_CAP_PERMISSIONS = Object.freeze({
  Fs: "Read & write PC files",
  NetRaw: "Direct internet access",
  Process: "Run external programs",
} as const satisfies Record<string, string>);

export const CAP_PERMISSIONS: Readonly<Record<string, string>> = Object.freeze({
  ...ENGINE_CAP_PERMISSIONS,
  ...HOST_CAP_PERMISSIONS,
});

// Display order puts outside-game and sensitive capabilities (including Mic) first.
export const CAP_DISPLAY_ORDER = Object.freeze([
  "Fs",
  "NetRaw",
  "Process",
  "Mic",
  "Audio",
  "InputWrite",
  "MenuWrite",
  "Host",
  "WorldWrite",
  "WorldRead",
  "Net",
  "Files",
  "Save",
  "Cache",
  "Machine",
  "Gen",
  "Render",
  "Hud",
  "Input",
  "Assets",
] as const);

export const ENGINE_CAPS = new Set<string>(Object.keys(ENGINE_CAP_PERMISSIONS));
export const HOST_CAPS = new Set<string>(Object.keys(HOST_CAP_PERMISSIONS));
export const KNOWN_CAPS = new Set<string>(Object.keys(CAP_PERMISSIONS));
const MAX_PERMISSIONS = 32;
const MAX_PERMISSION_LEN = 64;

/**
 * Derives deduplicated, canonical player-facing permission labels from a list
 * of Marrow capability names (with or without a single leading `.`).
 * Sensitive and outside-game capabilities appear first; any unrecognized
 * non-empty name is kept verbatim so a capability is never silently hidden.
 */
export function derivePermissions(caps: readonly string[]): string[] {
  const present = new Set<string>();
  const unknown: string[] = [];
  for (const raw of caps) {
    if (typeof raw !== "string") continue;
    const trimmed = raw.trim();
    const bare = trimmed.startsWith(".") ? trimmed.slice(1) : trimmed;
    if (!bare) continue;
    if (KNOWN_CAPS.has(bare)) {
      present.add(bare);
    } else if (!unknown.includes(bare)) {
      unknown.push(bare);
    }
  }
  const out: string[] = [];
  for (const cap of CAP_DISPLAY_ORDER) {
    if (present.has(cap)) out.push(CAP_PERMISSIONS[cap]);
  }
  for (const u of unknown) out.push(u);
  return out;
}

export function latestNonYankedVersion(versions: unknown): any | null {
  if (!Array.isArray(versions)) return null;
  for (let i = versions.length - 1; i >= 0; i--) {
    const v = versions[i];
    if (v && typeof v === "object" && !v.yanked && typeof v.version === "string") {
      return v;
    }
  }
  return null;
}

/**
 * Returns any canonical permission labels omitted from an explicit
 * `mod.permissions` array for the latest non-yanked version's `caps`, or `null`
 * when `permissions` is omitted or covers every declared capability.
 */
export function missingCanonicalPermissions(mod: any): { version: string; missing: string[] } | null {
  if (mod?.permissions === undefined || !Array.isArray(mod.permissions)) return null;
  const latest = latestNonYankedVersion(mod.versions);
  if (!latest || !Array.isArray(latest.caps)) return null;
  const knownCaps = latest.caps.filter((c: unknown): c is string => typeof c === "string" && KNOWN_CAPS.has(c));
  const required = derivePermissions(knownCaps);
  const present = new Set(
    mod.permissions.filter((p: unknown): p is string => typeof p === "string").map((p: string) => p.trim())
  );
  const missing = required.filter((label) => !present.has(label));
  return missing.length > 0 ? { version: latest.version, missing } : null;
}

export function validateEntryPermissions(mod: any, ctx: string, errs: string[]): void {
  const gap = missingCanonicalPermissions(mod);
  if (!gap) return;
  errs.push(
    `${ctx}: permissions omits canonical label(s) for ${gap.version} caps: ${gap.missing
      .map((s) => JSON.stringify(s))
      .join(", ")} (omit 'permissions' to derive automatically from caps, or include every canonical label)`
  );
}
// The launcher refuses a whole entry file when one value in it breaks these rules.
// Windows keeps names like "con" and "com1" for devices.
const ID_RE = /^(?!(?:con|prn|aux|nul|com[1-9]|lpt[1-9])$)[a-z][a-z0-9-]{1,62}$/;
// A version is also a file name: at most 64 characters, no dot at the end.
const SEMVER_RE = /^(?=.{1,64}$)(?!.*\.$)(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const MAX_VERSIONS = 1023;
const MAX_LAYERS = 63;
const MAX_LAYER_URLS = 7;
const MAX_PACK_MODS = 1023;
export const MAX_MOD_DEPS = 64;
export const MAX_DEP_REQ_LEN = 128;
const MAX_DEP_REQ_SETS = 16;
const MAX_DEP_REQ_COMPARATORS = 32;
const MAX_SDK_DEP_ID_LEN = 256;
// SDK-bundled manifest dependencies (such as marrow/kits/vanilla) resolved from --sdk by marrow fuse.
const SDK_DEP_ID_RE = /^marrow\/[a-z][a-z0-9_-]*(?:\/[a-z][a-z0-9_-]*)*$/;
// Mirrors packages/core/semver/req.blood (literal ASCII space only; rejects control and shell chars).
const DEP_WILDCARD_RE = /^(?:[*xX]|(?:0|[1-9]\d*)\.[*xX](?:\.[*xX])?|(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.[*xX])$/;
const DEP_COMPARATOR_RE =
  /^(?:>=|<=|>|<|=|\^|~)? *(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?)?)?$/;

export interface ModDepSpec {
  id: string;
  req: string;
}

export function isSdkDepId(id: string): boolean {
  return id.length <= MAX_SDK_DEP_ID_LEN && SDK_DEP_ID_RE.test(id);
}

export function isValidDepId(id: string): boolean {
  return ID_RE.test(id) || isSdkDepId(id);
}

export function isValidDepReq(req: string): boolean {
  if (typeof req !== "string" || req.length === 0 || req.length > MAX_DEP_REQ_LEN) return false;
  if (req.trim() !== req || /[\x00-\x1f\x7f]/.test(req)) return false;
  const sets = req.split("||");
  if (sets.length > MAX_DEP_REQ_SETS) return false;
  let total = 0;
  for (const rawSet of sets) {
    if (rawSet.includes("|")) return false;
    const parts = rawSet.split(",");
    for (const rawCmp of parts) {
      const cmp = rawCmp.replace(/^ +| +$/g, "");
      if (!cmp) return false;
      total++;
      if (total > MAX_DEP_REQ_COMPARATORS) return false;
      if (!DEP_WILDCARD_RE.test(cmp) && !DEP_COMPARATOR_RE.test(cmp)) return false;
    }
  }
  return total > 0;
}

const HEX64_RE = /^[0-9a-f]{64}$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const LOGIN_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/;
const MC_VERSION_RE = /^[0-9A-Za-z][0-9A-Za-z._-]{0,31}$/;
export const MAX_LAYER_BYTES = 128 * 1024 * 1024;
export const MAX_CODE_BYTES = 64 * 1024 * 1024;
// Mirrors packages/core/manifest/archive.blood in MarrowMC/marrow:
// MAX_ARCHIVE_ENTRIES (4096) for .marrow code archives and
// MAX_ASSETS_ARCHIVE_ENTRIES (65534) for companion assets .zip layers.
// Other non-code ZIP layers (lang, audio, overrides) stay capped at 16384.
export const MAX_CODE_ZIP_ENTRIES = 4096;
export const MAX_ZIP_ENTRIES = 16384;
export const MAX_ASSETS_ZIP_ENTRIES = 65534;

export function maxZipEntriesForLayer(kind: string): number {
  if (kind === "code") return MAX_CODE_ZIP_ENTRIES;
  if (kind === "assets") return MAX_ASSETS_ZIP_ENTRIES;
  return MAX_ZIP_ENTRIES;
}
const MAX_ZIP_RATIO = 100;
export const MAX_MANIFEST_BYTES = 256 * 1024;
const MAX_PACKAGE_BLOOD_FILES = 64;
const MAX_SUBMOD_MANIFEST_FILES = 64;
const MAX_TOTAL_MANIFEST_BYTES = 2 * 1024 * 1024;
const ZIP_FLAG_DATA_DESC = 0x0008;
const ZIP_FLAG_UNSUPPORTED_MASK = 0x0001 | 0x0020 | 0x0040 | 0x2000;
const ZIP64_SENTINEL_U32 = 0xffffffff;
export const RETRYABLE_HTTP_STATUSES = new Set([404, 429, 502, 503, 504]);
export const DEFAULT_FETCH_RETRY_DELAYS_MS = [2_000, 5_000, 10_000] as const;
export const MAX_RETRY_AFTER_MS = 15_000;
export const FRESH_RELEASE_404_HINT =
  "(if this release was just published, GitHub can take a few minutes to serve it; re-run the check shortly)";
const NO_CACHE_HEADERS = { "Cache-Control": "no-cache", Pragma: "no-cache" } as const;
const FORBIDDEN_EXTS = [".dll", ".so", ".dylib", ".exe", ".class", ".jar", ".wasm"];

export const MAX_CONTENT_MCNT_BYTES = 16 * 1024 * 1024;
export const MAX_TOTAL_CONTENT_MCNT_BYTES = 32 * 1024 * 1024;
const MAX_CONTENT_MCNT_STR_POOL_BYTES = 8 * 1024 * 1024;
const MCNT_MAGIC = 0x4d434e54;
const MCNT_VERSION = 1;
const MCNT_FLAG_BLAKE3 = 1;
const MCNT_FLAG_EXT_DIR = 1 << 16;
const MCNT_FLAGS_KNOWN_MASK = 0x0001ffff;
const MCNT_HEADER_BYTES = 64;
const MCNT_DIR_ENTRY_BYTES = 16;
const MCNT_TABLE_COUNT = 16;
export const MCNT_HEADER_AND_DIR_BYTES = 320;
const MCNT_MAX_TOTAL_RECORDS = 65536;
const MEXT_MAGIC = 0x5458454d;
const MEXT_VERSION = 1;
const MEXT_MAX_ENTRIES = 256;
const MCNT_TABLE_NAMES = [
  "block", "item", "fluid", "chemical", "entity", "enchantment", "effect", "damage_type",
  "sound", "particle", "biome", "dimension", "creative_tab", "keybind", "advancement", "state_prop",
] as const;
const MCNT_TABLE_STRIDES = [48, 88, 56, 48, 56, 40, 32, 32, 40, 40, 64, 48, 32, 32, 56, 32] as const;
const MCNT_TABLE_MAX_RECORDS = [
  16384, 16384, 4096, 16384, 4096, 16384, 16384, 16384,
  16384, 16384, 4096, 256, 256, 256, 16384, 16384,
] as const;
const MCNT_DIR_SLOT_FLAGS = [
  1 << 1, 1 << 2, 1 << 4, 1 << 6, 1 << 5, 1 << 8, 1 << 10, 1 << 13,
  1 << 15, 1 << 14, 1 << 12, 1 << 11, 1 << 9, 1 << 16, 1 << 7, 1 << 3,
] as const;
const MCNT_KNOWN_MEXT_TAGS = new Set<number>([
  0x5645474d, 0x4745534d, 0x4a52504d, 0x3254494d, 0x4d41494d, 0x4c4b534d,
  0x544d534d, 0x4e54424d, 0x5041424d, 0x5054424d, 0x544f504d, 0x584e454d,
  0x4e50534d, 0x424d5a4d, 0x3258424d, 0x494f504d, 0x5250564d, 0x4c42564d,
  0x4f53424d, 0x4943424d, 0x4645424d, 0x444d424d, 0x4b43534d, 0x4354424d, 0x4441524d,
  0x4854564d, 0x5355494d, 0x4b42494d, 0x444d494d, 0x5043424d, 0x4453454d, 0x4441454d, 0x494d544d, 0x5053424d, 0x534c504d, 0x4943444d, 0x4344494d, 0x4153424d, 0x4f48424d,
]);
const CONTENT_MCNT_SUBMOD_RE = /^mods\/([^/\\.][^/\\]*)\/content\.mcnt$/;
const RESERVED_CONTENT_NAMESPACES = new Set<string>(["minecraft", "marrow", "c"]);
const STRICT_CONTENT_NS_RE = /^[a-z0-9_.-]{1,64}$/;

export interface ContentMcntSummary {
  entry: string;
  ownerId: string;
  extraNamespaces: string[];
  bytes: number;
  blake3: string;
  flags: number;
  coreRecords: number;
  hasExtensions: boolean;
  tableCounts: Record<string, number>;
}

export function hasBloodExt(name: string): boolean {
  return name.replace(/[. ]+$/, "").toLowerCase().endsWith(".blood");
}

export function hasMcntExt(name: string): boolean {
  return name.replace(/[. ]+$/, "").toLowerCase().endsWith(".mcnt");
}

export function isAllowedContentMcntPath(name: string): boolean {
  return name === "content.mcnt" || CONTENT_MCNT_SUBMOD_RE.test(name);
}

export function isValidContentNamespace(ns: string): boolean {
  return (
    STRICT_CONTENT_NS_RE.test(ns) &&
    !ns.startsWith(".") &&
    !ns.endsWith(".") &&
    !ns.includes("..") &&
    !RESERVED_CONTENT_NAMESPACES.has(ns)
  );
}

export function formatContentMcntNotice(ctx: string, s: ContentMcntSummary): string {
  const parts = Object.entries(s.tableCounts).map(([k, v]) => `${k}=${v}`);
  const counts = parts.length > 0 ? parts.join(", ") : "0 core tables";
  const extNote = s.hasExtensions ? ", has extension chunks" : "";
  const nsNote = s.extraNamespaces.length > 0 ? `; extra namespaces: [${s.extraNamespaces.join(", ")}]` : "";
  return `${ctx}: code archive includes ${s.entry} (${s.bytes} B, ${s.coreRecords} core records: ${counts}${extNote}${nsNote}; blake3=${s.blake3.slice(0, 16)}..; inspect with 'marrow inspect')`;
}

/**
 * Statically validates an `MCNT` v1 data-only `content.mcnt` envelope, directory,
 * `MEXT` tag allowlist, and embedded BLAKE3-256 digest without executing code.
 * Full per-record, namespace, and canonical round-trip validation runs in `marrow fuse`.
 */
export function scanMcntBinary(
  buf: Uint8Array,
  entry = "content.mcnt",
  ownerId = "",
  extraNamespaces: string[] = []
): { errs: string[]; summary?: ContentMcntSummary } {
  if (buf.length > MAX_CONTENT_MCNT_BYTES) {
    return { errs: [`${entry} exceeds maximum size (${buf.length} > ${MAX_CONTENT_MCNT_BYTES} bytes)`] };
  }
  if (buf.length < MCNT_HEADER_AND_DIR_BYTES) {
    return { errs: [`${entry} truncated: ${buf.length} bytes (need at least ${MCNT_HEADER_AND_DIR_BYTES})`] };
  }
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  if (dv.getUint32(0, true) !== MCNT_MAGIC) {
    return { errs: [`${entry} bad magic (expected MCNT / 0x4D434E54)`] };
  }
  const ver = dv.getUint32(4, true);
  if (ver !== MCNT_VERSION) {
    return { errs: [`${entry} unsupported MCNT version ${ver} (expected ${MCNT_VERSION})`] };
  }
  const flags = dv.getUint32(8, true);
  if ((flags & MCNT_FLAG_BLAKE3) === 0) {
    return { errs: [`${entry} missing required BLAKE3 digest flag`] };
  }
  if ((flags & ~MCNT_FLAGS_KNOWN_MASK) !== 0) {
    const unk = (flags & ~MCNT_FLAGS_KNOWN_MASK) >>> 0;
    return { errs: [`${entry} contains unknown header flag bits 0x${unk.toString(16).padStart(8, "0")}`] };
  }
  const tableCount = dv.getUint32(12, true);
  if (tableCount !== MCNT_TABLE_COUNT) {
    return { errs: [`${entry} invalid table_count ${tableCount} (expected ${MCNT_TABLE_COUNT})`] };
  }
  const totalBig = dv.getBigUint64(16, true);
  if (totalBig < BigInt(MCNT_HEADER_AND_DIR_BYTES)) {
    return { errs: [`${entry} invalid total_bytes ${totalBig.toString()}`] };
  }
  if (totalBig > BigInt(buf.length)) {
    return { errs: [`${entry} truncated: header declares ${totalBig.toString()} bytes, got ${buf.length}`] };
  }
  if (totalBig !== BigInt(buf.length)) {
    return { errs: [`${entry} trailing bytes: header declares ${totalBig.toString()} bytes, got ${buf.length}`] };
  }
  const total = Number(totalBig);
  const poolOff = dv.getUint32(24, true);
  const poolLen = dv.getUint32(28, true);
  if (poolLen > MAX_CONTENT_MCNT_STR_POOL_BYTES) {
    return { errs: [`${entry} string pool exceeds ${MAX_CONTENT_MCNT_STR_POOL_BYTES} bytes (${poolLen})`] };
  }
  const ranges: Array<[number, number]> = [];
  if (poolLen === 0) {
    if (poolOff !== 0) return { errs: [`${entry} empty string pool must have offset 0`] };
  } else {
    if (poolOff < MCNT_HEADER_AND_DIR_BYTES || (poolOff & 7) !== 0 || poolOff > total || poolLen > total - poolOff) {
      return { errs: [`${entry} string pool offset/length is unaligned or out of bounds`] };
    }
    ranges.push([poolOff, poolOff + poolLen]);
  }

  let coreRecords = 0;
  const tableCounts: Record<string, number> = {};
  for (let t = 0; t < MCNT_TABLE_COUNT; t++) {
    const base = MCNT_HEADER_BYTES + t * MCNT_DIR_ENTRY_BYTES;
    const off = dv.getUint32(base, true);
    const cnt = dv.getUint32(base + 4, true);
    const stride = dv.getUint32(base + 8, true);
    const extOff = dv.getUint32(base + 12, true);
    const tname = MCNT_TABLE_NAMES[t];
    if (stride !== MCNT_TABLE_STRIDES[t]) {
      return { errs: [`${entry} table '${tname}' has invalid stride ${stride} (expected ${MCNT_TABLE_STRIDES[t]})`] };
    }
    if (cnt > MCNT_TABLE_MAX_RECORDS[t]) {
      return { errs: [`${entry} table '${tname}' count ${cnt} exceeds limit ${MCNT_TABLE_MAX_RECORDS[t]}`] };
    }
    if (cnt === 0) {
      if (off !== 0) return { errs: [`${entry} empty table '${tname}' must have offset 0`] };
    } else {
      if (off < MCNT_HEADER_AND_DIR_BYTES || (off & 7) !== 0 || off > total || cnt > Math.floor((total - off) / stride)) {
        return { errs: [`${entry} table '${tname}' offset/count is unaligned or out of bounds`] };
      }
      const end = off + cnt * stride;
      for (const [rs, re] of ranges) {
        if (off < re && rs < end) return { errs: [`${entry} table '${tname}' overlaps another section`] };
      }
      ranges.push([off, end]);
      tableCounts[tname] = cnt;
    }
    const bit = MCNT_DIR_SLOT_FLAGS[t];
    if ((flags & bit) === 0) {
      if (extOff !== 0) return { errs: [`${entry} directory slot ${t} has non-zero ext_off while flag is clear`] };
    } else if (extOff < MCNT_HEADER_AND_DIR_BYTES || (extOff & 7) !== 0 || extOff >= total) {
      return { errs: [`${entry} directory slot ${t} has invalid or unaligned ext_off`] };
    }
    coreRecords += cnt;
  }
  if (coreRecords > MCNT_MAX_TOTAL_RECORDS) {
    return { errs: [`${entry} core record count ${coreRecords} exceeds limit ${MCNT_MAX_TOTAL_RECORDS}`] };
  }

  if ((flags & MCNT_FLAG_EXT_DIR) !== 0) {
    const moff = dv.getUint32(MCNT_HEADER_BYTES + 13 * MCNT_DIR_ENTRY_BYTES + 12, true);
    if (16 > total - moff || dv.getUint32(moff, true) !== MEXT_MAGIC) {
      return { errs: [`${entry} has invalid or truncated MEXT directory header`] };
    }
    const mver = dv.getUint16(moff + 4, true);
    const mcnt = dv.getUint16(moff + 6, true);
    const nextOff = dv.getUint32(moff + 8, true);
    const mrsv = dv.getUint32(moff + 12, true);
    if (mver !== MEXT_VERSION || mrsv !== 0 || nextOff !== 0) {
      return { errs: [`${entry} has unsupported, chained, or malformed MEXT directory header`] };
    }
    if (mcnt === 0 || mcnt > MEXT_MAX_ENTRIES || mcnt > Math.floor((total - moff - 16) / 16)) {
      return { errs: [`${entry} MEXT entry count ${mcnt} is empty or out of bounds`] };
    }
    for (let i = 0; i < mcnt; i++) {
      const at = moff + 16 + i * 16;
      const tag = dv.getUint32(at, true);
      const eOff = dv.getUint32(at + 4, true);
      const eLen = dv.getUint32(at + 8, true);
      const eFlags = dv.getUint16(at + 14, true);
      if (!MCNT_KNOWN_MEXT_TAGS.has(tag)) {
        return { errs: [`${entry} contains unknown MEXT extension chunk 0x${tag.toString(16).padStart(8, "0")}`] };
      }
      if (eFlags !== 0) {
        return { errs: [`${entry} MEXT chunk 0x${tag.toString(16).padStart(8, "0")} has unsupported flags ${eFlags}`] };
      }
      if (eLen < 16 || eOff < MCNT_HEADER_AND_DIR_BYTES || (eOff & 7) !== 0 || eOff > total || eLen > total - eOff) {
        return { errs: [`${entry} MEXT chunk 0x${tag.toString(16).padStart(8, "0")} is out of bounds or unaligned`] };
      }
    }
  }

  let wantDigest = "";
  for (let i = 32; i < 64; i++) wantDigest += buf[i].toString(16).padStart(2, "0");
  const digestInput = new Uint8Array(total - 32);
  digestInput.set(buf.subarray(0, 32), 0);
  digestInput.set(buf.subarray(64, total), 32);
  const gotDigest = blake3Hex(digestInput);
  if (gotDigest !== wantDigest) {
    return { errs: [`${entry} BLAKE3-256 digest mismatch (expected ${wantDigest}, got ${gotDigest})`] };
  }

  return {
    errs: [],
    summary: {
      entry,
      ownerId,
      extraNamespaces,
      bytes: total,
      blake3: blake3Hex(buf),
      flags,
      coreRecords,
      hasExtensions: (flags & ~MCNT_FLAG_BLAKE3) !== 0,
      tableCounts,
    },
  };
}

export function shouldBlockAutoMergeForContentMcnt(official: boolean, mcntCount: number): boolean {
  return !official && mcntCount > 0;
}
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

const CRC32_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    t[i] = c >>> 0;
  }
  return t;
})();

export function crc32(buf: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC32_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

export interface ZipCdEntry {
  name: string;
  nameBytes: Uint8Array;
  isDir: boolean;
  flags: number;
  method: number;
  crc: number;
  compSize: number;
  uncompSize: number;
  lfhOff: number;
}

function isUnsafeZipPath(name: string): boolean {
  if (!name || name.startsWith("/") || name.includes("\\") || name.includes(":") || name.includes("\0")) {
    return true;
  }
  for (let i = 0; i < name.length; i++) {
    const c = name.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return true;
  }
  const trimmed = name.endsWith("/") ? name.slice(0, -1) : name;
  if (!trimmed) return true;
  const segs = trimmed.split("/");
  for (const s of segs) {
    if (!s || s === "." || s === ".." || s.endsWith(".") || s.endsWith(" ")) return true;
  }
  return false;
}

/**
 * Locates the unique ZIP end-of-central-directory record whose comment length
 * reaches the exact end of the buffer. Rejects ambiguous archives with more
 * than one matching EOCD (mirrors packages/core/zip/reader.blood find_eocd).
 */
export function findZipEocd(buf: Uint8Array): { ok: true; offset: number } | { ok: false; error: string } {
  if (buf.length < 22) return { ok: false, error: "archive too small to be a ZIP" };
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const minOff = Math.max(0, buf.length - 65557);
  let found = -1;
  for (let i = buf.length - 22; i >= minOff; i--) {
    if (dv.getUint32(i, true) === 0x06054b50 && i + 22 + dv.getUint16(i + 20, true) === buf.length) {
      if (found >= 0) {
        return { ok: false, error: "ambiguous ZIP archive: multiple end-of-central-directory records" };
      }
      found = i;
    }
  }
  if (found < 0) return { ok: false, error: "missing ZIP end-of-central-directory record" };
  return { ok: true, offset: found };
}

export function inspectZipCentralDirectory(
  buf: Uint8Array,
  requireManifest: boolean,
  maxEntries: number,
  allowedPrefixes?: readonly string[]
): { errs: string[]; cdOff: number; entries: ZipCdEntry[] } {
  const errs: string[] = [];
  const entries: ZipCdEntry[] = [];
  const eocdRes = findZipEocd(buf);
  if (!eocdRes.ok) return { errs: [eocdRes.error], cdOff: 0, entries };
  const eocd = eocdRes.offset;
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const diskNo = dv.getUint16(eocd + 4, true);
  const cdDisk = dv.getUint16(eocd + 6, true);
  const countDisk = dv.getUint16(eocd + 8, true);
  const count = dv.getUint16(eocd + 10, true);
  const cdSize = dv.getUint32(eocd + 12, true);
  const cdOff = dv.getUint32(eocd + 16, true);
  if (diskNo !== 0 || cdDisk !== 0 || countDisk !== count) {
    return { errs: ["multi-disk ZIP archives are not allowed"], cdOff: 0, entries };
  }
  if (count > maxEntries) {
    return { errs: [`too many ZIP entries (${count} > ${maxEntries})`], cdOff: 0, entries };
  }
  if (cdOff === ZIP64_SENTINEL_U32 || cdSize === ZIP64_SENTINEL_U32) {
    return { errs: ["ZIP64 archives are not supported"], cdOff: 0, entries };
  }
  if (cdOff > eocd || cdSize > eocd - cdOff) {
    return { errs: ["invalid ZIP central directory offset"], cdOff: 0, entries };
  }

  let pos = cdOff;
  let totalUncomp = 0;
  let sawManifest = false;
  const seenKeys = new Set<string>();
  const dec = new TextDecoder("utf-8", { fatal: true });
  for (let i = 0; i < count; i++) {
    if (pos + 46 > eocd || dv.getUint32(pos, true) !== 0x02014b50) {
      errs.push(`corrupt ZIP central directory header at entry ${i}`);
      break;
    }
    const flags = dv.getUint16(pos + 8, true);
    const method = dv.getUint16(pos + 10, true);
    const crc = dv.getUint32(pos + 16, true);
    const compSize = dv.getUint32(pos + 20, true);
    const uncompSize = dv.getUint32(pos + 24, true);
    const nameLen = dv.getUint16(pos + 28, true);
    const extraLen = dv.getUint16(pos + 30, true);
    const commentLen = dv.getUint16(pos + 32, true);
    const extAttrs = dv.getUint32(pos + 38, true);
    const lfhOff = dv.getUint32(pos + 42, true);
    if (flags & 0x0001) {
      errs.push(`encrypted ZIP entry ${i} is not allowed`);
    } else if (flags & ZIP_FLAG_UNSUPPORTED_MASK) {
      errs.push(`unsupported ZIP flags 0x${flags.toString(16)} at entry ${i}`);
    }
    if (method !== 0 && method !== 8) errs.push(`unsupported ZIP method ${method} at entry ${i}`);
    if (compSize === ZIP64_SENTINEL_U32 || uncompSize === ZIP64_SENTINEL_U32 || lfhOff === ZIP64_SENTINEL_U32) {
      errs.push(`ZIP64 entry ${i} is not supported`);
    }
    if (pos + 46 + nameLen > eocd) {
      errs.push(`truncated ZIP filename at entry ${i}`);
      break;
    }
    const nameBytes = buf.subarray(pos + 46, pos + 46 + nameLen);
    let name = "";
    try {
      name = dec.decode(nameBytes);
    } catch {
      errs.push(`non-UTF-8 ZIP filename at entry ${i}`);
      break;
    }
    const isDir = name.endsWith("/");
    const unixMode = (extAttrs >>> 16) & 0xf000;
    if (unixMode === 0xa000) {
      errs.push(`symlink ZIP entry ${i} is not allowed`);
    } else if (unixMode !== 0 && unixMode !== (isDir ? 0x4000 : 0x8000)) {
      errs.push(`special-file ZIP entry ${i} is not allowed`);
    }
    if (isUnsafeZipPath(name)) {
      errs.push(`unsafe ZIP path: ${name}`);
    }
    if (hasForbiddenBinaryExt(name)) {
      errs.push(`forbidden binary in archive (source-only policy): ${name}`);
    }
    const baseName = isDir ? name.slice(0, -1) : name;
    if (!requireManifest && hasBloodExt(baseName)) {
      errs.push(`.blood files are only allowed in code layers: ${name}`);
    }
    if (allowedPrefixes && allowedPrefixes.length > 0 && !allowedPrefixes.some((p) => name.startsWith(p))) {
      errs.push(`disallowed path '${name}' (expected prefix ${allowedPrefixes.join(" or ")})`);
    }
    if (hasMcntExt(baseName)) {
      if (!requireManifest) {
        errs.push(`.mcnt files are only allowed in code layers: ${name}`);
      } else if (isDir) {
        errs.push(`${name} must be a regular file, not a directory`);
      } else if (!isAllowedContentMcntPath(name)) {
        errs.push(`disallowed .mcnt path '${name}' (expected exact lowercase content.mcnt or mods/<dir>/content.mcnt)`);
      } else if (uncompSize > MAX_CONTENT_MCNT_BYTES) {
        errs.push(`${name} exceeds maximum size (${uncompSize} > ${MAX_CONTENT_MCNT_BYTES} bytes)`);
      }
    }
    if (method === 0 && compSize !== uncompSize) {
      errs.push(`stored ZIP size mismatch: ${name}`);
    }
    if (uncompSize > 0 && (compSize === 0 || uncompSize > compSize * MAX_ZIP_RATIO)) {
      errs.push(`ZIP expansion ratio exceeds ${MAX_ZIP_RATIO}x: ${name}`);
    }
    totalUncomp += uncompSize;
    if (totalUncomp > MAX_LAYER_BYTES * 2) {
      errs.push(`ZIP total uncompressed size exceeds cap`);
      break;
    }
    const normKey = (isDir ? name.slice(0, -1) : name).toLowerCase();
    const isManifestKey = normKey === "marrow.blood";
    const isPkgKey = normKey === "package.blood" || normKey.endsWith("/package.blood");
    if (seenKeys.has(normKey)) {
      if (isManifestKey) {
        errs.push(`duplicate marrow.blood entry in archive: ${name}`);
      } else if (isPkgKey || requireManifest) {
        errs.push(`duplicate ZIP entry in archive: ${name}`);
      }
    } else {
      seenKeys.add(normKey);
    }
    if (isManifestKey) {
      if (isDir) {
        errs.push("marrow.blood must be a regular file, not a directory");
      } else if (name !== "marrow.blood") {
        errs.push(`root manifest must be lowercase 'marrow.blood', got '${name}'`);
      } else {
        sawManifest = true;
      }
    }
    entries.push({ name, nameBytes, isDir, flags, method, crc, compSize, uncompSize, lfhOff });
    const nextPos = pos + 46 + nameLen + extraLen + commentLen;
    if (nextPos > eocd) {
      errs.push(`truncated ZIP central directory record at entry ${i}`);
      break;
    }
    pos = nextPos;
  }
  if (requireManifest && !sawManifest) {
    errs.push("code layer is missing root marrow.blood");
  }
  return { errs, cdOff, entries };
}

export function scanZipSafety(
  buf: Uint8Array,
  requireManifest: boolean,
  maxEntries: number = requireManifest ? MAX_CODE_ZIP_ENTRIES : MAX_ZIP_ENTRIES,
  allowedPrefixes?: readonly string[]
): string[] {
  return inspectZipCentralDirectory(buf, requireManifest, maxEntries, allowedPrefixes).errs;
}

export function readZipEntryBytesSafe(
  buf: Uint8Array,
  cdOff: number,
  entry: ZipCdEntry,
  maxBytes: number
): { ok: true; data: Uint8Array } | { ok: false; error: string } {
  if (entry.isDir) return { ok: false, error: `${entry.name} must be a regular file` };
  if (entry.uncompSize > maxBytes) {
    return { ok: false, error: `${entry.name} exceeds maximum size (${entry.uncompSize} > ${maxBytes} bytes)` };
  }
  if (entry.compSize > maxBytes * 2) {
    return { ok: false, error: `${entry.name} compressed size exceeds limit (${entry.compSize} bytes)` };
  }
  if (entry.uncompSize > 0 && (entry.compSize === 0 || entry.uncompSize > entry.compSize * MAX_ZIP_RATIO)) {
    return { ok: false, error: `${entry.name} ZIP expansion ratio exceeds ${MAX_ZIP_RATIO}x` };
  }
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const loff = entry.lfhOff;
  if (loff > cdOff || cdOff - loff < 30 || dv.getUint32(loff, true) !== 0x04034b50) {
    return { ok: false, error: `corrupt ZIP local file header for ${entry.name}` };
  }
  const lFlags = dv.getUint16(loff + 6, true);
  const lMethod = dv.getUint16(loff + 8, true);
  const lCrc = dv.getUint32(loff + 14, true);
  const lComp = dv.getUint32(loff + 18, true);
  const lUncomp = dv.getUint32(loff + 22, true);
  const lNameLen = dv.getUint16(loff + 26, true);
  const lExtraLen = dv.getUint16(loff + 28, true);
  if ((lFlags & ZIP_FLAG_UNSUPPORTED_MASK) !== 0) {
    return { ok: false, error: `unsupported ZIP local header flags for ${entry.name}` };
  }
  if ((lFlags & ZIP_FLAG_DATA_DESC) !== (entry.flags & ZIP_FLAG_DATA_DESC) || lMethod !== entry.method) {
    return { ok: false, error: `ZIP local/central header mismatch for ${entry.name}` };
  }
  if (lComp === ZIP64_SENTINEL_U32 || lUncomp === ZIP64_SENTINEL_U32) {
    return { ok: false, error: `ZIP64 local header is not supported for ${entry.name}` };
  }
  const matchesCd = lCrc === entry.crc && lComp === entry.compSize && lUncomp === entry.uncompSize;
  if ((entry.flags & ZIP_FLAG_DATA_DESC) === 0) {
    if (!matchesCd) return { ok: false, error: `ZIP local/central size or CRC mismatch for ${entry.name}` };
  } else {
    const zeroed = lCrc === 0 && lComp === 0 && lUncomp === 0;
    if (!zeroed && !matchesCd) {
      return { ok: false, error: `ZIP local/central data-descriptor mismatch for ${entry.name}` };
    }
  }
  const varLen = lNameLen + lExtraLen;
  if (varLen > cdOff - loff - 30) {
    return { ok: false, error: `truncated ZIP local file header for ${entry.name}` };
  }
  if (lNameLen !== entry.nameBytes.length) {
    return { ok: false, error: `ZIP local/central filename mismatch for ${entry.name}` };
  }
  for (let i = 0; i < lNameLen; i++) {
    if (buf[loff + 30 + i] !== entry.nameBytes[i]) {
      return { ok: false, error: `ZIP local/central filename mismatch for ${entry.name}` };
    }
  }
  const dataStart = loff + 30 + varLen;
  if (entry.compSize > cdOff - dataStart) {
    return { ok: false, error: `truncated ZIP data for ${entry.name}` };
  }
  const comp = buf.subarray(dataStart, dataStart + entry.compSize);
  let data: Uint8Array;
  if (entry.method === 0) {
    if (entry.compSize !== entry.uncompSize) {
      return { ok: false, error: `stored ZIP size mismatch for ${entry.name}` };
    }
    data = comp;
  } else if (entry.method === 8) {
    try {
      data = inflateRawSync(comp, { maxOutputLength: Math.max(1, Math.min(entry.uncompSize, maxBytes)) });
    } catch {
      return { ok: false, error: `failed to inflate ${entry.name} (corrupt or exceeds declared size)` };
    }
  } else {
    return { ok: false, error: `unsupported ZIP method ${entry.method} for ${entry.name}` };
  }
  if (data.length !== entry.uncompSize || data.length > maxBytes) {
    return {
      ok: false,
      error: `ZIP uncompressed size mismatch for ${entry.name} (expected ${entry.uncompSize}, got ${data.length})`,
    };
  }
  const gotCrc = crc32(data);
  if (gotCrc !== entry.crc) {
    return { ok: false, error: `ZIP CRC-32 mismatch for ${entry.name}` };
  }
  return { ok: true, data };
}

function readZipEntryTextSafe(
  buf: Uint8Array,
  cdOff: number,
  entry: ZipCdEntry,
  maxBytes: number
): { ok: true; text: string; byteLen: number } | { ok: false; error: string } {
  const res = readZipEntryBytesSafe(buf, cdOff, entry, maxBytes);
  if (!res.ok) return res;
  const data = res.data;
  let text = "";
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(data);
  } catch {
    return { ok: false, error: `${entry.name} is not valid UTF-8` };
  }
  if (text.includes("\0")) {
    return { ok: false, error: `${entry.name} contains a NUL byte` };
  }
  return { ok: true, text, byteLen: data.length };
}

// ---------------------------------------------------------------------------
// marrow.blood manifest parser & package.blood policy check (static, no exec)
// Mirrors packages/core/manifest/parser.blood and cli/cmd_registry.blood.
// ---------------------------------------------------------------------------
export type ManifestKind = "Mod" | "Library" | "Kit" | "Pack";
export type ManifestSide = "client" | "server" | "both";

export interface ParsedMarrowManifest {
  kind: ManifestKind;
  id: string;
  name: string;
  version: string;
  side: ManifestSide;
  mc: string[];
  caps: string[];
  allowCaps: string[];
  deps: ModDepSpec[];
  namespaces: string[];
}

const VALID_MANIFEST_HEADINGS = new Set<string>(["Mod", "Library", "Kit", "Pack"]);

// Mirrors packages/core/manifest/client_cfg.blood (MCFG v1).
const MCFG_MAX_KEYS_PER_MOD = 1024;
const MCFG_MAX_KEY_BYTES = 1024;
const MCFG_MAX_KEY_DEPTH = 64;
const MCFG_MOD_ID_RE = /^[a-z0-9_-]{1,64}$/;
const MCFG_WINDOWS_RESERVED = new Set<string>([
  "con", "prn", "aux", "nul",
  "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
  "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
]);
const MCFG_SHARED_EPHEMERAL_KEYS = new Set<string>([
  "jei.open_category",
  "jei.show_recipes",
  "jei.show_uses",
  "jei.search",
]);
const MCFG_JEI_EPHEMERAL_KEYS = new Set<string>([
  "open_category",
  "show_recipes",
  "show_uses",
  "search",
]);
const UTF8_ENCODER = new TextEncoder();

function isValidMcfgModId(modId: string): boolean {
  return modId !== "marrow" && MCFG_MOD_ID_RE.test(modId) && !MCFG_WINDOWS_RESERVED.has(modId);
}

function isValidClientCfgKey(key: string): boolean {
  const raw = UTF8_ENCODER.encode(key);
  const n = raw.length;
  if (n === 0 || n > MCFG_MAX_KEY_BYTES) return false;
  if (n >= 2 && raw[0] === 0x5f && raw[1] === 0x5f) return false;
  if (MCFG_SHARED_EPHEMERAL_KEYS.has(key)) return false;
  if (raw[0] === 0x2e || raw[n - 1] === 0x2e) return false;
  let prevDot = false;
  let depth = 1;
  for (let i = 0; i < n; i++) {
    const c = raw[i];
    if (c <= 0x20 || c === 0x7f) return false;
    if (c === 0xef && i + 2 < n && raw[i + 1] === 0xbb && raw[i + 2] === 0xbf) return false;
    if (
      c === 0x3d || // =
      c === 0x3a || // :
      c === 0x22 || // "
      c === 0x5b || // [
      c === 0x5d || // ]
      c === 0x5c || // \
      c === 0x23 || // #
      c === 0x3b    // ;
    ) {
      return false;
    }
    if (c === 0x2f && i + 1 < n && raw[i + 1] === 0x2f) return false;
    if (c === 0x2e) {
      if (prevDot) return false;
      depth++;
      if (depth > MCFG_MAX_KEY_DEPTH) return false;
      prevDot = true;
    } else {
      prevDot = false;
    }
  }
  return true;
}

function isValidClientCfgKeyForMod(modId: string, key: string): boolean {
  if (!isValidClientCfgKey(key)) return false;
  if (modId === "jei" && MCFG_JEI_EPHEMERAL_KEYS.has(key)) return false;
  return true;
}

// Mirrors packages/core/manifest/keybinds.blood.
const KEYBIND_MAX_PER_MOD = 256;
const KEYBIND_MAX_NS_BYTES = 64;
const KEYBIND_MAX_PATH_BYTES = 128;
const KEYBIND_MAX_ID_BYTES = 193;
const KEYBIND_MAX_CATEGORY_BYTES = 128;
const KEYBIND_MAX_MOUSE_BUTTON = 32;
const KEYBIND_VALID_FIELDS = "id, category, default_key, key_type, mods, context";
const KEYBIND_KEY_TYPES = new Set<string>(["Keyboard", "Mouse"]);
const KEYBIND_CONTEXTS = new Set<string>(["InGame", "Gui", "Universal", "Any"]);
const KEYBIND_MODS = new Set<string>(["Shift", "Ctrl", "Alt", "Super"]);
const U32_MAX = 0xffff_ffffn;
const U64_MAX = 0xffff_ffff_ffff_ffffn;

function isValidKeybindPart(s: string, maxLen: number, allowSlash: boolean, allowUpper = false): boolean {
  if (s.length === 0 || s.length > maxLen) return false;
  let prevSep = true;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 0x2e || (allowSlash && c === 0x2f)) {
      if (prevSep) return false;
      prevSep = true;
    } else if (
      (c >= 0x61 && c <= 0x7a) ||
      (allowUpper && c >= 0x41 && c <= 0x5a) ||
      (c >= 0x30 && c <= 0x39) ||
      c === 0x5f ||
      c === 0x2d
    ) {
      prevSep = false;
    } else {
      return false;
    }
  }
  return !prevSep;
}

function isValidKeybindId(id: string): boolean {
  if (id.length === 0 || id.length > KEYBIND_MAX_ID_BYTES) return false;
  const colon = id.indexOf(":");
  if (colon <= 0 || colon + 1 >= id.length) return false;
  const ns = id.slice(0, colon);
  const path = id.slice(colon + 1);
  if (!isValidKeybindPart(ns, KEYBIND_MAX_NS_BYTES, false)) return false;
  if (ns === "minecraft" || ns === "marrow") return false;
  return isValidKeybindPart(path, KEYBIND_MAX_PATH_BYTES, true, true);
}

function isValidKeybindCategory(category: string): boolean {
  if (category.length === 0 || category.length > KEYBIND_MAX_CATEGORY_BYTES) return false;
  if (category.startsWith("key.category.")) {
    const rest = category.slice("key.category.".length);
    const dot = rest.indexOf(".");
    if (dot >= 0) {
      return (
        isValidKeybindPart(rest.slice(0, dot), KEYBIND_MAX_NS_BYTES, false) &&
        isValidKeybindPart(rest.slice(dot + 1), KEYBIND_MAX_CATEGORY_BYTES, true)
      );
    }
    return isValidKeybindPart(rest, KEYBIND_MAX_CATEGORY_BYTES, true);
  }
  if (category.startsWith("key.categories.")) {
    return isValidKeybindPart(category.slice("key.categories.".length), KEYBIND_MAX_CATEGORY_BYTES, true);
  }
  const colon = category.indexOf(":");
  if (colon >= 0) {
    return (
      isValidKeybindPart(category.slice(0, colon), KEYBIND_MAX_NS_BYTES, false) &&
      isValidKeybindPart(category.slice(colon + 1), KEYBIND_MAX_CATEGORY_BYTES, true)
    );
  }
  return isValidKeybindPart(category, KEYBIND_MAX_CATEGORY_BYTES, true);
}

function isValidKeybindGlfwKey(key: bigint): boolean {
  if (key < 0n || key > 348n) return false;
  const k = Number(key);
  return (
    k === 0 ||
    k === 32 ||
    k === 39 ||
    (k >= 44 && k <= 57) ||
    k === 59 ||
    k === 61 ||
    (k >= 65 && k <= 90) ||
    (k >= 91 && k <= 93) ||
    k === 96 ||
    (k >= 256 && k <= 269) ||
    (k >= 280 && k <= 284) ||
    (k >= 290 && k <= 313) ||
    (k >= 320 && k <= 336) ||
    (k >= 340 && k <= 348)
  );
}

function keybindMappingName(id: string): string {
  const colon = id.indexOf(":");
  if (colon <= 0 || colon + 1 >= id.length) return "";
  return `key.${id.slice(0, colon)}.${id.slice(colon + 1).replaceAll("/", ".")}`;
}

// Mirrors packages/core/manifest/archive.blood and parser.blood (data_packs).
const MAX_BUILTIN_PACK_ID_BYTES = 128;
const MAX_DATA_PACKS_PER_MOD = 32;
const MAX_STACK_CLICKS_PER_MOD = 256;
const MAX_STACK_CLICK_ENTRY_BYTES = 257;
const STACK_CLICK_NS_RE = /^[a-z0-9_.-]+$/;
const STACK_CLICK_PATH_RE = /^[a-z0-9_./-]+$/;
function isValidStackClickEntry(entry: string): boolean {
  if (entry.length < 3 || entry.length > MAX_STACK_CLICK_ENTRY_BYTES) return false;
  const isTag = entry.startsWith("#");
  const body = isTag ? entry.slice(1) : entry;
  if (body.length < 3 || body.length > 256) return false;
  const colon = body.indexOf(":");
  if (colon <= 0 || colon !== body.lastIndexOf(":") || colon + 1 >= body.length) return false;
  const ns = body.slice(0, colon);
  const path = body.slice(colon + 1);
  if (!STACK_CLICK_NS_RE.test(ns) || ns.startsWith(".") || ns.endsWith(".") || ns.includes("..")) return false;
  if (!STACK_CLICK_PATH_RE.test(path) || path.startsWith("/") || path.endsWith("/") || path.includes("//") || path.includes("..")) return false;
  if (!isTag && body === "minecraft:air") return false;
  return true;
}
const MAX_FUZZ_SINKS_PER_MOD = 256;
function isValidFuzzSinkEntry(entry: string): boolean {
  return !entry.startsWith("#") && isValidStackClickEntry(entry);
}
const MAX_DATA_PACK_NAME_BYTES = 64;
const DATA_PACK_RESERVED_MOD_IDS = new Set<string>(["file", "marrow", "minecraft"]);

function isSafeBuiltinPackId(id: string): boolean {
  const n = id.length;
  if (n === 0 || n > MAX_BUILTIN_PACK_ID_BYTES) return false;
  if (id.charCodeAt(0) === 0x2e || id.charCodeAt(n - 1) === 0x2e) return false;
  for (let i = 0; i < n; i++) {
    const c = id.charCodeAt(i);
    const ok =
      (c >= 0x61 && c <= 0x7a) ||
      (c >= 0x30 && c <= 0x39) ||
      c === 0x5f ||
      c === 0x2d ||
      c === 0x2e;
    if (!ok) return false;
    if (i > 0 && c === 0x2e && id.charCodeAt(i - 1) === 0x2e) return false;
  }
  return true;
}

function isValidDataPackName(name: string): boolean {
  if (name.length > MAX_DATA_PACK_NAME_BYTES || !isSafeBuiltinPackId(name)) return false;
  const dot = name.indexOf(".");
  const stem = dot >= 0 ? name.slice(0, dot) : name;
  return !MCFG_WINDOWS_RESERVED.has(stem);
}

function isValidDataPackModId(modId: string): boolean {
  return isSafeBuiltinPackId(modId) && !DATA_PACK_RESERVED_MOD_IDS.has(modId);
}

function isIdentStart(code: number): boolean {
  return (code >= 0x61 && code <= 0x7a) || (code >= 0x41 && code <= 0x5a) || code === 0x5f;
}

function isIdentCont(code: number): boolean {
  return isIdentStart(code) || (code >= 0x30 && code <= 0x39);
}

/**
 * Strictly parses a declarative `marrow.blood` manifest without executing code.
 * Fails closed on syntax errors, unknown fields, duplicate fields, unknown
 * capabilities, trailing tokens, or missing required `id` / `version`.
 */
export function parseMarrowManifest(
  src: string
): { ok: true; manifest: ParsedMarrowManifest } | { ok: false; error: string } {
  const n = src.length;
  let pos = n > 0 && src.charCodeAt(0) === 0xfeff ? 1 : 0;
  let line = 1;

  const skipTrivia = (): void => {
    while (pos < n) {
      const c = src.charCodeAt(pos);
      if (c === 0x20 || c === 0x09) {
        pos++;
      } else if (c === 0x0a) {
        pos++;
        line++;
      } else if (c === 0x0d) {
        pos++;
        if (pos < n && src.charCodeAt(pos) === 0x0a) pos++;
        line++;
      } else if (c === 0x2f && pos + 1 < n && src.charCodeAt(pos + 1) === 0x2f) {
        pos += 2;
        while (pos < n && src.charCodeAt(pos) !== 0x0a && src.charCodeAt(pos) !== 0x0d) pos++;
      } else {
        return;
      }
    }
  };

  const expectChar = (ch: string): void => {
    if (pos >= n || src[pos] !== ch) {
      throw new Error(`expected '${ch}' at line ${line}`);
    }
    pos++;
  };

  const readIdent = (): string => {
    if (pos >= n || !isIdentStart(src.charCodeAt(pos))) return "";
    const start = pos++;
    while (pos < n && isIdentCont(src.charCodeAt(pos))) pos++;
    return src.slice(start, pos);
  };

  const readDotVariant = (): string => {
    expectChar(".");
    const name = readIdent();
    if (!name) throw new Error(`expected variant identifier after '.' at line ${line}`);
    return name;
  };

  const readString = (): string => {
    const startLine = line;
    expectChar('"');
    let out = "";
    while (pos < n) {
      const c = src[pos];
      if (c === '"') {
        pos++;
        return out;
      }
      if (c === "\n" || c === "\r") {
        throw new Error(`unterminated string literal at line ${startLine}`);
      }
      if (c === "\\") {
        pos++;
        if (pos >= n) throw new Error(`unterminated string escape at line ${startLine}`);
        const esc = src[pos++];
        if (esc === '"') out += '"';
        else if (esc === "\\") out += "\\";
        else if (esc === "n") out += "\n";
        else if (esc === "r") out += "\r";
        else if (esc === "t") out += "\t";
        else if (esc === "0") out += "\0";
        else throw new Error(`invalid string escape '\\${esc}' at line ${startLine}`);
      } else {
        out += c;
        pos++;
      }
    }
    throw new Error(`unterminated string literal at line ${startLine}`);
  };

  const consumeOptComma = (): void => {
    skipTrivia();
    if (pos < n && src[pos] === ",") pos++;
  };

  const parseStrList = (): string[] => {
    expectChar("[");
    const out: string[] = [];
    while (true) {
      skipTrivia();
      if (pos >= n) throw new Error(`unterminated list at line ${line}`);
      if (src[pos] === "]") {
        pos++;
        return out;
      }
      out.push(readString());
      consumeOptComma();
    }
  };

  const parseVariantList = (validateCap: boolean): string[] => {
    expectChar("[");
    const seen = new Set<string>();
    while (true) {
      skipTrivia();
      if (pos >= n) throw new Error(`unterminated list at line ${line}`);
      if (src[pos] === "]") {
        pos++;
        return [...seen].sort();
      }
      const itemLine = line;
      const v = readDotVariant();
      if (validateCap && !KNOWN_CAPS.has(v)) {
        throw new Error(`unknown capability '.${v}' at line ${itemLine}`);
      }
      seen.add(v);
      consumeOptComma();
    }
  };

  const parseDepsList = (): ModDepSpec[] => {
    expectChar("[");
    const out: ModDepSpec[] = [];
    const seen = new Set<string>();
    while (true) {
      skipTrivia();
      if (pos >= n) throw new Error(`unterminated dependency list at line ${line}`);
      if (src[pos] === "]") {
        pos++;
        return out;
      }
      let depId = "";
      let depReq = "";
      const itemLine = line;
      if (src[pos] === '"') {
        depId = readString();
        if (!depId) throw new Error(`empty dependency id at line ${itemLine}`);
      } else {
        const head = readIdent();
        if (head !== "Dep") {
          throw new Error(`unexpected dependency entry '${head || src[pos]}' at line ${itemLine}`);
        }
        skipTrivia();
        expectChar("{");
        let hasId = false;
        let hasReq = false;
        while (true) {
          skipTrivia();
          if (pos >= n) throw new Error(`unterminated Dep block at line ${line}`);
          if (src[pos] === "}") {
            pos++;
            break;
          }
          const kLine = line;
          const k = readIdent();
          if (!k) throw new Error(`expected Dep field name at line ${kLine}`);
          skipTrivia();
          expectChar(":");
          skipTrivia();
          if (k === "id") {
            if (hasId) throw new Error(`duplicate Dep field 'id' at line ${kLine}`);
            depId = readString();
            hasId = true;
          } else if (k === "req") {
            if (hasReq) throw new Error(`duplicate Dep field 'req' at line ${kLine}`);
            depReq = readString();
            hasReq = true;
          } else {
            throw new Error(`unknown Dep field '${k}' at line ${kLine}`);
          }
          consumeOptComma();
        }
        if (!hasId || !depId) throw new Error(`missing required Dep field 'id' at line ${itemLine}`);
      }
      if (seen.has(depId)) throw new Error(`duplicate dependency '${depId}' at line ${itemLine}`);
      seen.add(depId);
      // Mirrors packages/core/manifest/parser.blood: bare strings and empty req normalize to "*".
      out.push({ id: depId, req: depReq.length > 0 ? depReq : "*" });
      consumeOptComma();
    }
  };

  const ALLOWED_DECL_STRUCTS = new Set(["Parent", "Link", "Credit", "Command", "Literal", "Arg"]);
  const readU64Lit = (errLine: number): bigint => {
    if (pos >= n) throw new Error(`expected integer literal at line ${errLine}`);
    let val = 0n;
    let digits = 0;
    if (src[pos] === "0" && pos + 1 < n && (src[pos + 1] === "x" || src[pos + 1] === "X")) {
      pos += 2;
      while (pos < n) {
        const c = src.charCodeAt(pos);
        if (c === 0x5f) {
          if (digits === 0) throw new Error(`invalid integer literal at line ${errLine}`);
          pos++;
        } else {
          let d = -1;
          if (c >= 0x30 && c <= 0x39) d = c - 0x30;
          else if (c >= 0x61 && c <= 0x66) d = 10 + c - 0x61;
          else if (c >= 0x41 && c <= 0x46) d = 10 + c - 0x41;
          if (d < 0) break;
          val = (val << 4n) | BigInt(d);
          if (val > U64_MAX) throw new Error(`integer literal overflow at line ${errLine}`);
          digits++;
          pos++;
        }
      }
    } else {
      while (pos < n) {
        const c = src.charCodeAt(pos);
        if (c === 0x5f) {
          if (digits === 0) throw new Error(`invalid integer literal at line ${errLine}`);
          pos++;
        } else if (c >= 0x30 && c <= 0x39) {
          val = val * 10n + BigInt(c - 0x30);
          if (val > U64_MAX) throw new Error(`integer literal overflow at line ${errLine}`);
          digits++;
          pos++;
        } else {
          break;
        }
      }
    }
    if (digits === 0) throw new Error(`expected integer literal at line ${errLine}`);
    if (pos < n && isIdentStart(src.charCodeAt(pos))) {
      const suffix = readIdent();
      if (suffix === "u32") {
        if (val > U32_MAX) throw new Error(`u32 literal overflow at line ${errLine}`);
      } else if (suffix !== "u64") {
        throw new Error(`invalid integer suffix '${suffix}' at line ${errLine}`);
      }
    }
    return val;
  };

  const parseKeybindModsList = (): number => {
    expectChar("[");
    const seen = new Set<string>();
    while (true) {
      skipTrivia();
      if (pos >= n) throw new Error(`unterminated Keybind mods list at line ${line}`);
      if (src[pos] === "]") {
        pos++;
        return seen.size;
      }
      const iLine = line;
      const v = readDotVariant();
      if (!KEYBIND_MODS.has(v)) {
        throw new Error(`unknown Keybind modifier '.${v}' at line ${iLine} (valid: .Shift, .Ctrl, .Alt, .Super)`);
      }
      if (seen.has(v)) {
        throw new Error(`duplicate Keybind modifier '.${v}' at line ${iLine}`);
      }
      seen.add(v);
      consumeOptComma();
    }
  };

  const parseKeybindsList = (): number => {
    expectChar("[");
    let count = 0;
    const seenIds = new Set<string>();
    const seenNames = new Set<string>();
    while (true) {
      skipTrivia();
      if (pos >= n) throw new Error(`unterminated keybinds list at line ${line}`);
      if (src[pos] === "]") {
        pos++;
        return count;
      }
      const cLine = line;
      if (count >= KEYBIND_MAX_PER_MOD) {
        throw new Error(`keybinds exceeds maximum of ${KEYBIND_MAX_PER_MOD} entries at line ${cLine}`);
      }
      const head = readIdent();
      if (head !== "Keybind") {
        throw new Error(`unexpected keybinds entry '${head}' at line ${cLine} (expected Keybind { ... })`);
      }
      skipTrivia();
      expectChar("{");
      const seen = new Set<string>();
      let kbId = "";
      let kbCat = "";
      let rawKey = 0n;
      let modCount = 0;
      let keyType = "Keyboard";
      let keyLine = cLine;
      let modsLine = cLine;
      while (true) {
        skipTrivia();
        if (pos >= n) throw new Error(`unterminated Keybind block at line ${line}`);
        if (src[pos] === "}") {
          pos++;
          break;
        }
        const kLine = line;
        const k = readIdent();
        skipTrivia();
        expectChar(":");
        skipTrivia();
        if (seen.has(k)) {
          throw new Error(`duplicate Keybind field '${k}' at line ${kLine}`);
        }
        if (k === "id") {
          kbId = readString();
        } else if (k === "category") {
          kbCat = readString();
        } else if (k === "default_key") {
          rawKey = readU64Lit(kLine);
          keyLine = kLine;
        } else if (k === "key_type") {
          const v = readDotVariant();
          if (!KEYBIND_KEY_TYPES.has(v)) {
            throw new Error(`unknown Keybind key_type '.${v}' at line ${kLine} (valid: .Keyboard, .Mouse)`);
          }
          keyType = v;
        } else if (k === "mods") {
          modCount = parseKeybindModsList();
          modsLine = kLine;
        } else if (k === "context") {
          const v = readDotVariant();
          if (!KEYBIND_CONTEXTS.has(v)) {
            throw new Error(`unknown Keybind context '.${v}' at line ${kLine} (valid: .InGame, .Gui, .Universal, .Any)`);
          }
        } else {
          throw new Error(`unknown Keybind field '${k}' at line ${kLine} (valid: ${KEYBIND_VALID_FIELDS})`);
        }
        seen.add(k);
        consumeOptComma();
      }
      if (!seen.has("id") || !kbId) {
        throw new Error(`missing required Keybind field 'id' at line ${cLine}`);
      }
      if (!isValidKeybindId(kbId)) {
        throw new Error(
          `invalid Keybind id '${kbId}' at line ${cLine} (expected <ns>:<path>, lowercase ns 1..=64 and not minecraft/marrow, path 1..=128 [a-zA-Z0-9_./-])`
        );
      }
      if (!seen.has("category") || !kbCat) {
        throw new Error(`missing required Keybind field 'category' at line ${cLine}`);
      }
      if (!isValidKeybindCategory(kbCat)) {
        throw new Error(
          `invalid Keybind category '${kbCat}' at line ${cLine} (expected lowercase key.category.<ns>.<path>, key.categories.<name>, <ns>:<path>, or bare name, 1..=128 bytes)`
        );
      }
      if (keyType === "Mouse") {
        if (rawKey < 1n || rawKey > BigInt(KEYBIND_MAX_MOUSE_BUTTON)) {
          throw new Error(
            `Keybind default_key must be 1..=${KEYBIND_MAX_MOUSE_BUTTON} for key_type: .Mouse at line ${keyLine}`
          );
        }
      } else {
        if (!isValidKeybindGlfwKey(rawKey)) {
          throw new Error(
            `invalid Keybind default_key ${rawKey} for key_type: .Keyboard at line ${keyLine} (expected 0 for unbound or a supported GLFW keycode)`
          );
        }
        if (rawKey === 0n && modCount > 0) {
          throw new Error(`unbound Keybind (default_key: 0) cannot declare modifiers in 'mods' at line ${modsLine}`);
        }
      }
      if (seenIds.has(kbId)) {
        throw new Error(`duplicate Keybind id '${kbId}' at line ${cLine}`);
      }
      seenIds.add(kbId);
      const mname = keybindMappingName(kbId);
      if (seenNames.has(mname)) {
        throw new Error(
          `Keybind id '${kbId}' collides with an earlier keybind on translation key '${mname}' at line ${cLine}`
        );
      }
      seenNames.add(mname);
      count++;
      consumeOptComma();
    }
  };

  const skipDeclValue = (depth: number): void => {
    if (depth > 16) throw new Error(`manifest value nested too deeply at line ${line}`);
    skipTrivia();
    if (pos >= n) throw new Error(`unexpected end of manifest value at line ${line}`);
    const ch = src[pos];
    if (ch === '"') {
      readString();
      return;
    }
    if (ch === ".") {
      readDotVariant();
      return;
    }
    if (ch === "[" || ch === "(") {
      const close = ch === "[" ? "]" : ")";
      pos++;
      while (true) {
        skipTrivia();
        if (pos >= n) throw new Error(`unterminated '${ch}' at line ${line}`);
        if (src[pos] === close) {
          pos++;
          return;
        }
        skipDeclValue(depth + 1);
        consumeOptComma();
      }
    }
    if (ch === "-" || (ch >= "0" && ch <= "9")) {
      const start = pos;
      if (src[pos] === "-") pos++;
      let digits = 0;
      while (pos < n && ((src[pos] >= "0" && src[pos] <= "9") || src[pos] === "_")) {
        if (src[pos] !== "_") digits++;
        pos++;
      }
      if (pos < n && src[pos] === ".") {
        pos++;
        while (pos < n && ((src[pos] >= "0" && src[pos] <= "9") || src[pos] === "_")) pos++;
      }
      // Optional Blood numeric suffix (e.g. u8, i32, i64, f32, f64)
      if (pos < n && (src[pos] === "u" || src[pos] === "i" || src[pos] === "f")) {
        readIdent();
      }
      if (digits === 0 || pos === start) throw new Error(`invalid number literal at line ${line}`);
      return;
    }
    const wLine = line;
    const w = readIdent();
    if (w === "true" || w === "false") return;
    if (!ALLOWED_DECL_STRUCTS.has(w)) {
      throw new Error(`unexpected declarative entry '${w}' at line ${wLine}`);
    }
    skipTrivia();
    expectChar("{");
    const seen = new Set<string>();
    while (true) {
      skipTrivia();
      if (pos >= n) throw new Error(`unterminated ${w} block at line ${line}`);
      if (src[pos] === "}") {
        pos++;
        return;
      }
      const kLine = line;
      const k = readIdent();
      if (!k) throw new Error(`expected ${w} field name at line ${kLine}`);
      if (seen.has(k)) throw new Error(`duplicate ${w} field '${k}' at line ${kLine}`);
      seen.add(k);
      skipTrivia();
      expectChar(":");
      skipDeclValue(depth + 1);
      consumeOptComma();
    }
  };

  try {
    skipTrivia();
    const startLine = line;
    const head = readIdent();
    if (!VALID_MANIFEST_HEADINGS.has(head)) {
      throw new Error(
        head
          ? `unknown manifest heading '${head}' at line ${startLine} (expected Mod, Library, Kit, or Pack)`
          : `expected manifest heading (Mod, Library, Kit, or Pack) at line ${startLine}`
      );
    }
    let kind = head as ManifestKind;
    skipTrivia();
    expectChar("{");

    let id = "";
    let name = "";
    let version = "";
    let side: ManifestSide = "both";
    let mc: string[] = [];
    let caps: string[] = [];
    let allowCaps: string[] = [];
    let deps: ModDepSpec[] = [];
    let namespaces: string[] = [];
    let clientConfig: string[] = [];
    let clientConfigLine = startLine;
    let keybindCount = 0;
    let keybindsLine = startLine;
    let dataPacks: string[] = [];
    let dataPacksLine = startLine;
    let stackClicks: string[] = [];
    let stackClicksLine = startLine;
    let itemUses: string[] = [];
    let itemUsesLine = startLine;
    let itemBreaks: string[] = [];
    let itemBreaksLine = startLine;
    let entityAdds: string[] = [];
    let entityAddsLine = startLine;
    const seenFields = new Set<string>();

    while (true) {
      skipTrivia();
      if (pos >= n) throw new Error(`unterminated ${head} block at line ${line}`);
      if (src[pos] === "}") {
        pos++;
        break;
      }
      const fieldLine = line;
      const key = readIdent();
      if (!key) throw new Error(`expected field name at line ${fieldLine}`);
      if (seenFields.has(key)) throw new Error(`duplicate ${head} field '${key}' at line ${fieldLine}`);
      seenFields.add(key);
      skipTrivia();
      expectChar(":");
      skipTrivia();

      switch (key) {
        case "id":
          id = readString();
          break;
        case "name":
          name = readString();
          break;
        case "version":
          version = readString();
          break;
        case "side": {
          const v = readDotVariant();
          if (v === "Client") side = "client";
          else if (v === "Server") side = "server";
          else if (v === "Both") side = "both";
          else throw new Error(`unknown side '.${v}' at line ${fieldLine} (expected .Client, .Server, or .Both)`);
          break;
        }
        case "mc":
          mc = parseStrList();
          break;
        case "caps":
          caps = parseVariantList(true);
          break;
        case "allow_caps":
          allowCaps = parseVariantList(true);
          break;
        case "hooks":
          parseVariantList(false);
          break;
        case "deps":
          deps = parseDepsList();
          break;
        case "optional_deps":
        case "breaks":
          parseDepsList();
          break;
        case "kind": {
          const v = readDotVariant();
          if (!VALID_MANIFEST_HEADINGS.has(v)) {
            throw new Error(`unknown kind '.${v}' at line ${fieldLine}`);
          }
          if (head !== "Mod" && v !== head) {
            throw new Error(`kind '.${v}' does not match heading '${head}' at line ${fieldLine}`);
          }
          kind = v as ManifestKind;
          break;
        }
        case "provides":
        case "authors":
        case "exports":
        case "badges":
        case "provides_config_for":
          parseStrList();
          break;
        case "namespaces": {
          const rawNs = parseStrList();
          for (const ns of rawNs) {
            if (!ns || /[\x00-\x20\x7f]/.test(ns)) {
              throw new Error(`invalid namespace '${ns}' at line ${fieldLine}`);
            }
          }
          namespaces = rawNs;
          break;
        }
        case "client_config": {
          const rawCc = parseStrList();
          if (rawCc.length > MCFG_MAX_KEYS_PER_MOD) {
            throw new Error(
              `client_config exceeds maximum of ${MCFG_MAX_KEYS_PER_MOD} keys at line ${fieldLine}`
            );
          }
          const seenCc = new Set<string>();
          for (const k of rawCc) {
            if (!isValidClientCfgKey(k)) {
              throw new Error(
                `invalid client_config key '${k}' at line ${fieldLine} (expected unprefixed non-ephemeral .bcfg key)`
              );
            }
            if (seenCc.has(k)) {
              throw new Error(`duplicate client_config key '${k}' at line ${fieldLine}`);
            }
            seenCc.add(k);
          }
          clientConfig = rawCc;
          clientConfigLine = fieldLine;
          break;
        }
        case "license":
        case "repo":
        case "sdk":
        case "description":
        case "icon":
        case "homepage":
        case "issues":
          readString();
          break;
        case "keeps_state":
        case "has_jobs":
        case "terrain_preview":
        case "parallel_terrain":
        case "restart_after_trap":
        case "has_services":
        case "update_checker":
        case "has_config_screen":
        case "include_c_tags": {
          const w = readIdent();
          if (w !== "true" && w !== "false") {
            throw new Error(`invalid ${key} value at line ${fieldLine} (expected true or false)`);
          }
          break;
        }
        case "parent":
          if (src[pos] === '"') readString();
          else skipDeclValue(0);
          break;
        case "links":
        case "contributors":
        case "commands":
          if (src[pos] !== "[") throw new Error(`expected '[' for ${key} at line ${fieldLine}`);
          skipDeclValue(0);
          break;
        case "keybinds":
          keybindCount = parseKeybindsList();
          keybindsLine = fieldLine;
          break;
        case "data_packs": {
          const rawDp = parseStrList();
          if (rawDp.length > MAX_DATA_PACKS_PER_MOD) {
            throw new Error(
              `data_packs exceeds maximum of ${MAX_DATA_PACKS_PER_MOD} entries at line ${fieldLine}`
            );
          }
          const seenDp = new Set<string>();
          for (const dp of rawDp) {
            if (!isValidDataPackName(dp)) {
              throw new Error(
                `invalid data_packs entry '${dp}' at line ${fieldLine} (expected lowercase [a-z0-9_.-]+, 1..=${MAX_DATA_PACK_NAME_BYTES} bytes, no leading/trailing '.', '..', or Windows reserved name)`
              );
            }
            if (seenDp.has(dp)) {
              throw new Error(`duplicate data_packs entry '${dp}' at line ${fieldLine}`);
            }
            seenDp.add(dp);
          }
          dataPacks = rawDp;
          dataPacksLine = fieldLine;
          break;
        }
        case "stack_clicks": {
          const rawSc = parseStrList();
          if (rawSc.length > MAX_STACK_CLICKS_PER_MOD) {
            throw new Error(
              `stack_clicks exceeds maximum of ${MAX_STACK_CLICKS_PER_MOD} entries at line ${fieldLine}`
            );
          }
          const seenSc = new Set<string>();
          for (const sc of rawSc) {
            if (!isValidStackClickEntry(sc)) {
              throw new Error(
                `invalid stack_clicks entry '${sc}' at line ${fieldLine} (expected lowercase 'ns:path' item ID other than 'minecraft:air', or '#ns:path' item tag ID, 3..=256 bytes, no whitespace, '..', or '//')`
              );
            }
            if (seenSc.has(sc)) {
              throw new Error(`duplicate stack_clicks entry '${sc}' at line ${fieldLine}`);
            }
            seenSc.add(sc);
          }
          stackClicks = rawSc;
          stackClicksLine = fieldLine;
          break;
        }
        case "item_uses": {
          const rawIu = parseStrList();
          if (rawIu.length > MAX_STACK_CLICKS_PER_MOD) {
            throw new Error(
              `item_uses exceeds maximum of ${MAX_STACK_CLICKS_PER_MOD} entries at line ${fieldLine}`
            );
          }
          const seenIu = new Set<string>();
          for (const iu of rawIu) {
            if (!isValidStackClickEntry(iu)) {
              throw new Error(
                `invalid item_uses entry '${iu}' at line ${fieldLine} (expected lowercase 'ns:path' item ID other than 'minecraft:air', or '#ns:path' item tag ID, 3..=256 bytes, no whitespace, '..', or '//')`
              );
            }
            if (seenIu.has(iu)) {
              throw new Error(`duplicate item_uses entry '${iu}' at line ${fieldLine}`);
            }
            seenIu.add(iu);
          }
          itemUses = rawIu;
          itemUsesLine = fieldLine;
          break;
        }
        case "item_breaks": {
          const rawIb = parseStrList();
          if (rawIb.length > MAX_STACK_CLICKS_PER_MOD) {
            throw new Error(
              `item_breaks exceeds maximum of ${MAX_STACK_CLICKS_PER_MOD} entries at line ${fieldLine}`
            );
          }
          const seenIb = new Set<string>();
          for (const ib of rawIb) {
            if (!isValidStackClickEntry(ib)) {
              throw new Error(
                `invalid item_breaks entry '${ib}' at line ${fieldLine} (expected lowercase 'ns:path' item ID other than 'minecraft:air', or '#ns:path' item tag ID, 3..=256 bytes, no whitespace, '..', or '//')`
              );
            }
            if (seenIb.has(ib)) {
              throw new Error(`duplicate item_breaks entry '${ib}' at line ${fieldLine}`);
            }
            seenIb.add(ib);
          }
          itemBreaks = rawIb;
          itemBreaksLine = fieldLine;
          break;
        }
        case "entity_adds": {
          const rawEa = parseStrList();
          if (rawEa.length > 32) {
            throw new Error(
              `entity_adds exceeds maximum of 32 entries at line ${fieldLine}`
            );
          }
          const seenEa = new Set<string>();
          for (const ea of rawEa) {
            if (!isValidStackClickEntry(ea) || ea === "minecraft:player") {
              throw new Error(
                `invalid entity_adds entry '${ea}' at line ${fieldLine} (expected lowercase 'ns:path' entity type ID other than 'minecraft:player' or 'minecraft:air', or '#ns:path' entity-type tag ID, 3..=256 bytes, no whitespace, '..', or '//')`
              );
            }
            if (seenEa.has(ea)) {
              throw new Error(`duplicate entity_adds entry '${ea}' at line ${fieldLine}`);
            }
            seenEa.add(ea);
          }
          entityAdds = rawEa;
          entityAddsLine = fieldLine;
          break;
        }
        case "fuzz_sinks": {
          const rawFs = parseStrList();
          if (rawFs.length > MAX_FUZZ_SINKS_PER_MOD) {
            throw new Error(
              `fuzz_sinks exceeds maximum of ${MAX_FUZZ_SINKS_PER_MOD} entries at line ${fieldLine}`
            );
          }
          const seenFs = new Set<string>();
          for (const fs of rawFs) {
            if (!isValidFuzzSinkEntry(fs)) {
              throw new Error(
                `invalid fuzz_sinks entry '${fs}' at line ${fieldLine} (expected lowercase 'ns:path' item ID other than 'minecraft:air', 3..=256 bytes, no '#', whitespace, '..', or '//')`
              );
            }
            if (seenFs.has(fs)) {
              throw new Error(`duplicate fuzz_sinks entry '${fs}' at line ${fieldLine}`);
            }
            seenFs.add(fs);
          }
          break;
        }
        default:
          throw new Error(`unknown ${head} field '${key}' at line ${fieldLine}`);
      }
      consumeOptComma();
    }

    skipTrivia();
    if (pos < n) throw new Error(`unexpected trailing content at line ${line}`);
    if (!seenFields.has("id") || !id) throw new Error(`missing required field 'id' at line ${startLine}`);
    if (!seenFields.has("version") || !version) throw new Error(`missing required field 'version' at line ${startLine}`);
    for (let i = 0; i < version.length; i++) {
      const c = version.charCodeAt(i);
      if (c <= 0x20 || c === 0x7f) throw new Error(`invalid version (contains whitespace or control characters)`);
    }
    if (clientConfig.length > 0) {
      if (side === "server") {
        throw new Error(`client_config cannot be declared on side: .Server at line ${clientConfigLine}`);
      }
      if (!isValidMcfgModId(id)) {
        throw new Error(
          `client_config requires a valid lowercase .bcfg mod id ([a-z0-9_-], 1..=64 bytes, not 'marrow' or reserved) at line ${clientConfigLine}`
        );
      }
      for (const k of clientConfig) {
        if (!isValidClientCfgKeyForMod(id, k)) {
          throw new Error(`invalid client_config key '${k}' for mod '${id}' at line ${clientConfigLine}`);
        }
      }
    }
    if (keybindCount > 0 && side === "server") {
      throw new Error(`keybinds cannot be declared on side: .Server at line ${keybindsLine}`);
    }
    if (stackClicks.length > 0 && side === "client") {
      throw new Error(`stack_clicks cannot be declared on side: .Client at line ${stackClicksLine}`);
    }
    if (itemUses.length > 0 && side === "client") {
      throw new Error(`item_uses cannot be declared on side: .Client at line ${itemUsesLine}`);
    }
    if (itemBreaks.length > 0 && side === "client") {
      throw new Error(`item_breaks cannot be declared on side: .Client at line ${itemBreaksLine}`);
    }
    if (entityAdds.length > 0 && side === "client") {
      throw new Error(`entity_adds cannot be declared on side: .Client at line ${entityAddsLine}`);
    }
    if (dataPacks.length > 0) {
      if (side === "client") {
        throw new Error(`data_packs cannot be declared on side: .Client at line ${dataPacksLine}`);
      }
      if (!isValidDataPackModId(id)) {
        throw new Error(
          `data_packs requires a lowercase mod id ([a-z0-9_.-]+, 1..=${MAX_BUILTIN_PACK_ID_BYTES} bytes, no leading/trailing '.' or '..', not 'file', 'marrow', or 'minecraft') at line ${dataPacksLine}`
        );
      }
    }
    if (!seenFields.has("name")) name = id;
    return { ok: true, manifest: { kind, id, name, version, side, mc, caps, allowCaps, deps, namespaces } };
  } catch (e: any) {
    return { ok: false, error: e?.message ?? String(e) };
  }
}

/**
 * Checks a mod `package.blood` (root or nested) for disallowed FFI (`ffi:`,
 * `allow_ffi` other than `false`) and enforces `caps: []` (ignoring `//`
 * comments, string literals, and `test_caps`). Mirrors `package_blood_policy_error`
 * in MarrowMC/marrow `cli/cmd_registry.blood`.
 */
export function checkPackageBloodPolicy(src: string): string | null {
  const n = src.length;
  let pos = n > 0 && src.charCodeAt(0) === 0xfeff ? 1 : 0;
  let depth = 0;
  let sawRootCaps = false;
  let capsBad = false;

  const skipTrivia = (): void => {
    while (pos < n) {
      const c = src.charCodeAt(pos);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) {
        pos++;
      } else if (c === 0x2f && pos + 1 < n && src.charCodeAt(pos + 1) === 0x2f) {
        pos += 2;
        while (pos < n && src.charCodeAt(pos) !== 0x0a && src.charCodeAt(pos) !== 0x0d) pos++;
      } else {
        return;
      }
    }
  };

  const readIdent = (): string => {
    if (pos >= n || !isIdentStart(src.charCodeAt(pos))) return "";
    const start = pos++;
    while (pos < n && isIdentCont(src.charCodeAt(pos))) pos++;
    return src.slice(start, pos);
  };

  const skipString = (): boolean => {
    pos++; // opening '"'
    while (pos < n) {
      const c = src[pos];
      if (c === '"') {
        pos++;
        return true;
      }
      if (c === "\\") {
        pos += 2;
      } else if (c === "\n" || c === "\r") {
        return false;
      } else {
        pos++;
      }
    }
    return false;
  };

  const skipRawString = (): boolean => {
    let hashes = 0;
    while (pos < n && src[pos] === "#") {
      hashes++;
      pos++;
    }
    if (pos >= n || src[pos] !== '"') return false;
    pos++;
    while (pos < n) {
      if (src[pos] === '"') {
        let matched = 0;
        while (matched < hashes && pos + 1 + matched < n && src[pos + 1 + matched] === "#") {
          matched++;
        }
        if (matched === hashes) {
          pos += 1 + hashes;
          return true;
        }
      }
      pos++;
    }
    return false;
  };

  while (pos < n) {
    skipTrivia();
    if (pos >= n) break;
    const c = src[pos];
    if (c === '"') {
      if (!skipString()) return "unterminated string literal in package.blood";
    } else if (c === "{") {
      depth++;
      pos++;
    } else if (c === "}") {
      if (depth === 0) return "unbalanced '}' in package.blood";
      depth--;
      pos++;
    } else {
      const ident = readIdent();
      if (!ident) {
        pos++;
        continue;
      }
      if (ident === "r" && pos < n && (src[pos] === '"' || src[pos] === "#")) {
        if (!skipRawString()) return "unterminated raw string literal in package.blood";
        continue;
      }
      skipTrivia();
      if (pos < n && src[pos] === ":") {
        pos++;
        skipTrivia();
        if (ident === "ffi") {
          return "mods cannot declare ffi";
        }
        if (ident === "allow_ffi") {
          const val = readIdent();
          if (val !== "false") return "mods cannot declare allow_ffi: true";
          let check = pos;
          while (check < n && (src[check] === " " || src[check] === "\t")) check++;
          if (check < n) {
            const nc = src[check];
            const isComment = nc === "/" && check + 1 < n && src[check + 1] === "/";
            const isNextField = isIdentStart(src.charCodeAt(check));
            const isEnd = nc === "," || nc === "}" || nc === "\r" || nc === "\n" || isComment || isNextField;
            if (!isEnd) return "mods cannot declare allow_ffi: true";
          }
        } else if (ident === "caps") {
          if (pos >= n || src[pos] !== "[") {
            capsBad = true;
          } else {
            pos++;
            skipTrivia();
            if (pos >= n || src[pos] !== "]") {
              capsBad = true;
            } else {
              pos++;
              if (depth === 1) sawRootCaps = true;
            }
          }
        }
      }
    }
  }
  if (depth !== 0) return "unbalanced '{' in package.blood";
  if (capsBad || !sawRootCaps) return "mods must declare caps: []";
  return null;
}

export interface CodeArchiveExpectation {
  id?: string;
  version?: string;
  side?: string;
  mc?: string;
  caps?: readonly string[];
  deps?: readonly ModDepSpec[];
  needsPcAccess?: boolean;
  onContentMcnt?: (summary: ContentMcntSummary) => void;
}

/**
 * Safely scans a `code` `.marrow` ZIP archive, reads `marrow.blood` and any
 * root or nested `package.blood` in memory (with strict size/ratio/header/CRC
 * bounds), enforces `package.blood` policy, and verifies `marrow.blood` matches
 * the registry entry.
 */
export function verifyCodeArchive(buf: Uint8Array, expected: CodeArchiveExpectation = {}): string[] {
  const { errs, cdOff, entries } = inspectZipCentralDirectory(buf, true, MAX_CODE_ZIP_ENTRIES);
  if (errs.length > 0) return errs;

  const out: string[] = [];
  const manifestEntry = entries.find((e) => e.name === "marrow.blood");
  if (!manifestEntry) return ["code layer is missing root marrow.blood"];

  const exactFiles = new Set(entries.filter((e) => !e.isDir).map((e) => e.name));
  const hasRootPkg = exactFiles.has("package.blood");
  const hasRootPkgAnyCase = entries.some((e) => {
    const norm = (e.isDir ? e.name.slice(0, -1) : e.name).toLowerCase();
    return norm === "package.blood";
  });
  const hasModsDir = entries.some((e) => e.name.toLowerCase().startsWith("mods/"));
  const modsManifestEntries = entries.filter((e) => {
    const norm = (e.isDir ? e.name.slice(0, -1) : e.name).toLowerCase();
    return norm === "mods/marrow.blood" || (norm.startsWith("mods/") && norm.endsWith("/marrow.blood"));
  });

  let totalRead = 0;
  const manRead = readZipEntryTextSafe(buf, cdOff, manifestEntry, MAX_MANIFEST_BYTES);
  if (!manRead.ok) {
    out.push(manRead.error);
  } else {
    totalRead += manRead.byteLen;
    const parsed = parseMarrowManifest(manRead.text);
    if (!parsed.ok) {
      out.push(`invalid marrow.blood: ${parsed.error}`);
    } else {
      const m = parsed.manifest;
      const effectiveCaps = new Set<string>(m.caps);
      const rawArchiveDeps: ModDepSpec[] = [...m.deps];
      const bundledIds = new Set<string>();
      const subModManifests = new Map<string, ParsedMarrowManifest>();
      if (m.kind === "Pack") {
        bundledIds.add(m.id);
        // Multi-mod Pack archives (such as vessel) ship a root Pack marrow.blood
        // with no root package.blood and bundled sub-mods at mods/<dir>/marrow.blood.
        // Mirrors .github/workflows/build-clot-target.yml and fuse_load_initial_mods.
        if (hasRootPkgAnyCase) {
          out.push("Pack code archive must not contain a root package.blood (bundle sub-mods under mods/)");
        }
        if (modsManifestEntries.length === 0) {
          out.push("marrow.blood has kind 'Pack' without bundled mods/<dir>/marrow.blood sub-mods");
        } else if (modsManifestEntries.length > MAX_SUBMOD_MANIFEST_FILES) {
          out.push(
            `too many bundled marrow.blood files in Pack archive (${modsManifestEntries.length} > ${MAX_SUBMOD_MANIFEST_FILES})`
          );
        } else {
          const seenSubIds = new Set<string>();
          let nonPackSubMods = 0;
          for (const se of modsManifestEntries) {
            if (se.isDir) {
              out.push(`${se.name} must be a regular file, not a directory`);
              continue;
            }
            const match = /^mods\/([^/]+)\/marrow\.blood$/.exec(se.name);
            if (!match) {
              out.push(
                `Pack code archive contains unexpected nested manifest '${se.name}' (expected lowercase mods/<dir>/marrow.blood)`
              );
              continue;
            }
            const subDir = match[1];
            if (!exactFiles.has(`mods/${subDir}/package.blood`)) {
              out.push(`Pack sub-mod 'mods/${subDir}' is missing package.blood`);
            }
            if (totalRead + se.uncompSize > MAX_TOTAL_MANIFEST_BYTES) {
              out.push(`total manifest/package.blood size exceeds ${MAX_TOTAL_MANIFEST_BYTES} bytes`);
              break;
            }
            const subRead = readZipEntryTextSafe(buf, cdOff, se, MAX_MANIFEST_BYTES);
            if (!subRead.ok) {
              out.push(subRead.error);
              continue;
            }
            totalRead += subRead.byteLen;
            const subParsed = parseMarrowManifest(subRead.text);
            if (!subParsed.ok) {
              out.push(`invalid ${se.name}: ${subParsed.error}`);
              continue;
            }
            const sub = subParsed.manifest;
            subModManifests.set(subDir, sub);
            if (seenSubIds.has(sub.id)) {
              out.push(`duplicate bundled sub-mod id '${sub.id}' in ${se.name}`);
            } else {
              seenSubIds.add(sub.id);
            }
            if (sub.kind === "Pack") {
              if (sub.id !== m.id || sub.version !== m.version || sub.side !== m.side) {
                out.push(
                  `${se.name} has kind 'Pack' that does not match root Pack (${m.id}@${m.version}, side '${m.side}')`
                );
              }
            } else {
              nonPackSubMods++;
              if (sub.id === m.id && sub.version !== m.version) {
                out.push(`${se.name} version mismatch for '${m.id}' (root '${m.version}', sub-mod '${sub.version}')`);
              }
            }
            if (sub.allowCaps.length > 0) {
              out.push(
                `${se.name} cannot declare non-empty allow_caps (${sub.allowCaps.join(", ")}) in a mod code archive`
              );
            }
            if (m.side !== "both" && sub.side !== m.side) {
              out.push(`${se.name} side '${sub.side}' is incompatible with root Pack side '${m.side}'`);
            }
            if (expected.mc !== undefined) {
              if (sub.mc.length === 0) {
                out.push(`${se.name} is missing required non-empty 'mc' list (entry declares '${expected.mc}')`);
              } else if (!sub.mc.includes(expected.mc)) {
                out.push(
                  `${se.name} mc mismatch (entry '${expected.mc}' is not in archive mc [${sub.mc.map((s) => JSON.stringify(s)).join(", ")}])`
                );
              }
            }
            bundledIds.add(sub.id);
            for (const c of sub.caps) effectiveCaps.add(c);
            for (const d of sub.deps) rawArchiveDeps.push(d);
          }
          if (nonPackSubMods === 0) {
            out.push("Pack code archive must bundle at least one non-Pack sub-mod under mods/");
          }
        }
      } else if (hasModsDir && !hasRootPkg) {
        // build-clot-target.yml fuses mods/ instead of the archive root when mods/
        // exists without a root package.blood, so reject non-Pack archives with that layout.
        out.push("non-Pack code archive cannot contain mods/ without a root package.blood");
      }
      if (m.allowCaps.length > 0) {
        out.push(`marrow.blood cannot declare non-empty allow_caps (${m.allowCaps.join(", ")}) in a mod code archive`);
      }
      if (expected.id !== undefined && m.id !== expected.id) {
        out.push(`marrow.blood id mismatch (entry '${expected.id}', archive '${m.id}')`);
      }
      if (expected.version !== undefined && m.version !== expected.version) {
        out.push(`marrow.blood version mismatch (entry '${expected.version}', archive '${m.version}')`);
      }
      if (expected.side !== undefined && m.side !== expected.side) {
        out.push(`marrow.blood side mismatch (entry '${expected.side}', archive '${m.side}')`);
      }
      if (expected.mc !== undefined) {
        if (m.mc.length === 0) {
          out.push(`marrow.blood is missing required non-empty 'mc' list (entry declares '${expected.mc}')`);
        } else if (!m.mc.includes(expected.mc)) {
          out.push(
            `marrow.blood mc mismatch (entry '${expected.mc}' is not in archive mc [${m.mc.map((s) => JSON.stringify(s)).join(", ")}])`
          );
        }
      }
      if (expected.caps !== undefined) {
        const entrySet = new Set(expected.caps);
        const missing = [...effectiveCaps].filter((c) => !entrySet.has(c)).sort();
        const extra = [...entrySet].filter((c) => !effectiveCaps.has(c)).sort();
        if (missing.length > 0 || extra.length > 0) {
          const parts: string[] = [];
          if (missing.length > 0) parts.push(`missing from entry: [${missing.join(", ")}]`);
          if (extra.length > 0) parts.push(`extra in entry: [${extra.join(", ")}]`);
          out.push(`marrow.blood caps mismatch (${parts.join("; ")})`);
        }
      }
      if (expected.deps !== undefined) {
        const archiveDeps = new Map<string, string>();
        const conflicts: string[] = [];
        for (const d of rawArchiveDeps) {
          if (isSdkDepId(d.id) || bundledIds.has(d.id)) continue;
          const prevReq = archiveDeps.get(d.id);
          if (prevReq === undefined) {
            archiveDeps.set(d.id, d.req);
          } else if (prevReq !== d.req) {
            conflicts.push(`${d.id} ('${prevReq}' vs '${d.req}')`);
          }
        }
        const entryDeps = new Map<string, string>();
        for (const d of expected.deps) {
          if (isSdkDepId(d.id)) continue;
          entryDeps.set(d.id, d.req);
        }
        const missing = [...archiveDeps.entries()]
          .filter(([id]) => !entryDeps.has(id))
          .sort(([a], [b]) => a.localeCompare(b))
          .map(([id, req]) => `${id} (${req})`);
        const extra = [...entryDeps.entries()]
          .filter(([id]) => !archiveDeps.has(id))
          .sort(([a], [b]) => a.localeCompare(b))
          .map(([id, req]) => `${id} (${req})`);
        const reqMismatch = [...archiveDeps.entries()]
          .filter(([id, req]) => entryDeps.has(id) && entryDeps.get(id) !== req)
          .sort(([a], [b]) => a.localeCompare(b))
          .map(([id, req]) => `${id} (entry '${entryDeps.get(id)}', archive '${req}')`);
        if (conflicts.length > 0 || missing.length > 0 || extra.length > 0 || reqMismatch.length > 0) {
          const parts: string[] = [];
          if (missing.length > 0) parts.push(`missing from entry: [${missing.join(", ")}]`);
          if (extra.length > 0) parts.push(`extra in entry: [${extra.join(", ")}]`);
          if (reqMismatch.length > 0) parts.push(`req mismatch: [${reqMismatch.join(", ")}]`);
          if (conflicts.length > 0) parts.push(`conflicting bundled reqs: [${conflicts.sort().join(", ")}]`);
          out.push(`marrow.blood deps mismatch (${parts.join("; ")})`);
        }
      }
      const hostCaps = [...effectiveCaps].filter((c) => HOST_CAPS.has(c)).sort();
      if (hostCaps.length > 0 && expected.needsPcAccess === false) {
        out.push(`marrow.blood declares host capability (${hostCaps.join(", ")}) so needs_pc_access must be true`);
      }

      const mcntEntries = entries.filter((e) => !e.isDir && isAllowedContentMcntPath(e.name));
      let totalMcntRead = 0;
      for (const me of mcntEntries) {
        let owner: ParsedMarrowManifest | undefined;
        if (m.kind === "Pack") {
          if (me.name === "content.mcnt") {
            out.push("Pack code archive must place content.mcnt under mods/<dir>/content.mcnt, not at the archive root");
            continue;
          }
          const mm = CONTENT_MCNT_SUBMOD_RE.exec(me.name);
          const sub = mm ? subModManifests.get(mm[1]) : undefined;
          if (!sub) {
            out.push(`${me.name} has no matching valid mods/<dir>/marrow.blood`);
            continue;
          }
          if (sub.kind === "Pack") {
            out.push(`${me.name} cannot belong to a Pack sub-manifest`);
            continue;
          }
          owner = sub;
        } else {
          if (me.name !== "content.mcnt") {
            out.push(`non-Pack code archive cannot contain '${me.name}' (place content.mcnt at the archive root)`);
            continue;
          }
          owner = m;
        }
        const extraNs: string[] = [];
        for (const ns of owner.namespaces) {
          if (!isValidContentNamespace(ns)) {
            out.push(`${me.name}: owning manifest '${owner.id}' declares invalid or reserved namespace '${ns}'`);
          } else if (ns !== owner.id && !extraNs.includes(ns)) {
            extraNs.push(ns);
          }
        }
        if (totalMcntRead + me.uncompSize > MAX_TOTAL_CONTENT_MCNT_BYTES) {
          out.push(`total content.mcnt size exceeds ${MAX_TOTAL_CONTENT_MCNT_BYTES} bytes`);
          break;
        }
        const mRead = readZipEntryBytesSafe(buf, cdOff, me, MAX_CONTENT_MCNT_BYTES);
        if (!mRead.ok) {
          out.push(mRead.error);
          continue;
        }
        totalMcntRead += mRead.data.length;
        const scanned = scanMcntBinary(mRead.data, me.name, owner.id, extraNs);
        for (const se of scanned.errs) out.push(se);
        if (scanned.summary && expected.onContentMcnt) {
          expected.onContentMcnt(scanned.summary);
        }
      }
    }
  }

  const pkgEntries = entries.filter((e) => {
    if (e.isDir) return false;
    const lower = e.name.toLowerCase();
    return lower === "package.blood" || lower.endsWith("/package.blood");
  });
  if (pkgEntries.length > MAX_PACKAGE_BLOOD_FILES) {
    out.push(`too many package.blood files in archive (${pkgEntries.length} > ${MAX_PACKAGE_BLOOD_FILES})`);
    return out;
  }
  for (const pe of pkgEntries) {
    if (totalRead + pe.uncompSize > MAX_TOTAL_MANIFEST_BYTES) {
      out.push(`total manifest/package.blood size exceeds ${MAX_TOTAL_MANIFEST_BYTES} bytes`);
      break;
    }
    const pkgRead = readZipEntryTextSafe(buf, cdOff, pe, MAX_MANIFEST_BYTES);
    if (!pkgRead.ok) {
      out.push(pkgRead.error);
      continue;
    }
    totalRead += pkgRead.byteLen;
    const policyErr = checkPackageBloodPolicy(pkgRead.text);
    if (policyErr) {
      out.push(`${pe.name}: ${policyErr}`);
    }
  }
  return out;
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
  if (typeof raw !== "string" || raw.length === 0) return false;
  if (raw.includes("\\")) return false;
  for (let i = 0; i < raw.length; i++) {
    const c = raw.charCodeAt(i);
    if (c <= 0x20 || c === 0x7f) return false;
  }
  if (!/^https:\/\//i.test(raw)) return false;
  if (/^https:\/\/[^/?#]*:/i.test(raw)) return false; // no port, not even :443
  try {
    const u = new URL(raw);
    return (
      u.protocol === "https:" &&
      !u.port &&
      !u.username &&
      !u.password &&
      ALLOWED_HOSTS.has(u.hostname.toLowerCase())
    );
  } catch {
    return false;
  }
}

export function isAllowedSourceRedirectUrl(raw: string): boolean {
  if (typeof raw !== "string" || raw.length === 0 || raw.includes("\\")) return false;
  for (let i = 0; i < raw.length; i++) {
    const c = raw.charCodeAt(i);
    if (c <= 0x20 || c === 0x7f) return false;
  }
  if (/^https:\/\/[^/?#]*:/i.test(raw)) return false;
  try {
    const u = new URL(raw);
    if (u.protocol !== "https:" || u.port || u.username || u.password) return false;
    const host = u.hostname.toLowerCase();
    if (ALLOWED_SOURCE_REDIRECT_HOSTS.has(host)) return true;
    // GitLab.com release/package object storage uses gitlab-gprd-* GCS buckets.
    if (host === "storage.googleapis.com" && u.pathname.startsWith("/gitlab-gprd-")) return true;
    return false;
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
  if (!/^[\w.+-]+$/.test(tag) || !/^[\w.+-]+$/.test(file) || tag === "." || file === ".") return false;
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

function extractEntryDepsForVerify(v: any): ModDepSpec[] | undefined {
  if (v?.deps === undefined) return [];
  if (!Array.isArray(v.deps)) return undefined;
  const out: ModDepSpec[] = [];
  for (const d of v.deps) {
    if (!d || typeof d !== "object" || Array.isArray(d)) return undefined;
    if (typeof d.id !== "string" || typeof d.req !== "string") return undefined;
    if (!isValidDepId(d.id) || !isValidDepReq(d.req)) return undefined;
    out.push({ id: d.id, req: d.req });
  }
  return out;
}

/**
 * Detects dependency cycles across each mod's latest non-yanked version's
 * external required `deps` (ignoring `marrow/*` SDK-bundled packages).
 */
export function validateModDepsGraph(mods: ReadonlyArray<any>, errs: string[]): void {
  const adj = new Map<string, string[]>();
  for (const mod of mods) {
    if (!mod || typeof mod.id !== "string" || !Array.isArray(mod.versions)) continue;
    let latest: any = null;
    for (let i = mod.versions.length - 1; i >= 0; i--) {
      const v = mod.versions[i];
      if (v && typeof v === "object" && !v.yanked) {
        latest = v;
        break;
      }
    }
    if (!latest || !Array.isArray(latest.deps)) continue;
    const edges = new Set<string>();
    for (const d of latest.deps) {
      if (d && typeof d.id === "string" && ID_RE.test(d.id) && d.id !== mod.id) {
        edges.add(d.id);
      }
    }
    if (edges.size > 0) adj.set(mod.id, [...edges].sort());
  }

  const state = new Map<string, 1 | 2>(); // 1 = visiting, 2 = done
  const stack: string[] = [];
  const reported = new Set<string>();
  const visit = (id: string): void => {
    state.set(id, 1);
    stack.push(id);
    for (const next of adj.get(id) ?? []) {
      const ns = state.get(next);
      if (ns === 1) {
        const idx = stack.indexOf(next);
        const cycle = [...stack.slice(idx), next].join(" -> ");
        if (!reported.has(cycle)) {
          reported.add(cycle);
          errs.push(`mods/${id}.json: dependency cycle detected (${cycle})`);
        }
      } else if (ns === undefined) {
        visit(next);
      }
    }
    stack.pop();
    state.set(id, 2);
  };
  for (const id of [...adj.keys()].sort()) {
    if (state.get(id) === undefined) visit(id);
  }
}

function escapeWorkflowCommand(raw: string): string {
  return raw
    .replace(/[\x00-\x09\x0b\x0c\x0e-\x1f\x7f]/g, " ")
    .slice(0, 1000)
    .replace(/%/g, "%25")
    .replace(/\r/g, "%0D")
    .replace(/\n/g, "%0A");
}

const NOTES_SCHEMA_HASH_RE = /\b(?:SDK|ABI)_SCHEMA_HASH\b/gi;
const NOTES_HEX_HASH_RE = /\b0x[0-9a-fA-F]{6,}\b/g;
const NOTES_POST_TAG_RE = /\bpost-v\d+\.\d+\.\d+\b/gi;
const NOTES_COMMIT_REF_RE = /\bcommit[ \t]+([0-9a-f]{7,40})\b/gi;
const NOTES_MAIN_REF_RE = /\b[Mm]ain[ \t]+(?=[0-9a-f]*\d)([0-9a-f]{7,40})\b/g;
const NOTES_STANDALONE_SHA_RE = /(?<![#0-9a-zA-Z_])(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{7,40}(?![0-9a-zA-Z_])/g;

/**
 * Finds internal build details (schema hash names, 0x hex hashes, post-vX.Y.Z
 * tags, and commit SHA references) inside a player-facing `versions[].notes`
 * string. Returns unique matched tokens in scan order.
 */
export function findReleaseNotesBuildDetails(notes: string): string[] {
  const found: string[] = [];
  const seen = new Set<string>();
  const seenShas = new Set<string>();
  const add = (token: string): void => {
    const normalized = token.replace(/[ \t]+/g, " ");
    const key = normalized.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      found.push(normalized);
    }
  };

  for (const m of notes.matchAll(NOTES_SCHEMA_HASH_RE)) add(m[0]);
  for (const m of notes.matchAll(NOTES_HEX_HASH_RE)) add(m[0]);
  for (const m of notes.matchAll(NOTES_POST_TAG_RE)) add(m[0]);
  for (const m of notes.matchAll(NOTES_COMMIT_REF_RE)) {
    seenShas.add(m[1].toLowerCase());
    add(m[0]);
  }
  for (const m of notes.matchAll(NOTES_MAIN_REF_RE)) {
    seenShas.add(m[1].toLowerCase());
    add(m[0]);
  }
  for (const m of notes.matchAll(NOTES_STANDALONE_SHA_RE)) {
    if (!seenShas.has(m[0].toLowerCase())) {
      add(m[0]);
    }
  }
  return found;
}

/**
 * Checks an optional `versions[].notes` value: rejects non-strings and appends a
 * non-fatal warning when the text contains internal build metadata.
 */
export function validateReleaseNotes(notes: unknown, ctx: string, errs: string[], warnings?: string[]): void {
  if (notes === undefined) return;
  if (typeof notes !== "string") {
    errs.push(`${ctx}: notes must be a string`);
    return;
  }
  if (!warnings) return;
  const details = findReleaseNotesBuildDetails(notes);
  if (details.length > 0) {
    warnings.push(
      `${ctx}: notes contain internal build details (${details.join(", ")}); write 1-2 short, plain sentences for players and keep schema hashes in sdk_schema_hash`
    );
  }
}

export const SHOT_ID_RE = /^[a-z0-9][a-z0-9_-]{0,47}$/;
export const MAX_MOD_SHOTS = 12;
export const MAX_SHOT_TITLE_LEN = 160;
export const MAX_SHOT_LABEL_LEN = 32;
export const MAX_MOD_ABOUT_ITEMS = 16;
export const MAX_MOD_ABOUT_LEN = 500;
export const MAX_MOD_ABOUT_BLOCKS = 24;
const MAX_MOD_ART_URL_LEN = 400;
const TRUSTED_RAW_GITHUB_PREFIX = "https://raw.githubusercontent.com/";
const TRUSTED_MARROW_MEDIA_PREFIX = "https://marrowmc.com/media/";
const TRUSTED_RAW_GITHUB_PATH_RE = /^[A-Za-z0-9\-_./%]+$/;
const TRUSTED_MARROW_MEDIA_NAME_RE = /^[a-z0-9][a-z0-9_-]{0,47}$/;
const ALLOWED_SHOT_KEYS = new Set([
  "id",
  "art",
  "video",
  "title",
  "same_spot",
  "before",
  "before_label",
  "after_label",
]);
// Control chars, DEL/C1, and invisible line-break/bidi formatting characters.
const UNSAFE_TEXT_RE = /[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/;

/**
 * Matches the launcher's trusted mod-page image allowlist (marrowmc.com/media/<id>.webp
 * and raw.githubusercontent.com static raster images with no query, fragment, or traversal).
 */
export function isTrustedModArtUrl(raw: unknown): boolean {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > MAX_MOD_ART_URL_LEN) return false;
  if (raw.includes("..")) return false;
  if (raw.startsWith(TRUSTED_MARROW_MEDIA_PREFIX)) {
    if (!raw.endsWith(".webp")) return false;
    const name = raw.slice(TRUSTED_MARROW_MEDIA_PREFIX.length, -".webp".length);
    return TRUSTED_MARROW_MEDIA_NAME_RE.test(name);
  }
  if (raw.startsWith(TRUSTED_RAW_GITHUB_PREFIX)) {
    const rest = raw.slice(TRUSTED_RAW_GITHUB_PREFIX.length);
    if (!rest || !TRUSTED_RAW_GITHUB_PATH_RE.test(rest)) return false;
    return (
      rest.endsWith(".png") ||
      rest.endsWith(".webp") ||
      rest.endsWith(".jpg") ||
      rest.endsWith(".jpeg")
    );
  }
  return false;
}

export const MAX_MOD_VIDEO_SHOTS = 4;
export const MAX_MOD_VIDEO_BYTES = 8 * 1024 * 1024;
export type ModVideoFormat = "webm" | "mp4";
const ALLOWED_MP4_BRANDS = new Set(["isom", "mp41", "mp42", "avc1", "M4V "]);
const MUTABLE_GIT_REFS = new Set(["main", "master", "head"]);
const MAX_MOD_VIDEO_REDIRECTS = 3;

/**
 * Trusted showcase video allowlist: `https://marrowmc.com/media/<id>.(webm|mp4)` and
 * pinned tag/commit `.webm`/`.mp4` files on `raw.githubusercontent.com` (no query,
 * fragment, traversal, or mutable default-branch refs).
 */
export function isTrustedModVideoUrl(raw: unknown): raw is string {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > MAX_MOD_ART_URL_LEN) return false;
  if (raw.includes("..")) return false;
  if (raw.startsWith(TRUSTED_MARROW_MEDIA_PREFIX)) {
    const ext = raw.endsWith(".webm") ? ".webm" : raw.endsWith(".mp4") ? ".mp4" : null;
    if (!ext) return false;
    const name = raw.slice(TRUSTED_MARROW_MEDIA_PREFIX.length, -ext.length);
    return TRUSTED_MARROW_MEDIA_NAME_RE.test(name);
  }
  if (raw.startsWith(TRUSTED_RAW_GITHUB_PREFIX)) {
    const rest = raw.slice(TRUSTED_RAW_GITHUB_PREFIX.length);
    if (!rest || !TRUSTED_RAW_GITHUB_PATH_RE.test(rest)) return false;
    if (/%2e/i.test(rest) || rest.includes("//")) return false;
    if (!rest.endsWith(".webm") && !rest.endsWith(".mp4")) return false;
    const segs = rest.split("/");
    if (segs.length < 4 || segs.some((p) => p.length === 0 || p === "." || p === "..")) return false;
    const ref = segs[2].toLowerCase();
    if (MUTABLE_GIT_REFS.has(ref)) return false;
    if (ref === "refs" && (segs.length < 6 || segs[3].toLowerCase() !== "tags")) return false;
    return true;
  }
  return false;
}

/**
 * Verifies WebM (EBML header + `webm` DocType) or MP4 (`ftyp` box with an allowed
 * major brand) container magic bytes without invoking external decoders.
 */
export function sniffModVideo(bytes: Uint8Array): ModVideoFormat | null {
  if (bytes.byteLength < 12) return null;
  if (bytes[0] === 0x1a && bytes[1] === 0x45 && bytes[2] === 0xdf && bytes[3] === 0xa3) {
    const limit = Math.min(bytes.byteLength, 128);
    for (let i = 4; i + 7 <= limit; i++) {
      if (
        bytes[i] === 0x42 &&
        bytes[i + 1] === 0x82 &&
        bytes[i + 2] === 0x84 &&
        bytes[i + 3] === 0x77 &&
        bytes[i + 4] === 0x65 &&
        bytes[i + 5] === 0x62 &&
        bytes[i + 6] === 0x6d
      ) {
        return "webm";
      }
    }
    return null;
  }
  if (bytes[4] === 0x66 && bytes[5] === 0x74 && bytes[6] === 0x79 && bytes[7] === 0x70) {
    const boxSize = ((bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3]) >>> 0;
    if (boxSize < 12 || boxSize > bytes.byteLength) return null;
    const brand = String.fromCharCode(bytes[8], bytes[9], bytes[10], bytes[11]);
    return ALLOWED_MP4_BRANDS.has(brand) ? "mp4" : null;
  }
  return null;
}

function collectTrustedModVideos(obj: any, file: string, skip?: ReadonlySet<string>): Array<{ url: string; ctx: string }> {
  if (!Array.isArray(obj?.shots)) return [];
  const out: Array<{ url: string; ctx: string }> = [];
  const seen = new Set<string>();
  for (let i = 0; i < obj.shots.length; i++) {
    const v = obj.shots[i]?.video;
    if (!isTrustedModVideoUrl(v) || seen.has(v) || skip?.has(v)) continue;
    seen.add(v);
    out.push({ url: v, ctx: `${file}: shots[${i}].video` });
  }
  return out;
}

function validateModMediaAndAbout(obj: any, ctx: string, errs: string[]): void {
  // Keep top-level `before` a string (never null) so older launcher clients decoding `before: str` stay compatible.
  if (obj.before !== undefined) {
    if (typeof obj.before !== "string" || !isTrustedModArtUrl(obj.before)) {
      errs.push(
        `${ctx}: before must be a trusted HTTPS image URL on raw.githubusercontent.com (.png/.webp/.jpg/.jpeg) or marrowmc.com/media/<id>.webp (omit when unused)`
      );
    }
  }

  const shotIds = new Set<string>();
  if (obj.shots !== undefined) {
    if (!Array.isArray(obj.shots) || obj.shots.length > MAX_MOD_SHOTS) {
      errs.push(`${ctx}: shots must be an array of at most ${MAX_MOD_SHOTS} entries`);
    } else {
      let videoCount = 0;
      for (let i = 0; i < obj.shots.length; i++) {
        const s = obj.shots[i];
        const sc = `${ctx}: shots[${i}]`;
        if (!s || typeof s !== "object" || Array.isArray(s)) {
          errs.push(`${sc} must be an object`);
          continue;
        }
        for (const key of Object.keys(s)) {
          if (!ALLOWED_SHOT_KEYS.has(key)) {
            errs.push(`${sc} has unknown field '${key}'`);
          }
        }
        if (!isTrustedModArtUrl(s.art)) {
          errs.push(
            `${sc}.art must be a trusted HTTPS image URL on raw.githubusercontent.com (.png/.webp/.jpg/.jpeg) or marrowmc.com/media/<id>.webp`
          );
        }
        if (s.id !== undefined) {
          if (typeof s.id !== "string" || !SHOT_ID_RE.test(s.id)) {
            errs.push(`${sc}.id must match ${SHOT_ID_RE}`);
          } else if (shotIds.has(s.id)) {
            errs.push(`${sc}.id duplicates '${s.id}'`);
          } else {
            shotIds.add(s.id);
          }
        }
        if (s.title !== undefined) {
          if (typeof s.title !== "string" || s.title.length > MAX_SHOT_TITLE_LEN || UNSAFE_TEXT_RE.test(s.title)) {
            errs.push(`${sc}.title must be a string of at most ${MAX_SHOT_TITLE_LEN} chars with no control characters`);
          }
        }
        if (s.same_spot !== undefined && typeof s.same_spot !== "boolean") {
          errs.push(`${sc}.same_spot must be a boolean`);
        }
        if (s.video !== undefined) {
          if (!isTrustedModVideoUrl(s.video)) {
            errs.push(
              `${sc}.video must be a trusted HTTPS video URL on raw.githubusercontent.com (pinned tag or commit, .webm/.mp4) or marrowmc.com/media/<id>.(webm|mp4)`
            );
          } else {
            videoCount++;
          }
          if (s.before !== undefined || s.same_spot === true) {
            errs.push(`${sc}.video cannot be combined with before or same_spot: true (comparison slider is for static stills)`);
          }
        }
        if (s.before !== undefined && !isTrustedModArtUrl(s.before)) {
          errs.push(
            `${sc}.before must be a trusted HTTPS image URL on raw.githubusercontent.com (.png/.webp/.jpg/.jpeg) or marrowmc.com/media/<id>.webp`
          );
        }
        for (const lf of ["before_label", "after_label"] as const) {
          if (s[lf] !== undefined) {
            if (
              typeof s[lf] !== "string" ||
              s[lf].trim().length < 1 ||
              s[lf].length > MAX_SHOT_LABEL_LEN ||
              UNSAFE_TEXT_RE.test(s[lf])
            ) {
              errs.push(`${sc}.${lf} must be 1..${MAX_SHOT_LABEL_LEN} plain-text chars with no control characters`);
            }
          }
        }
      }
      if (videoCount > MAX_MOD_VIDEO_SHOTS) {
        errs.push(`${ctx}: shots may include at most ${MAX_MOD_VIDEO_SHOTS} video entries`);
      }
    }
  }

  // `about` remains strictly string[] so older launcher clients decoding `Vec<str>` never fail on a mod page.
  if (obj.about !== undefined) {
    if (!Array.isArray(obj.about) || obj.about.length > MAX_MOD_ABOUT_ITEMS) {
      errs.push(`${ctx}: about must be an array of at most ${MAX_MOD_ABOUT_ITEMS} strings`);
    } else {
      for (let i = 0; i < obj.about.length; i++) {
        const p = obj.about[i];
        if (typeof p !== "string" || p.trim().length === 0 || p.length > MAX_MOD_ABOUT_LEN || UNSAFE_TEXT_RE.test(p)) {
          errs.push(`${ctx}: about[${i}] must be 1..${MAX_MOD_ABOUT_LEN} chars with no control characters`);
        }
      }
    }
  }

  if (obj.about_blocks !== undefined) {
    if (!Array.isArray(obj.about_blocks) || obj.about_blocks.length > MAX_MOD_ABOUT_BLOCKS) {
      errs.push(`${ctx}: about_blocks must be an array of at most ${MAX_MOD_ABOUT_BLOCKS} entries`);
    } else {
      for (let i = 0; i < obj.about_blocks.length; i++) {
        const b = obj.about_blocks[i];
        const bc = `${ctx}: about_blocks[${i}]`;
        if (typeof b === "string") {
          if (b.trim().length === 0 || b.length > MAX_MOD_ABOUT_LEN || UNSAFE_TEXT_RE.test(b)) {
            errs.push(`${bc} must be 1..${MAX_MOD_ABOUT_LEN} chars with no control characters`);
          }
        } else if (b && typeof b === "object" && !Array.isArray(b)) {
          const keys = Object.keys(b);
          if (keys.length !== 1 || keys[0] !== "shot") {
            errs.push(`${bc} object must contain only the 'shot' key`);
          } else if (typeof b.shot !== "string" || !SHOT_ID_RE.test(b.shot)) {
            errs.push(`${bc}.shot must match ${SHOT_ID_RE}`);
          } else if (!shotIds.has(b.shot)) {
            errs.push(`${bc}.shot references unknown shot id '${b.shot}'`);
          }
        } else {
          errs.push(`${bc} must be a plain-text paragraph string or { "shot": "<id>" }`);
        }
      }
    }
  }
}

export function validateMod(
  obj: any,
  fileId: string,
  errs: string[],
  modIds?: ReadonlySet<string>,
  warnings?: string[],
): void {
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
  const hasValidCategory = typeof obj.category === "string" && ALLOWED_CATEGORIES.has(obj.category);
  if (!hasValidCategory) errs.push(`${ctx}: invalid category '${obj.category}'`);
  if (obj.categories !== undefined) {
    if (!Array.isArray(obj.categories) || obj.categories.length < 1 || obj.categories.length > MAX_CATEGORIES) {
      errs.push(`${ctx}: categories must be an array of 1..${MAX_CATEGORIES} unique category strings`);
    } else {
      const seenCats = new Set<string>();
      for (const c of obj.categories) {
        if (typeof c !== "string" || !ALLOWED_CATEGORIES.has(c)) {
          errs.push(`${ctx}: invalid category '${String(c)}' in categories`);
        } else if (seenCats.has(c)) {
          errs.push(`${ctx}: duplicate category '${c}' in categories`);
        } else {
          seenCats.add(c);
        }
      }
      if (hasValidCategory && !seenCats.has(obj.category)) {
        errs.push(`${ctx}: categories must include primary category '${obj.category}'`);
      }
    }
  }
  if (obj.mc_versions !== undefined) {
    errs.push(`${ctx}: mc_versions is derived automatically from non-yanked versions[].mc in the published feed; omit it from ${ctx}`);
  }
  if (!ALLOWED_SIDES.has(obj.side)) errs.push(`${ctx}: invalid side '${obj.side}'`);
  validateEntryLicense(obj, ctx, errs);
  if (typeof obj.author !== "string" || !obj.author.trim()) errs.push(`${ctx}: missing author`);
  if (typeof obj.official !== "boolean") errs.push(`${ctx}: official must be boolean`);
  if (typeof obj.needs_pc_access !== "boolean") errs.push(`${ctx}: needs_pc_access must be boolean`);
  if (!isAllowedDownloadUrl(obj.repo)) errs.push(`${ctx}: repo must be an HTTPS URL on github.com, codeberg.org, or gitlab.com`);
  if (obj.cover !== undefined && obj.cover !== null && !isHttpsUrl(obj.cover)) {
    errs.push(`${ctx}: cover must be an HTTPS URL or null`);
  }
  validateModMediaAndAbout(obj, ctx, errs);
  if (obj.permissions !== undefined) {
    if (!Array.isArray(obj.permissions) || obj.permissions.length > MAX_PERMISSIONS) {
      errs.push(`${ctx}: permissions must be an array of at most ${MAX_PERMISSIONS} strings (or omitted to derive from caps)`);
    } else {
      for (const p of obj.permissions) {
        if (typeof p !== "string" || p.trim().length === 0 || p.length > MAX_PERMISSION_LEN) {
          errs.push(`${ctx}: each permissions entry must be a non-empty string of at most ${MAX_PERMISSION_LEN} chars`);
          break;
        }
        if (/[\x00-\x1f\x7f]/.test(p)) {
          errs.push(`${ctx}: permissions entries must not contain control characters`);
          break;
        }
      }
    }
  }
  validateOwners(obj.owners, ctx, errs);
  if (!Array.isArray(obj.versions) || obj.versions.length === 0) {
    errs.push(`${ctx}: versions must be a non-empty array`);
    return;
  }

  if (obj.versions.length > MAX_VERSIONS) errs.push(`${ctx}: at most ${MAX_VERSIONS} versions`);
  const seen = new Set<string>();
  for (const v of obj.versions) {
    const vc = `${ctx}@${v?.version}`;
    if (!v || typeof v !== "object") { errs.push(`${ctx}: invalid version entry`); continue; }
    if (typeof v.version !== "string" || !SEMVER_RE.test(v.version)) errs.push(`${vc}: invalid semver`);
    if (seen.has(v.version)) errs.push(`${vc}: duplicate version`);
    seen.add(v.version);
    if (typeof v.mc !== "string" || !v.mc.trim()) {
      errs.push(`${vc}: missing mc version`);
    } else if (!MC_VERSION_RE.test(v.mc)) {
      errs.push(`${vc}: invalid mc version '${v.mc}'`);
    }
    if (typeof v.released !== "string" || !DATE_RE.test(v.released)) errs.push(`${vc}: released must be YYYY-MM-DD`);
    if (v.yanked !== undefined && typeof v.yanked !== "boolean") errs.push(`${vc}: yanked must be boolean`);
    validateReleaseNotes(v.notes, vc, errs, warnings);
    if (v.needs_pc_access !== undefined && typeof v.needs_pc_access !== "boolean") {
      errs.push(`${vc}: needs_pc_access must be boolean`);
    }
    if (!Array.isArray(v.caps) || v.caps.some((c: unknown) => typeof c !== "string")) {
      errs.push(`${vc}: caps must be an array of strings`);
    } else {
      const seenCaps = new Set<string>();
      for (const c of v.caps) {
        if (!KNOWN_CAPS.has(c)) {
          errs.push(`${vc}: unknown capability '${c}'`);
        } else if (seenCaps.has(c)) {
          errs.push(`${vc}: duplicate capability '${c}'`);
        }
        seenCaps.add(c);
      }
      const hasHostCap = v.caps.some((c: string) => HOST_CAPS.has(c));
      if (hasHostCap && !v.needs_pc_access) {
        errs.push(`${vc}: declares host capability (Fs/NetRaw/Process) so needs_pc_access must be true`);
      }
      if ((hasHostCap || v.needs_pc_access === true) && !v.yanked && !obj.needs_pc_access) {
        errs.push(`${vc}: requests PC access so top-level needs_pc_access must be true`);
      }
    }
    if (v.deps !== undefined) {
      if (!Array.isArray(v.deps)) {
        errs.push(`${vc}: deps must be an array of { id, req } objects`);
      } else {
        if (v.deps.length > MAX_MOD_DEPS) {
          errs.push(`${vc}: at most ${MAX_MOD_DEPS} deps`);
        }
        const seenDeps = new Set<string>();
        for (const d of v.deps) {
          if (!d || typeof d !== "object" || Array.isArray(d)) {
            errs.push(`${vc}: each deps entry must be an { id, req } object`);
            continue;
          }
          const extraKeys = Object.keys(d).filter((k) => k !== "id" && k !== "req");
          if (extraKeys.length > 0) {
            errs.push(`${vc}: deps entry contains unknown field(s): ${extraKeys.sort().join(", ")}`);
          }
          if (typeof d.id !== "string" || !isValidDepId(d.id)) {
            errs.push(`${vc}: invalid dependency id '${String(d.id)}'`);
          } else {
            if (d.id === fileId) {
              errs.push(`${vc}: mod cannot depend on itself ('${d.id}')`);
            } else if (seenDeps.has(d.id)) {
              errs.push(`${vc}: duplicate dependency '${d.id}'`);
            } else if (modIds && !isSdkDepId(d.id) && !modIds.has(d.id)) {
              errs.push(`${vc}: dependency '${d.id}' references unknown mod`);
            }
            seenDeps.add(d.id);
          }
          if (typeof d.req !== "string" || !isValidDepReq(d.req)) {
            errs.push(`${vc}: invalid dependency req for '${String(d.id)}'`);
          }
        }
      }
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
    if (v.layers.length > MAX_LAYERS) errs.push(`${vc}: at most ${MAX_LAYERS} layers`);
    let codeCount = 0;
    const seenClot = new Set<string>();
    for (const l of v.layers) {
      if (l?.urls?.length > MAX_LAYER_URLS) errs.push(`${vc}: at most ${MAX_LAYER_URLS} urls per layer`);
      const isClot = typeof l?.kind === "string" && CLOT_LAYER_KINDS.has(l.kind);
      if (!ALLOWED_LAYER_KINDS.has(l?.kind)) errs.push(`${vc}: invalid layer kind '${l?.kind}'`);
      if (l?.kind === "code") codeCount++;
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
    if (codeCount === 0) errs.push(`${vc}: must include a 'code' layer`);
    if (codeCount > 1) errs.push(`${vc}: must include at most one 'code' layer (got ${codeCount})`);
  }
}

function validateLookParams(params: any, ctx: string, errs: string[]): void {
  if (!params || typeof params !== "object" || Array.isArray(params)) {
    errs.push(`${ctx}: params must be an object`);
    return;
  }
  for (const [k, val] of Object.entries(params)) {
    const enumSet = Object.hasOwn(LOOK_ENUM_PARAMS, k) ? LOOK_ENUM_PARAMS[k] : undefined;
    if (enumSet) {
      if (typeof val !== "string" || !enumSet.has(val)) {
        errs.push(`${ctx}: invalid ${k} '${String(val)}'`);
      }
      continue;
    }
    const bounds = Object.hasOwn(LOOK_PARAM_BOUNDS, k) ? LOOK_PARAM_BOUNDS[k] : undefined;
    if (!bounds) {
      errs.push(`${ctx}: unknown look param '${k}'`);
      continue;
    }
    if (typeof val !== "number" || !Number.isFinite(val) || val < bounds[0] || val > bounds[1]) {
      errs.push(`${ctx}: param '${k}' must be a finite number in [${bounds[0]}, ${bounds[1]}]`);
    }
  }
}

const MAX_SIGNATURE_ABOUT_ITEMS = 8;
const MAX_SIGNATURE_ABOUT_LEN = 500;
const MAX_SIGNATURE_PRESET = 65535;
const MAX_SIGNATURE_CATEGORY_LEN = 32;
const ALLOWED_SIGNATURE_SHADER_KEYS = new Set([
  "schema",
  "id",
  "name",
  "summary",
  "kind",
  "owners",
  "author",
  "official",
  "license",
  "requires",
  "latest",
  "preset",
  "category",
  "before",
  "after",
  "about",
]);

export function validateShader(
  obj: any,
  fileId: string,
  errs: string[],
  bloodstreamVersions?: ReadonlySet<string>,
  warnings?: string[],
): void {
  const ctx = `shaders/${fileId}.json`;
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) { errs.push(`${ctx}: must be a JSON object`); return; }
  if (obj.schema !== 1) errs.push(`${ctx}: schema must be 1`);
  if (obj.id !== fileId || !ID_RE.test(obj.id)) errs.push(`${ctx}: id must match filename and ${ID_RE}`);
  if (typeof obj.name !== "string" || obj.name.trim().length < 2 || obj.name.length > 64 || /[\x00-\x1f\x7f]/.test(obj.name)) {
    errs.push(`${ctx}: name must be 2..64 chars`);
  }
  if (typeof obj.summary !== "string" || obj.summary.trim().length < 8 || obj.summary.length > 160 || /[\x00-\x1f\x7f]/.test(obj.summary)) {
    errs.push(`${ctx}: summary must be 8..160 chars`);
  }
  if (obj.kind !== "look" && obj.kind !== "pack" && obj.kind !== "signature") {
    errs.push(`${ctx}: kind must be 'look', 'pack', or 'signature'`);
  }
  if (obj.kind === "pack" && !NATIVE_SHADER_PACKS_OPEN) {
    errs.push(`${ctx}: full native shader packs (bloodstream-v1) are not open yet; submit a 'look' for now`);
  }
  if (typeof obj.author !== "string" || !obj.author.trim()) errs.push(`${ctx}: missing author`);
  if (typeof obj.official !== "boolean") errs.push(`${ctx}: official must be boolean`);
  validateEntryLicense(obj, ctx, errs);
  if (obj.requires !== "bloodstream") errs.push(`${ctx}: requires must be 'bloodstream'`);
  if (obj.before !== undefined && obj.before !== null && !isHttpsUrl(obj.before)) {
    errs.push(`${ctx}: before must be an HTTPS URL or null`);
  }
  if (obj.after !== undefined && obj.after !== null && !isHttpsUrl(obj.after)) {
    errs.push(`${ctx}: after must be an HTTPS URL or null`);
  }
  validateOwners(obj.owners, ctx, errs);
  if (obj.kind === "signature") {
    if (obj.official !== true) {
      errs.push(`${ctx}: signature shaders must set official: true (built into Bloodstream)`);
    }
    if (obj.versions !== undefined) {
      errs.push(`${ctx}: signature shaders must not define 'versions'`);
    }
    if (obj.params !== undefined) {
      errs.push(`${ctx}: signature shaders must not define 'params'`);
    }
    for (const key of Object.keys(obj)) {
      if (!ALLOWED_SIGNATURE_SHADER_KEYS.has(key)) {
        errs.push(`${ctx}: unknown field '${key}' for signature shader`);
      }
    }
    if (typeof obj.latest !== "string" || !SEMVER_RE.test(obj.latest)) {
      errs.push(`${ctx}: signature shader 'latest' must be a valid semver (first Bloodstream version with this shader)`);
    } else if (bloodstreamVersions && bloodstreamVersions.size > 0 && !bloodstreamVersions.has(obj.latest)) {
      errs.push(`${ctx}: signature shader 'latest' (${obj.latest}) does not match any version in mods/bloodstream.json`);
    }
    if (obj.preset !== undefined) {
      if (!Number.isSafeInteger(obj.preset) || obj.preset < 0 || obj.preset > MAX_SIGNATURE_PRESET) {
        errs.push(`${ctx}: preset must be an integer in 0..${MAX_SIGNATURE_PRESET}`);
      }
    }
    if (obj.category !== undefined) {
      if (
        typeof obj.category !== "string" ||
        obj.category.trim().length === 0 ||
        obj.category.length > MAX_SIGNATURE_CATEGORY_LEN ||
        /[\x00-\x1f\x7f]/.test(obj.category)
      ) {
        errs.push(`${ctx}: category must be a non-empty string of at most ${MAX_SIGNATURE_CATEGORY_LEN} chars`);
      }
    }
    if (obj.about !== undefined) {
      if (!Array.isArray(obj.about) || obj.about.length === 0 || obj.about.length > MAX_SIGNATURE_ABOUT_ITEMS) {
        errs.push(`${ctx}: about must be an array of 1..${MAX_SIGNATURE_ABOUT_ITEMS} strings`);
      } else {
        for (const p of obj.about) {
          if (typeof p !== "string" || p.trim().length === 0 || p.length > MAX_SIGNATURE_ABOUT_LEN || /[\x00-\x1f\x7f]/.test(p)) {
            errs.push(`${ctx}: each about paragraph must be 1..${MAX_SIGNATURE_ABOUT_LEN} chars with no control characters`);
            break;
          }
        }
      }
    }
    return;
  }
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
    validateReleaseNotes(v.notes, vc, errs, warnings);
    if (obj.kind === "look") {
      if (v.layers !== undefined) errs.push(`${vc}: looks are pure inline params and cannot have external layers`);
      validateLookParams(v.params, vc, errs);
    } else if (obj.kind === "pack") {
      if (v.format !== "bloodstream-v1") errs.push(`${vc}: shader pack format must be 'bloodstream-v1' (no legacy Iris/OptiFine zips)`);
    }
  }
}

export function validatePack(
  obj: any,
  fileId: string,
  modIds: Set<string>,
  shaderIds: Set<string>,
  errs: string[],
  communityOnlyModLicenses?: ReadonlyMap<string, string>,
  warnings?: string[],
): void {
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
      errs.push(`${ctx}: recommended_shader '${String(obj.recommended_shader)}' must name an installable 'look' in shaders/`);
    }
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
    validateReleaseNotes(v.notes, vc, errs, warnings);
    if (!Array.isArray(v.mods) || v.mods.length === 0) {
      errs.push(`${vc}: mods must be a non-empty array`);
      continue;
    }
    if (v.mods.length > MAX_PACK_MODS) errs.push(`${vc}: at most ${MAX_PACK_MODS} mods`);
    const seenMods = new Set<string>();
    for (const m of v.mods) {
      if (typeof m?.id !== "string" || !modIds.has(m.id)) {
        errs.push(`${vc}: references unknown mod '${m?.id}'`);
      } else if (obj.official === true && communityOnlyModLicenses?.has(m.id)) {
        errs.push(
          `${vc}: official pack cannot include mod '${m.id}' with community-only license '${communityOnlyModLicenses.get(m.id)}'`
        );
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

function stripPublishedVersionMutable(v: any): string {
  const copy = { ...v };
  delete copy.yanked;
  delete copy.notes;
  return stableStringify(copy);
}

function stripModVersionMutable(v: any): string {
  const copy = { ...v };
  delete copy.yanked;
  delete copy.notes;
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
      l?.bmod_abi !== undefined ||
      l?.marrow_version !== undefined
  );
}

function normalizeOwners(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  return raw.filter((o): o is string => typeof o === "string").map((o) => o.toLowerCase());
}

function normalizeRepoPrefix(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  try {
    const u = new URL(raw);
    if (u.protocol !== "https:") return null;
    if (u.pathname.includes("..") || /%2e|%2f|%5c/i.test(u.pathname)) return null;
    const host = u.hostname.toLowerCase();
    const segs = u.pathname.split("/").filter(Boolean);
    if (segs.length < 2) return null;
    const clean = segs.map((s, i) => (i === segs.length - 1 ? s.replace(/\.git$/i, "") : s).toLowerCase());
    if (clean.some((s) => !s || s === "." || s === "..")) return null;
    return `${host}/${clean.join("/")}`;
  } catch {
    return null;
  }
}

function extractLayerRepoPrefix(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  try {
    const u = new URL(raw);
    if (u.protocol !== "https:") return null;
    if (u.pathname.includes("..") || /%2e|%2f|%5c/i.test(u.pathname)) return null;
    const host = u.hostname.toLowerCase();
    const segs = u.pathname.split("/").filter(Boolean).map((s) => s.toLowerCase());
    if (segs.length < 2) return null;
    // GitLab separates the project path (including subgroups) from release routes with "/-/".
    const dashIdx = host === "gitlab.com" ? segs.indexOf("-") : -1;
    const repoSegs = dashIdx >= 2 ? segs.slice(0, dashIdx) : segs.slice(0, 2);
    if (repoSegs.some((s) => !s || s === "." || s === "..")) return null;
    return `${host}/${repoSegs.join("/")}`;
  } catch {
    return null;
  }
}

function urlBelongsToRepoPrefix(rawUrl: unknown, repoPrefix: string): boolean {
  if (typeof rawUrl !== "string") return false;
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== "https:") return false;
    if (u.pathname.includes("..") || /%2e|%2f|%5c/i.test(u.pathname)) return false;
    const host = u.hostname.toLowerCase();
    const segs = u.pathname.split("/").filter(Boolean).map((s) => s.toLowerCase());
    if (segs.length < 2) return false;
    const full = `${host}/${segs.join("/")}`;
    return full.startsWith(`${repoPrefix}/`);
  } catch {
    return false;
  }
}

export interface PublishedModVersionDiff {
  errors: string[];
  addedClotLayers: any[];
  touchedClotOrSchema: boolean;
  touchedNotes: boolean;
  unyanked: boolean;
}

/**
 * Enforces immutability for an already-published mod version while permitting:
 *   - toggling `yanked`
 *   - editing `notes` (human-readable display text only; requires manual review)
 *   - setting version-level `sdk_schema_hash` if previously unset
 *   - strictly appending new `clot-*` layers after all existing layers
 */
export function diffPublishedModVersion(pv: any, cv: any, file: string, ver: string): PublishedModVersionDiff {
  const errors: string[] = [];
  const addedClotLayers: any[] = [];
  let touchedClotOrSchema = false;
  const touchedNotes = stableStringify(pv?.notes) !== stableStringify(cv?.notes);
  const unyanked = pv?.yanked === true && cv?.yanked !== true;

  if (stripModVersionMutable(pv) !== stripModVersionMutable(cv)) {
    errors.push(`${file}: published version ${ver} is immutable (only 'yanked', 'notes', unset 'sdk_schema_hash', and appended clot-* layers may change)`);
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

  return { errors, addedClotLayers, touchedClotOrSchema, touchedNotes, unyanked };
}

export interface ModDiffResult {
  autoMerge: boolean;
  reason: string;
  errors: string[];
  layersToFetch: Array<{ layer: any; version: any; ctx: string }>;
  videosToFetch: Array<{ url: string; ctx: string }>;
}

export function evaluateModDiff(prev: any, cur: any, file: string, prAuthor: string): ModDiffResult {
  let autoMerge = Boolean(prAuthor);
  let reason = "owner update with no widened permissions";
  const errors: string[] = [];
  const layersToFetch: Array<{ layer: any; version: any; ctx: string }> = [];

  const prevOwners = normalizeOwners(prev?.owners);
  const curOwners = normalizeOwners(cur?.owners);
  const authorLower = prAuthor.toLowerCase();
  if (authorLower && !prevOwners.includes(authorLower)) {
    autoMerge = false;
    reason = `author '${prAuthor}' is not a listed owner of ${file}`;
  }
  if (
    !Array.isArray(cur?.owners) ||
    cur.owners.length !== curOwners.length ||
    JSON.stringify(prevOwners) !== JSON.stringify(curOwners) ||
    prev.official !== cur.official
  ) {
    autoMerge = false;
    reason = `owners or official flag changed in ${file}`;
  }
  if (prev.id !== cur.id) {
    autoMerge = false;
    reason = `id changed in ${file} (manual review required)`;
  }
  if (prev.repo !== cur.repo) {
    autoMerge = false;
    reason = `repo changed in ${file} (manual review required)`;
  }
  if (prev.license !== cur.license) {
    autoMerge = false;
    reason = `license changed in ${file} (manual review required)`;
  }
  if (stableStringify(prev.upstream) !== stableStringify(cur.upstream)) {
    autoMerge = false;
    reason = `upstream attribution changed in ${file} (manual review required)`;
  }
  if (cur.needs_pc_access && !prev.needs_pc_access) {
    autoMerge = false;
    reason = `requests PC access in ${file}`;
  }
  if (prev.side !== cur.side) {
    autoMerge = false;
    reason = `side changed in ${file} (${String(prev.side)} -> ${String(cur.side)})`;
  }

  const prevVersList = Array.isArray(prev.versions) ? prev.versions : [];
  const curVersList = Array.isArray(cur.versions) ? cur.versions : [];
  if (prevVersList.length === 0) {
    autoMerge = false;
    reason = `${file} has no previously published versions (manual review required)`;
  }
  const prevVers = new Map<string, any>(prevVersList.map((v: any) => [v?.version, v]));
  const curVers = new Map<string, any>(curVersList.map((v: any) => [v?.version, v]));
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
    if (d.unyanked) {
      autoMerge = false;
      reason = `${file}@${ver} un-yanks a previously yanked version (manual review required)`;
    }
    if (d.touchedNotes) {
      autoMerge = false;
      reason = `${file}@${ver} edits published release notes (manual review required)`;
    }
    if (d.touchedClotOrSchema) {
      autoMerge = false;
      reason = `${file}@${ver} touches clot-* layers or sdk_schema_hash (manual review required)`;
    }
    for (const l of d.addedClotLayers) {
      layersToFetch.push({ layer: l, version: cv, ctx: `${file}@${ver}` });
    }
  }

  const prevCaps = new Set<string>();
  const prevExtDeps = new Set<string>();
  const allowedRepoPrefixes = new Set<string>();
  const prevRepoPrefix = normalizeRepoPrefix(prev.repo);
  if (prevRepoPrefix) allowedRepoPrefixes.add(prevRepoPrefix);
  for (const pv of prevVersList) {
    if (Array.isArray(pv?.caps)) {
      for (const c of pv.caps) {
        if (typeof c === "string") prevCaps.add(c);
      }
    }
    if (Array.isArray(pv?.deps)) {
      for (const d of pv.deps) {
        if (typeof d?.id === "string" && !isSdkDepId(d.id)) prevExtDeps.add(d.id);
      }
    }
    if (Array.isArray(pv?.layers)) {
      for (const l of pv.layers) {
        if (typeof l?.kind === "string" && CLOT_LAYER_KINDS.has(l.kind)) continue;
        if (!Array.isArray(l?.urls)) continue;
        for (const u of l.urls) {
          const p = extractLayerRepoPrefix(u);
          if (p) allowedRepoPrefixes.add(p);
        }
      }
    }
  }
  let addedNewVersion = false;
  for (const [ver, cv] of curVers) {
    if (prevVers.has(ver)) continue;
    addedNewVersion = true;
    if (cv?.needs_pc_access) {
      autoMerge = false;
      reason = `new version ${file}@${ver} requests PC access`;
    }
    const cvCaps = Array.isArray(cv?.caps) ? cv.caps.filter((c: unknown): c is string => typeof c === "string") : [];
    const addedCaps = [...new Set<string>(cvCaps.filter((c: string) => !prevCaps.has(c)))];
    if (addedCaps.length > 0) {
      autoMerge = false;
      reason = `new version ${file}@${ver} adds new capabilities (${addedCaps.join(", ")})`;
    }
    if (prevVersList.length > 0 && Array.isArray(cv?.deps)) {
      const addedDeps = [
        ...new Set<string>(
          cv.deps
            .map((d: any) => d?.id)
            .filter((id: unknown): id is string => typeof id === "string" && !isSdkDepId(id) && !prevExtDeps.has(id))
        ),
      ];
      if (addedDeps.length > 0) {
        autoMerge = false;
        reason = `new version ${file}@${ver} adds new external dependencies (${addedDeps.join(", ")})`;
      }
    }
    if (versionHasClotOrSchema(cv)) {
      autoMerge = false;
      reason = `new version ${file}@${ver} includes clot-* layers or sdk_schema_hash (manual review required)`;
    }
    const cvLayers = Array.isArray(cv?.layers) ? cv.layers : [];
    for (const l of cvLayers) {
      if (prevVersList.length > 0 && !(typeof l?.kind === "string" && CLOT_LAYER_KINDS.has(l.kind))) {
        const urls = Array.isArray(l?.urls) ? l.urls : [];
        for (const u of urls) {
          const matchesAllowed = [...allowedRepoPrefixes].some((prefix) => urlBelongsToRepoPrefix(u, prefix));
          if (!matchesAllowed) {
            autoMerge = false;
            reason = `new version ${file}@${ver} uses a download URL outside the listed repository (manual review required)`;
          }
        }
      }
      layersToFetch.push({ layer: l, version: cv, ctx: `${file}@${ver}` });
    }
  }

  const permissionsChanged = stableStringify(prev.permissions) !== stableStringify(cur.permissions);
  if (cur.permissions !== undefined && (permissionsChanged || addedNewVersion)) {
    validateEntryPermissions(cur, file, errors);
  }

  const prevVideos = new Set<string>(
    Array.isArray(prev?.shots)
      ? prev.shots.map((s: any) => s?.video).filter((v: unknown): v is string => typeof v === "string")
      : []
  );
  const videosToFetch = collectTrustedModVideos(cur, file, prevVideos);
  if (videosToFetch.length > 0) {
    autoMerge = false;
    reason = `${file} adds or changes showcase video URL(s) (manual review required)`;
  }

  if (errors.length > 0) {
    autoMerge = false;
  }
  return { autoMerge, reason, errors, layersToFetch, videosToFetch };
}

export interface EntryDiffResult {
  autoMerge: boolean;
  reason: string;
  errors: string[];
}

/**
 * Evaluates immutability and auto-merge eligibility for a modified pack or
 * shader registry entry (packs/*.json or shaders/*.json).
 */
export function evaluateEntryDiff(prev: any, cur: any, file: string, prAuthor: string): EntryDiffResult {
  let autoMerge = Boolean(prAuthor);
  let reason = "owner update with no widened permissions";
  const errors: string[] = [];

  const prevOwners = normalizeOwners(prev?.owners);
  const curOwners = normalizeOwners(cur?.owners);
  const authorLower = prAuthor.toLowerCase();
  if (authorLower && !prevOwners.includes(authorLower)) {
    autoMerge = false;
    reason = `author '${prAuthor}' is not a listed owner of ${file}`;
  }
  if (
    !Array.isArray(cur?.owners) ||
    cur.owners.length !== curOwners.length ||
    JSON.stringify(prevOwners) !== JSON.stringify(curOwners) ||
    prev.official !== cur.official
  ) {
    autoMerge = false;
    reason = `owners or official flag changed in ${file}`;
  }
  if (prev.id !== cur.id) {
    autoMerge = false;
    reason = `id changed in ${file} (manual review required)`;
  }
  if (prev.repo !== cur.repo) {
    autoMerge = false;
    reason = `repo changed in ${file} (manual review required)`;
  }
  if (prev.license !== cur.license) {
    autoMerge = false;
    reason = `license changed in ${file} (manual review required)`;
  }
  if (stableStringify(prev.upstream) !== stableStringify(cur.upstream)) {
    autoMerge = false;
    reason = `upstream attribution changed in ${file} (manual review required)`;
  }
  if (cur.needs_pc_access && !prev.needs_pc_access) {
    autoMerge = false;
    reason = `requests PC access in ${file}`;
  }

  const prevVersList = Array.isArray(prev?.versions) ? prev.versions : [];
  const curVersList = Array.isArray(cur?.versions) ? cur.versions : [];
  if (prevVersList.length === 0) {
    autoMerge = false;
    reason = `${file} has no previously published versions (manual review required)`;
  }
  if (file.startsWith("shaders/") && (prev.kind !== cur.kind || prev.kind !== "look" || cur.kind !== "look")) {
    autoMerge = false;
    reason = `signature shader or kind change requires manual review: ${file}`;
  }

  const prevVers = new Map<string, any>(prevVersList.map((v: any) => [v?.version, v]));
  const curVers = new Map<string, any>(curVersList.map((v: any) => [v?.version, v]));
  for (const [ver, pv] of prevVers) {
    const cv = curVers.get(ver);
    if (!cv) {
      errors.push(`${file}: cannot delete published version ${ver} (set yanked: true instead)`);
    } else if (stripPublishedVersionMutable(pv) !== stripPublishedVersionMutable(cv)) {
      errors.push(`${file}: published version ${ver} is immutable (only 'yanked' and 'notes' may change)`);
    } else {
      if (pv?.yanked === true && cv?.yanked !== true) {
        autoMerge = false;
        reason = `${file}@${ver} un-yanks a previously yanked version (manual review required)`;
      }
      if (stableStringify(pv?.notes) !== stableStringify(cv?.notes)) {
        autoMerge = false;
        reason = `${file}@${ver} edits published release notes (manual review required)`;
      }
    }
  }

  const prevPackMods = new Set<string>();
  if (file.startsWith("packs/")) {
    for (const pv of prevVersList) {
      if (!Array.isArray(pv?.mods)) continue;
      for (const m of pv.mods) {
        if (typeof m?.id === "string") prevPackMods.add(m.id);
      }
    }
  }

  for (const [ver, cv] of curVers) {
    if (prevVers.has(ver)) continue;
    if (cv?.needs_pc_access) {
      autoMerge = false;
      reason = `new version ${file}@${ver} requests PC access`;
    }
    if (cv?.layers !== undefined) {
      autoMerge = false;
      reason = `new version ${file}@${ver} includes external layers (manual review required)`;
    }
    if (cv?.allow_caps !== undefined && (!Array.isArray(cv.allow_caps) || cv.allow_caps.length > 0)) {
      autoMerge = false;
      reason = `new version ${file}@${ver} declares non-empty allow_caps (manual review required)`;
    }
    if (file.startsWith("packs/") && prevVersList.length > 0 && Array.isArray(cv?.mods)) {
      const addedMods = [
        ...new Set<string>(
          cv.mods
            .map((m: any) => m?.id)
            .filter((id: unknown): id is string => typeof id === "string" && !prevPackMods.has(id))
        ),
      ];
      if (addedMods.length > 0) {
        autoMerge = false;
        reason = `new version ${file}@${ver} adds new pack mods (${addedMods.join(", ")})`;
      }
    }
  }

  if (errors.length > 0) {
    autoMerge = false;
  }
  return { autoMerge, reason, errors };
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
  if (obj.blood !== undefined && (typeof obj.blood !== "string" || !SEMVER_RE.test(obj.blood) || obj.blood.includes("+"))) {
    errs.push(`${ctx}: blood must be a valid semver release tag version without a leading 'v' or build metadata`);
  }
  validateRuntimeCompat(obj, ctx, errs);
  if (Array.isArray(obj.releases)) {
    for (const r of obj.releases) {
      const label = `${ctx} (${r?.tag ?? "release"})`;
      if (r?.sdk_schema_hash !== undefined && (typeof r.sdk_schema_hash !== "string" || !SDK_SCHEMA_HASH_RE.test(r.sdk_schema_hash))) {
        errs.push(`${label}: sdk_schema_hash must match 0x followed by 16 hex digits`);
      }
      if (r?.blood !== undefined && (typeof r.blood !== "string" || !SEMVER_RE.test(r.blood) || r.blood.includes("+"))) {
        errs.push(`${label}: blood must be a valid semver release tag version without a leading 'v' or build metadata`);
      }
      if (r && typeof r === "object") {
        validateRuntimeCompat(r, label, errs);
      }
    }
  }
}

export interface FetchRetryOptions {
  fetchFn?: typeof fetch;
  sleepFn?: (ms: number) => Promise<void>;
  retryDelaysMs?: readonly number[];
  maxRetryAfterMs?: number;
}

export interface LayerVerifyOptions extends ClotScanOptions {
  expectedSide?: string;
  expectedMc?: string;
  expectedCaps?: readonly string[];
  expectedDeps?: readonly ModDepSpec[];
  expectedNeedsPcAccess?: boolean;
  onContentMcnt?: (summary: ContentMcntSummary) => void;
  fetchOptions?: FetchRetryOptions;
}

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function parseRetryAfterMs(
  header: string | null,
  fallbackMs: number,
  maxMs: number = MAX_RETRY_AFTER_MS
): number {
  if (!header) return fallbackMs;
  const trimmed = header.trim();
  if (!trimmed) return fallbackMs;
  if (/^\d+(?:\.\d+)?$/.test(trimmed)) {
    const secs = Number(trimmed);
    if (Number.isFinite(secs)) return Math.min(Math.max(0, Math.ceil(secs * 1000)), maxMs);
  }
  const dateMs = Date.parse(trimmed);
  if (Number.isFinite(dateMs)) {
    return Math.min(Math.max(0, dateMs - Date.now()), maxMs);
  }
  return fallbackMs;
}

async function fetchWithRetry(
  attemptFn: () => Promise<Response | null>,
  opts: FetchRetryOptions = {}
): Promise<Response | null> {
  const delays = opts.retryDelaysMs ?? DEFAULT_FETCH_RETRY_DELAYS_MS;
  const sleepFn = opts.sleepFn ?? defaultSleep;
  const maxRetryAfterMs = opts.maxRetryAfterMs ?? MAX_RETRY_AFTER_MS;
  for (let attempt = 0; attempt <= delays.length; attempt++) {
    const res = await attemptFn();
    if (!res) return null;
    if (!RETRYABLE_HTTP_STATUSES.has(res.status) || attempt === delays.length) {
      return res;
    }
    const waitMs = parseRetryAfterMs(res.headers.get("retry-after"), delays[attempt], maxRetryAfterMs);
    try {
      await res.body?.cancel();
    } catch {
      // Ignore stream cancellation failures on discarded retry responses.
    }
    await sleepFn(waitMs);
  }
  return null;
}

async function fetchTrustedClot(
  startUrl: string,
  ctx: string,
  errs: string[],
  fetchFn: typeof fetch = fetch
): Promise<Response | null> {
  if (!isTrustedClotUrl(startUrl)) {
    errs.push(`${ctx}: refusing untrusted clot URL ${startUrl}`);
    return null;
  }
  let current = startUrl;
  for (let hop = 0; hop <= 5; hop++) {
    const res = await fetchFn(current, {
      redirect: "manual",
      headers: NO_CACHE_HEADERS,
      signal: AbortSignal.timeout(60_000),
    });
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
      try {
        await res.body?.cancel();
      } catch {
        // Ignore cancellation failures on redirect responses.
      }
      current = next;
      continue;
    }
    return res;
  }
  errs.push(`${ctx}: too many redirects fetching ${startUrl}`);
  return null;
}

/**
 * Fetches a source/asset layer URL using manual redirects so every hop is
 * checked against the HTTPS host allowlist before any request is sent.
 */
export async function fetchAllowedSource(
  startUrl: string,
  ctx: string,
  errs: string[],
  fetchFn: typeof fetch = fetch,
  timeoutMs = 60_000
): Promise<Response | null> {
  if (!isAllowedDownloadUrl(startUrl)) {
    errs.push(`${ctx}: refusing disallowed download URL ${startUrl}`);
    return null;
  }
  let current = startUrl;
  for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop++) {
    const res = await fetchFn(current, {
      redirect: "manual",
      headers: NO_CACHE_HEADERS,
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get("location");
      try {
        await res.body?.cancel();
      } catch {
        // Ignore cancellation failures on redirect responses.
      }
      if (!loc) {
        errs.push(`${ctx}: redirect from ${current} missing Location header`);
        return null;
      }
      let next: string;
      try {
        next = new URL(loc, current).toString();
      } catch {
        errs.push(`${ctx}: invalid redirect Location from ${current}`);
        return null;
      }
      if (!isAllowedSourceRedirectUrl(next)) {
        errs.push(`${ctx}: refusing redirect to disallowed URL ${next}`);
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

/**
 * Streams a fetch Response body while strictly capping memory at maxBytes,
 * cancelling the stream immediately if a chunked or misreported body overflows.
 */
export async function readResponseBytesBounded(
  res: Response,
  maxBytes: number
): Promise<{ ok: true; bytes: Uint8Array } | { ok: false; observedBytes: number }> {
  if (!res.body) {
    const raw = new Uint8Array(await res.arrayBuffer());
    return raw.length > maxBytes ? { ok: false, observedBytes: raw.length } : { ok: true, bytes: raw };
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        try {
          await reader.cancel();
        } catch {
          // Ignore stream cancellation failures on oversized responses.
        }
        return { ok: false, observedBytes: total };
      }
      chunks.push(value);
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // Ignore release failures after cancel.
    }
  }
  if (chunks.length === 1) return { ok: true, bytes: chunks[0] };
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return { ok: true, bytes: out };
}

/**
 * Fetches a trusted `shots[].video` URL with manual redirect checks, a strict
 * streaming byte limit (`MAX_MOD_VIDEO_BYTES`), and container magic-byte
 * verification matching the URL extension. Never shells out to `ffmpeg`.
 */
export async function fetchAndVerifyModVideo(
  url: string,
  ctx: string,
  errs: string[],
  fetchOpts: FetchRetryOptions = {}
): Promise<void> {
  if (!isTrustedModVideoUrl(url)) {
    errs.push(`${ctx}: refusing disallowed video URL ${url}`);
    return;
  }
  const expected: ModVideoFormat = url.endsWith(".mp4") ? "mp4" : "webm";
  const fetchFn = fetchOpts.fetchFn ?? fetch;

  let res: Response | null;
  try {
    res = await fetchWithRetry(async () => {
      let current = url;
      for (let hop = 0; hop <= MAX_MOD_VIDEO_REDIRECTS; hop++) {
        if (!isTrustedModVideoUrl(current)) {
          errs.push(`${ctx}: refusing redirect to untrusted video URL ${current}`);
          return null;
        }
        const r = await fetchFn(current, {
          redirect: "manual",
          signal: AbortSignal.timeout(20_000),
          headers: { accept: "video/webm,video/mp4,application/octet-stream" },
        });
        if (r.status >= 300 && r.status < 400) {
          const loc = r.headers.get("location");
          await r.body?.cancel().catch(() => {});
          if (!loc) {
            errs.push(`${ctx}: redirect without Location header from ${current}`);
            return null;
          }
          let next: string;
          try {
            next = new URL(loc, current).href;
          } catch {
            errs.push(`${ctx}: malformed redirect Location from ${current}`);
            return null;
          }
          current = next;
          continue;
        }
        return r;
      }
      errs.push(`${ctx}: too many redirects while fetching ${url}`);
      return null;
    }, fetchOpts);
  } catch (e: any) {
    errs.push(`${ctx}: failed to fetch ${url} (${e?.message ?? String(e)})`);
    return;
  }
  if (!res) return;
  if (!res.ok) {
    await res.body?.cancel().catch(() => {});
    errs.push(`${ctx}: HTTP ${res.status} fetching ${url}`);
    return;
  }
  const cl = Number(res.headers.get("content-length") ?? "0");
  if (Number.isFinite(cl) && cl > MAX_MOD_VIDEO_BYTES) {
    await res.body?.cancel().catch(() => {});
    errs.push(`${ctx}: video exceeds ${MAX_MOD_VIDEO_BYTES} bytes (${cl})`);
    return;
  }
  const reader = res.body?.getReader();
  if (!reader) {
    errs.push(`${ctx}: empty response body for ${url}`);
    return;
  }
  const head = new Uint8Array(128);
  let headLen = 0;
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_MOD_VIDEO_BYTES) {
        await reader.cancel().catch(() => {});
        errs.push(`${ctx}: video exceeds ${MAX_MOD_VIDEO_BYTES} bytes`);
        return;
      }
      if (headLen < head.byteLength) {
        const take = Math.min(head.byteLength - headLen, value.byteLength);
        head.set(value.subarray(0, take), headLen);
        headLen += take;
      }
    }
  } catch (e: any) {
    errs.push(`${ctx}: failed while reading ${url} (${e?.message ?? String(e)})`);
    return;
  }
  if (total === 0) {
    errs.push(`${ctx}: video is empty (0 bytes)`);
    return;
  }
  const sniffed = sniffModVideo(head.subarray(0, headLen));
  if (sniffed !== expected) {
    errs.push(`${ctx}: expected ${expected} container header, got ${sniffed ?? "unknown"}`);
  }
}

export async function fetchAndVerifyLayer(
  layer: any,
  ctx: string,
  errs: string[],
  opts: LayerVerifyOptions = {}
): Promise<void> {
  if (!Array.isArray(layer?.urls) || layer.urls.length === 0 || typeof layer.urls[0] !== "string") {
    return;
  }
  const isClot = typeof layer?.kind === "string" && CLOT_LAYER_KINDS.has(layer.kind);
  const maxBytes = layer?.kind === "code" ? MAX_CODE_BYTES : isClot ? MAX_CLOT_BYTES : MAX_LAYER_BYTES;
  const url = layer.urls[0];
  const fetchOpts = opts.fetchOptions ?? {};
  const fetchFn = fetchOpts.fetchFn ?? fetch;

  if (isClot) {
    if (layer.size > MAX_CLOT_BYTES) {
      errs.push(`${ctx}: clot layer exceeds MAX_CLOT_BYTES (${layer.size} > ${MAX_CLOT_BYTES})`);
      return;
    }
    if (!Number.isSafeInteger(layer.size) || layer.size <= 0) {
      return;
    }
  } else {
    if (!isAllowedDownloadUrl(url)) {
      errs.push(`${ctx}: refusing disallowed download URL ${url}`);
      return;
    }
    if (!Number.isSafeInteger(layer.size) || layer.size <= 0 || layer.size > maxBytes) {
      return;
    }
  }

  let res: Response | null;
  try {
    res = await fetchWithRetry(
      () =>
        isClot
          ? fetchTrustedClot(url, ctx, errs, fetchFn)
          : fetchAllowedSource(url, ctx, errs, fetchFn),
      fetchOpts
    );
  } catch (e: any) {
    errs.push(`${ctx}: failed to fetch ${url} (${e?.message ?? String(e)})`);
    return;
  }
  if (!res) return;
  if (!res.ok) {
    try {
      await res.body?.cancel();
    } catch {
      // Ignore stream cancellation failures on error responses.
    }
    const hint = res.status === 404 ? ` ${FRESH_RELEASE_404_HINT}` : "";
    errs.push(`${ctx}: failed to fetch ${url} (HTTP ${res.status})${hint}`);
    return;
  }
  const finalUrl = new URL(res.url || url);
  if (finalUrl.protocol !== "https:") {
    try {
      await res.body?.cancel();
    } catch {
      // Ignore stream cancellation failures.
    }
    errs.push(`${ctx}: redirect downgraded from HTTPS to ${finalUrl.protocol}`);
    return;
  }
  const contentLen = Number(res.headers.get("content-length") ?? "");
  if (Number.isFinite(contentLen) && contentLen > maxBytes) {
    try {
      await res.body?.cancel();
    } catch {
      // Ignore stream cancellation failures.
    }
    errs.push(`${ctx}: downloaded layer exceeds size cap (${contentLen} > ${maxBytes})`);
    return;
  }
  let readRes: { ok: true; bytes: Uint8Array } | { ok: false; observedBytes: number };
  try {
    readRes = await readResponseBytesBounded(res, maxBytes);
  } catch (e: any) {
    errs.push(`${ctx}: failed to read ${url} (${e?.message ?? String(e)})`);
    return;
  }
  if (!readRes.ok) {
    errs.push(
      isClot
        ? `${ctx}: downloaded clot exceeds MAX_CLOT_BYTES (${readRes.observedBytes} > ${MAX_CLOT_BYTES})`
        : `${ctx}: downloaded layer exceeds size cap (${readRes.observedBytes} > ${maxBytes})`
    );
    return;
  }
  const bytes = readRes.bytes;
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
    const clotErrs = scanClotBinary(bytes, opts);
    for (const ce of clotErrs) errs.push(`${ctx}: ${ce}`);
    return;
  }
  if (layer.kind === "code") {
    const codeErrs = verifyCodeArchive(bytes, {
      id: opts.expectedModId,
      version: opts.expectedVersion,
      side: opts.expectedSide,
      mc: opts.expectedMc,
      caps: opts.expectedCaps,
      deps: opts.expectedDeps,
      needsPcAccess: opts.expectedNeedsPcAccess,
      onContentMcnt: opts.onContentMcnt,
    });
    for (const ce of codeErrs) errs.push(`${ctx}: ${ce}`);
    return;
  }
  const allowedPrefixes = allowedPrefixesForLayer(layer.kind);
  const zipErrs = scanZipSafety(bytes, false, maxZipEntriesForLayer(layer.kind), allowedPrefixes);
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
    throw new Error("expected boundary sdk_op_counts (64 entries, 0..65535) and bmod_abi (1024) to pass");
  }
  if (checkMod([mkVer({ layers: [codeLayer, { ...clotLayerNewSchema, sdk_op_counts: [0, 255, 256, 257, MAX_SDK_OP_COUNT], bmod_abi: 4 }] })]).length !== 0) {
    throw new Error("expected widened sdk_op_counts (256, 257, 65535) to pass");
  }
  for (const badCounts of [[], Array(MAX_SDK_SERVICES + 1).fill(1), [-1], [MAX_SDK_OP_COUNT + 1], [1.5], ["17"], "17", null]) {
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
  if (checkRt({ ...goodRt, blood: "0.0.23", releases: [{ ...goodRt.releases[0], blood: "0.0.22" }] }).length !== 0) {
    throw new Error("expected valid per-release blood semver (0.0.23 / 0.0.22) to pass");
  }
  const maxCompat = Array.from({ length: MAX_COMPAT_SCHEMA_HASHES }, (_, i) => "0x" + (i + 1).toString(16).padStart(16, "0"));
  if (checkRt({ ...goodRt, compatible_sdk_schema_hashes: maxCompat }).length !== 0) {
    throw new Error(`expected ${MAX_COMPAT_SCHEMA_HASHES} compatible_sdk_schema_hashes to pass`);
  }
  const tooManyCompat = [...maxCompat, "0x" + (MAX_COMPAT_SCHEMA_HASHES + 1).toString(16).padStart(16, "0")];
  for (const badRt of [
    { ...goodRt, sdk_op_counts: [] },
    { ...goodRt, sdk_op_counts: [MAX_SDK_OP_COUNT + 1] },
    { ...goodRt, bmod_abi: 0 },
    { ...goodRt, marrow_abi: 1025 },
    { ...goodRt, bmod_abi: 3 },
    { ...goodRt, compatible_sdk_schema_hashes: "0xADA51886094E9D5D" },
    { ...goodRt, compatible_sdk_schema_hashes: ["0xBAD"] },
    { ...goodRt, compatible_sdk_schema_hashes: ["0x0000000000000000"] },
    { ...goodRt, compatible_sdk_schema_hashes: ["0xADA51886094E9D5D", "0xada51886094e9d5d"] },
    { ...goodRt, compatible_sdk_schema_hashes: tooManyCompat },
    { ...goodRt, releases: [{ tag: "v0.3.4", marrow_abi: 4, bmod_abi: 3 }] },
    { ...goodRt, blood: "v0.0.23" },
    { ...goodRt, blood: "0.0.23+meta" },
    { ...goodRt, blood: "" },
    { ...goodRt, releases: [{ tag: "v0.3.4", blood: "not-semver" }] },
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
  const warnings: string[] = [];
  const modsDir = "mods";
  const packsDir = "packs";
  const shadersDir = "shaders";
  const modFiles = existsSync(modsDir) ? readdirSync(modsDir).filter((f) => f.endsWith(".json")).sort() : [];
  const packFiles = existsSync(packsDir) ? readdirSync(packsDir).filter((f) => f.endsWith(".json")).sort() : [];
  const shaderFiles = existsSync(shadersDir) ? readdirSync(shadersDir).filter((f) => f.endsWith(".json")).sort() : [];
  const modIds = new Set(modFiles.map((f) => basename(f, ".json")));
  const parsedMods: any[] = [];
  const communityOnlyModLicenses = new Map<string, string>();
  const bloodstreamVersions = new Set<string>();
  const lookShaderIds = new Set<string>();
  const seenSignaturePresets = new Map<number, string>();

  for (const f of modFiles) {
    const raw = readFileSync(join(modsDir, f), "utf8");
    if (raw.includes("\u2014")) errs.push(`mods/${f}: contains em dash (U+2014)`);
    try {
      const parsed = JSON.parse(raw);
      const id = basename(f, ".json");
      validateMod(parsed, id, errs, modIds, warnings);
      parsedMods.push(parsed);
      if (typeof parsed?.license === "string" && COMMUNITY_ONLY_LICENSES.has(parsed.license)) {
        communityOnlyModLicenses.set(id, parsed.license);
      }
      if (id === "bloodstream" && Array.isArray(parsed?.versions)) {
        for (const v of parsed.versions) {
          if (typeof v?.version === "string") bloodstreamVersions.add(v.version);
        }
      }
    } catch (e: any) {
      errs.push(`mods/${f}: invalid JSON (${e.message})`);
    }
  }
  validateModDepsGraph(parsedMods, errs);

  for (const f of shaderFiles) {
    const raw = readFileSync(join(shadersDir, f), "utf8");
    if (raw.includes("\u2014")) errs.push(`shaders/${f}: contains em dash (U+2014)`);
    try {
      const parsed = JSON.parse(raw);
      const id = basename(f, ".json");
      validateShader(parsed, id, errs, bloodstreamVersions, warnings);
      if (parsed?.kind === "look") {
        lookShaderIds.add(id);
      } else if (parsed?.kind === "signature" && Number.isSafeInteger(parsed?.preset)) {
        const prevId = seenSignaturePresets.get(parsed.preset);
        if (prevId) {
          errs.push(`shaders/${f}: duplicate signature preset ${parsed.preset} (already used by shaders/${prevId}.json)`);
        } else {
          seenSignaturePresets.set(parsed.preset, id);
        }
      }
    } catch (e: any) {
      errs.push(`shaders/${f}: invalid JSON (${e.message})`);
    }
  }

  for (const f of packFiles) {
    const raw = readFileSync(join(packsDir, f), "utf8");
    if (raw.includes("\u2014")) errs.push(`packs/${f}: contains em dash (U+2014)`);
    try {
      validatePack(JSON.parse(raw), basename(f, ".json"), modIds, lookShaderIds, errs, communityOnlyModLicenses, warnings);
    } catch (e: any) {
      errs.push(`packs/${f}: invalid JSON (${e.message})`);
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
    const diffOut = execFileSync("git", ["diff", "--no-renames", "--name-status", `${baseRef}...HEAD`], { encoding: "utf8" }).trim();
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
        if (status === "A" && file.startsWith("mods/")) {
          let cur: any;
          try {
            cur = JSON.parse(readFileSync(file, "utf8"));
          } catch {
            continue;
          }
          if (!cur || typeof cur !== "object" || Array.isArray(cur)) continue;
          validateEntryPermissions(cur, file, errs);
          if (!fetchNew) continue;
          for (const vid of collectTrustedModVideos(cur, file)) {
            await fetchAndVerifyModVideo(vid.url, vid.ctx, errs);
          }
          for (const v of cur.versions ?? []) {
            for (const l of v.layers ?? []) {
              await fetchAndVerifyLayer(l, `${file}@${v.version}`, errs, {
                expectedModId: cur.id,
                expectedVersion: v.version,
                expectedSide: typeof cur.side === "string" ? cur.side : undefined,
                expectedMc: typeof v?.mc === "string" ? v.mc : undefined,
                expectedCaps: Array.isArray(v?.caps) ? v.caps.filter((c: unknown): c is string => typeof c === "string") : undefined,
                expectedDeps: extractEntryDepsForVerify(v),
                expectedNeedsPcAccess: Boolean(v?.needs_pc_access && cur.needs_pc_access),
                expectedSdkSchemaHash: l?.sdk_schema_hash ?? v?.sdk_schema_hash,
                expectedBmodAbi: typeof l?.bmod_abi === "number" ? l.bmod_abi : undefined,
                onContentMcnt: (s) => warnings.push(formatContentMcntNotice(`${file}@${v.version}`, s)),
              });
            }
          }
        }
        continue;
      }

      let prev: any;
      let cur: any;
      try {
        prev = JSON.parse(execFileSync("git", ["show", `${baseRef}:${file}`], { encoding: "utf8" }));
        cur = JSON.parse(readFileSync(file, "utf8"));
      } catch (e: any) {
        autoMerge = false;
        reason = "validation failed";
        if (!errs.some((msg) => msg.startsWith(`${file}: invalid JSON`))) {
          errs.push(`${file}: failed to parse JSON for diff (${e?.message ?? String(e)})`);
        }
        continue;
      }
      if (!prev || typeof prev !== "object" || Array.isArray(prev) || !cur || typeof cur !== "object" || Array.isArray(cur)) {
        autoMerge = false;
        reason = "validation failed";
        continue;
      }

      if (file.startsWith("mods/")) {
        const md = evaluateModDiff(prev, cur, file, prAuthor);
        for (const e of md.errors) errs.push(e);
        if (!md.autoMerge) {
          autoMerge = false;
          reason = md.reason;
        }
        if (fetchNew) {
          for (const vid of md.videosToFetch) {
            await fetchAndVerifyModVideo(vid.url, vid.ctx, errs);
          }
          for (const item of md.layersToFetch) {
            await fetchAndVerifyLayer(item.layer, item.ctx, errs, {
              expectedModId: cur.id,
              expectedVersion: item.version.version,
              expectedSide: typeof cur.side === "string" ? cur.side : undefined,
              expectedMc: typeof item.version?.mc === "string" ? item.version.mc : undefined,
              expectedCaps: Array.isArray(item.version?.caps)
                ? item.version.caps.filter((c: unknown): c is string => typeof c === "string")
                : undefined,
              expectedDeps: extractEntryDepsForVerify(item.version),
              expectedNeedsPcAccess: Boolean(item.version?.needs_pc_access && cur.needs_pc_access),
              expectedSdkSchemaHash: item.layer?.sdk_schema_hash ?? item.version?.sdk_schema_hash,
              expectedBmodAbi: typeof item.layer?.bmod_abi === "number" ? item.layer.bmod_abi : undefined,
              onContentMcnt: (s) => {
                warnings.push(formatContentMcntNotice(item.ctx, s));
                if (shouldBlockAutoMergeForContentMcnt(prev.official === true && cur.official === true, 1)) {
                  autoMerge = false;
                  reason = `new version ${item.ctx} includes pre-exported ${s.entry} (manual review required; inspect with 'marrow inspect')`;
                }
              },
            });
          }
        }
        continue;
      }

      const ed = evaluateEntryDiff(prev, cur, file, prAuthor);
      for (const e of ed.errors) errs.push(e);
      if (!ed.autoMerge) {
        autoMerge = false;
        reason = ed.reason;
      }
    }
  }

  const ok = errs.length === 0;
  if (!ok) {
    autoMerge = false;
    reason = "validation failed";
  }

  if (jsonMode) {
    console.log(JSON.stringify({ ok, auto_merge_eligible: autoMerge, reason, checked: modFiles.length + packFiles.length + shaderFiles.length, errors: errs, warnings }));
  } else {
    for (const w of warnings) {
      if (process.env.GITHUB_ACTIONS === "true") {
        console.log(`::warning::${escapeWorkflowCommand(w)}`);
      } else {
        console.warn(`warning: ${w}`);
      }
    }
    if (ok) {
      const warnSuffix = warnings.length > 0 ? `, ${warnings.length} warning${warnings.length === 1 ? "" : "s"}` : "";
      console.log(`ok: validated ${modFiles.length} mods, ${packFiles.length} packs, and ${shaderFiles.length} shaders${warnSuffix} (auto_merge_eligible=${autoMerge}: ${reason})`);
    } else {
      for (const e of errs) console.error(`error: ${e}`);
    }
  }
  process.exit(ok ? 0 : 1);
}

if (import.meta.main) {
  main().catch((e) => {
    console.error(`fatal: ${e?.message ?? e}`);
    process.exit(1);
  });
}