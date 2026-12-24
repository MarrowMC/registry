#!/usr/bin/env bun
/**
 * Zero-dependency CI helper for building and publishing registry-owned .clot layers.
 *
 * Subcommands:
 *   plan             -> outputs JSON plan for missing clot-* layers (reads env: MOD_ID, MOD_VERSION, MARROW_VERSION, TARGET)
 *   fetch-extract    -> downloads, verifies (size + BLAKE3 + scanZipSafety), and safely extracts source layers
 *                       (args: <mod_id> <version> <out_dir>)
 *   record           -> verifies a built .clot with scanClotBinary and writes <meta.json>
 *                       (args: <clot_path> <meta_path> <mod_id> <version> <target> <marrow_version> <sdk_schema_hash>)
 *   prepare-publish  -> re-verifies downloaded .clot artifacts, writes release notes + manifest.json
 *                       (args: <artifacts_dir> <out_dir> <marrow_version> <sdk_schema_hash> [target])
 *   apply            -> additively appends verified clot-* layers from manifest.json to mods/<id>.json
 *                       (args: <manifest_json>)
 *   self-test        -> runs unit checks for plan, safe ZIP extraction, and additive apply
 */
import {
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
import { inflateRawSync } from "node:zlib";
import {
  blake3Hex,
  CLOT_LAYER_KINDS,
  isAllowedDownloadUrl,
  MAX_CLOT_BYTES,
  scanClotBinary,
  scanZipSafety,
  SDK_SCHEMA_HASH_RE,
  TRUSTED_CLOT_URL_PREFIX,
} from "./validate.ts";

const ID_RE = /^[a-z][a-z0-9-]{1,62}$/;
const SEMVER_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const SAFE_TAG_VER_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?$/;
const EXTRACT_LAYER_KINDS = new Set(["code", "assets", "lang", "audio"]);
const MAX_TOTAL_UNCOMP = 256 * 1024 * 1024;
const MAX_MATRIX_JOBS = 256;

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

export function resolveRuntimeTarget(runtime: any, requestedMarrowVer: string): {
  marrow_version: string;
  sdk_schema_hash: string;
  blood_version: string;
  mc: string;
} {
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
  const bloodVer = String(rel?.blood ?? runtime?.blood ?? "0.0.22").replace(/^v/, "");
  if (!SEMVER_RE.test(bloodVer)) {
    throw new Error(`invalid blood version '${bloodVer}' in runtime.json`);
  }
  const mc = String(rel?.mc ?? runtime?.mc ?? "26.4.1");
  return { marrow_version: wanted, sdk_schema_hash: sdkHash, blood_version: bloodVer, mc };
}

export function buildPlan(
  mods: any[],
  rt: { marrow_version: string; sdk_schema_hash: string; blood_version: string; mc: string },
  filterModId: string,
  filterVersion: string,
  filterTarget = ""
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
  const activeTargets = filterTarget ? TARGETS.filter((t) => t.target === filterTarget) : TARGETS;
  const wantHashLower = rt.sdk_schema_hash.toLowerCase();
  const include: any[] = [];
  for (const mod of mods) {
    if (!mod || typeof mod.id !== "string" || !ID_RE.test(mod.id)) continue;
    if (filterModId && mod.id !== filterModId) continue;
    for (const v of mod.versions ?? []) {
      if (v?.yanked) continue;
      if (typeof v?.version !== "string" || !SAFE_TAG_VER_RE.test(v.version)) continue;
      if (filterVersion && v.version !== filterVersion) continue;
      const layers: any[] = Array.isArray(v.layers) ? v.layers : [];
      if (!layers.some((l) => l?.kind === "code")) continue;
      const vHash = typeof v.sdk_schema_hash === "string" ? v.sdk_schema_hash.toLowerCase() : "";
      const present = new Set<string>();
      for (const l of layers) {
        if (!CLOT_LAYER_KINDS.has(l?.kind)) continue;
        const eff = typeof l.sdk_schema_hash === "string" ? l.sdk_schema_hash.toLowerCase() : vHash;
        if (eff === wantHashLower) present.add(l.kind);
      }
      for (const t of activeTargets) {
        if (present.has(t.kind)) continue;
        include.push({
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
        });
      }
    }
  }
  const linuxInclude = include.filter((x) => x.target === "linux-x86_64");
  const windowsInclude = include.filter((x) => x.target === "windows-x86_64");
  const macosInclude = include.filter((x) => x.target === "macos-arm64");
  for (const [targetName, list] of [
    ["linux-x86_64", linuxInclude],
    ["windows-x86_64", windowsInclude],
    ["macos-arm64", macosInclude],
  ] as const) {
    if (list.length > MAX_MATRIX_JOBS) {
      throw new Error(`plan produced ${list.length} jobs for ${targetName} (max ${MAX_MATRIX_JOBS}); pass mod_id to scope the run`);
    }
  }
  return {
    has_work: include.length > 0,
    has_work_linux: linuxInclude.length > 0,
    has_work_windows: windowsInclude.length > 0,
    has_work_macos: macosInclude.length > 0,
    marrow_version: rt.marrow_version,
    sdk_schema_hash: rt.sdk_schema_hash,
    blood_version: rt.blood_version,
    matrix: { include },
    matrix_linux: { include: linuxInclude },
    matrix_windows: { include: windowsInclude },
    matrix_macos: { include: macosInclude },
  };
}

export function extractZipSafe(buf: Uint8Array, outDir: string, requireManifest: boolean): number {
  const scanErrs = scanZipSafety(buf, requireManifest);
  if (scanErrs.length > 0) {
    throw new Error(`ZIP safety scan failed: ${scanErrs.join("; ")}`);
  }
  const root = resolve(outDir);
  mkdirSync(root, { recursive: true });
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let eocd = -1;
  const minOff = Math.max(0, buf.length - 65557);
  for (let i = buf.length - 22; i >= minOff; i--) {
    if (dv.getUint32(i, true) === 0x06054b50) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) throw new Error("missing ZIP EOCD");
  const count = dv.getUint16(eocd + 10, true);
  let pos = dv.getUint32(eocd + 16, true);
  const dec = new TextDecoder("utf-8", { fatal: true });
  let totalWritten = 0;
  let filesWritten = 0;

  for (let i = 0; i < count; i++) {
    if (pos + 46 > buf.length || dv.getUint32(pos, true) !== 0x02014b50) {
      throw new Error(`corrupt ZIP central directory entry ${i}`);
    }
    const method = dv.getUint16(pos + 10, true);
    const compSize = dv.getUint32(pos + 20, true);
    const uncompSize = dv.getUint32(pos + 24, true);
    const nameLen = dv.getUint16(pos + 28, true);
    const extraLen = dv.getUint16(pos + 30, true);
    const commentLen = dv.getUint16(pos + 32, true);
    const extAttrs = dv.getUint32(pos + 38, true);
    const lfhOff = dv.getUint32(pos + 42, true);
    const unixMode = (extAttrs >>> 16) & 0xf000;
    if (unixMode === 0xa000) throw new Error(`symlink ZIP entry ${i} refused`);
    const name = dec.decode(buf.subarray(pos + 46, pos + 46 + nameLen));
    pos += 46 + nameLen + extraLen + commentLen;

    if (
      !name ||
      name.startsWith("/") ||
      name.includes("\\") ||
      name.includes(":") ||
      name.includes("\0") ||
      name.split("/").some((s) => s === ".." || s === ".")
    ) {
      throw new Error(`unsafe ZIP entry path: ${name}`);
    }
    const isDir = name.endsWith("/");
    const cleanRel = isDir ? name.slice(0, -1) : name;
    if (!cleanRel) continue;
    const dest = resolve(root, cleanRel);
    if (!dest.startsWith(root + sep)) {
      throw new Error(`ZIP path escapes target directory: ${name}`);
    }
    if (isDir) {
      mkdirSync(dest, { recursive: true });
      continue;
    }
    if (lfhOff + 30 > buf.length || dv.getUint32(lfhOff, true) !== 0x04034b50) {
      throw new Error(`corrupt ZIP local file header for ${name}`);
    }
    const lfhNameLen = dv.getUint16(lfhOff + 26, true);
    const lfhExtraLen = dv.getUint16(lfhOff + 28, true);
    const dataStart = lfhOff + 30 + lfhNameLen + lfhExtraLen;
    if (dataStart + compSize > buf.length) {
      throw new Error(`truncated ZIP data for ${name}`);
    }
    totalWritten += uncompSize;
    if (totalWritten > MAX_TOTAL_UNCOMP) {
      throw new Error("ZIP total uncompressed bytes exceed cap");
    }
    const comp = buf.subarray(dataStart, dataStart + compSize);
    let data: Uint8Array;
    if (method === 0) {
      if (compSize !== uncompSize) throw new Error(`stored ZIP size mismatch for ${name}`);
      data = comp;
    } else if (method === 8) {
      data = inflateRawSync(comp, { maxOutputLength: uncompSize });
    } else {
      throw new Error(`unsupported ZIP compression method ${method} for ${name}`);
    }
    if (data.length !== uncompSize) {
      throw new Error(`ZIP uncompressed size mismatch for ${name} (expected ${uncompSize}, got ${data.length})`);
    }
    mkdirSync(dirname(dest), { recursive: true });
    writeFileSync(dest, data);
    filesWritten++;
  }
  return filesWritten;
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
    let bytes: Uint8Array | null = null;
    let lastErr = "no mirror URL";
    for (const url of layer.urls ?? []) {
      if (!isAllowedDownloadUrl(url)) {
        lastErr = `disallowed URL ${url}`;
        continue;
      }
      const res = await fetch(url, { redirect: "follow", signal: AbortSignal.timeout(120_000) });
      if (!res.ok) {
        lastErr = `HTTP ${res.status} from ${url}`;
        continue;
      }
      if (new URL(res.url || url).protocol !== "https:") {
        lastErr = `redirect downgraded from HTTPS for ${url}`;
        continue;
      }
      const buf = new Uint8Array(await res.arrayBuffer());
      if (buf.length !== layer.size) {
        lastErr = `size mismatch for ${url} (expected ${layer.size}, got ${buf.length})`;
        continue;
      }
      const got = blake3Hex(buf);
      if (got !== layer.blake3) {
        lastErr = `blake3 mismatch for ${url} (expected ${layer.blake3}, got ${got})`;
        continue;
      }
      bytes = buf;
      break;
    }
    if (!bytes) throw new Error(`failed to fetch ${layer.kind} layer: ${lastErr}`);
    const n = extractZipSafe(bytes, outDir, layer.kind === "code");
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
  sdkSchemaHash: string
): void {
  const kind = `clot-${target}`;
  if (!ID_RE.test(modId) || !SAFE_TAG_VER_RE.test(version) || !CLOT_LAYER_KINDS.has(kind)) {
    throw new Error("invalid mod_id, version, or target");
  }
  if (!SEMVER_RE.test(marrowVersion) || !SDK_SCHEMA_HASH_RE.test(sdkSchemaHash)) {
    throw new Error("invalid marrow_version or sdk_schema_hash");
  }
  const bytes = new Uint8Array(readFileSync(clotPath));
  if (bytes.length === 0 || bytes.length > MAX_CLOT_BYTES) {
    throw new Error(`.clot size ${bytes.length} out of range (1..${MAX_CLOT_BYTES})`);
  }
  const errs = scanClotBinary(bytes, {
    expectedModId: modId,
    expectedVersion: version,
    expectedSdkSchemaHash: sdkSchemaHash,
  });
  if (errs.length > 0) {
    throw new Error(`built .clot failed verification: ${errs.join("; ")}`);
  }
  const meta = {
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
  writeFileSync(metaPath, JSON.stringify(meta, null, 2) + "\n", "utf8");
  console.log(`recorded ${meta.file} (${meta.size} B, blake3=${meta.blake3})`);
}

function cmdPreparePublish(
  artifactsDir: string,
  outDir: string,
  marrowVersion: string,
  sdkSchemaHash: string,
  expectedTarget = ""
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

  const shortHash = shortSdkHash(sdkSchemaHash);
  const byRelease = new Map<string, {
    tag: string;
    mod_id: string;
    version: string;
    marrow_version: string;
    sdk_schema_hash: string;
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
        notes_file: resolve(outDir, `${tag}.md`),
        assets: [],
      };
      byRelease.set(tag, rel);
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
    layers.push({
      kind: a.kind,
      blake3: a.blake3,
      size: a.size,
      sdk_schema_hash: rel.sdk_schema_hash,
      marrow_version: rel.marrow_version,
      urls: [a.url],
    });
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

function makeStoredZip(entries: Array<{ name: string; data: Uint8Array; symlink?: boolean }>): Uint8Array {
  const enc = new TextEncoder();
  const lfhParts: Uint8Array[] = [];
  const cdParts: Uint8Array[] = [];
  let off = 0;
  for (const e of entries) {
    const nb = enc.encode(e.name);
    const lfh = new Uint8Array(30 + nb.length + e.data.length);
    const ldv = new DataView(lfh.buffer);
    ldv.setUint32(0, 0x04034b50, true);
    ldv.setUint16(4, 20, true);
    ldv.setUint16(8, 0, true);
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

function runSelfTest(): void {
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
  console.log("clot-ci self-test ok");
}

async function main(): Promise<void> {
  const [cmd, ...rest] = process.argv.slice(2);
  if (cmd === "self-test") {
    runSelfTest();
    return;
  }
  if (cmd === "plan") {
    const runtime = JSON.parse(readFileSync("runtime.json", "utf8"));
    const rt = resolveRuntimeTarget(runtime, process.env.MARROW_VERSION ?? "");
    const modFiles = existsSync("mods") ? readdirSync("mods").filter((f) => f.endsWith(".json")).sort() : [];
    const mods = modFiles.map((f) => JSON.parse(readFileSync(join("mods", f), "utf8")));
    const plan = buildPlan(
      mods,
      rt,
      (process.env.MOD_ID ?? "").trim(),
      (process.env.MOD_VERSION ?? "").trim(),
      (process.env.TARGET ?? "").trim()
    );
    console.log(JSON.stringify(plan));
    return;
  }
  if (cmd === "fetch-extract") {
    if (rest.length !== 3) throw new Error("usage: fetch-extract <mod_id> <version> <out_dir>");
    await cmdFetchExtract(rest[0], rest[1], rest[2]);
    return;
  }
  if (cmd === "record") {
    if (rest.length !== 7) throw new Error("usage: record <clot> <meta> <mod_id> <version> <target> <marrow_version> <sdk_schema_hash>");
    cmdRecord(rest[0], rest[1], rest[2], rest[3], rest[4], rest[5], rest[6]);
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
  throw new Error(`unknown subcommand '${cmd ?? ""}'`);
}

if (import.meta.main) {
  main().catch((e) => {
    console.error(`fatal: ${e?.message ?? e}`);
    process.exit(1);
  });
}
