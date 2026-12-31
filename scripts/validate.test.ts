import { describe, expect, test } from "bun:test";
import { deflateRawSync } from "node:zlib";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { MAX_FEED_FILE_BYTES, verifyFeedDir } from "./verify-feed";
import {
  ALLOWED_CATEGORIES,
  ALLOWED_LICENSES,
  allowedPrefixesForLayer,
  ASSET_LAYER_PREFIXES,
  blake3Hex,
  CAP_DISPLAY_ORDER,
  CAP_PERMISSIONS,
  checkPackageBloodPolicy,
  COMMUNITY_ONLY_LICENSES,
  type ContentMcntSummary,
  DEFAULT_FETCH_RETRY_DELAYS_MS,
  derivePermissions,
  diffPublishedModVersion,
  ENGINE_CAP_PERMISSIONS,
  ENGINE_CAPS,
  evaluateEntryDiff,
  evaluateModDiff,
  fetchAndVerifyLayer,
  fetchAndVerifyModVideo,
  isTrustedModVideoUrl,
  MAX_MOD_VIDEO_BYTES,
  MAX_MOD_VIDEO_SHOTS,
  sniffModVideo,
  findReleaseNotesBuildDetails,
  findZipEocd,
  formatContentMcntNotice,
  FRESH_RELEASE_404_HINT,
  HOST_CAP_PERMISSIONS,
  HOST_CAPS,
  isAllowedContentMcntPath,
  isAllowedDownloadUrl,
  isAllowedSourceRedirectUrl,
  isSdkDepId,
  isValidCompatSchemaHashes,
  isValidSdkOpCounts,
  MAX_SDK_OP_COUNT,
  MAX_COMPAT_SCHEMA_HASHES,
  isValidDepId,
  isValidDepReq,
  MAX_ASSETS_ZIP_ENTRIES,
  MAX_CATEGORIES,
  MAX_CODE_ZIP_ENTRIES,
  MAX_CONTENT_MCNT_BYTES,
  MAX_DEP_REQ_LEN,
  MAX_MANIFEST_BYTES,
  MAX_MOD_DEPS,
  MAX_ZIP_ENTRIES,
  MCNT_HEADER_AND_DIR_BYTES,
  maxZipEntriesForLayer,
  missingCanonicalPermissions,
  parseMarrowManifest,
  parseRetryAfterMs,
  readResponseBytesBounded,
  scanMcntBinary,
  scanZipSafety,
  shouldBlockAutoMergeForContentMcnt,
  validateEntryPermissions,
  validateMod,
  validateModDepsGraph,
  validatePack,
  validateReleaseNotes,
  validateShader,
  verifyCodeArchive,
} from "./validate.ts";

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    t[i] = c >>> 0;
  }
  return t;
})();

function crc32(buf: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

interface ZipSpec {
  name: string;
  data: string | Uint8Array;
  deflate?: boolean;
  unixMode?: number; // e.g. 0o120777 for symlink, 0o100644 for regular file
  overrideUncompSize?: number;
  overrideCrc?: number;
  lfhName?: string;
}

function makeZip(specs: ZipSpec[]): Uint8Array {
  const enc = new TextEncoder();
  const localParts: Uint8Array[] = [];
  const cdParts: Uint8Array[] = [];
  let offset = 0;

  for (const s of specs) {
    const raw = typeof s.data === "string" ? enc.encode(s.data) : s.data;
    const method = s.deflate ? 8 : 0;
    const payload = s.deflate ? new Uint8Array(deflateRawSync(raw)) : raw;
    const crc = s.overrideCrc ?? crc32(raw);
    const uncompSize = s.overrideUncompSize ?? raw.length;
    const compSize = payload.length;
    const cdName = enc.encode(s.name);
    const lfhName = enc.encode(s.lfhName ?? s.name);

    const lfh = new Uint8Array(30 + lfhName.length);
    const ldv = new DataView(lfh.buffer);
    ldv.setUint32(0, 0x04034b50, true);
    ldv.setUint16(4, 20, true);
    ldv.setUint16(6, 0, true);
    ldv.setUint16(8, method, true);
    ldv.setUint32(14, crc, true);
    ldv.setUint32(18, compSize, true);
    ldv.setUint32(22, uncompSize, true);
    ldv.setUint16(26, lfhName.length, true);
    ldv.setUint16(28, 0, true);
    lfh.set(lfhName, 30);

    const cd = new Uint8Array(46 + cdName.length);
    const cdv = new DataView(cd.buffer);
    cdv.setUint32(0, 0x02014b50, true);
    cdv.setUint16(4, (3 << 8) | 20, true);
    cdv.setUint16(6, 20, true);
    cdv.setUint16(8, 0, true);
    cdv.setUint16(10, method, true);
    cdv.setUint32(16, crc, true);
    cdv.setUint32(20, compSize, true);
    cdv.setUint32(24, uncompSize, true);
    cdv.setUint16(28, cdName.length, true);
    cdv.setUint16(30, 0, true);
    cdv.setUint16(32, 0, true);
    const mode = s.unixMode ?? (s.name.endsWith("/") ? 0o040755 : 0o100644);
    cdv.setUint32(38, (mode << 16) >>> 0, true);
    cdv.setUint32(42, offset, true);
    cd.set(cdName, 46);

    localParts.push(lfh, payload);
    cdParts.push(cd);
    offset += lfh.length + payload.length;
  }

  const cdSize = cdParts.reduce((sum, p) => sum + p.length, 0);
  const eocd = new Uint8Array(22);
  const edv = new DataView(eocd.buffer);
  edv.setUint32(0, 0x06054b50, true);
  edv.setUint16(8, specs.length, true);
  edv.setUint16(10, specs.length, true);
  edv.setUint32(12, cdSize, true);
  edv.setUint32(16, offset, true);

  const out = new Uint8Array(offset + cdSize + 22);
  let pos = 0;
  for (const p of [...localParts, ...cdParts, eocd]) {
    out.set(p, pos);
    pos += p.length;
  }
  return out;
}

const VALID_MANIFEST = `// Voice chat mod
Mod {
    id: "earshot"
    name: "Earshot \\"Voice\\""
    version: "0.0.1"
    side: .Both
    sdk: "^0.3.6"
    mc: ["26.4.1", "26.4.2",]
    caps: [.Hud, .Input, .Net, .WorldRead, .Save, .Audio, .Mic, .Render,] // trailing comma
    hooks: [.Init, .ClientTick, .ServerTick, .Hud2d]
    deps: ["echo", Dep { id: "helper", req: "^0.1.0" }]
    license: "MIT"
    authors: ["G9Pedro"]
    repo: "https://github.com/G9Pedro/earshot"
    keeps_state: false
    has_jobs: true
    terrain_preview: false
    parallel_terrain: false
    restart_after_trap: false
    has_services: true
    description: "Proximity voice chat"
    icon: "assets/earshot/icon.png"
    homepage: "https://github.com/G9Pedro/earshot"
    issues: "https://github.com/G9Pedro/earshot/issues"
    parent: Parent { id: "suite", name: "Suite", badges: ["library"] }
    badges: ["library"]
    links: [Link { key: "modmenu.discord", url: "https://discord.gg/example" }, ("wiki", "https://example.com")]
    contributors: ["Bob", Credit { name: "Carol", role: "Artist" }]
    update_checker: false
    has_config_screen: true
    include_c_tags: true
    provides_config_for: ["helper"]
    namespaces: ["earshot"]
    client_config: ["volume", "key.talk", "muted"]
    keybinds: [
        Keybind { id: "earshot:talk", category: "key.category.earshot.main", default_key: 86 }
    ]
    data_packs: ["hard", "alt_1.0-beta"]
    commands: [
        Command {
            name: "earshot"
            side: .Client
            perm_level: 0
            executable: true
            children: [
                "config",
                Literal { name: "volume", children: [Arg { name: "pct", kind: .Int, min: 0, max: 200, executable: true }] },
            ]
        }
    ]
}
`;

const VALID_PKG = `Package {
    name: "earshot"
    // allow_ffi: true and ffi: Ffi {} in comments are ignored
    caps: []
    test_caps: [.Fs, .Env]
    unloaded: ["marrow.blood"]
    deps: [
        Dep { name: "marrow", allow_ffi: false, caps: [] },
    ]
}
`;

const VALID_EXPECTED = {
  id: "earshot",
  version: "0.0.1",
  side: "both",
  mc: "26.4.1",
  caps: ["Hud", "Input", "Net", "WorldRead", "Save", "Audio", "Mic", "Render"],
  needsPcAccess: false,
};

function makeMod(versions: any[], overrides: Record<string, unknown> = {}) {
  return {
    schema: 1,
    id: "demo",
    name: "Demo",
    summary: "A small demo mod for validator tests.",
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
    ...overrides,
  };
}

function makeVer(overrides: Record<string, unknown> = {}) {
  return {
    version: "0.0.1",
    mc: "26.4.1",
    released: "2026-12-24",
    caps: [],
    needs_pc_access: false,
    layers: [
      {
        kind: "code",
        blake3: "a".repeat(64),
        size: 128,
        urls: ["https://github.com/alice/demo/releases/download/v0.0.1/demo-0.0.1.marrow"],
      },
    ],
    ...overrides,
  };
}

describe("parseMarrowManifest (#40)", () => {
  test("parses comments, escapes, trailing commas, BOM, CRLF, and deduped sorted caps", () => {
    const res = parseMarrowManifest("\uFEFF" + VALID_MANIFEST.replace(/\n/g, "\r\n"));
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.manifest).toEqual({
      kind: "Mod",
      id: "earshot",
      name: 'Earshot "Voice"',
      version: "0.0.1",
      side: "both",
      mc: ["26.4.1", "26.4.2"],
      caps: ["Audio", "Hud", "Input", "Mic", "Net", "Render", "Save", "WorldRead"],
      allowCaps: [],
      deps: [
        { id: "echo", req: "*" },
        { id: "helper", req: "^0.1.0" },
      ],
      namespaces: ["earshot"],
    });
  });

  test("parses Library and Kit headings and .Client/.Server sides", () => {
    const r1 = parseMarrowManifest('Library { id: "echo", version: "0.0.1", side: .Client, mc: ["26.4.1"], caps: [] }');
    expect(r1.ok).toBe(true);
    if (r1.ok) {
      expect(r1.manifest.kind).toBe("Library");
      expect(r1.manifest.side).toBe("client");
    }
    const r2 = parseMarrowManifest('Mod { id: "srv", version: "0.1.0", side: .Server, caps: [.Files, .Files], include_c_tags: false }');
    expect(r2.ok).toBe(true);
    if (r2.ok) {
      expect(r2.manifest.side).toBe("server");
      expect(r2.manifest.caps).toEqual(["Files"]);
    }
  });

  test("fails closed on malformed manifests, missing required fields, and unknown caps", () => {
    const bad = [
      "",
      "not a manifest",
      'Mod { version: "0.0.1" }', // missing id
      'Mod { id: "a" }', // missing version
      'Mod { id: "", version: "0.0.1" }',
      'Mod { id: "a", id: "b", version: "0.0.1" }', // duplicate field
      'Mod { id: "a", version: "0.0.1", side: .Weird }',
      'Mod { id: "a", version: "0.0.1", caps: [.NotACap] }',
      'Mod { id: "a", version: "0.0.1", caps: [Mic] }', // missing leading dot
      'Mod { id: "a", version: "0.0.1", extra: "nope" }', // unknown field
      'Mod { id: "a", version: "0.0.1" } trailing',
      'Mod { id: "a", version: "0.0.1"', // unterminated
      'Mod { id: "a\\q", version: "0.0.1" }', // bad escape
      'Mod { id: "a\nb", version: "0.0.1" }', // raw newline in string
      'Library { id: "a", version: "0.0.1", kind: .Mod }', // mismatched kind
      'Mod { id: "a", version: "0.0.1", include_c_tags: yes }', // non-bool include_c_tags
      'Mod { id: "a", version: "0.0.1", include_c_tags: "true" }', // string include_c_tags
      'Mod { id: "a", version: "0.0.1", include_c_tags: 1 }', // numeric include_c_tags
      'Mod { id: "a", version: "0.0.1", include_c_tags: true, include_c_tags: false }', // duplicate include_c_tags
    ];
    for (const src of bad) {
      expect(parseMarrowManifest(src).ok).toBe(false);
    }
  });

  test("validates client_config keys, bounds, side, and mod id matching parser.blood", () => {
    const maxKeys = Array.from({ length: 1024 }, (_, i) => `"k${i}"`).join(", ");
    const maxDepthKey = Array.from({ length: 64 }, () => "a").join(".");
    const maxLenKey = "k".repeat(1024);
    const maxUtf8Key = "\u00e9".repeat(512); // 1024 UTF-8 bytes
    const maxModId = "a".repeat(64);

    const good = [
      'Mod { id: "earshot-1_0", version: "0.1.0", side: .Client, client_config: ["volume", "key.talk", "_single", "a/b"] }',
      'Mod { id: "earshot", version: "0.1.0", side: .Both, client_config: ["search", "open_category"] }',
      'Mod { id: "jei", version: "0.1.0", side: .Client, client_config: ["theme", "overlay.enabled"] }',
      'Mod { id: "srv", version: "0.1.0", side: .Server, client_config: [] }',
      'Mod { id: "BadId", version: "0.1.0", side: .Both, client_config: [] }',
      `Mod { id: "${maxModId}", version: "0.1.0", client_config: [${maxKeys}] }`,
      `Mod { id: "ok", version: "0.1.0", client_config: ["${maxDepthKey}", "${maxLenKey}", "${maxUtf8Key}"] }`,
    ];
    for (const src of good) {
      const res = parseMarrowManifest(src);
      expect(res.ok, res.ok ? "" : `${res.error} for ${src.slice(0, 80)}`).toBe(true);
    }

    const tooManyKeys = Array.from({ length: 1025 }, (_, i) => `"k${i}"`).join(", ");
    const tooDeepKey = Array.from({ length: 65 }, () => "a").join(".");
    const tooLongKey = "k".repeat(1025);
    const tooLongUtf8Key = "\u00e9".repeat(513); // 1026 UTF-8 bytes

    const bad = [
      // Non-string-list shapes and duplicate field
      'Mod { id: "a", version: "1.0.0", client_config: "vol" }',
      'Mod { id: "a", version: "1.0.0", client_config: true }',
      'Mod { id: "a", version: "1.0.0", client_config: 1 }',
      'Mod { id: "a", version: "1.0.0", client_config: {} }',
      'Mod { id: "a", version: "1.0.0", client_config: [1] }',
      'Mod { id: "a", version: "1.0.0", client_config: [true] }',
      'Mod { id: "a", version: "1.0.0", client_config: [.Vol] }',
      'Mod { id: "a", version: "1.0.0", client_config: ["ok", 2] }',
      'Mod { id: "a", version: "1.0.0", client_config: [], client_config: [] }',
      // Duplicates and bounds
      'Mod { id: "a", version: "1.0.0", client_config: ["vol", "vol"] }',
      `Mod { id: "a", version: "1.0.0", client_config: [${tooManyKeys}] }`,
      `Mod { id: "a", version: "1.0.0", client_config: ["${tooDeepKey}"] }`,
      `Mod { id: "a", version: "1.0.0", client_config: ["${tooLongKey}"] }`,
      `Mod { id: "a", version: "1.0.0", client_config: ["${tooLongUtf8Key}"] }`,
      // Invalid .bcfg keys
      'Mod { id: "a", version: "1.0.0", client_config: [""] }',
      'Mod { id: "a", version: "1.0.0", client_config: ["__tmp"] }',
      'Mod { id: "a", version: "1.0.0", client_config: [".lead"] }',
      'Mod { id: "a", version: "1.0.0", client_config: ["trail."] }',
      'Mod { id: "a", version: "1.0.0", client_config: ["a..b"] }',
      'Mod { id: "a", version: "1.0.0", client_config: ["a b"] }',
      'Mod { id: "a", version: "1.0.0", client_config: ["a\\tb"] }',
      'Mod { id: "a", version: "1.0.0", client_config: ["a\\0b"] }',
      'Mod { id: "a", version: "1.0.0", client_config: ["a\x7fb"] }',
      'Mod { id: "a", version: "1.0.0", client_config: ["a\uFEFFb"] }',
      'Mod { id: "a", version: "1.0.0", client_config: ["a=b"] }',
      'Mod { id: "a", version: "1.0.0", client_config: ["a:b"] }',
      'Mod { id: "a", version: "1.0.0", client_config: ["a\\"b"] }',
      'Mod { id: "a", version: "1.0.0", client_config: ["a[b"] }',
      'Mod { id: "a", version: "1.0.0", client_config: ["a]b"] }',
      'Mod { id: "a", version: "1.0.0", client_config: ["a\\\\b"] }',
      'Mod { id: "a", version: "1.0.0", client_config: ["a#b"] }',
      'Mod { id: "a", version: "1.0.0", client_config: ["a;b"] }',
      'Mod { id: "a", version: "1.0.0", client_config: ["a//b"] }',
      // Shared ephemeral UI keys (and unprefixed on jei)
      'Mod { id: "a", version: "1.0.0", client_config: ["jei.open_category"] }',
      'Mod { id: "a", version: "1.0.0", client_config: ["jei.show_recipes"] }',
      'Mod { id: "a", version: "1.0.0", client_config: ["jei.show_uses"] }',
      'Mod { id: "a", version: "1.0.0", client_config: ["jei.search"] }',
      'Mod { id: "jei", version: "1.0.0", client_config: ["open_category"] }',
      'Mod { id: "jei", version: "1.0.0", client_config: ["show_recipes"] }',
      'Mod { id: "jei", version: "1.0.0", client_config: ["show_uses"] }',
      'Mod { id: "jei", version: "1.0.0", client_config: ["search"] }',
      // Side and mod id restrictions (both field orders)
      'Mod { id: "s", version: "1.0.0", side: .Server, client_config: ["vol"] }',
      'Mod { client_config: ["vol"], id: "s", version: "1.0.0", side: .Server }',
      'Mod { id: "BadId", version: "1.0.0", client_config: ["vol"] }',
      'Mod { id: "marrow", version: "1.0.0", client_config: ["vol"] }',
      'Mod { id: "con", version: "1.0.0", client_config: ["vol"] }',
      'Mod { id: "prn", version: "1.0.0", client_config: ["vol"] }',
      'Mod { id: "aux", version: "1.0.0", client_config: ["vol"] }',
      'Mod { id: "nul", version: "1.0.0", client_config: ["vol"] }',
      'Mod { id: "com1", version: "1.0.0", client_config: ["vol"] }',
      'Mod { id: "lpt9", version: "1.0.0", client_config: ["vol"] }',
      'Mod { id: "a/b", version: "1.0.0", client_config: ["vol"] }',
      'Mod { id: "a.b", version: "1.0.0", client_config: ["vol"] }',
      `Mod { id: "${"a".repeat(65)}", version: "1.0.0", client_config: ["vol"] }`,
    ];
    for (const src of bad) {
      expect(parseMarrowManifest(src).ok, `expected failure for: ${src.slice(0, 80)}`).toBe(false);
    }
  });

  test("validates declarative keybinds matching parser.blood and keybinds.blood", () => {
    const maxKbs = Array.from({ length: 256 }, (_, i) => `Keybind { id: "ok:k${i}", category: "misc" }`).join(", ");
    const tooManyKbs = `${maxKbs}, Keybind { id: "ok:k256", category: "misc" }`;
    const ns64 = "a".repeat(64);
    const p128 = "b".repeat(128);

    const good = [
      'Mod { id: "srv", version: "0.1.0", side: .Server, keybinds: [] }',
      'Mod { id: "jade", version: "0.1.0", side: .Client, keybinds: [Keybind { id: "jade:config", category: "key.category.jade.jade", default_key: 320 }, Keybind { id: "jade:overlay", category: "key.categories.jade", default_key: 321, context: .InGame }, Keybind { id: "jade:details", category: "jade:jade", default_key: 340, context: .Universal }, Keybind { id: "jade:profile_1", category: "minecraft:misc" }, Keybind { id: "jade:hud/pin", category: "key.category.jade", default_key: 0x47, mods: [.Shift, .Ctrl, .Alt, .Super], context: .Gui }, Keybind { id: "jade:ping", category: "pingwheel.name", default_key: 5, key_type: .Mouse, mods: [.Alt], context: .Any }] }',
      `Mod { id: "ok", version: "0.1.0", keybinds: [${maxKbs}] }`,
      `Mod { id: "ok", version: "0.1.0", keybinds: [Keybind { id: "${ns64}:${p128}", category: "${p128}" }] }`,
      'Library { id: "lib", version: "0.1.0", keybinds: [Keybind { id: "lib:k", category: "misc", default_key: 0u32 }] }',
      'Mod { id: "jei", version: "0.1.0", side: .Client, keybinds: [Keybind { id: "jei:maxTransferRecipeGui", category: "key.category.jei.overlays" }, Keybind { id: "jei:showRecipe2", category: "key.category.jei.overlays" }] }',
    ];
    for (const src of good) {
      const res = parseMarrowManifest(src);
      expect(res.ok, res.ok ? "" : `${res.error} for ${src.slice(0, 80)}`).toBe(true);
    }

    const bad = [
      'Mod { id: "x", version: "1.0.0", keybinds: "x:a" }',
      'Mod { id: "x", version: "1.0.0", keybinds: ["x:a"] }',
      'Mod { id: "x", version: "1.0.0", keybinds: [], keybinds: [] }',
      'Mod { id: "x", version: "1.0.0", keybinds: [Command { id: "x:a", category: "misc" }] }',
      'Mod { id: "x", version: "1.0.0", keybinds: [Keybind { category: "misc" }] }',
      'Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "x:a" }] }',
      'Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "x:a", id: "x:b", category: "misc" }] }',
      'Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "x:a", category: "misc", extra: 1 }] }',
      'Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "x:a", category: "misc" }, Keybind { id: "x:a", category: "misc" }] }',
      'Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "x:a/b", category: "misc" }, Keybind { id: "x:a.b", category: "misc" }] }',
      `Mod { id: "x", version: "1.0.0", keybinds: [${tooManyKbs}] }`,
      `Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "${ns64}a:b", category: "misc" }] }`,
      `Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "a:${p128}b", category: "misc" }] }`,
      `Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "a:b", category: "${p128}b" }] }`,
      'Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "bare", category: "misc" }] }',
      'Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "X:a", category: "misc" }] }',
      'Mod { id: "jei", version: "1.0.0", keybinds: [Keybind { id: "Jei:show", category: "misc" }] }',
      'Mod { id: "jei", version: "1.0.0", keybinds: [Keybind { id: "jei:a..b", category: "misc" }] }',
      'Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "x:../a", category: "misc" }] }',
      'Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "x:a=b", category: "misc" }] }',
      'Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "minecraft:jump", category: "misc" }] }',
      'Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "marrow:toggle", category: "misc" }] }',
      'Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "x:a", category: "key.category." }] }',
      'Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "x:a", category: "key.category.a/b.c" }] }',
      'Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "x:a", category: "key.categories." }] }',
      'Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "x:a", category: "x:a:b" }] }',
      'Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "x:a", category: "Jade" }] }',
      'Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "x:a", category: "misc", default_key: -1 }] }',
      'Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "x:a", category: "misc", default_key: 4 }] }',
      'Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "x:a", category: "misc", default_key: 161 }] }',
      'Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "x:a", category: "misc", default_key: 314 }] }',
      'Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "x:a", category: "misc", default_key: 999 }] }',
      'Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "x:a", category: "misc", default_key: 65u16 }] }',
      'Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "x:a", category: "misc", key_type: .Mouse }] }',
      'Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "x:a", category: "misc", key_type: .Mouse, default_key: 0 }] }',
      'Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "x:a", category: "misc", key_type: .Mouse, default_key: 33 }] }',
      'Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "x:a", category: "misc", key_type: .Gamepad, default_key: 1 }] }',
      'Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "x:a", category: "misc", default_key: 65, mods: [.Meta] }] }',
      'Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "x:a", category: "misc", default_key: 65, mods: [.Shift, .Shift] }] }',
      'Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "x:a", category: "misc", default_key: 0, mods: [.Shift] }] }',
      'Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "x:a", category: "misc", context: .TextInput }] }',
      'Mod { id: "s", version: "1.0.0", side: .Server, keybinds: [Keybind { id: "s:a", category: "misc" }] }',
      'Mod { keybinds: [Keybind { id: "s:a", category: "misc" }], id: "s", version: "1.0.0", side: .Server }',
    ];
    for (const src of bad) {
      expect(parseMarrowManifest(src).ok, `expected failure for: ${src.slice(0, 80)}`).toBe(false);
    }

    let accepted = 0;
    for (let k = 0; k <= 400; k++) {
      if (parseMarrowManifest(`Mod { id: "x", version: "1.0.0", keybinds: [Keybind { id: "x:a", category: "misc", default_key: ${k} }] }`).ok) {
        accepted++;
      }
    }
    expect(accepted).toBe(118);
  });

  test("validates optional fuzz_sinks matching parser.blood", () => {
    const max256 = Array.from({ length: 256 }, (_, i) => `"minecraft:i${i}"`).join(", ");
    const over257 = `${max256}, "minecraft:i256"`;
    for (const src of [
      'Mod { id: "cli", version: "0.1.0", side: .Client, fuzz_sinks: [] }',
      'Mod { id: "coins", version: "0.1.0", side: .Both, fuzz_sinks: ["numismatic-overhaul:gold_coin", "minecraft:gold_ingot"] }',
      `Mod { id: "ok", version: "0.1.0", fuzz_sinks: [${max256}] }`,
    ]) {
      const res = parseMarrowManifest(src);
      expect(res.ok, res.ok ? "" : res.error).toBe(true);
    }
    for (const src of [
      'Mod { id: "x", version: "1.0.0", fuzz_sinks: "minecraft:gold_ingot" }',
      'Mod { id: "x", version: "1.0.0", fuzz_sinks: [], fuzz_sinks: [] }',
      'Mod { id: "x", version: "1.0.0", fuzz_sinks: [""] }',
      'Mod { id: "x", version: "1.0.0", fuzz_sinks: ["gold_coin"] }',
      'Mod { id: "x", version: "1.0.0", fuzz_sinks: ["#minecraft:coals"] }',
      'Mod { id: "x", version: "1.0.0", fuzz_sinks: ["minecraft:air"] }',
      'Mod { id: "x", version: "1.0.0", fuzz_sinks: ["minecraft:Bad"] }',
      'Mod { id: "x", version: "1.0.0", fuzz_sinks: ["minecraft:a b"] }',
      'Mod { id: "x", version: "1.0.0", fuzz_sinks: ["minecraft:../x"] }',
      'Mod { id: "x", version: "1.0.0", fuzz_sinks: ["minecraft:a//b"] }',
      'Mod { id: "x", version: "1.0.0", fuzz_sinks: ["a:b", "a:b"] }',
      `Mod { id: "x", version: "1.0.0", fuzz_sinks: [${over257}] }`,
    ]) {
      expect(parseMarrowManifest(src).ok, `expected failure for: ${src.slice(0, 80)}`).toBe(false);
    }
  });

  test("validates optional entity_adds matching parser.blood", () => {
    const max32 = Array.from({ length: 32 }, (_, i) => `"minecraft:e${i}"`).join(", ");
    const over33 = `${max32}, "minecraft:e32"`;
    for (const src of [
      'Mod { id: "cli", version: "0.1.0", side: .Client, entity_adds: [] }',
      'Mod { id: "srv", version: "0.1.0", side: .Server, entity_adds: ["minecraft:tnt"] }',
      'Mod { id: "both", version: "0.1.0", side: .Both, entity_adds: ["minecraft:tnt", "#minecraft:boat"] }',
      `Mod { id: "ok", version: "0.1.0", entity_adds: [${max32}] }`,
    ]) {
      const res = parseMarrowManifest(src);
      expect(res.ok, res.ok ? "" : res.error).toBe(true);
    }
    for (const src of [
      'Mod { id: "x", version: "1.0.0", entity_adds: "minecraft:tnt" }',
      'Mod { id: "x", version: "1.0.0", entity_adds: [], entity_adds: [] }',
      'Mod { id: "x", version: "1.0.0", entity_adds: ["minecraft:player"] }',
      'Mod { id: "x", version: "1.0.0", entity_adds: ["minecraft:air"] }',
      'Mod { id: "x", version: "1.0.0", entity_adds: ["minecraft:../x"] }',
      'Mod { id: "x", version: "1.0.0", entity_adds: ["minecraft:a//b"] }',
      'Mod { id: "x", version: "1.0.0", entity_adds: ["minecraft:tnt", "minecraft:tnt"] }',
      'Mod { id: "x", version: "1.0.0", side: .Client, entity_adds: ["minecraft:tnt"] }',
      `Mod { id: "x", version: "1.0.0", entity_adds: [${over33}] }`,
    ]) {
      expect(parseMarrowManifest(src).ok, `expected failure for: ${src.slice(0, 80)}`).toBe(false);
    }
  });

  test("validates optional item_breaks matching parser.blood", () => {
    const max256 = Array.from({ length: 256 }, (_, i) => `"minecraft:i${i}"`).join(", ");
    const over257 = `${max256}, "minecraft:i256"`;
    for (const src of [
      'Mod { id: "cli", version: "0.1.0", side: .Client, item_breaks: [] }',
      'Mod { id: "srv", version: "0.1.0", side: .Server, item_breaks: ["minecraft:elytra"] }',
      'Mod { id: "both", version: "0.1.0", side: .Both, item_breaks: ["#pockets:has_pockets", "minecraft:golden_sword"] }',
      `Mod { id: "ok", version: "0.1.0", item_breaks: [${max256}] }`,
    ]) {
      const res = parseMarrowManifest(src);
      expect(res.ok, res.ok ? "" : res.error).toBe(true);
    }
    for (const src of [
      'Mod { id: "x", version: "1.0.0", item_breaks: "minecraft:elytra" }',
      'Mod { id: "x", version: "1.0.0", item_breaks: [], item_breaks: [] }',
      'Mod { id: "x", version: "1.0.0", item_breaks: ["minecraft:air"] }',
      'Mod { id: "x", version: "1.0.0", item_breaks: ["minecraft:../x"] }',
      'Mod { id: "x", version: "1.0.0", item_breaks: ["minecraft:a//b"] }',
      'Mod { id: "x", version: "1.0.0", item_breaks: ["minecraft:elytra", "minecraft:elytra"] }',
      'Mod { id: "x", version: "1.0.0", side: .Client, item_breaks: ["minecraft:elytra"] }',
      `Mod { id: "x", version: "1.0.0", item_breaks: [${over257}] }`,
    ]) {
      expect(parseMarrowManifest(src).ok, `expected failure for: ${src.slice(0, 80)}`).toBe(false);
    }
  });

  test("validates optional item_uses matching parser.blood", () => {
    const max256 = Array.from({ length: 256 }, (_, i) => `"minecraft:i${i}"`).join(", ");
    const over257 = `${max256}, "minecraft:i256"`;
    for (const src of [
      'Mod { id: "cli", version: "0.1.0", side: .Client, item_uses: [] }',
      'Mod { id: "srv", version: "0.1.0", side: .Server, item_uses: ["minecraft:bowl"] }',
      'Mod { id: "both", version: "0.1.0", side: .Both, item_uses: ["minecraft:bowl", "#c:tools/igniter"] }',
      `Mod { id: "ok", version: "0.1.0", item_uses: [${max256}] }`,
    ]) {
      const res = parseMarrowManifest(src);
      expect(res.ok, res.ok ? "" : res.error).toBe(true);
    }
    for (const src of [
      'Mod { id: "x", version: "1.0.0", item_uses: "minecraft:bowl" }',
      'Mod { id: "x", version: "1.0.0", item_uses: [], item_uses: [] }',
      'Mod { id: "x", version: "1.0.0", item_uses: ["minecraft:air"] }',
      'Mod { id: "x", version: "1.0.0", item_uses: ["minecraft:../x"] }',
      'Mod { id: "x", version: "1.0.0", item_uses: ["minecraft:a//b"] }',
      'Mod { id: "x", version: "1.0.0", item_uses: ["minecraft:bowl", "minecraft:bowl"] }',
      'Mod { id: "x", version: "1.0.0", side: .Client, item_uses: ["minecraft:bowl"] }',
      `Mod { id: "x", version: "1.0.0", item_uses: [${over257}] }`,
    ]) {
      expect(parseMarrowManifest(src).ok, `expected failure for: ${src.slice(0, 80)}`).toBe(false);
    }
  });

  test("validates optional stack_clicks matching parser.blood", () => {
    const max256 = Array.from({ length: 256 }, (_, i) => `"minecraft:i${i}"`).join(", ");
    const over257 = `${max256}, "minecraft:i256"`;
    for (const src of [
      'Mod { id: "cli", version: "0.1.0", side: .Client, stack_clicks: [] }',
      'Mod { id: "srv", version: "0.1.0", side: .Server, stack_clicks: ["minecraft:shulker_box"] }',
      'Mod { id: "pockets", version: "0.1.0", side: .Both, stack_clicks: ["#minecraft:foot_armor", "minecraft:shulker_box", "#c:tools/melee_weapon"] }',
      `Mod { id: "ok", version: "0.1.0", stack_clicks: [${max256}] }`,
    ]) {
      const res = parseMarrowManifest(src);
      expect(res.ok, res.ok ? "" : res.error).toBe(true);
    }
    for (const src of [
      'Mod { id: "x", version: "1.0.0", stack_clicks: "minecraft:bucket" }',
      'Mod { id: "x", version: "1.0.0", stack_clicks: [], stack_clicks: [] }',
      'Mod { id: "x", version: "1.0.0", stack_clicks: [""] }',
      'Mod { id: "x", version: "1.0.0", stack_clicks: ["bucket"] }',
      'Mod { id: "x", version: "1.0.0", stack_clicks: ["minecraft:air"] }',
      'Mod { id: "x", version: "1.0.0", stack_clicks: ["##minecraft:logs"] }',
      'Mod { id: "x", version: "1.0.0", stack_clicks: ["minecraft:Bad"] }',
      'Mod { id: "x", version: "1.0.0", stack_clicks: ["minecraft:a b"] }',
      'Mod { id: "x", version: "1.0.0", stack_clicks: ["minecraft:../x"] }',
      'Mod { id: "x", version: "1.0.0", stack_clicks: ["minecraft:a//b"] }',
      'Mod { id: "x", version: "1.0.0", stack_clicks: ["minecraft:bucket", "minecraft:bucket"] }',
      'Mod { id: "x", version: "1.0.0", side: .Client, stack_clicks: ["minecraft:bucket"] }',
      `Mod { id: "x", version: "1.0.0", stack_clicks: [${over257}] }`,
    ]) {
      expect(parseMarrowManifest(src).ok, `expected failure for: ${src.slice(0, 80)}`).toBe(false);
    }
  });

  test("validates optional data_packs matching parser.blood and archive.blood", () => {
    const n64 = "a".repeat(64);
    const n65 = "a".repeat(65);
    const max32 = Array.from({ length: 32 }, (_, i) => `"p${i}"`).join(", ");
    const over33 = `${max32}, "p32"`;

    const good = [
      'Mod { id: "cli", version: "0.1.0", side: .Client, data_packs: [] }',
      'Mod { id: "srv", version: "0.1.0", side: .Server, data_packs: ["hard"] }',
      'Mod { id: "xpstorage", version: "0.1.0", side: .Both, data_packs: ["hard", "alt_recipes-2.0", "console", "com0", "lpt10"] }',
      `Mod { id: "ok", version: "0.1.0", data_packs: ["${n64}"] }`,
      `Mod { id: "ok", version: "0.1.0", data_packs: [${max32}] }`,
    ];
    for (const src of good) {
      const res = parseMarrowManifest(src);
      expect(res.ok, res.ok ? "" : `${res.error} for ${src.slice(0, 80)}`).toBe(true);
    }

    const bad = [
      'Mod { id: "x", version: "1.0.0", data_packs: "hard" }',
      'Mod { id: "x", version: "1.0.0", data_packs: [1] }',
      'Mod { id: "x", version: "1.0.0", data_packs: [], data_packs: [] }',
      'Mod { id: "x", version: "1.0.0", data_packs: [""] }',
      'Mod { id: "x", version: "1.0.0", data_packs: ["."] }',
      'Mod { id: "x", version: "1.0.0", data_packs: [".."] }',
      'Mod { id: "x", version: "1.0.0", data_packs: [".hidden"] }',
      'Mod { id: "x", version: "1.0.0", data_packs: ["trail."] }',
      'Mod { id: "x", version: "1.0.0", data_packs: ["a..b"] }',
      'Mod { id: "x", version: "1.0.0", data_packs: ["a/b"] }',
      'Mod { id: "x", version: "1.0.0", data_packs: ["../hard"] }',
      'Mod { id: "x", version: "1.0.0", data_packs: ["a\\\\b"] }',
      'Mod { id: "x", version: "1.0.0", data_packs: ["Hard"] }',
      'Mod { id: "x", version: "1.0.0", data_packs: ["hard mode"] }',
      'Mod { id: "x", version: "1.0.0", data_packs: ["a:b"] }',
      'Mod { id: "x", version: "1.0.0", data_packs: ["con"] }',
      'Mod { id: "x", version: "1.0.0", data_packs: ["nul.pack"] }',
      'Mod { id: "x", version: "1.0.0", data_packs: ["com9"] }',
      'Mod { id: "x", version: "1.0.0", data_packs: ["lpt1"] }',
      'Mod { id: "x", version: "1.0.0", data_packs: ["hard", "hard"] }',
      `Mod { id: "x", version: "1.0.0", data_packs: ["${n65}"] }`,
      `Mod { id: "x", version: "1.0.0", data_packs: [${over33}] }`,
      'Mod { id: "c", version: "1.0.0", side: .Client, data_packs: ["hard"] }',
      'Mod { data_packs: ["hard"], id: "c", version: "1.0.0", side: .Client }',
      'Mod { id: "BadId", version: "1.0.0", data_packs: ["hard"] }',
      'Mod { id: "ns/mod", version: "1.0.0", data_packs: ["hard"] }',
      'Mod { id: "file", version: "1.0.0", data_packs: ["hard"] }',
      'Mod { id: "marrow", version: "1.0.0", data_packs: ["hard"] }',
      'Mod { id: "minecraft", version: "1.0.0", data_packs: ["hard"] }',
    ];
    for (const src of bad) {
      expect(parseMarrowManifest(src).ok, `expected failure for: ${src.slice(0, 80)}`).toBe(false);
    }
  });
});

describe("checkPackageBloodPolicy (#40)", () => {
  test("accepts caps: [], test_caps, allow_ffi: false, and comments/strings mentioning ffi", () => {
    expect(checkPackageBloodPolicy(VALID_PKG)).toBeNull();
    expect(
      checkPackageBloodPolicy('Package { name: "allow_ffi: true ffi: Ffi {}" caps: [] }')
    ).toBeNull();
    // Blood 0.0.23 scoped dot-calls allow listing sibling packages in test_deps.
    expect(
      checkPackageBloodPolicy(
        'Package { name: "a" caps: [] test_deps: [Dep { name: "helper", caps: [] }, Dep { name: "util" }] }'
      )
    ).toBeNull();
  });

  test("rejects allow_ffi: true, ffi:, non-empty caps, dep caps, missing root caps, and malformed files", () => {
    const cases: Array<[string, string]> = [
      ['Package { name: "a" caps: [] deps: [Dep { name: "sys", allow_ffi: true, caps: [] }] }', "allow_ffi"],
      ['Package { name: "a" caps: [] deps: [Dep { name: "sys", allow_ffi: // c\n true, caps: [] }] }', "allow_ffi"],
      ['Package { name: "a" caps: [] test_deps: [Dep { name: "sys", allow_ffi: true, caps: [] }] }', "allow_ffi"],
      ['Package { name: "a" caps: [] ffi: Ffi { symbols: [] } }', "ffi"],
      ['Package { name: "a" caps: [.Fs] }', "caps: []"],
      ['Package { name: "a" caps: [] deps: [Dep { name: "b", caps: [.Net] }] }', "caps: []"],
      ['Package { name: "a" caps: [] test_deps: [Dep { name: "b", caps: [.Fs] }] }', "caps: []"],
      ['Package { name: "a" }', "caps: []"],
      ['Package { name: "a" deps: [Dep { name: "b", caps: [] }] }', "caps: []"],
      ['Package { name: "unterminated\n caps: [] }', "unterminated"],
      ['Package { name: "a" caps: []', "unbalanced"],
    ];
    for (const [src, needle] of cases) {
      const err = checkPackageBloodPolicy(src);
      expect(err).not.toBeNull();
      expect(err!).toContain(needle);
    }
  });
});

describe("verifyCodeArchive (#40)", () => {
  test("accepts matching stored and deflated .marrow archives including nested package.blood", () => {
    for (const deflate of [false, true]) {
      const zip = makeZip([
        { name: "marrow.blood", data: VALID_MANIFEST, deflate },
        { name: "package.blood", data: VALID_PKG, deflate },
        { name: "murmur/package.blood", data: 'Package { name: "murmur" caps: [] }\n', deflate },
        { name: "lib.blood", data: "namespace earshot\n", deflate },
      ]);
      expect(verifyCodeArchive(zip, VALID_EXPECTED)).toEqual([]);
    }
  });

  test("reports mismatched id, version, side, mc, and caps (missing and extra)", () => {
    const zip = makeZip([{ name: "marrow.blood", data: VALID_MANIFEST, deflate: true }]);

    expect(verifyCodeArchive(zip, { ...VALID_EXPECTED, id: "other" }).join("\n")).toContain("id mismatch");
    expect(verifyCodeArchive(zip, { ...VALID_EXPECTED, version: "0.0.9" }).join("\n")).toContain("version mismatch");
    expect(verifyCodeArchive(zip, { ...VALID_EXPECTED, side: "client" }).join("\n")).toContain("side mismatch");
    expect(verifyCodeArchive(zip, { ...VALID_EXPECTED, mc: "26.1.2" }).join("\n")).toContain("mc mismatch");

    const missingMic = verifyCodeArchive(zip, {
      ...VALID_EXPECTED,
      caps: VALID_EXPECTED.caps.filter((c) => c !== "Mic"),
    }).join("\n");
    expect(missingMic).toContain("caps mismatch");
    expect(missingMic).toContain("missing from entry: [Mic]");

    const extraCap = verifyCodeArchive(zip, {
      ...VALID_EXPECTED,
      caps: [...VALID_EXPECTED.caps, "WorldWrite"],
    }).join("\n");
    expect(extraCap).toContain("caps mismatch");
    expect(extraCap).toContain("extra in entry: [WorldWrite]");

    // Empty entry caps when archive requests Mic and more
    const emptyCaps = verifyCodeArchive(zip, { ...VALID_EXPECTED, caps: [] }).join("\n");
    expect(emptyCaps).toContain("missing from entry:");
    expect(emptyCaps).toContain("Mic");
  });

  test("rejects missing mc list, Pack manifests, non-empty allow_caps, and unflagged host caps", () => {
    const noMc = makeZip([{ name: "marrow.blood", data: 'Mod { id: "a", version: "0.0.1", caps: [] }' }]);
    expect(verifyCodeArchive(noMc, { id: "a", version: "0.0.1", side: "both", mc: "26.4.1", caps: [] }).join("\n")).toContain("mc");

    const packZip = makeZip([{ name: "marrow.blood", data: 'Pack { id: "a", version: "0.0.1", mc: ["26.4.1"] }' }]);
    expect(verifyCodeArchive(packZip, { id: "a", version: "0.0.1", mc: "26.4.1" }).join("\n")).toContain("Pack");

    const allowCapsZip = makeZip([
      { name: "marrow.blood", data: 'Mod { id: "a", version: "0.0.1", mc: ["26.4.1"], allow_caps: [.Fs] }' },
    ]);
    expect(verifyCodeArchive(allowCapsZip, { id: "a", version: "0.0.1", mc: "26.4.1", caps: [] }).join("\n")).toContain("allow_caps");

    const hostZip = makeZip([
      { name: "marrow.blood", data: 'Mod { id: "a", version: "0.0.1", mc: ["26.4.1"], caps: [.Fs] }' },
    ]);
    expect(
      verifyCodeArchive(hostZip, { id: "a", version: "0.0.1", mc: "26.4.1", caps: ["Fs"], needsPcAccess: false }).join("\n")
    ).toContain("needs_pc_access");
    expect(
      verifyCodeArchive(hostZip, { id: "a", version: "0.0.1", mc: "26.4.1", caps: ["Fs"], needsPcAccess: true })
    ).toEqual([]);
  });

  test("verifies multi-mod Pack archives by unioning bundled mods/*/marrow.blood caps", () => {
    const rootPack = 'Pack { id: "suite", version: "0.0.2", side: .Both, mc: ["26.4.1"], caps: [], deps: ["alpha", "beta"] }';
    const validEntries = [
      { name: "marrow.blood", data: rootPack },
      { name: "mods/suite/marrow.blood", data: rootPack },
      { name: "mods/suite/package.blood", data: 'Package { name: "suite" caps: [] test_caps: [.Fs] }' },
      { name: "mods/alpha/marrow.blood", data: 'Mod { id: "alpha", version: "0.0.2", side: .Client, mc: ["26.4.1"], caps: [.Render, .Hud] }' },
      { name: "mods/alpha/package.blood", data: 'Package { name: "alpha" caps: [] }' },
      { name: "mods/beta/marrow.blood", data: 'Mod { id: "beta", version: "0.0.2", side: .Both, mc: ["26.4.1"], caps: [.Gen] }' },
      { name: "mods/beta/package.blood", data: 'Package { name: "beta" caps: [] }' },
    ];
    const expected = {
      id: "suite",
      version: "0.0.2",
      side: "both",
      mc: "26.4.1",
      caps: ["Render", "Hud", "Gen"],
      needsPcAccess: false,
    };
    expect(verifyCodeArchive(makeZip(validEntries), expected)).toEqual([]);

    // Missing or extra caps against the union of bundled sub-mods
    const missingCap = verifyCodeArchive(makeZip(validEntries), { ...expected, caps: ["Render"] }).join("\n");
    expect(missingCap).toContain("missing from entry: [Gen, Hud]");
    const extraCap = verifyCodeArchive(makeZip(validEntries), { ...expected, caps: ["Render", "Hud", "Gen", "WorldRead"] }).join("\n");
    expect(extraCap).toContain("extra in entry: [WorldRead]");

    // Host cap inside a bundled sub-mod requires needs_pc_access
    const hostEntries = [
      ...validEntries.slice(0, 5),
      { name: "mods/beta/marrow.blood", data: 'Mod { id: "beta", version: "0.0.2", side: .Both, mc: ["26.4.1"], caps: [.Fs] }' },
      { name: "mods/beta/package.blood", data: 'Package { name: "beta" caps: [] }' },
    ];
    expect(
      verifyCodeArchive(makeZip(hostEntries), { ...expected, caps: ["Render", "Hud", "Fs"], needsPcAccess: false }).join("\n")
    ).toContain("needs_pc_access");
    expect(
      verifyCodeArchive(makeZip(hostEntries), { ...expected, caps: ["Render", "Hud", "Fs"], needsPcAccess: true })
    ).toEqual([]);

    // Rejects sub-mod allow_caps, root package.blood, mods/marrow.blood, deep/uppercase manifests, and missing package.blood
    const allowCapsSub = makeZip([
      ...validEntries.slice(0, 3),
      { name: "mods/alpha/marrow.blood", data: 'Mod { id: "alpha", version: "0.0.2", mc: ["26.4.1"], allow_caps: [.Fs] }' },
      { name: "mods/alpha/package.blood", data: 'Package { name: "alpha" caps: [] }' },
    ]);
    expect(verifyCodeArchive(allowCapsSub, { ...expected, caps: [] }).join("\n")).toContain("allow_caps");

    const withRootPkg = makeZip([...validEntries, { name: "package.blood", data: 'Package { name: "suite" caps: [] }' }]);
    expect(verifyCodeArchive(withRootPkg, expected).join("\n")).toContain("root package.blood");

    const directModsManifest = makeZip([...validEntries, { name: "mods/marrow.blood", data: rootPack }]);
    expect(verifyCodeArchive(directModsManifest, expected).join("\n")).toContain("unexpected nested manifest");

    const deepManifest = makeZip([
      ...validEntries,
      { name: "mods/alpha/sub/marrow.blood", data: 'Mod { id: "sub", version: "0.0.2", mc: ["26.4.1"] }' },
    ]);
    expect(verifyCodeArchive(deepManifest, expected).join("\n")).toContain("unexpected nested manifest");

    const upperManifest = makeZip([
      ...validEntries.slice(0, 3),
      { name: "mods/alpha/MARROW.BLOOD", data: 'Mod { id: "alpha", version: "0.0.2", mc: ["26.4.1"] }' },
      { name: "mods/alpha/package.blood", data: 'Package { name: "alpha" caps: [] }' },
    ]);
    expect(verifyCodeArchive(upperManifest, { ...expected, caps: [] }).join("\n")).toContain("unexpected nested manifest");

    const missingSubPkg = makeZip(validEntries.filter((e) => e.name !== "mods/beta/package.blood"));
    expect(verifyCodeArchive(missingSubPkg, expected).join("\n")).toContain("missing package.blood");

    // Rejects umbrella-only Pack, mismatched nested Pack, duplicate sub-mod id, incompatible side, and mc mismatch
    const umbrellaOnly = makeZip(validEntries.slice(0, 3));
    expect(verifyCodeArchive(umbrellaOnly, { ...expected, caps: [] }).join("\n")).toContain("at least one non-Pack sub-mod");

    const mismatchedNestedPack = makeZip([
      { name: "marrow.blood", data: rootPack },
      { name: "mods/other/marrow.blood", data: 'Pack { id: "other", version: "0.0.2", side: .Both, mc: ["26.4.1"] }' },
      { name: "mods/other/package.blood", data: 'Package { name: "other" caps: [] }' },
      ...validEntries.slice(3, 5),
    ]);
    expect(verifyCodeArchive(mismatchedNestedPack, { ...expected, caps: ["Render", "Hud"] }).join("\n")).toContain("does not match root Pack");

    const dupId = makeZip([
      ...validEntries.slice(0, 5),
      { name: "mods/beta/marrow.blood", data: 'Mod { id: "alpha", version: "0.0.2", side: .Client, mc: ["26.4.1"], caps: [] }' },
      { name: "mods/beta/package.blood", data: 'Package { name: "beta" caps: [] }' },
    ]);
    expect(verifyCodeArchive(dupId, { ...expected, caps: ["Render", "Hud"] }).join("\n")).toContain("duplicate bundled sub-mod id");

    const clientPack = makeZip([
      { name: "marrow.blood", data: 'Pack { id: "suite", version: "0.0.2", side: .Client, mc: ["26.4.1"] }' },
      { name: "mods/beta/marrow.blood", data: 'Mod { id: "beta", version: "0.0.2", side: .Both, mc: ["26.4.1"], caps: [] }' },
      { name: "mods/beta/package.blood", data: 'Package { name: "beta" caps: [] }' },
    ]);
    expect(verifyCodeArchive(clientPack, { ...expected, side: "client", caps: [] }).join("\n")).toContain("incompatible with root Pack side");

    const badSubMc = makeZip([
      ...validEntries.slice(0, 5),
      { name: "mods/beta/marrow.blood", data: 'Mod { id: "beta", version: "0.0.2", side: .Both, mc: ["26.1.2"], caps: [.Gen] }' },
      { name: "mods/beta/package.blood", data: 'Package { name: "beta" caps: [] }' },
    ]);
    expect(verifyCodeArchive(badSubMc, expected).join("\n")).toContain("mods/beta/marrow.blood mc mismatch");

    // Rejects non-Pack archive smuggling mods/ without a root package.blood (build-clot-target.yml fuseDir switch)
    const smuggled = makeZip([
      { name: "marrow.blood", data: 'Mod { id: "a", version: "0.0.1", side: .Both, mc: ["26.4.1"], caps: [] }' },
      { name: "mods/evil/marrow.blood", data: 'Mod { id: "evil", version: "0.0.1", side: .Both, mc: ["26.4.1"], caps: [.Mic] }' },
      { name: "mods/evil/package.blood", data: 'Package { name: "evil" caps: [] }' },
    ]);
    expect(verifyCodeArchive(smuggled, { id: "a", version: "0.0.1", side: "both", mc: "26.4.1", caps: [] }).join("\n")).toContain(
      "non-Pack code archive cannot contain mods/ without a root package.blood"
    );

    // Allows non-Pack archive with a root package.blood and nested example manifests
    const withExample = makeZip([
      { name: "marrow.blood", data: 'Mod { id: "a", version: "0.0.1", side: .Both, mc: ["26.4.1"], caps: [] }' },
      { name: "package.blood", data: 'Package { name: "a" caps: [] }' },
      { name: "examples/demo/marrow.blood", data: 'Mod { id: "demo", version: "0.0.1", mc: ["26.4.1"], caps: [] }' },
    ]);
    expect(verifyCodeArchive(withExample, { id: "a", version: "0.0.1", side: "both", mc: "26.4.1", caps: [] })).toEqual([]);
  });
  test("rejects root and nested package.blood with allow_ffi, ffi, or non-empty caps", () => {
    const nestedFfi = makeZip([
      { name: "marrow.blood", data: VALID_MANIFEST },
      { name: "package.blood", data: VALID_PKG },
      { name: "codec/package.blood", data: 'Package { name: "codec" caps: [] deps: [Dep { name: "sys", allow_ffi: true, caps: [] }] }' },
    ]);
    const e1 = verifyCodeArchive(nestedFfi, VALID_EXPECTED).join("\n");
    expect(e1).toContain("codec/package.blood");
    expect(e1).toContain("allow_ffi");

    const nestedCaps = makeZip([
      { name: "marrow.blood", data: VALID_MANIFEST },
      { name: "sub/PACKAGE.BLOOD", data: 'Package { name: "sub" caps: [.Process] }' },
    ]);
    const e2 = verifyCodeArchive(nestedCaps, VALID_EXPECTED).join("\n");
    expect(e2).toContain("sub/PACKAGE.BLOOD");
    expect(e2).toContain("caps: []");
  });

  test("rejects malformed, oversized, zip-bomb, duplicate, symlink, traversal, CRC-bad, and shadowed marrow.blood", () => {
    const malformed = makeZip([{ name: "marrow.blood", data: "Mod { id: " }]);
    expect(verifyCodeArchive(malformed, VALID_EXPECTED).join("\n")).toContain("invalid marrow.blood");

    const oversized = makeZip([
      { name: "marrow.blood", data: VALID_MANIFEST + "// " + "x".repeat(MAX_MANIFEST_BYTES) },
    ]);
    expect(verifyCodeArchive(oversized, VALID_EXPECTED).join("\n")).toContain("exceeds maximum size");

    // High-ratio deflate bomb (100 KiB of 'a' compresses to ~100 bytes, > 100x)
    const ratioBomb = makeZip([{ name: "marrow.blood", data: "a".repeat(100 * 1024), deflate: true }]);
    expect(verifyCodeArchive(ratioBomb, VALID_EXPECTED).join("\n")).toContain("expansion ratio");

    // Lying-header deflate bomb: declares uncompSize = 10 while actual inflated payload is 64 KiB
    const lyingBomb = makeZip([
      { name: "marrow.blood", data: "a".repeat(64 * 1024), deflate: true, overrideUncompSize: 10 },
    ]);
    expect(verifyCodeArchive(lyingBomb, VALID_EXPECTED).length).toBeGreaterThan(0);

    // Duplicate marrow.blood (exact and case-variant)
    const dupExact = makeZip([
      { name: "marrow.blood", data: VALID_MANIFEST },
      { name: "marrow.blood", data: VALID_MANIFEST },
    ]);
    expect(verifyCodeArchive(dupExact, VALID_EXPECTED).join("\n")).toContain("duplicate marrow.blood");

    const dupCase = makeZip([
      { name: "marrow.blood", data: VALID_MANIFEST },
      { name: "MARROW.BLOOD", data: VALID_MANIFEST },
    ]);
    expect(verifyCodeArchive(dupCase, VALID_EXPECTED).join("\n")).toContain("duplicate marrow.blood");

    // Symlink
    const symlink = makeZip([{ name: "marrow.blood", data: "/etc/passwd", unixMode: 0o120777 }]);
    expect(verifyCodeArchive(symlink, VALID_EXPECTED).join("\n")).toContain("symlink");

    // Path traversal
    const traversal = makeZip([
      { name: "marrow.blood", data: VALID_MANIFEST },
      { name: "../evil.blood", data: "x" },
    ]);
    expect(scanZipSafety(traversal, true).join("\n")).toContain("unsafe ZIP path");

    // CRC mismatch
    const badCrc = makeZip([{ name: "marrow.blood", data: VALID_MANIFEST, overrideCrc: 0xdeadbeef }]);
    expect(verifyCodeArchive(badCrc, VALID_EXPECTED).join("\n")).toContain("CRC-32 mismatch");

    // LFH filename mismatch (CD/LFH shadowing)
    const shadowed = makeZip([{ name: "marrow.blood", lfhName: "other0.blood", data: VALID_MANIFEST }]);
    expect(verifyCodeArchive(shadowed, VALID_EXPECTED).join("\n")).toContain("filename mismatch");
  });
  test("validates data-only content.mcnt in code archives and blocks .mcnt in non-code layers", () => {
    const strides = [48, 88, 56, 48, 56, 40, 32, 32, 40, 40, 64, 48, 32, 32, 56, 32];
    const signMcnt = (buf: Uint8Array): Uint8Array => {
      const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
      dv.setBigUint64(16, BigInt(buf.length), true);
      const inp = new Uint8Array(buf.length - 32);
      inp.set(buf.subarray(0, 32), 0);
      inp.set(buf.subarray(64), 32);
      const hex = blake3Hex(inp);
      for (let i = 0; i < 32; i++) buf[32 + i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
      return buf;
    };
    const makeMcnt = (extra = 0): Uint8Array => {
      const buf = new Uint8Array(MCNT_HEADER_AND_DIR_BYTES + extra);
      const dv = new DataView(buf.buffer);
      dv.setUint32(0, 0x4d434e54, true);
      dv.setUint32(4, 1, true);
      dv.setUint32(8, 1, true);
      dv.setUint32(12, 16, true);
      for (let t = 0; t < 16; t++) dv.setUint32(64 + t * 16 + 8, strides[t], true);
      return signMcnt(buf);
    };

    const valid = makeMcnt();
    const seen: ContentMcntSummary[] = [];
    const okZip = makeZip([
      { name: "marrow.blood", data: 'Mod { id: "demo-mod", version: "0.1.0", mc: ["26.4.1"], namespaces: ["demo"] }' },
      { name: "package.blood", data: VALID_PKG },
      { name: "content.mcnt", data: valid },
    ]);
    expect(verifyCodeArchive(okZip, { id: "demo-mod", version: "0.1.0", mc: "26.4.1", caps: [], onContentMcnt: (s) => seen.push(s) })).toEqual([]);
    expect(seen.length).toBe(1);
    expect(seen[0].entry).toBe("content.mcnt");
    expect(seen[0].extraNamespaces).toEqual(["demo"]);
    expect(formatContentMcntNotice("mods/demo-mod.json@0.1.0", seen[0])).toContain("extra namespaces: [demo]");

    // Deflated content.mcnt also validates cleanly.
    const defZip = makeZip([
      { name: "marrow.blood", data: VALID_MANIFEST },
      { name: "content.mcnt", data: valid, deflate: true },
    ]);
    expect(verifyCodeArchive(defZip, VALID_EXPECTED)).toEqual([]);

    // Reserved or invalid declared namespaces are rejected when content.mcnt is present.
    for (const badNs of ["minecraft", "marrow", "c", "BadUpper", "../evil", "a..b", ".lead"]) {
      const z = makeZip([
        { name: "marrow.blood", data: `Mod { id: "demo", version: "0.1.0", mc: ["26.4.1"], namespaces: ["${badNs}"] }` },
        { name: "content.mcnt", data: valid },
      ]);
      expect(verifyCodeArchive(z, { id: "demo", version: "0.1.0", mc: "26.4.1", caps: [] }).length, badNs).toBeGreaterThan(0);
    }

    // Non-code layers (assets/lang/audio/overrides) MUST reject any .mcnt (prevents extractZipSafe overwrite).
    for (const nm of ["content.mcnt", "CONTENT.MCNT", "mods/alpha/content.mcnt", "assets/demo/x.mcnt"]) {
      const az = makeZip([{ name: nm, data: valid }]);
      expect(scanZipSafety(az, false).join("\n"), nm).toContain("only allowed in code layers");
    }

    // Code layers reject wrong-case, stray, directory, and symlink .mcnt entries.
    for (const nm of ["CONTENT.MCNT", "sub/content.mcnt", "extra.mcnt", "mods/a/b/content.mcnt", "mods/.h/content.mcnt", "content.mcnt/"]) {
      const z = makeZip([
        { name: "marrow.blood", data: VALID_MANIFEST },
        { name: nm, data: nm.endsWith("/") ? "" : valid },
      ]);
      expect(verifyCodeArchive(z, VALID_EXPECTED).length, nm).toBeGreaterThan(0);
    }
    const sym = makeZip([
      { name: "marrow.blood", data: VALID_MANIFEST },
      { name: "content.mcnt", data: "/etc/passwd", unixMode: 0o120777 },
    ]);
    expect(verifyCodeArchive(sym, VALID_EXPECTED).join("\n")).toContain("symlink");

    // Non-Pack rejects mods/<dir>/content.mcnt.
    const nonPackSub = makeZip([
      { name: "marrow.blood", data: VALID_MANIFEST },
      { name: "package.blood", data: VALID_PKG },
      { name: "mods/alpha/content.mcnt", data: valid },
    ]);
    expect(verifyCodeArchive(nonPackSub, VALID_EXPECTED).join("\n")).toContain("non-Pack");

    // Pack accepts mods/<dir>/content.mcnt beside a non-Pack sub-mod, rejects root and orphan and Pack-submod.
    const rootPack = 'Pack { id: "suite", version: "0.0.2", side: .Both, mc: ["26.4.1"] }';
    const subAlpha = 'Mod { id: "alpha", version: "0.0.2", side: .Both, mc: ["26.4.1"], caps: [] }';
    const packOk = makeZip([
      { name: "marrow.blood", data: rootPack },
      { name: "mods/alpha/marrow.blood", data: subAlpha },
      { name: "mods/alpha/package.blood", data: VALID_PKG },
      { name: "mods/alpha/content.mcnt", data: valid },
    ]);
    expect(verifyCodeArchive(packOk, { id: "suite", version: "0.0.2", side: "both", mc: "26.4.1", caps: [] })).toEqual([]);

    const packRoot = makeZip([
      { name: "marrow.blood", data: rootPack },
      { name: "mods/alpha/marrow.blood", data: subAlpha },
      { name: "mods/alpha/package.blood", data: VALID_PKG },
      { name: "content.mcnt", data: valid },
    ]);
    expect(verifyCodeArchive(packRoot, { id: "suite", version: "0.0.2", side: "both", mc: "26.4.1", caps: [] }).join("\n")).toContain("Pack");

    const packOrphan = makeZip([
      { name: "marrow.blood", data: rootPack },
      { name: "mods/alpha/marrow.blood", data: subAlpha },
      { name: "mods/alpha/package.blood", data: VALID_PKG },
      { name: "mods/ghost/content.mcnt", data: valid },
    ]);
    expect(verifyCodeArchive(packOrphan, { id: "suite", version: "0.0.2", side: "both", mc: "26.4.1", caps: [] }).join("\n")).toContain("no matching");

    // Envelope & digest checks.
    const badMagic = valid.slice();
    badMagic[0] ^= 1;
    expect(scanMcntBinary(badMagic).errs[0]).toContain("bad magic");

    const badVer = valid.slice();
    new DataView(badVer.buffer).setUint32(4, 9, true);
    expect(scanMcntBinary(signMcnt(badVer)).errs[0]).toContain("version");

    const badFlags = valid.slice();
    new DataView(badFlags.buffer).setUint32(8, 1 | (1 << 20), true);
    expect(scanMcntBinary(signMcnt(badFlags)).errs[0]).toContain("unknown header flag");

    const trailing = new Uint8Array(valid.length + 1);
    trailing.set(valid);
    expect(scanMcntBinary(trailing).errs[0]).toContain("trailing bytes");

    const tampered = valid.slice();
    tampered[40] ^= 0x80;
    expect(scanMcntBinary(tampered).errs[0]).toContain("digest mismatch");

    const unkMext = makeMcnt(48);
    const mdv = new DataView(unkMext.buffer);
    mdv.setUint32(8, 1 | (1 << 16), true);
    mdv.setUint32(64 + 13 * 16 + 12, 336, true);
    mdv.setUint32(336, 0x5458454d, true);
    mdv.setUint16(340, 1, true);
    mdv.setUint16(342, 1, true);
    mdv.setUint32(352, 0x4c495645, true);
    mdv.setUint32(356, 320, true);
    mdv.setUint32(360, 16, true);
    mdv.setUint16(364, 1, true);
    expect(scanMcntBinary(signMcnt(unkMext)).errs[0]).toContain("unknown MEXT");

    // MVBL v1 (0x4C42564D, vanilla block light overrides) is an allowed MEXT tag.
    mdv.setUint32(352, 0x4c42564d, true);
    expect(scanMcntBinary(signMcnt(unkMext)).errs).toEqual([]);

    // MBSO v1 (0x4F53424D, block open/close sound overrides) is an allowed MEXT tag.
    mdv.setUint32(352, 0x4f53424d, true);
    expect(scanMcntBinary(signMcnt(unkMext)).errs).toEqual([]);

    // MBCI v1 (0x4943424D, per-state block clone-item overrides) is an allowed MEXT tag.
    mdv.setUint32(352, 0x4943424d, true);
    expect(scanMcntBinary(signMcnt(unkMext)).errs).toEqual([]);

    // MBEF v1 (0x4645424D, extra beacon-menu effects) is an allowed MEXT tag.
    mdv.setUint32(352, 0x4645424d, true);
    expect(scanMcntBinary(signMcnt(unkMext)).errs).toEqual([]);

    // MBMD v1 (0x444D424D, declarative block-model templates) is an allowed MEXT tag.
    mdv.setUint32(352, 0x444d424d, true);
    expect(scanMcntBinary(signMcnt(unkMext)).errs).toEqual([]);

    // MSCK v1 (0x4B43534D, declarative stack_clicks selectors) is an allowed MEXT tag.
    mdv.setUint32(352, 0x4b43534d, true);
    expect(scanMcntBinary(signMcnt(unkMext)).errs).toEqual([]);

    // MBTC v1 (0x4354424D, declarative axe/shovel/hoe block transformations) is an allowed MEXT tag.
    mdv.setUint32(352, 0x4354424d, true);
    expect(scanMcntBinary(signMcnt(unkMext)).errs).toEqual([]);

    // MRAD v1 (0x4441524D, declarative raid-wave entity participation) is an allowed MEXT tag.
    mdv.setUint32(352, 0x4441524d, true);
    expect(scanMcntBinary(signMcnt(unkMext)).errs).toEqual([]);

    // MVTH v1 (0x4854564D, declarative villager-threat entity distances) is an allowed MEXT tag.
    mdv.setUint32(352, 0x4854564d, true);
    expect(scanMcntBinary(signMcnt(unkMext)).errs).toEqual([]);

    // MIUS v1 (0x5355494D, declarative item_uses selectors) is an allowed MEXT tag.
    mdv.setUint32(352, 0x5355494d, true);
    expect(scanMcntBinary(signMcnt(unkMext)).errs).toEqual([]);

    // MIBK v1 (0x4B42494D, declarative item_breaks selectors) is an allowed MEXT tag.
    mdv.setUint32(352, 0x4b42494d, true);
    expect(scanMcntBinary(signMcnt(unkMext)).errs).toEqual([]);

    // MIMD v1 (0x444D494D, declarative item-model templates and constant tints) is an allowed MEXT tag.
    mdv.setUint32(352, 0x444d494d, true);
    expect(scanMcntBinary(signMcnt(unkMext)).errs).toEqual([]);

    // MBCP v1 (0x5043424D, declarative state-property comparator tables) is an allowed MEXT tag.
    mdv.setUint32(352, 0x5043424d, true);
    expect(scanMcntBinary(signMcnt(unkMext)).errs).toEqual([]);

    // MESD v1 (0x4453454D, declarative entity hurt/death sound hashes) is an allowed MEXT tag.
    mdv.setUint32(352, 0x4453454d, true);
    expect(scanMcntBinary(signMcnt(unkMext)).errs).toEqual([]);

    // MEAD v1 (0x4441454D, declarative entity_adds selectors) is an allowed MEXT tag.
    mdv.setUint32(352, 0x4441454d, true);
    expect(scanMcntBinary(signMcnt(unkMext)).errs).toEqual([]);

    // MTMI v1 (0x494D544D, declarative armor trim material icons) is an allowed MEXT tag.
    mdv.setUint32(352, 0x494d544d, true);
    expect(scanMcntBinary(signMcnt(unkMext)).errs).toEqual([]);

    // MBSP v1 (0x5053424D, declarative state-property redstone signal tables) is an allowed MEXT tag.
    mdv.setUint32(352, 0x5053424d, true);
    expect(scanMcntBinary(signMcnt(unkMext)).errs).toEqual([]);

    // MPLS v1 (0x534C504D, declarative additive plant-support rules) is an allowed MEXT tag.
    mdv.setUint32(352, 0x534c504d, true);
    expect(scanMcntBinary(signMcnt(unkMext)).errs).toEqual([]);

    // MDCI v1 (0x4943444D) and MIDC v1 (0x4344494D) declarative i32 data components are allowed MEXT tags.
    mdv.setUint32(352, 0x4943444d, true);
    expect(scanMcntBinary(signMcnt(unkMext)).errs).toEqual([]);
    mdv.setUint32(352, 0x4344494d, true);
    expect(scanMcntBinary(signMcnt(unkMext)).errs).toEqual([]);

    // MBSA v1 (0x4153424D) and MBHO v1 (0x4F48424D) block shape alias and held outline are allowed MEXT tags.
    mdv.setUint32(352, 0x4153424d, true);
    expect(scanMcntBinary(signMcnt(unkMext)).errs).toEqual([]);
    mdv.setUint32(352, 0x4f48424d, true);
    expect(scanMcntBinary(signMcnt(unkMext)).errs).toEqual([]);

    expect(scanMcntBinary(new Uint8Array(MAX_CONTENT_MCNT_BYTES + 1)).errs[0]).toContain("exceeds maximum size");
    expect(isAllowedContentMcntPath("content.mcnt")).toBe(true);
    expect(isAllowedContentMcntPath("mods/x/content.mcnt")).toBe(true);
    expect(isAllowedContentMcntPath("mods/content.mcnt")).toBe(false);
    expect(shouldBlockAutoMergeForContentMcnt(false, 1)).toBe(true);
    expect(shouldBlockAutoMergeForContentMcnt(false, 0)).toBe(false);
    expect(shouldBlockAutoMergeForContentMcnt(true, 1)).toBe(false);
  });
});

describe("evaluateModDiff & validateMod (#40)", () => {
  test("requires manual review when caps grow from [] to non-empty", () => {
    const prev = makeMod([makeVer({ version: "0.0.1", caps: [] })]);
    const cur = makeMod([
      makeVer({ version: "0.0.1", caps: [] }),
      makeVer({ version: "0.0.2", caps: ["Mic", "Net"] }),
    ]);
    const diff = evaluateModDiff(prev, cur, "mods/demo.json", "alice");
    expect(diff.errors).toEqual([]);
    expect(diff.autoMerge).toBe(false);
    expect(diff.reason).toContain("adds new capabilities");
    expect(diff.reason).toContain("Mic");
  });

  test("requires manual review when adding a cap to non-empty caps, allows narrowing and unchanged", () => {
    const prevHud = makeMod([makeVer({ version: "0.0.1", caps: ["Hud"] })]);
    const curHudMic = makeMod([
      makeVer({ version: "0.0.1", caps: ["Hud"] }),
      makeVer({ version: "0.0.2", caps: ["Hud", "Mic"] }),
    ]);
    expect(evaluateModDiff(prevHud, curHudMic, "mods/demo.json", "alice").autoMerge).toBe(false);

    const prevBoth = makeMod([makeVer({ version: "0.0.1", caps: ["Hud", "Mic"] })]);
    const curNarrow = makeMod([
      makeVer({ version: "0.0.1", caps: ["Hud", "Mic"] }),
      makeVer({ version: "0.0.2", caps: ["Hud"] }),
    ]);
    expect(evaluateModDiff(prevBoth, curNarrow, "mods/demo.json", "alice").autoMerge).toBe(true);

    const prevEmpty = makeMod([makeVer({ version: "0.0.1", caps: [] })]);
    const curEmpty = makeMod([
      makeVer({ version: "0.0.1", caps: [] }),
      makeVer({ version: "0.0.2", caps: [] }),
    ]);
    expect(evaluateModDiff(prevEmpty, curEmpty, "mods/demo.json", "alice").autoMerge).toBe(true);
  });

  test("requires manual review on needs_pc_access false -> true and side changes", () => {
    const prev = makeMod([makeVer({ version: "0.0.1", caps: ["Hud"] })], { side: "client", needs_pc_access: false });
    const curPc = makeMod([makeVer({ version: "0.0.1", caps: ["Hud"] })], { side: "client", needs_pc_access: true });
    expect(evaluateModDiff(prev, curPc, "mods/demo.json", "alice").autoMerge).toBe(false);

    const curSide = makeMod([makeVer({ version: "0.0.1", caps: ["Hud"] })], { side: "both", needs_pc_access: false });
    const sideDiff = evaluateModDiff(prev, curSide, "mods/demo.json", "alice");
    expect(sideDiff.autoMerge).toBe(false);
    expect(sideDiff.reason).toContain("side changed");
  });

  test("requires top-level needs_pc_access when a non-yanked version requests PC access", () => {
    const errs: string[] = [];
    validateMod(
      makeMod([makeVer({ caps: ["Fs"], needs_pc_access: true })], { needs_pc_access: false }),
      "demo",
      errs
    );
    expect(errs.join("\n")).toContain("top-level needs_pc_access must be true");
  });
});

describe("fetchAndVerifyLayer retries and manifest check (#40, #43)", () => {
  const zip = makeZip([
    { name: "marrow.blood", data: VALID_MANIFEST, deflate: true },
    { name: "package.blood", data: VALID_PKG, deflate: true },
  ]);
  const layer = {
    kind: "code",
    blake3: blake3Hex(zip),
    size: zip.length,
    urls: ["https://github.com/G9Pedro/earshot/releases/download/v0.0.1/earshot-0.0.1.marrow"],
  };

  test("retries HTTP 404 with no-cache headers and succeeds on attempt 2", async () => {
    let calls = 0;
    const seenHeaders: Array<[string | null, string | null]> = [];
    const sleeps: number[] = [];
    const fetchFn = (async (_url: string, init?: RequestInit) => {
      calls++;
      const h = new Headers(init?.headers);
      seenHeaders.push([h.get("cache-control"), h.get("pragma")]);
      if (calls === 1) return new Response("not found", { status: 404 });
      return new Response(zip, { status: 200 });
    }) as unknown as typeof fetch;

    const errs: string[] = [];
    await fetchAndVerifyLayer(layer, "mods/earshot.json@0.0.1", errs, {
      expectedModId: VALID_EXPECTED.id,
      expectedVersion: VALID_EXPECTED.version,
      expectedSide: VALID_EXPECTED.side,
      expectedMc: VALID_EXPECTED.mc,
      expectedCaps: VALID_EXPECTED.caps,
      expectedNeedsPcAccess: false,
      fetchOptions: {
        fetchFn,
        retryDelaysMs: [10, 20, 30],
        sleepFn: async (ms) => {
          sleeps.push(ms);
        },
      },
    });
    expect(errs).toEqual([]);
    expect(calls).toBe(2);
    expect(sleeps).toEqual([10]);
    expect(seenHeaders).toEqual([
      ["no-cache", "no-cache"],
      ["no-cache", "no-cache"],
    ]);
  });

  test("exhausted 404 runs 4 attempts and includes the fresh-release hint", async () => {
    let calls = 0;
    const sleeps: number[] = [];
    const fetchFn = (async () => {
      calls++;
      return new Response("not found", { status: 404 });
    }) as unknown as typeof fetch;

    const errs: string[] = [];
    await fetchAndVerifyLayer(layer, "mods/earshot.json@0.0.1", errs, {
      fetchOptions: {
        fetchFn,
        sleepFn: async (ms) => {
          sleeps.push(ms);
        },
      },
    });
    expect(calls).toBe(DEFAULT_FETCH_RETRY_DELAYS_MS.length + 1);
    expect(sleeps).toEqual([...DEFAULT_FETCH_RETRY_DELAYS_MS]);
    expect(errs.length).toBe(1);
    expect(errs[0]).toContain("HTTP 404");
    expect(errs[0]).toContain(FRESH_RELEASE_404_HINT);
  });

  test("retries 429/502/503/504 with capped Retry-After and does not retry 403", async () => {
    const statuses = [429, 502, 503, 200];
    let idx = 0;
    const sleeps: number[] = [];
    const fetchFn = (async () => {
      const st = statuses[idx++];
      if (st === 429) return new Response("slow down", { status: 429, headers: { "Retry-After": "120" } });
      if (st === 200) return new Response(zip, { status: 200 });
      return new Response("err", { status: st });
    }) as unknown as typeof fetch;

    const errs: string[] = [];
    await fetchAndVerifyLayer(layer, "mods/earshot.json@0.0.1", errs, {
      expectedModId: VALID_EXPECTED.id,
      expectedVersion: VALID_EXPECTED.version,
      expectedSide: VALID_EXPECTED.side,
      expectedMc: VALID_EXPECTED.mc,
      expectedCaps: VALID_EXPECTED.caps,
      expectedNeedsPcAccess: false,
      fetchOptions: {
        fetchFn,
        retryDelaysMs: [100, 200, 300],
        maxRetryAfterMs: 500,
        sleepFn: async (ms) => {
          sleeps.push(ms);
        },
      },
    });
    expect(errs).toEqual([]);
    expect(sleeps).toEqual([500, 200, 300]);
    expect(parseRetryAfterMs("3", 1000, 15_000)).toBe(3000);
    expect(parseRetryAfterMs("bogus", 1000, 15_000)).toBe(1000);

    let calls403 = 0;
    const errs403: string[] = [];
    await fetchAndVerifyLayer(layer, "mods/earshot.json@0.0.1", errs403, {
      fetchOptions: {
        fetchFn: (async () => {
          calls403++;
          return new Response("forbidden", { status: 403 });
        }) as unknown as typeof fetch,
        sleepFn: async () => {},
      },
    });
    expect(calls403).toBe(1);
    expect(errs403[0]).toContain("HTTP 403");
    expect(errs403[0]).not.toContain(FRESH_RELEASE_404_HINT);
  });

  test("rejects fetched code archive when entry omits Mic or lies about side/version", async () => {
    const errs: string[] = [];
    await fetchAndVerifyLayer(layer, "mods/earshot.json@0.0.9", errs, {
      expectedModId: "earshot",
      expectedVersion: "0.0.9",
      expectedSide: "client",
      expectedMc: "26.4.1",
      expectedCaps: [],
      expectedNeedsPcAccess: false,
      fetchOptions: {
        fetchFn: (async () => new Response(zip, { status: 200 })) as unknown as typeof fetch,
        sleepFn: async () => {},
      },
    });
    const joined = errs.join("\n");
    expect(joined).toContain("version mismatch");
    expect(joined).toContain("side mismatch");
    expect(joined).toContain("caps mismatch");
    expect(joined).toContain("Mic");
  });

  test("refuses disallowed download URL without calling fetch", async () => {
    let called = false;
    const errs: string[] = [];
    await fetchAndVerifyLayer(
      { ...layer, urls: ["http://127.0.0.1/evil.marrow"] },
      "mods/evil.json@0.0.1",
      errs,
      {
        fetchOptions: {
          fetchFn: (async () => {
            called = true;
            return new Response("", { status: 200 });
          }) as unknown as typeof fetch,
        },
      }
    );
    expect(called).toBe(false);
    expect(errs[0]).toContain("refusing disallowed download URL");
  });
});

describe("categories (#41)", () => {
  test("accepts all 8 allowed categories and rejects unknown ones", () => {
    const expected = ["tech", "visuals", "utility", "library", "social", "world", "gameplay", "decoration"];
    expect([...ALLOWED_CATEGORIES].sort()).toEqual([...expected].sort());
    for (const category of expected) {
      const errs: string[] = [];
      validateMod(makeMod([makeVer()], { category }), "demo", errs);
      expect(errs).toEqual([]);
    }
    for (const bad of ["", "other", "Social", "magic", "voice", null, 123]) {
      const errs: string[] = [];
      validateMod(makeMod([makeVer()], { category: bad }), "demo", errs);
      expect(errs.join("\n")).toContain("invalid category");
    }
  });

  test("accepts optional categories (1..4 unique, including primary category)", () => {
    expect(MAX_CATEGORIES).toBe(4);
    const validCases: string[][] = [
      ["utility"],
      ["utility", "tech"],
      ["tech", "utility"],
      ["utility", "tech", "gameplay", "world"],
    ];
    for (const categories of validCases) {
      const errs: string[] = [];
      validateMod(makeMod([makeVer()], { category: "utility", categories }), "demo", errs);
      expect(errs).toEqual([]);
    }
  });

  test("rejects invalid optional categories and manual top-level mc_versions", () => {
    const badCases: Array<[unknown, string]> = [
      ["utility", "1..4 unique category strings"],
      [null, "1..4 unique category strings"],
      [[], "1..4 unique category strings"],
      [["utility", "tech", "visuals", "world", "gameplay"], "1..4 unique category strings"],
      [["utility", "magic"], "invalid category 'magic' in categories"],
      [["utility", 123], "invalid category '123' in categories"],
      [["utility", "utility"], "duplicate category 'utility' in categories"],
      [["tech", "visuals"], "categories must include primary category 'utility'"],
    ];
    for (const [categories, needle] of badCases) {
      const errs: string[] = [];
      validateMod(makeMod([makeVer()], { category: "utility", categories }), "demo", errs);
      expect(errs.join("\n")).toContain(needle);
    }

    const mcErrs: string[] = [];
    validateMod(makeMod([makeVer()], { mc_versions: ["26.4.1"] }), "demo", mcErrs);
    expect(mcErrs.join("\n")).toContain("mc_versions is derived automatically");
  });

  test("allows owner updates to add or change categories while blocking non-owners", () => {
    const prev = makeMod([makeVer()]);
    const cur = makeMod([makeVer()], { categories: ["utility", "tech"] });
    const ownerDiff = evaluateModDiff(prev, cur, "mods/demo.json", "alice");
    expect(ownerDiff.errors).toEqual([]);
    expect(ownerDiff.autoMerge).toBe(true);

    const otherDiff = evaluateModDiff(prev, cur, "mods/demo.json", "bob");
    expect(otherDiff.errors).toEqual([]);
    expect(otherDiff.autoMerge).toBe(false);
  });

  test("earshot uses the social category and canonical permissions", () => {
    const earshot = JSON.parse(readFileSync("mods/earshot.json", "utf8"));
    expect(earshot.category).toBe("social");
    const errs: string[] = [];
    validateMod(earshot, "earshot", errs);
    validateEntryPermissions(earshot, "mods/earshot.json", errs);
    expect(errs).toEqual([]);
    expect(earshot.permissions).toEqual(derivePermissions(earshot.versions[earshot.versions.length - 1].caps));
  });
});

describe("allowed licenses", () => {
  const expected = [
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
  ];

  test("accepts all 20 allowed SPDX license identifiers", () => {
    expect([...ALLOWED_LICENSES].sort()).toEqual([...expected].sort());
    for (const license of expected) {
      const errs: string[] = [];
      validateMod(makeMod([makeVer()], { license }), "demo", errs);
      expect(errs).toEqual([]);
    }
  });

  test("rejects bare, legacy, mis-cased, and unknown licenses with clear hints", () => {
    const hinted: Array<[string, string]> = [
      ["LGPL-3.0", "use exact SPDX ID 'LGPL-3.0-only' or 'LGPL-3.0-or-later'"],
      ["LGPL-3.0+", "use exact SPDX ID 'LGPL-3.0-or-later'"],
      ["GPL-3.0", "use exact SPDX ID 'GPL-3.0-only' or 'GPL-3.0-or-later'"],
      ["GPL-3.0+", "use exact SPDX ID 'GPL-3.0-or-later'"],
      ["CC0", "use exact SPDX ID 'CC0-1.0'"],
      ["CC BY-NC-SA 4.0", "use exact SPDX ID 'CC-BY-NC-SA-4.0'"],
      ["CC-BY-NC-SA 4.0", "use exact SPDX ID 'CC-BY-NC-SA-4.0'"],
      ["CC BY-NC-SA-4.0", "use exact SPDX ID 'CC-BY-NC-SA-4.0'"],
      ["CC BY-NC-SA", "use exact SPDX ID 'CC-BY-NC-SA-4.0'"],
      ["cc-by-nc-sa", "use exact SPDX ID 'CC-BY-NC-SA-4.0'"],
      ["cc-by-nc-sa-4", "use exact SPDX ID 'CC-BY-NC-SA-4.0'"],
      ["cc-by-nc-sa-4.0", "use exact SPDX ID 'CC-BY-NC-SA-4.0'"],
      ["BSD", "use exact SPDX ID 'BSD-2-Clause' or 'BSD-3-Clause'"],
      ["Apache 2.0", "use exact SPDX ID 'Apache-2.0'"],
      ["Apache-2.0 AND MIT", "use exact SPDX ID 'MIT AND Apache-2.0'"],
      ["MIT AND Apache 2.0", "use exact SPDX ID 'MIT AND Apache-2.0'"],
      ["MIT AND LGPL-3.0", "use exact SPDX ID 'MIT AND LGPL-3.0-only' or 'MIT AND LGPL-3.0-or-later'"],
      ["MIT AND LGPL-3.0+", "use exact SPDX ID 'MIT AND LGPL-3.0-or-later'"],
      ["LGPL-3.0-only AND MIT", "use exact SPDX ID 'MIT AND LGPL-3.0-only'"],
      ["LGPL-3.0-or-later AND MIT", "use exact SPDX ID 'MIT AND LGPL-3.0-or-later'"],
      ["mit and apache-2.0", "use exact SPDX ID 'MIT AND Apache-2.0'"],
      ["mit and lgpl-3.0-only", "use exact SPDX ID 'MIT AND LGPL-3.0-only'"],
      ["mit and lgpl-3.0-or-later", "use exact SPDX ID 'MIT AND LGPL-3.0-or-later'"],
      ["mit", "use exact SPDX ID 'MIT'"],
      [" MIT ", "use exact SPDX ID 'MIT'"],
    ];
    for (const [license, hint] of hinted) {
      const errs: string[] = [];
      validateMod(makeMod([makeVer()], { license }), "demo", errs);
      const joined = errs.join("\n");
      expect(joined).toContain(`unsupported SPDX license '${license}'`);
      expect(joined).toContain(hint);
    }

    for (const bad of ["", "AGPL-3.0-only", "Proprietary", "toString", "constructor", null, 123]) {
      const errs: string[] = [];
      validateMod(makeMod([makeVer()], { license: bad }), "demo", errs);
      const joined = errs.join("\n");
      expect(joined).toContain("unsupported SPDX license");
      expect(joined).toContain("allowed:");
      expect(joined).toContain("LGPL-3.0-only");
    }

    const shaderErrs: string[] = [];
    validateShader(
      {
        schema: 1,
        id: "solstice",
        name: "Solstice",
        summary: "Photoreal HDR flagship with physical sky and crisp water.",
        kind: "signature",
        owners: ["Hona"],
        author: "MarrowMC",
        official: true,
        license: "LGPL-3.0",
        requires: "bloodstream",
        latest: "0.0.2",
      },
      "solstice",
      shaderErrs,
      new Set(["0.0.2"]),
    );
    expect(shaderErrs.join("\n")).toContain("unsupported SPDX license 'LGPL-3.0'");
    expect(shaderErrs.join("\n")).toContain("use exact SPDX ID 'LGPL-3.0-only' or 'LGPL-3.0-or-later'");
  });

  test("restricts CC-BY-NC-SA-4.0 to non-official, community-hosted entries and packs", () => {
    expect([...COMMUNITY_ONLY_LICENSES]).toEqual(["CC-BY-NC-SA-4.0"]);

    for (const repo of ["https://github.com/alice/demo", "https://github.com/MarrowMC-community/demo", "https://codeberg.org/alice/demo"]) {
      const errs: string[] = [];
      validateMod(makeMod([makeVer()], { license: "CC-BY-NC-SA-4.0", official: false, repo }), "demo", errs);
      expect(errs).toEqual([]);
    }

    const officialErrs: string[] = [];
    validateMod(makeMod([makeVer()], { license: "CC-BY-NC-SA-4.0", official: true }), "demo", officialErrs);
    expect(officialErrs.join("\n")).toContain("only allowed for non-official, community-hosted entries");
    expect(officialErrs.join("\n")).toContain("official must be false");

    for (const repo of [
      "https://github.com/MarrowMC/demo",
      "https://github.com/marrowmc/demo",
      "https://GITHUB.COM/MarrowMC/demo",
      "https://github.com/alice/../MarrowMC/demo",
    ]) {
      const errs: string[] = [];
      validateMod(makeMod([makeVer()], { license: "CC-BY-NC-SA-4.0", official: false, repo }), "demo", errs);
      expect(errs.join("\n")).toContain("only allowed for non-official, community-hosted entries");
      expect(errs.join("\n")).toContain("github.com/MarrowMC/");
    }

    const makeLook = (overrides: Record<string, unknown> = {}) => ({
      schema: 1,
      id: "warm-look",
      name: "Warm Look",
      summary: "Community warm look for everyday play.",
      kind: "look",
      owners: ["alice"],
      author: "Alice",
      official: false,
      license: "CC-BY-NC-SA-4.0",
      requires: "bloodstream",
      versions: [
        {
          version: "0.0.1",
          released: "2026-12-25",
          params: {
            warmth: 0.1,
            exposure: 1.0,
            bloom: 0.2,
            contrast: 1.0,
            saturation: 1.0,
            fog: 0.2,
            vignette: 0.1,
            tonemap: "aces",
          },
        },
      ],
      ...overrides,
    });

    const okLookErrs: string[] = [];
    validateShader(makeLook(), "warm-look", okLookErrs);
    expect(okLookErrs).toEqual([]);

    const officialLookErrs: string[] = [];
    validateShader(makeLook({ official: true }), "warm-look", officialLookErrs);
    expect(officialLookErrs.join("\n")).toContain("official must be false");

    const orgLookErrs: string[] = [];
    validateShader(makeLook({ repo: "https://github.com/MarrowMC/warm-look" }), "warm-look", orgLookErrs);
    expect(orgLookErrs.join("\n")).toContain("github.com/MarrowMC/");

    const modIds = new Set(["mit-mod", "nc-mod"]);
    const communityOnly = new Map([["nc-mod", "CC-BY-NC-SA-4.0"]]);
    const makePack = (official: boolean, ids: string[]) => ({
      schema: 1,
      id: "demo-pack",
      name: "Demo Pack",
      summary: "A small demo pack for license validation.",
      owners: ["alice"],
      author: "Alice",
      official,
      mc: "26.4.1",
      versions: [
        {
          version: "0.0.1",
          released: "2026-12-25",
          mods: ids.map((id) => ({ id, version: "0.0.1" })),
        },
      ],
    });

    const officialPackNcErrs: string[] = [];
    validatePack(makePack(true, ["mit-mod", "nc-mod"]), "demo-pack", modIds, new Set(), officialPackNcErrs, communityOnly);
    expect(officialPackNcErrs.join("\n")).toContain("official pack cannot include mod 'nc-mod' with community-only license 'CC-BY-NC-SA-4.0'");

    const communityPackNcErrs: string[] = [];
    validatePack(makePack(false, ["mit-mod", "nc-mod"]), "demo-pack", modIds, new Set(), communityPackNcErrs, communityOnly);
    expect(communityPackNcErrs).toEqual([]);

    const officialPackMitErrs: string[] = [];
    validatePack(makePack(true, ["mit-mod"]), "demo-pack", modIds, new Set(), officialPackMitErrs, communityOnly);
    expect(officialPackMitErrs).toEqual([]);
  });
});

describe("canonical capability permissions (#42)", () => {
  test("maps all 17 engine caps and 3 host caps to unique, non-empty labels without em dashes", () => {
    const engine17 = [
      "Render",
      "WorldRead",
      "WorldWrite",
      "Input",
      "Hud",
      "Assets",
      "Net",
      "Gen",
      "Machine",
      "Host",
      "InputWrite",
      "MenuWrite",
      "Save",
      "Audio",
      "Mic",
      "Files",
      "Cache",
    ];
    const host3 = ["Fs", "NetRaw", "Process"];
    expect(Object.keys(ENGINE_CAP_PERMISSIONS)).toEqual(engine17);
    expect(ENGINE_CAPS.size).toBe(17);
    expect(Object.keys(HOST_CAP_PERMISSIONS)).toEqual(host3);
    expect(HOST_CAPS.size).toBe(3);
    expect(Object.keys(CAP_PERMISSIONS).length).toBe(20);
    expect([...CAP_DISPLAY_ORDER].sort()).toEqual([...engine17, ...host3].sort());
    expect(CAP_DISPLAY_ORDER.indexOf("Cache")).toBe(CAP_DISPLAY_ORDER.indexOf("Save") + 1);

    const labels = Object.values(CAP_PERMISSIONS);
    expect(new Set(labels).size).toBe(labels.length);
    for (const label of labels) {
      expect(label.trim().length).toBeGreaterThan(0);
      expect(label.includes("\u2014")).toBe(false);
    }
    expect(CAP_PERMISSIONS.Mic).toBe("Use your microphone");
    expect(CAP_PERMISSIONS.Files).toBe("Read mod config & read/write mod exports");
    expect(CAP_PERMISSIONS.Cache).toBe("Store local cache data");
    expect(CAP_PERMISSIONS.Audio).toBe("Play sound");
  });

  test("derivePermissions deduplicates, accepts optional leading dot, and puts Mic first among engine caps", () => {
    expect(derivePermissions(["Hud", "Mic", ".Hud", "Render", "Files"])).toEqual([
      "Use your microphone",
      "Read mod config & read/write mod exports",
      "Graphics & effects",
      "On-screen UI",
    ]);
    expect(derivePermissions(["Mic", "Fs"])).toEqual(["Read & write PC files", "Use your microphone"]);
    expect(derivePermissions([])).toEqual([]);
    // Unrecognized cap is preserved rather than silently hidden.
    expect(derivePermissions(["Hud", "FutureCap"])).toEqual(["On-screen UI", "FutureCap"]);
  });

  test("accepts omitted permissions, rejects malformed permissions and unknown/duplicate caps", () => {
    const omitted = makeMod([makeVer({ caps: ["Hud", "Mic"] })]);
    delete (omitted as any).permissions;
    const e1: string[] = [];
    validateMod(omitted, "demo", e1);
    validateEntryPermissions(omitted, "mods/demo.json", e1);
    expect(e1).toEqual([]);
    expect(missingCanonicalPermissions(omitted)).toBeNull();

    for (const badPerms of ["On-screen UI", [""], ["   "], ["x".repeat(65)], ["bad\nline"], Array(33).fill("ok")]) {
      const errs: string[] = [];
      validateMod(makeMod([makeVer()], { permissions: badPerms }), "demo", errs);
      expect(errs.length).toBeGreaterThan(0);
    }

    const unknownCapErrs: string[] = [];
    validateMod(makeMod([makeVer({ caps: ["Hud", "NotACap"] })]), "demo", unknownCapErrs);
    expect(unknownCapErrs.join("\n")).toContain("unknown capability 'NotACap'");

    const dupCapErrs: string[] = [];
    validateMod(makeMod([makeVer({ caps: ["Hud", "Hud"] })]), "demo", dupCapErrs);
    expect(dupCapErrs.join("\n")).toContain("duplicate capability 'Hud'");
  });

  test("prevents explicit permissions from hiding a capability on new entries, edits, or new versions", () => {
    // New entry with empty or partial permissions hiding Mic
    for (const perms of [[], ["On-screen UI"]]) {
      const errs: string[] = [];
      validateEntryPermissions(makeMod([makeVer({ caps: ["Hud", "Mic"] })], { permissions: perms }), "mods/demo.json", errs);
      expect(errs.join("\n")).toContain('"Use your microphone"');
    }

    // Complete canonical permissions plus optional extra detail string is allowed
    const okErrs: string[] = [];
    validateEntryPermissions(
      makeMod([makeVer({ caps: ["Hud", "Mic"] })], {
        permissions: ["Use your microphone", "On-screen UI", "Push-to-talk only"],
      }),
      "mods/demo.json",
      okErrs
    );
    expect(okErrs).toEqual([]);

    // Legacy entry keeps passing on a clot-only append (no permissions change, no new version)
    const legacyPrev = makeMod([makeVer({ caps: ["Hud", "Input"] })], {
      permissions: ["On-screen UI", "Keyboard shortcuts"],
    });
    const clotLayer = {
      kind: "clot-linux-x86_64",
      blake3: "b".repeat(64),
      size: 512,
      sdk_schema_hash: "0x8609CD4896C848AF",
      urls: ["https://github.com/MarrowMC/registry/releases/download/clots-demo-0.0.1-8609cd4896c8/demo-0.0.1-linux-x86_64.clot"],
    };
    const legacyClot = makeMod(
      [makeVer({ caps: ["Hud", "Input"], layers: [...legacyPrev.versions[0].layers, clotLayer] })],
      { permissions: ["On-screen UI", "Keyboard shortcuts"] }
    );
    expect(evaluateModDiff(legacyPrev, legacyClot, "mods/demo.json", "alice").errors).toEqual([]);

    // Editing permissions to drop a canonical label fails
    const editedDrop = makeMod([makeVer({ caps: ["Hud", "Input"] })], { permissions: ["On-screen UI"] });
    expect(evaluateModDiff(legacyPrev, editedDrop, "mods/demo.json", "alice").errors.join("\n")).toContain(
      '"Keyboard & mouse input"'
    );

    // Adding a new version while keeping incomplete permissions fails, unless permissions is omitted or updated
    const newVerStale = makeMod(
      [makeVer({ version: "0.0.1", caps: ["Hud", "Input"] }), makeVer({ version: "0.0.2", caps: ["Hud", "Input"] })],
      { permissions: ["On-screen UI", "Keyboard shortcuts"] }
    );
    expect(evaluateModDiff(legacyPrev, newVerStale, "mods/demo.json", "alice").errors.join("\n")).toContain(
      '"Keyboard & mouse input"'
    );

    const newVerOmitted = makeMod([
      makeVer({ version: "0.0.1", caps: ["Hud", "Input"] }),
      makeVer({ version: "0.0.2", caps: ["Hud", "Input"] }),
    ]);
    const omitDiff = evaluateModDiff(legacyPrev, newVerOmitted, "mods/demo.json", "alice");
    expect(omitDiff.errors).toEqual([]);
    expect(omitDiff.autoMerge).toBe(true);
  });
});

test("an entry the launcher would refuse as a whole does not pass", () => {
  const url = "https://github.com/alice/demo/releases/download/v0.0.1/demo.marrow";
  const code = { kind: "code", blake3: "a".repeat(64), size: 128, urls: [url] };
  const clotUrl = (tag: string) => `https://github.com/MarrowMC/registry/releases/download/${tag}/demo.clot`;
  const clot = { kind: "clot-linux-x86_64", blake3: "b".repeat(64), size: 512, sdk_schema_hash: "0x8609CD4896C848AF" };
  const passes = (version: object, count = 1, id = "demo") => {
    const errs: string[] = [];
    const versions = Array.from({ length: count }, (_, i) => makeVer({ version: `0.0.${i}`, layers: [code], ...version }));
    validateMod(makeMod(versions, { id }), id, errs);
    return errs.length === 0;
  };
  const packPasses = (count: number) => {
    const mods = Array.from({ length: count }, (_, i) => ({ id: `m${i}`, version: "0.0.1" }));
    const errs: string[] = [];
    const pack = makeMod([{ version: "0.0.1", released: "2026-12-24", mods }], { id: "demo-pack", mc: "26.4.1" });
    validatePack(pack, "demo-pack", new Set(mods.map((m) => m.id)), new Set(), errs);
    return errs.length === 0;
  };
  const wrong: string[] = [];
  const check = (rule: string, atLimit: boolean, over: boolean) => {
    if (!atLimit) wrong.push(`${rule}: refused at the limit`);
    if (over) wrong.push(`${rule}: accepted past the limit`);
  };
  for (const id of ["con", "nul", "com1", "lpt9"]) check(`id ${id}`, passes({}, 1, `${id}0`), passes({}, 1, id));
  check("version length", passes({ version: `0.0.1-${"a".repeat(58)}` }), passes({ version: `0.0.1-${"a".repeat(59)}` }));
  check("dot at the end of a version", passes({ version: "0.0.1-a.b" }), passes({ version: "0.0.1-a." }));
  check("versions", passes({}, 1023), passes({}, 1024));
  const assets = { ...code, kind: "assets" };
  check("layers", passes({ layers: [code, ...Array(62).fill(assets)] }), passes({ layers: [code, ...Array(63).fill(assets)] }));
  const urls = (n: number, u = url) => ({ layers: [{ ...code, urls: Array(n).fill(u) }] });
  check("urls", passes(urls(7)), passes(urls(8)));
  check("port", passes(urls(1)), passes(urls(1, url.replace(".com", ".com:443"))));
  const tag = (t: string) => ({ layers: [code, { ...clot, urls: [clotUrl(t)] }] });
  check("clot tag", passes(tag("a_1+b-2")), passes(tag("a!")));
  check("mods in a pack", packPasses(1023), packPasses(1024));
  expect(wrong).toEqual([]);
});

describe("signature shader validation", () => {
  const makeSig = (overrides: Record<string, unknown> = {}) => ({
    schema: 1,
    id: "solstice",
    name: "Solstice",
    summary: "Photoreal HDR flagship with physical sky and crisp water.",
    kind: "signature",
    owners: ["Hona"],
    author: "MarrowMC",
    official: true,
    license: "MIT",
    requires: "bloodstream",
    latest: "0.0.2",
    preset: 31,
    category: "Photoreal",
    before: "https://marrowmc.com/media/bs-v2-van-s1-day.webp",
    after: "https://marrowmc.com/media/bs-v2-solstice.webp",
    about: ["First paragraph.", "Second paragraph."],
    ...overrides,
  });
  const bsVers = new Set(["0.0.1", "0.0.2"]);

  test("accepts a valid kind: signature entry without versions or params", () => {
    const errs: string[] = [];
    validateShader(makeSig(), "solstice", errs, bsVers);
    expect(errs).toEqual([]);
  });

  test("rejects versions, params, non-official, unknown fields, and bad latest/about/preset", () => {
    const badCases: Array<Record<string, unknown>> = [
      { official: false },
      { versions: [] },
      { params: { warmth: 0.1 } },
      { layers: [] },
      { extra: true },
      { latest: "not-semver" },
      { latest: "0.9.0" },
      { latest: undefined },
      { preset: -1 },
      { preset: 1.5 },
      { preset: 70000 },
      { category: "" },
      { about: [] },
      { about: ["bad\nline"] },
      { about: ["x".repeat(501)] },
      { about: Array(9).fill("ok") },
      { before: "http://marrowmc.com/a.webp" },
      { after: "javascript:alert(1)" },
      { requires: "other" },
    ];
    for (const overrides of badCases) {
      const errs: string[] = [];
      validateShader(makeSig(overrides), "solstice", errs, bsVers);
      expect(errs.length).toBeGreaterThan(0);
    }
  });
});

describe("verifyFeedDir", () => {
  function makeValidFeed(): string {
    const dir = mkdtempSync(join(tmpdir(), "marrow-verify-feed-"));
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
        shaders: [
          { id: "amber-dusk", kind: "look", latest: "0.0.1" },
          { id: "solstice", kind: "signature", latest: "0.0.2", about: ["Flagship."] },
        ],
      })
    );
    writeFileSync(join(dir, "runtime.json"), JSON.stringify({ schema: 1, mc: "26.4.1" }));
    writeFileSync(join(dir, "mods", "demo.json"), JSON.stringify({ schema: 1, id: "demo" }));
    writeFileSync(join(dir, "packs", "starter.json"), JSON.stringify({ schema: 1, id: "starter" }));
    writeFileSync(join(dir, "shaders", "amber-dusk.json"), JSON.stringify({ schema: 1, id: "amber-dusk", kind: "look" }));
    writeFileSync(join(dir, "shaders", "solstice.json"), JSON.stringify({ schema: 1, id: "solstice", kind: "signature", latest: "0.0.2" }));
    return dir;
  }

  test("accepts a clean /registry/v1/ output tree including signature shaders", () => {
    const dir = makeValidFeed();
    try {
      const res = verifyFeedDir(dir);
      expect(res.ok).toBe(true);
      expect(res.fileCount).toBe(6);
      expect(res.errors).toEqual([]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("rejects unexpected files, dirs, bad JSON, empty mods, orphans, bad signature shaders, missing runtime, and oversized files", () => {
    const mutateAndCheck = (mutate: (dir: string) => void, needle: string) => {
      const dir = makeValidFeed();
      try {
        mutate(dir);
        const res = verifyFeedDir(dir);
        expect(res.ok).toBe(false);
        expect(res.errors.join("\n")).toContain(needle);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    };

    mutateAndCheck((d) => writeFileSync(join(d, "index.html"), "<p>no</p>"), "allowlist");
    mutateAndCheck((d) => writeFileSync(join(d, "mods", "Bad.json"), '{"schema":1}'), "allowlist");
    mutateAndCheck((d) => mkdirSync(join(d, "extra")), "unexpected directory");
    mutateAndCheck((d) => writeFileSync(join(d, "mods", "demo.json"), ""), "empty");
    mutateAndCheck((d) => writeFileSync(join(d, "mods", "demo.json"), "{bad"), "invalid JSON");
    mutateAndCheck((d) => writeFileSync(join(d, "mods", "demo.json"), '{"schema":2,"id":"demo"}'), "schema must be 1");
    mutateAndCheck((d) => writeFileSync(join(d, "mods", "demo.json"), '{"schema":1,"id":"other"}'), "does not match filename");
    mutateAndCheck((d) => writeFileSync(join(d, "mods", "orphan.json"), '{"schema":1,"id":"orphan"}'), "orphan file");
    mutateAndCheck((d) => rmSync(join(d, "mods", "demo.json")), "missing mods/demo.json");
    mutateAndCheck((d) => rmSync(join(d, "runtime.json")), "runtime.json: missing");
    mutateAndCheck(
      (d) =>
        writeFileSync(
          join(d, "shaders", "solstice.json"),
          JSON.stringify({ schema: 1, id: "solstice", kind: "signature", latest: "0.0.2", versions: [] })
        ),
      "must not include versions or params"
    );
    mutateAndCheck(
      (d) => writeFileSync(join(d, "index.json"), JSON.stringify({ schema: 1, mc: "26.4.1", mods: [], packs: [], shaders: [] })),
      "non-empty array"
    );
    mutateAndCheck(
      (d) => writeFileSync(join(d, "mods", "demo.json"), " ".repeat(MAX_FEED_FILE_BYTES + 1)),
      "exceeds"
    );
    mutateAndCheck(
      (d) =>
        writeFileSync(
          join(d, "mods", "demo.json"),
          JSON.stringify({ schema: 1, id: "demo", category: "utility", categories: [] })
        ),
      "categories must be a non-empty array"
    );
    mutateAndCheck(
      (d) =>
        writeFileSync(
          join(d, "mods", "demo.json"),
          JSON.stringify({ schema: 1, id: "demo", category: "utility", categories: ["utility", "utility"] })
        ),
      "categories must not contain duplicates"
    );
    mutateAndCheck(
      (d) =>
        writeFileSync(
          join(d, "mods", "demo.json"),
          JSON.stringify({ schema: 1, id: "demo", category: "utility", categories: ["tech", "utility"] })
        ),
      "must list primary category 'utility' first"
    );
    mutateAndCheck(
      (d) =>
        writeFileSync(
          join(d, "mods", "demo.json"),
          JSON.stringify({ schema: 1, id: "demo", mc_versions: ["26.4.1", "26.4.1"] })
        ),
      "mc_versions must not contain duplicates"
    );
    mutateAndCheck(
      (d) =>
        writeFileSync(
          join(d, "mods", "demo.json"),
          JSON.stringify({ schema: 1, id: "demo", mc_versions: [""] })
        ),
      "mc_versions must be an array of non-empty strings"
    );

    const taggedDir = makeValidFeed();
    try {
      const idx = JSON.parse(readFileSync(join(taggedDir, "index.json"), "utf8"));
      idx.mods[0] = { id: "demo", category: "utility", categories: ["utility", "tech"], mc_versions: ["27.1", "26.4.1"] };
      writeFileSync(join(taggedDir, "index.json"), JSON.stringify(idx));
      writeFileSync(
        join(taggedDir, "mods", "demo.json"),
        JSON.stringify({ schema: 1, id: "demo", category: "utility", categories: ["utility", "tech"], mc_versions: ["27.1", "26.4.1"] })
      );
      expect(verifyFeedDir(taggedDir).ok).toBe(true);
    } finally {
      rmSync(taggedDir, { recursive: true, force: true });
    }

    // Symlink rejection (skip cleanly on Windows if EPERM without Developer Mode).
    const dir = makeValidFeed();
    try {
      let created = false;
      try {
        symlinkSync(join(dir, "runtime.json"), join(dir, "mods", "link.json"));
        created = true;
      } catch (e: any) {
        if (e?.code !== "EPERM") throw e;
      }
      if (created) {
        const res = verifyFeedDir(dir);
        expect(res.ok).toBe(false);
        expect(res.errors.join("\n")).toContain("symlink");
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("versions[].deps validation and manifest cross-check (#106)", () => {
  test("validates dep IDs and SemVer requirement strings strictly", () => {
    expect(isSdkDepId("marrow/kits/vanilla")).toBe(true);
    expect(isSdkDepId("marrow/kits/studio")).toBe(true);
    expect(isSdkDepId("marrow/../evil")).toBe(false);
    expect(isSdkDepId("marrow/")).toBe(false);
    expect(isSdkDepId("accessories")).toBe(false);

    for (const ok of ["accessories", "beta-ui", "marrow/kits/vanilla"]) {
      expect(isValidDepId(ok)).toBe(true);
    }
    for (const bad of ["", "a", "con", "nul", "com1", "../evil", "foo/bar", "marrow/../x", "Upper", "a_b"]) {
      expect(isValidDepId(bad)).toBe(false);
    }

    for (const ok of [
      "*",
      "x",
      "1.*",
      "1.2.x",
      "0.0.1",
      "^0.0.1",
      "~1.2",
      "~1",
      "=0.1.0-alpha.1",
      ">=1.0.0, <2.0.0",
      ">= 1.0, < 2.0 || ^3.0.0",
    ]) {
      expect(isValidDepReq(ok), `expected valid req: ${ok}`).toBe(true);
    }
    for (const bad of [
      "",
      " ",
      " ^0.0.1",
      "^0.0.1 ",
      "^0.0.1\n",
      "^0.0.1\t",
      "^0.0.1 || ",
      "|| ^0.0.1",
      "^0.0.1 | ^0.0.2",
      "^0.0.1,",
      "^01.0.0",
      ">1.*",
      "::error::pwn",
      "^0.0.1%0A",
      "^0.0.1; rm -rf /",
      "$(id)",
      "https://example.com",
      "1." + "0".repeat(MAX_DEP_REQ_LEN),
    ]) {
      expect(isValidDepReq(bad), `expected invalid req: ${JSON.stringify(bad)}`).toBe(false);
    }
  });

  test("validateMod accepts valid deps and rejects malformed, unknown, duplicate, or self deps", () => {
    const known = new Set(["demo", "accessories", "jei"]);
    const okErrs: string[] = [];
    validateMod(
      makeMod([
        makeVer({
          deps: [
            { id: "accessories", req: "^0.0.1" },
            { id: "marrow/kits/vanilla", req: "^0.1.0" },
          ],
        }),
      ]),
      "demo",
      okErrs,
      known
    );
    expect(okErrs).toEqual([]);

    const cases: Array<[unknown, string]> = [
      ["accessories", "must be an array"],
      [[null], "must be an { id, req } object"],
      [[{ id: "accessories", req: "^0.0.1", url: "https://evil.example/a" }], "unknown field"],
      [[{ id: "../evil", req: "^0.0.1" }], "invalid dependency id"],
      [[{ id: "demo", req: "^0.0.1" }], "cannot depend on itself"],
      [
        [
          { id: "accessories", req: "^0.0.1" },
          { id: "accessories", req: "^0.0.2" },
        ],
        "duplicate dependency",
      ],
      [[{ id: "missingmod", req: "^0.0.1" }], "references unknown mod"],
      [[{ id: "accessories", req: "^0.0.1\n::error::x" }], "invalid dependency req"],
      [Array.from({ length: MAX_MOD_DEPS + 1 }, (_, i) => ({ id: `dep-${i}`, req: "*" })), `at most ${MAX_MOD_DEPS}`],
    ];
    for (const [deps, snippet] of cases) {
      const errs: string[] = [];
      validateMod(makeMod([makeVer({ deps })]), "demo", errs, known);
      expect(errs.join("\n"), `deps=${JSON.stringify(deps)}`).toContain(snippet);
    }
  });

  test("validateModDepsGraph allows DAGs/diamonds and catches cycles on latest non-yanked versions", () => {
    const dagErrs: string[] = [];
    validateModDepsGraph(
      [
        { id: "app", versions: [{ version: "0.0.1", deps: [{ id: "left", req: "*" }, { id: "right", req: "*" }] }] },
        { id: "left", versions: [{ version: "0.0.1", deps: [{ id: "base", req: "*" }] }] },
        { id: "right", versions: [{ version: "0.0.1", deps: [{ id: "base", req: "*" }, { id: "marrow/kits/vanilla", req: "*" }] }] },
        { id: "base", versions: [{ version: "0.0.1" }] },
      ],
      dagErrs
    );
    expect(dagErrs).toEqual([]);

    const cycErrs: string[] = [];
    validateModDepsGraph(
      [
        { id: "alpha", versions: [{ version: "0.0.1", deps: [{ id: "beta", req: "^0.0.1" }] }] },
        { id: "beta", versions: [{ version: "0.0.1", deps: [{ id: "gamma", req: "^0.0.1" }] }] },
        { id: "gamma", versions: [{ version: "0.0.1", deps: [{ id: "alpha", req: "^0.0.1" }] }] },
      ],
      cycErrs
    );
    expect(cycErrs).toHaveLength(1);
    expect(cycErrs[0]).toContain("alpha -> beta -> gamma -> alpha");

    // Superseded and yanked versions do not create false-positive cycles.
    const oldErrs: string[] = [];
    validateModDepsGraph(
      [
        {
          id: "alpha",
          versions: [
            { version: "0.0.1", deps: [{ id: "beta", req: "*" }] },
            { version: "0.0.2", deps: [] },
            { version: "0.0.3", yanked: true, deps: [{ id: "beta", req: "*" }] },
          ],
        },
        { id: "beta", versions: [{ version: "0.0.1", deps: [{ id: "alpha", req: "*" }] }] },
      ],
      oldErrs
    );
    expect(oldErrs).toEqual([]);
  });

  test("verifyCodeArchive cross-checks external required deps against marrow.blood", () => {
    const modManifest = `Mod {
      id: "artifacts"
      version: "0.0.2"
      side: .Both
      mc: ["26.4.1"]
      caps: []
      deps: [
        Dep { id: "marrow/kits/vanilla", req: "^0.1.0" },
        Dep { id: "accessories", req: "^0.0.1" },
        "helper",
      ]
      optional_deps: [Dep { id: "jei", req: "^0.0.5" }]
    }`;
    const pkg = 'Package { name: "artifacts" caps: [] unloaded: ["marrow.blood"] }';
    const zip = makeZip([
      { name: "marrow.blood", data: modManifest },
      { name: "package.blood", data: pkg },
    ]);

    expect(
      verifyCodeArchive(zip, {
        id: "artifacts",
        version: "0.0.2",
        deps: [
          { id: "accessories", req: "^0.0.1" },
          { id: "helper", req: "*" },
        ],
      })
    ).toEqual([]);

    const missing = verifyCodeArchive(zip, { id: "artifacts", version: "0.0.2", deps: [] }).join("\n");
    expect(missing).toContain("marrow.blood deps mismatch");
    expect(missing).toContain("missing from entry");
    expect(missing).toContain("accessories (^0.0.1)");
    expect(missing).toContain("helper (*)");
    expect(missing).not.toContain("marrow/kits/vanilla");

    const wrong = verifyCodeArchive(zip, {
      id: "artifacts",
      version: "0.0.2",
      deps: [
        { id: "accessories", req: "^0.0.2" },
        { id: "helper", req: "*" },
        { id: "extra", req: "^1.0.0" },
      ],
    }).join("\n");
    expect(wrong).toContain("extra in entry: [extra (^1.0.0)]");
    expect(wrong).toContain("req mismatch: [accessories (entry '^0.0.2', archive '^0.0.1')]");

    // Pack archive excludes bundled mods/<dir>/marrow.blood sub-mods, but catches unbundled deps.
    const packZip = makeZip([
      {
        name: "marrow.blood",
        data: 'Pack { id: "suite", version: "0.0.1", side: .Both, mc: ["26.4.1"], caps: [], deps: ["alpha"] }',
      },
      {
        name: "mods/alpha/marrow.blood",
        data: 'Mod { id: "alpha", version: "0.0.1", side: .Both, mc: ["26.4.1"], caps: [] }',
      },
      { name: "mods/alpha/package.blood", data: 'Package { name: "alpha" caps: [] }' },
    ]);
    expect(verifyCodeArchive(packZip, { id: "suite", version: "0.0.1", deps: [] })).toEqual([]);

    const packExtZip = makeZip([
      {
        name: "marrow.blood",
        data: 'Pack { id: "suite", version: "0.0.1", side: .Both, mc: ["26.4.1"], caps: [], deps: ["alpha"] }',
      },
      {
        name: "mods/alpha/marrow.blood",
        data: 'Mod { id: "alpha", version: "0.0.1", side: .Both, mc: ["26.4.1"], caps: [], deps: [Dep { id: "accessories", req: "^0.0.1" }] }',
      },
      { name: "mods/alpha/package.blood", data: 'Package { name: "alpha" caps: [] }' },
    ]);
    expect(verifyCodeArchive(packExtZip, { id: "suite", version: "0.0.1", deps: [] }).join("\n")).toContain(
      "accessories (^0.0.1)"
    );
    expect(
      verifyCodeArchive(packExtZip, {
        id: "suite",
        version: "0.0.1",
        deps: [{ id: "accessories", req: "^0.0.1" }],
      })
    ).toEqual([]);
  });
});

describe("release notes warnings and published notes edits (#114)", () => {
  test("detects schema hashes, 0x hex values, post-v tags, and commit SHAs without duplicates", () => {
    expect(
      findReleaseNotesBuildDetails(
        "Requires Marrow v0.3.8+ (post-v0.3.7 main 94aee11e+, SDK_SCHEMA_HASH 0x64A2ADAA27C2D0CB)."
      )
    ).toEqual(["SDK_SCHEMA_HASH", "0x64A2ADAA27C2D0CB", "post-v0.3.7", "main 94aee11e"]);

    expect(findReleaseNotesBuildDetails("Built against ABI_SCHEMA_HASH and sdk_schema_hash.")).toEqual([
      "ABI_SCHEMA_HASH",
      "sdk_schema_hash",
    ]);
    expect(findReleaseNotesBuildDetails("Hex 0x123456 and 0xdeadbeef and 0x64a2adaa27c2d0cb.")).toEqual([
      "0x123456",
      "0xdeadbeef",
      "0x64a2adaa27c2d0cb",
    ]);
    expect(findReleaseNotesBuildDetails("Tracks post-v1.2.3 main 47465913+ and commit deadbeef.")).toEqual([
      "post-v1.2.3",
      "commit deadbeef",
      "main 47465913",
    ]);
    expect(findReleaseNotesBuildDetails("Port of Artifacts 15.1.3 (4b67278d), commit 47465913.")).toEqual([
      "commit 47465913",
      "4b67278d",
    ]);
    const sha40 = "94aee11e".repeat(5);
    expect(findReleaseNotesBuildDetails(`Short a1b2c3d and full ${sha40}.`)).toEqual(["a1b2c3d", sha40]);
    expect(findReleaseNotesBuildDetails("Upstream repo@8fa168a6 and 1.0.0+31f3a1bd.")).toEqual([
      "8fa168a6",
      "31f3a1bd",
    ]);
  });

  test("avoids false positives on normal words, versions, numbers, and short hex", () => {
    const clean = [
      "Initial unofficial Marrow port of Accessories 1.4.3-beta for Minecraft 26.4.1.",
      "Supports v3.106.0+26.4.1, v22.0.0-rc.3, 26.4_neo-17.0.1, 0.15.0+mc26.4, and 5.3.0-mc.26.4.1.",
      "Adds a cozy cafe, stone facade, and fixes a defaced or effaced main defaced banner.",
      "Standalone deadbeef has no digits, and 1000000 FE or 20261226 has no hex letters.",
      "Short hex like 0x10, 0xFFFF, 0x12345, a1b2c3, grid 10x200000, and color #ff00aa11 are ignored.",
      "First post-release patch for Marrow v0.3.9 with 1.0.0-alpha.1 and 1.0.0-beta123.",
      `Too long for a git SHA: ${"a1".repeat(20)}b.`,
    ];
    for (const text of clean) {
      expect(findReleaseNotesBuildDetails(text)).toEqual([]);
    }
  });

  test("emits non-fatal warnings on mod, pack, and shader notes and rejects non-string notes", () => {
    const modErrs: string[] = [];
    const modWarns: string[] = [];
    validateMod(
      makeMod([makeVer({ notes: "Initial port (post-v0.3.8 main 8fa168a6+, SDK_SCHEMA_HASH 0x945960E9E3034B77)." })]),
      "demo",
      modErrs,
      undefined,
      modWarns
    );
    expect(modErrs).toEqual([]);
    expect(modWarns).toHaveLength(1);
    expect(modWarns[0]).toContain("mods/demo.json@0.0.1");
    expect(modWarns[0]).toContain("SDK_SCHEMA_HASH");

    const cleanErrs: string[] = [];
    const cleanWarns: string[] = [];
    validateMod(
      makeMod([
        makeVer({ notes: "Initial unofficial Marrow port of Demo 1.4.3-beta for Minecraft 26.4.1." }),
        makeVer({ version: "0.0.2" }),
      ]),
      "demo",
      cleanErrs,
      undefined,
      cleanWarns
    );
    expect(cleanErrs).toEqual([]);
    expect(cleanWarns).toEqual([]);

    const packErrs: string[] = [];
    const packWarns: string[] = [];
    validatePack(
      {
        schema: 1,
        id: "demo-pack",
        name: "Demo Pack",
        summary: "A small demo pack for validator tests.",
        owners: ["alice"],
        author: "Alice",
        official: false,
        mc: "26.4.1",
        versions: [
          {
            version: "0.0.1",
            released: "2026-12-24",
            notes: "Built from commit 94aee11e.",
            mods: [{ id: "demo", version: "0.0.1" }],
          },
        ],
      },
      "demo-pack",
      new Set(["demo"]),
      new Set(),
      packErrs,
      undefined,
      packWarns
    );
    expect(packErrs).toEqual([]);
    expect(packWarns).toHaveLength(1);
    expect(packWarns[0]).toContain("packs/demo-pack.json@0.0.1");

    const shaderErrs: string[] = [];
    const shaderWarns: string[] = [];
    validateShader(
      {
        schema: 1,
        id: "warm-look",
        name: "Warm Look",
        summary: "A warm native Bloodstream Look preset.",
        kind: "look",
        owners: ["alice"],
        author: "Alice",
        official: false,
        license: "MIT",
        requires: "bloodstream",
        versions: [
          {
            version: "0.0.1",
            released: "2026-12-24",
            notes: "Tuned for 0x64A2ADAA27C2D0CB.",
            params: { warmth: 0.1 },
          },
        ],
      },
      "warm-look",
      shaderErrs,
      undefined,
      shaderWarns
    );
    expect(shaderErrs).toEqual([]);
    expect(shaderWarns).toHaveLength(1);
    expect(shaderWarns[0]).toContain("shaders/warm-look.json@0.0.1");

    for (const bad of [null, 123, true, ["line"], { text: "hi" }]) {
      const errs: string[] = [];
      const warns: string[] = [];
      validateReleaseNotes(bad, "mods/demo.json@0.0.1", errs, warns);
      expect(errs).toEqual(["mods/demo.json@0.0.1: notes must be a string"]);
      expect(warns).toEqual([]);
    }
  });

  test("allows editing published version notes with manual review while locking artifact and contract fields", () => {
    const clotLayer = {
      kind: "clot-linux-x86_64",
      blake3: "b".repeat(64),
      size: 256,
      sdk_schema_hash: "0x8609CD4896C848AF",
      bmod_abi: 4,
      sdk_op_counts: [1, 2, 3],
      marrow_version: "0.3.8",
      urls: ["https://github.com/MarrowMC/registry/releases/download/clot-demo-0.0.1/demo.clot"],
    };
    const baseVer = makeVer({
      notes: "Initial port (SDK_SCHEMA_HASH 0x8609CD4896C848AF).",
      caps: ["Hud"],
      deps: [{ id: "echo", req: "^0.0.1" }],
      sdk_schema_hash: "0x8609CD4896C848AF",
      layers: [...makeVer().layers, clotLayer],
    });
    const prev = makeMod([baseVer]);

    const editedNotesVer = { ...baseVer, notes: "Initial unofficial Marrow port of Demo 1.0.0." };
    const verDiff = diffPublishedModVersion(baseVer, editedNotesVer, "mods/demo.json", "0.0.1");
    expect(verDiff.errors).toEqual([]);
    expect(verDiff.touchedNotes).toBe(true);
    expect(verDiff.touchedClotOrSchema).toBe(false);

    const modDiff = evaluateModDiff(prev, makeMod([editedNotesVer]), "mods/demo.json", "alice");
    expect(modDiff.errors).toEqual([]);
    expect(modDiff.autoMerge).toBe(false);
    expect(modDiff.reason).toContain("manual review required");

    // Appending a new source-only version without changing published notes stays auto-merge eligible.
    const nextVer = makeVer({ version: "0.0.2", caps: ["Hud"], notes: "Adds a dark mode toggle." });
    const appendDiff = evaluateModDiff(prev, makeMod([baseVer, nextVer]), "mods/demo.json", "alice");
    expect(appendDiff.errors).toEqual([]);
    expect(appendDiff.autoMerge).toBe(true);

    // Every artifact and contract field remains strictly immutable, even when notes also change.
    const forbiddenEdits = [
      { ...editedNotesVer, mc: "26.4.2" },
      { ...editedNotesVer, released: "2026-12-25" },
      { ...editedNotesVer, caps: [] },
      { ...editedNotesVer, deps: [{ id: "echo", req: "^0.0.2" }] },
      { ...editedNotesVer, needs_pc_access: true },
      { ...editedNotesVer, sdk_schema_hash: "0xCB01C6DB2DD78A1C" },
      { ...editedNotesVer, version: "0.0.9" },
      { ...editedNotesVer, layers: [{ ...baseVer.layers[0], blake3: "c".repeat(64) }, clotLayer] },
      { ...editedNotesVer, layers: [{ ...baseVer.layers[0], size: 129 }, clotLayer] },
      {
        ...editedNotesVer,
        layers: [
          { ...baseVer.layers[0], urls: ["https://github.com/alice/demo/releases/download/v0.0.1/other.marrow"] },
          clotLayer,
        ],
      },
      { ...editedNotesVer, layers: [baseVer.layers[0], { ...clotLayer, bmod_abi: 5 }] },
      { ...editedNotesVer, layers: [baseVer.layers[0], { ...clotLayer, sdk_op_counts: [1, 2, 4] }] },
      { ...editedNotesVer, layers: [baseVer.layers[0], { ...clotLayer, marrow_version: "0.3.9" }] },
      { ...editedNotesVer, layers: [baseVer.layers[0]] },
      { ...editedNotesVer, layers: [clotLayer, baseVer.layers[0]] },
    ];
    for (const mutated of forbiddenEdits) {
      const d = evaluateModDiff(prev, makeMod([mutated]), "mods/demo.json", "alice");
      expect(d.errors.length).toBeGreaterThan(0);
      expect(d.autoMerge).toBe(false);
    }
  });

  test("CLI keeps --json stdout clean and emits ::warning:: under GITHUB_ACTIONS", () => {
    const dir = mkdtempSync(join(tmpdir(), "marrow-reg-notes-"));
    const script = join(import.meta.dir, "validate.ts");
    try {
      mkdirSync(join(dir, "mods"));
      const mod = makeMod([makeVer({ notes: "Initial port (SDK_SCHEMA_HASH 0x64A2ADAA27C2D0CB)." })]);
      writeFileSync(join(dir, "mods", "demo.json"), JSON.stringify(mod, null, 2));

      const jsonRun = Bun.spawnSync([process.execPath, script, "--json"], {
        cwd: dir,
        env: { ...process.env, GITHUB_ACTIONS: "true" },
      });
      expect(jsonRun.exitCode).toBe(0);
      const parsed = JSON.parse(jsonRun.stdout.toString("utf8"));
      expect(parsed.ok).toBe(true);
      expect(parsed.errors).toEqual([]);
      expect(parsed.warnings).toHaveLength(1);
      expect(parsed.warnings[0]).toContain("SDK_SCHEMA_HASH");

      const ghaRun = Bun.spawnSync([process.execPath, script], {
        cwd: dir,
        env: { ...process.env, GITHUB_ACTIONS: "true" },
      });
      expect(ghaRun.exitCode).toBe(0);
      expect(ghaRun.stdout.toString("utf8")).toContain("::warning::mods/demo.json@0.0.1:");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("ZIP entry-count limits by layer kind (#130)", () => {
  function makeEocdWithCount(count: number): Uint8Array {
    const buf = new Uint8Array(22);
    const dv = new DataView(buf.buffer);
    dv.setUint32(0, 0x06054b50, true);
    dv.setUint16(8, count, true);
    dv.setUint16(10, count, true);
    return buf;
  }

  function makeEmptyEntriesZip(
    count: number,
    opts: { prefix?: string; ext?: string; seed?: Array<{ name: string; data: string }> } = {}
  ): Uint8Array {
    const enc = new TextEncoder();
    const prefix = opts.prefix ?? "assets/demo/f";
    const ext = opts.ext ?? ".png";
    const seed = opts.seed ?? [];
    if (count < seed.length) throw new Error("count must be >= seed.length");

    const seedBytes = seed.map((s) => {
      const name = enc.encode(s.name);
      const data = enc.encode(s.data);
      return { name, data, crc: crc32(data) };
    });
    const genCount = count - seed.length;
    const genNameLen = prefix.length + 5 + ext.length;

    let localTotal = 0;
    let cdTotal = 0;
    for (const s of seedBytes) {
      localTotal += 30 + s.name.length + s.data.length;
      cdTotal += 46 + s.name.length;
    }
    localTotal += genCount * (30 + genNameLen);
    cdTotal += genCount * (46 + genNameLen);

    const out = new Uint8Array(localTotal + cdTotal + 22);
    const dv = new DataView(out.buffer);
    let lPos = 0;
    let cPos = localTotal;

    const writeEntry = (name: Uint8Array, data: Uint8Array, crc: number): void => {
      const lfhOff = lPos;
      dv.setUint32(lPos, 0x04034b50, true);
      dv.setUint16(lPos + 4, 20, true);
      dv.setUint32(lPos + 14, crc, true);
      dv.setUint32(lPos + 18, data.length, true);
      dv.setUint32(lPos + 22, data.length, true);
      dv.setUint16(lPos + 26, name.length, true);
      out.set(name, lPos + 30);
      if (data.length > 0) out.set(data, lPos + 30 + name.length);
      lPos += 30 + name.length + data.length;

      dv.setUint32(cPos, 0x02014b50, true);
      dv.setUint16(cPos + 4, 20, true);
      dv.setUint16(cPos + 6, 20, true);
      dv.setUint32(cPos + 16, crc, true);
      dv.setUint32(cPos + 20, data.length, true);
      dv.setUint32(cPos + 24, data.length, true);
      dv.setUint16(cPos + 28, name.length, true);
      dv.setUint32(cPos + 38, (0o100644 << 16) >>> 0, true);
      dv.setUint32(cPos + 42, lfhOff, true);
      out.set(name, cPos + 46);
      cPos += 46 + name.length;
    };

    for (const s of seedBytes) writeEntry(s.name, s.data, s.crc);

    const empty = new Uint8Array(0);
    const nameBuf = enc.encode(`${prefix}00000${ext}`);
    const digitOff = prefix.length;
    for (let i = 0; i < genCount; i++) {
      let n = i;
      for (let d = 4; d >= 0; d--) {
        nameBuf[digitOff + d] = 48 + (n % 10);
        n = Math.floor(n / 10);
      }
      writeEntry(nameBuf, empty, 0);
    }

    dv.setUint32(cPos, 0x06054b50, true);
    dv.setUint16(cPos + 8, count, true);
    dv.setUint16(cPos + 10, count, true);
    dv.setUint32(cPos + 12, cdTotal, true);
    dv.setUint32(cPos + 16, localTotal, true);
    return out;
  }

  test("maps layer kinds to Marrow archive.blood entry caps", () => {
    expect(MAX_CODE_ZIP_ENTRIES).toBe(4096);
    expect(MAX_ZIP_ENTRIES).toBe(16384);
    expect(MAX_ASSETS_ZIP_ENTRIES).toBe(65534);
    expect(maxZipEntriesForLayer("code")).toBe(4096);
    expect(maxZipEntriesForLayer("assets")).toBe(65534);
    for (const kind of ["lang", "audio", "overrides", "shader", "unknown"]) {
      expect(maxZipEntriesForLayer(kind)).toBe(16384);
    }
  });

  test("caps code archives at 4096 entries", () => {
    const codeAtCap = makeEmptyEntriesZip(MAX_CODE_ZIP_ENTRIES, {
      prefix: "src/m",
      ext: ".blood",
      seed: [
        { name: "marrow.blood", data: VALID_MANIFEST },
        { name: "package.blood", data: VALID_PKG },
      ],
    });
    expect(scanZipSafety(codeAtCap, true)).toEqual([]);
    expect(verifyCodeArchive(codeAtCap, VALID_EXPECTED)).toEqual([]);

    const overCode = makeEocdWithCount(MAX_CODE_ZIP_ENTRIES + 1);
    expect(scanZipSafety(overCode, true)).toEqual(["too many ZIP entries (4097 > 4096)"]);
    expect(verifyCodeArchive(overCode, VALID_EXPECTED)).toEqual(["too many ZIP entries (4097 > 4096)"]);
  });

  test("allows assets archives up to 65534 entries while keeping default non-code ZIPs at 16384", () => {
    const otherAtCap = makeEmptyEntriesZip(MAX_ZIP_ENTRIES);
    expect(scanZipSafety(otherAtCap, false)).toEqual([]);

    const assetsMid = makeEmptyEntriesZip(18541);
    expect(scanZipSafety(assetsMid, false)).toEqual(["too many ZIP entries (18541 > 16384)"]);
    expect(scanZipSafety(assetsMid, false, MAX_ASSETS_ZIP_ENTRIES)).toEqual([]);

    const assetsAtCap = makeEmptyEntriesZip(MAX_ASSETS_ZIP_ENTRIES);
    expect(scanZipSafety(assetsAtCap, false, MAX_ASSETS_ZIP_ENTRIES)).toEqual([]);

    expect(scanZipSafety(makeEocdWithCount(MAX_ZIP_ENTRIES + 1), false)).toEqual([
      "too many ZIP entries (16385 > 16384)",
    ]);
    // 65535 is the ZIP64 0xffff sentinel count.
    expect(scanZipSafety(makeEocdWithCount(0xffff), false, MAX_ASSETS_ZIP_ENTRIES)).toEqual([
      "too many ZIP entries (65535 > 65534)",
    ]);
  });

  test("fetchAndVerifyLayer applies per-kind entry limits", async () => {
    const zip16385 = makeEmptyEntriesZip(MAX_ZIP_ENTRIES + 1);
    const makeFetch = (bytes: Uint8Array) =>
      (async () => new Response(bytes, { status: 200 })) as unknown as typeof fetch;

    const assetsErrs: string[] = [];
    await fetchAndVerifyLayer(
      {
        kind: "assets",
        blake3: blake3Hex(zip16385),
        size: zip16385.length,
        urls: ["https://github.com/alice/demo/releases/download/v0.0.1/demo-assets.zip"],
      },
      "mods/demo.json@0.0.1",
      assetsErrs,
      { fetchOptions: { fetchFn: makeFetch(zip16385), retryDelaysMs: [] } }
    );
    expect(assetsErrs).toEqual([]);

    const overAssets = makeEocdWithCount(MAX_ASSETS_ZIP_ENTRIES + 1);
    const overAssetsErrs: string[] = [];
    await fetchAndVerifyLayer(
      {
        kind: "assets",
        blake3: blake3Hex(overAssets),
        size: overAssets.length,
        urls: ["https://github.com/alice/demo/releases/download/v0.0.1/demo-assets.zip"],
      },
      "mods/demo.json@0.0.1",
      overAssetsErrs,
      { fetchOptions: { fetchFn: makeFetch(overAssets), retryDelaysMs: [] } }
    );
    expect(overAssetsErrs).toEqual(["mods/demo.json@0.0.1: too many ZIP entries (65535 > 65534)"]);

    for (const kind of ["lang", "audio", "overrides"]) {
      const errs: string[] = [];
      await fetchAndVerifyLayer(
        {
          kind,
          blake3: blake3Hex(zip16385),
          size: zip16385.length,
          urls: [`https://github.com/alice/demo/releases/download/v0.0.1/demo-${kind}.zip`],
        },
        "mods/demo.json@0.0.1",
        errs,
        { fetchOptions: { fetchFn: makeFetch(zip16385), retryDelaysMs: [] } }
      );
      expect(errs).toEqual(["mods/demo.json@0.0.1: too many ZIP entries (16385 > 16384)"]);
    }

    const overCode = makeEocdWithCount(MAX_CODE_ZIP_ENTRIES + 1);
    const codeErrs: string[] = [];
    await fetchAndVerifyLayer(
      {
        kind: "code",
        blake3: blake3Hex(overCode),
        size: overCode.length,
        urls: ["https://github.com/alice/demo/releases/download/v0.0.1/demo-0.0.1.marrow"],
      },
      "mods/demo.json@0.0.1",
      codeErrs,
      { fetchOptions: { fetchFn: makeFetch(overCode), retryDelaysMs: [] } }
    );
    expect(codeErrs).toEqual(["mods/demo.json@0.0.1: too many ZIP entries (4097 > 4096)"]);
  });
});

describe("non-empty versions and first-version auto-merge guard (#153)", () => {
  const makeDemoPack = (versions: any[]) => ({
    schema: 1,
    id: "demo-pack",
    name: "Demo Pack",
    summary: "A small demo pack for validator tests.",
    owners: ["alice"],
    author: "Alice",
    official: false,
    mc: "26.4.1",
    versions,
  });

  test("rejects empty or non-array versions in validateMod and validatePack", () => {
    for (const bad of [[], null, undefined, "0.0.1", {}]) {
      const modErrs: string[] = [];
      validateMod(makeMod(bad as any), "demo", modErrs);
      expect(modErrs).toContain("mods/demo.json: versions must be a non-empty array");

      const packErrs: string[] = [];
      validatePack(makeDemoPack(bad as any), "demo-pack", new Set(["demo"]), new Set(), packErrs);
      expect(packErrs).toContain("packs/demo-pack.json: versions must be a non-empty array");
    }
  });

  test("evaluateModDiff forces manual review when prev has no published versions", () => {
    const firstVer = makeVer({ version: "0.0.1", caps: [] });
    for (const prevVersions of [[], undefined]) {
      const prev = makeMod(prevVersions as any);
      const cur = makeMod([firstVer]);
      const diff = evaluateModDiff(prev, cur, "mods/demo.json", "alice");
      expect(diff.errors).toEqual([]);
      expect(diff.autoMerge).toBe(false);
      expect(diff.reason).toContain("no previously published versions");
      expect(diff.layersToFetch).toHaveLength(1);
    }
  });

  test("CLI forces manual review when a pack transitions from empty versions to its first version", () => {
    const dir = mkdtempSync(join(tmpdir(), "marrow-reg-emptyver-"));
    const script = join(import.meta.dir, "validate.ts");
    const runGit = (args: string[]) => {
      const r = Bun.spawnSync(["git", ...args], {
        cwd: dir,
        env: {
          ...process.env,
          GIT_AUTHOR_NAME: "Test",
          GIT_AUTHOR_EMAIL: "test@example.com",
          GIT_COMMITTER_NAME: "Test",
          GIT_COMMITTER_EMAIL: "test@example.com",
        },
      });
      if (r.exitCode !== 0) throw new Error(`git ${args.join(" ")} failed: ${r.stderr.toString("utf8")}`);
    };
    try {
      mkdirSync(join(dir, "mods"));
      mkdirSync(join(dir, "packs"));
      writeFileSync(join(dir, "mods", "demo.json"), JSON.stringify(makeMod([makeVer()]), null, 2));
      writeFileSync(join(dir, "packs", "demo-pack.json"), JSON.stringify(makeDemoPack([]), null, 2));
      runGit(["init", "-q", "-b", "main"]);
      runGit(["add", "-A"]);
      runGit(["commit", "-q", "-m", "seed empty pack"]);

      const withFirst = makeDemoPack([
        { version: "0.0.1", released: "2026-12-26", mods: [{ id: "demo", version: "0.0.1" }] },
      ]);
      writeFileSync(join(dir, "packs", "demo-pack.json"), JSON.stringify(withFirst, null, 2));
      runGit(["add", "packs/demo-pack.json"]);
      runGit(["commit", "-q", "-m", "add first pack version"]);

      const res = Bun.spawnSync([process.execPath, script, "--base", "HEAD~1", "--author", "alice", "--json"], {
        cwd: dir,
      });
      expect(res.exitCode).toBe(0);
      const parsed = JSON.parse(res.stdout.toString("utf8"));
      expect(parsed.ok).toBe(true);
      expect(parsed.auto_merge_eligible).toBe(false);
      expect(parsed.reason).toContain("no previously published versions");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("fork auto-merge hardening (diffs, URLs, redirects, ZIPs)", () => {
  test("evaluateModDiff handles mixed-case prAuthor and blocks identity, repo, license, upstream, and un-yank changes", () => {
    const v1 = makeVer({ version: "0.0.1" });
    const v2 = makeVer({
      version: "0.0.2",
      layers: [
        {
          kind: "code",
          blake3: "b".repeat(64),
          size: 128,
          urls: ["https://github.com/Alice/Demo/releases/download/v0.0.2/demo-0.0.2.marrow"],
        },
      ],
    });
    const prev = makeMod([v1], {
      owners: ["Alice"],
      upstream: { name: "Demo", repo: "orig/demo", url: "https://github.com/orig/demo", license: "MIT" },
    });

    // Mixed-case author and case-insensitive repo URL match stay eligible.
    const okLower = evaluateModDiff(prev, { ...prev, versions: [v1, v2] }, "mods/demo.json", "alice");
    expect(okLower.errors).toEqual([]);
    expect(okLower.autoMerge).toBe(true);
    const okUpper = evaluateModDiff(prev, { ...prev, versions: [v1, v2] }, "mods/demo.json", "ALICE");
    expect(okUpper.autoMerge).toBe(true);

    // Yanking a published version stays eligible; un-yanking requires manual review.
    const yanked = { ...prev, versions: [{ ...v1, yanked: true }] };
    expect(evaluateModDiff(prev, yanked, "mods/demo.json", "Alice").autoMerge).toBe(true);
    const unyanked = evaluateModDiff(yanked, { ...prev, versions: [{ ...v1, yanked: false }] }, "mods/demo.json", "Alice");
    expect(unyanked.errors).toEqual([]);
    expect(unyanked.autoMerge).toBe(false);
    expect(unyanked.reason).toContain("un-yanks");
    const unyankedDeleted = evaluateModDiff(yanked, prev, "mods/demo.json", "Alice");
    expect(unyankedDeleted.autoMerge).toBe(false);

    // Blocked metadata mutations.
    const cases: Array<[string, Record<string, unknown>, string]> = [
      ["id", { id: "other" }, "id changed"],
      ["repo", { repo: "https://github.com/alice/other" }, "repo changed"],
      ["license", { license: "GPL-3.0-only" }, "license changed"],
      ["upstream changed", { upstream: { name: "Other" } }, "upstream attribution changed"],
      ["upstream removed", { upstream: undefined }, "upstream attribution changed"],
      ["non-array owners", { owners: "Alice" }, "owners or official flag changed"],
      ["non-string owner entry", { owners: ["Alice", 123] }, "owners or official flag changed"],
    ];
    for (const [label, patch, want] of cases) {
      const d = evaluateModDiff(prev, { ...prev, ...patch }, "mods/demo.json", "Alice");
      expect(d.autoMerge, label).toBe(false);
      expect(d.reason, label).toContain(want);
    }

    // Source layer setting marrow_version blocks auto-merge.
    const sneaky = makeVer({
      version: "0.0.2",
      layers: [{ ...v1.layers[0], marrow_version: "0.3.14" }],
    });
    expect(evaluateModDiff(prev, { ...prev, versions: [v1, sneaky] }, "mods/demo.json", "Alice").autoMerge).toBe(false);

    // Null entry in versions does not throw.
    expect(() => evaluateModDiff(prev, { ...prev, versions: [v1, null] }, "mods/demo.json", "Alice")).not.toThrow();
  });

  test("evaluateModDiff blocks new-version layer URLs outside the listed repo and new external deps", () => {
    const v1 = makeVer({ version: "0.0.1", deps: [{ id: "accessories", req: "^0.0.1" }] });
    const prev = makeMod([v1]);

    const badUrls = [
      ["https://github.com/evil/demo/releases/download/v0.0.2/demo.marrow"],
      ["https://github.com/alice/demo-evil/releases/download/v0.0.2/demo.marrow"],
      ["https://codeberg.org/alice/demo/releases/download/v0.0.2/demo.marrow"],
      ["https://github.com/alice/demo/%2e%2e/evil/demo.marrow"],
      ["https://github.com/alice/demo/../../evil/demo/demo.marrow"],
      [
        "https://github.com/alice/demo/releases/download/v0.0.2/demo.marrow",
        "https://github.com/evil/mirror/releases/download/v0.0.2/demo.marrow",
      ],
    ];
    for (const urls of badUrls) {
      const v2 = makeVer({
        version: "0.0.2",
        layers: [{ kind: "code", blake3: "b".repeat(64), size: 128, urls }],
      });
      const d = evaluateModDiff(prev, makeMod([v1, v2]), "mods/demo.json", "alice");
      expect(d.autoMerge, urls.join(",")).toBe(false);
      expect(d.reason).toContain("outside the listed repository");
    }

    // GitLab subgroup repo URL stays eligible for matching subgroup release downloads.
    const glV1 = makeVer({
      version: "0.0.1",
      layers: [{ kind: "code", blake3: "a".repeat(64), size: 128, urls: ["https://gitlab.com/grp/sub/demo/-/releases/v1/downloads/d.marrow"] }],
    });
    const glV2 = makeVer({
      version: "0.0.2",
      layers: [{ kind: "code", blake3: "b".repeat(64), size: 128, urls: ["https://gitlab.com/grp/sub/demo/-/releases/v2/downloads/d.marrow"] }],
    });
    const glPrev = makeMod([glV1], { repo: "https://gitlab.com/grp/sub/demo" });
    expect(evaluateModDiff(glPrev, { ...glPrev, versions: [glV1, glV2] }, "mods/demo.json", "alice").autoMerge).toBe(true);
    const glOther = makeVer({
      version: "0.0.2",
      layers: [{ kind: "code", blake3: "b".repeat(64), size: 128, urls: ["https://gitlab.com/grp/sub/other/-/releases/v2/downloads/d.marrow"] }],
    });
    expect(evaluateModDiff(glPrev, { ...glPrev, versions: [glV1, glOther] }, "mods/demo.json", "alice").autoMerge).toBe(false);

    // Existing external dep req bump and SDK marrow/* dep stay eligible; new external dep blocks auto-merge.
    const bumpDep = makeVer({
      version: "0.0.2",
      deps: [
        { id: "accessories", req: "^0.0.2" },
        { id: "marrow/ui", req: "^0.3.0" },
      ],
    });
    expect(evaluateModDiff(prev, makeMod([v1, bumpDep]), "mods/demo.json", "alice").autoMerge).toBe(true);

    const newDep = makeVer({
      version: "0.0.2",
      deps: [
        { id: "accessories", req: "^0.0.1" },
        { id: "earshot", req: "^0.0.1" },
      ],
    });
    const depDiff = evaluateModDiff(prev, makeMod([v1, newDep]), "mods/demo.json", "alice");
    expect(depDiff.autoMerge).toBe(false);
    expect(depDiff.reason).toContain("earshot");
  });

  test("evaluateEntryDiff hardens packs and shaders auto-merge rules", () => {
    const pv1 = { version: "0.0.1", released: "2026-12-25", allow_caps: [], mods: [{ id: "demo", version: "0.0.1" }] };
    const pack = {
      schema: 1,
      id: "demo-pack",
      name: "Demo Pack",
      summary: "A small demo pack for validator tests.",
      owners: ["Alice"],
      author: "Alice",
      official: false,
      mc: "26.4.1",
      versions: [pv1],
    };

    // Bumping an already-included mod version with mixed-case author is eligible.
    const pv2 = { ...pv1, version: "0.0.2", mods: [{ id: "demo", version: "0.0.2" }] };
    expect(evaluateEntryDiff(pack, { ...pack, versions: [pv1, pv2] }, "packs/demo-pack.json", "aLiCe").autoMerge).toBe(true);
    expect(evaluateEntryDiff(pack, { ...pack, versions: [pv1, pv2] }, "packs/demo-pack.json", "bob").autoMerge).toBe(false);

    // Adding a new mod, non-empty allow_caps, external layers, or un-yanking requires manual review.
    const addMod = { ...pv2, mods: [{ id: "demo", version: "0.0.2" }, { id: "earshot", version: "0.0.1" }] };
    const addModDiff = evaluateEntryDiff(pack, { ...pack, versions: [pv1, addMod] }, "packs/demo-pack.json", "Alice");
    expect(addModDiff.autoMerge).toBe(false);
    expect(addModDiff.reason).toContain("earshot");

    const allowCaps = { ...pv2, allow_caps: ["Fs"] };
    expect(evaluateEntryDiff(pack, { ...pack, versions: [pv1, allowCaps] }, "packs/demo-pack.json", "Alice").autoMerge).toBe(false);
    const badAllowCaps = { ...pv2, allow_caps: "Fs" };
    expect(evaluateEntryDiff(pack, { ...pack, versions: [pv1, badAllowCaps] }, "packs/demo-pack.json", "Alice").autoMerge).toBe(false);
    const withLayers = { ...pv2, layers: [] };
    expect(evaluateEntryDiff(pack, { ...pack, versions: [pv1, withLayers] }, "packs/demo-pack.json", "Alice").autoMerge).toBe(false);

    const yankedPack = { ...pack, versions: [{ ...pv1, yanked: true }] };
    expect(evaluateEntryDiff(yankedPack, pack, "packs/demo-pack.json", "Alice").autoMerge).toBe(false);

    // Repo/license/id/upstream changes require manual review for packs and shaders.
    expect(evaluateEntryDiff(pack, { ...pack, repo: "https://github.com/alice/x" }, "packs/demo-pack.json", "Alice").autoMerge).toBe(false);
    expect(evaluateEntryDiff(pack, { ...pack, license: "MIT" }, "packs/demo-pack.json", "Alice").autoMerge).toBe(false);
    expect(evaluateEntryDiff(pack, { ...pack, id: "other" }, "packs/demo-pack.json", "Alice").autoMerge).toBe(false);

    const sv1 = { version: "0.0.1", released: "2026-12-25", params: { exposure: 1.0 } };
    const sv2 = { version: "0.0.2", released: "2026-12-26", params: { exposure: 1.1 } };
    const shader = {
      schema: 1,
      id: "demo-look",
      kind: "look",
      owners: ["Alice"],
      official: false,
      license: "MIT",
      versions: [sv1],
    };
    expect(evaluateEntryDiff(shader, { ...shader, versions: [sv1, sv2] }, "shaders/demo-look.json", "alice").autoMerge).toBe(true);
    expect(evaluateEntryDiff(shader, { ...shader, license: "CC0-1.0" }, "shaders/demo-look.json", "alice").autoMerge).toBe(false);
    expect(evaluateEntryDiff(shader, { ...shader, kind: "pack" }, "shaders/demo-look.json", "alice").autoMerge).toBe(false);
    expect(
      evaluateEntryDiff({ ...shader, kind: "pack" }, { ...shader, kind: "pack", versions: [sv1, sv2] }, "shaders/demo-look.json", "alice").autoMerge
    ).toBe(false);
  });

  test("isAllowedDownloadUrl and isAllowedSourceRedirectUrl reject scheme, port, whitespace, backslash, and SSRF bypasses", () => {
    expect(isAllowedDownloadUrl("https://github.com/alice/demo/releases/download/v1/a.marrow")).toBe(true);
    expect(isAllowedDownloadUrl("https://codeberg.org/alice/demo/releases/download/v1/a.marrow")).toBe(true);
    expect(isAllowedDownloadUrl("https://gitlab.com/alice/demo/-/releases/v1/downloads/a.marrow")).toBe(true);
    for (const bad of [
      "HTTPS://github.com:443/alice/demo",
      "HTTPS://github.com:8443/alice/demo",
      "https://github.com:443/alice/demo",
      " https://github.com/alice/demo",
      "https://github.com/alice/demo\n",
      "https://github.com\\@evil.example/a",
      "https://user@github.com/alice/demo",
      "https://user:pass@github.com/alice/demo",
      "http://github.com/alice/demo",
      "https://169.254.169.254/latest/meta-data/",
      "https://objects.githubusercontent.com/a/b",
    ]) {
      expect(isAllowedDownloadUrl(bad), bad).toBe(false);
    }

    expect(isAllowedSourceRedirectUrl("https://objects.githubusercontent.com/github-production-release-asset/1/2?sig=x")).toBe(true);
    expect(isAllowedSourceRedirectUrl("https://release-assets.githubusercontent.com/a/b")).toBe(true);
    expect(isAllowedSourceRedirectUrl("https://storage.googleapis.com/gitlab-gprd-uploads/a/b")).toBe(true);
    for (const bad of [
      "http://169.254.169.254/latest/meta-data/",
      "https://169.254.169.254/latest/meta-data/",
      "https://127.0.0.1/a",
      "http://objects.githubusercontent.com/a/b",
      "https://objects.githubusercontent.com:8443/a/b",
      "https://evil.example/a.marrow",
      "https://storage.googleapis.com/evil-bucket/a.marrow",
      "https://user@objects.githubusercontent.com/a/b",
    ]) {
      expect(isAllowedSourceRedirectUrl(bad), bad).toBe(false);
    }
  });

  test("fetchAndVerifyLayer enforces manual redirect allowlist, hop cap, bounded streaming, and non-code layer isolation", async () => {
    const zip = makeZip([
      { name: "marrow.blood", data: VALID_MANIFEST, deflate: true },
      { name: "package.blood", data: VALID_PKG, deflate: true },
    ]);
    const layer = {
      kind: "code",
      blake3: blake3Hex(zip),
      size: zip.length,
      urls: ["https://github.com/G9Pedro/earshot/releases/download/v0.0.1/earshot-0.0.1.marrow"],
    };

    // Allowed CDN redirect succeeds with redirect: "manual".
    const okVisited: string[] = [];
    const okModes: string[] = [];
    const okErrs: string[] = [];
    await fetchAndVerifyLayer(layer, "mods/earshot.json@0.0.1", okErrs, {
      expectedModId: VALID_EXPECTED.id,
      expectedVersion: VALID_EXPECTED.version,
      expectedSide: VALID_EXPECTED.side,
      expectedMc: VALID_EXPECTED.mc,
      expectedCaps: VALID_EXPECTED.caps,
      expectedNeedsPcAccess: false,
      fetchOptions: {
        retryDelaysMs: [],
        fetchFn: (async (u: string, init?: RequestInit) => {
          okVisited.push(u);
          okModes.push(String(init?.redirect));
          if (okVisited.length === 1) {
            return new Response(null, {
              status: 302,
              headers: { location: "https://objects.githubusercontent.com/asset/1?sig=ok" },
            });
          }
          return new Response(zip, { status: 200 });
        }) as unknown as typeof fetch,
      },
    });
    expect(okErrs).toEqual([]);
    expect(okModes).toEqual(["manual", "manual"]);
    expect(okVisited).toHaveLength(2);

    // Disallowed redirect target is NEVER fetched.
    for (const target of ["http://169.254.169.254/latest/meta-data/", "https://evil.example/x.marrow"]) {
      const visited: string[] = [];
      const errs: string[] = [];
      await fetchAndVerifyLayer(layer, "mods/earshot.json@0.0.1", errs, {
        fetchOptions: {
          retryDelaysMs: [],
          fetchFn: (async (u: string) => {
            visited.push(u);
            return new Response(null, { status: 302, headers: { location: target } });
          }) as unknown as typeof fetch,
        },
      });
      expect(visited).toEqual([layer.urls[0]]);
      expect(errs.join("\n")).toContain("refusing redirect to disallowed URL");
    }

    // Redirect loop stops after 5 hops (6 requests max).
    let loopCalls = 0;
    const loopErrs: string[] = [];
    await fetchAndVerifyLayer(layer, "mods/earshot.json@0.0.1", loopErrs, {
      fetchOptions: {
        retryDelaysMs: [],
        fetchFn: (async () => {
          loopCalls++;
          return new Response(null, { status: 302, headers: { location: layer.urls[0] } });
        }) as unknown as typeof fetch,
      },
    });
    expect(loopCalls).toBe(6);
    expect(loopErrs.join("\n")).toContain("too many redirects");

    // Bounded stream reader cancels without reading unbounded chunks (no Content-Length).
    let pulled = 0;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulled++;
        controller.enqueue(new Uint8Array(64));
      },
    });
    const bounded = await readResponseBytesBounded(new Response(stream, { status: 200 }), 100);
    expect(bounded.ok).toBe(false);
    expect(pulled).toBeLessThanOrEqual(4);

    // Non-code layers reject .blood/.mcnt/binaries and enforce per-kind allowed prefixes.
    for (const badName of [
      "marrow.blood",
      "package.blood",
      "src/lib.blood",
      "mods/sub/marrow.blood",
      "mods/sub/readme.txt",
      "assets/demo/sneaky.blood",
      "import.bcfg",
      "Assets/demo/a.png",
      "Resourcepacks/hard/pack.mcmeta",
      "resourcepacks/hard/x.blood",
      "resourcepacks/hard/package.blood",
      "resourcepacks/hard/content.mcnt",
      "resourcepacks/hard/evil.dll",
      "resourcepacks/../marrow.blood",
      "resourcepacks/../import.bcfg",
    ]) {
      const az = makeZip([{ name: badName, data: "x" }]);
      const errs: string[] = [];
      await fetchAndVerifyLayer(
        {
          kind: "assets",
          blake3: blake3Hex(az),
          size: az.length,
          urls: ["https://github.com/alice/demo/releases/download/v0.0.1/demo-assets.zip"],
        },
        "mods/demo.json@0.0.1",
        errs,
        {
          fetchOptions: {
            retryDelaysMs: [],
            fetchFn: (async () => new Response(az, { status: 200 })) as unknown as typeof fetch,
          },
        }
      );
      expect(errs.length, badName).toBeGreaterThan(0);
    }
    const ovBlood = makeZip([{ name: "config/evil.blood", data: "x" }]);
    expect(scanZipSafety(ovBlood, false).join("\n")).toContain(".blood files are only allowed in code layers");
    const goodAssets = makeZip([
      { name: "assets/demo/icon.png", data: "png" },
      { name: "data/demo/tags/items.json", data: "{}" },
      { name: "resourcepacks/hard/pack.mcmeta", data: '{"pack":{"pack_format":1}}' },
      { name: "resourcepacks/hard/data/demo/recipe/x.json", data: "{}" },
      { name: "resourcepacks/dark/assets/demo/textures/ui.png", data: "png" },
    ]);
    expect(scanZipSafety(goodAssets, false, MAX_ASSETS_ZIP_ENTRIES, ASSET_LAYER_PREFIXES)).toEqual([]);
    const goodAssetsErrs: string[] = [];
    await fetchAndVerifyLayer(
      {
        kind: "assets",
        blake3: blake3Hex(goodAssets),
        size: goodAssets.length,
        urls: ["https://github.com/alice/demo/releases/download/v0.0.1/demo-assets.zip"],
      },
      "mods/demo.json@0.0.1",
      goodAssetsErrs,
      {
        fetchOptions: {
          retryDelaysMs: [],
          fetchFn: (async () => new Response(goodAssets, { status: 200 })) as unknown as typeof fetch,
        },
      }
    );
    expect(goodAssetsErrs).toEqual([]);

    // lang and audio layers stay scoped to assets/ and data/ (no resourcepacks/).
    const rpOnly = makeZip([{ name: "resourcepacks/hard/pack.mcmeta", data: "{}" }]);
    for (const kind of ["lang", "audio"]) {
      expect(allowedPrefixesForLayer(kind)).toEqual(["assets/", "data/"]);
      const errs: string[] = [];
      await fetchAndVerifyLayer(
        {
          kind,
          blake3: blake3Hex(rpOnly),
          size: rpOnly.length,
          urls: [`https://github.com/alice/demo/releases/download/v0.0.1/demo-${kind}.zip`],
        },
        "mods/demo.json@0.0.1",
        errs,
        {
          fetchOptions: {
            retryDelaysMs: [],
            fetchFn: (async () => new Response(rpOnly, { status: 200 })) as unknown as typeof fetch,
          },
        }
      );
      expect(errs.join("\n"), kind).toContain("disallowed path 'resourcepacks/hard/pack.mcmeta'");
    }
    expect(allowedPrefixesForLayer("assets")).toEqual(["assets/", "data/", "resourcepacks/"]);
    expect(allowedPrefixesForLayer("overrides")).toBeUndefined();
    expect(allowedPrefixesForLayer("code")).toBeUndefined();
  });

  test("findZipEocd rejects ambiguous dual EOCD and validateMod/validateShader guard duplicate code, mc, and prototype keys", () => {
    // Two valid-length EOCDs: outer at 0 (comment len 22) wrapping inner at 22 (comment len 0).
    const dual = new Uint8Array(44);
    const dv = new DataView(dual.buffer);
    dv.setUint32(0, 0x06054b50, true);
    dv.setUint16(20, 22, true);
    dv.setUint32(22, 0x06054b50, true);
    dv.setUint16(42, 0, true);
    const dualRes = findZipEocd(dual);
    expect(dualRes.ok).toBe(false);
    if (!dualRes.ok) expect(dualRes.error).toContain("ambiguous");

    // Duplicate code layer and unsafe mc strings.
    const baseVer = makeVer();
    const dupErrs: string[] = [];
    validateMod(makeMod([{ ...baseVer, layers: [baseVer.layers[0], baseVer.layers[0]] }]), "demo", dupErrs);
    expect(dupErrs.join("\n")).toContain("at most one 'code' layer");

    for (const badMc of ["--allow-host-caps", "26.4.1\n", "26.4.1 extra"]) {
      const mcErrs: string[] = [];
      validateMod(makeMod([{ ...baseVer, mc: badMc }]), "demo", mcErrs);
      expect(mcErrs.join("\n"), badMc).toContain("invalid mc version");
    }

    // Prototype keys in shader look params produce validation errors instead of throwing.
    const shErrs: string[] = [];
    validateShader(
      {
        schema: 1,
        id: "demo-look",
        name: "Demo Look",
        summary: "A small demo shader look.",
        kind: "look",
        author: "Alice",
        official: false,
        license: "MIT",
        requires: "bloodstream",
        owners: ["alice"],
        versions: [{ version: "0.0.1", released: "2026-12-26", params: { constructor: "x", toString: 1 } }],
      },
      "demo-look",
      shErrs
    );
    expect(shErrs.join("\n")).toContain("unknown look param 'constructor'");
    expect(shErrs.join("\n")).toContain("unknown look param 'toString'");
  });

  test("CLI --json returns structured ok:false on invalid JSON in a modified entry", () => {
    const dir = mkdtempSync(join(tmpdir(), "marrow-reg-badjson-"));
    const script = join(import.meta.dir, "validate.ts");
    const runGit = (args: string[]) => {
      const r = Bun.spawnSync(["git", ...args], {
        cwd: dir,
        env: {
          ...process.env,
          GIT_AUTHOR_NAME: "Test",
          GIT_AUTHOR_EMAIL: "test@example.com",
          GIT_COMMITTER_NAME: "Test",
          GIT_COMMITTER_EMAIL: "test@example.com",
        },
      });
      if (r.exitCode !== 0) throw new Error(`git ${args.join(" ")} failed: ${r.stderr.toString("utf8")}`);
    };
    try {
      mkdirSync(join(dir, "mods"));
      writeFileSync(join(dir, "mods", "demo.json"), JSON.stringify(makeMod([makeVer()]), null, 2));
      runGit(["init", "-q", "-b", "main"]);
      runGit(["add", "-A"]);
      runGit(["commit", "-q", "-m", "seed"]);

      writeFileSync(join(dir, "mods", "demo.json"), "{not valid json");
      runGit(["add", "mods/demo.json"]);
      runGit(["commit", "-q", "-m", "break json"]);

      const res = Bun.spawnSync([process.execPath, script, "--base", "HEAD~1", "--author", "alice", "--json"], {
        cwd: dir,
      });
      expect(res.exitCode).toBe(1);
      const parsed = JSON.parse(res.stdout.toString("utf8"));
      expect(parsed.ok).toBe(false);
      expect(parsed.auto_merge_eligible).toBe(false);
      expect(parsed.errors.join("\n")).toContain("mods/demo.json: invalid JSON");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("isValidCompatSchemaHashes", () => {
  const mkHashes = (count: number) =>
    Array.from({ length: count }, (_, i) => "0x" + (i + 1).toString(16).padStart(16, "0"));

  test("accepts up to 1024 unique non-zero hashes and rejects 1025", () => {
    expect(MAX_COMPAT_SCHEMA_HASHES).toBe(1024);
    expect(isValidCompatSchemaHashes([])).toBe(true);
    expect(isValidCompatSchemaHashes(mkHashes(257))).toBe(true);
    expect(isValidCompatSchemaHashes(mkHashes(1024))).toBe(true);
    expect(isValidCompatSchemaHashes(mkHashes(1025))).toBe(false);
    expect(isValidCompatSchemaHashes(["0x0000000000000000"])).toBe(false);
    expect(isValidCompatSchemaHashes(["0xADA51886094E9D5D", "0xada51886094e9d5d"])).toBe(false);
  });
});

describe("isValidSdkOpCounts (16-bit 0x00HH_SSLL cap)", () => {
  test("accepts 0..65535 including 256 and rejects 65536 and non-integers", () => {
    expect(MAX_SDK_OP_COUNT).toBe(65535);
    expect(isValidSdkOpCounts([0, 1, 255, 256, 257, 65535])).toBe(true);
    expect(isValidSdkOpCounts([65536])).toBe(false);
    expect(isValidSdkOpCounts([-1])).toBe(false);
    expect(isValidSdkOpCounts([256.5])).toBe(false);
    expect(isValidSdkOpCounts([])).toBe(false);
    expect(isValidSdkOpCounts(Array(65).fill(1))).toBe(false);
  });
});

describe("validateMod shots, before, about, and about_blocks", () => {
  const gh = (name: string) => `https://raw.githubusercontent.com/alice/demo/v0.0.1/media/${name}`;
  const run = (extra: Record<string, unknown>) => {
    const errs: string[] = [];
    validateMod({ ...makeMod([makeVer()]), ...extra }, "demo", errs);
    return errs;
  };

  test("accepts legacy top-level before + same_spot + string[] about and new per-shot + about_blocks fields", () => {
    expect(
      run({
        before: "https://marrowmc.com/media/standalone-sunset-vanilla.webp",
        about: ["Plain fallback paragraph for older launchers."],
        shots: [
          {
            id: "sunset-1",
            art: gh("sunset.webp"),
            title: "Sunset lighting",
            before: gh("sunset-van.png"),
            before_label: "Vanilla",
            after_label: "Demo",
          },
          {
            id: "cave_2",
            art: "https://marrowmc.com/media/bs-v2-solstice.webp",
            same_spot: true,
          },
          {
            art: gh("plain.jpg"),
            title: "No id needed",
          },
        ],
        about_blocks: [
          "Intro paragraph.",
          { shot: "sunset-1" },
          "Second paragraph explaining caves.",
          { shot: "cave_2" },
        ],
      })
    ).toEqual([]);
  });

  test("rejects invalid and duplicate shot ids and unknown shot fields", () => {
    for (const badId of ["", "Upper", "-lead", "_lead", "has space", "a".repeat(49), "a/b", "a.b"]) {
      const errs = run({ shots: [{ id: badId, art: gh("a.png") }] });
      expect(errs.some((e) => e.includes("shots[0].id"))).toBe(true);
    }
    const dup = run({
      shots: [
        { id: "same", art: gh("a.png") },
        { id: "same", art: gh("b.png") },
      ],
    });
    expect(dup.some((e) => e.includes("duplicates 'same'"))).toBe(true);

    const extra = run({ shots: [{ art: gh("a.png"), caption: "wrong key" }] });
    expect(extra.some((e) => e.includes("unknown field 'caption'"))).toBe(true);

    const tooMany = run({
      shots: Array.from({ length: 13 }, (_, i) => ({ art: gh(`${i}.webp`) })),
    });
    expect(tooMany.some((e) => e.includes("at most 12"))).toBe(true);
  });

  test("rejects untrusted hosts, traversal, query strings, non-raster extensions, and null before", () => {
    const badUrls = [
      "https://evil.example/a.png",
      "http://raw.githubusercontent.com/a/b/c.png",
      "https://raw.githubusercontent.com@evil.example/a.png",
      "https://raw.githubusercontent.com/a/../b.png",
      "https://raw.githubusercontent.com/a/b/c.png?token=1",
      "https://raw.githubusercontent.com/a/b/c.svg",
      "https://github.com/a/b/releases/download/v1/c.png",
      "https://marrowmc.com/media/../../x.webp",
      "https://marrowmc.com/media/sub/x.webp",
      "https://marrowmc.com/media/x.png",
      "",
    ];
    for (const u of badUrls) {
      expect(run({ before: u }).some((e) => e.includes("before must be a trusted"))).toBe(true);
      expect(run({ shots: [{ art: u }] }).some((e) => e.includes("shots[0].art"))).toBe(true);
      expect(run({ shots: [{ art: gh("ok.png"), before: u }] }).some((e) => e.includes("shots[0].before"))).toBe(true);
    }
    expect(run({ before: null }).some((e) => e.includes("before must be a trusted"))).toBe(true);
  });

  test("enforces before_label and after_label bounds and rejects control chars", () => {
    for (const bad of ["", "   ", "x".repeat(33), "With\nout", "With\u202eout", 42]) {
      expect(run({ shots: [{ art: gh("a.png"), before_label: bad }] }).some((e) => e.includes("before_label"))).toBe(true);
      expect(run({ shots: [{ art: gh("a.png"), after_label: bad }] }).some((e) => e.includes("after_label"))).toBe(true);
    }
    expect(
      run({ shots: [{ art: gh("a.png"), before_label: "A", after_label: "x".repeat(32) }] })
    ).toEqual([]);
  });

  test("keeps about strictly string[] and rejects dangling or malformed about_blocks", () => {
    expect(run({ about: [{ shot: "a" }] }).some((e) => e.includes("about[0]"))).toBe(true);
    expect(
      run({
        shots: [{ id: "ok", art: gh("a.png") }],
        about_blocks: [{ shot: "missing" }],
      }).some((e) => e.includes("unknown shot id 'missing'"))
    ).toBe(true);
    expect(
      run({
        shots: [{ id: "ok", art: gh("a.png") }],
        about_blocks: [{ shot: "ok", extra: true }],
      }).some((e) => e.includes("only the 'shot' key"))
    ).toBe(true);
    expect(run({ about_blocks: ["   "] }).some((e) => e.includes("about_blocks[0]"))).toBe(true);
    expect(run({ about_blocks: ["line1\nline2"] }).some((e) => e.includes("about_blocks[0]"))).toBe(true);
    expect(run({ about_blocks: [123] }).some((e) => e.includes("about_blocks[0]"))).toBe(true);
    expect(run({ about_blocks: Array.from({ length: 25 }, () => "ok") }).some((e) => e.includes("at most 24"))).toBe(true);
  });

  test("validates optional shots[].video URLs, poster requirement, cap, and comparison exclusion", () => {
    const validWebm = gh("clip.webm");
    const validMp4 = "https://raw.githubusercontent.com/alice/demo/0123456789abcdef/media/clip.mp4";
    const validTagRef = "https://raw.githubusercontent.com/alice/demo/refs/tags/v0.0.1/media/clip.webm";
    expect(isTrustedModVideoUrl(validWebm)).toBe(true);
    expect(isTrustedModVideoUrl(validMp4)).toBe(true);
    expect(isTrustedModVideoUrl(validTagRef)).toBe(true);
    expect(isTrustedModVideoUrl("https://marrowmc.com/media/laserio-beams-loop.webm")).toBe(true);
    expect(isTrustedModVideoUrl("https://marrowmc.com/media/laserio-beams-loop.mp4")).toBe(true);

    expect(
      run({
        shots: [
          { id: "c1", art: gh("1.webp"), video: validWebm, title: "Fence jump" },
          { id: "c2", art: gh("2.webp"), video: validMp4 },
          { id: "c3", art: gh("3.webp"), video: validTagRef },
          { id: "c4", art: gh("4.webp"), video: "https://marrowmc.com/media/demo-loop.webm" },
          { id: "s5", art: gh("5.webp"), title: "Static still" },
        ],
      })
    ).toEqual([]);

    const tooManyVideos = run({
      shots: Array.from({ length: MAX_MOD_VIDEO_SHOTS + 1 }, (_, i) => ({
        art: gh(`${i}.webp`),
        video: gh(`${i}.webm`),
      })),
    });
    expect(tooManyVideos.some((e) => e.includes(`at most ${MAX_MOD_VIDEO_SHOTS} video`))).toBe(true);

    // Static art poster remains strictly required.
    expect(run({ shots: [{ video: validWebm }] }).some((e) => e.includes("shots[0].art"))).toBe(true);

    // Cannot combine video with comparison slider fields.
    expect(
      run({ shots: [{ art: gh("a.webp"), before: gh("b.webp"), video: validWebm }] }).some((e) =>
        e.includes("cannot be combined")
      )
    ).toBe(true);
    expect(
      run({ shots: [{ art: gh("a.webp"), same_spot: true, video: validWebm }] }).some((e) =>
        e.includes("cannot be combined")
      )
    ).toBe(true);

    const badVideos: unknown[] = [
      "https://evil.example/a.webm",
      "http://raw.githubusercontent.com/a/b/v1/c.webm",
      "https://raw.githubusercontent.com@evil.example/a/b/v1/c.webm",
      "https://raw.githubusercontent.com/a/b/v1/../c.webm",
      "https://raw.githubusercontent.com/a/b/v1/%2e%2e/c.webm",
      "https://raw.githubusercontent.com/a/b/v1//c.webm",
      "https://raw.githubusercontent.com/a/b/v1/c.webm?token=1",
      "https://raw.githubusercontent.com/a/b/v1/c.webm#t=1",
      "https://raw.githubusercontent.com/a/b/c.webm",
      "https://raw.githubusercontent.com/a/b/main/c.webm",
      "https://raw.githubusercontent.com/a/b/master/c.mp4",
      "https://raw.githubusercontent.com/a/b/HEAD/c.webm",
      "https://raw.githubusercontent.com/a/b/refs/heads/main/c.webm",
      "https://raw.githubusercontent.com/a/b/v1/c.gif",
      "https://raw.githubusercontent.com/a/b/v1/c.webp",
      "https://raw.githubusercontent.com/a/b/v1/c.mkv",
      "https://raw.githubusercontent.com/a/b/v1/c.mov",
      "https://github.com/a/b/releases/download/v1/c.webm",
      "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
      "https://marrowmc.com/media/sub/x.webm",
      "https://marrowmc.com/media/../../x.mp4",
      "https://marrowmc.com/media/x.gif",
      "",
      null,
    ];
    for (const u of badVideos) {
      expect(isTrustedModVideoUrl(u)).toBe(false);
      expect(run({ shots: [{ art: gh("ok.webp"), video: u }] }).some((e) => e.includes("shots[0].video"))).toBe(true);
    }
  });

  test("sniffModVideo verifies WebM EBML DocType and MP4 ftyp brands", () => {
    const mkWebm = (doctype: string) => {
      const dt = Buffer.from(doctype, "ascii");
      return new Uint8Array([0x1a, 0x45, 0xdf, 0xa3, 0x9f, 0x42, 0x86, 0x81, 0x01, 0x42, 0x82, 0x80 | dt.length, ...dt, 0x00]);
    };
    const mkMp4 = (brand: string, size = 20, total = 24) => {
      const buf = new Uint8Array(total);
      buf[0] = (size >>> 24) & 0xff;
      buf[1] = (size >>> 16) & 0xff;
      buf[2] = (size >>> 8) & 0xff;
      buf[3] = size & 0xff;
      buf.set(Buffer.from("ftyp", "ascii"), 4);
      buf.set(Buffer.from(brand, "ascii"), 8);
      return buf;
    };

    expect(sniffModVideo(mkWebm("webm"))).toBe("webm");
    expect(sniffModVideo(mkWebm("matroska"))).toBeNull();
    for (const b of ["isom", "mp41", "mp42", "avc1", "M4V "]) {
      expect(sniffModVideo(mkMp4(b))).toBe("mp4");
    }
    for (const b of ["qt  ", "avif", "heic", "M4A "]) {
      expect(sniffModVideo(mkMp4(b))).toBeNull();
    }
    expect(sniffModVideo(mkMp4("isom", 8, 24))).toBeNull();
    expect(sniffModVideo(mkMp4("isom", 64, 24))).toBeNull();
    expect(sniffModVideo(new Uint8Array(Buffer.from("GIF89a123456")))).toBeNull();
    expect(sniffModVideo(new Uint8Array([0x1a, 0x45, 0xdf, 0xa3]))).toBeNull();
  });

  test("fetchAndVerifyModVideo enforces redirects, 8 MiB streaming cap, and container match", async () => {
    const webmBytes = new Uint8Array([0x1a, 0x45, 0xdf, 0xa3, 0x93, 0x42, 0x82, 0x84, 0x77, 0x65, 0x62, 0x6d, 0x00, 0x00]);
    const mp4Bytes = new Uint8Array(20);
    mp4Bytes[3] = 20;
    mp4Bytes.set(Buffer.from("ftypisom", "ascii"), 4);
    const noRetry = { retryDelaysMs: [] };

    const check = async (url: string, fn: typeof fetch) => {
      const errs: string[] = [];
      await fetchAndVerifyModVideo(url, "mods/demo.json: shots[0].video", errs, { ...noRetry, fetchFn: fn });
      return errs;
    };

    expect(await check(gh("ok.webm"), (async () => new Response(webmBytes, { status: 200 })) as any)).toEqual([]);
    expect(await check(gh("ok.mp4"), (async () => new Response(mp4Bytes, { status: 200 })) as any)).toEqual([]);

    // Trusted redirect allowed; untrusted redirect and loop rejected.
    expect(
      await check(gh("r.webm"), (async (u: string) =>
        u.endsWith("r.webm")
          ? new Response(null, { status: 302, headers: { location: gh("ok.webm") } })
          : new Response(webmBytes, { status: 200 })) as any)
    ).toEqual([]);
    expect(
      (await check(gh("r.webm"), (async () =>
        new Response(null, { status: 302, headers: { location: "https://evil.example/x.webm" } })) as any)).some((e) =>
        e.includes("untrusted")
      )
    ).toBe(true);
    expect(
      (await check(gh("loop.webm"), (async () =>
        new Response(null, { status: 302, headers: { location: gh("loop.webm") } })) as any)).some((e) =>
        e.includes("too many redirects")
      )
    ).toBe(true);

    // Content-Length and streaming size caps.
    expect(
      (await check(gh("big.webm"), (async () =>
        new Response(webmBytes, { status: 200, headers: { "content-length": String(MAX_MOD_VIDEO_BYTES + 1) } })) as any)).some(
        (e) => e.includes("exceeds")
      )
    ).toBe(true);
    const overStream = () =>
      new ReadableStream<Uint8Array>({
        start(ctrl) {
          ctrl.enqueue(webmBytes);
          ctrl.enqueue(new Uint8Array(MAX_MOD_VIDEO_BYTES));
          ctrl.close();
        },
      });
    expect(
      (await check(gh("stream.webm"), (async () => new Response(overStream(), { status: 200 })) as any)).some((e) =>
        e.includes("exceeds")
      )
    ).toBe(true);

    // Empty, HTTP error, and extension/container mismatch.
    expect(
      (await check(gh("empty.webm"), (async () => new Response(new Uint8Array(0), { status: 200 })) as any)).some((e) =>
        e.includes("empty")
      )
    ).toBe(true);
    expect(
      (await check(gh("missing.webm"), (async () => new Response(null, { status: 404 })) as any)).some((e) =>
        e.includes("HTTP 404")
      )
    ).toBe(true);
    expect(
      (await check(gh("wrong.webm"), (async () => new Response(mp4Bytes, { status: 200 })) as any)).some((e) =>
        e.includes("expected webm")
      )
    ).toBe(true);
    expect(
      (await check(gh("wrong.mp4"), (async () => new Response(webmBytes, { status: 200 })) as any)).some((e) =>
        e.includes("expected mp4")
      )
    ).toBe(true);
  });

  test("evaluateModDiff requires manual review for new or changed shots[].video and allows unchanged or removed", () => {
    const base = { ...makeMod([makeVer()]), shots: [{ art: gh("a.webp") }] };
    const withV1 = { ...makeMod([makeVer()]), shots: [{ art: gh("a.webp"), video: gh("v1.webm") }] };
    const withV2 = { ...makeMod([makeVer()]), shots: [{ art: gh("a.webp"), video: gh("v2.webm") }] };

    const added = evaluateModDiff(base, withV1, "mods/demo.json", "alice");
    expect(added.autoMerge).toBe(false);
    expect(added.reason).toContain("showcase video");
    expect(added.videosToFetch).toEqual([{ url: gh("v1.webm"), ctx: "mods/demo.json: shots[0].video" }]);

    const changed = evaluateModDiff(withV1, withV2, "mods/demo.json", "alice");
    expect(changed.autoMerge).toBe(false);
    expect(changed.videosToFetch).toEqual([{ url: gh("v2.webm"), ctx: "mods/demo.json: shots[0].video" }]);

    const unchanged = evaluateModDiff(withV1, withV1, "mods/demo.json", "alice");
    expect(unchanged.autoMerge).toBe(true);
    expect(unchanged.videosToFetch).toEqual([]);

    const removed = evaluateModDiff(withV1, base, "mods/demo.json", "alice");
    expect(removed.autoMerge).toBe(true);
    expect(removed.videosToFetch).toEqual([]);
  });
});