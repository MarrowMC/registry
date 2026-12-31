# Marrow Registry

Public, zero-bucket index of mods and modpacks for [Marrow](https://marrowmc.com).

Authors host their own release files on GitHub, Codeberg, or GitLab. This repo holds only small, immutable JSON entries pointing at those files with pinned BLAKE3-256 hashes.

## Submit a mod or pack

1. Pack your mod with `marrow pack` (produces a small `code` `.marrow` archive and, when you have `assets/` or `data/`, a separate hash-named `assets` zip so unchanged art is never re-downloaded).
2. Upload the file(s) to a GitHub, Codeberg, or GitLab release.
3. Open [marrowmc.com/submit](https://marrowmc.com/submit/) to generate a single-file PR (`mods/<id>.json` or `packs/<id>.json`).

### Versioning

Marrow Core/SDK uses SemVer (patch-only `0.3.x` while early, decoupled from Minecraft's version; see [VERSIONING.md](https://github.com/MarrowMC/marrow/blob/main/site/docs/specs/VERSIONING.md)). Mods and packs version and release independently (starting at `0.0.x` while early) and declare their compatible Marrow SDK range with `sdk:` in `marrow.blood`.

### Release notes (`versions[].notes`)

Write `versions[].notes` for players in 1 to 2 short, plain sentences describing what they will notice in that version. `marrowmc.com` and clients display `notes` as written, so keep them free of internal build details.

- **Leave out build metadata:** Do not include `SDK_SCHEMA_HASH`, `ABI_SCHEMA_HASH`, `0x` hex hashes, `post-vX.Y.Z` build tags, internal commit SHAs, or internal hook and API names. Put compatibility and hash metadata in structured fields such as `sdk_schema_hash`, `mc`, `deps`, and `marrow.blood`'s `sdk:`.
- **Keep ports attributed:** For a first ported release, state that it is an unofficial Marrow port along with the upstream mod name and version (for example, `"Initial unofficial Marrow port of Accessories 1.4.3-beta for Minecraft 26.4.1."`).
- **Focus on player-visible changes:** For updates, summarize new features, fixes, or caveats a player cares about (for example, `"Adds the optional built-in ClientSort: Dark Mode resource pack, which reloads live when toggled. Stops and replaces the previous sound when sound overlap is disabled."`).
- **Validation warning:** `scripts/validate.ts` emits a non-fatal warning when `notes` contain `SDK_SCHEMA_HASH`, `ABI_SCHEMA_HASH`, a `0x` hex value of 6 or more digits, a `post-vX.Y.Z` tag, or a commit SHA reference.

### Showcase media (`shots`)

Mod entries may include up to 12 `shots` (`MAX_MOD_SHOTS`). Every shot requires a static `art` image URL on `raw.githubusercontent.com` (`.png`, `.webp`, `.jpg`, `.jpeg`) or `https://marrowmc.com/media/<id>.webp`.

- **Optional short video clips (`shots[].video`):** Add a silent, self-contained `.webm` (VP9 or AV1 preferred) or `.mp4` (H.264) clip URL on `raw.githubusercontent.com` pinned to a tag or commit SHA (no `main`, `master`, `HEAD`, `refs/heads/*`, query string, fragment, or traversal), or `https://marrowmc.com/media/<id>.(webm|mp4)`.
- **Static poster required:** Keep `shots[].art` set to a static frame. The desktop launcher displays `art` with no video decoder; `marrowmc.com` mirrors verified clips to same-origin `/media/registry/` and plays them muted, looping, and inline (respecting `prefers-reduced-motion`).
- **Limits:** At most 4 video shots per mod (`MAX_MOD_VIDEO_SHOTS`) and at most 8 MiB per clip (`MAX_MOD_VIDEO_BYTES`). During `--fetch-new`, CI checks redirects, size, and WebM/MP4 container magic bytes without running `ffmpeg`. `video` cannot be combined with `before` or `same_spot: true` (comparison sliders are for static stills).
- **Not supported:** GIF, APNG, animated WebP, and third-party iframe embeds (such as YouTube) are not accepted. Capture all showcase media from standalone Marrow on unmodified vanilla Minecraft `26.4.1`.

### Categories

Every `mods/<id>.json` entry sets `category` to one of the 8 allowed values (`ALLOWED_CATEGORIES` in `scripts/validate.ts`):

| Category | Covers |
|---|---|
| `tech` | Machines, power, automation, storage, and transport |
| `visuals` | Shaders, lighting, rendering, and camera effects |
| `utility` | Quality-of-life tools, HUDs, recipe viewers, and performance |
| `library` | Shared libraries, APIs, and UI kits |
| `social` | Voice chat, messaging, parties, and multiplayer interaction |
| `world` | World generation, biomes, structures, and dimensions |
| `gameplay` | Mobs, combat, food, mechanics, and minigames |
| `decoration` | Building blocks, furniture, and cosmetic additions |

- **Multiple categories (optional, schema 1):** Keep `category` set to your primary category for backwards compatibility with older clients. To tag a mod under extra categories, add `"categories"` with 1 to 4 unique values from `ALLOWED_CATEGORIES` (`MAX_CATEGORIES` in `scripts/validate.ts`), including `category` (for example `"category": "tech", "categories": ["tech", "utility"]`). In the published `/registry/v1/` feed, `categories` is always populated and normalized with `category` first (defaulting to `[category]` when omitted).
- **Minecraft versions (`mc_versions`):** Each `versions[]` entry keeps its required single `mc` string (for example `"26.4.1"`), matching `marrow.blood`, `marrow add`, and registry `.clot` builds. To support multiple Minecraft versions, publish a `versions[]` entry for each target version. Do not set top-level `mc_versions` in `mods/<id>.json`; the `/registry/v1/` feed generator derives `mc_versions` automatically as a deduplicated, newest-first list across all non-yanked `versions[].mc` entries (falling back to `[mc]` when set).

### Allowed licenses

Every `mods/<id>.json` and `shaders/<id>.json` entry sets `license` to one of the 20 exact values in `ALLOWED_LICENSES` in `scripts/validate.ts`:

| Group | Allowed `license` values |
|---|---|
| Permissive | `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `CC0-1.0`, `Unlicense`, `ISC`, `Zlib` |
| Copyleft | `MPL-2.0`, `LGPL-3.0-only`, `LGPL-3.0-or-later`, `GPL-3.0-only`, `GPL-3.0-or-later` |
| Non-commercial (community-only) | `CC-BY-NC-SA-4.0` |
| Combined | `MIT / CC0-1.0`, `MIT OR Apache-2.0`, `MIT AND CC0-1.0`, `MIT AND Apache-2.0`, `MIT AND LGPL-3.0-only`, `MIT AND LGPL-3.0-or-later` |

- **Use the exact SPDX ID:** Validation matches these strings exactly. Bare or legacy IDs are rejected (for example, use `LGPL-3.0-only` or `LGPL-3.0-or-later` instead of `LGPL-3.0`, `GPL-3.0-only` or `GPL-3.0-or-later` instead of `GPL-3.0`, `CC-BY-NC-SA-4.0` instead of `CC BY-NC-SA 4.0`, `CC0-1.0` instead of `CC0`, and `BSD-2-Clause` or `BSD-3-Clause` instead of `BSD`).
- **Include license files:** Keep `LICENSE` at the root of your mod, plus `NOTICE` or `COPYING` if applicable. `marrow pack` ships root `LICENSE*`, `NOTICE*`, `COPYING*`, `THIRD_PARTY*`, and `ATTRIBUTION*` files in the `.marrow` archive (since Marrow `v0.3.7`, [MarrowMC/marrow#560](https://github.com/MarrowMC/marrow/pull/560)).
- **Non-commercial (community-only):** `CC-BY-NC-SA-4.0` (`COMMUNITY_ONLY_LICENSES` in `scripts/validate.ts`) is accepted only for non-official (`official: false`) entries hosted in the author's own repository outside `github.com/MarrowMC/*`. `official: true` entries, `github.com/MarrowMC/*` repos, and `official: true` packs including a `CC-BY-NC-SA-4.0` mod are rejected. Preserve the upstream `LICENSE`, credit the original author, indicate changes (clearly label ports as unofficial), and keep the port under `CC-BY-NC-SA-4.0` (ShareAlike). `CC-BY-NC-SA-4.0` is non-commercial and cannot be used for commercial or monetized distribution; registry CI `.clot` builds are free, non-commercial, and dynamically loaded separately from `MarrowMC/marrow`.
- **Community submissions vs. `MarrowMC` unofficial ports:** The full list above applies when you publish your own mod, or a permitted community port, from your own repository. Publish copyleft (`MPL-2.0`, `LGPL-3.0-*`, `GPL-3.0-*`, `MIT AND LGPL-3.0-*`) and `CC-BY-NC-SA-4.0` mods from your own repo. By contrast, importing upstream code or assets into `MarrowMC/marrow` or `MarrowMC`-maintained unofficial ports is permissive-only (`MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `Apache-2.0`, `CC0-1.0`, `Unlicense`), after checking for nested non-permissive assets, preserving `LICENSE` and copyright notices, crediting original authors, and labeling ports as unofficial.
- **Source-only archives and standalone `.clot` builds:** Mods are submitted as source-only `.marrow` archives and compiled by registry CI into their own standalone `.clot` layer. They are not statically linked into Marrow itself.
- **Not legal advice:** This section describes repository and registry acceptance rules, not formal legal advice.

### Capabilities and permission labels

Player-facing permissions come from each version's `caps` list using the canonical `CAP_PERMISSIONS` map (and `derivePermissions`) exported by `scripts/validate.ts`, mirroring `packages/core/manifest/caps.blood` in `MarrowMC/marrow`.

- `permissions` on `mods/<id>.json` is **optional**. Omit it so `marrowmc.com` (via `site/scripts/gen_registry.ts`) and the launcher derive the displayed list directly from `caps`.
- If `permissions` is provided on a new mod, a `permissions` edit, or a PR adding a new version, it must include every canonical label for the latest non-yanked version's `caps` (extra detail strings are allowed, up to 32 items of 64 chars each). A mod can never hide a declared capability such as `Mic`.
- Existing untouched entries (and additive `clot-*` layer PRs) keep passing for backwards compatibility.
- `derivePermissions` orders outside-game and sensitive capabilities first (`Fs`, `NetRaw`, `Process`, `Mic`, `Audio`, `InputWrite`, `MenuWrite`, `Host`, `WorldWrite`, `WorldRead`, `Net`, `Files`, `Save`, `Machine`, `Gen`, `Render`, `Hud`, `Input`, `Assets`).

| Bit | Capability | Group | Canonical label |
|---:|---|---|---|
| 0 | `Render` | engine | `Graphics & effects` |
| 1 | `WorldRead` | engine | `Read nearby world` |
| 2 | `WorldWrite` | engine | `Change blocks & world` |
| 3 | `Input` | engine | `Keyboard & mouse input` |
| 4 | `Hud` | engine | `On-screen UI` |
| 5 | `Assets` | engine | `Read mod assets` |
| 6 | `Net` | engine | `Multiplayer sync` |
| 7 | `Gen` | engine | `World generation` |
| 8 | `Machine` | engine | `Machines & automation` |
| 9 | `Host` | engine | `Manage server & mods` |
| 10 | `InputWrite` | engine | `Control player input` |
| 11 | `MenuWrite` | engine | `Interact with open menus` |
| 12 | `Save` | engine | `Save mod data` |
| 13 | `Audio` | engine | `Play sound` |
| 14 | `Mic` | engine | `Use your microphone` |
| 15 | `Files` | engine | `Read mod config & read/write mod exports` |
| 16 | `Fs` | host (`needs_pc_access: true`) | `Read & write PC files` |
| 17 | `NetRaw` | host (`needs_pc_access: true`) | `Direct internet access` |
| 18 | `Process` | host (`needs_pc_access: true`) | `Run external programs` |

### Review rules

- **New mods and packs:** Reviewed and merged manually so nobody squats a name. Every mod and pack entry must include at least one version (`versions` cannot be empty).
- **Updates from a listed `owner`:** Auto-merged once CI passes (including PRs from forks), as long as only existing regular `mods/`, `packs/`, or `shaders/` JSON entries are modified, `id`, `owners`, `official`, `side`, `repo`, `license`, and `upstream` do not change, no existing version is edited or un-yanked, new source layer URLs stay under the listed repository, no new capabilities (including going from `[]` to any capability), PC access, non-empty pack `allow_caps`, new external `deps`, new pack `mods`, or new/changed `shots[].video` URLs are added, and (for `official: false` mods) the new `code` archive does not include a pre-exported `content.mcnt` (which emits a reviewer summary and requires manual review; inspect with `marrow inspect`).
- **Manifest match:** During `--fetch-new`, CI reads `marrow.blood` and every root or nested `package.blood` from each `code` archive in memory (strictly bounded, never executed). The entry's `id`, `version`, `side`, `mc`, `caps`, and external required `deps` must match `marrow.blood` (SDK-bundled `marrow/*` deps are excluded; for multi-mod `Pack` archives with no root `package.blood`, `caps` must equal the union across root `marrow.blood` and every bundled `mods/<dir>/marrow.blood`, bundled sub-mod IDs are excluded from external `deps`, and non-`Pack` archives cannot include `mods/` without a root `package.blood`), and every `package.blood` must declare `caps: []` with no `ffi` or `allow_ffi: true`.
- **Source only (author submissions):** Authors only ever submit source-only `code` (required) plus optional `assets`, `lang`, `audio`, and `overrides` archives. Those archives may never contain `.dll`, `.so`, `.dylib`, `.exe`, `.class`, `.jar`, or `.wasm`. Non-`code` layers may not contain `.blood` or `.mcnt` files; `assets` layers may only contain entries under exact lowercase `assets/`, `data/`, or `resourcepacks/` (matching `marrow pack` for built-in resource packs and optional `data_packs`), and `lang` and `audio` layers may only contain entries under `assets/` or `data/`. A `code` archive may include a pre-exported data-only `content.mcnt` (up to 16 MiB per file, 32 MiB total; exact lowercase root `content.mcnt` for single mods, or `mods/<dir>/content.mcnt` beside a non-`Pack` sub-mod in `Pack` archives; `.mcnt` is rejected in all non-`code` layers) whose `MCNT` v1 header, directory, `MEXT` tag allowlist, and BLAKE3-256 digest are verified statically during `--fetch-new`. ZIP entry counts are capped at `4,096` for `code` (`MAX_CODE_ZIP_ENTRIES`) and `65,534` for `assets` (`MAX_ASSETS_ZIP_ENTRIES`), matching `packages/core/manifest/archive.blood` in `MarrowMC/marrow`, and `16,384` for `lang`, `audio`, and `overrides` (`MAX_ZIP_ENTRIES`).
- **Ready-built `.clot` layers (registry CI only):** Registry CI (`.github/workflows/build-clots.yml`) is the only trusted builder of `clot-*` layers. Any PR that adds, removes, or changes a `clot-*` layer or `sdk_schema_hash` is never auto-merged and requires manual maintainer review.
- **Immutable versions:** Never delete or edit a published version's artifacts, hashes, or compatibility fields. Append a new version, or set `"yanked": true`. The only allowed edits to an existing version are appending new `clot-*` layers (and setting `sdk_schema_hash` if previously unset) on a mod version without editing or removing any prior layer, and editing `notes` (human-readable display text only). Both require manual maintainer review and are never auto-merged.
- **Allowed hosts (v1):** `github.com`, `codeberg.org`, `gitlab.com` over HTTPS for source/asset layers. `clot-*` layers must live under `https://github.com/MarrowMC/registry/releases/download/`.

### Ready-built `.clot` layers

Players should not need Blood or a C toolchain to install a mod. Once a source-only mod version merges, registry CI builds it on all three supported targets and opens a PR appending the matching `clot-*` layers next to the required `code` layer:

| Layer kind | Target |
|---|---|
| `clot-windows-x86_64` | Windows x86_64 |
| `clot-linux-x86_64` | Linux x86_64 |
| `clot-macos-arm64` | macOS Apple Silicon (arm64) |

- **Trusted origin:** Every `clot-*` URL must start with `https://github.com/MarrowMC/registry/releases/download/<tag>/<file>.clot` (no `..`, query string, or fragment). Author-hosted or third-party `.clot` URLs are rejected.
- **`sdk_schema_hash`:** Matches `^0x[0-9A-Fa-f]{16}$`. Required on the mod version or on every `clot-*` layer whenever any `clot-*` layer is present (a per-layer hash overrides the version-level hash). Launchers and `marrow add` prefer an exact case-insensitive match against the target runtime's `SDK_SCHEMA_HASH`, and otherwise take the newest compatible older ABI 4+ layer by `marrow_version` SemVer (empty or unreadable `marrow_version` counts as oldest, and ties keep the first seen; never mixing ABI 3 and ABI 4, and failing closed when the hash is missing or unknown).
- **`sdk_op_counts` (optional per `clot-*` layer and `runtime.json` entry):** Array of `1..64` integers in `0..255` giving per-service SDK opcode counts for additive `SDK1` prefix matching (for example `[17,12,3,4,4,43,24,20,30,5,5,3,4]`). Recorded by registry CI from the verified Marrow `release.json` (or `runtime.json` for releases published before `release.json` carried `sdk_op_counts`).
- **`compatible_sdk_schema_hashes` (optional per `runtime.json` entry):** Array of `0..1024` unique, non-zero `^0x[0-9A-Fa-f]{16}$` hashes listing the older SDK schemas a release still loads (copied from Marrow's `release.json`, which extracts them from `is_compatible_sdk_schema_hash` in `packages/sdk/opcodes_gen.blood`). When present on a release, launchers treat it as authoritative for older builds (so `[]` disables older-build matching after a `wire_rev` or wire-epoch bump, and older builds published without `sdk_op_counts` can still be listed). When omitted, launchers fall back to strict `sdk_op_counts` prefix matching. In particular, the 16 `v0.3.4` Windows and Linux `clot-*` layers published before `runtime.json` carried `bmod_abi` and `sdk_op_counts` stay immutable, so `v0.3.5+` `runtime.json` entries (while ABI-4-compatible) carry `0xB0DCC11B2FC9317A` here so launchers keep reusing them without a rebuild.
- **`bmod_abi` (optional per `clot-*` layer and `runtime.json` entry):** Integer in `1..1024` recording the `.bmod` vtable ABI version (`3` for `v0.3.3`, `4` for `v0.3.4+`), checked against the `.clot` `MMET` header when present. In `runtime.json`, `bmod_abi` must equal `marrow_abi` when both are set.
- **`marrow_version` (optional per `clot-*` layer):** SemVer string recording which Marrow release built that `.clot` (for example `"0.3.3"`). Used to pick the newest compatible layer when no exact `sdk_schema_hash` match exists.
- **Rebuilds across Marrow releases:** A single mod version may carry multiple `clot-<target>` layers only when their effective `sdk_schema_hash` differs (no duplicate `(kind, sdk_schema_hash)` pairs). That lets registry CI append rebuilt `.clot` files for a newer Marrow schema without changing the immutable `code` layer.
- **No third-party mod code execution in CI:** The `build` matrix job runs with `permissions: {}`, zero secrets, `persist-credentials: false`, SHA-256-verified Marrow and Blood archives, and BLAKE3-verified safe ZIP extraction. Non-official mods (`official: false`) compile with `marrow fuse --compile --no-export-content` and never execute in CI; `official: true` mods enable content export (`caps: []`) inside the same zero-permission job.
- **Conservation fuzz check (official mods, `linux-x86_64`):** On Marrow `v0.3.8+`, `.github/workflows/build-clot-target.yml` runs `marrow fuzz` (`--seed 0x6D6172726F77 --runs 200 --steps 100 --fault-rate 0.05 --timeout-sec 300 --json`) against each built `official: true` `linux-x86_64` `.clot` in a scrubbed environment (`env -i`, `ALSOFT_DRIVERS=null`) before uploading the `clot-*` artifact. Client-only mods (`side: "client"`) skip cleanly, and zero-block mods still run with `blocks_fuzzed: 0`. Failures block uploading that `.clot` and upload `report.json` plus any shrunk `repro-*.json` as `fuzz-<id>-<version>-linux-x86_64` (14-day retention). Exact, already-published immutable releases listed in `FUZZ_LEGACY_ADVISORY_VERSIONS` (`scripts/clot-ci.ts`) run in advisory mode so conservation failures warn and upload repros without blocking rebuilds, while harness errors still fail closed.
- **Mods with required dependencies (`deps`):** Mod versions may declare `deps` as an array of up to 64 `{ "id": "<mod-id>", "req": "<semver-req>" }` objects (no extra keys, no duplicates, no self-dependencies, no cycles across latest non-yanked versions; external IDs must exist in `mods/`, and `marrow/*` SDK packages are resolved from `--sdk`). On Marrow `v0.3.10+` ([MarrowMC/marrow#879](https://github.com/MarrowMC/marrow/pull/879)), `.github/workflows/build-clot-target.yml` passes `marrow fuse --allow-external-deps` (via `scripts/clot-ci.ts fuse-policy`) **only** when the planned version declares non-empty external required `deps`, emitting a standalone single-mod `.clot` with `deps` preserved verbatim in `MCAT` while keeping all other mods strictly fail-closed. Dependencies are never bundled into a dependent's `.clot` and never stripped from `marrow.blood`; `marrow add`, `marrow play` (`v0.3.10+`), and downstream registry clients resolve `versions[].deps` at install time. Backfills targeting Marrow `< v0.3.10` (such as `0.3.7`, `0.3.8`, and `0.3.9`) still skip cleanly in `scripts/clot-ci.ts plan` with a `::notice::` in `.github/workflows/build-clots.yml`. For `official: true` mods that run `marrow fuzz` on `linux-x86_64`, `scripts/clot-ci.ts fetch-fuzz-deps` resolves required transitive external `deps` strictly from `mods/*.json` in dependency-first topological order (cycle-checked, max depth 32, max 64 deps, max 512 MiB total), requires every dependency to be `official: true`, downloads each compatible `clot-linux-x86_64` layer only from trusted registry release URLs with manual redirect host allowlisting, verifies exact byte size, BLAKE3-256, and `scanClotBinary` metadata, stages them outside `clot-out/` and `fuzz-out/`, and mounts them via repeatable `--clot` before the built `.clot` inside the same scrubbed `env -i` zero-permission job. If a required dependency has no compatible `clot-linux-x86_64` layer yet (or is not `official: true`), `buildPlan` skips `linux-x86_64` cleanly with a `::notice::` so it builds automatically on a later push once the dependency's `.clot` lands.

## Launcher and CLI contract (`/registry/v1/`)

`.github/workflows/publish-feed.yml` validates the repo, generates the minified `/registry/v1/` JSON with `MarrowMC/marrow`'s `site/scripts/gen_registry.ts`, checks every output file with `scripts/verify-feed.ts`, and commits changes to the `feed/v1` branch (using only `GITHUB_TOKEN`, no external secrets). It runs on every push to `main` touching registry data or scripts, after `Auto-merge owner updates` succeeds, hourly (`17 * * * *`), and on `workflow_dispatch`. If any step fails, `feed/v1` is left untouched.

`marrowmc.com`'s Worker serves `/registry/v1/*` live from `feed/v1` (edge-cached for 60 seconds; allow roughly 1 to 5 minutes for GitHub's raw CDN cache to refresh after a merge) and falls back to the last deployed static `dist` snapshot on any upstream error or timeout. The site's own HTML/JS deploy stays manual.

| Endpoint | Purpose |
|---|---|
| `GET https://marrowmc.com/registry/v1/index.json` | Compact catalog for search and grids (no full descriptions or version histories) |
| `GET https://marrowmc.com/registry/v1/mods/<id>.json` | Full mod entry and all versions |
| `GET https://marrowmc.com/registry/v1/packs/<id>.json` | Full pack entry, pinned mod lists, and optional `recommended_shader` |
| `GET https://marrowmc.com/registry/v1/shaders/<id>.json` | Native Bloodstream shader entry (inline `look` params or built-in `signature` metadata; no legacy Iris/OptiFine zips) |
| `GET https://marrowmc.com/registry/v1/runtime.json` | Supported Minecraft, Blood, and Marrow ABI metadata |

### Signature Shaders (`kind: "signature"`)

Built-in Bloodstream Signature Shaders live alongside installable Looks under `shaders/<id>.json` and in `index.json`'s `shaders` array with `kind: "signature"`.

- `id` matches the exact built-in preset slug in `MarrowMC/marrow`'s `packages/engine/gpu/shader_presets.blood` (for example `solstice`, `halcyon-35`, `flashline`). Launchers select one in a pack's `config/bloodstream.bcfg` with `source_kind = builtin` and `pack = <id>`.
- `latest` is the first `bloodstream` version that ships the shader (for example `"0.0.2"`).
- There are no `versions` and no `params` because nothing is downloaded beyond Bloodstream itself.
- `index.json` emits `id`, `name`, `summary`, `kind`, `author`, `official`, `license`, `requires`, `latest`, `before`, `after`, and `about` (array of short paragraphs). `shaders/<id>.json` also carries `schema`, `owners`, and optional `preset` (engine catalog ID) and `category`.
- Older launchers skip any `kind` other than `"look"`, and `marrow add shader:<id>` refuses non-`look` entries without writing a file. `packs/*.json` `recommended_shader` stays restricted to installable `kind: "look"` entries. Adding or editing a `signature` shader requires `official: true` and manual maintainer review.

### Caching and network IO

- Send `Accept-Encoding: gzip, br` and `If-None-Match: <etag>` on every request. Unchanged files return `304 Not Modified` with an empty body.
- Fetch `index.json` once for browsing. Fetch `mods/<id>.json` or `packs/<id>.json` lazily when a user opens an item.
- Check `<MARROW_HOME>/store/v1/layers/<aa>/<blake3>` (and exact byte size) before downloading any layer.
- Verify exact `size` and `blake3` before moving a downloaded file into the store.

### URL hooks (`marrow://`)

- `marrow://install/mod/<id>` (optional `@<version>`)
- `marrow://install/pack/<id>` (optional `@<version>`)
- `marrow://install/shared?name=<name>&mods=<id1>,<id2>`
- `marrow://install/shader/<id>` (installs into shared `<MARROW_HOME>/shaders/looks/<id>.json` for every pack)
- `marrow://install/shader-look?name=<name>&warmth=...&exposure=...&bloom=...&contrast=...&saturation=...&fog=...&vignette=...&tonemap=aces`

### User consent rule (required)

**Never auto-install or auto-update anything on a user's machine.**

- Opening a `marrow://` link must show a confirmation screen in the launcher first (for example, `2 of 6 already on your PC, downloading 4 new`). Nothing downloads until the user clicks **Install** or **Play**.
- Use `marrow add <id> --plan --json` or `marrow play <pack> --plan --json` to compute that screen with zero downloads, then run without `--plan` only after the user clicks.
- Use `marrow update --json` to check for updates. Only pass `--apply` after the user explicitly clicks **Update**.

## Local validation

```sh
bun scripts/validate.ts
```