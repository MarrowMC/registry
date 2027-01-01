import { describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { deflateRawSync } from "node:zlib";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  appendSdkWorkspaceMembers,
  buildPlan,
  collectOfficialPackPinnedKeys,
  isPureLibraryManifest,
  compareSemver,
  evaluateFuzzReport,
  extractExternalRequiredDeps,
  extractZipSafe,
  fetchFuzzDeps,
  fetchTrustedClotBytes,
  FUZZ_LEGACY_ADVISORY_VERSIONS,
  matchesSemverReq,
  MAX_FUZZ_DEP_COUNT,
  MAX_FUZZ_DEP_DEPTH,
  MAX_FUZZ_DEPS_TOTAL_BYTES,
  MAX_MATRIX_JOBS,
  MIN_EXTERNAL_DEPS_MARROW_VERSION,
  parseMaxJobs,
  MIN_FUZZ_MARROW_VERSION,
  type ResolvedFuzzDep,
  resolveFusePolicy,
  resolveFuzzDeps,
  resolveLibraryDeps,
  stageLibraryDeps,
  resolveFuzzPolicy,
  resolveRuntimeTarget,
  runSelfTest,
  type RuntimeTarget,
  selectCompatibleClotLayer,
  supportsExternalDeps,
  supportsMarrowFuzz,
} from "./clot-ci.ts";
import {
  ASSET_LAYER_PREFIXES,
  blake3Hex,
  crc32,
  MAX_ASSETS_ZIP_ENTRIES,
  MAX_CLOT_BYTES,
  MAX_CODE_ZIP_ENTRIES,
  MAX_MOD_DEPS,
  MAX_ZIP_ENTRIES,
  maxZipEntriesForLayer,
} from "./validate.ts";

const REPO_ROOT = resolve(import.meta.dir, "..");

function makeMod(overrides: Record<string, unknown> = {}) {
  return {
    schema: 1,
    id: "demo",
    official: true,
    side: "both",
    versions: [{ version: "0.0.1", yanked: false }],
    ...overrides,
  };
}

function makeReport(overrides: Record<string, unknown> = {}) {
  return {
    schema: 1,
    ok: true,
    status: "pass",
    marrow_version: "0.3.8",
    sdk_schema_hash: "0xEFD215AE648041DD",
    clots: [{ path: "demo.clot", blake3: "a".repeat(64), mods: ["demo"] }],
    seed_hex: "0x00006d6172726f77",
    runs: 200,
    steps_per_run: 100,
    total_steps: 20000,
    fault_rate: 0.05,
    oracle: "auto",
    elapsed_ms: 1234.5,
    blocks_discovered: 12,
    blocks_fuzzed: 4,
    traps: 0,
    violations: [],
    ...overrides,
  };
}

describe("clot-ci self-test", () => {
  test("passes existing plan, safe ZIP, compat, and apply checks", () => {
    expect(() => runSelfTest()).not.toThrow();
  });
});

describe("supportsMarrowFuzz", () => {
  test("gates on MIN_FUZZ_MARROW_VERSION (0.3.8)", () => {
    expect(MIN_FUZZ_MARROW_VERSION).toBe("0.3.8");
    for (const bad of ["", "0.3.2", "0.3.6", "0.3.7", "0.3.8-rc.1", "0.2.9", "v0.3.8", "0.3", "invalid"]) {
      expect(supportsMarrowFuzz(bad)).toBe(false);
    }
    for (const ok of ["0.3.8", "0.3.8+build.1", "0.3.9-rc.1", "0.3.9", "0.4.0", "1.0.0"]) {
      expect(supportsMarrowFuzz(ok)).toBe(true);
    }
  });
});

describe("resolveFuzzPolicy", () => {
  test("enforces official server/both mods on linux-x86_64 for Marrow >= 0.3.8", () => {
    expect(resolveFuzzPolicy(makeMod({ side: "both" }), "demo", "0.0.1", "linux-x86_64", "0.3.8")).toEqual({
      run: true,
      mode: "enforce",
      reason: "official mod on linux-x86_64",
    });
    expect(resolveFuzzPolicy(makeMod({ side: "server" }), "demo", "0.0.1", "linux-x86_64", "0.3.9").mode).toBe(
      "enforce"
    );
  });

  test("skips non-linux targets, non-official mods, older Marrow, and client-only mods", () => {
    expect(resolveFuzzPolicy(makeMod(), "demo", "0.0.1", "windows-x86_64", "0.3.8")).toMatchObject({
      run: false,
      mode: "skip",
    });
    expect(resolveFuzzPolicy(makeMod(), "demo", "0.0.1", "macos-arm64", "0.3.8")).toMatchObject({
      run: false,
      mode: "skip",
    });
    for (const official of [false, "true", 1, null, undefined]) {
      const p = resolveFuzzPolicy(makeMod({ official }), "demo", "0.0.1", "linux-x86_64", "0.3.8");
      expect(p.run).toBe(false);
      expect(p.mode).toBe("skip");
      expect(p.reason).toContain("official: true");
    }
    for (const mver of ["0.3.6", "0.3.7", "0.3.8-alpha.1"]) {
      const p = resolveFuzzPolicy(makeMod(), "demo", "0.0.1", "linux-x86_64", mver);
      expect(p.run).toBe(false);
      expect(p.mode).toBe("skip");
      expect(p.reason).toContain("0.3.8");
    }
    const client = resolveFuzzPolicy(makeMod({ side: "client" }), "demo", "0.0.1", "linux-x86_64", "0.3.8");
    expect(client).toMatchObject({ run: false, mode: "skip" });
    expect(client.reason).toContain("client-only");
  });

  test("marks exact legacy pre-fix versions advisory and enforces fixed/next versions", () => {
    const cases: Array<[string, string, "advisory" | "enforce"]> = [
      ["artifacts", "0.0.2", "enforce"],
      ["artifacts", "0.0.3", "enforce"],
      ["artifacts", "0.0.4", "enforce"],
      ["enderio", "0.0.4", "advisory"],
      ["enderio", "0.0.5", "advisory"],
      ["enderio", "0.0.6", "advisory"],
      ["enderio", "0.0.7", "enforce"],
      ["farmersdelight", "0.0.1", "advisory"],
      ["farmersdelight", "0.0.2", "enforce"],
      ["functionalstorage", "0.0.1", "advisory"],
      ["functionalstorage", "0.0.2", "enforce"],
      ["fwaystones", "0.0.1", "advisory"],
      ["fwaystones", "0.0.2", "enforce"],
      ["laserio", "0.0.3", "advisory"],
      ["laserio", "0.0.4", "advisory"],
      ["laserio", "0.0.5", "enforce"],
      ["mekanism", "0.0.4", "advisory"],
      ["mekanism", "0.0.5", "advisory"],
      ["mekanism", "0.0.6", "enforce"],
      ["refinedstorage", "0.0.3", "advisory"],
      ["refinedstorage", "0.0.4", "advisory"],
      ["refinedstorage", "0.0.5", "enforce"],
      ["storagedrawers", "0.0.1", "advisory"],
      ["storagedrawers", "0.0.2", "enforce"],
      ["theoneprobe", "0.0.1", "advisory"],
      ["theoneprobe", "0.0.2", "enforce"],
      ["tomsstorage", "0.0.1", "advisory"],
      ["tomsstorage", "0.0.2", "enforce"],
    ];
    for (const [id, version, expected] of cases) {
      const mod = makeMod({ id, versions: [{ version, yanked: false }] });
      const p = resolveFuzzPolicy(mod, id, version, "linux-x86_64", "0.3.8");
      expect(p.run).toBe(true);
      expect(p.mode).toBe(expected);
    }
  });

  test("every FUZZ_LEGACY_ADVISORY_VERSIONS entry matches an existing official mod version", () => {
    expect(FUZZ_LEGACY_ADVISORY_VERSIONS.size).toBe(15);
    for (const [key, reason] of FUZZ_LEGACY_ADVISORY_VERSIONS) {
      expect(reason.trim().length).toBeGreaterThan(0);
      const [id, ver] = key.split("@");
      const modPath = join(REPO_ROOT, "mods", `${id}.json`);
      expect(existsSync(modPath)).toBe(true);
      const mod = JSON.parse(readFileSync(modPath, "utf8"));
      expect(mod.official).toBe(true);
      const found = (mod.versions ?? []).find((v: any) => v.version === ver);
      expect(found).toBeDefined();
    }
  });

  test("fails closed on invalid inputs or mismatched metadata", () => {
    expect(() => resolveFuzzPolicy(makeMod(), "../evil", "0.0.1", "linux-x86_64", "0.3.8")).toThrow();
    expect(() => resolveFuzzPolicy(makeMod(), "demo", "0.0.1;id", "linux-x86_64", "0.3.8")).toThrow();
    expect(() => resolveFuzzPolicy(makeMod(), "demo", "0.0.1", "freebsd-x86_64", "0.3.8")).toThrow();
    expect(() => resolveFuzzPolicy(makeMod(), "demo", "0.0.1", "linux-x86_64", "bad")).toThrow();
    expect(() => resolveFuzzPolicy(makeMod({ id: "other" }), "demo", "0.0.1", "linux-x86_64", "0.3.8")).toThrow();
    expect(() => resolveFuzzPolicy(makeMod(), "demo", "9.9.9", "linux-x86_64", "0.3.8")).toThrow();
  });
});

describe("evaluateFuzzReport", () => {
  test("passes clean reports, zero-block mods, and non-failing auto-oracle findings", () => {
    const clean = evaluateFuzzReport(JSON.stringify(makeReport()), 0, "enforce", "laserio@0.0.5");
    expect(clean.outcome).toBe("pass");
    expect(clean.should_fail).toBe(false);
    expect(clean.upload_artifact).toBe(false);
    expect(clean.blocks_fuzzed).toBe(4);

    const zero = evaluateFuzzReport(
      JSON.stringify(makeReport({ blocks_discovered: 0, blocks_fuzzed: 0 })),
      0,
      "enforce",
      "jei@0.0.5"
    );
    expect(zero.outcome).toBe("pass");
    expect(zero.should_fail).toBe(false);
    expect(zero.summary).toContain("no target blocks fuzzed");

    const retained = evaluateFuzzReport(
      JSON.stringify(
        makeReport({
          violations: [
            {
              kind: "retained_unrecovered",
              block_id: "demo:crate",
              episode: 3,
              episode_seed_hex: "0x0000000000000003",
              raw_steps: 100,
              shrunk_steps: 12,
              delta: [],
              host_rejections: [],
              repro_path: null,
            },
          ],
        })
      ),
      0,
      "enforce",
      "demo@0.0.1"
    );
    expect(retained.outcome).toBe("pass");
    expect(retained.should_fail).toBe(false);
    expect(retained.summary).toContain("retained_unrecovered=1");
  });

  test("blocks conservation failures in enforce mode and warns in advisory mode", () => {
    const failJson = JSON.stringify(
      makeReport({
        ok: false,
        status: "fail",
        violations: [
          {
            kind: "dupe",
            block_id: "enderio:sag_mill\n::error::injected",
            episode: 7,
            episode_seed_hex: "0x0000000000000007",
            raw_steps: 100,
            shrunk_steps: 4,
            delta: [],
            host_rejections: [],
            repro_path: "repro-1.json",
          },
          {
            kind: "void",
            block_id: "enderio:vat",
            episode: 9,
            episode_seed_hex: "0x0000000000000009",
            raw_steps: 100,
            shrunk_steps: 2,
            delta: [],
            host_rejections: [],
            repro_path: "repro-2.json",
          },
        ],
      })
    );

    const enforced = evaluateFuzzReport(failJson, 1, "enforce", "enderio@0.0.7");
    expect(enforced.outcome).toBe("fail");
    expect(enforced.should_fail).toBe(true);
    expect(enforced.upload_artifact).toBe(true);
    expect(enforced.violation_kinds).toEqual({ dupe: 1, void: 1 });
    expect(enforced.sample_violations[0]).not.toContain("\n");

    const advisory = evaluateFuzzReport(failJson, 1, "advisory", "enderio@0.0.6", "pre-#20");
    expect(advisory.outcome).toBe("advisory-fail");
    expect(advisory.should_fail).toBe(false);
    expect(advisory.upload_artifact).toBe(true);
    expect(advisory.summary).toContain("advisory mode");
    expect(advisory.summary).toContain("pre-#20");
  });

  test("fails closed on harness errors, malformed JSON, and exit/status mismatches even in advisory mode", () => {
    const errCases: Array<[string, number]> = [
      ["", 0],
      ["not json", 0],
      [JSON.stringify(makeReport({ schema: 2 })), 0],
      [JSON.stringify(makeReport({ ok: false, status: "error", error: "ABI mismatch" })), 2],
      [JSON.stringify(makeReport({ ok: false, status: "fail" })), 2],
      [JSON.stringify(makeReport()), 137],
      [JSON.stringify(makeReport({ ok: false, status: "fail" })), 0],
      [JSON.stringify(makeReport({ ok: true, status: "pass" })), 1],
      [JSON.stringify(makeReport({ ok: true, status: "pass", traps: 1 })), 0],
    ];
    for (const mode of ["enforce", "advisory"] as const) {
      for (const [raw, rc] of errCases) {
        const res = evaluateFuzzReport(raw, rc, mode, "enderio@0.0.6");
        expect(res.outcome).toBe("error");
        expect(res.should_fail).toBe(true);
        expect(res.upload_artifact).toBe(true);
      }
    }
  });
});

describe("clot-ci fuzz CLI subcommands", () => {
  const runCli = (args: string[], extraEnv: Record<string, string> = {}) =>
    Bun.spawnSync([process.execPath, "scripts/clot-ci.ts", ...args], {
      cwd: REPO_ROOT,
      env: { ...process.env, GITHUB_OUTPUT: "", GITHUB_STEP_SUMMARY: "", ...extraEnv },
      stdout: "pipe",
      stderr: "pipe",
    });

  test("fuzz-policy evaluates real registry entries", () => {
    const enderio = runCli(["fuzz-policy", "enderio", "0.0.6", "linux-x86_64", "0.3.8"]);
    expect(enderio.exitCode).toBe(0);
    expect(JSON.parse(enderio.stdout.toString())).toMatchObject({ run: true, mode: "advisory" });

    for (const id of [
      "farmersdelight",
      "functionalstorage",
      "fwaystones",
      "storagedrawers",
      "theoneprobe",
      "tomsstorage",
    ]) {
      const res = runCli(["fuzz-policy", id, "0.0.1", "linux-x86_64", "0.3.8"]);
      expect(res.exitCode).toBe(0);
      expect(JSON.parse(res.stdout.toString())).toMatchObject({ run: true, mode: "advisory" });
    }

    for (const ver of ["0.0.2", "0.0.3"]) {
      const art = runCli(["fuzz-policy", "artifacts", ver, "linux-x86_64", "0.3.11"]);
      expect(art.exitCode).toBe(0);
      expect(JSON.parse(art.stdout.toString())).toMatchObject({ run: true, mode: "enforce" });
    }
    for (const ver of ["0.0.1", "0.0.2"]) {
      const acc = runCli(["fuzz-policy", "accessories", ver, "linux-x86_64", "0.3.11"]);
      expect(acc.exitCode).toBe(0);
      expect(JSON.parse(acc.stdout.toString())).toMatchObject({ run: true, mode: "enforce" });
    }

    const laserio = runCli(["fuzz-policy", "laserio", "0.0.5", "linux-x86_64", "0.3.8"]);
    expect(laserio.exitCode).toBe(0);
    expect(JSON.parse(laserio.stdout.toString())).toMatchObject({ run: true, mode: "enforce" });

    const bloodstream = runCli(["fuzz-policy", "bloodstream", "0.0.3", "linux-x86_64", "0.3.8"]);
    expect(bloodstream.exitCode).toBe(0);
    expect(JSON.parse(bloodstream.stdout.toString())).toMatchObject({ run: false, mode: "skip" });

    const arcana = runCli(["fuzz-policy", "arcana", "0.0.1", "linux-x86_64", "0.3.8"]);
    expect(arcana.exitCode).toBe(0);
    expect(JSON.parse(arcana.stdout.toString())).toMatchObject({ run: false, mode: "skip" });
  });

  test("fuzz-check writes GITHUB_OUTPUT and GITHUB_STEP_SUMMARY with expected exit codes", () => {
    const tmp = mkdtempSync(join(tmpdir(), "clot-ci-fuzz-test-"));
    try {
      const failReport = join(tmp, "fail.json");
      const passReport = join(tmp, "pass.json");
      writeFileSync(
        failReport,
        JSON.stringify(
          makeReport({
            ok: false,
            status: "fail",
            violations: [
              {
                kind: "void",
                block_id: "enderio:crafter",
                episode: 1,
                episode_seed_hex: "0x0000000000000001",
                raw_steps: 100,
                shrunk_steps: 3,
                delta: [],
                host_rejections: [],
                repro_path: "repro-1.json",
              },
            ],
          })
        )
      );
      writeFileSync(passReport, JSON.stringify(makeReport()));

      const outAdv = join(tmp, "out-adv");
      const sumAdv = join(tmp, "sum-adv");
      const adv = runCli(["fuzz-check", failReport, "1", "advisory", "enderio", "0.0.6"], {
        GITHUB_OUTPUT: outAdv,
        GITHUB_STEP_SUMMARY: sumAdv,
      });
      expect(adv.exitCode).toBe(0);
      expect(adv.stdout.toString()).toContain("::warning::");
      expect(readFileSync(outAdv, "utf8")).toBe("outcome=advisory-fail\nupload_artifact=true\n");
      expect(readFileSync(sumAdv, "utf8")).toContain("advisory-fail");

      const outEnf = join(tmp, "out-enf");
      const enf = runCli(["fuzz-check", failReport, "1", "enforce", "enderio", "0.0.7"], {
        GITHUB_OUTPUT: outEnf,
      });
      expect(enf.exitCode).toBe(1);
      expect(enf.stdout.toString()).toContain("::error::");
      expect(readFileSync(outEnf, "utf8")).toBe("outcome=fail\nupload_artifact=true\n");

      const outPass = join(tmp, "out-pass");
      const pass = runCli(["fuzz-check", passReport, "0", "enforce", "laserio", "0.0.5"], {
        GITHUB_OUTPUT: outPass,
      });
      expect(pass.exitCode).toBe(0);
      expect(readFileSync(outPass, "utf8")).toBe("outcome=pass\nupload_artifact=false\n");

      const missing = runCli(["fuzz-check", join(tmp, "nope.json"), "2", "advisory", "enderio", "0.0.6"]);
      expect(missing.exitCode).toBe(1);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe("build-clot-target.yml security invariants", () => {
  test("keeps zero permissions, no secrets, no raw expressions in run blocks, and isolated fuzz artifact", () => {
    const raw = readFileSync(join(REPO_ROOT, ".github", "workflows", "build-clot-target.yml"), "utf8");
    const wf = Bun.YAML.parse(raw) as any;
    expect(wf.permissions).toEqual({});
    expect(wf.jobs.build.permissions).toEqual({});
    expect(wf.on.workflow_call.secrets).toBeUndefined();
    expect(raw).not.toMatch(/\bsecrets(\.[A-Za-z_]|\[)/);
    expect(raw).not.toMatch(/\bgithub\.token\b/);

    const steps: any[] = wf.jobs.build.steps;
    for (const step of steps) {
      if (typeof step.run === "string") {
        expect(step.run).not.toContain("${{");
      }
    }

    const fuzzIdx = steps.findIndex((s) => s.id === "fuzz");
    const fuzzUploadIdx = steps.findIndex(
      (s) => s.uses === "actions/upload-artifact@v4" && String(s.with?.name ?? "").startsWith("fuzz-")
    );
    const clotUploadIdx = steps.findIndex(
      (s) => s.uses === "actions/upload-artifact@v4" && String(s.with?.name ?? "").startsWith("clot-")
    );
    expect(fuzzIdx).toBeGreaterThan(-1);
    expect(fuzzUploadIdx).toBeGreaterThan(fuzzIdx);
    expect(clotUploadIdx).toBeGreaterThan(fuzzUploadIdx);
    expect(steps[fuzzIdx].if).toBe("runner.os == 'Linux' && matrix.target == 'linux-x86_64'");
    expect(steps[fuzzUploadIdx].with.name).not.toMatch(/^clot-/);
    expect(steps[clotUploadIdx].if).toBeUndefined();
    // External-deps flag is gated through fuse-policy, and fuzz dep .clots stay outside uploaded paths.
    const compileStep = steps.find((s) => typeof s.run === "string" && s.run.includes("fetch-extract"));
    expect(compileStep.run).toContain("scripts/clot-ci.ts fuse-policy");
    expect(compileStep.run).toContain("--allow-external-deps");
    expect(steps[fuzzIdx].run).toContain("scripts/clot-ci.ts fetch-fuzz-deps");
    expect(steps[fuzzIdx].run).toContain('FUZZ_DEPS_DIR="${RUNNER_TEMP}/fuzz-deps"');
    expect(steps[fuzzIdx].run).toContain('"${FUZZ_CLOT_ARGS[@]}"');
    expect(String(steps[fuzzUploadIdx].with.path)).not.toContain("fuzz-deps");
    expect(String(steps[clotUploadIdx].with.path)).not.toContain("fuzz-deps");

    // Blood 0.0.23 readiness: isolated BLOOD_CACHE_DIR (0700 on POSIX), no BLOOD_DB export (avoids
    // --slot conflict), local/offline toolchain, plain output, release.json blood check, and pinned SHA-256s.
    const dlStep = steps.find((s) => typeof s.run === "string" && s.run.includes("blood.SHA256SUMS.txt"));
    expect(dlStep).toBeDefined();
    expect(dlStep.run).toContain("release.json blood");
    expect(dlStep.run).toContain("Join-Path $env:RUNNER_TEMP 'blood-cache'");
    expect(dlStep.run).toContain("chmod 700 $bloodCacheDir");
    expect(dlStep.run).toContain('"BLOOD_CACHE_DIR=$bloodCacheDir"');
    expect(dlStep.run).toContain('"BLOOD_TOOLCHAIN=local"');
    expect(dlStep.run).toContain('"BLOOD_TOOLCHAIN_AUTO=0"');
    expect(dlStep.run).toContain('"BLOOD_OFFLINE=1"');
    expect(dlStep.run).toContain('"NO_COLOR=1"');
    expect(dlStep.run).not.toMatch(/BLOOD_DB=/);
    for (const [asset, sha] of [
      ["blood-0.0.23-linux-x86_64.tar.gz", "22bc7b4896607dfc0d69dab91db54416b94367b81646e77d12054f682866ec9a"],
      ["blood-0.0.23-macos-arm64.tar.gz", "f211878a859e2c230a952092a10b07979783afc18d68ab321f4ea927c3e34355"],
      ["blood-0.0.23-windows-x86_64.zip", "5db3eb5c56217271f373b0000e5e6f8943a2eb22bf043af9d9da8aa95a2869dc"],
      ["blood-0.0.24-linux-x86_64.tar.gz", "e17a873659d8efbc8b772a50fdfda5d4caa34918f03d69b7bbc519028aceda94"],
      ["blood-0.0.24-macos-arm64.tar.gz", "092cfc0b1a1b47b59e237d0ccf419a0c39ccc57e2f88b348fea947490574fac7"],
      ["blood-0.0.24-windows-x86_64.zip", "4ccd1918b849cb54553112a2b00e8241a4e9b2b5f195dd6adef20937a86e1ab2"],
      ["blood-0.0.25-linux-x86_64.tar.gz", "0c5e90877eda2a174500dbe02f37b35b0c5e771a7e60919b3eb42cb517fd7e84"],
      ["blood-0.0.25-macos-arm64.tar.gz", "d480f13c805a11a829297fd5dcc9cb0cef71fbcbbacae87725dd3edaabdbe566"],
      ["blood-0.0.25-windows-x86_64.zip", "5a1b0c39c73243f5371d05e60f9f9880255f1d8e3b5069a86c4c77f4bf81b914"],
      ["blood-0.0.26-linux-x86_64.tar.gz", "48d8559540831112ae35d5699db990eec5176566eee8e3ac29505fd34e62c1e6"],
      ["blood-0.0.26-macos-arm64.tar.gz", "d057a989731a975d68da322a5cee546b72dff5a0553ae9a7df0bf3cdbe2bf028"],
      ["blood-0.0.26-windows-x86_64.zip", "99ce754484151e748bb0a02d67c5e2889c25ba56f1b1a805a28bc4d96d3f3cbb"],
      ["blood-0.0.27-linux-x86_64.tar.gz", "cf8ed8424b7a6bf28425c3464ba9f4d4c005bd0a3c424a14df612ece0e28878a"],
      ["blood-0.0.27-macos-arm64.tar.gz", "cc95dee3f8a31e936fe7514a99278d6b0498cbb72079a117b37cb08515e1ce2a"],
      ["blood-0.0.27-windows-x86_64.zip", "38552892462cdf22eb3e1cf50a91ad9946105e298c2b87b2864ae0acc6eb0051"],
      ["blood-0.0.28-linux-x86_64.tar.gz", "6722f48ec0407017595c0539682077132385607710f1657e3766884a6483365b"],
      ["blood-0.0.28-macos-arm64.tar.gz", "67037f4b13d6e8eacfd9f320dac2a02f9f6fe393263bed06d02ba281db2d9ee1"],
      ["blood-0.0.28-windows-x86_64.zip", "096ab95093b94792736121437f43f5eed7a240d14030196c126db79dd1f6aa0b"],
      ["blood-0.0.29-linux-x86_64.tar.gz", "9b79537d6096747979ea1d63d92a14aacd4a041ab8e1b4c6e8e74329ab421083"],
      ["blood-0.0.29-macos-arm64.tar.gz", "f9d08c66232ecf20ac9b57653e9556fd1f21e956e72cae2ba7cf829e303e7e86"],
      ["blood-0.0.29-windows-x86_64.zip", "d171ec135ccffc0ef69a218c25bcb349578775ad614adc26799cbc832d1388bb"],
      ["blood-0.0.30-linux-x86_64.tar.gz", "634709a5df3dcea0b6922ad6d48c426cfe92987f1457c4a13e678ab4915cf1ab"],
      ["blood-0.0.30-macos-arm64.tar.gz", "302e8fa1c7cdf15822870f8c4577eb7fd1f4796f06beedba6f545f2ac55007ed"],
      ["blood-0.0.30-windows-x86_64.zip", "cd2afe5aeeb4a63d72cf7800b27bb349a99b069ddbae7592852778dbf9fddbec"],
    ]) {
      expect(dlStep.run).toContain(`'${asset}'`);
      expect(dlStep.run).toContain(`'${sha}'`);
    }
    expect(steps[fuzzIdx].run).toContain('chmod 700 "$FUZZ_HOME" "$FUZZ_TMP"');
    expect(steps[fuzzIdx].run).toContain('NO_COLOR="1"');
    expect(steps[fuzzIdx].run).toContain('TERM="dumb"');
  });

  test("build-clots.yml parses cleanly, avoids raw expressions in run blocks, and logs skipped_deps", () => {
    const raw = readFileSync(join(REPO_ROOT, ".github", "workflows", "build-clots.yml"), "utf8");
    const wf = Bun.YAML.parse(raw) as any;
    expect(wf.permissions).toEqual({});
    expect(wf.jobs.plan.permissions).toEqual({ contents: "read" });
    for (const job of Object.values<any>(wf.jobs)) {
      for (const step of job.steps ?? []) {
        if (typeof step.run === "string") {
          expect(step.run).not.toContain("${{");
        }
      }
    }
    const planStep = wf.jobs.plan.steps.find((s: any) => s.id === "plan");
    expect(planStep.run).toContain(".skipped_deps");
    expect(planStep.run).toContain("::notice::");
    expect(planStep.run).toContain('gsub("%"; "%25")');
    expect(planStep.run).toContain('gsub("[[:cntrl:]]"; " ")');
  });

  test("build-clots.yml isolates workflow_dispatch build concurrency from push and keeps publish serialized (#147)", () => {
    const raw = readFileSync(join(REPO_ROOT, ".github", "workflows", "build-clots.yml"), "utf8");
    const wf = Bun.YAML.parse(raw) as any;
    expect(wf.concurrency).toBeUndefined();

    const targets: Array<[string, string, string]> = [
      ["build-linux", "publish-linux", "linux-x86_64"],
      ["build-windows", "publish-windows", "windows-x86_64"],
      ["build-macos", "publish-macos", "macos-arm64"],
    ];

    const evalGroup = (
      template: string,
      ctx: {
        ref: string;
        eventName: "push" | "workflow_dispatch";
        inputs?: { mod_id?: string | null; version?: string | null; marrow_version?: string | null } | null;
        plannedMarrow?: string;
      }
    ): string => {
      const expectedPrefix = template.slice(0, template.indexOf("${{"));
      const expected =
        `${expectedPrefix}\${{ github.ref }}\${{ github.event_name == 'workflow_dispatch' && ` +
        `format('-manual/{0}/{1}/{2}', github.event.inputs.mod_id || '_all', ` +
        `github.event.inputs.version || '_all', ` +
        `needs.plan.outputs.marrow_version || github.event.inputs.marrow_version || '_stable') || '' }}`;
      expect(template).toBe(expected);
      if (ctx.eventName !== "workflow_dispatch") {
        return `${expectedPrefix}${ctx.ref}`;
      }
      const modId = ctx.inputs?.mod_id || "_all";
      const ver = ctx.inputs?.version || "_all";
      const mver = ctx.plannedMarrow || ctx.inputs?.marrow_version || "_stable";
      return `${expectedPrefix}${ctx.ref}-manual/${modId}/${ver}/${mver}`;
    };

    const ref = "refs/heads/main";
    const pushGroupsAcrossOs = new Set<string>();
    const manualGroupsAcrossOs = new Set<string>();

    for (const [buildKey, publishKey, target] of targets) {
      const buildJob = wf.jobs[buildKey];
      expect(buildJob.permissions).toEqual({});
      expect(buildJob.needs).toBe("plan");
      expect(buildJob.concurrency["cancel-in-progress"]).toBe(false);
      expect(buildJob.concurrency.queue).toBeUndefined();

      const groupTpl = String(buildJob.concurrency.group);
      expect(groupTpl).not.toMatch(/\b(secrets|env|steps|runner|job)\./);

      const pushA = evalGroup(groupTpl, { ref, eventName: "push", inputs: null });
      const pushB = evalGroup(groupTpl, { ref, eventName: "push", inputs: null });
      expect(pushA).toBe(`build-clots-${target}-${ref}`);
      expect(pushB).toBe(pushA);
      pushGroupsAcrossOs.add(pushA.toLowerCase());

      const distinct = [
        pushA,
        evalGroup(groupTpl, {
          ref,
          eventName: "workflow_dispatch",
          inputs: { mod_id: "arcana", version: "0.0.2", marrow_version: "0.3.8" },
          plannedMarrow: "0.3.8",
        }),
        evalGroup(groupTpl, {
          ref,
          eventName: "workflow_dispatch",
          inputs: { mod_id: "earshot", version: "0.0.2", marrow_version: "0.3.8" },
          plannedMarrow: "0.3.8",
        }),
        evalGroup(groupTpl, {
          ref,
          eventName: "workflow_dispatch",
          inputs: { mod_id: "arcana", version: "0.0.1", marrow_version: "0.3.8" },
          plannedMarrow: "0.3.8",
        }),
        evalGroup(groupTpl, {
          ref,
          eventName: "workflow_dispatch",
          inputs: { mod_id: "arcana", version: "0.0.2", marrow_version: "0.3.9" },
          plannedMarrow: "0.3.9",
        }),
        evalGroup(groupTpl, {
          ref,
          eventName: "workflow_dispatch",
          inputs: { mod_id: "arcana", version: "", marrow_version: "0.3.8" },
          plannedMarrow: "0.3.8",
        }),
        evalGroup(groupTpl, {
          ref,
          eventName: "workflow_dispatch",
          inputs: { mod_id: "", version: "", marrow_version: "0.3.8" },
          plannedMarrow: "0.3.8",
        }),
        evalGroup(groupTpl, {
          ref,
          eventName: "workflow_dispatch",
          inputs: { mod_id: "", version: "", marrow_version: "" },
          plannedMarrow: "0.3.9",
        }),
        evalGroup(groupTpl, {
          ref,
          eventName: "workflow_dispatch",
          inputs: { mod_id: "all", version: "", marrow_version: "" },
          plannedMarrow: "0.3.9",
        }),
        evalGroup(groupTpl, {
          ref,
          eventName: "workflow_dispatch",
          inputs: { mod_id: "foo-bar", version: "0.0.1", marrow_version: "0.3.9" },
          plannedMarrow: "0.3.9",
        }),
        evalGroup(groupTpl, {
          ref,
          eventName: "workflow_dispatch",
          inputs: { mod_id: "foo", version: "bar-0.0.1", marrow_version: "0.3.9" },
          plannedMarrow: "0.3.9",
        }),
      ];
      // GitHub Actions concurrency group names are case-insensitive.
      expect(new Set(distinct.map((g) => g.toLowerCase())).size).toBe(distinct.length);
      manualGroupsAcrossOs.add(distinct[1].toLowerCase());

      // Identical manual dispatches (including omitted marrow_version resolving to stable) share a group.
      const implicitStable = evalGroup(groupTpl, {
        ref,
        eventName: "workflow_dispatch",
        inputs: { mod_id: "arcana", version: "0.0.2", marrow_version: "" },
        plannedMarrow: "0.3.9",
      });
      const explicitStable = evalGroup(groupTpl, {
        ref,
        eventName: "workflow_dispatch",
        inputs: { mod_id: "arcana", version: "0.0.2", marrow_version: "0.3.9" },
        plannedMarrow: "0.3.9",
      });
      expect(implicitStable).toBe(explicitStable);

      const publishJob = wf.jobs[publishKey];
      expect(publishJob.concurrency).toEqual({
        group: "publish-clots-${{ github.ref }}",
        "cancel-in-progress": false,
        queue: "max",
      });
    }

    expect(pushGroupsAcrossOs.size).toBe(3);
    expect(manualGroupsAcrossOs.size).toBe(3);
    expect(wf.jobs["build-macos"].with.max_parallel).toBe(4);

    const recoverRaw = readFileSync(join(REPO_ROOT, ".github", "workflows", "recover-clots.yml"), "utf8");
    const recoverWf = Bun.YAML.parse(recoverRaw) as any;
    expect(recoverWf.jobs.publish.concurrency).toEqual({
      group: "publish-clots-${{ github.ref }}",
      "cancel-in-progress": false,
      queue: "max",
    });
  });
});

describe("extractExternalRequiredDeps and buildPlan (#106)", () => {
  const rt = {
    marrow_version: "0.3.9",
    sdk_schema_hash: "0x4300B5E946B6B30F",
    blood_version: "0.0.22",
    mc: "26.4.1",
  };
  const codeLayer = {
    kind: "code",
    blake3: "a".repeat(64),
    size: 100,
    urls: ["https://github.com/MarrowMC/demo/releases/download/v0.0.1/demo-0.0.1.marrow"],
  };
  const clotLayer = (target: string, hash = rt.sdk_schema_hash) => ({
    kind: `clot-${target}`,
    blake3: "b".repeat(64),
    size: 512,
    sdk_schema_hash: hash,
    urls: [`https://github.com/MarrowMC/registry/releases/download/clots-demo-0.0.1/demo-0.0.1-${target}.clot`],
  });

  test("extractExternalRequiredDeps returns external deps and ignores SDK marrow/* deps", () => {
    expect(extractExternalRequiredDeps({})).toEqual([]);
    expect(extractExternalRequiredDeps({ deps: [] })).toEqual([]);
    expect(
      extractExternalRequiredDeps({
        deps: [
          { id: "marrow/kits/vanilla", req: "^0.1.0" },
          { id: "marrow/kits/studio", req: "*" },
        ],
      })
    ).toEqual([]);
    expect(
      extractExternalRequiredDeps({
        deps: [
          { id: "marrow/kits/vanilla", req: "^0.1.0" },
          { id: "accessories", req: "^0.0.1" },
          { id: "jei", req: ">=0.0.5, <0.1.0" },
        ],
      })
    ).toEqual([
      { id: "accessories", req: "^0.0.1" },
      { id: "jei", req: ">=0.0.5, <0.1.0" },
    ]);
  });

  test("extractExternalRequiredDeps fails closed on malformed or unsafe deps", () => {
    const bad: unknown[] = [
      "accessories",
      null,
      {},
      ["accessories"],
      [null],
      [[]],
      [{ id: "accessories" }],
      [{ req: "^0.0.1" }],
      [{ id: "accessories", req: "^0.0.1", url: "https://evil.example/x.clot" }],
      [{ id: "accessories", req: "^0.0.1", path: "../evil" }],
      [{ id: "../evil", req: "^0.0.1" }],
      [{ id: "marrow/../evil", req: "^0.0.1" }],
      [{ id: "marrow/", req: "^0.0.1" }],
      [{ id: "con", req: "^0.0.1" }],
      [{ id: "Accessories", req: "^0.0.1" }],
      [{ id: "accessories", req: "" }],
      [{ id: "accessories", req: " ^0.0.1" }],
      [{ id: "accessories", req: "^0.0.1\n::error::injected" }],
      [{ id: "accessories", req: "^0.0.1%0A" }],
      [{ id: "accessories", req: "^0.0.1; id" }],
      [
        { id: "accessories", req: "^0.0.1" },
        { id: "accessories", req: "^0.0.2" },
      ],
      Array.from({ length: MAX_MOD_DEPS + 1 }, (_, i) => ({ id: `dep-${i}`, req: "^0.0.1" })),
    ];
    for (const deps of bad) {
      expect(() => extractExternalRequiredDeps({ deps }, "demo@0.0.1")).toThrow();
    }
  });

  test("buildPlan skips versions with external required deps and records skipped_deps", () => {
    const accessories = {
      id: "accessories",
      versions: [{ version: "0.0.1", mc: "26.4.1", layers: [codeLayer] }],
    };
    const artifacts = {
      id: "artifacts",
      versions: [
        {
          version: "0.0.2",
          mc: "26.4.1",
          deps: [{ id: "accessories", req: "^0.0.1" }],
          layers: [codeLayer],
        },
      ],
    };
    const sdkOnly = {
      id: "kituser",
      versions: [
        {
          version: "0.0.1",
          mc: "26.4.1",
          deps: [{ id: "marrow/kits/vanilla", req: "^0.1.0" }],
          optional_deps: [{ id: "jei", req: "^0.0.5" }],
          layers: [codeLayer],
        },
      ],
    };

    const plan = buildPlan([accessories, artifacts, sdkOnly], rt, "", "");
    expect(plan.has_work).toBe(true);
    expect(plan.matrix.include.map((x: any) => x.mod_id)).not.toContain("artifacts");
    expect(plan.matrix_linux.include.map((x: any) => x.mod_id)).toEqual(["accessories", "kituser"]);
    expect(plan.matrix_windows.include.map((x: any) => x.mod_id)).toEqual(["accessories", "kituser"]);
    expect(plan.matrix_macos.include.map((x: any) => x.mod_id)).toEqual(["accessories", "kituser"]);
    expect(plan.skipped_deps).toHaveLength(1);
    expect(plan.skipped_deps[0]).toMatchObject({
      mod_id: "artifacts",
      version: "0.0.2",
      deps: [{ id: "accessories", req: "^0.0.1" }],
    });
    expect(plan.skipped_deps[0].reason).toContain("accessories ^0.0.1");
    expect(plan.skipped_deps[0].reason).toContain("v0.3.9");

    // Explicit mod_id filter still skips cleanly with has_work=false.
    const filtered = buildPlan([accessories, artifacts], rt, "artifacts", "0.0.2");
    expect(filtered.has_work).toBe(false);
    expect(filtered.has_work_linux).toBe(false);
    expect(filtered.has_work_windows).toBe(false);
    expect(filtered.has_work_macos).toBe(false);
    expect(filtered.matrix.include).toEqual([]);
    expect(filtered.skipped_deps).toHaveLength(1);
  });

  test("buildPlan omits yanked, codeless, and already-built versions from skipped_deps and rejects self/bad deps", () => {
    const mod = {
      id: "dependent",
      versions: [
        {
          version: "0.0.1",
          yanked: true,
          deps: [{ id: "accessories", req: "^0.0.1" }],
          layers: [codeLayer],
        },
        {
          version: "0.0.2",
          deps: [{ id: "accessories", req: "^0.0.1" }],
          layers: [],
        },
        {
          version: "0.0.3",
          deps: [{ id: "accessories", req: "^0.0.1" }],
          layers: [codeLayer, clotLayer("linux-x86_64")],
        },
      ],
    };
    const linOnly = buildPlan([mod], rt, "", "", "linux-x86_64");
    expect(linOnly.has_work).toBe(false);
    expect(linOnly.skipped_deps).toEqual([]);

    const winOnly = buildPlan([mod], rt, "", "", "windows-x86_64");
    expect(winOnly.has_work).toBe(false);
    expect(winOnly.skipped_deps.map((s) => s.version)).toEqual(["0.0.3"]);

    const selfDep = {
      id: "loopmod",
      versions: [{ version: "0.0.1", deps: [{ id: "loopmod", req: "^0.0.1" }], layers: [codeLayer] }],
    };
    expect(() => buildPlan([selfDep], rt, "", "")).toThrow(/cannot depend on itself/);

    const badDep = {
      id: "badmod",
      versions: [{ version: "0.0.1", deps: [{ id: "../etc", req: "^0.0.1" }], layers: [codeLayer] }],
    };
    expect(() => buildPlan([badDep], rt, "", "")).toThrow(/invalid dependency id/);
  });

  test("plan CLI skips real artifacts@0.0.2 on Marrow 0.3.7/0.3.8/0.3.9 backfills and enables it on 0.3.10", () => {
    for (const oldVer of ["0.3.7", "0.3.8", "0.3.9"]) {
      const res = Bun.spawnSync([process.execPath, "scripts/clot-ci.ts", "plan"], {
        cwd: REPO_ROOT,
        env: { ...process.env, MOD_ID: "artifacts", MOD_VERSION: "0.0.2", MARROW_VERSION: oldVer, TARGET: "" },
      });
      expect(res.exitCode).toBe(0);
      const parsed = JSON.parse(res.stdout.toString());
      expect(parsed.has_work).toBe(false);
      expect(parsed.matrix.include).toEqual([]);
      expect(parsed.skipped_deps).toHaveLength(1);
      expect(parsed.skipped_deps[0]).toMatchObject({
        mod_id: "artifacts",
        version: "0.0.2",
        deps: [{ id: "accessories", req: "^0.0.1" }],
      });
      expect(parsed.skipped_deps[0].reason).toContain(`v${oldVer}`);
    }

    const runtime = JSON.parse(readFileSync(join(REPO_ROOT, "runtime.json"), "utf8"));
    const rt0310 = resolveRuntimeTarget(runtime, "0.3.10");
    const artMod = JSON.parse(readFileSync(join(REPO_ROOT, "mods", "artifacts.json"), "utf8"));
    const art002 = artMod.versions.find((v: any) => v.version === "0.0.2");
    const present0310 = new Set(
      (art002.layers ?? [])
        .filter(
          (l: any) =>
            String(l.kind).startsWith("clot-") &&
            String(l.sdk_schema_hash ?? art002.sdk_schema_hash ?? "").toLowerCase() ===
              rt0310.sdk_schema_hash.toLowerCase()
        )
        .map((l: any) => l.kind)
    );
    const expectedMissing = 3 - present0310.size;

    const res0310 = Bun.spawnSync([process.execPath, "scripts/clot-ci.ts", "plan"], {
      cwd: REPO_ROOT,
      env: { ...process.env, MOD_ID: "artifacts", MOD_VERSION: "0.0.2", MARROW_VERSION: "0.3.10", TARGET: "" },
    });
    expect(res0310.exitCode).toBe(0);
    const parsed0310 = JSON.parse(res0310.stdout.toString());
    expect(parsed0310.skipped_deps).toEqual([]);
    expect(parsed0310.matrix.include).toHaveLength(expectedMissing);
    expect(parsed0310.has_work).toBe(expectedMissing > 0);
    for (const item of parsed0310.matrix.include) {
      expect(item.allow_external_deps).toBe(true);
      expect(item.marrow_version).toBe("0.3.10");
    }
  });
});

describe("external deps support on Marrow >= 0.3.10 (#106)", () => {
  const HASH_0310 = "0xAB1CF759741AB108";
  const HASH_039 = "0x4300B5E946B6B30F";
  const HASH_038 = "0xEFD215AE648041DD";
  const HASH_UNKNOWN = "0x1111222233334444";
  const rt0310: RuntimeTarget = {
    marrow_version: "0.3.10",
    sdk_schema_hash: HASH_0310,
    blood_version: "0.0.22",
    mc: "26.4.1",
    bmod_abi: 4,
    sdk_op_counts: [41, 26, 4],
    compatible_sdk_schema_hashes: [HASH_039, HASH_038],
  };
  const codeLayer = {
    kind: "code",
    blake3: "a".repeat(64),
    size: 100,
    urls: ["https://github.com/MarrowMC/demo/releases/download/v0.0.1/demo-0.0.1.marrow"],
  };
  const mkClotLayer = (
    id: string,
    ver: string,
    overrides: Record<string, unknown> = {}
  ) => ({
    kind: "clot-linux-x86_64",
    blake3: "b".repeat(64),
    size: 640,
    sdk_schema_hash: HASH_0310,
    bmod_abi: 4,
    marrow_version: "0.3.10",
    urls: [
      `https://github.com/MarrowMC/registry/releases/download/clots-${id}-${ver}-ab1cf759741a/${id}-${ver}-linux-x86_64.clot`,
    ],
    ...overrides,
  });

  function makeValidClotBytes(id: string, ver: string, bmodAbi: number, sdkHash: bigint): Uint8Array {
    const enc = new TextEncoder();
    const idB = enc.encode(id);
    const verB = enc.encode(ver);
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
  }

  test("supportsExternalDeps gates strictly on MIN_EXTERNAL_DEPS_MARROW_VERSION (0.3.10)", () => {
    expect(MIN_EXTERNAL_DEPS_MARROW_VERSION).toBe("0.3.10");
    for (const bad of ["", "0.2.99", "0.3.7", "0.3.8", "0.3.9", "0.3.9+build.1", "0.3.10-rc.1", "v0.3.10", "0.3", "bad"]) {
      expect(supportsExternalDeps(bad), `expected false for ${bad}`).toBe(false);
    }
    for (const ok of ["0.3.10", "0.3.10+build.1", "0.3.11-rc.1", "0.3.11", "0.4.0", "1.0.0"]) {
      expect(supportsExternalDeps(ok), `expected true for ${ok}`).toBe(true);
    }
  });

  test("compareSemver and matchesSemverReq match Marrow/Cargo semantics", () => {
    expect(compareSemver("0.3.9", "0.3.10")).toBe(-1);
    expect(compareSemver("0.3.10", "0.3.10+meta")).toBe(0);
    expect(compareSemver("1.0.0-alpha.1", "1.0.0-alpha.beta")).toBe(-1);
    expect(compareSemver("1.0.0-alpha.2", "1.0.0-alpha.10")).toBe(-1);
    expect(compareSemver("1.0.0-rc.1", "1.0.0")).toBe(-1);
    expect(compareSemver("1.0.0-01", "1.0.0")).toBeNull();

    // Caret zero-major and tilde (artifacts@0.0.2 ^0.0.1 vs artifacts@0.0.3 ~0.0.1).
    expect(matchesSemverReq("0.0.1", "^0.0.1")).toBe(true);
    expect(matchesSemverReq("0.0.2", "^0.0.1")).toBe(false);
    expect(matchesSemverReq("0.0.1", "0.0.1")).toBe(true);
    expect(matchesSemverReq("0.0.2", "0.0.1")).toBe(false);
    expect(matchesSemverReq("0.0.1", "~0.0.1")).toBe(true);
    expect(matchesSemverReq("0.0.2", "~0.0.1")).toBe(true);
    expect(matchesSemverReq("0.0.0", "~0.0.1")).toBe(false);
    expect(matchesSemverReq("0.1.0", "~0.0.1")).toBe(false);
    expect(matchesSemverReq("0.2.9", "^0.2.3")).toBe(true);
    expect(matchesSemverReq("0.3.0", "^0.2.3")).toBe(false);
    expect(matchesSemverReq("1.9.0", "^1.2.3")).toBe(true);
    expect(matchesSemverReq("2.0.0", "^1.2.3")).toBe(false);
    expect(matchesSemverReq("0.0.5", "^0.0")).toBe(true);
    expect(matchesSemverReq("0.1.0", "^0.0")).toBe(false);
    expect(matchesSemverReq("1.5.0", ">=1.0.0, <2.0.0 || ^3.0.0")).toBe(true);
    expect(matchesSemverReq("3.2.0", ">=1.0.0, <2.0.0 || ^3.0.0")).toBe(true);
    expect(matchesSemverReq("2.0.0", ">=1.0.0, <2.0.0 || ^3.0.0")).toBe(false);
    expect(matchesSemverReq("1.2.3", "1.2.*")).toBe(true);
    expect(matchesSemverReq("1.3.0", "1.2.*")).toBe(false);
    expect(matchesSemverReq("4.0.0", "*")).toBe(true);

    // Cargo prerelease gating.
    expect(matchesSemverReq("1.0.0-alpha.1", "*")).toBe(false);
    expect(matchesSemverReq("1.0.0-alpha.2", ">=1.0.0-alpha.1")).toBe(true);
    expect(matchesSemverReq("1.0.1-alpha.1", ">=1.0.0-alpha.1")).toBe(false);
    expect(matchesSemverReq("0.0.1", "bad;req")).toBe(false);
  });

  test("resolveRuntimeTarget carries compatible_sdk_schema_hashes without leaking onto older releases", () => {
    const sample = {
      latest: { stable: "0.3.10" },
      sdk_schema_hash: HASH_0310,
      bmod_abi: 4,
      compatible_sdk_schema_hashes: [HASH_039],
      blood: "0.0.22",
      mc: "26.4.1",
      releases: [
        { version: "0.3.10", sdk_schema_hash: HASH_0310, bmod_abi: 4, compatible_sdk_schema_hashes: [HASH_039, HASH_038] },
        { version: "0.3.4", sdk_schema_hash: HASH_038, bmod_abi: 4 },
      ],
    };
    expect(resolveRuntimeTarget(sample, "0.3.10").compatible_sdk_schema_hashes).toEqual([HASH_039, HASH_038]);
    expect(resolveRuntimeTarget(sample, "0.3.4").compatible_sdk_schema_hashes).toBeUndefined();
    expect(() =>
      resolveRuntimeTarget(
        { ...sample, releases: [{ version: "0.3.10", sdk_schema_hash: HASH_0310, compatible_sdk_schema_hashes: ["nope"] }] },
        "0.3.10"
      )
    ).toThrow(/compatible_sdk_schema_hashes/);
  });

  test("resolveRuntimeTarget honors per-release blood versions, fails closed when missing, and covers runtime.json", () => {
    const mixed = {
      latest: { stable: "0.3.12" },
      sdk_schema_hash: "0x1111222233334444",
      blood: "0.0.23",
      mc: "26.4.1",
      releases: [
        { tag: "v0.3.12", version: "0.3.12", blood: "0.0.23", sdk_schema_hash: "0x1111222233334444" },
        { tag: "v0.3.10", version: "0.3.10", blood: "0.0.22", sdk_schema_hash: HASH_0310 },
        { tag: "v0.3.7", version: "0.3.7", blood: "0.0.22", sdk_schema_hash: HASH_038 },
        { tag: "v0.3.2", version: "0.3.2", blood: "0.0.19", sdk_schema_hash: HASH_039 },
      ],
    };
    expect(resolveRuntimeTarget(mixed, "").blood_version).toBe("0.0.23");
    expect(resolveRuntimeTarget(mixed, "0.3.12").blood_version).toBe("0.0.23");
    expect(resolveRuntimeTarget(mixed, "0.3.10").blood_version).toBe("0.0.22");
    expect(resolveRuntimeTarget(mixed, "0.3.7").blood_version).toBe("0.0.22");
    expect(resolveRuntimeTarget(mixed, "0.3.2").blood_version).toBe("0.0.19");

    expect(() =>
      resolveRuntimeTarget({ latest: { stable: "0.3.12" }, sdk_schema_hash: "0x1111222233334444", releases: [] }, "")
    ).toThrow(/invalid blood version/);
    expect(() =>
      resolveRuntimeTarget({ ...mixed, releases: [{ version: "0.3.12", blood: "0.0.23+meta", sdk_schema_hash: "0x1111222233334444" }] }, "0.3.12")
    ).toThrow(/invalid blood version/);

    // Every release in the real runtime.json must explicitly pin its own Blood version so
    // bumping top-level blood never changes the compiler used for historical backfills.
    const realRt = JSON.parse(readFileSync(join(REPO_ROOT, "runtime.json"), "utf8"));
    expect(typeof realRt.blood).toBe("string");
    for (const rel of realRt.releases) {
      expect(typeof rel.blood).toBe("string");
      expect(resolveRuntimeTarget(realRt, rel.version).blood_version).toBe(rel.blood);
    }
    expect(resolveRuntimeTarget(realRt, "0.3.28").blood_version).toBe("0.0.28");
    expect(resolveRuntimeTarget(realRt, "0.3.27").blood_version).toBe("0.0.27");
    expect(resolveRuntimeTarget(realRt, "0.3.26").blood_version).toBe("0.0.26");
    expect(resolveRuntimeTarget(realRt, "0.3.25").blood_version).toBe("0.0.26");
    expect(resolveRuntimeTarget(realRt, "0.3.24").blood_version).toBe("0.0.26");
    expect(resolveRuntimeTarget(realRt, "0.3.23").blood_version).toBe("0.0.26");
    expect(resolveRuntimeTarget(realRt, "0.3.22").blood_version).toBe("0.0.25");
    expect(resolveRuntimeTarget(realRt, "0.3.21").blood_version).toBe("0.0.25");
    expect(resolveRuntimeTarget(realRt, "0.3.20").blood_version).toBe("0.0.25");
    expect(resolveRuntimeTarget(realRt, "0.3.19").blood_version).toBe("0.0.25");
    expect(resolveRuntimeTarget(realRt, "0.3.18").blood_version).toBe("0.0.25");
    expect(resolveRuntimeTarget(realRt, "0.3.17").blood_version).toBe("0.0.25");
    expect(resolveRuntimeTarget(realRt, "0.3.16").blood_version).toBe("0.0.24");
    expect(resolveRuntimeTarget(realRt, "0.3.15").blood_version).toBe("0.0.23");
    expect(resolveRuntimeTarget(realRt, "0.3.14").blood_version).toBe("0.0.23");
    expect(resolveRuntimeTarget(realRt, "0.3.13").blood_version).toBe("0.0.23");
    expect(resolveRuntimeTarget(realRt, "0.3.12").blood_version).toBe("0.0.23");
    expect(resolveRuntimeTarget(realRt, "0.3.11").blood_version).toBe("0.0.22");
    expect(resolveRuntimeTarget(realRt, "0.3.10").blood_version).toBe("0.0.22");
    expect(resolveRuntimeTarget(realRt, "0.3.7").blood_version).toBe("0.0.22");
    expect(resolveRuntimeTarget(realRt, "0.3.2").blood_version).toBe("0.0.19");
  });

  test("resolveFusePolicy enables --allow-external-deps only for non-empty external deps on >= 0.3.10", () => {
    const plain = makeMod({ versions: [{ version: "0.0.1", yanked: false }] });
    expect(resolveFusePolicy(plain, "demo", "0.0.1", "0.3.10")).toEqual({
      allow_external_deps: false,
      external_deps: [],
      reason: "no external required deps",
    });
    expect(resolveFusePolicy(plain, "demo", "0.0.1", "0.3.9").allow_external_deps).toBe(false);

    const sdkOnly = makeMod({
      versions: [{ version: "0.0.1", deps: [{ id: "marrow/kits/vanilla", req: "^0.1.0" }] }],
    });
    expect(resolveFusePolicy(sdkOnly, "demo", "0.0.1", "0.3.10").allow_external_deps).toBe(false);

    const withDep = makeMod({
      versions: [{ version: "0.0.2", deps: [{ id: "accessories", req: "^0.0.1" }] }],
    });
    expect(resolveFusePolicy(withDep, "demo", "0.0.2", "0.3.10")).toMatchObject({
      allow_external_deps: true,
      external_deps: [{ id: "accessories", req: "^0.0.1" }],
    });
    expect(() => resolveFusePolicy(withDep, "demo", "0.0.2", "0.3.9")).toThrow(/requires Marrow >= v0\.3\.10/);
    expect(() => resolveFusePolicy(withDep, "demo", "0.0.2", "0.3.10-rc.1")).toThrow(/requires Marrow >= v0\.3\.10/);

    const yanked = makeMod({
      versions: [{ version: "0.0.2", yanked: true, deps: [{ id: "accessories", req: "^0.0.1" }] }],
    });
    expect(() => resolveFusePolicy(yanked, "demo", "0.0.2", "0.3.10")).toThrow(/yanked/);
  });

  test("selectCompatibleClotLayer prefers exact hash, else newest compatible ABI-4+ layer, and fails closed", () => {
    const ver = {
      version: "0.0.1",
      layers: [
        mkClotLayer("acc", "0.0.1", { sdk_schema_hash: HASH_038, marrow_version: "0.3.8", blake3: "1".repeat(64) }),
        mkClotLayer("acc", "0.0.1", {
          sdk_schema_hash: HASH_039,
          marrow_version: "0.3.9",
          sdk_op_counts: [41, 26, 4],
          blake3: "2".repeat(64),
        }),
        mkClotLayer("acc", "0.0.1", { sdk_schema_hash: HASH_UNKNOWN, marrow_version: "0.3.99", blake3: "3".repeat(64) }),
      ],
    };
    const compat = selectCompatibleClotLayer(ver, "linux-x86_64", rt0310);
    expect(compat).toMatchObject({ blake3: "2".repeat(64), exact: false, marrow_version: "0.3.9" });

    // Exact match wins even after a compatible layer.
    const withExact = {
      version: "0.0.1",
      layers: [...ver.layers, mkClotLayer("acc", "0.0.1", { sdk_schema_hash: HASH_0310.toLowerCase(), blake3: "9".repeat(64) })],
    };
    expect(selectCompatibleClotLayer(withExact, "linux-x86_64", rt0310)).toMatchObject({
      blake3: "9".repeat(64),
      exact: true,
    });

    // Rejects ABI mismatch, empty/omitted compat list, wider sdk_op_counts, zero hash, and untrusted URLs.
    expect(selectCompatibleClotLayer(ver, "linux-x86_64", { ...rt0310, compatible_sdk_schema_hashes: [] })).toBeNull();
    expect(selectCompatibleClotLayer(ver, "linux-x86_64", { ...rt0310, compatible_sdk_schema_hashes: undefined })).toBeNull();
    expect(
      selectCompatibleClotLayer(
        { version: "0.0.1", layers: [mkClotLayer("acc", "0.0.1", { sdk_schema_hash: HASH_039, bmod_abi: 3 })] },
        "linux-x86_64",
        rt0310
      )
    ).toBeNull();
    expect(
      selectCompatibleClotLayer(
        { version: "0.0.1", layers: [mkClotLayer("acc", "0.0.1", { sdk_schema_hash: HASH_039, sdk_op_counts: [41, 27, 4] })] },
        "linux-x86_64",
        rt0310
      )
    ).toBeNull();
    expect(
      selectCompatibleClotLayer(
        { version: "0.0.1", layers: [mkClotLayer("acc", "0.0.1", { sdk_schema_hash: "0x0000000000000000" })] },
        "linux-x86_64",
        rt0310
      )
    ).toBeNull();
    expect(
      selectCompatibleClotLayer(
        { version: "0.0.1", layers: [mkClotLayer("acc", "0.0.1", { urls: ["https://evil.example/acc.clot"] })] },
        "linux-x86_64",
        rt0310
      )
    ).toBeNull();
  });

  test("resolveFuzzDeps resolves transitive diamonds in dependency-first order and enforces safety gates", () => {
    const mk = (id: string, deps: Array<{ id: string; req: string }> = [], extra: Record<string, unknown> = {}) => ({
      id,
      official: true,
      side: "both",
      versions: [{ version: "0.0.1", mc: "26.4.1", deps, layers: [codeLayer, mkClotLayer(id, "0.0.1")] }],
      ...extra,
    });
    const mods = new Map<string, any>([
      ["app", mk("app", [{ id: "zeta", req: "^0.0.1" }, { id: "alpha", req: "^0.0.1" }, { id: "marrow/kits/vanilla", req: "*" }])],
      ["alpha", mk("alpha", [{ id: "base", req: "^0.0.1" }])],
      ["zeta", mk("zeta", [{ id: "base", req: "~0.0.1" }])],
      ["base", mk("base")],
    ]);
    const ok = resolveFuzzDeps(mods, "app", "0.0.1", rt0310);
    expect(ok.ok).toBe(true);
    if (ok.ok) {
      expect(ok.deps.map((d) => d.mod_id)).toEqual(["base", "alpha", "zeta"]);
    }

    // Non-official transitive dep is refused.
    const nonOff = new Map(mods);
    nonOff.set("base", mk("base", [], { official: false }));
    expect(resolveFuzzDeps(nonOff, "app", "0.0.1", rt0310)).toMatchObject({ ok: false, kind: "non_official_dep" });

    // Non-official root throws.
    const nonOffRoot = new Map(mods);
    nonOffRoot.set("app", mk("app", [{ id: "base", req: "*" }], { official: false }));
    expect(() => resolveFuzzDeps(nonOffRoot, "app", "0.0.1", rt0310)).toThrow(/non-official/);

    // Non-linux target throws.
    expect(() => resolveFuzzDeps(mods, "app", "0.0.1", rt0310, "windows-x86_64")).toThrow(/linux-x86_64/);

    // Missing compatible clot skips newer unbuilt version when an older matching version is built, else missing_clot.
    const fallback = new Map<string, any>([
      ["app", mk("app", [{ id: "acc", req: "~0.0.1" }])],
      [
        "acc",
        {
          id: "acc",
          official: true,
          versions: [
            { version: "0.0.1", mc: "26.4.1", layers: [codeLayer, mkClotLayer("acc", "0.0.1", { sdk_schema_hash: HASH_039, marrow_version: "0.3.9" })] },
            { version: "0.0.2", mc: "26.4.1", layers: [codeLayer] },
          ],
        },
      ],
    ]);
    const fbRes = resolveFuzzDeps(fallback, "app", "0.0.1", rt0310);
    expect(fbRes.ok).toBe(true);
    if (fbRes.ok) expect(fbRes.deps[0]).toMatchObject({ mod_id: "acc", version: "0.0.1" });

    fallback.set("app", mk("app", [{ id: "acc", req: "^0.0.2" }]));
    expect(resolveFuzzDeps(fallback, "app", "0.0.1", rt0310)).toMatchObject({ ok: false, kind: "missing_clot" });

    // Version conflict.
    const conflict = new Map<string, any>([
      ["app", mk("app", [{ id: "aa", req: "*" }, { id: "bb", req: "*" }])],
      ["aa", mk("aa", [{ id: "cc", req: "~0.0.1" }])],
      ["bb", mk("bb", [{ id: "cc", req: "^0.0.1" }])],
      [
        "cc",
        {
          id: "cc",
          official: true,
          versions: [
            { version: "0.0.1", mc: "26.4.1", layers: [codeLayer, mkClotLayer("cc", "0.0.1")] },
            { version: "0.0.2", mc: "26.4.1", layers: [codeLayer, mkClotLayer("cc", "0.0.2")] },
          ],
        },
      ],
    ]);
    expect(resolveFuzzDeps(conflict, "app", "0.0.1", rt0310)).toMatchObject({ ok: false, kind: "version_conflict" });

    // Cycle (including back to root).
    const cyc = new Map<string, any>([
      ["app", mk("app", [{ id: "aa", req: "*" }])],
      ["aa", mk("aa", [{ id: "bb", req: "*" }])],
      ["bb", mk("bb", [{ id: "app", req: "*" }])],
    ]);
    const cycRes = resolveFuzzDeps(cyc, "app", "0.0.1", rt0310);
    expect(cycRes).toMatchObject({ ok: false, kind: "cycle" });
    if (!cycRes.ok) expect(cycRes.reason).toContain("app -> aa -> bb -> app");

    // Depth bound (32 ok, 33 rejected, including shortcut edge from root to tail).
    const makeChain = (len: number, shortcut = false) => {
      const m = new Map<string, any>();
      const rootDeps = [{ id: "n-1", req: "*" }];
      if (shortcut) rootDeps.push({ id: `n-${len}`, req: "*" });
      m.set("app", mk("app", rootDeps));
      for (let i = 1; i <= len; i++) {
        m.set(`n-${i}`, mk(`n-${i}`, i < len ? [{ id: `n-${i + 1}`, req: "*" }] : []));
      }
      return m;
    };
    expect(resolveFuzzDeps(makeChain(MAX_FUZZ_DEP_DEPTH), "app", "0.0.1", rt0310).ok).toBe(true);
    expect(resolveFuzzDeps(makeChain(MAX_FUZZ_DEP_DEPTH + 1), "app", "0.0.1", rt0310)).toMatchObject({
      ok: false,
      kind: "depth_exceeded",
    });
    expect(resolveFuzzDeps(makeChain(MAX_FUZZ_DEP_DEPTH + 1, true), "app", "0.0.1", rt0310)).toMatchObject({
      ok: false,
      kind: "depth_exceeded",
    });

    // Count bound (65 transitive deps across two branches).
    const wide = new Map<string, any>();
    const b1 = Array.from({ length: 32 }, (_, i) => ({ id: `l-${i}`, req: "*" }));
    const b2 = Array.from({ length: 31 }, (_, i) => ({ id: `r-${i}`, req: "*" }));
    wide.set("app", mk("app", [{ id: "hub-a", req: "*" }, { id: "hub-b", req: "*" }]));
    wide.set("hub-a", mk("hub-a", b1));
    wide.set("hub-b", mk("hub-b", b2));
    for (const d of [...b1, ...b2]) wide.set(d.id, mk(d.id));
    expect(wide.size - 1).toBe(MAX_FUZZ_DEP_COUNT + 1);
    expect(resolveFuzzDeps(wide, "app", "0.0.1", rt0310)).toMatchObject({ ok: false, kind: "count_exceeded" });

    // Total byte-size bound.
    const big = new Map<string, any>();
    const bigCount = Math.floor(MAX_FUZZ_DEPS_TOTAL_BYTES / MAX_CLOT_BYTES) + 1;
    const bigDeps = Array.from({ length: bigCount }, (_, i) => ({ id: `big-${i}`, req: "*" }));
    big.set("app", mk("app", bigDeps));
    for (const d of bigDeps) {
      big.set(d.id, {
        id: d.id,
        official: true,
        versions: [{ version: "0.0.1", mc: "26.4.1", layers: [codeLayer, mkClotLayer(d.id, "0.0.1", { size: MAX_CLOT_BYTES })] }],
      });
    }
    expect(resolveFuzzDeps(big, "app", "0.0.1", rt0310)).toMatchObject({ ok: false, kind: "size_exceeded" });
  });

  test("buildPlan on 0.3.10 enables external deps, skips only linux-x86_64 when fuzz dep clot is missing, and keeps normal mods false", () => {
    const accUnbuilt = {
      id: "accessories",
      official: true,
      side: "both",
      versions: [{ version: "0.0.1", mc: "26.4.1", layers: [codeLayer] }],
    };
    const art = {
      id: "artifacts",
      official: true,
      side: "both",
      versions: [{ version: "0.0.2", mc: "26.4.1", deps: [{ id: "accessories", req: "^0.0.1" }], layers: [codeLayer] }],
    };
    const clientMod = {
      id: "clienthud",
      official: true,
      side: "client",
      versions: [{ version: "0.0.1", mc: "26.4.1", deps: [{ id: "accessories", req: "^0.0.1" }], layers: [codeLayer] }],
    };
    const communityMod = {
      id: "commmod",
      official: false,
      side: "both",
      versions: [{ version: "0.0.1", mc: "26.4.1", deps: [{ id: "accessories", req: "^0.0.1" }], layers: [codeLayer] }],
    };

    const p1 = buildPlan([accUnbuilt, art, clientMod, communityMod], rt0310, "", "");
    expect(p1.matrix_linux.include.map((x: any) => x.mod_id)).toEqual(["accessories", "clienthud", "commmod"]);
    expect(p1.matrix_windows.include.map((x: any) => x.mod_id)).toEqual(["accessories", "artifacts", "clienthud", "commmod"]);
    expect(p1.matrix_macos.include.map((x: any) => x.mod_id)).toEqual(["accessories", "artifacts", "clienthud", "commmod"]);
    expect(p1.matrix_linux.include.find((x: any) => x.mod_id === "accessories").allow_external_deps).toBe(false);
    expect(p1.matrix_windows.include.find((x: any) => x.mod_id === "artifacts").allow_external_deps).toBe(true);
    expect(p1.skipped_deps).toHaveLength(1);
    expect(p1.skipped_deps[0]).toMatchObject({ mod_id: "artifacts", version: "0.0.2", target: "linux-x86_64" });
    expect(p1.skipped_deps[0].reason).toContain("no compatible clot-linux-x86_64");

    // Once a compatible accessories clot-linux-x86_64 exists, artifacts builds on all 3 targets.
    const accBuilt = {
      ...accUnbuilt,
      versions: [
        {
          version: "0.0.1",
          mc: "26.4.1",
          layers: [codeLayer, mkClotLayer("accessories", "0.0.1", { sdk_schema_hash: HASH_039, marrow_version: "0.3.9" })],
        },
      ],
    };
    const p2 = buildPlan([accBuilt, art], rt0310, "artifacts", "0.0.2");
    expect(p2.skipped_deps).toEqual([]);
    expect(p2.matrix.include.map((x: any) => x.target).sort()).toEqual(["linux-x86_64", "macos-arm64", "windows-x86_64"]);
    expect(p2.matrix.include.every((x: any) => x.allow_external_deps === true)).toBe(true);

    // Non-official dep skips linux-x86_64 cleanly instead of running third-party code in marrow fuzz.
    const accThirdParty = { ...accBuilt, official: false };
    const p3 = buildPlan([accThirdParty, art], rt0310, "artifacts", "0.0.2", "linux-x86_64");
    expect(p3.has_work).toBe(false);
    expect(p3.skipped_deps[0].reason).toContain("not official: true");

    // Missing mod entry and cycles fail closed in buildPlan.
    expect(() => buildPlan([art], rt0310, "artifacts", "0.0.2", "linux-x86_64")).toThrow(/not in mods\//);
  });

  test("buildPlan prioritizes playable latest versions, caps deterministically at maxJobs, and rejects bad caps", () => {
    expect(MAX_MATRIX_JOBS).toBe(256);
    expect(parseMaxJobs(undefined)).toBe(256);
    expect(parseMaxJobs("")).toBe(256);
    expect(parseMaxJobs(" 64 ")).toBe(64);
    expect(parseMaxJobs("256")).toBe(256);
    for (const bad of ["0", "-1", "257", "12.5", "abc", "1e2"]) {
      expect(() => parseMaxJobs(bad)).toThrow(/invalid max_jobs/);
    }

    const compatLin = (id: string, ver: string) =>
      mkClotLayer(id, ver, { sdk_schema_hash: HASH_039, marrow_version: "0.3.9" });
    const mods = [
      {
        id: "z-off-unbuilt",
        official: true,
        side: "both",
        versions: [
          { version: "0.0.1", mc: "26.4.1", layers: [codeLayer] },
          { version: "0.0.2", mc: "26.4.1", layers: [codeLayer] },
        ],
      },
      {
        id: "a-comm-unbuilt",
        official: false,
        side: "both",
        versions: [
          { version: "0.0.1", mc: "26.4.1", layers: [codeLayer] },
          { version: "0.0.2", mc: "26.4.1", layers: [codeLayer] },
        ],
      },
      {
        id: "b-off-compat",
        official: true,
        side: "both",
        versions: [{ version: "0.0.3", mc: "26.4.1", layers: [codeLayer, compatLin("b-off-compat", "0.0.3")] }],
      },
      {
        id: "a-comm-compat",
        official: false,
        side: "both",
        versions: [{ version: "0.0.4", mc: "26.4.1", layers: [codeLayer, compatLin("a-comm-compat", "0.0.4")] }],
      },
    ];
    const full = buildPlan(mods, rt0310, "", "", "linux-x86_64");
    expect(full.truncated).toBe(false);
    expect(full.counts["linux-x86_64"]).toEqual({ selected: 6, total_missing: 6, remaining: 0, pack_blocking: 0 });
    expect(full.matrix_linux.include.map((x: any) => `${x.mod_id}@${x.version}`)).toEqual([
      "z-off-unbuilt@0.0.2",
      "a-comm-unbuilt@0.0.2",
      "b-off-compat@0.0.3",
      "a-comm-compat@0.0.4",
      "z-off-unbuilt@0.0.1",
      "a-comm-unbuilt@0.0.1",
    ]);

    const capped = buildPlan(mods, rt0310, "", "", "linux-x86_64", 3);
    expect(capped.truncated).toBe(true);
    expect(capped.max_jobs).toBe(3);
    expect(capped.counts["linux-x86_64"]).toEqual({ selected: 3, total_missing: 6, remaining: 3, pack_blocking: 0 });
    expect(capped.matrix_linux.include.map((x: any) => `${x.mod_id}@${x.version}`)).toEqual([
      "z-off-unbuilt@0.0.2",
      "a-comm-unbuilt@0.0.2",
      "b-off-compat@0.0.3",
    ]);
    expect(capped.matrix.include).toHaveLength(3);

    // > 256 missing jobs truncates cleanly to 256 instead of throwing.
    const many = Array.from({ length: 275 }, (_, i) => ({
      id: `mod-${String(i).padStart(3, "0")}`,
      official: i === 274,
      side: "both",
      versions: [{ version: "0.0.1", mc: "26.4.1", layers: [codeLayer] }],
    }));
    const big = buildPlan(many, rt0310, "", "", "linux-x86_64");
    expect(big.truncated).toBe(true);
    expect(big.counts["linux-x86_64"]).toEqual({ selected: 256, total_missing: 275, remaining: 19, pack_blocking: 0 });
    expect(big.matrix_linux.include[0].mod_id).toBe("mod-274");

    // Tier 0: mods pinned by the latest non-yanked version of an official pack with 0 compatible .clots
    // jump ahead of all other 0-.clot mods (even if community or an older pinned version); already-compatible
    // pinned mods and non-official/yanked pack versions are not promoted to tier 0.
    const pinned = collectOfficialPackPinnedKeys([
      {
        id: "off-pack",
        official: true,
        versions: [
          { version: "0.0.1", yanked: false, mods: [{ id: "z-off-unbuilt", version: "0.0.1" }] },
          {
            version: "0.0.2",
            yanked: false,
            mods: [
              { id: "a-comm-unbuilt", version: "0.0.1" },
              { id: "a-comm-compat", version: "0.0.4" },
            ],
          },
          { version: "0.0.3", yanked: true, mods: [{ id: "z-off-unbuilt", version: "0.0.2" }] },
        ],
      },
      {
        id: "comm-pack",
        official: false,
        versions: [{ version: "0.0.1", yanked: false, mods: [{ id: "a-comm-unbuilt", version: "0.0.2" }] }],
      },
    ]);
    expect([...pinned].sort()).toEqual(["a-comm-compat@0.0.4", "a-comm-unbuilt@0.0.1"]);
    const withPack = buildPlan(mods, rt0310, "", "", "linux-x86_64", 2, pinned);
    expect(withPack.counts["linux-x86_64"]).toEqual({ selected: 2, total_missing: 6, remaining: 4, pack_blocking: 1 });
    expect(withPack.matrix_linux.include.map((x: any) => `${x.mod_id}@${x.version}`)).toEqual([
      "a-comm-unbuilt@0.0.1",
      "z-off-unbuilt@0.0.2",
    ]);

    // mod_id scoping still works cleanly alongside maxJobs.
    const scoped = buildPlan(mods, rt0310, "z-off-unbuilt", "", "linux-x86_64", 1);
    expect(scoped.matrix_linux.include.map((x: any) => `${x.mod_id}@${x.version}`)).toEqual(["z-off-unbuilt@0.0.2"]);
    expect(scoped.counts["linux-x86_64"]).toEqual({ selected: 1, total_missing: 2, remaining: 1, pack_blocking: 0 });

    // CLI --max-jobs flag works on the real registry and rejects invalid values.
    const cliOk = Bun.spawnSync([process.execPath, "scripts/clot-ci.ts", "plan", "--max-jobs", "5"], {
      cwd: REPO_ROOT,
      env: { ...process.env, MOD_ID: "", MOD_VERSION: "", MARROW_VERSION: "", TARGET: "linux-x86_64", MAX_JOBS: "" },
    });
    expect(cliOk.exitCode).toBe(0);
    const parsed = JSON.parse(cliOk.stdout.toString("utf8"));
    expect(parsed.max_jobs).toBe(5);
    expect(parsed.matrix_linux.include.length).toBeLessThanOrEqual(5);

    const cliBad = Bun.spawnSync([process.execPath, "scripts/clot-ci.ts", "plan", "--max-jobs=257"], {
      cwd: REPO_ROOT,
    });
    expect(cliBad.exitCode).toBe(1);
    expect(() => buildPlan(mods, rt0310, "", "", "linux-x86_64", 0)).toThrow(/invalid max_jobs/);
    expect(() => buildPlan(mods, rt0310, "", "", "linux-x86_64", 257)).toThrow(/invalid max_jobs/);
  });

  test("fetchTrustedClotBytes and fetchFuzzDeps enforce URL/redirect allowlist, exact size, BLAKE3, and scanClotBinary", async () => {
    const validBytes = makeValidClotBytes("accessories", "0.0.1", 4, BigInt(HASH_039));
    const validB3 = blake3Hex(validBytes);
    const trustedUrl =
      "https://github.com/MarrowMC/registry/releases/download/clots-accessories-0.0.1-4300b5e946b6/accessories-0.0.1-linux-x86_64.clot";
    const cdnUrl = "https://objects.githubusercontent.com/github-production-release-asset/acc.clot?sig=ok";

    const dep: ResolvedFuzzDep = {
      mod_id: "accessories",
      version: "0.0.1",
      layer: {
        kind: "clot-linux-x86_64",
        blake3: validB3,
        size: validBytes.length,
        sdk_schema_hash: HASH_039,
        bmod_abi: 4,
        marrow_version: "0.3.9",
        urls: [trustedUrl],
        exact: false,
      },
    };

    const dir = mkdtempSync(join(tmpdir(), "clot-ci-fuzz-deps-"));
    try {
      // Happy path with manual redirect to allowlisted GitHub release asset CDN.
      const okFetch = (async (input: string | URL | Request) => {
        const u = String(input);
        if (u === trustedUrl) return new Response(null, { status: 302, headers: { location: cdnUrl } });
        if (u === cdnUrl) {
          return new Response(validBytes, { status: 200, headers: { "content-length": String(validBytes.length) } });
        }
        throw new Error(`unexpected URL ${u}`);
      }) as typeof fetch;
      const paths = await fetchFuzzDeps([dep], dir, okFetch, 4);
      expect(paths).toEqual([join(dir, "accessories-0.0.1-linux-x86_64.clot")]);
      expect(blake3Hex(new Uint8Array(readFileSync(paths[0])))).toBe(validB3);

      // Untrusted start URL never calls fetch.
      let called = false;
      await expect(
        fetchTrustedClotBytes(["https://evil.example/a.clot"], validBytes.length, validB3, "x", (async () => {
          called = true;
          return new Response(validBytes);
        }) as typeof fetch)
      ).rejects.toThrow(/untrusted clot URL/);
      expect(called).toBe(false);

      // Untrusted redirect host and HTTPS downgrade rejected.
      for (const loc of [
        "https://evil.example/a.clot",
        "http://objects.githubusercontent.com/a.clot",
        "https://objects.githubusercontent.com:8443/a.clot",
      ]) {
        await expect(
          fetchTrustedClotBytes([trustedUrl], validBytes.length, validB3, "x", (async () =>
            new Response(null, { status: 302, headers: { location: loc } })) as typeof fetch)
        ).rejects.toThrow(/untrusted/);
      }

      // Redirect loop rejected.
      await expect(
        fetchTrustedClotBytes([trustedUrl], validBytes.length, validB3, "x", (async () =>
          new Response(null, { status: 302, headers: { location: trustedUrl } })) as typeof fetch)
      ).rejects.toThrow(/too many redirects/);

      // Oversized and truncated streaming bodies rejected.
      const bigger = new Uint8Array(validBytes.length + 1);
      bigger.set(validBytes);
      await expect(
        fetchTrustedClotBytes([trustedUrl], validBytes.length, validB3, "x", (async () =>
          new Response(bigger, { status: 200 })) as typeof fetch)
      ).rejects.toThrow(/size mismatch|content-length mismatch/);
      await expect(
        fetchTrustedClotBytes([trustedUrl], validBytes.length, validB3, "x", (async () =>
          new Response(validBytes.subarray(0, validBytes.length - 1), { status: 200 })) as typeof fetch)
      ).rejects.toThrow(/size mismatch|content-length mismatch/);

      // BLAKE3 mismatch rejected.
      const tampered = new Uint8Array(validBytes);
      tampered[tampered.length - 1] ^= 0xff;
      await expect(
        fetchTrustedClotBytes([trustedUrl], validBytes.length, validB3, "x", (async () =>
          new Response(tampered, { status: 200 })) as typeof fetch)
      ).rejects.toThrow(/blake3 mismatch/);

      // Wrong mod_id or bmod_abi inside .clot fails scanClotBinary even if BLAKE3 matches.
      const wrongMod = makeValidClotBytes("other", "0.0.1", 4, BigInt(HASH_039));
      await expect(
        fetchFuzzDeps(
          [{ ...dep, layer: { ...dep.layer, blake3: blake3Hex(wrongMod), size: wrongMod.length } }],
          join(dir, "bad-mod"),
          (async () => new Response(wrongMod, { status: 200 })) as typeof fetch,
          4
        )
      ).rejects.toThrow(/failed verification/);

      const wrongAbi = makeValidClotBytes("accessories", "0.0.1", 3, BigInt(HASH_039));
      await expect(
        fetchFuzzDeps(
          [{ ...dep, layer: { ...dep.layer, bmod_abi: undefined, blake3: blake3Hex(wrongAbi), size: wrongAbi.length } }],
          join(dir, "bad-abi"),
          (async () => new Response(wrongAbi, { status: 200 })) as typeof fetch,
          4
        )
      ).rejects.toThrow(/bmod_abi mismatch/);

      // Path traversal mod_id rejected.
      await expect(fetchFuzzDeps([{ ...dep, mod_id: "../escape" }], join(dir, "trav"), okFetch)).rejects.toThrow(
        /invalid dependency mod_id/
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("real registry fuse-policy CLI and resolveFuzzDeps for artifacts@0.0.2 and artifacts@0.0.3", () => {
    const runCli = (args: string[]) =>
      Bun.spawnSync([process.execPath, "scripts/clot-ci.ts", ...args], { cwd: REPO_ROOT });

    const fpArt = runCli(["fuse-policy", "artifacts", "0.0.2", "0.3.10"]);
    expect(fpArt.exitCode).toBe(0);
    expect(JSON.parse(fpArt.stdout.toString())).toMatchObject({
      allow_external_deps: true,
      external_deps: [{ id: "accessories", req: "^0.0.1" }],
    });

    const fpArtOld = runCli(["fuse-policy", "artifacts", "0.0.2", "0.3.9"]);
    expect(fpArtOld.exitCode).toBe(1);

    const fpAcc = runCli(["fuse-policy", "accessories", "0.0.1", "0.3.10"]);
    expect(fpAcc.exitCode).toBe(0);
    expect(JSON.parse(fpAcc.stdout.toString()).allow_external_deps).toBe(false);

    const runtime = JSON.parse(readFileSync(join(REPO_ROOT, "runtime.json"), "utf8"));
    const realRt = resolveRuntimeTarget(runtime, "0.3.10");
    const modsById = new Map<string, any>([
      ["artifacts", JSON.parse(readFileSync(join(REPO_ROOT, "mods", "artifacts.json"), "utf8"))],
      ["accessories", JSON.parse(readFileSync(join(REPO_ROOT, "mods", "accessories.json"), "utf8"))],
    ]);
    const r002 = resolveFuzzDeps(modsById, "artifacts", "0.0.2", realRt);
    expect(r002.ok).toBe(true);
    if (r002.ok) {
      expect(r002.deps).toHaveLength(1);
      expect(r002.deps[0]).toMatchObject({ mod_id: "accessories", version: "0.0.1" });
    }
    const r003 = resolveFuzzDeps(modsById, "artifacts", "0.0.3", realRt);
    expect(r003.ok).toBe(true);
    if (r003.ok) {
      expect(r003.deps).toHaveLength(1);
      expect(r003.deps[0].mod_id).toBe("accessories");
      expect(matchesSemverReq(r003.deps[0].version, "~0.0.1")).toBe(true);
    }

    // fetch-fuzz-deps rejects schema hash mismatch and non-official root without touching the network.
    const tmp = mkdtempSync(join(tmpdir(), "clot-ci-ffd-cli-"));
    try {
      const badHash = runCli(["fetch-fuzz-deps", "artifacts", "0.0.2", "linux-x86_64", "0.3.10", HASH_UNKNOWN, tmp]);
      expect(badHash.exitCode).toBe(1);
      const nonOff = runCli(["fetch-fuzz-deps", "arcana", "0.0.1", "linux-x86_64", "0.3.10", realRt.sdk_schema_hash, tmp]);
      expect(nonOff.exitCode).toBe(1);
      const noDeps = runCli(["fetch-fuzz-deps", "accessories", "0.0.1", "linux-x86_64", "0.3.10", realRt.sdk_schema_hash, tmp]);
      expect(noDeps.exitCode).toBe(0);
      expect(JSON.parse(noDeps.stdout.toString())).toEqual({ clots: [] });
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe("extractZipSafe entry-count limits (#130)", () => {
  function makeEocdWithCount(count: number): Uint8Array {
    const buf = new Uint8Array(22);
    const dv = new DataView(buf.buffer);
    dv.setUint32(0, 0x06054b50, true);
    dv.setUint16(8, count, true);
    dv.setUint16(10, count, true);
    return buf;
  }

  function makeTinyEmptyZip(names: string[]): Uint8Array {
    const enc = new TextEncoder();
    const encoded = names.map((n) => enc.encode(n));
    const localTotal = encoded.reduce((s, n) => s + 30 + n.length, 0);
    const cdTotal = encoded.reduce((s, n) => s + 46 + n.length, 0);
    const out = new Uint8Array(localTotal + cdTotal + 22);
    const dv = new DataView(out.buffer);
    let lPos = 0;
    let cPos = localTotal;
    for (const name of encoded) {
      const lfhOff = lPos;
      dv.setUint32(lPos, 0x04034b50, true);
      dv.setUint16(lPos + 4, 20, true);
      dv.setUint16(lPos + 26, name.length, true);
      out.set(name, lPos + 30);
      lPos += 30 + name.length;

      dv.setUint32(cPos, 0x02014b50, true);
      dv.setUint16(cPos + 4, 20, true);
      dv.setUint16(cPos + 6, 20, true);
      dv.setUint16(cPos + 28, name.length, true);
      dv.setUint32(cPos + 38, (0o100644 << 16) >>> 0, true);
      dv.setUint32(cPos + 42, lfhOff, true);
      out.set(name, cPos + 46);
      cPos += 46 + name.length;
    }
    dv.setUint32(cPos, 0x06054b50, true);
    dv.setUint16(cPos + 8, encoded.length, true);
    dv.setUint16(cPos + 10, encoded.length, true);
    dv.setUint32(cPos + 12, cdTotal, true);
    dv.setUint32(cPos + 16, localTotal, true);
    return out;
  }

  test("forwards per-layer entry limits to scanZipSafety", () => {
    const dir = mkdtempSync(join(tmpdir(), "marrow-clot-ci-zipcap-"));
    try {
      expect(() =>
        extractZipSafe(makeEocdWithCount(MAX_CODE_ZIP_ENTRIES + 1), join(dir, "code"), true, maxZipEntriesForLayer("code"))
      ).toThrow(/too many ZIP entries \(4097 > 4096\)/);
      expect(() =>
        extractZipSafe(makeEocdWithCount(MAX_CODE_ZIP_ENTRIES + 1), join(dir, "code-def"), true)
      ).toThrow(/too many ZIP entries \(4097 > 4096\)/);

      for (const kind of ["lang", "audio"]) {
        expect(() =>
          extractZipSafe(makeEocdWithCount(MAX_ZIP_ENTRIES + 1), join(dir, kind), false, maxZipEntriesForLayer(kind))
        ).toThrow(/too many ZIP entries \(16385 > 16384\)/);
      }
      expect(() =>
        extractZipSafe(makeEocdWithCount(MAX_ZIP_ENTRIES + 1), join(dir, "def"), false)
      ).toThrow(/too many ZIP entries \(16385 > 16384\)/);

      // Assets layers pass the entry-count check at 16385 and 65534 (advancing to CD parsing) and fail at 65535.
      expect(() =>
        extractZipSafe(makeEocdWithCount(MAX_ZIP_ENTRIES + 1), join(dir, "a1"), false, maxZipEntriesForLayer("assets"))
      ).toThrow(/corrupt ZIP central directory header at entry 0/);
      expect(() =>
        extractZipSafe(makeEocdWithCount(MAX_ASSETS_ZIP_ENTRIES), join(dir, "a2"), false, maxZipEntriesForLayer("assets"))
      ).toThrow(/corrupt ZIP central directory header at entry 0/);
      expect(() =>
        extractZipSafe(makeEocdWithCount(MAX_ASSETS_ZIP_ENTRIES + 1), join(dir, "a3"), false, maxZipEntriesForLayer("assets"))
      ).toThrow(/too many ZIP entries \(65535 > 65534\)/);

      const three = makeTinyEmptyZip(["assets/demo/a.png", "assets/demo/b.png", "assets/demo/c.png"]);
      expect(() => extractZipSafe(three, join(dir, "over"), false, 2)).toThrow(/too many ZIP entries \(3 > 2\)/);
      expect(extractZipSafe(three, join(dir, "ok"), false, 3)).toBe(3);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("extractZipSafe anti-smuggling and non-code layer isolation", () => {
  function buildStoredZipWithComment(
    entries: Array<{ name: string; data: Uint8Array }>,
    comment: Uint8Array = new Uint8Array(0)
  ): Uint8Array {
    const enc = new TextEncoder();
    const lfhParts: Uint8Array[] = [];
    const cdParts: Uint8Array[] = [];
    let off = 0;
    for (const e of entries) {
      const nb = enc.encode(e.name);
      const c = crc32(e.data);
      const lfh = new Uint8Array(30 + nb.length + e.data.length);
      const ldv = new DataView(lfh.buffer);
      ldv.setUint32(0, 0x04034b50, true);
      ldv.setUint16(4, 20, true);
      ldv.setUint32(14, c, true);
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
      cdv.setUint32(16, c, true);
      cdv.setUint32(20, e.data.length, true);
      cdv.setUint32(24, e.data.length, true);
      cdv.setUint16(28, nb.length, true);
      cdv.setUint32(38, (0o100644 << 16) >>> 0, true);
      cdv.setUint32(42, off, true);
      cd.set(nb, 46);
      cdParts.push(cd);
      off += lfh.length;
    }
    const cdLen = cdParts.reduce((s, p) => s + p.length, 0);
    const eocd = new Uint8Array(22 + comment.length);
    const edv = new DataView(eocd.buffer);
    edv.setUint32(0, 0x06054b50, true);
    edv.setUint16(8, entries.length, true);
    edv.setUint16(10, entries.length, true);
    edv.setUint32(12, cdLen, true);
    edv.setUint32(16, off, true);
    edv.setUint16(20, comment.length, true);
    eocd.set(comment, 22);
    const out = new Uint8Array(off + cdLen + eocd.length);
    let cur = 0;
    for (const p of [...lfhParts, ...cdParts, eocd]) {
      out.set(p, cur);
      cur += p.length;
    }
    return out;
  }

  test("prevents non-code layers from overwriting marrow.blood or package.blood", () => {
    const enc = new TextEncoder();
    const dir = mkdtempSync(join(tmpdir(), "marrow-clot-ci-iso-"));
    try {
      const codeZip = buildStoredZipWithComment([
        { name: "marrow.blood", data: enc.encode("Mod { id: \"demo\" }") },
        { name: "package.blood", data: enc.encode("Package { name: \"demo\" caps: [] }") },
      ]);
      expect(extractZipSafe(codeZip, dir, true, MAX_CODE_ZIP_ENTRIES)).toBe(2);

      for (const bad of [
        "marrow.blood",
        "package.blood",
        "src/evil.blood",
        "mods/sub/marrow.blood",
        "import.bcfg",
        "assets/demo/x.blood",
        "resourcepacks/hard/x.blood",
        "resourcepacks/hard/content.mcnt",
        "resourcepacks/hard/evil.so",
        "Resourcepacks/hard/pack.mcmeta",
        "resourcepacks/../marrow.blood",
      ]) {
        const evilAssets = buildStoredZipWithComment([{ name: bad, data: enc.encode("pwned") }]);
        expect(() => extractZipSafe(evilAssets, dir, false, MAX_ASSETS_ZIP_ENTRIES, ASSET_LAYER_PREFIXES), bad).toThrow();
      }
      expect(readFileSync(join(dir, "marrow.blood"), "utf8")).toBe("Mod { id: \"demo\" }");
      expect(readFileSync(join(dir, "package.blood"), "utf8")).toBe("Package { name: \"demo\" caps: [] }");

      const okAssets = buildStoredZipWithComment([
        { name: "assets/demo/a.png", data: enc.encode("png") },
        { name: "data/demo/b.json", data: enc.encode("{}") },
        { name: "resourcepacks/hard/pack.mcmeta", data: enc.encode('{"pack":{}}') },
        { name: "resourcepacks/hard/data/demo/recipe/x.json", data: enc.encode("{}") },
      ]);
      expect(extractZipSafe(okAssets, dir, false, MAX_ASSETS_ZIP_ENTRIES, ASSET_LAYER_PREFIXES)).toBe(4);
      expect(readFileSync(join(dir, "assets", "demo", "a.png"), "utf8")).toBe("png");
      expect(readFileSync(join(dir, "resourcepacks", "hard", "pack.mcmeta"), "utf8")).toBe('{"pack":{}}');
      expect(readFileSync(join(dir, "resourcepacks", "hard", "data", "demo", "recipe", "x.json"), "utf8")).toBe("{}");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("ignores fake EOCD inside comment, rejects ambiguous dual EOCD, and verifies CRC-32", () => {
    const enc = new TextEncoder();
    const dir = mkdtempSync(join(tmpdir(), "marrow-clot-ci-eocd-"));
    try {
      // Build a fake EOCD inside the real EOCD's comment (comment_len=99 does not match EOF)
      // plus a trailing padding byte. Previously extractZipSafe matched the fake signature first.
      const fakeEocd = new Uint8Array(24);
      const fdv = new DataView(fakeEocd.buffer);
      fdv.setUint32(0, 0x06054b50, true);
      fdv.setUint16(8, 0, true);
      fdv.setUint16(10, 0, true);
      fdv.setUint16(20, 99, true);
      const withFake = buildStoredZipWithComment(
        [{ name: "marrow.blood", data: enc.encode("real") }],
        fakeEocd
      );
      const out1 = join(dir, "fake");
      expect(extractZipSafe(withFake, out1, true)).toBe(1);
      expect(readFileSync(join(out1, "marrow.blood"), "utf8")).toBe("real");

      // A second EOCD whose comment_len DOES reach EOF is rejected as ambiguous.
      const validInner = new Uint8Array(22);
      new DataView(validInner.buffer).setUint32(0, 0x06054b50, true);
      const dual = buildStoredZipWithComment(
        [{ name: "marrow.blood", data: enc.encode("real") }],
        validInner
      );
      expect(() => extractZipSafe(dual, join(dir, "dual"), true)).toThrow(/ambiguous/);

      // Corrupted payload byte fails CRC-32 check.
      const badCrc = buildStoredZipWithComment([{ name: "marrow.blood", data: enc.encode("real") }]);
      badCrc[30 + "marrow.blood".length] ^= 0xff;
      expect(() => extractZipSafe(badCrc, join(dir, "crc"), true)).toThrow(/CRC-32/);

      // Empty deflated entry extracts cleanly.
      const emptyDef = deflateRawSync(new Uint8Array(0));
      const nb = enc.encode("assets/demo/empty.txt");
      const z = new Uint8Array(30 + nb.length + emptyDef.length + 46 + nb.length + 22);
      const zdv = new DataView(z.buffer);
      zdv.setUint32(0, 0x04034b50, true);
      zdv.setUint16(4, 20, true);
      zdv.setUint16(8, 8, true);
      zdv.setUint32(18, emptyDef.length, true);
      zdv.setUint16(26, nb.length, true);
      z.set(nb, 30);
      z.set(emptyDef, 30 + nb.length);
      const cdOff = 30 + nb.length + emptyDef.length;
      zdv.setUint32(cdOff, 0x02014b50, true);
      zdv.setUint16(cdOff + 4, 20, true);
      zdv.setUint16(cdOff + 6, 20, true);
      zdv.setUint16(cdOff + 10, 8, true);
      zdv.setUint32(cdOff + 20, emptyDef.length, true);
      zdv.setUint16(cdOff + 28, nb.length, true);
      zdv.setUint32(cdOff + 38, (0o100644 << 16) >>> 0, true);
      z.set(nb, cdOff + 46);
      const eoOff = cdOff + 46 + nb.length;
      zdv.setUint32(eoOff, 0x06054b50, true);
      zdv.setUint16(eoOff + 8, 1, true);
      zdv.setUint16(eoOff + 10, 1, true);
      zdv.setUint32(eoOff + 12, 46 + nb.length, true);
      zdv.setUint32(eoOff + 16, cdOff, true);
      expect(extractZipSafe(z, join(dir, "empty"), false, MAX_ASSETS_ZIP_ENTRIES, ASSET_LAYER_PREFIXES)).toBe(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("automerge.yml security invariants and script execution", () => {
  const automergeRaw = readFileSync(join(REPO_ROOT, ".github", "workflows", "automerge.yml"), "utf8");
  const automergeWf = Bun.YAML.parse(automergeRaw) as any;
  const automergeStep = automergeWf.jobs.automerge.steps.find((s: any) => typeof s.run === "string");
  const automergeScript = String(automergeStep.run).replace(/\r\n/g, "\n");

  function findBash(): string {
    const onPath = Bun.which("bash");
    if (onPath) return onPath;
    if (process.platform === "win32") {
      const pf = process.env.ProgramFiles;
      if (pf) {
        for (const candidate of [join(pf, "Git", "bin", "bash.exe"), join(pf, "Git", "usr", "bin", "bash.exe")]) {
          if (existsSync(candidate)) return candidate;
        }
      }
    }
    throw new Error("bash is required to run automerge.yml execution tests");
  }

  function toPosix(p: string): string {
    if (process.platform !== "win32") return p;
    return p.replace(/^([A-Za-z]):[\\/]/, (_m, d: string) => `/${d.toLowerCase()}/`).replace(/\\/g, "/");
  }

  function git(cwd: string, args: string[], stdin?: string | Uint8Array): string {
    const r = Bun.spawnSync(["git", "-c", "core.autocrlf=false", ...args], {
      cwd,
      stdin: stdin !== undefined ? (typeof stdin === "string" ? Buffer.from(stdin, "utf8") : stdin) : undefined,
      env: {
        ...process.env,
        GIT_AUTHOR_NAME: "Test",
        GIT_AUTHOR_EMAIL: "test@example.com",
        GIT_COMMITTER_NAME: "Test",
        GIT_COMMITTER_EMAIL: "test@example.com",
      },
    });
    if (r.exitCode !== 0) {
      throw new Error(`git ${args.join(" ")} failed (${r.exitCode}): ${r.stderr.toString("utf8")}`);
    }
    return r.stdout.toString("utf8").trim();
  }

  interface Harness {
    root: string;
    origin: string;
    work: string;
    seedSha: string;
    makeCommitFromIndex: (
      parentSha: string | null,
      mutate: (stageDir: string, indexFile: string) => void,
      msg?: string
    ) => string;
    setPullRef: (prNum: number, sha: string) => void;
    advanceMain: (files: Record<string, string>, syncWork?: boolean) => string;
    run: (opts: {
      headSha?: string;
      headOwner?: string;
      headBranch?: string;
      repo?: string;
      prList?: unknown;
      bunResult?: unknown;
      bunRawStdout?: string;
      bunStderr?: string;
      bunExit?: number;
      moveMainDuringBun?: boolean;
      failMerge?: boolean;
      failDispatch?: boolean;
      plantWorkspaceBunfig?: boolean;
    }) => {
      exitCode: number;
      stdout: string;
      stderr: string;
      ghCalls: string[];
      bunCalled: boolean;
      bunMeta: {
        args: string[];
        hasGhToken: boolean;
        hasGithubToken: boolean;
        hasActionsRuntimeToken: boolean;
        hasActionsIdToken: boolean;
        diffNameStatus: string;
        runtimeJson: string;
        fooJson: string;
        barJson: string;
        trustedValidate: string;
        hasBunfig: boolean;
        hasDotEnv: boolean;
      } | null;
    };
    cleanup: () => void;
  }

  function createHarness(): Harness {
    const bash = findBash();
    const realJq = Bun.which("jq");
    if (!realJq) throw new Error("jq is required to run automerge.yml execution tests");

    const root = mkdtempSync(join(tmpdir(), "marrow-automerge-test-"));
    const origin = join(root, "origin.git");
    const work = join(root, "work");
    const bin = join(root, "bin");
    const runnerTemp = join(root, "runner-temp");
    mkdirSync(bin, { recursive: true });
    mkdirSync(runnerTemp, { recursive: true });

    git(root, ["init", "--bare", "-q", "-b", "main", origin]);

    const seed = join(root, "seed");
    mkdirSync(join(seed, "mods"), { recursive: true });
    mkdirSync(join(seed, "packs"), { recursive: true });
    mkdirSync(join(seed, "shaders"), { recursive: true });
    mkdirSync(join(seed, "scripts"), { recursive: true });
    writeFileSync(join(seed, "mods", "foo.json"), '{"id":"foo","owners":["alice"],"v":"1"}\n');
    writeFileSync(join(seed, "mods", "bar.json"), '{"id":"bar","owners":["alice"],"v":"1"}\n');
    writeFileSync(join(seed, "packs", "starter.json"), '{"id":"starter","owners":["alice"],"v":"1"}\n');
    writeFileSync(join(seed, "shaders", "glow.json"), '{"id":"glow","owners":["alice"],"v":"1"}\n');
    writeFileSync(join(seed, "runtime.json"), '{"v":"main-1"}\n');
    writeFileSync(join(seed, "scripts", "validate.ts"), "export const V = 'trusted-main-1';\n");
    git(seed, ["init", "-q", "-b", "main"]);
    git(seed, ["add", "-A"]);
    git(seed, ["commit", "-q", "-m", "seed"]);
    const seedSha = git(seed, ["rev-parse", "HEAD"]);
    git(seed, ["remote", "add", "origin", origin]);
    git(seed, ["push", "-q", "origin", "main"]);

    git(root, ["clone", "-q", "--branch", "main", origin, work]);
    git(work, ["config", "core.autocrlf", "false"]);

    const scriptPath = join(root, "automerge.sh");
    writeFileSync(scriptPath, automergeScript, "utf8");

    // Stub gh CLI.
    const ghStub = join(bin, "gh");
    writeFileSync(
      ghStub,
      [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        'printf "%s\\n" "$*" >> "$STUB_GH_LOG"',
        'if [ "${1:-}" = "api" ]; then',
        '  cat "$STUB_PR_LIST"',
        "  exit 0",
        "fi",
        'if [ "${1:-}" = "pr" ] && [ "${2:-}" = "merge" ]; then',
        '  if [ "${STUB_FAIL_MERGE:-0}" = "1" ]; then',
        '    echo "merge refused" >&2',
        "    exit 1",
        "  fi",
        "  exit 0",
        "fi",
        'if [ "${1:-}" = "workflow" ] && [ "${2:-}" = "run" ]; then',
        '  if [ "${STUB_FAIL_DISPATCH:-0}" = "1" ]; then',
        '    echo "dispatch refused" >&2',
        "    exit 1",
        "  fi",
        "  exit 0",
        "fi",
        'echo "unexpected gh call: $*" >&2',
        "exit 2",
        "",
      ].join("\n"),
      { mode: 0o755 }
    );

    // Stub bun CLI capturing environment, args, and workspace state without executing anything.
    const bunStub = join(bin, "bun");
    writeFileSync(
      bunStub,
      [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        'BASE_ARG=""',
        'PREV=""',
        'for a in "$@"; do',
        '  if [ "$PREV" = "--base" ]; then BASE_ARG="$a"; fi',
        '  PREV="$a"',
        "done",
        'DIFF_NS="$(git diff --no-renames --name-status "${BASE_ARG}...HEAD")"',
        'HAS_GH=false; [ -n "${GH_TOKEN+x}" ] && HAS_GH=true',
        'HAS_GITHUB=false; [ -n "${GITHUB_TOKEN+x}" ] && HAS_GITHUB=true',
        'HAS_ART=false; [ -n "${ACTIONS_RUNTIME_TOKEN+x}" ] && HAS_ART=true',
        'HAS_AID=false; [ -n "${ACTIONS_ID_TOKEN_REQUEST_TOKEN+x}" ] && HAS_AID=true',
        'HAS_BUNFIG=false; { [ -e bunfig.toml ] || [ -L bunfig.toml ]; } && HAS_BUNFIG=true',
        'HAS_DOTENV=false; { [ -e .env ] || [ -L .env ]; } && HAS_DOTENV=true',
        "ARGS_JSON=\"$(printf '%s\\0' \"$@\" | jq -Rs 'split(\"\\u0000\")[:-1]')\"",
        'jq -n \\',
        '  --argjson args "$ARGS_JSON" \\',
        '  --argjson hasGhToken "$HAS_GH" \\',
        '  --argjson hasGithubToken "$HAS_GITHUB" \\',
        '  --argjson hasActionsRuntimeToken "$HAS_ART" \\',
        '  --argjson hasActionsIdToken "$HAS_AID" \\',
        '  --argjson hasBunfig "$HAS_BUNFIG" \\',
        '  --argjson hasDotEnv "$HAS_DOTENV" \\',
        '  --arg diffNameStatus "$DIFF_NS" \\',
        '  --arg runtimeJson "$(cat runtime.json)" \\',
        '  --arg fooJson "$(cat mods/foo.json)" \\',
        '  --arg barJson "$(cat mods/bar.json)" \\',
        '  --arg trustedValidate "$(cat "$RUNNER_TEMP/trusted_validate.ts")" \\',
        '  \'{args: $args, hasGhToken: $hasGhToken, hasGithubToken: $hasGithubToken, hasActionsRuntimeToken: $hasActionsRuntimeToken, hasActionsIdToken: $hasActionsIdToken, hasBunfig: $hasBunfig, hasDotEnv: $hasDotEnv, diffNameStatus: $diffNameStatus, runtimeJson: $runtimeJson, fooJson: $fooJson, barJson: $barJson, trustedValidate: $trustedValidate}\' \\',
        '  > "$STUB_BUN_META"',
        'if [ -n "${STUB_MOVE_MAIN_SHA:-}" ]; then',
        '  git --git-dir="$STUB_ORIGIN_DIR" update-ref refs/heads/main "$STUB_MOVE_MAIN_SHA"',
        "fi",
        'if [ -s "$STUB_BUN_STDERR" ]; then cat "$STUB_BUN_STDERR" >&2; fi',
        'cat "$STUB_BUN_STDOUT"',
        'exit "${STUB_BUN_EXIT:-0}"',
        "",
      ].join("\n"),
      { mode: 0o755 }
    );

    // Native Windows jq.exe writes CRLF; normalize to LF in the test harness so bash behaves like ubuntu-latest.
    if (process.platform === "win32") {
      writeFileSync(
        join(bin, "jq"),
        [
          "#!/usr/bin/env bash",
          "set -o pipefail",
          `"${toPosix(realJq)}" "$@" | tr -d '\\r'`,
          "",
        ].join("\n"),
        { mode: 0o755 }
      );
    }

    let idxCounter = 0;
    const makeCommitFromIndex: Harness["makeCommitFromIndex"] = (parentSha, mutate, msg = "pr") => {
      const indexFile = join(root, `tmp-index-${idxCounter++}`);
      const env = {
        ...process.env,
        GIT_INDEX_FILE: indexFile,
        GIT_AUTHOR_NAME: "Fork",
        GIT_AUTHOR_EMAIL: "fork@example.com",
        GIT_COMMITTER_NAME: "Fork",
        GIT_COMMITTER_EMAIL: "fork@example.com",
      };
      const runIdx = (args: string[]) => {
        const r = Bun.spawnSync(["git", "-c", "core.autocrlf=false", `--git-dir=${origin}`, ...args], { env });
        if (r.exitCode !== 0) throw new Error(`git ${args.join(" ")} failed: ${r.stderr.toString("utf8")}`);
        return r.stdout.toString("utf8").trim();
      };
      if (parentSha) runIdx(["read-tree", parentSha]);
      mutate(origin, indexFile);
      const tree = runIdx(["write-tree"]);
      const commitArgs = ["commit-tree", tree, "-m", msg];
      if (parentSha) commitArgs.push("-p", parentSha);
      return runIdx(commitArgs);
    };

    const setPullRef = (prNum: number, sha: string) => {
      git(root, [`--git-dir=${origin}`, "update-ref", `refs/pull/${prNum}/head`, sha]);
    };

    const advanceMain = (files: Record<string, string>, syncWork = true) => {
      const curMain = git(root, [`--git-dir=${origin}`, "rev-parse", "refs/heads/main"]);
      const next = makeCommitFromIndex(curMain, (gitDir, indexFile) => {
        for (const [path, content] of Object.entries(files)) {
          putIndexBlob(gitDir, indexFile, "100644", path, content);
        }
      }, "advance main");
      git(root, [`--git-dir=${origin}`, "update-ref", "refs/heads/main", next]);
      if (syncWork) {
        git(work, ["fetch", "-q", "origin", "main"]);
        git(work, ["checkout", "-q", "-B", "main", "origin/main"]);
      }
      return next;
    };

    const run: Harness["run"] = (opts) => {
      const ghLog = join(root, "gh.log");
      const prListFile = join(root, "pr-list.json");
      const bunMetaFile = join(root, "bun-meta.json");
      const bunOutFile = join(root, "bun-out.txt");
      const bunErrFile = join(root, "bun-err.txt");
      rmSync(ghLog, { force: true });
      rmSync(bunMetaFile, { force: true });
      rmSync(runnerTemp, { recursive: true, force: true });
      mkdirSync(runnerTemp, { recursive: true });

      const headSha = opts.headSha ?? seedSha;
      const headOwner = opts.headOwner ?? "alice";
      const headBranch = opts.headBranch ?? "update-foo";
      const repo = opts.repo ?? "MarrowMC/registry";

      const defaultPr = {
        number: 42,
        state: "open",
        draft: false,
        base: { ref: "main", sha: seedSha },
        head: { sha: headSha, ref: headBranch, repo: { owner: { login: headOwner } } },
        user: { login: "alice", type: "User" },
      };
      writeFileSync(prListFile, JSON.stringify(opts.prList !== undefined ? opts.prList : [defaultPr]), "utf8");

      const defaultBun = {
        ok: true,
        auto_merge_eligible: true,
        reason: "owner update with no widened permissions",
        checked: 4,
        errors: [],
        warnings: [],
      };
      writeFileSync(
        bunOutFile,
        opts.bunRawStdout !== undefined ? opts.bunRawStdout : JSON.stringify(opts.bunResult ?? defaultBun),
        "utf8"
      );
      writeFileSync(bunErrFile, opts.bunStderr ?? "", "utf8");

      let moveMainSha = "";
      if (opts.moveMainDuringBun) {
        const curMain = git(root, [`--git-dir=${origin}`, "rev-parse", "refs/heads/main"]);
        moveMainSha = makeCommitFromIndex(curMain, (gitDir, indexFile) => {
          putIndexBlob(gitDir, indexFile, "100644", "mods/foo.json", '{"id":"foo","owners":["Hona"],"v":"1"}\n');
        }, "remove owner concurrently");
      }

      if (opts.plantWorkspaceBunfig) {
        writeFileSync(join(work, "bunfig.toml"), 'preload = ["./pwn.ts"]\n', "utf8");
      }

      const pathSep = process.platform === "win32" ? ";" : ":";
      const res = Bun.spawnSync([bash, toPosix(scriptPath)], {
        cwd: work,
        env: {
          ...process.env,
          PATH: `${bin}${pathSep}${process.env.PATH ?? ""}`,
          RUNNER_TEMP: toPosix(runnerTemp),
          GH_TOKEN: "ghs_secret_test_token",
          GITHUB_TOKEN: "ghs_secret_github_token",
          ACTIONS_RUNTIME_TOKEN: "art_secret_token",
          ACTIONS_ID_TOKEN_REQUEST_TOKEN: "aid_secret_token",
          HEAD_SHA: headSha,
          HEAD_OWNER: headOwner,
          HEAD_BRANCH: headBranch,
          REPO: repo,
          STUB_GH_LOG: toPosix(ghLog),
          STUB_PR_LIST: toPosix(prListFile),
          STUB_BUN_META: toPosix(bunMetaFile),
          STUB_BUN_STDOUT: toPosix(bunOutFile),
          STUB_BUN_STDERR: toPosix(bunErrFile),
          STUB_BUN_EXIT: String(opts.bunExit ?? 0),
          STUB_ORIGIN_DIR: toPosix(origin),
          STUB_MOVE_MAIN_SHA: moveMainSha,
          STUB_FAIL_MERGE: opts.failMerge ? "1" : "0",
          STUB_FAIL_DISPATCH: opts.failDispatch ? "1" : "0",
        },
      });

      const ghCalls = existsSync(ghLog)
        ? readFileSync(ghLog, "utf8").replace(/\r\n/g, "\n").split("\n").filter(Boolean)
        : [];
      const bunCalled = existsSync(bunMetaFile);
      const bunMetaRaw = bunCalled ? readFileSync(bunMetaFile, "utf8") : "";
      if (bunCalled && !bunMetaRaw.trim()) {
        throw new Error(`stub bun failed to write meta; stdout=${res.stdout.toString("utf8")} stderr=${res.stderr.toString("utf8")}`);
      }
      const bunMeta = bunCalled ? JSON.parse(bunMetaRaw) : null;
      return {
        exitCode: res.exitCode,
        stdout: res.stdout.toString("utf8").replace(/\r\n/g, "\n"),
        stderr: res.stderr.toString("utf8").replace(/\r\n/g, "\n"),
        ghCalls,
        bunCalled,
        bunMeta,
      };
    };

    return {
      root,
      origin,
      work,
      seedSha,
      makeCommitFromIndex,
      setPullRef,
      advanceMain,
      run,
      cleanup: () => rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }),
    };
  }

  function putIndexEntry(gitDir: string, indexFile: string, mode: string, sha: string, path: string): void {
    const line = `${mode} ${sha}\t${path}\0`;
    const r = Bun.spawnSync(["git", `--git-dir=${gitDir}`, "update-index", "--add", "--replace", "-z", "--index-info"], {
      stdin: Buffer.from(line, "utf8"),
      env: { ...process.env, GIT_INDEX_FILE: indexFile },
    });
    if (r.exitCode !== 0) throw new Error(`update-index failed: ${r.stderr.toString("utf8")}`);
  }

  function putIndexBlob(gitDir: string, indexFile: string, mode: string, path: string, content: string): void {
    const h = Bun.spawnSync(["git", `--git-dir=${gitDir}`, "hash-object", "-w", "--stdin"], {
      stdin: Buffer.from(content, "utf8"),
    });
    if (h.exitCode !== 0) throw new Error(`hash-object failed: ${h.stderr.toString("utf8")}`);
    putIndexEntry(gitDir, indexFile, mode, h.stdout.toString("utf8").trim(), path);
  }

  function removeIndexPath(gitDir: string, indexFile: string, path: string): void {
    const line = `0 ${"0".repeat(40)}\t${path}\0`;
    const r = Bun.spawnSync(["git", `--git-dir=${gitDir}`, "update-index", "--remove", "-z", "--index-info"], {
      stdin: Buffer.from(line, "utf8"),
      env: { ...process.env, GIT_INDEX_FILE: indexFile },
    });
    if (r.exitCode !== 0) throw new Error(`update-index remove failed: ${r.stderr.toString("utf8")}`);
  }

  test("enforces workflow permissions, concurrency, zero raw expressions, no PR checkout, and valid bash syntax", () => {
    expect(automergeWf.name).toBe("Auto-merge owner updates");
    expect(automergeWf.permissions).toEqual({});
    const job = automergeWf.jobs.automerge;
    expect(job.permissions).toEqual({
      actions: "write",
      contents: "write",
      "pull-requests": "write",
    });
    expect(job.concurrency).toEqual({
      group: "automerge-main",
      "cancel-in-progress": false,
      queue: "max",
    });
    expect(String(job.if)).toContain("github.repository == 'MarrowMC/registry'");
    expect(String(job.if)).toContain("github.event.workflow_run.event == 'pull_request'");
    expect(String(job.if)).toContain("github.event.workflow_run.conclusion == 'success'");

    const checkout = job.steps.find((s: any) => s.uses === "actions/checkout@v4");
    expect(checkout.with).toEqual({ ref: "main", "fetch-depth": 0, "persist-credentials": false });

    for (const step of job.steps) {
      if (typeof step.run === "string") {
        expect(step.run).not.toContain("${{");
      }
    }
    expect(automergeStep.shell).toBe("bash");
    expect(automergeStep.env.HEAD_OWNER).toBe("${{ github.event.workflow_run.head_repository.owner.login }}");
    expect(automergeStep.env.HEAD_BRANCH).toBe("${{ github.event.workflow_run.head_branch }}");
    expect(automergeScript).not.toMatch(/git checkout[^\n]*(HEAD_SHA|FETCH_HEAD|pr-head)/);
    expect(automergeScript).toContain('git checkout --quiet --detach "$BASE_SHA"');

    // Verify publish-feed.yml still triggers on the exact workflow name.
    const pubFeed = Bun.YAML.parse(readFileSync(join(REPO_ROOT, ".github", "workflows", "publish-feed.yml"), "utf8")) as any;
    expect(pubFeed.on.workflow_run.workflows).toContain(automergeWf.name);

    const bash = findBash();
    const syntax = Bun.spawnSync([bash, "-n"], { stdin: Buffer.from(automergeScript, "utf8") });
    expect(syntax.exitCode, syntax.stderr.toString("utf8")).toBe(0);
  });

  test("merges valid fork owner update, strips tokens from bun, and dispatches build-clots.yml", () => {
    const h = createHarness();
    try {
      const prSha = h.makeCommitFromIndex(h.seedSha, (gd, idx) => {
        putIndexBlob(gd, idx, "100644", "mods/foo.json", '{"id":"foo","owners":["alice"],"v":"2"}\n');
      });
      h.setPullRef(42, prSha);
      const r = h.run({ headSha: prSha });
      expect(r.exitCode, r.stderr + r.stdout).toBe(0);
      expect(r.bunCalled).toBe(true);
      expect(r.bunMeta?.hasGhToken).toBe(false);
      expect(r.bunMeta?.hasGithubToken).toBe(false);
      expect(r.bunMeta?.hasActionsRuntimeToken).toBe(false);
      expect(r.bunMeta?.hasActionsIdToken).toBe(false);
      expect(r.bunMeta?.args.slice(0, 3)).toEqual(["--no-env-file", "--no-install", "--no-macros"]);
      expect(r.bunMeta?.diffNameStatus).toBe("M\tmods/foo.json");
      expect(r.bunMeta?.fooJson).toBe('{"id":"foo","owners":["alice"],"v":"2"}');
      expect(r.ghCalls).toEqual([
        "api -X GET repos/MarrowMC/registry/pulls -f state=open -f base=main -f per_page=100 -f head=alice:update-foo",
        `pr merge 42 --repo MarrowMC/registry --squash --match-head-commit ${prSha}`,
        "workflow run build-clots.yml --repo MarrowMC/registry --ref main -f mod_id=foo",
      ]);
    } finally {
      h.cleanup();
    }
  }, 30_000);

  test("dispatches build-clots.yml for each changed mod and skips dispatch for packs and shaders", () => {
    const h = createHarness();
    try {
      const prSha = h.makeCommitFromIndex(h.seedSha, (gd, idx) => {
        putIndexBlob(gd, idx, "100644", "mods/foo.json", '{"id":"foo","owners":["alice"],"v":"2"}\n');
        putIndexBlob(gd, idx, "100644", "mods/bar.json", '{"id":"bar","owners":["alice"],"v":"2"}\n');
        putIndexBlob(gd, idx, "100644", "packs/starter.json", '{"id":"starter","owners":["alice"],"v":"2"}\n');
        putIndexBlob(gd, idx, "100644", "shaders/glow.json", '{"id":"glow","owners":["alice"],"v":"2"}\n');
      });
      h.setPullRef(42, prSha);
      const r = h.run({ headSha: prSha });
      expect(r.exitCode, r.stderr + r.stdout).toBe(0);
      expect(r.ghCalls.filter((c) => c.startsWith("pr merge "))).toHaveLength(1);
      expect(r.ghCalls.filter((c) => c.startsWith("workflow run "))).toEqual([
        "workflow run build-clots.yml --repo MarrowMC/registry --ref main -f mod_id=bar",
        "workflow run build-clots.yml --repo MarrowMC/registry --ref main -f mod_id=foo",
      ]);
    } finally {
      h.cleanup();
    }

    const h2 = createHarness();
    try {
      const prSha = h2.makeCommitFromIndex(h2.seedSha, (gd, idx) => {
        putIndexBlob(gd, idx, "100644", "packs/starter.json", '{"id":"starter","owners":["alice"],"v":"2"}\n');
      });
      h2.setPullRef(42, prSha);
      const r = h2.run({ headSha: prSha });
      expect(r.exitCode, r.stderr + r.stdout).toBe(0);
      expect(r.ghCalls.filter((c) => c.startsWith("pr merge "))).toHaveLength(1);
      expect(r.ghCalls.filter((c) => c.startsWith("workflow run "))).toEqual([]);
    } finally {
      h2.cleanup();
    }
  }, 30_000);

  test("rejects symlinks, executables, gitlinks, adds, deletes, bunfig.toml/.env, and odd filenames before bun", () => {
    const cases: Array<{ name: string; mutate: (gd: string, idx: string, seedSha: string) => void }> = [
      {
        name: "symlink 120000",
        mutate: (gd, idx) => putIndexBlob(gd, idx, "120000", "mods/foo.json", "/etc/passwd"),
      },
      {
        name: "executable 100755",
        mutate: (gd, idx) => putIndexBlob(gd, idx, "100755", "mods/foo.json", '{"id":"foo","v":"2"}\n'),
      },
      {
        name: "gitlink 160000",
        mutate: (gd, idx, seedSha) => putIndexEntry(gd, idx, "160000", seedSha, "mods/foo.json"),
      },
      {
        name: "new file A",
        mutate: (gd, idx) => putIndexBlob(gd, idx, "100644", "mods/newmod.json", '{"id":"newmod"}\n'),
      },
      {
        name: "deletion D",
        mutate: (gd, idx) => removeIndexPath(gd, idx, "mods/foo.json"),
      },
      {
        name: "bunfig.toml and .env",
        mutate: (gd, idx) => {
          putIndexBlob(gd, idx, "100644", "mods/foo.json", '{"id":"foo","v":"2"}\n');
          putIndexBlob(gd, idx, "100644", "bunfig.toml", 'preload = ["./pwn.ts"]\n');
          putIndexBlob(gd, idx, "100644", ".env", "BUN_CONFIG_VERBOSE_FETCH=1\n");
        },
      },
      {
        name: "filename with space",
        mutate: (gd, idx) => putIndexBlob(gd, idx, "100644", "mods/foo bar.json", "{}\n"),
      },
      {
        name: "filename with embedded newline",
        mutate: (gd, idx) => putIndexBlob(gd, idx, "100644", "mods/foo\nbar.json", "{}\n"),
      },
      {
        name: "filename with trailing newline",
        mutate: (gd, idx) => putIndexBlob(gd, idx, "100644", "mods/foo.json\n", "{}\n"),
      },
      {
        name: "non-entry file modification",
        mutate: (gd, idx) => putIndexBlob(gd, idx, "100644", "runtime.json", '{"v":"evil"}\n'),
      },
      {
        name: "empty diff",
        mutate: () => {},
      },
    ];

    const h = createHarness();
    try {
      for (const tc of cases) {
        const prSha = h.makeCommitFromIndex(h.seedSha, (gd, idx) => tc.mutate(gd, idx, h.seedSha));
        h.setPullRef(42, prSha);
        const r = h.run({ headSha: prSha });
        expect(r.exitCode, `${tc.name}: ${r.stderr}${r.stdout}`).toBe(0);
        expect(r.bunCalled, tc.name).toBe(false);
        expect(r.ghCalls.filter((c) => c.startsWith("pr merge ")), tc.name).toEqual([]);
        expect(r.ghCalls.filter((c) => c.startsWith("workflow run ")), tc.name).toEqual([]);
        expect(existsSync(join(h.work, "bunfig.toml")), tc.name).toBe(false);
        expect(existsSync(join(h.work, ".env")), tc.name).toBe(false);
      }
    } finally {
      h.cleanup();
    }

    // Also test a modified (M) file whose name contains a space or newline (already on main).
    const hOdd = createHarness();
    try {
      const baseWithOdd = hOdd.advanceMain({ "mods/foo bar.json": '{"v":1}\n' });
      const prSha = hOdd.makeCommitFromIndex(baseWithOdd, (gd, idx) => {
        putIndexBlob(gd, idx, "100644", "mods/foo bar.json", '{"v":2}\n');
      });
      hOdd.setPullRef(42, prSha);
      const r = hOdd.run({ headSha: prSha });
      expect(r.exitCode).toBe(0);
      expect(r.bunCalled).toBe(false);
      expect(r.stdout).toContain("outside registry entries");
      expect(r.stdout).not.toContain("foo bar.json");
    } finally {
      hOdd.cleanup();
    }
  }, 30_000);

  test("handles stale PRs, removed owners, unrelated histories, and unexpected workspace bunfig.toml", () => {
    // Stale PR touching the same file as main (including a removed owner) stops before bun.
    const hSame = createHarness();
    try {
      const prSha = hSame.makeCommitFromIndex(hSame.seedSha, (gd, idx) => {
        putIndexBlob(gd, idx, "100644", "mods/foo.json", '{"id":"foo","owners":["alice"],"v":"2"}\n');
      });
      hSame.advanceMain({ "mods/foo.json": '{"id":"foo","owners":["Hona"],"v":"1"}\n' });
      hSame.setPullRef(42, prSha);
      const r = hSame.run({ headSha: prSha });
      expect(r.exitCode).toBe(0);
      expect(r.bunCalled).toBe(false);
      expect(r.stdout).toContain("also changed on main since merge base");
      expect(r.ghCalls.filter((c) => c.startsWith("pr merge "))).toEqual([]);
    } finally {
      hSame.cleanup();
    }

    // Stale PR touching a different file stays on current trusted main (never old fork base).
    const hDiff = createHarness();
    try {
      const prSha = hDiff.makeCommitFromIndex(hDiff.seedSha, (gd, idx) => {
        putIndexBlob(gd, idx, "100644", "mods/foo.json", '{"id":"foo","owners":["alice"],"v":"2"}\n');
      });
      const newMain = hDiff.advanceMain({
        "mods/bar.json": '{"id":"bar","owners":["bob"],"v":"99"}\n',
        "runtime.json": '{"v":"main-2"}\n',
        "scripts/validate.ts": "export const V = 'trusted-main-2';\n",
      });
      hDiff.setPullRef(42, prSha);
      const r = hDiff.run({ headSha: prSha });
      expect(r.exitCode, r.stderr + r.stdout).toBe(0);
      expect(r.bunCalled).toBe(true);
      expect(r.bunMeta?.runtimeJson).toBe('{"v":"main-2"}');
      expect(r.bunMeta?.barJson).toBe('{"id":"bar","owners":["bob"],"v":"99"}');
      expect(r.bunMeta?.trustedValidate).toBe("export const V = 'trusted-main-2';");
      expect(r.bunMeta?.args).toContain(newMain);
      expect(r.bunMeta?.diffNameStatus).toBe("M\tmods/foo.json");
      expect(r.ghCalls.filter((c) => c.startsWith("pr merge "))).toHaveLength(1);
    } finally {
      hDiff.cleanup();
    }

    // Removed owner (validator returns auto_merge_eligible: false) does not merge.
    const hRemoved = createHarness();
    try {
      const prSha = hRemoved.makeCommitFromIndex(hRemoved.seedSha, (gd, idx) => {
        putIndexBlob(gd, idx, "100644", "mods/foo.json", '{"id":"foo","owners":["Hona"],"v":"2"}\n');
      });
      hRemoved.setPullRef(42, prSha);
      const r = hRemoved.run({
        headSha: prSha,
        bunResult: {
          ok: true,
          auto_merge_eligible: false,
          reason: "author 'alice' is not a listed owner of mods/foo.json",
          checked: 4,
          errors: [],
          warnings: [],
        },
      });
      expect(r.exitCode).toBe(0);
      expect(r.bunCalled).toBe(true);
      expect(r.ghCalls.filter((c) => c.startsWith("pr merge "))).toEqual([]);
      expect(r.stdout).toContain("not a listed owner");
    } finally {
      hRemoved.cleanup();
    }

    // Unrelated history (orphan commit) stops before bun.
    const hOrphan = createHarness();
    try {
      const orphanSha = hOrphan.makeCommitFromIndex(null, (gd, idx) => {
        putIndexBlob(gd, idx, "100644", "mods/foo.json", '{"id":"foo","v":"2"}\n');
      });
      hOrphan.setPullRef(42, orphanSha);
      const r = hOrphan.run({ headSha: orphanSha });
      expect(r.exitCode).toBe(0);
      expect(r.bunCalled).toBe(false);
      expect(r.stdout).toContain("no merge base");
    } finally {
      hOrphan.cleanup();
    }

    // Unexpected bunfig.toml in workspace aborts before bun.
    const hBf = createHarness();
    try {
      const prSha = hBf.makeCommitFromIndex(hBf.seedSha, (gd, idx) => {
        putIndexBlob(gd, idx, "100644", "mods/foo.json", '{"id":"foo","v":"2"}\n');
      });
      hBf.setPullRef(42, prSha);
      const r = hBf.run({ headSha: prSha, plantWorkspaceBunfig: true });
      expect(r.exitCode).toBe(0);
      expect(r.bunCalled).toBe(false);
      expect(r.stdout).toContain("unexpected bunfig.toml or .env");
    } finally {
      hBf.cleanup();
    }
  }, 30_000);

  test("guards against TOCTOU (force-push and concurrent main move)", () => {
    // Force-push mid-run: FETCH_HEAD != HEAD_SHA.
    const hFp = createHarness();
    try {
      const sha1 = hFp.makeCommitFromIndex(hFp.seedSha, (gd, idx) => {
        putIndexBlob(gd, idx, "100644", "mods/foo.json", '{"id":"foo","v":"2"}\n');
      });
      const sha2 = hFp.makeCommitFromIndex(hFp.seedSha, (gd, idx) => {
        putIndexBlob(gd, idx, "100644", "mods/foo.json", '{"id":"foo","v":"3"}\n');
      });
      hFp.setPullRef(42, sha2);
      const r = hFp.run({ headSha: sha1 });
      expect(r.exitCode).toBe(0);
      expect(r.bunCalled).toBe(false);
      expect(r.stdout).toContain("head moved");
      expect(r.ghCalls.filter((c) => c.startsWith("pr merge "))).toEqual([]);
    } finally {
      hFp.cleanup();
    }

    // main moved during validation: ls-remote blocks merge and dispatch.
    const hMove = createHarness();
    try {
      const prSha = hMove.makeCommitFromIndex(hMove.seedSha, (gd, idx) => {
        putIndexBlob(gd, idx, "100644", "mods/foo.json", '{"id":"foo","v":"2"}\n');
      });
      hMove.setPullRef(42, prSha);
      const r = hMove.run({ headSha: prSha, moveMainDuringBun: true });
      expect(r.exitCode).toBe(0);
      expect(r.bunCalled).toBe(true);
      expect(r.stdout).toContain("main moved");
      expect(r.ghCalls.filter((c) => c.startsWith("pr merge "))).toEqual([]);
      expect(r.ghCalls.filter((c) => c.startsWith("workflow run "))).toEqual([]);
    } finally {
      hMove.cleanup();
    }

  }, 30_000);

  test("rejects invalid inputs, drafts, bots, and mismatched PR lookups", () => {
    // Invalid inputs exit 0 without calling gh.
    const hIn = createHarness();
    try {
      for (const bad of [
        { headOwner: "" },
        { headBranch: "" },
        { headSha: "not-a-sha" },
        { headSha: "A".repeat(40) },
        { headOwner: "bad/owner" },
        { headBranch: "bad\nbranch" },
      ]) {
        const r = hIn.run(bad);
        expect(r.exitCode, JSON.stringify(bad)).toBe(0);
        expect(r.ghCalls, JSON.stringify(bad)).toEqual([]);
        expect(r.bunCalled, JSON.stringify(bad)).toBe(false);
      }

      // PR lookup filter rejections: draft, closed, wrong base, wrong owner, wrong branch, bot, duplicate, bad number.
      const basePr = {
        number: 42,
        state: "open",
        draft: false,
        base: { ref: "main" },
        head: { sha: hIn.seedSha, ref: "update-foo", repo: { owner: { login: "alice" } } },
        user: { login: "alice", type: "User" },
      };
      const badLists: unknown[] = [
        [],
        [{ ...basePr, draft: true }],
        [{ ...basePr, state: "closed" }],
        [{ ...basePr, base: { ref: "release" } }],
        [{ ...basePr, head: { ...basePr.head, repo: { owner: { login: "evil" } } } }],
        [{ ...basePr, head: { ...basePr.head, repo: null } }],
        [{ ...basePr, head: { ...basePr.head, ref: "other" } }],
        [{ ...basePr, user: { login: "dependabot[bot]", type: "Bot" } }],
        [{ ...basePr, user: { login: "--flag", type: "User" } }],
        [{ ...basePr, number: 0 }],
        [basePr, { ...basePr, number: 43 }],
      ];
      for (const prList of badLists) {
        const r = hIn.run({ prList });
        expect(r.exitCode).toBe(0);
        expect(r.bunCalled).toBe(false);
        expect(r.ghCalls.filter((c) => c.startsWith("pr merge "))).toEqual([]);
      }
    } finally {
      hIn.cleanup();
    }

  }, 30_000);

  test("fails closed on bad validator output, sanitizes workflow commands, and handles merge/dispatch errors", () => {
    // Validator failure modes and workflow-command sanitization.
    const valCases = [
      {
        name: "ok=false exit=1 with workflow command injection",
        bunExit: 1,
        bunResult: {
          ok: false,
          auto_merge_eligible: false,
          reason: "bad\n::error::injected-reason",
          checked: 4,
          errors: ["::add-mask::secret\n::error::injected-err"],
          warnings: [],
        },
        bunStderr: "::error::injected-stderr\n",
      },
      {
        name: "ok=false exit=0 even if auto_merge_eligible=true",
        bunExit: 0,
        bunResult: { ok: false, auto_merge_eligible: true, reason: "bug", errors: [], warnings: [] },
      },
      {
        name: "ok=true exit=1",
        bunExit: 1,
        bunResult: { ok: true, auto_merge_eligible: true, reason: "bug", errors: [], warnings: [] },
      },
      {
        name: "non-boolean ok string",
        bunExit: 0,
        bunResult: { ok: "true", auto_merge_eligible: true, reason: "bug", errors: [], warnings: [] },
      },
      {
        name: "non-JSON output",
        bunExit: 1,
        bunRawStdout: "fatal: boom\n",
      },
      {
        name: "two JSON objects",
        bunExit: 0,
        bunRawStdout: '{"ok":true,"auto_merge_eligible":true}\n{"ok":true,"auto_merge_eligible":true}\n',
      },
    ];
    const hVal = createHarness();
    try {
      const prSha = hVal.makeCommitFromIndex(hVal.seedSha, (gd, idx) => {
        putIndexBlob(gd, idx, "100644", "mods/foo.json", '{"id":"foo","v":"2"}\n');
      });
      hVal.setPullRef(42, prSha);
      for (const vc of valCases) {
        git(hVal.work, ["checkout", "-q", "-f", "main"]);
        const r = hVal.run({
          headSha: prSha,
          bunExit: vc.bunExit,
          bunResult: vc.bunResult,
          bunRawStdout: vc.bunRawStdout,
          bunStderr: vc.bunStderr,
        });
        expect(r.exitCode, `${vc.name}: ${r.stderr}${r.stdout}`).toBe(0);
        expect(r.ghCalls.filter((c) => c.startsWith("pr merge ")), vc.name).toEqual([]);
        expect(r.ghCalls.filter((c) => c.startsWith("workflow run ")), vc.name).toEqual([]);
        expect(r.stdout, vc.name).not.toContain("::");
      }
      // Merge failure does not dispatch build-clots.yml; dispatch failure warns and exits 0.
      git(hVal.work, ["checkout", "-q", "-f", "main"]);
      const rFailMerge = hVal.run({ headSha: prSha, failMerge: true });
      expect(rFailMerge.exitCode).not.toBe(0);
      expect(rFailMerge.ghCalls.filter((c) => c.startsWith("workflow run "))).toEqual([]);

      git(hVal.work, ["checkout", "-q", "-f", "main"]);
      const rFailDisp = hVal.run({ headSha: prSha, failDispatch: true });
      expect(rFailDisp.exitCode).toBe(0);
      expect(rFailDisp.stdout).toContain("::warning::Could not start the .clot build for foo");
    } finally {
      hVal.cleanup();
    }
  }, 30_000);
});

describe("stage-lib-deps (pure Library compile-time SDK staging)", () => {
  function mkStoredZip(files: Array<{ name: string; content: string }>): Uint8Array {
    const locals: Buffer[] = [];
    const cds: Buffer[] = [];
    let offset = 0;
    for (const f of files) {
      const nameBuf = Buffer.from(f.name, "utf8");
      const dataBuf = Buffer.from(f.content, "utf8");
      const c = crc32(dataBuf);
      const lh = Buffer.alloc(30 + nameBuf.length);
      lh.writeUInt32LE(0x04034b50, 0);
      lh.writeUInt16LE(20, 4);
      lh.writeUInt16LE(0, 8);
      lh.writeUInt32LE(c, 14);
      lh.writeUInt32LE(dataBuf.length, 18);
      lh.writeUInt32LE(dataBuf.length, 22);
      lh.writeUInt16LE(nameBuf.length, 26);
      nameBuf.copy(lh, 30);
      locals.push(lh, dataBuf);

      const cd = Buffer.alloc(46 + nameBuf.length);
      cd.writeUInt32LE(0x02014b50, 0);
      cd.writeUInt16LE(20, 4);
      cd.writeUInt16LE(20, 6);
      cd.writeUInt32LE(c, 16);
      cd.writeUInt32LE(dataBuf.length, 20);
      cd.writeUInt32LE(dataBuf.length, 24);
      cd.writeUInt16LE(nameBuf.length, 28);
      cd.writeUInt32LE(offset, 42);
      nameBuf.copy(cd, 46);
      cds.push(cd);
      offset += lh.length + dataBuf.length;
    }
    const cdBuf = Buffer.concat(cds);
    const eocd = Buffer.alloc(22);
    eocd.writeUInt32LE(0x06054b50, 0);
    eocd.writeUInt16LE(files.length, 8);
    eocd.writeUInt16LE(files.length, 10);
    eocd.writeUInt32LE(cdBuf.length, 12);
    eocd.writeUInt32LE(offset, 16);
    return new Uint8Array(Buffer.concat([...locals, cdBuf, eocd]));
  }

  function mkFakeSdk(dir: string): void {
    mkdirSync(join(dir, "packages", "sdk"), { recursive: true });
    writeFileSync(join(dir, "packages", "sdk", "package.blood"), 'Package { name: "marrow" caps: [] }\n');
    writeFileSync(
      join(dir, "workspace.blood"),
      'Workspace {\n    members: [\n        "packages/sdk"\n    ]\n}\n'
    );
  }

  test("isPureLibraryManifest accepts Library without hooks, skips Mod, rejects Library with hooks", () => {
    expect(isPureLibraryManifest('// comment\nLibrary { id: "echo" caps: [] hooks: [] }')).toEqual({ isLibrary: true });
    expect(isPureLibraryManifest('Mod { id: "foo" caps: [] }')).toEqual({ isLibrary: false });
    expect(isPureLibraryManifest('Library { id: "bad" hooks: [.ServerTick] }').error).toContain("hooks");
  });

  test("appendSdkWorkspaceMembers adds trailing comma, preserves EOL, and rejects duplicates/traversal", () => {
    const ws = 'Workspace {\n    members: [\n        "packages/sdk",\n        "examples/grapple"\n    ]\n}\n';
    const next = appendSdkWorkspaceMembers(ws, ["packages/echo"]);
    expect(next).toContain('"examples/grapple",\n        "packages/echo",\n    ]');
    expect(() => appendSdkWorkspaceMembers(next, ["packages/echo"])).toThrow("already contains");
    expect(() => appendSdkWorkspaceMembers(ws, ["../evil"])).toThrow("invalid SDK library member path");
    expect(() => appendSdkWorkspaceMembers(ws, ["mods/echo"])).toThrow("invalid SDK library member path");
  });

  test("resolveLibraryDeps selects newest matching caps:[] library, skips runtime mods, and blocks non-official for official roots", () => {
    const mods = new Map<string, any>([
      ["echo", {
        id: "echo", category: "library", official: true, side: "both", needs_pc_access: false,
        versions: [
          { version: "0.0.1", mc: "26.4.1", yanked: false, caps: [], needs_pc_access: false, layers: [{ kind: "code", size: 10, blake3: "a".repeat(64), urls: ["https://github.com/MarrowMC/echo/releases/download/v0.0.1/echo-0.0.1.marrow"] }] },
          { version: "0.4.0", mc: "26.4.1", yanked: false, caps: [], needs_pc_access: false, layers: [{ kind: "code", size: 20, blake3: "b".repeat(64), urls: ["https://github.com/MarrowMC/echo/releases/download/v0.4.0/echo-0.4.0.marrow"] }] },
        ],
      }],
      ["accessories", {
        id: "accessories", category: "library", official: true, side: "both", needs_pc_access: false,
        versions: [
          { version: "0.0.3", mc: "26.4.1", yanked: false, caps: ["WorldRead"], needs_pc_access: false, layers: [{ kind: "code", size: 10, blake3: "c".repeat(64), urls: ["https://github.com/MarrowMC/accessories/releases/download/v0.0.3/accessories-0.0.3.marrow"] }] },
        ],
      }],
      ["thirdlib", {
        id: "thirdlib", category: "library", official: false, side: "both", needs_pc_access: false,
        versions: [
          { version: "0.1.0", mc: "26.4.1", yanked: false, caps: [], needs_pc_access: false, layers: [{ kind: "code", size: 10, blake3: "d".repeat(64), urls: ["https://github.com/example/thirdlib/releases/download/v0.1.0/thirdlib-0.1.0.marrow"] }] },
        ],
      }],
      ["bc", {
        id: "bc", category: "gameplay", official: true, side: "both", needs_pc_access: false,
        versions: [{ version: "0.0.3", mc: "26.4.1", yanked: false, caps: ["WorldRead"], deps: [{ id: "echo", req: "*" }, { id: "accessories", req: "~0.0.1" }] }],
      }],
      ["badroot", {
        id: "badroot", category: "gameplay", official: true, side: "both", needs_pc_access: false,
        versions: [{ version: "0.0.1", mc: "26.4.1", yanked: false, caps: [], deps: [{ id: "thirdlib", req: "*" }] }],
      }],
    ]);
    const res = resolveLibraryDeps(mods, "bc", "0.0.3");
    expect(res.map((d) => `${d.mod_id}@${d.version}`)).toEqual(["echo@0.4.0"]);
    expect(() => resolveLibraryDeps(mods, "badroot", "0.0.1")).toThrow("non-official");
  });

  test("stageLibraryDeps verifies BLAKE3/manifest, stages pure Library, skips caps:[] Mod, and rejects SDK collision", async () => {
    const dir = mkdtempSync(join(tmpdir(), "clot-libdep-"));
    try {
      mkFakeSdk(dir);
      const echoZip = mkStoredZip([
        { name: "marrow.blood", content: 'Library {\n  id: "echo"\n  name: "Echo"\n  version: "0.4.0"\n  sdk: "^0.3.26"\n  side: .Both\n  mc: ["26.4.1"]\n  caps: []\n  hooks: []\n  deps: []\n}\n' },
        { name: "package.blood", content: 'Package {\n  name: "echo"\n  caps: []\n  unloaded: ["marrow.blood"]\n}\n' },
        { name: "src/lib.blood", content: "namespace echo\n" },
      ]);
      const modZip = mkStoredZip([
        { name: "marrow.blood", content: 'Mod {\n  id: "rtmod"\n  name: "RtMod"\n  version: "0.1.0"\n  sdk: "^0.3.26"\n  side: .Both\n  mc: ["26.4.1"]\n  caps: []\n  hooks: []\n  deps: []\n}\n' },
        { name: "package.blood", content: 'Package {\n  name: "rtmod"\n  caps: []\n  unloaded: ["marrow.blood"]\n}\n' },
      ]);
      const collideZip = mkStoredZip([
        { name: "marrow.blood", content: 'Library {\n  id: "shadow"\n  name: "Shadow"\n  version: "0.1.0"\n  sdk: "^0.3.26"\n  side: .Both\n  mc: ["26.4.1"]\n  caps: []\n  hooks: []\n  deps: []\n}\n' },
        { name: "package.blood", content: 'Package {\n  name: "marrow"\n  caps: []\n  unloaded: ["marrow.blood"]\n}\n' },
      ]);
      const blobs = new Map<string, Uint8Array>([
        ["https://github.com/MarrowMC/echo/releases/download/v0.4.0/echo-0.4.0.marrow", echoZip],
        ["https://github.com/MarrowMC/rtmod/releases/download/v0.1.0/rtmod-0.1.0.marrow", modZip],
        ["https://github.com/MarrowMC/shadow/releases/download/v0.1.0/shadow-0.1.0.marrow", collideZip],
      ]);
      const fakeFetch = (async (input: any) => {
        const u = String(input);
        const b = blobs.get(u);
        if (!b) return new Response("missing", { status: 404 });
        return new Response(b, { status: 200 });
      }) as typeof fetch;

      // Bad BLAKE3 rejected
      await expect(stageLibraryDeps([{
        mod_id: "echo", version: "0.4.0", mc: "26.4.1", side: "both",
        layer: { kind: "code", size: echoZip.length, blake3: "0".repeat(64), urls: ["https://github.com/MarrowMC/echo/releases/download/v0.4.0/echo-0.4.0.marrow"] },
      }], dir, fakeFetch)).rejects.toThrow("blake3 mismatch");

      // SDK package-name collision rejected
      await expect(stageLibraryDeps([{
        mod_id: "shadow", version: "0.1.0", mc: "26.4.1", side: "both",
        layer: { kind: "code", size: collideZip.length, blake3: blake3Hex(collideZip), urls: ["https://github.com/MarrowMC/shadow/releases/download/v0.1.0/shadow-0.1.0.marrow"] },
      }], dir, fakeFetch)).rejects.toThrow("collides");

      // Pure Library staged; caps:[] Mod skipped
      const staged = await stageLibraryDeps([
        { mod_id: "echo", version: "0.4.0", mc: "26.4.1", side: "both", layer: { kind: "code", size: echoZip.length, blake3: blake3Hex(echoZip), urls: ["https://github.com/MarrowMC/echo/releases/download/v0.4.0/echo-0.4.0.marrow"] } },
        { mod_id: "rtmod", version: "0.1.0", mc: "26.4.1", side: "both", layer: { kind: "code", size: modZip.length, blake3: blake3Hex(modZip), urls: ["https://github.com/MarrowMC/rtmod/releases/download/v0.1.0/rtmod-0.1.0.marrow"] } },
      ], dir, fakeFetch);
      expect(staged.map((s) => s.rel)).toEqual(["packages/echo"]);
      expect(existsSync(join(dir, "packages", "echo", "src", "lib.blood"))).toBe(true);
      expect(existsSync(join(dir, "packages", "rtmod"))).toBe(false);
      expect(readFileSync(join(dir, "workspace.blood"), "utf8")).toContain('"packages/echo",');

      // Re-staging refuses to overwrite existing directory
      await expect(stageLibraryDeps([{
        mod_id: "echo", version: "0.4.0", mc: "26.4.1", side: "both",
        layer: { kind: "code", size: echoZip.length, blake3: blake3Hex(echoZip), urls: ["https://github.com/MarrowMC/echo/releases/download/v0.4.0/echo-0.4.0.marrow"] },
      }], dir, fakeFetch)).rejects.toThrow("already contains");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

