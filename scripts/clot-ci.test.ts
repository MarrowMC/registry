import { describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  buildPlan,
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
  MIN_EXTERNAL_DEPS_MARROW_VERSION,
  MIN_FUZZ_MARROW_VERSION,
  type ResolvedFuzzDep,
  resolveFusePolicy,
  resolveFuzzDeps,
  resolveFuzzPolicy,
  resolveRuntimeTarget,
  runSelfTest,
  type RuntimeTarget,
  selectCompatibleClotLayer,
  supportsExternalDeps,
  supportsMarrowFuzz,
} from "./clot-ci.ts";
import {
  blake3Hex,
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

describe("automerge.yml security invariants", () => {
  test("finds fork PRs, rejects non-entry changes before running Bun in the checkout, and starts .clot builds", () => {
    const raw = readFileSync(join(REPO_ROOT, ".github", "workflows", "automerge.yml"), "utf8");
    const wf = Bun.YAML.parse(raw) as any;
    const step = wf.jobs.automerge.steps.find((s: any) => typeof s.run === "string");
    const run: string = step.run;
    expect(run).not.toContain("${{");
    expect(step.env.HEAD_OWNER).toBe("${{ github.event.workflow_run.head_repository.owner.login }}");
    expect(step.env.HEAD_BRANCH).toBe("${{ github.event.workflow_run.head_branch }}");

    const order = [
      '-f head="${HEAD_OWNER}:${HEAD_BRANCH}"',
      "select(.head.sha == $sha)",
      'BASE_SHA="$(git rev-parse HEAD)"',
      'CHANGED="$(git diff --no-renames --name-only "${BASE_SHA}...${HEAD_SHA}")"',
      "grep -qEv",
      'if [ "$STRAY" -ne 1 ]',
      'git checkout --detach "$HEAD_SHA"',
      'bun "$RUNNER_TEMP/trusted_validate.ts"',
      '--match-head-commit "$HEAD_SHA"',
      "gh workflow run build-clots.yml",
    ].map((part) => run.indexOf(part));
    expect(order).not.toContain(-1);
    expect(order).toEqual([...order].sort((a, b) => a - b));

    const entry = new RegExp(run.match(/grep -qEv '([^']+)'/)![1]!);
    for (const file of ["mods/sinew.json", "packs/marrow-tech.json", "shaders/sumi-e.json"]) {
      expect(entry.test(file)).toBe(true);
    }
    for (const file of ["bunfig.toml", ".env", "mods/bunfig.toml", "mods/a/b.json", "scripts/validate.ts", "runtime.json"]) {
      expect(entry.test(file)).toBe(false);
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

      // Assets layers pass the entry-count check at 16385 and 32768 (advancing to CD parsing) and fail at 32769.
      expect(() =>
        extractZipSafe(makeEocdWithCount(MAX_ZIP_ENTRIES + 1), join(dir, "a1"), false, maxZipEntriesForLayer("assets"))
      ).toThrow(/corrupt ZIP central directory header at entry 0/);
      expect(() =>
        extractZipSafe(makeEocdWithCount(MAX_ASSETS_ZIP_ENTRIES), join(dir, "a2"), false, maxZipEntriesForLayer("assets"))
      ).toThrow(/corrupt ZIP central directory header at entry 0/);
      expect(() =>
        extractZipSafe(makeEocdWithCount(MAX_ASSETS_ZIP_ENTRIES + 1), join(dir, "a3"), false, maxZipEntriesForLayer("assets"))
      ).toThrow(/too many ZIP entries \(32769 > 32768\)/);

      const three = makeTinyEmptyZip(["assets/demo/a.png", "assets/demo/b.png", "assets/demo/c.png"]);
      expect(() => extractZipSafe(three, join(dir, "over"), false, 2)).toThrow(/too many ZIP entries \(3 > 2\)/);
      expect(extractZipSafe(three, join(dir, "ok"), false, 3)).toBe(3);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
