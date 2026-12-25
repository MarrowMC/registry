import { describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  evaluateFuzzReport,
  FUZZ_LEGACY_ADVISORY_VERSIONS,
  MIN_FUZZ_MARROW_VERSION,
  resolveFuzzPolicy,
  runSelfTest,
  supportsMarrowFuzz,
} from "./clot-ci.ts";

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
  });
});
