import { describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  buildPlan,
  evaluateFuzzReport,
  extractExternalRequiredDeps,
  extractZipSafe,
  FUZZ_LEGACY_ADVISORY_VERSIONS,
  MIN_FUZZ_MARROW_VERSION,
  resolveFuzzPolicy,
  runSelfTest,
  supportsMarrowFuzz,
} from "./clot-ci.ts";
import {
  MAX_ASSETS_ZIP_ENTRIES,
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

  test("plan CLI skips real artifacts@0.0.2 on current registry entries", () => {
    const res = Bun.spawnSync([process.execPath, "scripts/clot-ci.ts", "plan"], {
      cwd: REPO_ROOT,
      env: { ...process.env, MOD_ID: "artifacts", MOD_VERSION: "0.0.2", MARROW_VERSION: "", TARGET: "" },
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
