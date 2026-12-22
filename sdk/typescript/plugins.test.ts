import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test, { type TestContext } from "node:test";
import { ToolError, ToolHost, type ToolPort } from "./orditela.ts";

const preserve = new URL("../../examples/ts-plugins/preserve.mjs", import.meta.url);
const trim = new URL("../../examples/ts-plugins/trim.mjs", import.meta.url);
const first = "387b8e18b080149c473c6e815016b16ece411e2966eb016cb13a941d1161b9b7";
const second = "8046cb663cbac3e79d03fbecd74fda68cd32256b9eee010de2a61f32fdb16946";
const config = { domain: "lab", channels: ["a", "b"], allowed: ["a", "b"], ceiling: 2 };
const request = (run: number, channel = "a") => ({
  run, kind: "call-tool", context: "small", channels: [channel],
  payload: "  local\ntext  ", binding: `lease-${run}`,
});

test("closed or confused peers cannot dispatch on a lookup", async () => {
  let calls = 0;
  const port = {
    execute() { calls++; return null; },
    lookup() { calls++; return null; },
  };
  const frame = {
    ...request(1), domain: "lab", channel: "a", epoch: 1, generation: 1,
    policy: 0, event: "dispatch", effect: "0".repeat(64), plugin: first,
  };
  const peer = `
    const lines = require("node:readline").createInterface({input: process.stdin});
    lines.on("line", line => console.log(JSON.parse(line).op === "load"
      ? '{"ok":true,"data":{}}' : process.argv[1]));
  `;
  const host = await ToolHost.start(process.execPath, ["-e", peer, JSON.stringify(frame)], port);
  await host.load(preserve, first);
  await assert.rejects(host.recover(1), /interrupted/);
  await host.close();
  assert.equal(calls, 0);
  const exited = await ToolHost.start(process.execPath, ["-e", "process.exit(0)"], port);
  await assert.rejects(exited.catalog(), /interrupted/);
  await exited.close();
  await assert.rejects(exited.catalog(), /closing/);
});

for (const name of ["local", "headless"]) {
  const binary = resolve(process.env.ORDITELA_BIN_DIR ?? join(import.meta.dirname, "../../target/debug"),
    `orditela-${name}-runtime`);

  const both = (run: number) => ({ ...request(run), channels: ["a", "b"] });
  async function trainedHost(t: TestContext) {
    const root = await mkdtemp(join(tmpdir(), "orditela-policy-"));
    const artifacts = new Map<string, string>();
    const host = await ToolHost.start(binary, [root], {
      execute({ effect }, { model, text }) {
        if (model === "offline-b") artifacts.set(effect, text);
        return { effect, outcome: artifacts.has(effect) ? "stored" : "unavailable" };
      },
      lookup() { return null; },
    });
    t.after(async () => {
      try { await host.close(); } finally { await rm(root, { recursive: true }); }
    });
    await host.open({ ...config, learn: ["small"], ceiling: 3 });
    await host.load(preserve, first);
    await host.activate(first, 0);
    async function train(kind: string, offset: number, expected: number) {
      const training = [offset + 1, offset + 2];
      const runs = [offset + 3, offset + 4];
      for (const run of [...training, ...runs]) {
        const payload = `${kind}-${training.includes(run) ? "training" : "validation"}`;
        const input = request(run, run % 2 ? "a" : "b");
        await host.begin({ ...input, kind, payload });
        const result = await host.execute(run, input.binding);
        const completed = artifacts.get(result.effect) === payload;
        await host.observe({ run, completed, writes: Number(completed),
          authorized: config.allowed.includes(result.channel), invalid_attempts: Number(!completed) });
      }
      return host.evolve({ expected, training, cases: [{ id: `${kind}-validation`, runs, protected: true }] });
    }
    assert.equal((await host.begin(both(5))).channel, "a");
    const report = await train("call-tool", 0, 0);
    assert.equal(report.activated, true);
    assert.equal(report.baseline.completed, 0);
    assert.equal(report.measured.completed, 1);
    assert.equal((await host.begin(both(6))).channel, "b");
    return { host, report, train };
  }

  test(`${name}: multi-action rollback must name the affected action`, async (t) => {
    const { host, report, train } = await trainedHost(t);
    const model = await train("call-model", 10, report.policy_generation);
    assert.equal(model.activated, true);
    const expected = model.policy_generation;
    await assert.rejects(host.rollback({ expected, policy: 0 }), ToolError);
    const catalog = await host.catalog();
    assert.equal(catalog.policies["call-tool"], report.candidate);
    assert.equal(catalog.policies["call-model"], model.candidate);
    await host.rollback({ expected, policy: 0, kind: "call-tool" });
    assert.equal((await host.begin(both(7))).channel, "a");
    assert.equal((await host.begin({ ...both(8), kind: "call-model" })).channel, "b");
  });

  test(`${name}: policy evidence and rollback are separate from plugin activation`, async (t) => {
    const { host, report } = await trainedHost(t);
    const previous = await host.rollback({ expected: report.policy_generation, policy: 0 });
    assert.equal(previous.plugin, first);
    assert.equal(previous.generation, 1);
    assert.equal((await host.begin(both(7))).channel, "a");
    assert.equal((await host.inspect(6)).policy, report.candidate);
    assert.deepEqual((await host.history(report.round)).decision, report);
  });

  test(`${name}: another action or plugin cannot inherit an untested preference`, async (t) => {
    const { host, report } = await trainedHost(t);
    const model = await host.begin({ ...both(7), kind: "call-model" });
    await host.load(trim, second);
    await host.activate(second, 1);
    const next = await host.begin(both(8));
    assert.deepEqual([model.channel, next.channel], ["a", "a"]);
    const pinned = await host.execute(6, "lease-6");
    assert.equal(pinned.channel, "b");
    assert.equal(pinned.plugin, first);
    assert.equal(pinned.policy, report.candidate);
    assert.equal(pinned.outcome, "stored");
  });

  test(`${name}: switch live, restore pins, reconcile without another write`, async (t) => {
    const root = await mkdtemp(join(tmpdir(), "orditela-plugins-"));
    const writes: number[] = [];
    const queries: number[] = [];
    const receipts = new Map<string, { effect: string; outcome: string }>();
    let evidence = false;
    const port: ToolPort = {
      execute({ effect, run }, { model, text }) {
        writes.push(run);
        const receipt = { effect, outcome: `${model}:${text}` };
        receipts.set(effect, receipt);
        if (run === 3) throw new Error("lost reply");
        return receipt;
      },
      lookup({ run, effect }) {
        queries.push(run);
        return evidence ? receipts.get(effect) ?? null : { effect: "wrong", outcome: "unrelated" };
      },
    };
    const start = () => ToolHost.start(binary, [root], port);
    let host = await start();
    t.after(async () => {
      try { await host.close(); } finally { await rm(root, { recursive: true }); }
    });
    await host.open(config);
    await assert.rejects(host.load(trim, first), /digest mismatch/);
    await assert.rejects(host.activate(first, 0), ToolError);
    await host.load(preserve, first);
    await host.activate(first, 0);
    const pinned = await host.begin(request(1));
    assert.equal(pinned.plugin, first);
    assert.equal((await host.yield(1)).state, "yielded");
    await host.begin(request(3));
    await host.begin(request(4, "b"));
    await host.load(trim, second);
    await host.activate(second, 1);
    await assert.rejects(host.activate(first, 1), ToolError);
    await host.begin(request(2, "b"));
    await assert.rejects(host.execute(2, "other"), ToolError);
    assert.deepEqual(writes, []);
    const updated = await host.execute(2, "lease-2");
    assert.equal(updated.plugin, second);
    assert.equal(updated.outcome, "offline-b:local\ntext");
    assert.equal((await host.execute(3, "lease-3")).state, "in_doubt");
    await host.revoke("b");
    await host.close();

    host = await start();
    assert.equal((await host.open(config)).plugin, second);
    await host.load(trim, second);
    await assert.rejects(host.resume(1, "lease-1"), ToolError);
    assert.deepEqual(writes, [2, 3]);
    assert.equal((await host.inspect(1)).state, "yielded");
    assert.equal((await host.recover(3)).state, "in_doubt");
    assert.deepEqual(queries, []);
    await host.load(preserve, first);
    await assert.rejects(host.execute(4, "lease-4"), ToolError);
    await host.grant("b");
    await assert.rejects(host.execute(4, "lease-4"), ToolError);
    const restored = await host.resume(1, "lease-1");
    assert.equal(restored.effect, pinned.effect);
    assert.equal(restored.plugin, first);
    assert.equal(restored.outcome, "offline-a:  local\ntext  ");
    const observation = { completed: true, writes: 1, invalid_attempts: 0, authorized: true };
    assert.deepEqual((await host.observe({ run: 1, ...observation })).observation, observation);
    await assert.rejects(host.observe({ run: 1, ...observation }), ToolError);
    await assert.rejects(host.evolve({ expected: 0, training: [1], cases: [] }), ToolError);
    assert.equal((await host.catalog()).policy_generation, 0);
    assert.equal((await host.recover(3)).state, "in_doubt");
    evidence = true;
    const settled = await host.recover(3);
    assert.equal(settled.outcome, restored.outcome);
    assert.equal((await host.recover(3)).effect, settled.effect);
    assert.deepEqual(queries, [3, 3]);
    assert.deepEqual(writes, [2, 3, 1]);

    await host.activate(first, 2);
    await host.begin(request(5));
    assert.equal((await host.execute(5, "lease-5")).outcome, restored.outcome);
    assert.deepEqual(await host.inspect(2), updated);
    await host.deactivate(3);
    await assert.rejects(host.begin(request(6)), ToolError);
    await host.unload(first);
    await assert.rejects(host.activate(first, 4), ToolError);
    assert.deepEqual(writes, [2, 3, 1, 5]);
  });

  test(`${name}: unsupported code and binding overrides fail closed`, async (t) => {
    const root = await mkdtemp(join(tmpdir(), "orditela-invalid-"));
    let writes = 0;
    const host = await ToolHost.start(binary, [root], {
      execute() { writes++; return null; },
      lookup() { return null; },
    });
    t.after(async () => {
      try { await host.close(); } finally { await rm(root, { recursive: true }); }
    });
    await host.open(config);
    const file = join(root, "candidate.mjs");
    const load = async (source: string) => {
      const plugin = createHash("sha256").update(source).digest("hex");
      await writeFile(file, source);
      await host.load(file, plugin);
      return plugin;
    };
    await assert.rejects(load("export const api=2, prepare=()=>({});"), /unsupported plugin/);
    const plugin = await load("export const api=1, prepare=()=>({channel:'b'});");
    await host.activate(plugin, 0);
    await assert.rejects(host.begin(request(1, "unknown")), ToolError);
    await host.begin(request(2));
    assert.equal((await host.execute(2, "lease-2")).state, "in_doubt");
    assert.equal(writes, 0);
  });
}
