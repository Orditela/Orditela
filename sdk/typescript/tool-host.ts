import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { readFile } from "node:fs/promises";
import { createInterface } from "node:readline";

export interface ToolConfig {
  domain: string;
  channels: string[];
  allowed: string[];
  ceiling: number;
  learn?: string[];
}

export interface ToolCatalog {
  generation: number;
  plugin: string | null;
  policy: number;
  policies: Record<string, number>;
  policy_generation: number;
  round: number;
  allowed: string[];
  channels: string[];
}

export interface ToolObservation {
  run: number;
  completed: boolean;
  invalid_attempts: number;
  writes: number;
  authorized: boolean;
}

export interface EvolutionRequest {
  expected: number;
  training: number[];
  cases: { id: string; runs: number[]; protected: boolean }[];
}

export interface Metrics {
  completed: number;
  invalid_attempts: number;
  total: number;
}

export interface EvolutionResult extends ToolCatalog {
  activated: boolean;
  candidate: number;
  baseline: Metrics;
  measured: Metrics;
  split_from: number | null;
}

export interface ToolSample {
  run: number;
  effect: string;
  channel: string;
  context: string;
  input: string;
  outcome: Omit<ToolObservation, "run">;
}

export interface EvolutionHistory {
  scope: { domain: string; plugin: string; instance: number; kind: string };
  prior: string | null;
  round: number;
  base: number;
  generation: number;
  training: ToolSample[];
  cases: { id: string; protected: boolean; arms: ToolSample[] }[];
  activated: boolean;
  rules: Record<string, string>;
  decision: EvolutionResult;
}

export interface ToolRequest {
  run: number;
  kind: string;
  context: string;
  channels: string[];
  payload: string;
  binding: string;
}

export interface ToolBinding extends Omit<ToolRequest, "channels"> {
  domain: string;
  epoch: number;
  channel: string;
  plugin: string;
  generation: number;
  policy: number;
  effect: string;
}

export interface ToolResult extends Omit<ToolBinding, "payload"> {
  state: "ready" | "yielded" | "in_doubt" | "settled" | "stopped";
  cancelled: boolean;
  outcome: string | null;
  observation: Omit<ToolObservation, "run"> | null;
}

export type Prepared = Readonly<Record<string, string>>;
export type ToolReceipt = { effect: string; outcome: string } | null;
type MaybePromise<T> = T | Promise<T>;
type Prepare = (binding: Readonly<ToolBinding>) => MaybePromise<Prepared>;

export interface ToolPort {
  execute(binding: Readonly<ToolBinding>, prepared: Prepared): MaybePromise<ToolReceipt>;
  /** Look up independent evidence only. Never execute on a miss. */
  lookup(binding: Readonly<ToolBinding>): MaybePromise<ToolReceipt>;
}

export class ToolError extends Error {}

const digest = /^[0-9a-f]{64}$/;

function isBinding(value: Record<string, unknown>): value is Record<string, unknown> & ToolBinding {
  return ["domain", "kind", "context", "channel", "binding", "effect", "payload", "plugin"]
    .every((key) => typeof value[key] === "string") &&
    digest.test(value.plugin as string) && digest.test(value.effect as string) && value.binding !== "" &&
    ["run", "generation", "epoch", "policy"].every((key) => Number.isSafeInteger(value[key]));
}

/** A trusted parent of one private Rust runtime. No client-side task ledger. */
export class ToolHost {
  #child: ChildProcessWithoutNullStreams;
  #lines: AsyncIterator<string>;
  #closed: Promise<number | null>;
  #closing = false;
  #pending: Promise<void> = Promise.resolve();
  #plugins = new Map<string, Prepare>();
  #port: ToolPort;

  private constructor(child: ChildProcessWithoutNullStreams, port: ToolPort) {
    this.#child = child;
    this.#port = port;
    this.#closed = new Promise((resolve) => child.once("close", resolve));
    const lines = createInterface({ input: child.stdout, crlfDelay: Infinity });
    this.#lines = lines[Symbol.asyncIterator]();
    child.stdin.on("error", () => lines.close());
    child.on("error", () => lines.close());
    child.stderr.resume();
  }

  static async start(binary: string, args: string[], port: ToolPort): Promise<ToolHost> {
    const child = spawn(binary, args);
    const host = new ToolHost(child, port);
    await once(child, "spawn");
    return host;
  }

  async close(): Promise<void> {
    this.#closing = true;
    await this.#pending;
    this.#child.stdin.end();
    if (await this.#closed !== 0) throw new ToolError("runtime exited abnormally");
  }

  #serial<T>(operation: () => Promise<T>): Promise<T> {
    if (this.#closing) return Promise.reject(new ToolError("runtime closing"));
    const next = this.#pending.then(operation);
    this.#pending = next.then(() => {}, () => {});
    return next;
  }

  /** Load only operator-approved, self-contained ESM. This is not a sandbox. */
  load(file: string | URL, plugin: string): Promise<ToolCatalog> {
    return this.#serial(async () => {
      const bytes = await readFile(file);
      if (!digest.test(plugin) || createHash("sha256").update(bytes).digest("hex") !== plugin) {
        throw new ToolError("plugin digest mismatch");
      }
      // Import the verified bytes, not a path another writer could replace.
      const module = await import(`data:text/javascript;base64,${bytes.toString("base64")}`);
      if (module.api !== 1 || typeof module.prepare !== "function") {
        throw new ToolError("unsupported plugin interface");
      }
      const catalog = await this.#exchange<ToolCatalog>({ op: "load", plugin });
      this.#plugins.set(plugin, module.prepare);
      return catalog;
    });
  }

  unload(plugin: string): Promise<ToolCatalog> {
    return this.#serial(async () => {
      const catalog = await this.#exchange<ToolCatalog>({ op: "unload", plugin });
      this.#plugins.delete(plugin);
      return catalog;
    });
  }

  open({ domain, channels, allowed, ceiling, learn }: ToolConfig): Promise<ToolCatalog> {
    return this.#request({ op: "open", domain, channels, allowed, ceiling, learn });
  }

  activate(plugin: string, expected: number): Promise<ToolCatalog> {
    return this.#request({ op: "activate", plugin, expected });
  }

  deactivate(expected: number): Promise<ToolCatalog> {
    return this.#request({ op: "deactivate", expected });
  }

  catalog(): Promise<ToolCatalog> { return this.#request({ op: "catalog" }); }
  grant(channel: string): Promise<ToolCatalog> { return this.#request({ op: "grant", channel }); }
  revoke(channel: string): Promise<ToolCatalog> { return this.#request({ op: "revoke", channel }); }

  begin({ run, kind, context, channels, payload, binding }: ToolRequest): Promise<ToolResult> {
    return this.#request({ op: "begin", run, kind, context, channels, payload, binding });
  }

  execute(run: number, binding: string): Promise<ToolResult> {
    return this.#request({ op: "execute", run, binding });
  }

  resume(run: number, binding: string): Promise<ToolResult> {
    return this.#request({ op: "resume", run, binding });
  }

  yield(run: number): Promise<ToolResult> { return this.#request({ op: "yield", run }); }
  inspect(run: number): Promise<ToolResult> { return this.#request({ op: "inspect", run }); }
  cancel(run: number): Promise<ToolResult> { return this.#request({ op: "cancel", run }); }
  recover(run: number): Promise<ToolResult> { return this.#request({ op: "recover", run }); }

  observe({ run, completed, invalid_attempts, writes, authorized }: ToolObservation): Promise<ToolResult> {
    return this.#request({ op: "observe", run, completed, invalid_attempts, writes, authorized });
  }

  evolve({ expected, training, cases }: EvolutionRequest): Promise<EvolutionResult> {
    return this.#request({ op: "evolve", expected, training, cases });
  }

  rollback({ expected, policy, kind }: {
    expected: number;
    policy: number;
    kind?: string;
  }): Promise<ToolCatalog> {
    return this.#request({ op: "rollback", expected, policy, kind });
  }

  history(round: number): Promise<EvolutionHistory> {
    return this.#request({ op: "history", round });
  }

  #request<T>(command: Record<string, unknown>): Promise<T> {
    const snapshot = structuredClone(command);
    return this.#serial(() => this.#exchange<T>(snapshot));
  }

  async #exchange<T>(command: Record<string, unknown>): Promise<T> {
    if (!this.#child.stdin.writable) this.#abort();
    this.#child.stdin.write(JSON.stringify(command) + "\n");
    const reply = await this.#read();
    if ("event" in reply) {
      const { event, ...binding } = reply;
      const permitted = event === "dispatch"
        ? (command.op === "execute" || command.op === "resume") && command.binding === binding.binding
        : event === "lookup" && command.op === "recover";
      if (!permitted || !isBinding(binding) || binding.run !== command.run) this.#abort();
      const receipt = await this.#answer(binding, event === "lookup");
      this.#child.stdin.write(JSON.stringify(receipt) + "\n");
      return this.#result<T>(await this.#read());
    }
    return this.#result<T>(reply);
  }

  #result<T>(reply: Record<string, unknown>): T {
    if (reply.ok === false && typeof reply.error === "string") throw new ToolError(reply.error);
    if (reply.ok !== true || !("data" in reply)) this.#abort();
    return reply.data as T;
  }

  async #read(): Promise<Record<string, unknown>> {
    try {
      const line = await this.#lines.next();
      if (!line.done) {
        const value = JSON.parse(line.value);
        if (value && typeof value === "object" && !Array.isArray(value)) return value;
      }
    } catch {
      // A broken line cannot safely be paired with another command.
    }
    this.#abort();
  }

  #abort(): never {
    this.#closing = true;
    this.#child.stdin.end();
    throw new ToolError("runtime protocol interrupted; inspect before retrying");
  }

  async #answer(binding: ToolBinding, lookup: boolean) {
    const prepare = this.#plugins.get(binding.plugin);
    Object.freeze(binding);
    try {
      if (prepare) {
        let receipt: ToolReceipt;
        if (lookup) {
          receipt = await this.#port.lookup(binding);
        } else {
          const prepared = await prepare(binding);
          if (!prepared || Object.getPrototypeOf(prepared) !== Object.prototype) {
            throw new ToolError("invalid plugin output");
          }
          const values = Object.entries(prepared);
          if (values.some(([key, value]) => key in binding || typeof value !== "string")) {
            throw new ToolError("invalid plugin output");
          }
          receipt = await this.#port.execute(binding, Object.freeze(Object.fromEntries(values)));
        }
        if (receipt?.effect === binding.effect && typeof receipt.outcome === "string") {
          return { effect: receipt.effect, outcome: receipt.outcome };
        }
      }
    } catch {
      // The external effect may already have happened. Only lookup can settle it.
    }
    return { effect: binding.effect, outcome: null };
  }
}
