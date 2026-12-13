/**
 * TypeScript SDK for the Orditela runtime. It speaks the
 * orditela-bridge line protocol over stdio: a derivative application
 * declares a CapManifest, mounts named custom effect handlers, and
 * performs effects through the runtime's trace, steer and ceiling
 * stack. All binary fields cross the bridge as lowercase hex, matching
 * the Rust, Go and Dart protocol surfaces.
 */
import { spawn, type ChildProcess } from "node:child_process";
import type { Readable, Writable } from "node:stream";

export * from "./tool-host.ts";

/** Effect-kind masks, mirroring `orditela_core::EffectKind::bit`. */
export const KIND_CALL_MODEL = 1 << 0;
export const KIND_CALL_TOOL = 1 << 1;
export const KIND_READ_WORKSPACE = 1 << 2;
export const KIND_WRITE_ARTIFACT = 1 << 3;
export const KIND_REQUEST_APPROVAL = 1 << 4;
export const KIND_SPAWN_FRAME = 1 << 5;
export const KIND_EMIT_METRIC = 1 << 6;

/** The bitmask of the named kind tags. */
export function mask(kinds: number[]): number {
  return kinds.reduce((bits, kind) => bits | kind, 0);
}

/** The adjudicated answer a mounted handler returns for one perform. */
export type HandlerAnswer =
  | { kind: "settle"; outcome: Uint8Array }
  | { kind: "deny" };

export const settle = (outcome: Uint8Array | number[] | string): HandlerAnswer => ({
  kind: "settle",
  outcome:
    typeof outcome === "string"
      ? new TextEncoder().encode(outcome)
      : outcome instanceof Uint8Array
        ? outcome
        : Uint8Array.from(outcome),
});
export const deny = (): HandlerAnswer => ({ kind: "deny" });

/**
 * A mounted custom effect handler: it receives the effect kind tag and
 * payload bytes and adjudicates the perform.
 */
export type EffectHandler = (
  kind: string,
  payload: Uint8Array,
) => HandlerAnswer | Promise<HandlerAnswer>;

export class BridgeError extends Error {}

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function unhex(text: string): Uint8Array {
  const bytes = new Uint8Array(text.length / 2);
  for (let at = 0; at < text.length; at += 2) {
    bytes[at / 2] = parseInt(text.slice(at, at + 2), 16);
  }
  return bytes;
}

/** A newline-delimited channel over the bridge child's stdout. */
class Lines {
  private ready: string[] = [];
  private waiting: ((line: string) => void)[] = [];
  private failed: ((error: unknown) => void)[] = [];
  private rest = "";

  constructor(stream: Readable) {
    stream.setEncoding("utf8");
    stream.on("data", (chunk: string) => {
      this.rest += chunk;
      let split = this.rest.indexOf("\n");
      while (split >= 0) {
        const line = this.rest.slice(0, split);
        this.rest = this.rest.slice(split + 1);
        if (this.waiting.length > 0) {
          this.waiting.shift()!(line);
        } else {
          this.ready.push(line);
        }
        split = this.rest.indexOf("\n");
      }
    });
    stream.on("error", (error: Error) => {
      for (const reject of this.failed.splice(0)) {
        reject(error);
      }
    });
  }

  next(): Promise<string> {
    const line = this.ready.shift();
    if (line !== undefined) {
      return Promise.resolve(line);
    }
    return new Promise((resolve, reject) => {
      this.waiting.push(resolve);
      this.failed.push(reject);
    });
  }
}

/** A running `orditela-bridge` child process. */
export class Bridge {
  private child: ChildProcess;
  private input: Writable;
  private lines: Lines;

  private constructor(child: ChildProcess, input: Writable, lines: Lines) {
    this.child = child;
    this.input = input;
    this.lines = lines;
  }

  private handlers = new Map<string, EffectHandler>();
  private pending: Promise<unknown> = Promise.resolve();

  /** Spawns the `orditela-bridge` executable at `path`. */
  static async start(path: string): Promise<Bridge> {
    const child = spawn(path, [], { stdio: ["pipe", "pipe", "ignore"] });
    return new Promise((resolve, reject) => {
      child.once("error", reject);
      child.once("spawn", () => {
        resolve(
          new Bridge(child, child.stdin!, new Lines(child.stdout!)),
        );
      });
    });
  }

  /** Terminates the bridge child. */
  async close(): Promise<void> {
    this.input.end();
    await new Promise<void>((resolve) => {
      this.child.once("exit", () => resolve());
      this.child.once("error", () => resolve());
    });
  }

  /** Serializes protocol exchanges: one request, one reply. */
  private serialized<T>(call: () => Promise<T>): Promise<T> {
    const run = this.pending.then(call);
    this.pending = run.then(
      () => {},
      () => {},
    );
    return run;
  }

  private send(line: string): void {
    this.input.write(line + "\n");
  }

  /** Admits a CapManifest document. */
  admit(manifest: string): Promise<void> {
    return this.serialized(async () => {
      this.send(`ADMIT ${hex(new TextEncoder().encode(manifest))}`);
      const reply = await this.lines.next();
      if (reply !== "OK") {
        throw new BridgeError(`admit refused: ${reply}`);
      }
    });
  }

  /**
   * Registers `handler` under `name` for the effect kinds set in
   * `maskBits`. The manifest must declare `HANDLER <name>`.
   */
  mount(name: string, maskBits: number, handler: EffectHandler): Promise<void> {
    return this.serialized(async () => {
      this.send(`MOUNT ${hex(new TextEncoder().encode(name))} ${maskBits.toString(16)}`);
      const reply = await this.lines.next();
      if (reply !== "OK") {
        throw new BridgeError(`mount refused: ${reply}`);
      }
      this.handlers.set(name, handler);
    });
  }

  /**
   * Runs one effect for `run`/`attempt` through the manifest stack and
   * returns the settled outcome bytes.
   */
  perform(
    run: number,
    attempt: number,
    kind: string,
    payload: Uint8Array | string,
  ): Promise<Uint8Array> {
    return this.serialized(async () => {
      const body =
        typeof payload === "string" ? new TextEncoder().encode(payload) : payload;
      this.send(`PERFORM ${run} ${attempt} ${kind} ${hex(body)}`);
      for (;;) {
        const line = await this.lines.next();
        const parts = line.split(" ");
        if (parts.length === 5 && parts[0] === "DISPATCH") {
          await this.dispatch(parts);
        } else if (parts.length >= 2 && parts[0] === "SETTLED") {
          return unhex(parts[1]);
        } else if (parts[0] === "DENIED") {
          throw new BridgeError("effect denied");
        } else if (parts.length === 2 && parts[0] === "YIELDED") {
          throw new BridgeError(`effect yielded: ${parts[1]}`);
        } else if (parts[0] === "INDOUBT") {
          throw new BridgeError("effect in doubt");
        } else {
          throw new BridgeError(`bridge error: ${line}`);
        }
      }
    });
  }

  /** Answers one DISPATCH relay by invoking the mounted handler. */
  private async dispatch(parts: string[]): Promise<void> {
    const dseq = parts[1];
    const name = new TextDecoder().decode(unhex(parts[2]));
    const payload = unhex(parts[4]);
    const handler = this.handlers.get(name);
    if (handler === undefined) {
      this.send(`DENY ${dseq}`);
      return;
    }
    const answer = await handler(parts[3], payload);
    if (answer.kind === "deny") {
      this.send(`DENY ${dseq}`);
    } else {
      this.send(`SETTLE ${dseq} ${hex(answer.outcome)}`);
    }
  }

  /** The session's encoded span records — the W3C causal chain. */
  spans(): Promise<string[]> {
    return this.serialized(async () => {
      this.send("SPANS");
      const spans: string[] = [];
      for (;;) {
        const line = await this.lines.next();
        if (line === "END") {
          return spans;
        }
        spans.push(line);
      }
    });
  }
}
