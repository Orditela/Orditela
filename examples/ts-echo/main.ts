// A derivative Orditela application in TypeScript. It declares only a
// CapManifest (./CAPMANIFEST), mounts a custom EffectHandler named
// "echo" through the TypeScript SDK, and completes an end-to-end
// perform through the runtime's trace → steer → ceiling → mount stack.
//
// Run: ORDITELA_BRIDGE=<path-to-orditela-bridge> node main.ts
import { readFile } from "node:fs/promises";
import {
  Bridge,
  KIND_CALL_TOOL,
  mask,
  settle,
} from "../../sdk/typescript/orditela.ts";

const bridgePath = process.env.ORDITELA_BRIDGE;
if (!bridgePath) {
  console.error("ts-echo: ORDITELA_BRIDGE is not set");
  process.exit(1);
}
const manifest = await readFile("CAPMANIFEST", "utf8");
const bridge = await Bridge.start(bridgePath);
try {
  await bridge.admit(manifest);
  // The only code the derivative app supplies: its custom handler.
  await bridge.mount("echo", mask([KIND_CALL_TOOL]), (_kind, payload) => {
    return settle(`pong:${new TextDecoder().decode(payload)}`);
  });
  const outcome = await bridge.perform(1, 1, "call-tool", "ping");
  console.log(`SETTLED ${new TextDecoder().decode(outcome)}`);

  for (const span of await bridge.spans()) {
    const parts = span.split(" ");
    if (parts.length > 2) {
      console.log(`SPAN ${parts[2]}`); // the W3C traceparent
    }
  }
} finally {
  await bridge.close();
}
