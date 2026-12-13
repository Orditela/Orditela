// A derivative Orditela application in Go. It declares only a
// CapManifest (./CAPMANIFEST), mounts a custom EffectHandler named
// "echo" through the Go SDK, and completes an end-to-end perform
// through the runtime's trace → steer → ceiling → mount stack.
//
// Run: ORDITELA_BRIDGE=<path-to-orditela-bridge> go run .
package main

import (
	"fmt"
	"os"
	"strings"

	orditela "orditela.local/go"
)

func fail(why error) {
	fmt.Fprintln(os.Stderr, "go-echo:", why)
	os.Exit(1)
}

func main() {
	bridgePath := os.Getenv("ORDITELA_BRIDGE")
	if bridgePath == "" {
		fail(fmt.Errorf("ORDITELA_BRIDGE is not set"))
	}
	manifest, err := os.ReadFile("CAPMANIFEST")
	if err != nil {
		fail(err)
	}
	bridge, err := orditela.Start(bridgePath)
	if err != nil {
		fail(err)
	}
	defer bridge.Close()

	if err := bridge.Admit(string(manifest)); err != nil {
		fail(err)
	}
	// The only code the derivative app supplies: its custom handler.
	if err := bridge.Mount("echo", orditela.Mask(orditela.KindCallTool),
		orditela.HandlerFunc(func(kind string, payload []byte) ([]byte, bool) {
			return []byte("pong:" + string(payload)), false
		})); err != nil {
		fail(err)
	}
	outcome, err := bridge.Perform(1, 1, "call-tool", []byte("ping"))
	if err != nil {
		fail(err)
	}
	fmt.Println("SETTLED", string(outcome))

	spans, err := bridge.Spans()
	if err != nil {
		fail(err)
	}
	for _, span := range spans {
		if parts := strings.Split(span, " "); len(parts) > 2 {
			fmt.Println("SPAN", parts[2]) // the W3C traceparent
		}
	}
}
