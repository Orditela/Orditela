// Package orditela is the Go SDK for the Orditela runtime. It speaks
// the orditela-bridge line protocol over stdio: a derivative
// application declares a CapManifest, mounts named custom effect
// handlers, and performs effects through the runtime's trace, steer
// and ceiling stack. All binary fields cross the bridge as lowercase
// hex, matching the Rust protocol surface.
package orditela

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"os/exec"
	"strings"
)

// Effect-kind masks, mirroring orditela_core::EffectKind::bit.
const (
	KindCallModel       uint64 = 1 << 0
	KindCallTool        uint64 = 1 << 1
	KindReadWorkspace   uint64 = 1 << 2
	KindWriteArtifact   uint64 = 1 << 3
	KindRequestApproval uint64 = 1 << 4
	KindSpawnFrame      uint64 = 1 << 5
	KindEmitMetric      uint64 = 1 << 6
)

// Handler is a mounted custom effect handler: it receives the effect
// kind tag and payload bytes and adjudicates the perform.
type Handler interface {
	// Handle returns the settled outcome bytes for a fulfilled
	// effect, or deny=true to refuse before external dispatch.
	Handle(kind string, payload []byte) (outcome []byte, deny bool)
}

// HandlerFunc adapts a function to Handler.
type HandlerFunc func(kind string, payload []byte) ([]byte, bool)

func (f HandlerFunc) Handle(kind string, payload []byte) ([]byte, bool) {
	return f(kind, payload)
}

// Bridge is a running orditela-bridge child process.
type Bridge struct {
	cmd      *exec.Cmd
	in       io.WriteCloser
	out      *bufio.Reader
	handlers map[string]Handler
}

// Start spawns the orditela-bridge executable at path.
func Start(path string) (*Bridge, error) {
	cmd := exec.Command(path)
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &Bridge{
		cmd:      cmd,
		in:       in,
		out:      bufio.NewReader(stdout),
		handlers: map[string]Handler{},
	}, nil
}

// Close terminates the bridge child.
func (b *Bridge) Close() error {
	b.in.Close()
	return b.cmd.Wait()
}

func (b *Bridge) send(format string, args ...any) error {
	_, err := fmt.Fprintf(b.in, format+"\n", args...)
	return err
}

func hexOf(s string) string { return hex.EncodeToString([]byte(s)) }

func (b *Bridge) readLine() (string, error) {
	line, err := b.out.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimRight(line, "\n"), nil
}

// Admit admits a CapManifest document; the session permits exactly
// what it declares.
func (b *Bridge) Admit(manifest string) error {
	if err := b.send("ADMIT %s", hexOf(manifest)); err != nil {
		return err
	}
	line, err := b.readLine()
	if err != nil {
		return err
	}
	if line != "OK" {
		return fmt.Errorf("admit refused: %s", line)
	}
	return nil
}

// Mount registers handler under name for the effect kinds set in
// mask. The manifest must declare HANDLER <name>.
func (b *Bridge) Mount(name string, mask uint64, handler Handler) error {
	if err := b.send("MOUNT %s %x", hexOf(name), mask); err != nil {
		return err
	}
	line, err := b.readLine()
	if err != nil {
		return err
	}
	if line != "OK" {
		return fmt.Errorf("mount refused: %s", line)
	}
	b.handlers[name] = handler
	return nil
}

// Perform runs one effect for run/attempt through the manifest stack
// and returns the settled outcome bytes.
func (b *Bridge) Perform(run, attempt int64, kind string, payload []byte) ([]byte, error) {
	if err := b.send("PERFORM %d %d %s %s", run, attempt, kind, hex.EncodeToString(payload)); err != nil {
		return nil, err
	}
	for {
		line, err := b.readLine()
		if err != nil {
			return nil, err
		}
		parts := strings.Split(line, " ")
		switch {
		case len(parts) == 5 && parts[0] == "DISPATCH":
			if err := b.dispatch(parts); err != nil {
				return nil, err
			}
		case len(parts) >= 1 && parts[0] == "SETTLED":
			outcome, err := hex.DecodeString(parts[1])
			return outcome, err
		case len(parts) >= 1 && parts[0] == "DENIED":
			return nil, fmt.Errorf("effect denied")
		case len(parts) == 2 && parts[0] == "YIELDED":
			return nil, fmt.Errorf("effect yielded: %s", parts[1])
		case parts[0] == "INDOUBT":
			return nil, fmt.Errorf("effect in doubt")
		default:
			return nil, fmt.Errorf("bridge error: %s", line)
		}
	}
}

// dispatch answers one DISPATCH relay by invoking the mounted handler.
func (b *Bridge) dispatch(parts []string) error {
	dseq := parts[1]
	name, err := hex.DecodeString(parts[2])
	if err != nil {
		return err
	}
	payload, err := hex.DecodeString(parts[4])
	if err != nil {
		return err
	}
	handler, ok := b.handlers[string(name)]
	if !ok {
		return b.send("DENY %s", dseq)
	}
	outcome, deny := handler.Handle(parts[3], payload)
	if deny {
		return b.send("DENY %s", dseq)
	}
	return b.send("SETTLE %s %s", dseq, hex.EncodeToString(outcome))
}

// Spans returns the session's encoded span records — the W3C
// traceparent causal chain — for inspection.
func (b *Bridge) Spans() ([]string, error) {
	if err := b.send("SPANS"); err != nil {
		return nil, err
	}
	var spans []string
	for {
		line, err := b.readLine()
		if err != nil {
			return nil, err
		}
		if line == "END" {
			return spans, nil
		}
		spans = append(spans, line)
	}
}

// Mask returns the bitmask of the named kind tags.
func Mask(kinds ...uint64) uint64 {
	var mask uint64
	for _, kind := range kinds {
		mask |= kind
	}
	return mask
}
