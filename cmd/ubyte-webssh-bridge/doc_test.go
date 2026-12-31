package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"regexp"
	"testing"
	"time"

	"go.uber.org/goleak"
)

// runMainEnv is the variable that makes the test binary a child that runs main in
// place of the tests.
const runMainEnv = "CMD_UBYTE_WEBSSH_BRIDGE_RUN_MAIN"

// TestMain runs main in a child, which exits there and runs no test, else the tests,
// failing on any goroutine they leave running.
func TestMain(m *testing.M) {
	if os.Getenv(runMainEnv) != "" {
		main()
		panic("main returned, want an exit")
	}
	goleak.VerifyTestMain(m)
}

// awaitBound bounds each wait of a test for the bridge.
const awaitBound = 10 * time.Second

// refusedAddress is a listen address that nothing listens on, port 1 being privileged,
// and probeFailed the record of its probe.
const (
	refusedAddress = ":1"
	probeFailed    = `{"level":"ERROR","msg":"health probe failed","address":"127.0.0.1:1",` +
		`"error":"dial tcp 127.0.0.1:1: connect: connection refused"}` + "\n"
)

// listen returns a listener on address, closed once t ends.
func listen(t *testing.T, address string) net.Listener {
	t.Helper()
	ln, err := new(net.ListenConfig).Listen(t.Context(), "tcp", address)
	if err != nil {
		t.Fatalf("Listen(%s) = %v, want nil", address, err)
	}
	t.Cleanup(func() {
		if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("close the listener = %v, want nil", err)
		}
	})
	return ln
}

// recordTime matches the time that leads each record of a text.
var recordTime = regexp.MustCompile(`(?m)^\{"time":"[^"]*",`)

// untimed returns text with each record that starts a line without its time.
func untimed(text string) string { return recordTime.ReplaceAllString(text, "{") }

// markKey is the key of the mark that the contexts of markedLogger carry.
type markKey struct{}

// markedHandler writes the records whose context carries the mark, and no other.
type markedHandler struct{ slog.Handler }

func (h markedHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return ctx.Value(markKey{}) != nil && h.Handler.Enabled(ctx, level)
}

// markedLogger returns a context of t that carries a mark, and a logger of the command
// that writes to w only the records given that context or one derived from it.
func markedLogger(t *testing.T, w io.Writer) (context.Context, *slog.Logger) {
	t.Helper()
	log := slog.New(markedHandler{newLogger(w, slog.LevelInfo).Handler()})
	return context.WithValue(t.Context(), markKey{}, true), log
}
