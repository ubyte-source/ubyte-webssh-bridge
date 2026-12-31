package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestProbeAddressReachesTheListener maps listen addresses to what the probe dials: an
// unspecified host the loopback of its family, any other host itself.
func TestProbeAddressReachesTheListener(t *testing.T) {
	for address, want := range map[string]string{
		":8443": "127.0.0.1:8443", "0.0.0.0:8443": "127.0.0.1:8443", "[::]:8443": "[::1]:8443",
		"127.0.0.1:8080": "127.0.0.1:8080", "[::1]:8443": "[::1]:8443", "192.0.2.10:8443": "192.0.2.10:8443",
	} {
		if got := probeAddress(address); got != want {
			t.Errorf("probeAddress(%q) = %q, want %q", address, got, want)
		}
	}
}

// TestProbeConnectsToAListener probes a listener the test opens: exitClean, no record
// and the connection closed.
func TestProbeConnectsToAListener(t *testing.T) {
	ln := listen(t, "127.0.0.1:0")
	var out strings.Builder
	got := probe(t.Context(), newLogger(&out, slog.LevelInfo), ln.Addr().String())
	if got != exitClean || out.Len() != 0 {
		t.Errorf("probe() = %d, records %q, want %d and none", got, out.String(), exitClean)
	}
	conn, err := ln.Accept()
	if err != nil {
		t.Fatalf("Accept() = %v, want nil", err)
	}
	if err = conn.SetReadDeadline(time.Now().Add(awaitBound)); err != nil {
		t.Fatalf("SetReadDeadline() = %v, want nil", err)
	}
	n, err := conn.Read(make([]byte, 1))
	if cerr := conn.Close(); !errors.Is(err, io.EOF) || cerr != nil {
		t.Errorf("the probe's connection reads %d bytes, %v and closes with %v, want EOF and nil", n, err, cerr)
	}
}

// TestProbeFailsWithoutAListener probes a port nothing listens on: exitFailure and the
// record, under the context, that names the address dialed.
func TestProbeFailsWithoutAListener(t *testing.T) {
	var out strings.Builder
	ctx, log := markedLogger(t, &out)
	if got := probe(ctx, log, refusedAddress); got != exitFailure || untimed(out.String()) != probeFailed {
		t.Errorf("probe() = %d, records %q, want %d and %q", got, out.String(), exitFailure, probeFailed)
	}
}

// TestProbeEndsWithTheContext probes a listener under a canceled context: the dial
// ends at once with the context, exitFailure.
func TestProbeEndsWithTheContext(t *testing.T) {
	ln := listen(t, "127.0.0.1:0")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var out strings.Builder
	if got := probe(ctx, newLogger(&out, slog.LevelInfo), ln.Addr().String()); got != exitFailure ||
		!strings.Contains(out.String(), "operation was canceled") {
		t.Errorf("probe(a canceled context) = %d, records %q, want %d and the cancel", got, out.String(), exitFailure)
	}
}

// silentAddress returns a loopback address whose listener takes no new connection: its
// backlog of 0 holds the one connection the test opens, so the kernel drops the SYN
// of the next.
func silentAddress(t *testing.T) string {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("Socket() = %v, want nil", err)
	}
	t.Cleanup(func() {
		if cerr := syscall.Close(fd); cerr != nil {
			t.Errorf("close the socket = %v, want nil", cerr)
		}
	})
	if err = syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatalf("Bind() = %v, want nil", err)
	}
	if err = syscall.Listen(fd, 0); err != nil {
		t.Fatalf("Listen() = %v, want nil", err)
	}
	sa, err := syscall.Getsockname(fd)
	if err != nil {
		t.Fatalf("Getsockname() = %v, want nil", err)
	}
	inet, ok := sa.(*syscall.SockaddrInet4)
	if !ok {
		t.Fatalf("Getsockname() = %T, want an IPv4 address", sa)
	}
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(inet.Port))
	var d net.Dialer
	held, err := d.DialContext(t.Context(), "tcp", address)
	if err != nil {
		t.Fatalf("dial the backlog's connection = %v, want nil", err)
	}
	t.Cleanup(func() {
		if cerr := held.Close(); cerr != nil {
			t.Errorf("close the backlog's connection = %v, want nil", cerr)
		}
	})
	return address
}

// TestProbeGivesUpWithinFourSeconds probes a listener that never accepts: the probe
// gives up after its 4 s, exitFailure with the timeout.
func TestProbeGivesUpWithinFourSeconds(t *testing.T) {
	address := silentAddress(t)
	var out strings.Builder
	start := time.Now()
	status := make(chan int, 1)
	go func() { status <- probe(t.Context(), newLogger(&out, slog.LevelInfo), address) }()
	select {
	case got := <-status:
		if elapsed := time.Since(start); got != exitFailure || elapsed < 4*time.Second ||
			!strings.Contains(out.String(), "i/o timeout") {
			t.Errorf("probe(a silent listener) = %d after %v, records %q, want %d after 4s and the timeout", got,
				elapsed, out.String(), exitFailure)
		}
	case <-time.After(7 * time.Second):
		t.Fatal("probe(a silent listener) still dials after 7s, want it given up after 4s")
	}
}
