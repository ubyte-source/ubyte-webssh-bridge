package session

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ubyte-source/ubyte-webssh-bridge/internal/protocol"
	"github.com/ubyte-source/ubyte-webssh-bridge/internal/sshclient"
)

func TestOutputWriteAllocs(t *testing.T) {
	s, release := outputSession(t)
	defer release()
	o := &output{ctx: t.Context(), s: s}
	chunk := bytes.Repeat([]byte("o"), 32<<10)
	assertAllocs(t, 12, func() {
		if n, err := o.Write(chunk); err != nil || n != len(chunk) {
			t.Fatalf("Write = %d, %v, want %d", n, err, len(chunk))
		}
	})
}

func BenchmarkOutputWrite(b *testing.B) {
	s, release := outputSession(b)
	defer release()
	o := &output{ctx: b.Context(), s: s}
	chunk := bytes.Repeat([]byte("o"), 32<<10)
	if n, err := o.Write(chunk); err != nil || n != len(chunk) {
		b.Fatalf("Write = %d, %v", n, err)
	}
	b.ReportAllocs()
	b.SetBytes(int64(len(chunk)))
	for b.Loop() {
		if _, err := o.Write(chunk); err != nil {
			b.Fatal(err)
		}
	}
}

func TestOutputWriteTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		bridge, page := wsPair(t.Context(), t, plain)
		s, sctx, release := newSession(t.Context(), bridge, testConfig(), "192.0.2.10:22", testClient, "",
			discardLogger())
		defer release()
		begin := time.Now()
		n, err := (&output{ctx: t.Context(), s: s}).Write([]byte("output"))
		if n != 0 || !errors.Is(err, errPageSilent) {
			t.Errorf("Write = %d, %v, want 0 and errPageSilent", n, err)
		}
		if got := time.Since(begin); got != 90*time.Second {
			t.Errorf("Write returned after %v, want 90s", got)
		}
		if got := closeCode(context.Cause(sctx)); got != protocol.ClosePageSilent {
			t.Errorf("close code = %d, want 4009", got)
		}
		if err := errors.Join(page.CloseNow(), bridge.CloseNow()); err != nil {
			t.Log(err)
		}
	})
}

// TestSessionForward forwards twice the 2 MiB window of a device that takes one byte
// and holds the rest: the pinger skips its rounds until the device took the input.
func TestSessionForward(t *testing.T) {
	began, resume := make(chan struct{}), make(chan struct{})
	s, release := forwardSession(t, func(d *device, ch ssh.Channel) {
		_, err := ch.Read(make([]byte, 1))
		d.note(err)
		close(began)
		<-resume
		discardInput(d, ch)
	})
	defer release()
	ctx, forwarded := newHeldContext(), make(chan error, 1)
	go func() { forwarded <- s.forward(ctx, make([]byte, 4<<20)) }()
	<-began
	if !s.blocked.Load() {
		t.Error("the pinger goes on while the device takes no input")
	}
	close(resume)
	if err := <-forwarded; err != nil || s.blocked.Load() || ctx.held.Load() != 0 {
		t.Errorf("forward = %v, blocked %t, %d functions waiting for its context, want nil, false and 0",
			err, s.blocked.Load(), ctx.held.Load())
	}
}

func TestSessionForwardAllocs(t *testing.T) {
	s, release := forwardSession(t, discardInput)
	defer release()
	chunk := bytes.Repeat([]byte("i"), 8<<10)
	assertAllocs(t, 12, func() {
		if err := s.forward(t.Context(), chunk); err != nil {
			t.Fatal(err)
		}
	})
}

func BenchmarkSessionForward(b *testing.B) {
	s, release := forwardSession(b, discardInput)
	defer release()
	chunk := bytes.Repeat([]byte("i"), 8<<10)
	if err := s.forward(b.Context(), chunk); err != nil {
		b.Fatalf("forward: %v", err)
	}
	b.ReportAllocs()
	b.SetBytes(int64(len(chunk)))
	for b.Loop() {
		if err := s.forward(b.Context(), chunk); err != nil {
			b.Fatal(err)
		}
	}
}

// lateContext is a context without an end that takes as long as it says to tell so: a
// bound derived from it has then lost as much of its time.
type lateContext time.Duration

// Deadline returns none, late.
func (l lateContext) Deadline() (deadline time.Time, ok bool) {
	time.Sleep(time.Duration(l))
	return time.Time{}, false
}

// Done returns nil.
func (lateContext) Done() <-chan struct{} { return nil }

// Err returns nil.
func (lateContext) Err() error { return nil }

// Value finds nothing.
func (lateContext) Value(any) any { return nil }

// TestSessionForwardInputTimeout forwards input to a device whose SSH stack froze: it
// grants the channel no room and answers nothing, and a deadline ends the write with
// 4010 all the same. The bound of the bridge is 5 minutes, to the nanosecond.
func TestSessionForwardInputTimeout(t *testing.T) {
	timedOut := func(err error) bool {
		return errors.Is(err, sshclient.ErrTargetLost) && errors.Is(err, context.DeadlineExceeded) &&
			closeCode(err) == protocol.CloseTargetLost
	}
	s, release := forwardSession(t, func(d *device, _ ssh.Channel) { d.frozen.Store(true) })
	defer release()
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := s.forward(ctx, make([]byte, 8<<20)); !timedOut(err) {
		t.Errorf("forward error = %v, want ErrTargetLost at the deadline", err)
	}
	s, release = forwardSession(t, discardInput)
	defer release()
	synctest.Test(t, func(t *testing.T) {
		if err := s.forward(lateContext(5*time.Minute-1), []byte("i")); err != nil {
			t.Errorf("forward before 5 minutes = %v, want nil", err)
		}
		if err := s.forward(lateContext(5*time.Minute), []byte("i")); !timedOut(err) {
			t.Errorf("forward error at 5 minutes = %v, want ErrTargetLost at the deadline", err)
		}
	})
}
