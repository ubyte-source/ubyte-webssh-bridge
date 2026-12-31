package session

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"testing/synctest"

	"golang.org/x/crypto/ssh"

	"github.com/ubyte-source/ubyte-webssh-bridge/internal/protocol"
)

func TestSessionBanner(t *testing.T) {
	d := newDevice(t, func(d *device, ch ssh.Channel) { d.exit(ch, 0) })
	d.config.BannerCallback = func(ssh.ConnMetadata) string { return "Authorized use only.\r\n" }
	r := start(t.Context(), t, testConfig(), d.listen(t))
	r.send(t, connectFrame(`,"password":"`+testPassword+`"`))
	if got, want := r.expect(t, "banner")["text"], "Authorized use only.\r\n"; got != want {
		t.Errorf("banner = %q, want %q", got, want)
	}
	r.expect(t, "exit")
}

// TestSessionSignPageGone signs for a page that is gone: Sign returns the failed
// write at once, under a context the end of the session does not end.
func TestSessionSignPageGone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		bridge, page := wsPair(t.Context(), t, plain)
		s, sctx, release := newSession(t.Context(), bridge, testConfig(), "192.0.2.10:22", testClient, "",
			discardLogger())
		defer release()
		if err := page.CloseNow(); err != nil {
			t.Fatal(err)
		}
		if sig, err := s.Sign(t.Context(), []byte("data"), 0); sig != nil || !errors.Is(err, errPageGone) {
			t.Errorf("Sign = %v, %v, want none and errPageGone", sig, err)
		}
		if got := closeCode(context.Cause(sctx)); got != closeAbnormal {
			t.Errorf("close code = %d, want 1006", got)
		}
		if err := bridge.CloseNow(); err != nil {
			t.Log(err)
		}
	})
}

// TestSessionAskEnded asks a page that answers nothing under a context that ended:
// Sign and Answer return its cause alone, and the page owes no answer.
func TestSessionAskEnded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, release := outputSession(t)
		defer release()
		ctx, cancel := context.WithCancelCause(t.Context())
		cancel(errStopped)
		sig, err := s.Sign(ctx, []byte("data"), 0)
		if owed := s.pending.Load(); sig != nil || !errors.Is(err, errStopped) || owed != 0 {
			t.Errorf("Sign = %v, %v, answer owed %d, want none, errStopped and 0", sig, err, owed)
		}
		values, err := s.Answer(ctx, protocol.Challenge{Prompts: []protocol.Prompt{{Text: "Code: "}}})
		if owed := s.pending.Load(); values != nil || !errors.Is(err, errStopped) || owed != 0 {
			t.Errorf("Answer = %v, %v, answer owed %d, want none, errStopped and 0", values, err, owed)
		}
	})
}

// TestSessionSignTakesTheAnswerOfItsRequest asks a second signature: the answer to the
// first one ends the session.
func TestSessionSignTakesTheAnswerOfItsRequest(t *testing.T) {
	for _, tc := range []struct {
		answer protocol.Message
		want   error
	}{
		{protocol.Signature{ID: 1}, errViolation},
		{protocol.Refusal{ID: 1}, errViolation},
		{protocol.Refusal{ID: 2}, errRefused},
	} {
		synctest.Test(t, func(t *testing.T) {
			s, release := outputSession(t)
			defer release()
			s.signID = 1
			go func() { s.messages <- tc.answer }()
			if sig, err := s.Sign(t.Context(), []byte("data"), 0); sig != nil || !errors.Is(err, tc.want) {
				t.Errorf("Sign answered by %+v = %v, %v, want none and %v", tc.answer, sig, err, tc.want)
			}
		})
	}
}

// TestSessionHostKey records the host key from several goroutines while the attributes
// of the records are read.
func TestSessionHostKey(t *testing.T) {
	s := &session{}
	if attrs := s.hostKeyAttrs(); attrs != nil {
		t.Errorf("attributes before the key exchange = %v, want none", attrs)
	}
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() { s.HostKey("ssh-ed25519", "SHA256:user01") })
		_ = s.hostKeyAttrs()
	}
	wg.Wait()
	want := []slog.Attr{slog.String("host_key_type", "ssh-ed25519"), slog.String("host_key_sha256", "SHA256:user01")}
	if attrs := s.hostKeyAttrs(); !slices.EqualFunc(attrs, want, slog.Attr.Equal) {
		t.Errorf("attributes = %v, want %v", attrs, want)
	}
}

// TestSessionAnswerOfAnotherKind refuses a sign request that no one made: the reader
// ends the session, and so does Answer, though its challenge has no prompt to answer.
func TestSessionAnswerOfAnotherKind(t *testing.T) {
	s, release := outputSession(t)
	defer release()
	go func() { s.messages <- protocol.Refusal{ID: 1} }()
	if values, err := s.Answer(t.Context(), protocol.Challenge{}); values != nil || !errors.Is(err, errViolation) {
		t.Errorf("Answer = %v, %v, want none and errViolation", values, err)
	}
	r := start(t.Context(), t, testConfig(), interactiveDevice(t).listen(t))
	r.send(t, connectFrame(""))
	r.expect(t, "challenge")
	r.send(t, `{"type":"refusal","id":1}`)
	if code := r.closed(t); code != closeStatus(protocol.CloseViolation) {
		t.Errorf("close code = %d, want 1008", code)
	}
}
