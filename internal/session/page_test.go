package session

import (
	"context"
	"errors"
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
	if banner := r.expect(t, "banner"); banner["text"] != "Authorized use only.\r\n" {
		t.Errorf("banner = %v", banner)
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
		if _, err := s.Sign(t.Context(), []byte("data"), 0); !errors.Is(err, errPageGone) {
			t.Errorf("Sign error = %v, want errPageGone", err)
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
// Sign and Answer return its cause, and the page owes no answer any more.
func TestSessionAskEnded(t *testing.T) {
	cases := []struct {
		name string
		ask  func(ctx context.Context, s *session) error
	}{
		{"Sign", func(ctx context.Context, s *session) error {
			_, err := s.Sign(ctx, []byte("data"), 0)
			return err
		}},
		{"Answer", func(ctx context.Context, s *session) error {
			_, err := s.Answer(ctx, protocol.Challenge{Prompts: []protocol.Prompt{{Text: "Code: "}}})
			return err
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, release := outputSession(t)
				defer release()
				ctx, cancel := context.WithCancelCause(t.Context())
				cancel(errStopped)
				if err := c.ask(ctx, s); !errors.Is(err, errStopped) {
					t.Errorf("error = %v, want errStopped", err)
				}
				if s.accepts(protocol.KindSignature) || s.accepts(protocol.KindAnswers) {
					t.Error("the session takes an answer that no one waits for")
				}
			})
		})
	}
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
			if _, err := s.Sign(t.Context(), []byte("data"), 0); !errors.Is(err, tc.want) {
				t.Errorf("Sign answered by %+v = %v, want %v", tc.answer, err, tc.want)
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
	attrs := s.hostKeyAttrs()
	if len(attrs) != 2 || attrs[0].Value.String() != "ssh-ed25519" || attrs[1].Value.String() != "SHA256:user01" {
		t.Errorf("attributes = %v", attrs)
	}
}

func TestSessionAnswerOfAnotherKind(t *testing.T) {
	r := start(t.Context(), t, testConfig(), interactiveDevice(t).listen(t))
	r.send(t, connectFrame(""))
	r.expect(t, "challenge")
	r.send(t, `{"type":"refusal","id":1}`)
	if code := r.closed(t); code != closeStatus(protocol.CloseViolation) {
		t.Errorf("close code = %d, want 1008", code)
	}
}
