package session

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"reflect"
	"runtime"
	"runtime/metrics"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/coder/websocket"

	"github.com/ubyte-source/ubyte-webssh-bridge/internal/protocol"
	"github.com/ubyte-source/ubyte-webssh-bridge/internal/sshclient"
)

// echoUntilExit echoes the shell's input and exits 0 at a line "exit".
func echoUntilExit(d *device, ch ssh.Channel) {
	buf := make([]byte, 4096)
	var seen []byte
	for {
		n, err := ch.Read(buf)
		if err != nil {
			d.note(err)
			return
		}
		_, err = ch.Write(buf[:n])
		d.note(err)
		seen = append(seen, buf[:n]...)
		if bytes.Contains(seen, []byte("exit\r")) {
			d.exit(ch, 0)
			return
		}
	}
}

// checkNoSecret fails t when the records hold any of secrets.
func checkNoSecret(t *testing.T, logs *logBuffer, secrets ...string) {
	t.Helper()
	text := logs.String()
	for _, s := range secrets {
		if strings.Contains(text, s) {
			t.Errorf("the records hold %q: %s", s, text)
		}
	}
}

// checkRecord fails t unless the record got holds the members of want beside its time,
// and no other.
func checkRecord(t *testing.T, got, want map[string]any) {
	t.Helper()
	delete(got, "time")
	if !maps.Equal(got, want) {
		t.Errorf("record = %v, want %v", got, want)
	}
}

// checkPasswordRecords checks that a session that began at begin or later wrote the
// records of its start, its login by password and its end alone, the first two with
// the members of client, the last with those of end and with the hours since begin.
func checkPasswordRecords(t *testing.T, logs *logBuffer, begin time.Time, client, end map[string]any) {
	t.Helper()
	records, elapsed := logs.records(t), time.Since(begin)
	if len(records) != 3 {
		t.Fatalf("records = %v, want the start, the login and the end", records)
	}
	id, sha, duration := records[0]["session"], records[1]["host_key_sha256"], records[2]["duration"]
	if len(fmt.Sprint(id)) != 26 || !strings.HasPrefix(fmt.Sprint(sha), "SHA256:") {
		t.Errorf("session %v, host_key_sha256 %v, want 26 characters and a SHA256 fingerprint", id, sha)
	}
	if ns, ok := duration.(float64); !ok || ns <= float64(elapsed.Truncate(time.Hour)) || ns > float64(elapsed) {
		t.Errorf("duration = %v, want at most %d and more than its whole hours", duration, elapsed)
	}
	for i, want := range []map[string]any{
		{"level": "DEBUG", "msg": "session started"},
		{"level": "INFO", "msg": "session authenticated", "user": testUser, "method": "password",
			"host_key_type": "ssh-ed25519", "host_key_sha256": sha},
		{"level": "INFO", "msg": "session ended", "duration": duration},
	} {
		want["session"] = id
		maps.Copy(want, []map[string]any{client, client, end}[i])
		checkRecord(t, records[i], want)
	}
}

func TestRunPasswordSession(t *testing.T) {
	d := newDevice(t, echoUntilExit)
	target := d.listen(t)
	ctx, begin := newHeldContext(), time.Now()
	r := start(ctx, t, testConfig(), target)
	r.login(t, connectFrame(`,"password":"`+testPassword+`"`))
	if err := r.page.Write(t.Context(), websocket.MessageBinary, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	if typ, data := r.next(t); typ != websocket.MessageBinary || string(data) != "hello" {
		t.Fatalf("echo = %d %q, want hello", typ, data)
	}
	r.send(t, `{"type":"resize","cols":132,"rows":43}`)
	if got := <-d.resized; got != [2]uint32{132, 43} {
		t.Errorf("window-change = %v, want 132x43", got)
	}
	if err := r.page.Write(t.Context(), websocket.MessageBinary, []byte("exit\r")); err != nil {
		t.Fatal(err)
	}
	if exit := r.expect(t, "exit"); exit["status"] != float64(0) {
		t.Errorf("exit = %v, want status 0", exit)
	}
	if code := r.closed(t); code != websocket.StatusNormalClosure {
		t.Errorf("close code = %d, want 1000", code)
	}
	if held := ctx.held.Load(); held != 0 {
		t.Errorf("%d functions wait for the context after Run, want 0", held)
	}
	checkPasswordRecords(t, r.logs, begin, map[string]any{"client": testClient, "peer": testPeer, "target": target},
		map[string]any{"close_code": 1000.0, "exit_status": 0.0})
	checkNoSecret(t, r.logs, testPassword, "hello")
}

func TestRunPublicKey(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	sessions := map[any]bool{}
	for _, key := range []any{edKey, rsaKey} {
		keyring, blob := newAgent(t, key)
		d := newDevice(t, func(d *device, ch ssh.Channel) { d.exit(ch, 3) })
		d.config.PasswordCallback = nil
		d.config.PublicKeyCallback = func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(k.Marshal(), blob) {
				return &ssh.Permissions{}, nil
			}
			return nil, errRefusedByDevice
		}
		r := start(t.Context(), t, testConfig(), d.listen(t))
		r.loginWithKey(t, connectFrame(`,"key":"`+base64Std(blob)+`"`), keyring)
		if exit := r.expect(t, "exit"); exit["status"] != float64(3) {
			t.Errorf("exit = %v, want status 3", exit)
		}
		r.closed(t)
		authenticated := r.logs.record(t, "session authenticated")
		want := ssh.FingerprintSHA256(&agent.Key{Blob: blob})
		if authenticated["method"] != "publickey" || authenticated["key_sha256"] != want {
			t.Errorf("session authenticated = %v, want method publickey and key_sha256 %s", authenticated, want)
		}
		sessions[authenticated["session"]] = true
	}
	if len(sessions) != 2 {
		t.Errorf("identifiers of two sessions = %v, want two", sessions)
	}
}

// TestRunPublicKeyPadded logs in with an RSA key sent with a redundant zero byte before
// its modulus: the record holds the fingerprint of the key without that byte.
func TestRunPublicKeyPadded(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyring, blob := newAgent(t, key)
	var wire struct {
		Type string
		E, N []byte
	}
	if err := ssh.Unmarshal(blob, &wire); err != nil {
		t.Fatal(err)
	}
	wire.N = append([]byte{0}, wire.N...)
	d := newDevice(t, func(d *device, ch ssh.Channel) { d.exit(ch, 0) })
	d.config.PasswordCallback = nil
	d.config.PublicKeyCallback = func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
		return &ssh.Permissions{}, nil
	}
	r := start(t.Context(), t, testConfig(), d.listen(t))
	r.loginWithKey(t, connectFrame(`,"key":"`+base64Std(ssh.Marshal(wire))+`"`), keyring)
	r.closed(t)
	want := ssh.FingerprintSHA256(&agent.Key{Blob: blob})
	if got := r.logs.record(t, "session authenticated")["key_sha256"]; got != want {
		t.Errorf("key_sha256 = %v, want %s", got, want)
	}
}

// markKey keys the mark that a test puts in the context of a session.
type markKey struct{}

// marked returns ctx with the mark.
func marked(ctx context.Context) context.Context { return context.WithValue(ctx, markKey{}, true) }

// isMarked reports whether ctx holds the mark.
func isMarked(ctx context.Context) bool { return ctx.Value(markKey{}) != nil }

// gate is a handler that lets a record through by its context alone.
type gate struct {
	slog.Handler

	lets func(ctx context.Context) bool
}

// Enabled reports whether the gate lets a record of ctx through.
func (g gate) Enabled(ctx context.Context, _ slog.Level) bool { return g.lets(ctx) }

// gatedLogger returns a logger that writes to logs a record whose context lets takes.
func gatedLogger(logs *logBuffer, lets func(ctx context.Context) bool) *slog.Logger {
	return slog.New(gate{slog.NewJSONHandler(logs, nil), lets})
}

// TestSessionResizeFailed resizes a shell that ended, as it opens, since the page sent
// a size meanwhile, then for a resize of the page. Each failure is a record, written
// while the lock keeps the next size waiting, and ends nothing.
func TestSessionResizeFailed(t *testing.T) {
	ended := make(chan *device)
	s, release := forwardSession(t, func(d *device, ch ssh.Channel) {
		d.exit(ch, 0)
		discardInput(d, ch)
		ended <- d
	})
	defer release()
	ctx, logs, size := marked(t.Context()), &logBuffer{}, protocol.Size{Cols: 132, Rows: 43}
	s.id, s.connected, s.log = "session01", true, gatedLogger(logs, func(ctx context.Context) bool {
		free := s.mu.TryLock()
		if free {
			s.mu.Unlock()
		}
		return !free && isMarked(ctx)
	})
	d := <-ended
	d.held = "shell"
	go func() {
		<-d.asked
		s.mu.Lock()
		defer s.mu.Unlock()
		s.size = protocol.Size{Cols: 80, Rows: 24}
		d.answer()
		<-ended
	}()
	err := errors.Join(s.open(ctx),
		s.dispatch(ctx, websocket.MessageText, []byte(`{"type":"resize","cols":132,"rows":43}`)))
	records := logs.records(t)
	if err != nil || s.size != size || len(records) != 2 {
		t.Fatalf("error %v, size %v, records %v, want nil, %v and one for each resize", err, s.size, records, size)
	}
	for _, failed := range records {
		cause := fmt.Sprint(failed["error"])
		if !strings.Contains(cause, sshclient.ErrTargetLost.Error()) {
			t.Errorf("error = %q, want ErrTargetLost", cause)
		}
		checkRecord(t, failed, map[string]any{
			"level": "DEBUG", "msg": "resize failed", "session": "session01", "error": cause,
		})
	}
}

func TestRunKeyboardInteractive(t *testing.T) {
	d := newDevice(t, func(d *device, ch ssh.Channel) { d.exit(ch, 0) })
	d.config.PasswordCallback = nil
	d.config.KeyboardInteractiveCallback = func(_ ssh.ConnMetadata, c ssh.KeyboardInteractiveChallenge) (
		*ssh.Permissions, error,
	) {
		answers, err := c("Two-factor", "", []string{"Code: "}, []bool{true})
		if err != nil || !slices.Equal(answers, []string{"123456"}) {
			return nil, errRefusedByDevice
		}
		return &ssh.Permissions{}, nil
	}
	r := start(t.Context(), t, testConfig(), d.listen(t))
	r.send(t, connectFrame(""))
	r.send(t, `{"type":"resize","cols":100,"rows":30}`)
	r.expect(t, "challenge")
	r.send(t, `{"type":"answers","answers":["123456"]}`)
	r.expect(t, "ready")
	r.expect(t, "exit")
	if code := r.closed(t); code != websocket.StatusNormalClosure {
		t.Errorf("close code = %d, want 1000", code)
	}
	if got := r.logs.record(t, "session authenticated")["method"]; got != "keyboard-interactive" {
		t.Errorf("method = %v, want keyboard-interactive", got)
	}
	checkNoSecret(t, r.logs, "123456")
}

// answering returns what a page does that sends frame once the device's challenge came.
func answering(frame string) func(t *testing.T, r *run) {
	return func(t *testing.T, r *run) {
		t.Helper()
		r.send(t, connectFrame(""))
		r.expect(t, "challenge")
		r.send(t, frame)
	}
}

func TestRunViolations(t *testing.T) {
	cases := []struct {
		name  string
		play  func(t *testing.T, r *run)
		value string
	}{
		{"an invalid connect", func(t *testing.T, r *run) {
			t.Helper()
			r.send(t, connectFrame(`,"password":"`+strings.Repeat("secret01", 200)+`"`))
		}, "secret01"},
		{"two connects", func(t *testing.T, r *run) {
			t.Helper()
			r.send(t, connectFrame(""))
			r.send(t, connectFrame(""))
		}, ""},
		{"an answer too few", answering(`{"type":"answers","answers":["answer01"]}`), "answer01"},
		{"an answer too many", answering(`{"type":"answers","answers":["answer01","answer02",""]}`), "answer02"},
		{"invalid answers", answering(`{"type":"answers","answers":["answer01",1]}`), "answer01"},
		{"a signature while a challenge is pending", answering(`{"type":"signature","id":1,"signature":"AAAA"}`), ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := start(t.Context(), t, testConfig(), interactiveDevice(t).listen(t))
			c.play(t, r)
			if code := r.closed(t); code != websocket.StatusPolicyViolation {
				t.Errorf("close code = %d, want 1008", code)
			}
			if c.value != "" {
				checkNoSecret(t, r.logs, c.value)
			}
		})
	}
}

func TestRunSignatureOfAnotherID(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, blob := newAgent(t, key)
	d := newDevice(t, func(d *device, ch ssh.Channel) { d.exit(ch, 0) })
	d.config.PublicKeyCallback = func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
		return &ssh.Permissions{}, nil
	}
	target := d.listen(t)
	for _, reply := range []string{`{"type":"signature","id":2,"signature":"AAAA"}`, `{"type":"refusal","id":2}`} {
		r := start(t.Context(), t, testConfig(), target)
		r.send(t, connectFrame(`,"key":"`+base64Std(blob)+`"`))
		r.expect(t, "sign")
		r.send(t, reply)
		if code := r.closed(t); code != websocket.StatusPolicyViolation {
			t.Errorf("%s: close code = %d, want 1008", reply, code)
		}
	}
}

func TestRunRefusalMovesOn(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, blob := newAgent(t, key)
	d := newDevice(t, func(d *device, ch ssh.Channel) { d.exit(ch, 0) })
	d.config.PublicKeyCallback = func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
		return &ssh.Permissions{}, nil
	}
	r := start(t.Context(), t, testConfig(), d.listen(t))
	r.send(t, connectFrame(`,"password":"`+testPassword+`","key":"`+base64Std(blob)+`"`))
	r.expect(t, "sign")
	r.send(t, `{"type":"refusal","id":1}`)
	r.expect(t, "ready")
	r.expect(t, "exit")
	if got := r.logs.record(t, "session authenticated")["method"]; got != "password" {
		t.Errorf("method = %v, want password", got)
	}
}

// refusedAddress refuses every connection: port 1 is privileged, and no test binds it.
const refusedAddress = "127.0.0.1:1"

func TestRunFailures(t *testing.T) {
	refusing, keyless := newDevice(t, nil), newDevice(t, nil)
	refusing.config.PasswordCallback = func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
		return nil, errRefusedByDevice
	}
	keyless.config = &ssh.ServerConfig{}
	cases := []struct {
		name   string
		target string
		cause  error
		code   websocket.StatusCode
		level  string
		key    bool
	}{
		{"a refused password", refusing.listen(t), sshclient.ErrAuthFailed, 4002, "DEBUG", true},
		{"a closed port", refusedAddress, sshclient.ErrUnreachable, 4003, "WARN", false},
		{"a device without a host key", keyless.listen(t), sshclient.ErrHandshake, 4004, "WARN", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := start(t.Context(), t, testConfig(), c.target)
			r.send(t, connectFrame(`,"password":"`+testPassword+`"`))
			if code := r.refuseChallenges(t); code != c.code {
				t.Errorf("close code = %d, want %d", code, c.code)
			}
			failed := r.logs.record(t, "session failed")
			cause := fmt.Sprint(failed["error"])
			if !strings.Contains(cause, c.cause.Error()) {
				t.Errorf("error = %q, want %v", cause, c.cause)
			}
			want := map[string]any{
				"level": c.level, "msg": "session failed", "session": r.logs.record(t, "session started")["session"],
				"client": testClient, "peer": testPeer, "target": c.target, "close_code": float64(c.code),
				"error": cause,
			}
			if c.key {
				want["host_key_type"], want["host_key_sha256"] = "ssh-ed25519", failed["host_key_sha256"]
			}
			checkRecord(t, failed, want)
			checkNoSecret(t, r.logs, testPassword, testUser)
		})
	}
}

// TestRunStopped stops the server while a shell runs and the page reads nothing: the
// shell ends first, then the page reads the close with 1001.
func TestRunStopped(t *testing.T) {
	ended := make(chan struct{})
	d := newDevice(t, func(d *device, ch ssh.Channel) {
		discardInput(d, ch)
		close(ended)
	})
	ctx, cancel := context.WithCancel(t.Context())
	r := start(ctx, t, testConfig(), d.listen(t))
	r.login(t, connectFrame(`,"password":"`+testPassword+`"`))
	cancel()
	<-ended
	if code := r.closed(t); code != websocket.StatusGoingAway {
		t.Errorf("close code = %d, want 1001", code)
	}
}

func TestRunPasteAndOutputIntact(t *testing.T) {
	const size = 1 << 20
	input := bytes.Repeat([]byte("0123456789abcdef"), size/16)
	d := newDevice(t, func(d *device, ch ssh.Channel) {
		got := make([]byte, size)
		_, err := io.ReadFull(ch, got)
		d.note(err)
		_, err = ch.Write(got)
		d.note(err)
		d.exit(ch, 0)
	})
	r := start(t.Context(), t, testConfig(), d.listen(t))
	r.login(t, connectFrame(`,"password":"`+testPassword+`"`))
	var wg sync.WaitGroup
	wg.Go(func() {
		for chunk := range slices.Chunk(input, 8192) {
			if err := r.page.Write(t.Context(), websocket.MessageBinary, chunk); err != nil {
				t.Error(err)
				return
			}
		}
	})
	var received []byte
	for len(received) < size {
		typ, data := r.next(t)
		if typ == websocket.MessageBinary {
			received = append(received, data...)
		}
	}
	wg.Wait()
	if !bytes.Equal(received, input) {
		t.Error("the output differs from the input")
	}
	r.expect(t, "exit")
}

// TestRunNoConnect runs sessions whose page sends another frame before its connect, or
// none: 1008 at once, or at the handshake timeout.
func TestRunNoConnect(t *testing.T) {
	cases := []struct {
		name  string
		frame string
		typ   websocket.MessageType
		after time.Duration
	}{
		{"nothing", "", 0, 10 * time.Second},
		{"input", "ls\r", websocket.MessageBinary, 0},
		{"a resize", `{"type":"resize","cols":1,"rows":1}`, websocket.MessageText, 0},
		{"answers", `{"type":"answers","answers":[]}`, websocket.MessageText, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				begin := time.Now()
				r := start(t.Context(), t, testConfig(), "192.0.2.10:22")
				if c.frame != "" {
					if err := r.page.Write(t.Context(), c.typ, []byte(c.frame)); err != nil {
						t.Fatal(err)
					}
				}
				code, after := r.closed(t), time.Since(begin)
				if code != websocket.StatusPolicyViolation || after != c.after {
					t.Errorf("close code %d after %v, want 1008 after %v", code, after, c.after)
				}
			})
		})
	}
}

// TestSessionPingWithoutPong mutes the page 100 seconds in: the pings at 30, 60 and 90
// seconds get their pongs, and the page sees the close with 4009 at the pongTimeout of
// the next one, 210 seconds in.
func TestSessionPingWithoutPong(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := testConfig()
		cfg.WS.HandshakeTimeout = 5 * time.Minute
		begin := time.Now()
		muted := &mutedConn{}
		r := startWith(t.Context(), t, cfg, "192.0.2.10:22", func(conn net.Conn) net.Conn {
			muted.Conn = conn
			return muted
		})
		time.AfterFunc(100*time.Second, func() { muted.muted.Store(true) })
		_, _, err := r.page.Read(t.Context())
		code, after := websocket.CloseStatus(err), time.Since(begin)
		if code != closeStatus(protocol.ClosePageSilent) || after != 210*time.Second {
			t.Errorf("close code %d after %v, want 4009 after 210s", code, after)
		}
		<-r.done
		failed := r.logs.record(t, "session failed")
		if failed["close_code"] != float64(4009) || failed["level"] != "DEBUG" {
			t.Errorf("session failed = %v, want close_code 4009 at DEBUG", failed)
		}
	})
}

// TestSessionPingSkippedWhileBlocked blocks the forwarder for 10 minutes, in which no
// ping goes out, then frees it: the next ping, which the page never reads, ends the
// session.
func TestSessionPingSkippedWhileBlocked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		bridge, page := wsPair(t.Context(), t, plain)
		s, sctx, release := newSession(t.Context(), bridge, testConfig(), "192.0.2.10:22", testClient, "",
			discardLogger())
		s.blocked.Store(true)
		done := make(chan struct{})
		go func() {
			defer close(done)
			s.ping(sctx)
		}()
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		if context.Cause(sctx) != nil {
			t.Errorf("the session ended: %v", context.Cause(sctx))
		}
		s.blocked.Store(false)
		time.Sleep(pingInterval + pongTimeout)
		synctest.Wait()
		if got := context.Cause(sctx); !errors.Is(got, errPageSilent) {
			t.Errorf("end = %v, want errPageSilent", got)
		}
		release()
		<-done
		if err := errors.Join(page.CloseNow(), bridge.CloseNow()); err != nil {
			t.Log(err)
		}
	})
}

func TestCloseCode(t *testing.T) {
	cases := []struct {
		err  error
		want protocol.CloseCode
	}{
		{exitError{}, protocol.CloseNormal},
		{errStopped, protocol.CloseGoingAway},
		{errViolation, protocol.CloseViolation},
		{protocol.ErrInvalidMessage, protocol.CloseViolation},
		{sshclient.ErrInvalidKey, protocol.CloseViolation},
		{sshclient.ErrAuthFailed, protocol.CloseAuthFailed},
		{sshclient.ErrUnreachable, protocol.CloseUnreachable},
		{sshclient.ErrHandshake, protocol.CloseHandshakeFailed},
		{sshclient.ErrLoginTimeout, protocol.CloseLoginTimeout},
		{sshclient.ErrShellRefused, protocol.CloseShellRefused},
		{errPageSilent, protocol.ClosePageSilent},
		{sshclient.ErrTargetLost, protocol.CloseTargetLost},
		{errPageGone, closeAbnormal},
		{fmt.Errorf("dial: %w", errors.Join(errPageGone, sshclient.ErrUnreachable)), closeAbnormal},
		{errors.Join(errPageGone, fmt.Errorf("read: %w", websocket.ErrMessageTooBig)), closeTooBig},
	}
	for _, c := range cases {
		if got := closeCode(c.err); got != c.want {
			t.Errorf("closeCode(%v) = %d, want %d", c.err, got, c.want)
		}
	}
}

// TestSessionServeTargetLost loses the connection to the device of a page without a
// proxy: the session, an hour old, keeps the size of its connect alone and closes with
// 4010 and no exit, and its records name no peer.
func TestSessionServeTargetLost(t *testing.T) {
	target := newDevice(t, echoUntilExit).listen(t)
	bridge, page := wsPair(t.Context(), t, plain)
	ctx, begin := marked(t.Context()), time.Now().Add(-time.Hour)
	r := &run{page: page, logs: &logBuffer{}, done: make(chan struct{})}
	s, sctx, release := newSession(ctx, bridge, testConfig(), target, testClient, "", gatedLogger(r.logs, isMarked))
	defer release()
	s.start = begin
	var wg sync.WaitGroup
	wg.Go(func() { s.read(sctx) })
	go func() {
		defer close(r.done)
		if err := s.serve(sctx, &wg); err != nil {
			t.Errorf("serve: %v", err)
		}
		if !reflect.DeepEqual(s.connect, protocol.Connect{}) || s.size != (protocol.Size{Cols: 80, Rows: 24}) {
			t.Errorf("the session holds the connect %v and the size %v, want none and 80x24", s.connect, s.size)
		}
		if err := s.client.Close(); err != nil {
			t.Error(err)
		}
		<-sctx.Done()
		s.finish(ctx, context.Cause(sctx), &wg)
	}()
	r.login(t, connectFrame(`,"password":"`+testPassword+`"`))
	if _, exit, code := r.pageEnd(t); exit != nil || code != closeStatus(protocol.CloseTargetLost) {
		t.Errorf("exit %v, close code %d, want none and 4010", exit, code)
	}
	checkPasswordRecords(t, r.logs, begin, map[string]any{"client": testClient, "target": target},
		map[string]any{"close_code": 4010.0})
}

func TestExitErrorError(t *testing.T) {
	if got, want := (exitError{}).Error(), "session: shell exited"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
}

// TestRunShellRefused logs in to devices that refuse the PTY or the shell: the session
// writes the record of the login and closes with 4006.
func TestRunShellRefused(t *testing.T) {
	for _, refused := range []string{"pty-req", "shell"} {
		d := newDevice(t, func(d *device, ch ssh.Channel) { d.exit(ch, 0) })
		d.refuse = refused
		r := start(t.Context(), t, testConfig(), d.listen(t))
		r.send(t, connectFrame(`,"password":"`+testPassword+`"`))
		if code := r.closed(t); code != closeStatus(protocol.CloseShellRefused) {
			t.Errorf("%s refused: close code = %d, want 4006", refused, code)
		}
		if got := r.logs.record(t, "session authenticated")["user"]; got != testUser {
			t.Errorf("%s refused: user = %v, want %s", refused, got, testUser)
		}
	}
}

// TestRunOpeningTimesOut logs in to a device that never answers the PTY request: the
// login's deadline ends the opening of the shell with 4005.
func TestRunOpeningTimesOut(t *testing.T) {
	d := newDevice(t, func(d *device, ch ssh.Channel) { d.exit(ch, 0) })
	d.held = "pty-req"
	cfg := testConfig()
	cfg.SSH.LoginTimeout = time.Second
	r := start(t.Context(), t, cfg, d.listen(t))
	r.send(t, connectFrame(`,"password":"`+testPassword+`"`))
	if code := r.closed(t); code != closeStatus(protocol.CloseLoginTimeout) {
		t.Errorf("close code = %d, want 4005", code)
	}
	if ended := r.logs.record(t, "session ended"); ended["close_code"] != float64(protocol.CloseLoginTimeout) {
		t.Errorf("session ended = %v, want close_code 4005", ended)
	}
}

// TestRunOpeningEnds ends a session while the device keeps the PTY request unanswered:
// Run returns at once, closed as the end says.
func TestRunOpeningEnds(t *testing.T) {
	cases := []struct {
		name string
		end  func(r *run, stop context.CancelFunc) error
		code protocol.CloseCode
	}{
		{"the page leaves", func(r *run, _ context.CancelFunc) error { return r.page.CloseNow() }, closeAbnormal},
		{"the server stops", func(_ *run, stop context.CancelFunc) error {
			stop()
			return nil
		}, protocol.CloseGoingAway},
		{"the page types", func(r *run, _ context.CancelFunc) error {
			return r.page.Write(t.Context(), websocket.MessageBinary, []byte("ls\r"))
		}, protocol.CloseViolation},
		{"the page refuses what no one asks", func(r *run, _ context.CancelFunc) error {
			return r.page.Write(t.Context(), websocket.MessageText, []byte(`{"type":"refusal","id":1}`))
		}, protocol.CloseViolation},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := newDevice(t, func(d *device, ch ssh.Channel) { d.exit(ch, 0) })
			d.held = "pty-req"
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			r := start(ctx, t, testConfig(), d.listen(t))
			r.send(t, connectFrame(`,"password":"`+testPassword+`"`))
			drain(r.page)
			<-d.asked
			if err := c.end(r, stop); err != nil {
				t.Fatal(err)
			}
			select {
			case <-r.done:
			case <-time.After(5 * time.Second):
				t.Fatal("Run did not return within 5s of the end")
			}
			if ended := r.logs.record(t, "session ended"); ended["close_code"] != float64(c.code) {
				t.Errorf("session ended = %v, want close_code %d", ended, c.code)
			}
		})
	}
}

// TestSessionOpenAppliesTheSizeSentMeanwhile sends a resize while the device keeps the
// PTY request unanswered: the shell gets that size once it opened.
func TestSessionOpenAppliesTheSizeSentMeanwhile(t *testing.T) {
	d := newDevice(t, echoUntilExit)
	d.held = "pty-req"
	r := start(t.Context(), t, testConfig(), d.listen(t))
	r.send(t, connectFrame(`,"password":"`+testPassword+`"`))
	<-d.asked
	drain(r.page)
	r.send(t, `{"type":"resize","cols":132,"rows":43}`)
	if err := r.page.Ping(t.Context()); err != nil {
		t.Fatal(err)
	}
	d.answer()
	if got := <-d.resized; got != [2]uint32{132, 43} {
		t.Errorf("window-change = %v, want 132x43", got)
	}
}

// pageEnd reads the page's frames until the WebSocket closes and returns the terminal
// bytes, the exit message, nil when none came, and the close code.
func (r *run) pageEnd(t *testing.T) (shown []byte, exit map[string]any, code websocket.StatusCode) {
	t.Helper()
	for {
		typ, data, err := r.page.Read(t.Context())
		if err != nil {
			<-r.done
			return shown, exit, websocket.CloseStatus(err)
		}
		if typ == websocket.MessageBinary {
			shown = append(shown, data...)
			continue
		}
		if bytes.HasPrefix(data, []byte(`{"type":"exit"`)) {
			exit = map[string]any{"frame": string(data)}
		}
	}
}

// TestRunExitWithoutStatus ends shells that send no exit status once the user typed:
// the device closing the shell or not, then closing or resetting the connection, ends
// with exit without status and 1000.
func TestRunExitWithoutStatus(t *testing.T) {
	cases := []struct {
		name string
		end  func(d *device, ch ssh.Channel)
	}{
		{"the shell closed, then the connection", func(d *device, ch ssh.Channel) {
			d.note(ch.Close())
			d.cut()
		}},
		{"the shell closed, then the connection reset", func(d *device, ch ssh.Channel) {
			d.note(ch.Close())
			d.reset()
		}},
		{"the connection closed", func(d *device, _ ssh.Channel) { d.cut() }},
		{"the connection reset", func(d *device, _ ssh.Channel) { d.reset() }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := newDevice(t, func(d *device, ch ssh.Channel) {
				_, err := ch.Read(make([]byte, 1))
				d.note(err)
				_, err = ch.Write([]byte("bye\r\n"))
				d.note(err)
				c.end(d, ch)
			})
			r := start(t.Context(), t, testConfig(), d.listen(t))
			r.login(t, connectFrame(`,"password":"`+testPassword+`"`))
			if err := r.page.Write(t.Context(), websocket.MessageBinary, []byte("exit\r")); err != nil {
				t.Fatal(err)
			}
			shown, exit, code := r.pageEnd(t)
			if string(shown) != "bye\r\n" || exit["frame"] != `{"type":"exit"}` ||
				code != websocket.StatusNormalClosure {
				t.Errorf("terminal bytes %q, exit %v, close code %d, want bye, an exit without status and 1000",
					shown, exit, code)
			}
			ended := r.logs.record(t, "session ended")
			if ended["close_code"] != float64(1000) || ended["exit_status"] != nil {
				t.Errorf("session ended = %v, want close_code 1000 and no exit_status", ended)
			}
		})
	}
}

// TestRunInputAfterExit sends more input than the device's 2 MiB window while the shell
// exits 0, its output unread, so a write meets the closed channel: the page gets the
// output, the exit status and 1000.
func TestRunInputAfterExit(t *testing.T) {
	d := newDevice(t, func(d *device, ch ssh.Channel) {
		_, err := ch.Read(make([]byte, 1))
		d.note(err)
		_, err = ch.Write([]byte("bye\r\n"))
		d.note(err)
		d.exit(ch, 0)
	})
	r := start(t.Context(), t, testConfig(), d.listen(t))
	r.login(t, connectFrame(`,"password":"`+testPassword+`"`))
	input := make([]byte, protocol.MaxMessageBytes)
	for range 2<<20/protocol.MaxMessageBytes + 1 {
		if err := r.page.Write(t.Context(), websocket.MessageBinary, input); err != nil {
			t.Fatal(err)
		}
	}
	shown, exit, code := r.pageEnd(t)
	if string(shown) != "bye\r\n" || exit["frame"] != `{"type":"exit","status":0}` ||
		code != websocket.StatusNormalClosure {
		t.Errorf("terminal bytes %q, exit %v, close code %d, want bye, status 0 and 1000", shown, exit, code)
	}
	ended := r.logs.record(t, "session ended")
	if ended["close_code"] != float64(1000) || ended["exit_status"] != float64(0) {
		t.Errorf("session ended = %v, want close_code 1000 and exit_status 0", ended)
	}
}

// typeThrough reads the page's frames until the WebSocket closes, writing a key before
// each read and two once the exit came, each write waiting for the bridge to read it,
// and returns the terminal bytes, the exit message and the close code.
func (r *run) typeThrough(t *testing.T) (shown, exit []byte, code websocket.StatusCode) {
	t.Helper()
	keys := 1
	for {
		for range keys {
			if err := r.page.Write(t.Context(), websocket.MessageBinary, []byte("x")); err != nil {
				t.Fatalf("page write: %v", err)
			}
		}
		typ, data, err := r.page.Read(t.Context())
		if err != nil {
			<-r.done
			return shown, exit, websocket.CloseStatus(err)
		}
		if typ == websocket.MessageBinary {
			shown = append(shown, data...)
			continue
		}
		exit, keys = data, 2
	}
}

// TestRunInputThroughTheClose types into a shell that prints 1 MiB and exits 0, the
// page reading on only once the bridge read its keys, so input left unread holds the
// page: it gets every output byte, the exit status and 1000.
func TestRunInputThroughTheClose(t *testing.T) {
	printed := bytes.Repeat([]byte("0123456789abcdef"), 1<<20/16)
	d := newDevice(t, func(d *device, ch ssh.Channel) {
		_, err := ch.Read(make([]byte, 1))
		d.note(err)
		_, err = ch.Write(printed)
		d.note(err)
		d.exit(ch, 0)
	})
	r := start(t.Context(), t, testConfig(), d.listen(t))
	r.login(t, connectFrame(`,"password":"`+testPassword+`"`))
	shown, exit, code := r.typeThrough(t)
	if !bytes.Equal(shown, printed) || string(exit) != `{"type":"exit","status":0}` ||
		code != websocket.StatusNormalClosure {
		t.Errorf("terminal bytes %d of %d, exit %q, close code %d, want all, status 0 and 1000",
			len(shown), len(printed), exit, code)
	}
	ended := r.logs.record(t, "session ended")
	if ended["close_code"] != float64(1000) || ended["exit_status"] != float64(0) {
		t.Errorf("session ended = %v, want close_code 1000 and exit_status 0", ended)
	}
}

// TestSessionFinishSilentPage ends a session while a ping waits for the page to read,
// which answers nothing: the page reads the exit at once, the close with 1000 after 90
// seconds, and finish waits for the reader, which outlives the close by a second.
func TestSessionFinishSilentPage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		muted := &mutedConn{}
		bridge, page := wsPair(t.Context(), t, func(conn net.Conn) net.Conn {
			muted.Conn = conn
			return muted
		})
		muted.muted.Store(true)
		s, sctx, release := newSession(t.Context(), bridge, testConfig(), "192.0.2.10:22", testClient, "",
			discardLogger())
		defer release()
		var wg sync.WaitGroup
		wg.Go(func() {
			s.read(sctx)
			time.Sleep(time.Second)
		})
		wg.Go(func() { s.ping(sctx) })
		time.Sleep(pingInterval)
		synctest.Wait()
		s.cancel(exitError{exit: protocol.Exit{HasStatus: true}})
		synctest.Wait()
		ctx, begin := t.Context(), time.Now()
		r := &run{page: page, done: make(chan struct{})}
		go func() {
			defer close(r.done)
			s.finish(ctx, context.Cause(sctx), &wg)
		}()
		exit, read := r.expect(t, "exit"), time.Since(begin)
		code, finished := r.closed(t), time.Since(begin)
		if exit["status"] != 0.0 || read != 0 || code != websocket.StatusNormalClosure || finished != 91*time.Second {
			t.Errorf("exit %v after %v, close code %d, finished after %v, want status 0 at once, 1000 and 91s", exit,
				read, code, finished)
		}
	})
}

// TestRunSettleEnds ends the wait for the pong behind the exit, the page muted once it
// read the exit: Run returns at once, and the session ends with 1000.
func TestRunSettleEnds(t *testing.T) {
	cases := []struct {
		name string
		end  func(r *run, stop context.CancelFunc) error
		code websocket.StatusCode
	}{
		{"the page leaves", func(r *run, _ context.CancelFunc) error { return r.page.CloseNow() }, -1},
		{"the server stops", func(_ *run, stop context.CancelFunc) error {
			stop()
			return nil
		}, websocket.StatusNormalClosure},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := newDevice(t, func(d *device, ch ssh.Channel) { d.exit(ch, 0) })
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			muted := &mutedConn{}
			r := startWith(ctx, t, testConfig(), d.listen(t), func(conn net.Conn) net.Conn {
				muted.Conn = conn
				return muted
			})
			r.login(t, connectFrame(`,"password":"`+testPassword+`"`))
			r.expect(t, "exit")
			muted.muted.Store(true)
			codes := make(chan websocket.StatusCode, 1)
			go func() { codes <- r.closed(t) }()
			waitSelect("websocket.(*Conn).ping(")
			if err := c.end(r, stop); err != nil {
				t.Fatal(err)
			}
			select {
			case <-r.done:
			case <-time.After(5 * time.Second):
				t.Fatal("Run did not return within 5s of the end")
			}
			code, ended := <-codes, r.logs.record(t, "session ended")
			if code != c.code || ended["close_code"] != float64(1000) || ended["exit_status"] != float64(0) {
				t.Errorf("close code %d, session ended = %v, want %d, close_code 1000 and exit_status 0", code,
					ended, c.code)
			}
		})
	}
}

// TestSessionWriteLeavesNoTimer writes 1000 frames and 1000 pings that the page takes
// at once: a timer left behind would start a goroutine when its 90 seconds are over.
func TestSessionWriteLeavesNoTimer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, release := outputSession(t)
		defer release()
		go s.read(t.Context())
		for range 1000 {
			err := errors.Join(s.pong(t.Context()), s.write(t.Context(), websocket.MessageBinary, []byte("o")))
			if err != nil {
				t.Fatal(err)
			}
		}
		created := []metrics.Sample{{Name: "/sched/goroutines-created:goroutines"}}
		metrics.Read(created)
		before := created[0].Value.Uint64()
		time.Sleep(2 * time.Minute)
		metrics.Read(created)
		if n := created[0].Value.Uint64() - before; n >= 1000 {
			t.Errorf("%d goroutines started in the 2 minutes after 1000 frames and pings, want none", n)
		}
	})
}

// TestRunMessageBounds sends an empty binary message, one of 65536 bytes and one of
// 65537 before the connect: the page and the record read 1008, and 1009 for the last.
func TestRunMessageBounds(t *testing.T) {
	cases := []struct {
		size int
		want protocol.CloseCode
	}{
		{0, protocol.CloseViolation},
		{protocol.MaxMessageBytes, protocol.CloseViolation},
		{protocol.MaxMessageBytes + 1, closeTooBig},
	}
	for _, c := range cases {
		r := start(t.Context(), t, testConfig(), "192.0.2.10:22")
		if err := r.page.Write(t.Context(), websocket.MessageBinary, make([]byte, c.size)); err != nil {
			t.Fatal(err)
		}
		if code := r.closed(t); code != closeStatus(c.want) {
			t.Errorf("a message of %d bytes: close code = %d, want %d", c.size, code, c.want)
		}
		if failed := r.logs.record(t, "session failed"); failed["close_code"] != float64(c.want) {
			t.Errorf("a message of %d bytes: session failed = %v, want close_code %d", c.size, failed, c.want)
		}
	}
}

// TestRunPageGone breaks the WebSocket with a frame without the mask of a page: the
// bridge closes the connection without a close frame, and the record reads 1006.
func TestRunPageGone(t *testing.T) {
	d := newDevice(t, echoUntilExit)
	var end net.Conn
	r := startWith(t.Context(), t, testConfig(), d.listen(t), func(conn net.Conn) net.Conn {
		end = conn
		return conn
	})
	r.login(t, connectFrame(`,"password":"`+testPassword+`"`))
	if _, err := end.Write([]byte{0x82, 1, 'x'}); err != nil {
		t.Fatal(err)
	}
	if code := r.closed(t); code != -1 {
		t.Errorf("close code = %d, want no close frame", code)
	}
	if ended := r.logs.record(t, "session ended"); ended["close_code"] != float64(closeAbnormal) {
		t.Errorf("session ended = %v, want close_code 1006", ended)
	}
}

// TestSessionReadEnded reads answers the page was not asked for once the session's
// context ended: nothing is dialed, no ping goes out, the reader drops the answers,
// cleared from its one buffer of 65538 bytes, and ends when the page goes, as settle.
func TestSessionReadEnded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const frame = `{"type":"answers","answers":["answer01"]}`
		bridge, page := wsPair(t.Context(), t, plain)
		ctx, logs := marked(t.Context()), &logBuffer{}
		s, sctx, release := newSession(ctx, bridge, testConfig(), "192.0.2.10:22", testClient, "",
			gatedLogger(logs, isMarked))
		ends := make(chan error, 1)
		s.cancel = func(err error) { ends <- err }
		release()
		s.ping(sctx)
		if err := s.serve(sctx, nil); err != nil {
			t.Errorf("serve = %v, want nil", err)
		}
		want := bytes.Repeat([]byte("x"), 65538)
		copy(s.buf, want)
		go s.read(sctx)
		(&run{page: page}).send(t, frame)
		clear(want[:len(frame)])
		if err := page.CloseNow(); err != nil {
			t.Fatal(err)
		}
		end := <-ends
		if !errors.Is(end, errPageGone) {
			t.Errorf("end = %v, want errPageGone", end)
		}
		if !bytes.Equal(s.buf, want) {
			t.Errorf("the read buffer of %d bytes starts with %q, want 65538 and the frame cleared", len(s.buf),
				s.buf[:50])
		}
		var wg sync.WaitGroup
		if err := s.settle(ctx, &wg); !errors.Is(err, errPageSilent) {
			t.Errorf("settle = %v, want errPageSilent", err)
		}
		s.finish(ctx, end, &wg)
		checkRecord(t, logs.record(t, "session failed"), map[string]any{
			"level": "DEBUG", "msg": "session failed", "session": s.id, "client": testClient, "target": "192.0.2.10:22",
			"close_code": 1006.0, "error": end.Error(),
		})
	})
}

// stallConn is the page's end of a pipe whose next read, once stalled, takes one byte
// and holds until the close: a page that stops reading inside a frame.
type stallConn struct {
	net.Conn

	stalled chan struct{}
	closed  chan struct{}
	once    sync.Once
	stall   atomic.Bool
}

// Read reads into p, or one byte held until the close once stalled.
func (c *stallConn) Read(p []byte) (int, error) {
	if !c.stall.CompareAndSwap(true, false) {
		n, err := c.Conn.Read(p)
		if err != nil {
			return n, fmt.Errorf("page: %w", err)
		}
		return n, nil
	}
	n, err := c.Conn.Read(p[:1])
	close(c.stalled)
	<-c.closed
	if err != nil {
		return n, fmt.Errorf("page: %w", err)
	}
	return n, nil
}

// Close frees a held read and closes the connection.
func (c *stallConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	if err := c.Conn.Close(); err != nil {
		return fmt.Errorf("page: %w", err)
	}
	return nil
}

// waitSelect waits until a goroutine waits in a select of fn, its innermost frame.
func waitSelect(fn string) {
	buf := make([]byte, 1<<20)
	for {
		stacks := string(buf[:runtime.Stack(buf, true)])
		for g := range strings.SplitSeq(stacks, "\n\n") {
			header, frames, _ := strings.Cut(g, "\n")
			innermost, _, _ := strings.Cut(frames, "\n")
			if strings.Contains(header, " [select") && strings.Contains(innermost, fn) {
				return
			}
		}
		runtime.Gosched()
	}
}

// TestRunPageGoneWhileAsked leaves while the page owes a challenge's answers: the page
// stops reading inside the challenge, sends answers that wait for the login, and goes;
// Run returns at once, with 1006.
func TestRunPageGoneWhileAsked(t *testing.T) {
	stalled := &stallConn{stalled: make(chan struct{}), closed: make(chan struct{})}
	r := startWith(t.Context(), t, testConfig(), interactiveDevice(t).listen(t), func(conn net.Conn) net.Conn {
		stalled.Conn = conn
		return stalled
	})
	stalled.stall.Store(true)
	read := make(chan struct{})
	go func() {
		defer close(read)
		if _, _, err := r.page.Read(t.Context()); err == nil {
			t.Error("the page read the challenge")
		}
	}()
	r.send(t, connectFrame(""))
	<-stalled.stalled
	r.send(t, `{"type":"answers","answers":["answer01","answer02"]}`)
	waitSelect("session.(*session).dispatch(")
	if err := r.page.CloseNow(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-r.done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return within 5s of the page's end")
	}
	<-read
	if failed := r.logs.record(t, "session failed"); failed["close_code"] != float64(closeAbnormal) {
		t.Errorf("session failed = %v, want close_code 1006", failed)
	}
}

// TestSessionDispatchAfterTheEnd dispatches frames once the session ended: a connect
// and answers no one waits for do not block, answers the page does not owe are refused,
// each text frame is cleared, and input ends the SSH connection with ErrTargetLost.
func TestSessionDispatchAfterTheEnd(t *testing.T) {
	shell, stop := forwardSession(t, discardInput)
	defer stop()
	bridge, page := wsPair(t.Context(), t, plain)
	s, sctx, release := newSession(t.Context(), bridge, testConfig(), "192.0.2.10:22", testClient, "",
		discardLogger())
	s.client, s.shell = shell.client, shell.shell
	s.active.Store(true)
	s.cancel(errStopped)
	for _, c := range []struct {
		frame string
		owed  protocol.Kind
		want  error
	}{
		{connectFrame(""), 0, nil},
		{`{"type":"answers","answers":[]}`, protocol.KindAnswers, nil},
		{`{"type":"answers","answers":["answer01"]}`, protocol.KindSignature, errViolation},
		{`{"type":"answers","answers":["answer01",1]}`, protocol.KindAnswers, protocol.ErrInvalidMessage},
	} {
		s.pending.Store(uint32(c.owed))
		data := []byte(c.frame)
		err := s.dispatch(sctx, websocket.MessageText, data)
		if !errors.Is(err, c.want) || !bytes.Equal(data, make([]byte, len(data))) {
			t.Errorf("dispatch %s = %v, leaving %q, want %v and the frame cleared", c.frame, err, data, c.want)
		}
	}
	err := s.dispatch(sctx, websocket.MessageBinary, []byte("ls\r"))
	if !errors.Is(err, sshclient.ErrTargetLost) || !errors.Is(err, errStopped) {
		t.Errorf("dispatch input = %v, want ErrTargetLost by errStopped", err)
	}
	release()
	if err := errors.Join(page.CloseNow(), bridge.CloseNow()); err != nil {
		t.Log(err)
	}
}

// base64Std returns the standard base64 of b.
func base64Std(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

// newAgent returns a keyring holding key and the SSH blob of its public key.
func newAgent(t *testing.T, key any) (keyring agent.ExtendedAgent, blob []byte) {
	t.Helper()
	keyring, ok := agent.NewKeyring().(agent.ExtendedAgent)
	if !ok {
		t.Fatal("the keyring is no ExtendedAgent")
	}
	if err := keyring.Add(agent.AddedKey{PrivateKey: key}); err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	blob = signer.PublicKey().Marshal()
	return keyring, blob
}
