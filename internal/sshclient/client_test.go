package sshclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/ubyte-source/go-authware/v2/secret"

	"github.com/ubyte-source/ubyte-webssh-bridge/internal/protocol"
)

// rsaBlob returns the SSH wire blob of an RSA public key whose modulus has bits bits;
// the modulus need not be a product of primes for the blob to parse.
func rsaBlob(bits int) []byte {
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	n.Or(n, big.NewInt(1))
	return ssh.Marshal(struct {
		Type string
		E, N *big.Int
	}{ssh.KeyAlgoRSA, big.NewInt(65537), n})
}

// acceptKey makes d accept testUser with the key of blob.
func (d *device) acceptKey(blob []byte) {
	d.config.PublicKeyCallback = func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if meta.User() == testUser && slices.Equal(key.Marshal(), blob) {
			return &ssh.Permissions{}, nil
		}
		return nil, errRefusedByDevice
	}
}

func TestParseKeyAccepts(t *testing.T) {
	for _, kind := range []string{"ed25519", "p256", "p384", "p521", "rsa"} {
		if _, err := parseKey(publicBlob(t, newKey(t, kind))); err != nil {
			t.Errorf("parseKey(%s): %v", kind, err)
		}
	}
	for _, bits := range []int{1024, 16384} {
		if _, err := parseKey(rsaBlob(bits)); err != nil {
			t.Errorf("parseKey(RSA %d): %v", bits, err)
		}
	}
}

// TestParseKeyRefuses refuses what is no key of the page: the error gives x/crypto's
// reason or the type of the key, and no byte of the blob.
func TestParseKeyRefuses(t *testing.T) {
	dsa := ssh.Marshal(struct {
		Type       string
		P, Q, G, Y *big.Int
	}{"ssh-dss", big.NewInt(23), big.NewInt(11), big.NewInt(2), big.NewInt(4)})
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	security := ssh.Marshal(struct {
		Type        string
		Key         []byte
		Application string
	}{"sk-ssh-ed25519@openssh.com", edKey[ed25519.SeedSize:], "ssh:"})
	authority := newHostKey(t)
	cert := &ssh.Certificate{Key: authority.PublicKey(), CertType: ssh.UserCert, ValidPrincipals: []string{testUser}}
	if err = cert.SignCert(rand.Reader, authority); err != nil {
		t.Fatal(err)
	}
	_, short := ssh.ParsePublicKey(nil)
	cases := []struct {
		name  string
		blob  []byte
		wraps error
	}{
		{"a DSA blob", dsa, ErrInvalidKey},
		{"an RSA 768 key", rsaBlob(768), ErrInvalidKey},
		{"an RSA 1023 key", rsaBlob(1023), ErrInvalidKey},
		{"an RSA 16385 key", rsaBlob(16385), ErrInvalidKey},
		{"a security key", security, ErrInvalidKey},
		{"a certificate", cert.Marshal(), ErrInvalidKey},
		{"garbage", []byte("user01"), short},
		{"an empty blob", []byte{}, short},
	}
	for _, c := range cases {
		key, parseErr := ssh.ParsePublicKey(c.blob)
		want := fmt.Sprintf("sshclient: invalid public key: %v", parseErr)
		if parseErr == nil {
			want = "sshclient: invalid public key: a " + key.Type() + " key"
		}
		_, err := parseKey(c.blob)
		if !errors.Is(err, ErrInvalidKey) || !errors.Is(err, c.wraps) || err.Error() != want {
			t.Errorf("parseKey(%s) error = %v, want %s wrapping %v", c.name, err, want, c.wraps)
		}
	}
}

func TestDialInvalidKeyBeforeDial(t *testing.T) {
	login := protocol.Login{User: testUser, Key: []byte("user01")}
	_, err := Dial(t.Context(), sshConfig(), refusedAddress, login, newTestPage(t, nil))
	if !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("Dial error = %v, want ErrInvalidKey", err)
	}
}

// waitedContext is a context without an end: waits counts what still waits for one.
type waitedContext struct {
	done  chan struct{}
	waits atomic.Int32
}

func (*waitedContext) Deadline() (deadline time.Time, ok bool) { return time.Time{}, false }

func (w *waitedContext) Done() <-chan struct{} { return w.done }

func (*waitedContext) Err() error { return nil }

func (*waitedContext) Value(any) any { return nil }

// AfterFunc counts a function package context runs at the end, until it is stopped.
func (w *waitedContext) AfterFunc(func()) func() bool {
	w.waits.Add(1)
	return func() bool {
		w.waits.Add(-1)
		return true
	}
}

// keepAlive returns the TCP keep-alive option of the connection of c.
func keepAlive(t *testing.T, c *Client) int {
	t.Helper()
	conn, ok := c.conn.Conn.(*net.TCPConn)
	if !ok {
		t.Fatal("the connection is no TCPConn")
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var value int
	var getErr error
	read := func(fd uintptr) {
		value, getErr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_KEEPALIVE)
	}
	if err := errors.Join(raw.Control(read), getErr); err != nil {
		t.Fatal(err)
	}
	return value
}

// TestDialPassword logs in to a device by its name, with the password the page answers
// and with the typed one: the prompt gives that name, the connection keeps TCP alive,
// the login has its own timeout, and nothing is left waiting for the end of ctx.
func TestDialPassword(t *testing.T) {
	d := newDevice(t)
	d.run = func(ssh.Channel) {}
	target := strings.Replace(d.listen(t), "127.0.0.1", "localhost", 1)
	page := newTestPage(t, nil, []string{testPassword})
	for _, login := range []protocol.Login{{User: testUser}, *passwordLogin()} {
		ctx := &waitedContext{done: make(chan struct{})}
		c, err := Dial(ctx, sshConfig(), target, login, page)
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		t.Cleanup(func() { d.note(c.Close()) })
		if got := c.Method(); got != methodPassword {
			t.Errorf("Method() = %q, want %q", got, methodPassword)
		}
		if keepAlive(t, c) == 0 {
			t.Error("TCP keep-alive is off, want it on")
		}
		if left := time.Until(c.deadline); left <= sshConfig().ConnectTimeout {
			t.Errorf("the login ends in %v, want %v from the connection", left, sshConfig().LoginTimeout)
		}
		shell, err := c.Open(ctx, protocol.Size{Cols: 80, Rows: 24}, io.Discard)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if err := shell.Write(ctx, []byte("ls\r")); err != nil || ctx.waits.Load() != 0 {
			t.Errorf("Write = %v, %d left waiting for the end of ctx, want nil and none", err, ctx.waits.Load())
		}
		if err := errors.Join(c.Close(), c.Close()); err != nil {
			t.Errorf("Close twice: %v", err)
		}
	}
	checkChallenges(t, page, prompt(testUser+"@localhost's password: ", false, testPassword))
}

// refusedAddress refuses every connection: port 1 is privileged, and no test binds it.
const refusedAddress = "127.0.0.1:1"

// TestDialUnreachable dials an address of each IP version that refuses, then one past
// the connect timeout.
func TestDialUnreachable(t *testing.T) {
	for _, target := range []string{refusedAddress, "[::1]:1"} {
		_, err := Dial(t.Context(), sshConfig(), target, *passwordLogin(), newTestPage(t, nil))
		var refused *os.SyscallError
		if !errors.Is(err, ErrUnreachable) || !errors.As(err, &refused) {
			t.Errorf("Dial(%s) error = %v, want ErrUnreachable wrapping the system's", target, err)
		}
	}
	cfg := sshConfig()
	cfg.ConnectTimeout = time.Nanosecond
	_, err := Dial(t.Context(), cfg, refusedAddress, *passwordLogin(), newTestPage(t, nil))
	if !errors.Is(err, ErrUnreachable) || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Dial past the connect timeout error = %v, want ErrUnreachable by the deadline", err)
	}
}

// TestDialCanceledContext dials a device under a context that ended: the dial returns
// the cause, and no login begins.
func TestDialCanceledContext(t *testing.T) {
	target := newDevice(t).listen(t)
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(errPageGone)
	_, err := Dial(ctx, sshConfig(), target, *passwordLogin(), newTestPage(t, nil))
	if want := "dial " + target + ": page gone"; !errors.Is(err, errPageGone) || err.Error() != want {
		t.Errorf("Dial error = %v, want %s", err, want)
	}
}

// TestDialEndedDuringLogin ends ctx while the page signs: the login ends with the end
// of ctx at once, before the login timeout.
func TestDialEndedDuringLogin(t *testing.T) {
	d := newDevice(t)
	key := newKey(t, "ed25519")
	login := protocol.Login{User: testUser, Key: publicBlob(t, key)}
	d.acceptKey(login.Key)
	target := d.listen(t)
	ctx, cancel := context.WithCancel(t.Context())
	page := newTestPage(t, key)
	page.sign = func(context.Context, []byte, uint32) ([]byte, error) {
		cancel()
		return nil, errPageGone
	}
	cfg := sshConfig()
	cfg.LoginTimeout = time.Second
	_, err := Dial(ctx, cfg, target, login, page)
	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrLoginTimeout) {
		t.Fatalf("Dial error = %v, want context.Canceled", err)
	}
}

func TestDialClosedAfterVersion(t *testing.T) {
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr == nil {
			_, acceptErr = conn.Write([]byte("SSH-2.0-device\r\n"))
			acceptErr = errors.Join(acceptErr, conn.Close())
		}
		served <- acceptErr
	}()
	_, err = Dial(t.Context(), sshConfig(), ln.Addr().String(), *passwordLogin(), newTestPage(t, nil))
	if !errors.Is(err, ErrHandshake) {
		t.Errorf("Dial error = %v, want ErrHandshake", err)
	}
	if closeErr := errors.Join(<-served, ln.Close()); closeErr != nil {
		t.Errorf("device: %v", closeErr)
	}
}

// TestLogInSilentDevice logs in to a device that never sends its version: the login
// timeout closes the connection and ends the login.
func TestLogInSilentDevice(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, _ := pipe()
		start := time.Now()
		_, err := logIn(t.Context(), client, sshConfig().LoginTimeout, testTarget, passwordLogin(), nil,
			newTestPage(t, nil))
		if !errors.Is(err, ErrLoginTimeout) || !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("logIn error = %v, want ErrLoginTimeout wrapping the deadline", err)
		}
		if got := time.Since(start); got != sshConfig().LoginTimeout {
			t.Errorf("logIn took %v, want %v", got, sshConfig().LoginTimeout)
		}
	})
}

func TestLogInNoCommonAlgorithm(t *testing.T) {
	d := newDevice(t)
	d.config.Ciphers = []string{"aes256-cbc-unknown"}
	_, err := logInPipe(t, d, passwordLogin(), newTestPage(t, nil))
	if !errors.Is(err, ErrHandshake) {
		t.Fatalf("logIn error = %v, want ErrHandshake", err)
	}
}

// sha1HostKey returns a generated RSA host key that signs with ssh-rsa alone.
func sha1HostKey(t *testing.T) ssh.Signer {
	t.Helper()
	signer, err := ssh.NewSignerFromKey(newKey(t, "rsa"))
	if err != nil {
		t.Fatal(err)
	}
	algorithmSigner, ok := signer.(ssh.AlgorithmSigner)
	if !ok {
		t.Fatal("the RSA signer takes no algorithm")
	}
	only, err := ssh.NewSignerWithAlgorithms(algorithmSigner, []string{ssh.KeyAlgoRSA})
	if err != nil {
		t.Fatal(err)
	}
	return only
}

func TestLogInInsecureAlgorithms(t *testing.T) {
	cases := []struct {
		name string
		set  func(c *ssh.ServerConfig)
	}{
		{"diffie-hellman-group1-sha1", func(c *ssh.ServerConfig) {
			c.KeyExchanges = []string{"diffie-hellman-group1-sha1"}
		}},
		{"diffie-hellman-group14-sha1", func(c *ssh.ServerConfig) {
			c.KeyExchanges = []string{"diffie-hellman-group14-sha1"}
		}},
		{"diffie-hellman-group-exchange-sha1", func(c *ssh.ServerConfig) {
			c.KeyExchanges = []string{"diffie-hellman-group-exchange-sha1"}
		}},
		{"3des-cbc", func(c *ssh.ServerConfig) { c.Ciphers = []string{"3des-cbc"} }},
		{"aes128-cbc", func(c *ssh.ServerConfig) { c.Ciphers = []string{"aes128-cbc"} }},
		{"arcfour", func(c *ssh.ServerConfig) { c.Ciphers = []string{"arcfour"} }},
		{"hmac-sha1-96", func(c *ssh.ServerConfig) {
			c.Ciphers, c.MACs = []string{"aes128-ctr"}, []string{"hmac-sha1-96"}
		}},
		{"ssh-rsa", func(c *ssh.ServerConfig) {
			*c = ssh.ServerConfig{PasswordCallback: c.PasswordCallback}
			c.AddHostKey(sha1HostKey(t))
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := newDevice(t)
			c.set(d.config)
			client, err := logInPipe(t, d, passwordLogin(), newTestPage(t, nil))
			if err != nil {
				t.Fatalf("logIn: %v", err)
			}
			if got := client.Method(); got != methodPassword {
				t.Errorf("Method() = %q, want %q", got, methodPassword)
			}
		})
	}
}

// TestLogInPrefersTheSecureAlgorithms logs in to a device that names an insecure key
// exchange, cipher and MAC first and has an ssh-rsa host key beside its Ed25519 one:
// the login takes the secure ones.
func TestLogInPrefersTheSecureAlgorithms(t *testing.T) {
	d := newDevice(t)
	d.config.AddHostKey(sha1HostKey(t))
	d.config.KeyExchanges = []string{ssh.InsecureKeyExchangeDH1SHA1, ssh.KeyExchangeCurve25519}
	d.config.Ciphers = []string{ssh.InsecureCipherAES128CBC, ssh.CipherAES128CTR}
	d.config.MACs = []string{ssh.InsecureHMACSHA196, ssh.HMACSHA256}
	client, err := logInPipe(t, d, passwordLogin(), newTestPage(t, nil))
	if err != nil {
		t.Fatalf("logIn: %v", err)
	}
	conn, ok := client.client.Conn.(ssh.AlgorithmsConnMetadata)
	if !ok {
		t.Fatal("the connection does not tell its algorithms")
	}
	got := conn.Algorithms()
	names := []string{got.KeyExchange, got.HostKey, got.Write.Cipher, got.Write.MAC}
	want := []string{ssh.KeyExchangeCurve25519, ssh.KeyAlgoED25519, ssh.CipherAES128CTR, ssh.HMACSHA256}
	if !slices.Equal(names, want) {
		t.Errorf("algorithms = %q, want %q", names, want)
	}
}

// TestAlgorithms holds the lists of the README, whose order two old servers need:
// AireOS 8.10.105 to 8.10.122 offers nistp384 and nistp521 and can do neither, and a
// Dropbear before 2020.81 finds the first 19 names of a longer list.
func TestAlgorithms(t *testing.T) {
	all := algorithms()
	cases := []struct {
		kind      string
		got, want []string
	}{
		{"key exchanges", all.KeyExchanges, []string{
			"mlkem768x25519-sha256", "curve25519-sha256", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384",
			"ecdh-sha2-nistp521", "diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512",
			"diffie-hellman-group-exchange-sha256", "diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1",
			"diffie-hellman-group-exchange-sha1",
		}},
		{"ciphers", all.Ciphers, []string{
			"aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com", "aes128-ctr",
			"aes192-ctr", "aes256-ctr", "aes128-cbc", "3des-cbc", "arcfour256", "arcfour128", "arcfour",
		}},
		{"MACs", all.MACs, []string{
			"hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha2-256", "hmac-sha2-512",
			"hmac-sha1", "hmac-sha1-96",
		}},
		{"host keys", all.HostKeys, []string{
			"rsa-sha2-256", "rsa-sha2-512", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
			"ssh-ed25519", "ssh-mldsa-44", "ssh-mldsa-65", "ssh-mldsa-87", "ssh-mldsa44-ed25519", "ssh-rsa",
			"rsa-sha2-256-cert-v01@openssh.com", "rsa-sha2-512-cert-v01@openssh.com",
			"ecdsa-sha2-nistp256-cert-v01@openssh.com", "ecdsa-sha2-nistp384-cert-v01@openssh.com",
			"ecdsa-sha2-nistp521-cert-v01@openssh.com", "ssh-ed25519-cert-v01@openssh.com",
			"ssh-mldsa-44-cert-v01@golang.org", "ssh-mldsa-65-cert-v01@golang.org",
			"ssh-mldsa-87-cert-v01@golang.org", "ssh-mldsa44-ed25519-cert", "ssh-rsa-cert-v01@openssh.com",
		}},
	}
	for _, c := range cases {
		if !slices.Equal(c.got, c.want) {
			t.Errorf("%s = %q, want %q", c.kind, c.got, c.want)
		}
	}
}

func TestLogInHostKeyReportedOnce(t *testing.T) {
	d := newDevice(t)
	host := newHostKey(t)
	d.config.AddHostKey(host)
	d.config.RekeyThreshold = 256
	d.run = func(ch ssh.Channel) {
		_, err := ch.Write([]byte(strings.Repeat("output of the device ", 100)))
		d.note(err)
		d.exitWith(0)(ch)
	}
	page := newTestPage(t, nil)
	c, err := logInPipe(t, d, passwordLogin(), page)
	if err != nil {
		t.Fatalf("logIn: %v", err)
	}
	shell, err := c.Open(t.Context(), protocol.Size{Cols: 80, Rows: 24}, io.Discard)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if exit, err := shell.Wait(); err != nil || exit != (protocol.Exit{HasStatus: true}) {
		t.Fatalf("Wait = %+v, %v", exit, err)
	}
	want := []string{"ssh-ed25519 " + ssh.FingerprintSHA256(host.PublicKey())}
	if !slices.Equal(page.hostKeys, want) {
		t.Errorf("host keys = %q, want %q", page.hostKeys, want)
	}
}

// TestLogInCertificateHostKey logs in to a device whose one host key is a certificate
// that signs with ssh-rsa, the last name of the host key list.
func TestLogInCertificateHostKey(t *testing.T) {
	authority, host := newHostKey(t), sha1HostKey(t)
	cert := &ssh.Certificate{Key: host.PublicKey(), CertType: ssh.HostCert, ValidPrincipals: []string{"192.0.2.10"},
		ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, authority); err != nil {
		t.Fatal(err)
	}
	certSigner, err := ssh.NewCertSigner(cert, host)
	if err != nil {
		t.Fatal(err)
	}
	d := newDevice(t)
	d.config = &ssh.ServerConfig{PasswordCallback: d.config.PasswordCallback}
	d.config.AddHostKey(certSigner)
	page := newTestPage(t, nil)
	if _, err := logInPipe(t, d, passwordLogin(), page); err != nil {
		t.Fatalf("logIn: %v", err)
	}
	want := []string{"ssh-rsa " + ssh.FingerprintSHA256(host.PublicKey())}
	if !slices.Equal(page.hostKeys, want) {
		t.Errorf("host keys = %q, want %q", page.hostKeys, want)
	}
}

func TestLogInHostKeyChangedDuringLogin(t *testing.T) {
	d := newDevice(t)
	d.config = &ssh.ServerConfig{PasswordCallback: d.config.PasswordCallback}
	d.config.AddHostKey(newSwitchingKey(t, 1))
	d.config.RekeyThreshold = 256
	d.config.BannerCallback = func(ssh.ConnMetadata) string { return strings.Repeat("Authorized use only. ", 50) }
	page := newTestPage(t, nil, []string{"wrong"}, []string{"wrong"}, []string{"wrong"})
	_, err := logInPipe(t, d, &protocol.Login{User: testUser}, page)
	if !errors.Is(err, ErrTargetLost) {
		t.Fatalf("logIn error = %v, want ErrTargetLost", err)
	}
}

// TestHostKeysCheck checks a host key first, bare or certified: the page gets the key
// once, the same passes again, and another, bare or certified, is refused.
func TestHostKeysCheck(t *testing.T) {
	first, other := newHostKey(t).PublicKey(), newHostKey(t).PublicKey()
	certified := func(key ssh.PublicKey) ssh.PublicKey { return &ssh.Certificate{Key: key, SignatureKey: first} }
	for _, pinned := range []ssh.PublicKey{first, certified(first)} {
		for _, changed := range []ssh.PublicKey{other, certified(other)} {
			page := newTestPage(t, nil)
			keys := &hostKeys{page: page}
			if err := errors.Join(keys.check("", nil, pinned), keys.check("", nil, pinned)); err != nil {
				t.Errorf("check of a %s twice: %v", pinned.Type(), err)
			}
			if err := keys.check("", nil, changed); !errors.Is(err, errHostKeyChanged) || !keys.changed.Load() {
				t.Errorf("check of a %s after a %s: %v, want errHostKeyChanged", changed.Type(), pinned.Type(), err)
			}
			if want := []string{"ssh-ed25519 " + ssh.FingerprintSHA256(first)}; !slices.Equal(page.hostKeys, want) {
				t.Errorf("host keys = %q, want %q", page.hostKeys, want)
			}
		}
	}
}

func TestLogInZeroesPassword(t *testing.T) {
	for _, password := range []string{testPassword, "wrong"} {
		d := newDevice(t)
		login := &protocol.Login{User: testUser, Password: secret.New(password)}
		_, err := logInPipe(t, d, login, newTestPage(t, nil, []string{"wrong"}, []string{"wrong"},
			[]string{"wrong"}, []string{"wrong"}, []string{"wrong"}))
		if (err == nil) != (password == testPassword) || (err != nil && !errors.Is(err, ErrAuthFailed)) {
			t.Fatalf("logIn with %q: %v", password, err)
		}
		if !login.Password.IsZero() {
			t.Errorf("logIn with %q kept the password", password)
		}
	}
}

func TestLogInTimeout(t *testing.T) {
	cases := []struct {
		name string
		set  func(d *device, login *protocol.Login, page *testPage)
	}{
		{"a sign request never answered", func(d *device, login *protocol.Login, page *testPage) {
			key := newKey(t, "ed25519")
			login.Key = publicBlob(t, key)
			d.acceptKey(login.Key)
			page.sign = func(ctx context.Context, _ []byte, _ uint32) ([]byte, error) {
				<-ctx.Done()
				return nil, context.Cause(ctx)
			}
		}},
		{"a challenge never answered", func(_ *device, _ *protocol.Login, _ *testPage) {}},
		{"a keyboard-interactive round never answered", func(d *device, _ *protocol.Login, _ *testPage) {
			d.interactive(prompt("Code: ", true, "123456"))
		}},
		{"a banner never shown", func(d *device, _ *protocol.Login, _ *testPage) {
			d.config.BannerCallback = func(ssh.ConnMetadata) string { return "Authorized use only.\r\n" }
		}},
		{"a notice never shown", func(d *device, _ *protocol.Login, _ *testPage) {
			d.interactive(round{name: "Notice"}, prompt("Code: ", true, "123456"))
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := newDevice(t)
				login := &protocol.Login{User: testUser}
				page := newTestPage(t, nil)
				page.waits = true
				c.set(d, login, page)
				start := time.Now()
				_, err := logInPipe(t, d, login, page)
				if !errors.Is(err, ErrLoginTimeout) {
					t.Fatalf("logIn error = %v, want ErrLoginTimeout", err)
				}
				if got := time.Since(start); got != sshConfig().LoginTimeout {
					t.Errorf("logIn took %v, want %v", got, sshConfig().LoginTimeout)
				}
			})
		})
	}
}

// TestLogInCanceledContext ends ctx while the page signs, and the page answers no
// challenge after that: the login ends with the end of ctx at once.
func TestLogInCanceledContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := newDevice(t)
		ctx, cancel := context.WithCancel(t.Context())
		page := newTestPage(t, nil)
		page.waits = true
		page.sign = func(context.Context, []byte, uint32) ([]byte, error) {
			cancel()
			return nil, errPageGone
		}
		key := newKey(t, "ed25519")
		login := &protocol.Login{User: testUser, Key: publicBlob(t, key)}
		d.acceptKey(login.Key)
		parsed, err := parseKey(login.Key)
		if err != nil {
			t.Fatal(err)
		}
		client, server := pipe()
		d.serve(server)
		start := time.Now()
		_, err = logIn(ctx, client, sshConfig().LoginTimeout, testTarget, login, parsed, page)
		if !errors.Is(err, context.Canceled) || errors.Is(err, ErrLoginTimeout) || time.Since(start) != 0 {
			t.Errorf("logIn error = %v after %v, want context.Canceled at once", err, time.Since(start))
		}
	})
}

// TestClientKeySHA256 logs in with the page's key, then by password to a device that
// refuses the key: only the first login gives the key's fingerprint.
func TestClientKeySHA256(t *testing.T) {
	key := newKey(t, "ed25519")
	blob := publicBlob(t, key)
	cases := []struct {
		accepted []byte
		want     string
	}{
		{blob, ssh.FingerprintSHA256(&agent.Key{Blob: blob})},
		{nil, ""},
	}
	for _, c := range cases {
		d := newDevice(t)
		d.acceptKey(c.accepted)
		login := passwordLogin()
		login.Key = blob
		client, err := logInPipe(t, d, login, newTestPage(t, key))
		if err != nil {
			t.Fatalf("logIn: %v", err)
		}
		if got := client.KeySHA256(); got != c.want {
			t.Errorf("KeySHA256() after a login by %s = %q, want %q", client.Method(), got, c.want)
		}
	}
}

func TestClientOpenRefused(t *testing.T) {
	for _, refused := range []string{"session", "pty-req", "shell"} {
		d := newDevice(t)
		d.refuse = []string{refused}
		c, err := logInPipe(t, d, passwordLogin(), newTestPage(t, nil))
		if err != nil {
			t.Fatalf("logIn: %v", err)
		}
		_, err = c.Open(t.Context(), protocol.Size{Cols: 80, Rows: 24}, io.Discard)
		var rejected *ssh.OpenChannelError
		if !errors.Is(err, ErrShellRefused) || errors.As(err, &rejected) != (refused == "session") {
			t.Errorf("Open with %s refused: error = %v, want ErrShellRefused wrapping the refusal", refused, err)
		}
	}
}

// TestClientOpenTimesOut opens the shell of a device that never answers the PTY or the
// shell request, after a login of half its timeout: the login's deadline, counted from
// its start, ends it.
func TestClientOpenTimesOut(t *testing.T) {
	for _, ignored := range []string{"pty-req", "shell"} {
		t.Run(ignored, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := newDevice(t)
				d.ignore = []string{ignored}
				d.config.BannerCallback = func(ssh.ConnMetadata) string {
					time.Sleep(sshConfig().LoginTimeout / 2)
					return ""
				}
				start := time.Now()
				c, err := logInPipe(t, d, passwordLogin(), newTestPage(t, nil))
				if err != nil {
					t.Fatalf("logIn: %v", err)
				}
				_, err = c.Open(t.Context(), protocol.Size{Cols: 80, Rows: 24}, io.Discard)
				if !errors.Is(err, ErrLoginTimeout) || !errors.Is(err, io.EOF) {
					t.Errorf("Open error = %v, want ErrLoginTimeout wrapping the request's end", err)
				}
				if got := time.Since(start); got != sshConfig().LoginTimeout {
					t.Errorf("Open returned %v after the login began, want %v", got, sshConfig().LoginTimeout)
				}
			})
		})
	}
}

// TestClientOpenEndedByContext ends ctx while the device keeps the shell request
// unanswered, and with its answer coming as the connection closes: Open returns the
// cause at once.
func TestClientOpenEndedByContext(t *testing.T) {
	for _, answered := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			d := newDevice(t)
			d.ignore = []string{"shell"}
			c, err := logInPipe(t, d, passwordLogin(), newTestPage(t, nil))
			if err != nil {
				t.Fatalf("logIn: %v", err)
			}
			if answered {
				pipeOf(t, c).end.closing = func() {
					d.note((<-d.ignored).Reply(true, nil))
					synctest.Wait()
				}
			}
			ctx, cancel := context.WithCancelCause(t.Context())
			time.AfterFunc(time.Second, func() { cancel(errPageGone) })
			start := time.Now()
			_, err = c.Open(ctx, protocol.Size{Cols: 80, Rows: 24}, io.Discard)
			if !errors.Is(err, errPageGone) || errors.Is(err, ErrShellRefused) || errors.Is(err, ErrLoginTimeout) {
				t.Errorf("Open error = %v, want the cause", err)
			}
			if got := time.Since(start); got != time.Second {
				t.Errorf("Open returned after %v, want 1s", got)
			}
		})
	}
}

// TestCause classes the end of a login in order: the end of ctx, the login timeout, a
// host key that changed, a handshake that never reached the host key, else the step's.
func TestCause(t *testing.T) {
	ended, cancel := context.WithCancelCause(t.Context())
	cancel(errPageGone)
	contextOf := func(isEnded bool) context.Context {
		if isEnded {
			return ended
		}
		return t.Context()
	}
	cases := []struct {
		name                string
		want                error
		ctxEnded, lctxEnded bool
		keySeen, keyChanged bool
	}{
		{"ctx ended", errPageGone, true, true, true, true},
		{"login timed out", ErrLoginTimeout, false, true, true, true},
		{"host key changed", ErrTargetLost, false, false, true, true},
		{"no host key", ErrHandshake, false, false, false, false},
		{"step failed", ErrShellRefused, false, false, true, false},
	}
	for _, c := range cases {
		keys := &hostKeys{}
		keys.seen.Store(c.keySeen)
		keys.changed.Store(c.keyChanged)
		got := cause(contextOf(c.ctxEnded), contextOf(c.lctxEnded), keys, ErrShellRefused)
		if !errors.Is(got, c.want) {
			t.Errorf("cause(%s) = %v, want %v", c.name, got, c.want)
		}
	}
}

// chunks takes each write as a string, from any goroutine.
type chunks chan string

func (c chunks) Write(p []byte) (int, error) {
	c <- string(p)
	return len(p), nil
}

// TestClientOpenRequestsXterm opens the shell of a device that writes on its output and
// on its error stream: the PTY is an xterm of the size, with echo and UTF-8 at 38400
// baud, and both streams reach the writer.
func TestClientOpenRequestsXterm(t *testing.T) {
	d := newDevice(t)
	d.run = func(ch ssh.Channel) {
		for _, stream := range []io.Writer{ch, ch.Stderr()} {
			_, err := io.WriteString(stream, "output")
			d.note(err)
		}
		d.exitWith(0)(ch)
	}
	out := make(chunks, 2)
	if _, err := openShell(t, d, out).Wait(); err != nil || len(out) != 2 || <-out+<-out != "outputoutput" {
		t.Errorf("Wait = %v, want nil after the output of both streams", err)
	}
	var pty struct {
		Term             string
		Cols, Rows, W, H uint32
		Modes            string
	}
	if err := ssh.Unmarshal(d.waitFor("pty-req"), &pty); err != nil {
		t.Fatal(err)
	}
	modes := map[byte]uint32{}
	for list := []byte(pty.Modes); len(list) > 4; list = list[5:] {
		modes[list[0]] = binary.BigEndian.Uint32(list[1:])
	}
	got := fmt.Sprintf("%s %dx%d %v", pty.Term, pty.Cols, pty.Rows, modes)
	if want := "xterm 80x24 map[42:1 53:1 128:38400 129:38400]"; got != want {
		t.Errorf("pty-req = %s, want %s", got, want)
	}
}

// TestWatchedConnRead reads up to the end of the connection: the device's close and its
// reset are no failure, a TCP keep-alive that timed out is.
func TestWatchedConnRead(t *testing.T) {
	for _, c := range []struct {
		end    error
		failed bool
	}{{io.EOF, false}, {readError(syscall.ECONNRESET), false}, {readError(syscall.ETIMEDOUT), true}} {
		client, server := pipe()
		w := &watchedConn{Conn: client}
		if _, err := server.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Read(make([]byte, 1)); err != nil || w.failed.Load() {
			t.Fatalf("Read = %v, failed %t", err, w.failed.Load())
		}
		if err := server.end.close(c.end); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Read(make([]byte, 1)); !errors.Is(err, c.end) || w.failed.Load() != c.failed {
			t.Errorf("Read after %v = %v, failed %t, want %t", c.end, err, w.failed.Load(), c.failed)
		}
	}
}
