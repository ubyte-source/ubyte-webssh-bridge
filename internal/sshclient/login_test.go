package sshclient

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/ubyte-source/go-authware/v2/secret"

	"github.com/ubyte-source/ubyte-webssh-bridge/internal/protocol"
)

// checkMethod logs in over an in-memory pipe to d as login says, page answering, and
// fails t unless the login succeeds by want.
func checkMethod(t *testing.T, d *device, login *protocol.Login, page Page, want string) {
	t.Helper()
	c, err := logInPipe(t, d, login, page)
	if err != nil {
		t.Fatalf("logIn: %v", err)
	}
	if got := c.Method(); got != want {
		t.Errorf("Method() = %q, want %q", got, want)
	}
}

// checkRefused fails t unless err is a login that failed by rule, whose text ends the
// one of err: it quotes no text of the device and no answer.
func checkRefused(t *testing.T, err, rule error) {
	t.Helper()
	if !errors.Is(err, ErrAuthFailed) || !errors.Is(err, rule) || !strings.HasSuffix(err.Error(), rule.Error()) {
		t.Errorf("logIn error = %v, want ErrAuthFailed by %v and nothing after it", err, rule)
	}
}

// TestPrompterMethodsPublicKey logs in with each key the page may hold, under the
// algorithms the device takes, then fails by the error of a page that refuses to sign.
func TestPrompterMethodsPublicKey(t *testing.T) {
	cases := []struct {
		kind       string
		algorithms []string
		flags      uint32
	}{
		{"ed25519", nil, 0},
		{"p256", nil, 0},
		{"p384", nil, 0},
		{"p521", nil, 0},
		{"rsa", nil, 4},
		{"rsa", []string{ssh.KeyAlgoRSASHA256}, 2},
		{"rsa", []string{ssh.KeyAlgoRSA}, 0},
	}
	for _, c := range cases {
		t.Run(c.kind+strings.Join(c.algorithms, ""), func(t *testing.T) {
			key := newKey(t, c.kind)
			d := newDevice(t)
			d.config.PasswordCallback = nil
			d.config.PublicKeyAuthAlgorithms = c.algorithms
			login := &protocol.Login{User: testUser, Key: publicBlob(t, key)}
			d.acceptKey(login.Key)
			page := newTestPage(t, key)
			checkMethod(t, d, login, page, methodPublicKey)
			if !slices.Equal(page.flags, []uint32{c.flags}) {
				t.Errorf("sign flags = %v, want [%d]", page.flags, c.flags)
			}
			page.sign = func(context.Context, []byte, uint32) ([]byte, error) { return nil, errRefusedByPage }
			_, err := logInPipe(t, d, login, page)
			checkRefused(t, err, errRefusedByPage)
		})
	}
}

// TestPrompterAttempted logs in to devices that end the login by keyboard-interactive
// without a prompt: the method is the last one the device took before as a part of the
// login, or none after a key without a signature or refused; the page signs once.
func TestPrompterAttempted(t *testing.T) {
	key := newKey(t, "ed25519")
	silent := newDevice(t)
	silent.interactive()
	thenNothing := ssh.ServerAuthCallbacks{KeyboardInteractiveCallback: silent.config.KeyboardInteractiveCallback}
	thenPassword := ssh.ServerAuthCallbacks{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
		return nil, &ssh.PartialSuccessError{Next: thenNothing}
	}}
	for _, c := range []struct {
		refusal error // of the page to sign
		verdict error // of the device on the key that signed
		want    string
	}{
		{errRefusedByPage, nil, methodNone},
		{nil, errRefusedByDevice, methodNone},
		{nil, &ssh.PartialSuccessError{Next: thenNothing}, methodPublicKey},
		{nil, &ssh.PartialSuccessError{Next: thenPassword}, methodPassword},
	} {
		d := newDevice(t)
		d.interactive()
		login := passwordLogin()
		login.Key = publicBlob(t, key)
		d.acceptKey(login.Key)
		d.config.VerifiedPublicKeyCallback = func(ssh.ConnMetadata, ssh.PublicKey, *ssh.Permissions, string) (
			*ssh.Permissions, error,
		) {
			return nil, c.verdict
		}
		page := newTestPage(t, key)
		if c.refusal != nil {
			page.sign = func(context.Context, []byte, uint32) ([]byte, error) { return nil, c.refusal }
		}
		checkMethod(t, d, login, page, c.want)
		if len(page.flags) != 1 {
			t.Errorf("sign requests = %d, want 1", len(page.flags))
		}
	}
}

func TestPrompterChallengeOneRound(t *testing.T) {
	d := newDevice(t)
	d.interactive(prompt("Password: ", false, testPassword))
	page := newTestPage(t, nil)
	checkMethod(t, d, passwordLogin(), page, methodKeyboard)
	checkChallenges(t, page)
}

func TestPrompterChallengeThreeRounds(t *testing.T) {
	code, token := prompt("Code: ", true, "123456"), prompt("Token: ", false, "654321")
	d := newDevice(t)
	d.interactive(prompt("Password: ", false, testPassword), code, token)
	page := newTestPage(t, nil, code.want, token.want)
	checkMethod(t, d, passwordLogin(), page, methodKeyboard)
	checkChallenges(t, page, code, token)
}

// TestPrompterChallengeAsksThePage logs in to a device that takes one try, by a round
// that the page must answer, not the typed password.
func TestPrompterChallengeAsksThePage(t *testing.T) {
	two := round{questions: []string{"Password: ", "Code: "}, echos: []bool{false, true},
		want: []string{testPassword, "123456"}}
	for _, c := range []struct {
		name  string
		login *protocol.Login
		round round
	}{
		{"a prompt with echo", passwordLogin(), prompt("Code: ", true, "123456")},
		{"two prompts", passwordLogin(), two},
		{"no typed password", &protocol.Login{User: testUser}, prompt("Password: ", false, testPassword)},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := newDevice(t)
			d.config.MaxAuthTries = 1
			d.interactive(c.round)
			page := newTestPage(t, nil, c.round.want)
			checkMethod(t, d, c.login, page, methodKeyboard)
			checkChallenges(t, page, c.round)
		})
	}
}

func TestPrompterChallengeWithoutPrompts(t *testing.T) {
	cases := []struct {
		name, instruction string
		want              []string
	}{
		{"Notice", "Read me.", []string{"Notice\nRead me."}},
		{"Notice", "", []string{"Notice"}},
		{"", "Read me.", []string{"Read me."}},
		{"", "", nil},
	}
	for _, c := range cases {
		d := newDevice(t)
		d.interactive(round{name: c.name, instruction: c.instruction}, prompt("Password: ", false, testPassword))
		page := newTestPage(t, nil)
		checkMethod(t, d, passwordLogin(), page, methodKeyboard)
		if !slices.Equal(page.banners, c.want) {
			t.Errorf("banners = %q, want %q", page.banners, c.want)
		}
	}
}

func TestPrompterChallengeBounds(t *testing.T) {
	many := func(n int) round {
		return round{questions: slices.Repeat([]string{"Q: "}, n), echos: slices.Repeat([]bool{true}, n),
			want: slices.Repeat([]string{"a"}, n)}
	}
	d, login := newDevice(t), &protocol.Login{User: testUser}
	d.interactive(many(16))
	checkMethod(t, d, login, newTestPage(t, nil, many(16).want), methodKeyboard)
	d = newDevice(t)
	d.interactive(many(17))
	page := newTestPage(t, nil, many(17).want)
	_, err := logInPipe(t, d, login, page)
	checkRefused(t, err, errTooManyPrompts)
	checkChallenges(t, page)
}

// TestPrompterChallengeLongTexts gives a round a name, an instruction and a prompt past
// what the page shows: they reach the page whole, and the message to the page cuts
// them.
func TestPrompterChallengeLongTexts(t *testing.T) {
	r := prompt(strings.Repeat("q", 1025), true, "a")
	r.name, r.instruction = strings.Repeat("n", 4097), strings.Repeat("i", 4097)
	d := newDevice(t)
	d.interactive(r)
	page := newTestPage(t, nil, r.want)
	checkMethod(t, d, &protocol.Login{User: testUser}, page, methodKeyboard)
	checkChallenges(t, page, r)
}

// TestPrompterChallengeRounds logs in through 32 rounds, one without a prompt, and
// fails at the 33rd.
func TestPrompterChallengeRounds(t *testing.T) {
	for _, n := range []int{32, 33} {
		d := newDevice(t)
		d.interactive(slices.Concat([]round{{name: "Notice"}},
			slices.Repeat([]round{prompt("Code: ", true, "123456")}, n-1))...)
		login := &protocol.Login{User: testUser}
		page := newTestPage(t, nil, slices.Repeat([][]string{{"123456"}}, n-1)...)
		if n == 32 {
			checkMethod(t, d, login, page, methodKeyboard)
			continue
		}
		_, err := logInPipe(t, d, login, page)
		checkRefused(t, err, errTooManyRounds)
	}
}

// passwordPrompt is the round the password method asks the page.
func passwordPrompt() round {
	return prompt(testUser+"@2001:db8::10's password: ", false, testPassword)
}

// TestPrompterPasswordAsked logs in with no key and no typed password to a device that
// takes either: it gets no key and one password, the page's answer.
func TestPrompterPasswordAsked(t *testing.T) {
	d := newDevice(t)
	d.acceptKey(nil)
	var tried []string
	accepts := d.config.PasswordCallback
	d.config.PasswordCallback = func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		tried = append(tried, string(password))
		return accepts(meta, password)
	}
	page := newTestPage(t, nil, []string{testPassword})
	checkMethod(t, d, &protocol.Login{User: testUser}, page, methodPassword)
	checkChallenges(t, page, passwordPrompt())
	if !slices.Equal(tried, []string{testPassword}) {
		t.Errorf("passwords the device got = %q, want the page's alone", tried)
	}
}

func TestPrompterPasswordTypedThenAsked(t *testing.T) {
	d := newDevice(t)
	page := newTestPage(t, nil, []string{testPassword})
	login := &protocol.Login{User: testUser, Password: secret.New("wrong")}
	checkMethod(t, d, login, page, methodPassword)
	checkChallenges(t, page, passwordPrompt())
}

// TestPrompterPasswordThreeTries logs in to a device that refuses keyboard-interactive,
// then the password: each takes the typed password once, then asks the page twice.
func TestPrompterPasswordThreeTries(t *testing.T) {
	code := prompt("Code: ", false, "123456")
	d := newDevice(t)
	password := d.config.PasswordCallback
	d.interactive(code)
	d.config.PasswordCallback = password
	wrong := []string{"wrong"}
	page := newTestPage(t, nil, wrong, wrong, wrong, wrong, []string{testPassword})
	_, err := logInPipe(t, d, &protocol.Login{User: testUser, Password: secret.New("wrong")}, page)
	if !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("logIn error = %v, want ErrAuthFailed", err)
	}
	checkChallenges(t, page, code, code, passwordPrompt(), passwordPrompt())
}

func TestPrompterAskAnswerCount(t *testing.T) {
	for _, answers := range [][]string{{}, {testPassword, testPassword}} {
		page := newTestPage(t, nil, answers)
		_, err := logInPipe(t, newDevice(t), &protocol.Login{User: testUser}, page)
		checkRefused(t, err, errAnswerCount)
		checkChallenges(t, page, passwordPrompt())
	}
}

func TestPrompterAskPageFails(t *testing.T) {
	_, err := logInPipe(t, newDevice(t), &protocol.Login{User: testUser}, newTestPage(t, nil))
	checkRefused(t, err, errPageGone)
}

func TestPrompterBanner(t *testing.T) {
	d := newDevice(t)
	d.config.BannerCallback = func(ssh.ConnMetadata) string { return "Authorized use only.\r\n" }
	page := newTestPage(t, nil)
	checkMethod(t, d, passwordLogin(), page, methodPassword)
	if want := []string{"Authorized use only.\r\n"}; !slices.Equal(page.banners, want) {
		t.Errorf("banners = %q, want %q", page.banners, want)
	}
}

func TestPrompterMethodsNone(t *testing.T) {
	d := newDevice(t)
	d.config.NoClientAuth = true
	checkMethod(t, d, passwordLogin(), newTestPage(t, nil), "none")
}

func TestPrompterShowFails(t *testing.T) {
	d := newDevice(t)
	d.config.BannerCallback = func(ssh.ConnMetadata) string { return "Authorized use only.\r\n" }
	page := newTestPage(t, nil)
	page.bannerErr = errPageGone
	_, err := logInPipe(t, d, passwordLogin(), page)
	checkRefused(t, err, errPageGone)
}
