package config

import (
	"crypto/tls"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// documentedDefaults returns the configuration of the documented defaults, as
// literals, with the listen address and the files of env, a baseEnvironment.
func documentedDefaults(env map[string]string) Config {
	return Config{
		Server: ServerConfig{
			TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")},
			Address:        env[envAddress], CertFile: env[envCert], KeyFile: env[envKey],
			ShutdownTimeout: 30 * time.Second,
		},
		Conn: ConnConfig{MaxTotal: 1000, MaxPerHost: 10},
		Rate: RateConfig{Burst: 10, Interval: 2 * time.Second},
		SSH:  SSHConfig{ConnectTimeout: 10 * time.Second, LoginTimeout: 120 * time.Second},
		WS:   WSConfig{HandshakeTimeout: 10 * time.Second},
	}
}

// checkConfig fails t unless err is nil and cfg is want, with the TLS pair of the files
// want names.
func checkConfig(t *testing.T, what string, cfg *Config, err error, want *Config) {
	t.Helper()
	if err != nil || cfg == nil {
		t.Fatalf("%s: Load() = %+v, %v, want a Config and nil", what, cfg, err)
	}
	pair, err := tls.LoadX509KeyPair(want.Server.CertFile, want.Server.KeyFile)
	if err != nil || !reflect.DeepEqual(cfg.Server.Certificate, pair) {
		t.Errorf("%s: Load() holds a chain of %d certificates, want the pair of its files, a chain of %d (%v)", what,
			len(cfg.Server.Certificate.Certificate), len(pair.Certificate), err)
	}
	got := *cfg
	got.Server.Certificate = want.Server.Certificate
	if !reflect.DeepEqual(got, *want) {
		t.Errorf("%s: Load() =\n%+v\nwant\n%+v", what, got, *want)
	}
}

// TestLoadDefaultsEqualTheDocumentedValues loads baseEnvironment alone, again after a
// change of the first Config's proxies: every other setting holds its documented
// default.
func TestLoadDefaultsEqualTheDocumentedValues(t *testing.T) {
	env := baseEnvironment(t)
	want := documentedDefaults(env)
	for range 2 {
		cfg, usage, err := loadWith(t, env)
		checkConfig(t, "defaults", cfg, err, &want)
		if usage != "" {
			t.Errorf("Load() wrote the usage %q, want none", usage)
		}
		clear(cfg.Server.TrustedProxies)
	}
}

// settingTexts returns, for every setting but the listen address, the TLS files and
// the target, two texts distinct from each other and, but for the bool, from the
// default.
func settingTexts() [][3]string {
	return [][3]string{
		{"UWSB_CONN_MAX_PER_HOST", "5", "7"},
		{"UWSB_CONN_MAX_TOTAL", "500", "700"},
		{"UWSB_RATE_BURST", "3", "4"},
		{"UWSB_RATE_INTERVAL", "3s", "4s"},
		{"UWSB_SERVER_DEBUG", "1", "F"},
		{"UWSB_SERVER_SHUTDOWN_TIMEOUT", "31s", "32s"},
		{"UWSB_SERVER_TRUSTED_PROXIES", "192.0.2.0/24, 198.51.100.7", "2001:db8::/32"},
		{"UWSB_SSH_CONNECT_TIMEOUT", "11s", "12s"},
		{"UWSB_SSH_LOGIN_TIMEOUT", "121s", "2m2s"},
		{"UWSB_WS_HANDSHAKE_TIMEOUT", "11s", "12s"},
	}
}

// columnTexts returns the column (1 or 2) of settingTexts beside the variables of
// base.
func columnTexts(column int, base map[string]string) map[string]string {
	texts := map[string]string{}
	for _, row := range settingTexts() {
		texts[row[0]] = row[column]
	}
	return over(base, texts)
}

// configA returns the Config column 1 of settingTexts gives over env, a
// baseEnvironment.
func configA(env map[string]string) Config {
	c := documentedDefaults(env)
	c.Conn = ConnConfig{MaxTotal: 500, MaxPerHost: 5}
	c.Rate = RateConfig{Burst: 3, Interval: 3 * time.Second}
	c.Server.Debug, c.Server.ShutdownTimeout = true, 31*time.Second
	c.Server.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.51.100.7/32")}
	c.SSH.ConnectTimeout, c.SSH.LoginTimeout = 11*time.Second, 121*time.Second
	c.WS.HandshakeTimeout = 11 * time.Second
	return c
}

// configB returns the Config column 2 of settingTexts gives over env, a
// baseEnvironment: configA with each of its settings changed.
func configB(env map[string]string) Config {
	c := configA(env)
	c.Conn = ConnConfig{MaxTotal: 700, MaxPerHost: 7}
	c.Rate = RateConfig{Burst: 4, Interval: 4 * time.Second}
	c.Server.Debug, c.Server.ShutdownTimeout = false, 32*time.Second
	c.Server.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}
	c.SSH.ConnectTimeout, c.SSH.LoginTimeout = 12*time.Second, 122*time.Second
	c.WS.HandshakeTimeout = 12 * time.Second
	return c
}

// asFlags returns texts, keyed by variable, as flag arguments in name order.
func asFlags(texts map[string]string) []string {
	args := make([]string, 0, len(texts))
	for _, s := range newTable() {
		if text, ok := texts[s.env]; ok {
			args = append(args, flagOf(s.env)+"="+text)
		}
	}
	return args
}

// TestLoadReadsEverySettingFromItsVariable sets every setting through its variable and
// requires the whole Config.
func TestLoadReadsEverySettingFromItsVariable(t *testing.T) {
	env := baseEnvironment(t)
	cfg, _, err := loadWith(t, columnTexts(1, env))
	want := configA(env)
	checkConfig(t, "variables", cfg, err, &want)
}

// TestLoadReadsEverySettingFromItsFlag sets every setting through its flag and
// requires the whole Config.
func TestLoadReadsEverySettingFromItsFlag(t *testing.T) {
	env := baseEnvironment(t)
	cfg, _, err := loadWith(t, nil, asFlags(columnTexts(2, env))...)
	want := configB(env)
	checkConfig(t, "flags", cfg, err, &want)
}

// TestLoadFlagWinsOverTheVariable sets every setting through its variable and, with
// another value, through its flag: the flags' Config wins, -server-debug=F over
// UWSB_SERVER_DEBUG=1 included.
func TestLoadFlagWinsOverTheVariable(t *testing.T) {
	envBase, flagBase := baseEnvironment(t), baseEnvironment(t)
	flagBase[envAddress] = "[::1]:10443"
	cfg, _, err := loadWith(t, columnTexts(1, envBase), asFlags(columnTexts(2, flagBase))...)
	want := configB(flagBase)
	checkConfig(t, "variables and flags", cfg, err, &want)
}

// TestLoadBoolFlagAloneIsTrue gives -server-debug without a value over
// UWSB_SERVER_DEBUG=false: Debug is true.
func TestLoadBoolFlagAloneIsTrue(t *testing.T) {
	env := baseEnvironment(t)
	env["UWSB_SERVER_DEBUG"] = "false"
	cfg, _, err := loadWith(t, env, "-server-debug")
	want := documentedDefaults(env)
	want.Server.Debug = true
	checkConfig(t, "-server-debug", cfg, err, &want)
}

// TestLoadEmptyValueIsUnset requires an empty variable and an empty flag to leave the
// setting as the layer below set it: the default, or the variable's value under an
// empty flag.
func TestLoadEmptyValueIsUnset(t *testing.T) {
	env := baseEnvironment(t)
	env["UWSB_RATE_BURST"] = ""
	env["UWSB_SERVER_TRUSTED_PROXIES"] = ""
	cfg, _, err := loadWith(t, env, "-ssh-target=", "-ws-handshake-timeout", "")
	want := documentedDefaults(env)
	checkConfig(t, "empty variables and flags", cfg, err, &want)
	env["UWSB_RATE_BURST"] = "3"
	cfg, _, err = loadWith(t, env, "-rate-burst=")
	want.Rate.Burst = 3
	checkConfig(t, "-rate-burst= over the variable's 3", cfg, err, &want)
}

// TestLoadReadsTheListWhole sets the trusted proxies through the flag over the
// variable: the value is the whole list, never added to the ones below.
func TestLoadReadsTheListWhole(t *testing.T) {
	env := baseEnvironment(t)
	env["UWSB_SERVER_TRUSTED_PROXIES"] = "192.0.2.1"
	cfg, _, err := loadWith(t, env, "-server-trusted-proxies=198.51.100.0/24")
	want := documentedDefaults(env)
	want.Server.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	checkConfig(t, "the flag over the variable", cfg, err, &want)
}

// TestLoaderSetKeepsTheLayerBelow reads a valid value and then values that do not
// parse or leave the range: each is a problem of the setting, and the field keeps the
// valid value.
func TestLoaderSetKeepsTheLayerBelow(t *testing.T) {
	c := &Config{}
	l := newLoader(c)
	s := l.setting(&c.Conn.MaxTotal)
	l.set(s, "5")
	if s.failed || c.Conn.MaxTotal != 5 {
		t.Fatalf("set(5) = failed %v, MaxTotal %d, want 5 read", s.failed, c.Conn.MaxTotal)
	}
	for _, raw := range []string{"five", "0", "100001"} {
		l.set(s, raw)
		if !s.failed || c.Conn.MaxTotal != 5 {
			t.Errorf("set(%s) = failed %v, MaxTotal %d, want a fault and 5 kept", raw, s.failed, c.Conn.MaxTotal)
		}
	}
	if got := len(l.problems); got != 3 {
		t.Errorf("problems = %d, want 3: %v", got, l.problems)
	}
}

// TestLoadRefusesMalformedValues gives each kind a text it cannot read, through the
// variable and through the flag: each problem names the flag and the variable and
// quotes the text.
func TestLoadRefusesMalformedValues(t *testing.T) {
	base := baseEnvironment(t)
	for _, tc := range []struct {
		rule            error
		env, text, want string
	}{
		{errNotInteger, "UWSB_RATE_BURST", "2O", `"2O" is not a base 10 integer`},
		{errNotInteger, "UWSB_RATE_BURST", "0x1F", `"0x1F" is not a base 10 integer`},
		{errNotInteger, "UWSB_RATE_BURST", " 10", `" 10" is not a base 10 integer`},
		{errNotInteger, "UWSB_CONN_MAX_TOTAL", "99999999999999999999",
			`"99999999999999999999" is not a base 10 integer`},
		{errNotDuration, "UWSB_RATE_INTERVAL", "5", `"5" is not a duration`},
		{errNotBool, "UWSB_SERVER_DEBUG", "yes", `"yes" is not a bool`},
		{errOutOfRange, "UWSB_SSH_CONNECT_TIMEOUT", "6m", `6m0s is outside 100ms-5m0s`},
		{errOutOfRange, "UWSB_RATE_BURST", "10001", `10001 is outside 1-10000`},
		{errListenAddress, envAddress, "localhost:8443",
			`"localhost:8443" is not host:port with an IP or no host and a port from 1 to 65535`},
		{ErrInvalidTarget, envTarget, "device.example.test", `"device.example.test" is an invalid target`},
	} {
		want := wantProblem{tc.rule, namesOf(tc.env) + ": " + tc.want}
		checkProblems(t, over(base, map[string]string{tc.env: tc.text}), nil, want)
		checkProblems(t, base, []string{flagOf(tc.env) + "=" + tc.text}, want)
	}
	checkProblems(t, base, []string{"-version=maybe"}, wantProblem{errNotBool, `-version: "maybe" is not a bool`})
	cfg, _, err := loadWith(t, base, "-rate-burst=010")
	if err != nil || cfg.Rate.Burst != 10 {
		t.Errorf("-rate-burst=010: Load() = %v, %v, want Burst 10 in base 10", cfg, err)
	}
}

// goldenUsage returns the text of testdata/ubyte-webssh-bridge-help.golden.
func goldenUsage(t *testing.T) string {
	t.Helper()
	return string(fileBytes(t, filepath.Join("testdata", "ubyte-webssh-bridge-help.golden")))
}

// The problems of a command line after the position of the argument.
const (
	badFlag     = " is an unknown flag, a flag without its value or a malformed flag"
	badArgument = " is not a flag: ubyte-webssh-bridge takes no argument"
)

// TestLoadRefusesExtraArguments requires an argument that is not a flag, an unknown
// flag, a flag without its value and a malformed one to stop the boot naming the
// argument's position, the usage written for a flag the line cannot read.
func TestLoadRefusesExtraArguments(t *testing.T) {
	base := baseEnvironment(t)
	for _, tc := range []struct {
		rule error
		text string
		args []string
	}{
		{errArgument, "1" + badArgument, []string{"extra"}},
		{errArgument, "3" + badArgument, []string{"-rate-burst", "7", "extra", "more"}},
		{errCommandLine, "1" + badFlag, []string{"-health-enabled"}},
		{errCommandLine, "2" + badFlag, []string{"-rate-burst=3", "-conn-max-total"}},
		{errCommandLine, "1" + badFlag, []string{"---rate-burst=7"}},
	} {
		want := ""
		if strings.HasSuffix(tc.text, badFlag) {
			want = goldenUsage(t)
		}
		usage := checkProblems(t, base, tc.args, wantProblem{tc.rule, "command line: argument " + tc.text})
		if usage != want {
			t.Errorf("Load(%q) wrote the usage\n%s\nwant it for a flag alone\n%s", tc.args, usage, want)
		}
	}
}

// TestLoadReadsNoFlagAfterAnUnreadableArgument puts a flag outside its range after an
// unknown flag, a malformed flag and an argument that is not a flag: the problem of the
// command line is the only one.
func TestLoadReadsNoFlagAfterAnUnreadableArgument(t *testing.T) {
	base := baseEnvironment(t)
	for arg, want := range map[string]wantProblem{
		"-unknown":        {errCommandLine, "command line: argument 1" + badFlag},
		"---rate-burst=7": {errCommandLine, "command line: argument 1" + badFlag},
		"extra":           {errArgument, "command line: argument 1" + badArgument},
	} {
		checkProblems(t, base, []string{arg, "-rate-burst=0"}, want)
	}
}

// TestLoadJoinsEveryProblem breaks a setting of each layer, the command line, both
// rules of the path route and the TLS pair: each problem comes back once, in this
// order, and the process writes nothing of its own to its standard error.
func TestLoadJoinsEveryProblem(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.crt")
	env := over(baseEnvironment(t), map[string]string{
		envAddress: "", envCert: missing, "UWSB_RATE_INTERVAL": "x", "UWSB_SERVER_DEBUG": "loud",
	})
	stderr, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatalf("os.CreateTemp() error = %v, want nil", err)
	}
	own := os.Stderr
	os.Stderr = stderr
	defer func() { os.Stderr = own }()
	checkProblems(t, env, []string{"-rate-burst", "x", "-conn-max-total=5", "---hunter2"},
		wantProblem{errNotDuration, namesOf("UWSB_RATE_INTERVAL") + `: "x" is not a duration`},
		wantProblem{errNotBool, namesOf("UWSB_SERVER_DEBUG") + `: "loud" is not a bool`},
		wantProblem{errNotInteger, namesOf("UWSB_RATE_BURST") + `: "x" is not a base 10 integer`},
		wantProblem{errCommandLine, "command line: argument 4" + badFlag},
		perHostOverTotal("10"), openRelay(":8443"),
		wantProblem{fs.ErrNotExist, namesOf(envCert) + " and " + namesOf(envKey) + ": do not load as a TLS pair: " +
			"open " + missing + ": no such file or directory"})
	if err := stderr.Close(); err != nil {
		t.Errorf("close the standard error = %v, want nil", err)
	}
	if got := fileBytes(t, stderr.Name()); len(got) != 0 {
		t.Errorf("Load() writes %q to the standard error, want nothing", got)
	}
}

// failingWriter is a usage writer whose writes fail.
type failingWriter struct{}

var errWrite = errors.New("write refused")

func (failingWriter) Write([]byte) (int, error) { return 0, errWrite }

// TestLoadReturnsErrHelp requires -h, -help and --help to return ErrHelp alone, beside
// a problem of the variables.
func TestLoadReturnsErrHelp(t *testing.T) {
	env := map[string]string{"UWSB_RATE_BURST": "0"}
	for _, arg := range []string{"-h", "-help", "--help"} {
		cfg, _, err := loadWith(t, env, arg)
		if cfg != nil || !errors.Is(err, ErrHelp) || err.Error() != "help requested" {
			t.Errorf("Load(%s) = %v, %v, want ErrHelp alone", arg, cfg, err)
		}
	}
}

// TestLoadReturnsTheRequestSentinels requires -version to return ErrVersionRequested
// before any problem, and -health ErrHealthRequested beside the whole Config and a
// problem otherwise.
func TestLoadReturnsTheRequestSentinels(t *testing.T) {
	env := baseEnvironment(t)
	for _, args := range [][]string{{"-version"}, {"-version", "-rate-burst=0", "extra"}} {
		cfg, _, err := loadWith(t, env, args...)
		if cfg != nil || !errors.Is(err, ErrVersionRequested) || err.Error() != "version requested" {
			t.Errorf("Load(%q) = %v, %v, want ErrVersionRequested alone", args, cfg, err)
		}
	}
	want := documentedDefaults(env)
	env["UWSB_OTHER"], want.unread = "1", []string{"UWSB_OTHER"}
	cfg, _, err := loadWith(t, env, "-health")
	if !errors.Is(err, ErrHealthRequested) || err.Error() != "health check requested" {
		t.Errorf("Load(-health) error = %v, want ErrHealthRequested", err)
	}
	checkConfig(t, "-health", cfg, nil, &want)
	checkProblems(t, env, []string{"-health", "-rate-burst=0"},
		wantProblem{errOutOfRange, namesOf("UWSB_RATE_BURST") + ": 0 is outside 1-10000"})
}

// TestLoadJoinsAFailedUsageWrite gives Load a usage writer that fails: its failure
// joins ErrHelp on -h and the problem of an unknown flag.
func TestLoadJoinsAFailedUsageWrite(t *testing.T) {
	cleanEnvironment(t)
	for arg, want := range map[string]error{"-h": ErrHelp, "-unknown": errCommandLine} {
		cfg, err := Load([]string{arg}, failingWriter{})
		if cfg != nil || !errors.Is(err, want) || !errors.Is(err, errWrite) {
			t.Errorf("Load(%s) to a failing writer = %v, %v, want %v joined with its failure", arg, cfg, err, want)
		}
	}
}

// TestLoadReturnsTheUnreadNames sets unread UWSB_ variables out of name order, and
// others: UnreadNames lists the unread ones with a value, in name order.
func TestLoadReturnsTheUnreadNames(t *testing.T) {
	env := baseEnvironment(t)
	want := documentedDefaults(env)
	want.unread = []string{"UWSB_ALPHA", "UWSB_SESSION_IDLE_TIMEOUT", "UWSB_conn_max_total"}
	cfg, _, err := loadWith(t, over(env, map[string]string{
		"UWSB_conn_max_total": "20", "UWSB_SESSION_IDLE_TIMEOUT": "30m", "UWSB_ALPHA": "a=b", "UWSB_EMPTY": "",
		"HOST": "192.0.2.10", "OLD_UWSB_RATE_BURST": "3",
	}))
	checkConfig(t, "unread variables", cfg, err, &want)
}

// TestLoadWritesTheGoldenUsage pins -h to testdata/ubyte-webssh-bridge-help.golden,
// whatever the settings hold: each flag in name order with its help, its type unless a
// bool and its default unless zero.
func TestLoadWritesTheGoldenUsage(t *testing.T) {
	golden := goldenUsage(t)
	env := map[string]string{"UWSB_RATE_BURST": "5"}
	if _, usage, err := loadWith(t, env, "-conn-max-total=7", "-h"); usage != golden {
		t.Errorf("Load(-h) = %v wrote the usage\n%s\nwant the golden\n%s", err, usage, golden)
	}
}

// TestFlagValueStringOfTheZeroValue calls String on the zero flagValue, as the flag
// package may: it returns "".
func TestFlagValueStringOfTheZeroValue(t *testing.T) {
	if got := (flagValue{}).String(); got != "" {
		t.Errorf("flagValue{}.String() = %q, want \"\"", got)
	}
}

// TestLoadIsTheOnlyReaderOfTheEnvironment parses every production file of the module
// outside this package: none reads or sets the environment or declares a constant
// named default, and each clamp shape is logged as a candidate for a reader.
func TestLoadIsTheOnlyReaderOfTheEnvironment(t *testing.T) {
	fset := token.NewFileSet()
	for _, path := range scannedFiles(t) {
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parser.ParseFile(%s) = %v, want nil", path, err)
		}
		for _, place := range environmentProblems(fset, f) {
			t.Errorf("%s, want the environment and the defaults in internal/config alone", place)
		}
		for _, n := range clampShapes(f) {
			t.Logf("%s: clamp candidate", fset.Position(n.Pos()))
		}
	}
}

// scannedFiles returns the Go files of the module that are not tests, outside this
// package's directory and the hidden and testdata ones.
func scannedFiles(t *testing.T) []string {
	t.Helper()
	own, err := filepath.Abs(".")
	if err != nil {
		t.Fatalf("filepath.Abs(.) = %v, want nil", err)
	}
	var files []string
	err = filepath.WalkDir(filepath.Join(own, moduleRoot), func(path string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && skipsDir(path, own):
			return filepath.SkipDir
		case !d.IsDir() && filepath.Ext(path) == ".go" && !strings.HasSuffix(path, "_test.go"):
			files = append(files, path)
		}
		return nil
	})
	if err != nil || len(files) == 0 {
		t.Fatalf("walking the module = %v, %d files, want nil and every production file", err, len(files))
	}
	return files
}

// skipsDir reports whether the scan skips the directory at path: own, the package's,
// a hidden one, a testdata one or node_modules.
func skipsDir(path, own string) bool {
	name := filepath.Base(path)
	return path == own || name == "testdata" || name == "node_modules" || strings.HasPrefix(name, ".")
}

// TestLoadScansFindEachShape runs the scans of TestLoadIsTheOnlyReaderOfTheEnvironment
// over sources that hold each shape they find, os under any name, and none.
func TestLoadScansFindEachShape(t *testing.T) {
	for _, tc := range []struct {
		src                 string
		environment, clamps int
	}{
		{`import "os"; func f() { _ = os.Getenv("A"); _, _ = os.LookupEnv("B"); _ = os.Args }`, 2, 0},
		{`import sys "os"; func f() { _ = sys.Environ(); _ = sys.ExpandEnv("$C"); _ = sys.Setenv("A", "") }`, 3, 0},
		{`import "strings"; func f() { _ = strings.TrimSpace("Getenv") }`, 0, 0},
		{`const defaultSize = 4; const DefaultName, other = "a", "b"`, 2, 0},
		{`const sizeDefault = 4; var defaultSize = 4; func f() { const defaultX = 1 }`, 0, 0},
		{`func f(n, m int) { if n <= 0 { n = 4 }; if n == 0 { n = m }; if n < 1 { n = 1 }; _ = max(n, 1) }`, 0, 4},
		{`func f(n, m int) { if n <= 0 { m = 4 }; if n <= 0 { n = 4; m = 1 }; if n < 0 { n = 0 } }`, 0, 0},
		{`func f(n, m int) { if n == 1 { n = 2 }; if m > 0 { n = 2 }; _ = max(n, 2); _ = min(n, 1) }`, 0, 0},
	} {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, "p.go", "package p; "+tc.src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parser.ParseFile(%q) = %v, want nil", tc.src, err)
		}
		got, want := [2]int{len(environmentProblems(fset, f)), len(clampShapes(f))}, [2]int{tc.environment, tc.clamps}
		if got != want {
			t.Errorf("scans of %q found %v (environment, clamps), want %v", tc.src, got, want)
		}
	}
}

// environmentProblems returns the places of f, a file of fset, that read or set the
// environment, or declare a package-level constant named default.
func environmentProblems(fset *token.FileSet, f *ast.File) []string {
	osName := importName(f, "os")
	var problems []string
	ast.Inspect(f, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok &&
			selects(call.Fun, osName, "Getenv", "LookupEnv", "Environ", "ExpandEnv", "Setenv") {
			problems = append(problems, fset.Position(call.Pos()).String()+": the environment")
		}
		return true
	})
	for _, decl := range f.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		for _, spec := range gen.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for _, name := range vs.Names {
				if strings.HasPrefix(strings.ToLower(name.Name), "default") {
					problems = append(problems, fset.Position(name.Pos()).String()+": a default")
				}
			}
		}
	}
	return problems
}

// importName returns the name file f gives the package of path, or "" when f does not
// import it.
func importName(f *ast.File, path string) string {
	for _, spec := range f.Imports {
		if strings.Trim(spec.Path.Value, `"`) != path {
			continue
		}
		if spec.Name != nil {
			return spec.Name.Name
		}
		return path
	}
	return ""
}

// selects reports whether expr is pkg.name for one of names, pkg not empty.
func selects(expr ast.Expr, pkg string, names ...string) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok || pkg == "" {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == pkg && slices.Contains(names, sel.Sel.Name)
}

// clampShapes returns the clamps of f: an if on x <= 0, x == 0 or x < 1 whose body is
// one assignment to x, and max(x, 1).
func clampShapes(f *ast.File) []ast.Node {
	var out []ast.Node
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.IfStmt:
			if clampsByIf(n) {
				out = append(out, n)
			}
		case *ast.CallExpr:
			if types.ExprString(n.Fun) == "max" && slices.ContainsFunc(n.Args, isOne) {
				out = append(out, n)
			}
		}
		return true
	})
	return out
}

// clampsByIf reports whether s tests x <= 0, x == 0 or x < 1 and only assigns x.
func clampsByIf(s *ast.IfStmt) bool {
	cond, ok := s.Cond.(*ast.BinaryExpr)
	if !ok || !testsBelowOne(cond) || len(s.Body.List) != 1 {
		return false
	}
	assign, ok := s.Body.List[0].(*ast.AssignStmt)
	return ok && assign.Tok == token.ASSIGN && len(assign.Lhs) == 1 &&
		types.ExprString(assign.Lhs[0]) == types.ExprString(cond.X)
}

// testsBelowOne reports whether cond is x <= 0, x == 0 or x < 1.
func testsBelowOne(cond *ast.BinaryExpr) bool {
	lit, ok := cond.Y.(*ast.BasicLit)
	return ok && (lit.Value == "0" && (cond.Op == token.LEQ || cond.Op == token.EQL) ||
		lit.Value == "1" && cond.Op == token.LSS)
}

func isOne(e ast.Expr) bool {
	lit, ok := e.(*ast.BasicLit)
	return ok && lit.Value == "1"
}

// TestLoadReadsTheTarget sets the target through its variable and its flag: each
// loads in its canonical spelling, the flag over the variable.
func TestLoadReadsTheTarget(t *testing.T) {
	env := baseEnvironment(t)
	env[envTarget] = "Device.Example.TEST.:22"
	cfg, _, err := loadWith(t, env)
	want := documentedDefaults(env)
	want.SSH.Target = "device.example.test:22"
	checkConfig(t, "the variable", cfg, err, &want)
	cfg, _, err = loadWith(t, env, "-ssh-target=[2001:0db8:0::1]:22")
	want.SSH.Target = "[2001:db8::1]:22"
	checkConfig(t, "the flag over the variable", cfg, err, &want)
}
