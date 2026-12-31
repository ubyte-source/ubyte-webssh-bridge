package config

import "testing"

// TestValidatePerHostWithTarget sets -conn-max-per-host beside a target, by its flag, a
// value that does not read too, and by its variable: each stops the start naming both
// settings; left at its default, or empty, it loads.
func TestValidatePerHostWithTarget(t *testing.T) {
	env := over(baseEnvironment(t), map[string]string{envTarget: "192.0.2.10:22"})
	if _, _, err := loadWith(t, env, "-conn-max-per-host="); err != nil {
		t.Errorf("a target with an empty per-host cap: Load() error = %v, want nil", err)
	}
	names := namesOf("UWSB_CONN_MAX_PER_HOST")
	want := wantProblem{errPerHostWithTarget, names + ": set while -ssh-target (UWSB_SSH_TARGET) pins one target, " +
		"whose cap is -conn-max-total (UWSB_CONN_MAX_TOTAL)"}
	checkProblems(t, env, []string{"-conn-max-per-host=10"}, want)
	checkProblems(t, env, []string{"-conn-max-per-host=x"},
		wantProblem{errNotInteger, names + `: "x" is not a base 10 integer`}, want)
	checkProblems(t, over(env, map[string]string{"UWSB_CONN_MAX_PER_HOST": "3"}), nil, want)
}

// TestValidatePerHostOverTotal sets -conn-max-per-host above -conn-max-total on the
// path route: the problem names both and their values; equal values load, and a cap
// that does not read is not compared.
func TestValidatePerHostOverTotal(t *testing.T) {
	env := over(baseEnvironment(t), map[string]string{"UWSB_CONN_MAX_TOTAL": "5", "UWSB_CONN_MAX_PER_HOST": "6"})
	if _, _, err := loadWith(t, env, "-conn-max-per-host=5"); err != nil {
		t.Errorf("equal caps: Load() error = %v, want nil", err)
	}
	checkProblems(t, env, nil, perHostOverTotal("6"))
	const notInteger = `: "x" is not a base 10 integer`
	for _, name := range []string{"UWSB_CONN_MAX_TOTAL", "UWSB_CONN_MAX_PER_HOST"} {
		checkProblems(t, env, []string{flagOf(name) + "=x"}, wantProblem{errNotInteger, namesOf(name) + notInteger})
	}
}

// TestValidateOpenRelay loads the path route on listeners of each kind: a loopback IP
// loads, any other listener, the default one included, stops the start, and a target
// lets it load.
func TestValidateOpenRelay(t *testing.T) {
	base := baseEnvironment(t)
	for _, address := range []string{"127.1.2.3:8443", "[::1]:8443"} {
		if _, _, err := loadWith(t, over(base, map[string]string{envAddress: address})); err != nil {
			t.Errorf("%s: Load() error = %v, want nil", address, err)
		}
	}
	for address, shown := range map[string]string{
		"": ":8443", "0.0.0.0:8443": "0.0.0.0:8443", "10.1.2.3:8443": "10.1.2.3:8443", "[::]:8443": "[::]:8443",
	} {
		env := over(base, map[string]string{envAddress: address})
		checkProblems(t, env, nil, openRelay(shown))
		if _, _, err := loadWith(t, env, "-ssh-target=device.example.test:22"); err != nil {
			t.Errorf("%s with a target: Load() error = %v, want nil", shown, err)
		}
	}
}

// TestValidateWaitsForTheTarget gives a target that does not read beside a listener
// beyond loopback and a per-host cap, alone and under a flag that reads: the target's
// problem is the only one.
func TestValidateWaitsForTheTarget(t *testing.T) {
	env := over(baseEnvironment(t), map[string]string{
		envAddress: "0.0.0.0:8443", envTarget: "device.example.test", "UWSB_CONN_MAX_PER_HOST": "3",
	})
	want := wantProblem{ErrInvalidTarget, namesOf(envTarget) + `: "device.example.test" is an invalid target`}
	checkProblems(t, env, nil, want)
	checkProblems(t, env, []string{"-ssh-target=192.0.2.10:22"}, want)
}

// TestLoadCertificateNamesBothFiles loads the key of another certificate: the problem
// names both files and wraps the TLS failure.
func TestLoadCertificateNamesBothFiles(t *testing.T) {
	_, otherKey := pairFiles(t)
	checkProblems(t, over(baseEnvironment(t), map[string]string{envKey: otherKey}), nil,
		wantProblem{errCertificate, namesOf(envCert) + " and " + namesOf(envKey) + ": do not load as a TLS pair: " +
			"tls: private key does not match public key"})
}
