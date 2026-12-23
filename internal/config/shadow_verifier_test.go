package config

import "testing"

func TestShadowVerifierConfig(t *testing.T) {
	app := func(change func(*ShadowApp)) error {
		a := ShadowApp{Stewards: []string{"s"}, Repository: "/srv/app", TargetRef: "refs/heads/main", VerifyCommand: []string{"make", "test"},
			VerifierURL: "https://verifier.example:7800", VerifierWorkerID: "verifier-1"}
		change(&a)
		return (&Config{Version: 1, Shadow: &ShadowConfig{Apps: map[string]ShadowApp{"billing": a}}}).Validate()
	}
	for _, url := range []string{"https://verifier.example", "http://127.0.0.1:7800", "http://[::1]:7800"} {
		if err := app(func(a *ShadowApp) { a.VerifierURL = url }); err != nil {
			t.Errorf("%s: %v", url, err)
		}
	}
	for _, url := range []string{"http://verifier.example", "http://localhost:7800", "http://10.0.0.1", "verifier.example", "https://u:p@verifier.example", "https://verifier.example?x=1", "https://verifier.example#x", "https://", "ftp://127.0.0.1"} {
		if app(func(a *ShadowApp) { a.VerifierURL = url }) == nil {
			t.Errorf("%s was accepted", url)
		}
	}
	for name, change := range map[string]func(*ShadowApp){
		"no worker":      func(a *ShadowApp) { a.VerifierWorkerID = "" },
		"padded worker":  func(a *ShadowApp) { a.VerifierWorkerID = " v" },
		"any worker":     func(a *ShadowApp) { a.VerifierWorkerID = "*" },
		"worker, no url": func(a *ShadowApp) { a.VerifierURL = "" },
		"nothing to run": func(a *ShadowApp) { a.VerifyCommand = nil },
	} {
		if app(change) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
