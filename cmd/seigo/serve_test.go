package main

import "testing"

func TestServeRejectsIncompleteSecureConfiguration(t *testing.T) {
	for _, args := range [][]string{
		{"--tls-cert", "missing.pem"},
		{"--tls-key", "missing.pem"},
		{"--mtls-client-ca", "missing.pem"},
		{"--require-dpop"},
		{"--mtls-operators", "spiffe://test/operator"},
	} {
		t.Run(args[0], func(t *testing.T) {
			if got := cmdServe(args); got != 2 {
				t.Fatalf("exit %d, want 2", got)
			}
		})
	}
}
