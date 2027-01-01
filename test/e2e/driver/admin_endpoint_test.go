package main

import "testing"

func TestResolveAdminTarget(t *testing.T) {
	t.Setenv("E2E_ADMIN_ENDPOINT", "")

	h, sec, err := resolveAdminTarget("127.0.0.1:9001", true, "")
	if err != nil || h != "127.0.0.1:9001" || !sec {
		t.Fatalf("fallback to S3 host failed: %s %v %v", h, sec, err)
	}

	h, sec, err = resolveAdminTarget("127.0.0.1:9001", true, "https://127.0.0.1:9101/")
	if err != nil || h != "127.0.0.1:9101" || !sec {
		t.Fatalf("URL admin override failed: %s %v %v", h, sec, err)
	}

	h, sec, err = resolveAdminTarget("127.0.0.1:9001", true, "127.0.0.1:9102")
	if err != nil || h != "127.0.0.1:9102" || !sec {
		t.Fatalf("host:port override inherits secure failed: %s %v %v", h, sec, err)
	}

	t.Setenv("E2E_ADMIN_ENDPOINT", "http://127.0.0.1:9103")
	h, sec, err = resolveAdminTarget("127.0.0.1:9001", false, "")
	if err != nil || h != "127.0.0.1:9103" || sec {
		t.Fatalf("env E2E_ADMIN_ENDPOINT override failed: %s %v %v", h, sec, err)
	}

	if _, _, err := resolveAdminTarget("127.0.0.1:9001", true, "ftp://bad"); err == nil {
		t.Fatal("expected invalid scheme to fail")
	}
}
