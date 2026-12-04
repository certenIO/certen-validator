// Copyright 2026 Certen Protocol

package main

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/certen/independant-validator/pkg/config"
	"github.com/certen/independant-validator/pkg/kernel/attest"
)

func TestKernelIntentsOffWithoutSetFile(t *testing.T) {
	t.Setenv("KERNEL_V1_SET_FILE", "")
	mux := http.NewServeMux()
	svc, err := startKernelIntents(context.Background(), &config.Config{}, nil, nil, mux)
	if err != nil || svc != nil {
		t.Fatalf("unconfigured kernel intents started: %v", err)
	}
	if _, pattern := mux.Handler(&http.Request{Method: http.MethodPost, URL: mustURL(t, attest.Endpoint)}); pattern != "" {
		t.Fatal("the kernel route was registered while kernel intents are off")
	}
}

func TestKernelIntentsRefuseABadSetFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "set.json")
	if err := os.WriteFile(p, []byte(`{"network":"0x00"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KERNEL_V1_SET_FILE", p)
	if _, err := startKernelIntents(context.Background(), &config.Config{}, nil, nil, http.NewServeMux()); err == nil {
		t.Fatal("a bad set file started kernel intents")
	}
}

func mustURL(t *testing.T, path string) *url.URL {
	t.Helper()
	u, err := url.Parse("http://validator" + path)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
