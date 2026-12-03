// Copyright 2026 Certen Protocol

package midnight

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/certen/independant-validator/pkg/crypto/mnjubjub"
)

var testSecret = []byte(strings.Repeat("s", 40))

// The same header the submitter's JavaScript computes (submitter/src/auth.mjs sign, same inputs).
func TestAuthHeaderMatchesTheSubmitter(t *testing.T) {
	s, _ := NewSubmitter("http://x", testSecret)
	got := s.Sign("POST", "/v1/accounts/"+strings.Repeat("ee", 32)+"/execute", []byte(`{"x":1}`), time.UnixMilli(1764720000123))
	want := "t=1764720000123,v1=4d00331308cc938a8cfed850c191f34996fef074109fed5d3720e14b1629b087"
	if got != want {
		t.Fatalf("header %s, submitter computes %s", got, want)
	}
	if _, err := NewSubmitter("http://x", []byte("short")); err == nil {
		t.Fatal("a short secret was accepted")
	}
}

func TestExecuteSendsTheTransferAndSlotsAndMapsReplies(t *testing.T) {
	k, _ := DeriveKey("validator-1", secret)
	var seen map[string]any
	var path string
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s, _ := NewSubmitter("http://x", testSecret)
		hdr := r.Header.Get(authHeader)
		at := strings.TrimPrefix(strings.Split(hdr, ",")[0], "t=")
		ms, _ := new(big.Int).SetString(at, 10)
		if hdr != s.Sign(r.Method, r.URL.Path, body, time.UnixMilli(ms.Int64())) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		path = r.URL.Path
		_ = json.Unmarshal(body, &seen)
		w.WriteHeader(status)
		switch status {
		case http.StatusOK:
			w.Write([]byte(`{"txHash":"ab","blockHeight":7,"blockHash":"cd"}`))
		case http.StatusUnprocessableEntity:
			w.Write([]byte(`{"error":"refused by the account contract","reason":"leaf already consumed"}`))
		default:
			w.Write([]byte(`{"error":"submission failed"}`))
		}
	}))
	defer srv.Close()
	c, _ := NewSubmitter(srv.URL, testSecret)

	tr := &Transfer{Amount: big.NewInt(1250000), AuthorityPage: 1, NotBefore: 100, NotAfter: 200, Recipient: Recipient{Contract: true}}
	tr.Account[0] = 0xee
	var leaf [32]byte
	rand.Read(leaf[:])
	sig, _ := k.Sign(rand.Reader, leaf)
	var sigs [Slots]*mnjubjub.Signature
	sigs[2] = &sig
	res, err := c.Execute(context.Background(), tr, sigs)
	if err != nil || res.TxHash != "ab" || res.BlockHeight != 7 {
		t.Fatalf("execute: %+v %v", res, err)
	}
	if !strings.HasPrefix(path, "/v1/accounts/ee00") || !strings.HasSuffix(path, "/execute") {
		t.Fatalf("path %s", path)
	}
	wireSigs := seen["signatures"].([]any)
	if len(wireSigs) != Slots || wireSigs[0] != nil || wireSigs[2] == nil {
		t.Fatalf("signature slots: %v", wireSigs)
	}
	wt := seen["transfer"].(map[string]any)
	if wt["amount"] != "1250000" || wt["recipientKind"] != "contract" || wt["authorityPage"] != "1" {
		t.Fatalf("transfer: %v", wt)
	}

	status = http.StatusUnprocessableEntity
	var refused *ErrRefused
	if _, err := c.Execute(context.Background(), tr, sigs); !errors.As(err, &refused) || refused.Reason != "leaf already consumed" {
		t.Fatalf("refusal: %v", err)
	}
	status = http.StatusBadGateway
	if _, err := c.Execute(context.Background(), tr, sigs); err == nil || errors.As(err, &refused) {
		t.Fatalf("failure: %v", err)
	}
}
