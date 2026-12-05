// Copyright 2026 Certen Protocol

package midnight

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/certen/independant-validator/pkg/crypto/mnjubjub"
)

// The submitter is the validator's sidecar on Midnight's official SDK (midnight repo, submitter/): it builds, proves,
// pays for (DUST) and submits account transactions. It is trusted with nothing: the account contract checks every
// signature, and everything the submitter reports is re-read by the validator from its own indexer and node
// (Observer) before anything relies on it.
//
// Requests carry `x-certen-midnight-auth: t=<unix ms>,v1=<hex>`, HMAC-SHA256 under the shared secret over
// "<t>\n<METHOD>\n<path>\n" followed by the exact body bytes (submitter/src/auth.mjs).

const authHeader = "x-certen-midnight-auth"

// ErrRefused is the account contract refusing the call while it was built (a failed assert): it can never succeed as
// asked. Reason carries the contract's own message.
type ErrRefused struct{ Reason string }

func (e *ErrRefused) Error() string { return "refused by the account contract: " + e.Reason }

// Submitter is the client for one submitter.
type Submitter struct {
	base   string
	secret []byte
	http   *http.Client
	now    func() time.Time
}

// NewSubmitter returns a client for the submitter at baseURL. The secret must be at least 32 bytes.
func NewSubmitter(baseURL string, secret []byte) (*Submitter, error) {
	if len(secret) < 32 {
		return nil, errors.New("midnight submitter: the shared secret must be at least 32 bytes")
	}
	return &Submitter{
		base: strings.TrimRight(baseURL, "/"), secret: secret,
		// Deploy proves several transactions; execute about 30 s on a local network.
		http: &http.Client{Timeout: 15 * time.Minute}, now: time.Now,
	}, nil
}

// Health is what GET /v1/health reports.
type Health struct {
	Network string `json:"network"`
	ChainID string `json:"chainId"`
	Wallet  string `json:"wallet"`
}

// TxResult is a finalized transaction as the submitter reports it; Observer re-reads it.
type TxResult struct {
	TxHash      string `json:"txHash"`
	BlockHeight uint64 `json:"blockHeight"`
	BlockHash   string `json:"blockHash"`
}

// Deployed is a deployed account as the submitter reports it; CheckAccount re-reads it.
type Deployed struct {
	Address      string `json:"address"`
	DeployTxHash string `json:"deployTxHash"`
	BlockHeight  uint64 `json:"blockHeight"`
}

// AccountInit is a new account's identity and validator set.
type AccountInit struct {
	ChainID       uint64
	ADIHash       [32]byte
	GoverningBook [32]byte
	Set           ValidatorSet
}

// ValidatorSet is an account's validator set: Slots keys (unused slots are the identity point with power 0).
type ValidatorSet struct {
	Keys      [Slots]mnjubjub.Point
	Powers    [Slots]uint16
	Threshold uint32
}

type wirePoint struct {
	X string `json:"x"`
	Y string `json:"y"`
}

type wireSig struct {
	Announcement wirePoint `json:"announcement"`
	Response     string    `json:"response"`
}

func pointWire(p mnjubjub.Point) wirePoint {
	return wirePoint{X: p.X.Text(16), Y: p.Y.Text(16)}
}

func setWire(s ValidatorSet) map[string]any {
	keys := make([]wirePoint, Slots)
	powers := make([]string, Slots)
	for i := 0; i < Slots; i++ {
		keys[i] = pointWire(s.Keys[i])
		powers[i] = strconv.FormatUint(uint64(s.Powers[i]), 10)
	}
	return map[string]any{"validators": keys, "powers": powers, "threshold": strconv.FormatUint(uint64(s.Threshold), 10)}
}

func sigsWire(sigs [Slots]*mnjubjub.Signature) []*wireSig {
	out := make([]*wireSig, Slots)
	for i, s := range sigs {
		if s != nil {
			out[i] = &wireSig{Announcement: pointWire(s.Announcement), Response: s.Response.Text(16)}
		}
	}
	return out
}

// Health asks the submitter which network and wallet it serves.
func (s *Submitter) Health(ctx context.Context) (*Health, error) {
	var h Health
	return &h, s.do(ctx, http.MethodGet, "/v1/health", nil, &h)
}

// Deploy deploys an immutable account.
func (s *Submitter) Deploy(ctx context.Context, a AccountInit) (*Deployed, error) {
	body := setWire(a.Set)
	body["chainId"] = strconv.FormatUint(a.ChainID, 10)
	body["adiHash"] = hex.EncodeToString(a.ADIHash[:])
	body["governingBook"] = hex.EncodeToString(a.GoverningBook[:])
	var d Deployed
	return &d, s.do(ctx, http.MethodPost, "/v1/accounts", body, &d)
}

// Execute relays one quorum-signed transfer. t.Account names the account; sigs[i] is slot i's signature or nil.
func (s *Submitter) Execute(ctx context.Context, t *Transfer, sigs [Slots]*mnjubjub.Signature) (*TxResult, error) {
	if t.Amount == nil {
		return nil, errAmount
	}
	kind := "user"
	if t.Recipient.Contract {
		kind = "contract"
	}
	body := map[string]any{
		"transfer": map[string]string{
			"operationId": hex.EncodeToString(t.OperationID[:]), "authorityBook": hex.EncodeToString(t.AuthorityBook[:]),
			"authorityPage": strconv.FormatUint(t.AuthorityPage, 10), "color": hex.EncodeToString(t.Color[:]),
			"amount": t.Amount.String(), "recipientKind": kind, "recipient": hex.EncodeToString(t.Recipient.Address[:]),
			"notBefore": strconv.FormatUint(t.NotBefore, 10), "notAfter": strconv.FormatUint(t.NotAfter, 10),
		},
		"signatures": sigsWire(sigs),
	}
	var r TxResult
	return &r, s.do(ctx, http.MethodPost, "/v1/accounts/"+hex.EncodeToString(t.Account[:])+"/execute", body, &r)
}

// ExecuteShielded relays one quorum-signed shielded transfer (t.Shielded set): the submitter pays the coin and encrypts
// it to the recipient's encryption key, the one the leaf binds.
func (s *Submitter) ExecuteShielded(ctx context.Context, t *Transfer, sigs [Slots]*mnjubjub.Signature) (*TxResult, error) {
	st, err := t.Shield()
	if err != nil {
		return nil, err
	}
	if _, err := st.Leaf(); err != nil {
		return nil, err
	}
	body := map[string]any{
		"transfer": map[string]string{
			"operationId": hex.EncodeToString(t.OperationID[:]), "authorityBook": hex.EncodeToString(t.AuthorityBook[:]),
			"authorityPage": strconv.FormatUint(t.AuthorityPage, 10), "color": hex.EncodeToString(t.Color[:]),
			"amount": t.Amount.String(), "recipientCoinKey": hex.EncodeToString(st.Recipient.CoinKey[:]),
			"recipientEncryptionKey": hex.EncodeToString(st.Recipient.EncryptionKey[:]),
			"notBefore":              strconv.FormatUint(t.NotBefore, 10), "notAfter": strconv.FormatUint(t.NotAfter, 10),
		},
		"signatures": sigsWire(sigs),
	}
	var r TxResult
	return &r, s.do(ctx, http.MethodPost, "/v1/accounts/"+hex.EncodeToString(t.Account[:])+"/execute-shielded", body, &r)
}

// DepositShielded funds an account with a shielded token from the submitter's own wallet (operations and tests).
func (s *Submitter) DepositShielded(ctx context.Context, account, color [32]byte, amount uint64) (*TxResult, error) {
	body := map[string]string{"color": hex.EncodeToString(color[:]), "amount": strconv.FormatUint(amount, 10)}
	var r TxResult
	return &r, s.do(ctx, http.MethodPost, "/v1/accounts/"+hex.EncodeToString(account[:])+"/deposit-shielded", body, &r)
}

// Rotate moves one account to the next set the current quorum signed (Rotation.Digest).
func (s *Submitter) Rotate(ctx context.Context, account [32]byte, next ValidatorSet, sigs [Slots]*mnjubjub.Signature) (*TxResult, error) {
	body := setWire(next)
	body["signatures"] = sigsWire(sigs)
	var r TxResult
	return &r, s.do(ctx, http.MethodPost, "/v1/accounts/"+hex.EncodeToString(account[:])+"/rotate", body, &r)
}

// Deposit funds an account from the submitter's own wallet (operations and tests; users fund accounts themselves).
func (s *Submitter) Deposit(ctx context.Context, account, color [32]byte, amount uint64) (*TxResult, error) {
	body := map[string]string{"color": hex.EncodeToString(color[:]), "amount": strconv.FormatUint(amount, 10)}
	var r TxResult
	return &r, s.do(ctx, http.MethodPost, "/v1/accounts/"+hex.EncodeToString(account[:])+"/deposit", body, &r)
}

// Sign computes the authentication header value for a request (exported for tests of both sides).
func (s *Submitter) Sign(method, path string, body []byte, at time.Time) string {
	t := strconv.FormatInt(at.UnixMilli(), 10)
	m := hmac.New(sha256.New, s.secret)
	m.Write([]byte(t + "\n" + method + "\n" + path + "\n"))
	m.Write(body)
	return "t=" + t + ",v1=" + hex.EncodeToString(m.Sum(nil))
}

func (s *Submitter) do(ctx context.Context, method, path string, body any, out any) error {
	var raw []byte
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, s.base+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set(authHeader, s.Sign(method, path, raw, s.now()))
	if body != nil {
		req.Header.Set("content-type", "application/json")
	}
	res, err := s.http.Do(req)
	if err != nil {
		return fmt.Errorf("midnight submitter %s %s: %w", method, path, err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return err
	}
	switch res.StatusCode {
	case http.StatusOK:
		return json.Unmarshal(data, out)
	case http.StatusUnprocessableEntity:
		var e struct{ Reason string }
		_ = json.Unmarshal(data, &e)
		return &ErrRefused{Reason: e.Reason}
	default:
		return fmt.Errorf("midnight submitter %s %s: HTTP %d: %s", method, path, res.StatusCode, strings.TrimSpace(string(data)))
	}
}
