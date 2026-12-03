// Copyright 2026 Certen Protocol

package midnightlane

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"

	"github.com/certen/independant-validator/pkg/consensus"
	"github.com/certen/independant-validator/pkg/crypto/mnjubjub"
	"github.com/certen/independant-validator/pkg/midnight"
)

// SignPath is the peer endpoint a member's leader asks for signatures over its leaf.
//
// Like the batch attestation request, it carries no member data a peer would rely on: only which member (its intent
// and network) and the leaf the leader computed. The peer rebuilds the member from its OWN queue (its own committed
// round), its own certificate record and its own finalized chain reads, and signs only when its leaf is the leader's.
// A leader that asked for any other leaf gets a refusal, never a signature.
const SignPath = "/api/midnight/sign"

// SignRequest asks a peer to sign a member's leaf.
type SignRequest struct {
	ChainID  int64  `json:"chainId"`
	IntentID string `json:"intentId"`
	Leaf     string `json:"leaf"` // 64 hex
}

// SignResponse is a peer's signature, or its refusal.
type SignResponse struct {
	ValidatorID string `json:"validatorId,omitempty"`
	Signature   string `json:"signature,omitempty"` // midnight.SignatureHex
	Refused     string `json:"refused,omitempty"`
}

// errRefuseSign is a peer's refusal to sign, with its reason.
type errRefuseSign struct{ why string }

func (e *errRefuseSign) Error() string { return e.why }

// signFor is what this validator signs for a member's leaf, or why it will not.
func (l *Lane) signFor(ctx context.Context, req *SignRequest) (mnjubjub.Signature, error) {
	var none mnjubjub.Signature
	want, err := midnight.ParseHex32(req.Leaf)
	if err != nil {
		return none, &errRefuseSign{"malformed leaf"}
	}
	e, ok := l.entryByIntent(req.IntentID, req.ChainID)
	if !ok {
		return none, &errRefuseSign{fmt.Sprintf("intent %s's member on Midnight %d is not queued here", req.IntentID, req.ChainID)}
	}
	l.mu.Lock()
	decided := e.decided
	l.mu.Unlock()
	if decided != "" {
		return none, &errRefuseSign{"the member is already decided here: " + decided}
	}
	v, err := l.evaluate(ctx, e.member)
	if err != nil {
		return none, err
	}
	switch {
	case v.failure != "":
		return none, &errRefuseSign{"the member can never settle: " + v.failure}
	case v.consumed:
		return none, &errRefuseSign{"the member's leaf is already consumed"}
	case v.wait != "":
		return none, &errRefuseSign{"not yet: " + v.wait}
	case v.leaf != want:
		return none, &errRefuseSign{fmt.Sprintf("this validator's leaf for the member is %x, not %x", v.leaf, want)}
	}
	return l.sign(v.leaf)
}

// ServeHTTP serves SignPath.
func (l *Lane) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req SignRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, SignResponse{Refused: "malformed request"})
		return
	}
	sig, err := l.signFor(r.Context(), &req)
	var refusal *errRefuseSign
	switch {
	case errors.As(err, &refusal):
		writeJSON(w, http.StatusConflict, SignResponse{ValidatorID: l.cfg.ValidatorID, Refused: refusal.why})
	case err != nil:
		writeJSON(w, http.StatusServiceUnavailable, SignResponse{ValidatorID: l.cfg.ValidatorID, Refused: "chain read failed: " + err.Error()})
	default:
		writeJSON(w, http.StatusOK, SignResponse{ValidatorID: l.cfg.ValidatorID, Signature: midnight.SignatureHex(sig)})
	}
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("content-type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// collect gathers signatures over the member's leaf: this validator's own, then its peers', each verified against
// its roster key and placed in its roster slot (the account's set is the roster: evaluate checked it).
func (l *Lane) collect(ctx context.Context, m *consensus.MidnightMember, leaf [32]byte) ([midnight.Slots]*mnjubjub.Signature, uint32, error) {
	var sigs [midnight.Slots]*mnjubjub.Signature
	var power uint32
	msg := midnight.Message(leaf)
	place := func(id string, sig mnjubjub.Signature) bool {
		i, e, ok := l.cfg.Roster.Entry(id)
		if !ok || sigs[i] != nil || !mnjubjub.Verify(&e.Key, msg, &sig) {
			return false
		}
		s := sig
		sigs[i] = &s
		power += uint32(e.Power)
		return true
	}
	own, err := l.sign(leaf)
	if err != nil {
		return sigs, 0, err
	}
	if !place(l.cfg.ValidatorID, own) {
		return sigs, 0, errors.New("this validator's own signature does not verify under its roster key")
	}
	l.collectFrom(ctx, SignRequest{ChainID: m.ChainID, IntentID: m.IntentID, Leaf: hex.EncodeToString(leaf[:])}, place)
	return sigs, power, nil
}

// collectFrom asks every peer for its signature over req's leaf and places those that verify.
func (l *Lane) collectFrom(ctx context.Context, req SignRequest, place func(id string, sig mnjubjub.Signature) bool) {
	body, _ := json.Marshal(req)
	client := &http.Client{Timeout: l.cfg.SignTimeout}
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, peer := range l.cfg.Peers {
		wg.Add(1)
		go func(peer string) {
			defer wg.Done()
			rctx, cancel := context.WithTimeout(ctx, l.cfg.SignTimeout)
			defer cancel()
			hr, err := http.NewRequestWithContext(rctx, http.MethodPost, peer+SignPath, bytes.NewReader(body))
			if err != nil {
				return
			}
			hr.Header.Set("content-type", "application/json")
			res, err := client.Do(hr)
			if err != nil {
				l.cfg.Logf("⚠️ [MIDNIGHT-SIGN] %s: unreachable: %v", peer, err)
				return
			}
			defer res.Body.Close()
			var sr SignResponse
			if err := json.NewDecoder(io.LimitReader(res.Body, 8192)).Decode(&sr); err != nil {
				l.cfg.Logf("⚠️ [MIDNIGHT-SIGN] %s: malformed reply (HTTP %d)", peer, res.StatusCode)
				return
			}
			if res.StatusCode != http.StatusOK {
				l.cfg.Logf("⚠️ [MIDNIGHT-SIGN] %s (%s) did not sign intent %s: %s", peer, sr.ValidatorID, req.IntentID, sr.Refused)
				return
			}
			sig, err := midnight.ParseSignatureHex(sr.Signature)
			if err != nil {
				l.cfg.Logf("⚠️ [MIDNIGHT-SIGN] %s: %v", peer, err)
				return
			}
			mu.Lock()
			ok := place(sr.ValidatorID, sig)
			mu.Unlock()
			if !ok {
				l.cfg.Logf("⚠️ [MIDNIGHT-SIGN] %s answered as %q with a signature that is not that validator's over leaf %s",
					peer, sr.ValidatorID, req.Leaf)
			}
		}(peer)
	}
	wg.Wait()
}
