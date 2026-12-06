package attest

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/certen/independant-validator/pkg/kernel/intents"
)

// Certifier observes a candidate from this validator's own node (intents.Observer.Observe).
type Certifier interface {
	Observe(ctx context.Context, c intents.Candidate) (*intents.Certified, error)
}

// PeerHandler answers peers' requests to sign a leg. It derives the leaf itself and signs only that leaf; it never
// records an outcome from a request (a requester could name a wrong partition block and draw a refusal).
type PeerHandler struct {
	Certifier Certifier
	Signer    *Signer // nil: this validator holds no V1 key and answers no_key
	Timeout   time.Duration

	mu    sync.Mutex
	cache map[[32]byte]cached
}

type cached struct {
	c  *intents.Certified
	at time.Time
}

const peerCacheTTL = 10 * time.Minute

// Handle answers one request.
func (h *PeerHandler) Handle(ctx context.Context, req *Request) *Response {
	resp := &Response{TxHash: req.TxHash, LegIndex: req.LegIndex, SignerIndex: -1}
	if h.Signer == nil {
		resp.Code, resp.Error = CodeNoKey, "this validator holds no kernel V1 key"
		return resp
	}
	resp.SignerIndex = h.Signer.Index
	txHash, err := hex32(req.TxHash)
	if err != nil || req.Principal == "" || req.LegIndex < 0 {
		resp.Code, resp.Error = CodeBadRequest, "txHash, principal and legIndex are required"
		return resp
	}
	theirs, err := hex32(req.Leaf)
	if err != nil {
		resp.Code, resp.Error = CodeBadRequest, "leaf must be 32 bytes of hex"
		return resp
	}
	c, err := h.certified(ctx, intents.Candidate{TxHash: txHash, Principal: req.Principal, Partition: req.Partition,
		PartitionBlock: req.PartitionBlock})
	if err != nil {
		resp.Code, resp.Error = CodeNotReady, err.Error()
		return resp
	}
	if c.Refusal != "" {
		resp.Code, resp.Error = CodeRefused, c.Refusal
		return resp
	}
	for _, l := range c.Legs {
		if l.Index != req.LegIndex {
			continue
		}
		resp.Leaf = hex.EncodeToString(l.Leaf[:])
		if l.State != intents.StateCertifying {
			resp.Code, resp.Error = CodeNotCertified, l.State+": "+l.Reason
			return resp
		}
		if l.Leaf != theirs {
			resp.Code, resp.Error = CodeLeafMismatch, "this validator derived another leaf"
			return resp
		}
		p, err := h.Signer.SignLeg(txHash, l)
		if errors.Is(err, ErrNotInRecord) {
			resp.Code, resp.Error = CodeNoKey, err.Error()
			return resp
		}
		if err != nil {
			resp.Code, resp.Error = CodeNotCertified, err.Error()
			return resp
		}
		return FromPartial(p)
	}
	resp.Code, resp.Error = CodeNotCertified, "no leg with that index for a chain this validator serves"
	return resp
}

func (h *PeerHandler) certified(ctx context.Context, cand intents.Candidate) (*intents.Certified, error) {
	h.mu.Lock()
	if h.cache == nil {
		h.cache = map[[32]byte]cached{}
	}
	for k, v := range h.cache {
		if time.Since(v.at) > peerCacheTTL {
			delete(h.cache, k)
		}
	}
	if v, ok := h.cache[cand.TxHash]; ok && v.c.Refusal == "" {
		h.mu.Unlock()
		return v.c, nil
	}
	h.mu.Unlock()
	c, err := h.Certifier.Observe(ctx, cand)
	if err != nil {
		return nil, err
	}
	// Only a certification is cached; a refusal may come from a wrong partition block in the request.
	if c.Refusal == "" {
		h.mu.Lock()
		h.cache[cand.TxHash] = cached{c: c, at: time.Now()}
		h.mu.Unlock()
	}
	return c, nil
}

// ServeHTTP is the route handler (POST JSON Request, 200 JSON Response; a refusal is a 200 with Code set, as the
// batch attestation routes do).
func (h *PeerHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req Request
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	timeout := h.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	resp := h.Handle(ctx, &req)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// Collect asks every peer to sign the leg and returns their responses (unreachable peers are left out).
func Collect(ctx context.Context, client *http.Client, peers []string, req *Request) []*Response {
	body, err := json.Marshal(req)
	if err != nil {
		return nil
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		out []*Response
	)
	for _, peer := range peers {
		wg.Add(1)
		go func(peer string) {
			defer wg.Done()
			r, err := post(ctx, client, peer+Endpoint, body)
			if err != nil {
				return
			}
			mu.Lock()
			out = append(out, r)
			mu.Unlock()
		}(peer)
	}
	wg.Wait()
	return out
}

func post(ctx context.Context, client *http.Client, url string, body []byte) (*Response, error) {
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	hr.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(hr)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New(resp.Status)
	}
	var r Response
	if err := json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 1<<16)).Decode(&r); err != nil {
		return nil, err
	}
	return &r, nil
}
