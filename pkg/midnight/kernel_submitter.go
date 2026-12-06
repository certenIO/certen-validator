// Copyright 2026 Certen Protocol

package midnight

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"

	"github.com/certen/independant-validator/pkg/crypto/mnjubjub"
)

// The submitter's kernel routes (midnight repo, submitter/; MIDNIGHT-KERNEL.md 4.3). The submitter proves and submits;
// the kernel checks every signature, and the validator reads every outcome back from its own indexer.
//
//	POST /v1/kernels                    deploy: {chainId, principal, control, launch: [record...]} -> Deployed
//	POST /v1/kernels/<address>/execute  {leg..., payment, slot, signatures} -> TxResult
//	POST /v1/kernels/<address>/control  {leg..., ops, added, salt, slot, signatures} -> TxResult
//	POST /v1/kernels/<address>/deposit  {color, amount} -> TxResult (unshielded, from the submitter's wallet)
//
// leg... is derivationVersion, payloadHash, txHash, notBefore, notAfter, afterTx. A record is {validators, powers,
// threshold} as the account routes write a validator set. Numbers are decimal strings, bytes lowercase hex.

// KernelCall is one signed leg as the kernel's execute or control takes it.
type KernelCall struct {
	Address           [32]byte
	Kind              uint8
	DerivationVersion uint32
	PayloadHash       [32]byte
	TxHash            [32]byte
	NotBefore         uint64
	NotAfter          uint64
	AfterTx           [32]byte
	Payload           *KernelPayload
	Slot              int
	Sigs              [Slots]*mnjubjub.Signature
}

func recordWire(r VerifierRecord) map[string]any {
	return setWire(ValidatorSet{Keys: r.Keys, Powers: r.Powers, Threshold: r.Threshold})
}

func hex32s(b [32]byte) string { return hex.EncodeToString(b[:]) }

// Body is the request body of the call (exported for the submitter's tests of both sides).
func (c *KernelCall) Body() (string, map[string]any, error) {
	if c.Payload == nil || c.Payload.Kind != c.Kind || c.Payload.Address != c.Address || c.Slot < 0 || c.Slot >= KernelVerifiers {
		return "", nil, errors.New("midnight kernel call: payload, kind, address or slot do not agree")
	}
	body := map[string]any{
		"derivationVersion": strconv.FormatUint(uint64(c.DerivationVersion), 10), "payloadHash": hex32s(c.PayloadHash),
		"txHash": hex32s(c.TxHash), "notBefore": strconv.FormatUint(c.NotBefore, 10), "notAfter": strconv.FormatUint(c.NotAfter, 10),
		"afterTx": hex32s(c.AfterTx), "slot": strconv.Itoa(c.Slot), "signatures": sigsWire(c.Sigs),
	}
	if c.Kind == KindExecute {
		p := c.Payload.Payment
		if p == nil || p.Amount == nil {
			return "", nil, errAmount
		}
		kind := "user"
		if p.Recipient.Contract {
			kind = "contract"
		}
		body["payment"] = map[string]string{
			"tag": strconv.Itoa(int(p.Tag)), "color": hex32s(p.Color), "amount": p.Amount.String(), "recipientKind": kind,
			"recipient": hex32s(p.Recipient.Address), "coinKey": hex32s(p.CoinKey), "encKey": hex32s(p.EncKey),
		}
		return "execute", body, nil
	}
	ops := make([]map[string]string, KernelOps)
	for i, o := range c.Payload.Control.Ops {
		ops[i] = map[string]string{"op": strconv.Itoa(int(o.Op)), "id": hex32s(o.ID)}
	}
	body["ops"] = ops
	body["added"] = recordWire(c.Payload.Added)
	body["salt"] = hex32s(c.Payload.Control.Salt)
	return "control", body, nil
}

// KernelCall relays one signed leg.
func (s *Submitter) KernelCall(ctx context.Context, c KernelCall) (*TxResult, error) {
	entry, body, err := c.Body()
	if err != nil {
		return nil, err
	}
	var r TxResult
	return &r, s.do(ctx, http.MethodPost, "/v1/kernels/"+hex32s(c.Address)+"/"+entry, body, &r)
}

// KernelInit is a new kernel: its network, its two data accounts' ids, and its launch records (one to four).
type KernelInit struct {
	ChainID   uint64
	Principal [32]byte
	Control   [32]byte
	Launch    []VerifierRecord
}

// DeployKernel deploys an immutable kernel (no maintenance committee). The address it reports is checked by the caller
// with DecodeGenuineKernel before anything relies on it.
func (s *Submitter) DeployKernel(ctx context.Context, k KernelInit) (*Deployed, error) {
	if len(k.Launch) == 0 || len(k.Launch) > KernelVerifiers {
		return nil, errors.New("midnight kernel: one to four launch records")
	}
	launch := make([]map[string]any, len(k.Launch))
	for i, r := range k.Launch {
		launch[i] = recordWire(r)
	}
	body := map[string]any{"chainId": strconv.FormatUint(k.ChainID, 10), "principal": hex32s(k.Principal),
		"control": hex32s(k.Control), "launch": launch}
	var d Deployed
	return &d, s.do(ctx, http.MethodPost, "/v1/kernels", body, &d)
}

// DepositToKernel funds a kernel from the submitter's own wallet (unshielded; operations and tests).
func (s *Submitter) DepositToKernel(ctx context.Context, kernel, color [32]byte, amount uint64) (*TxResult, error) {
	body := map[string]string{"color": hex32s(color), "amount": strconv.FormatUint(amount, 10)}
	var r TxResult
	return &r, s.do(ctx, http.MethodPost, "/v1/kernels/"+hex32s(kernel)+"/deposit", body, &r)
}
