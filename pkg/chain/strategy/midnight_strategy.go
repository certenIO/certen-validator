// Copyright 2026 Certen Protocol

package strategy

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/certen/independant-validator/pkg/midnight"
)

// ChainPlatformMidnight is Midnight: CERTEN accounts are Compact contracts (midnight/contracts/certen_account.compact)
// that check the validators' JubJub Schnorr quorum themselves; there is no anchor contract.
const ChainPlatformMidnight ChainPlatform = "midnight"

// errMidnightNoAnchor: Midnight has no anchor workflow. The Midnight lane (pkg/execution midnight_lane.go) executes a
// member through its account contract with the validators' signatures; this strategy observes and attests.
var errMidnightNoAnchor = errors.New("midnight has no anchor workflow: members execute through their account contract (pkg/execution midnight lane)")

// MidnightStrategy observes a Midnight network for Phase 7 and Phase 8, from THIS validator's own indexer and node
// (pkg/midnight Observer).
type MidnightStrategy struct {
	config   *ChainConfig
	chainID  int64
	observer *midnight.Observer
	poll     time.Duration
}

// NewMidnightStrategy returns the strategy for one Midnight network.
func NewMidnightStrategy(cfg *ChainConfig, ep midnight.Endpoints) (*MidnightStrategy, error) {
	if cfg == nil || cfg.Platform != ChainPlatformMidnight {
		return nil, errors.New("midnight strategy: config for the midnight platform required")
	}
	id, err := strconv.ParseInt(cfg.ChainID, 10, 64)
	if err != nil || id <= 0 {
		return nil, fmt.Errorf("midnight strategy: chain id %q", cfg.ChainID)
	}
	obs, err := midnight.NewObserver(ep)
	if err != nil {
		return nil, err
	}
	return &MidnightStrategy{config: cfg, chainID: id, observer: obs, poll: 3 * time.Second}, nil
}

// Observer is the strategy's observer (the Midnight lane reads account state through it).
func (s *MidnightStrategy) Observer() *midnight.Observer { return s.observer }

func (s *MidnightStrategy) Platform() ChainPlatform { return ChainPlatformMidnight }
func (s *MidnightStrategy) ChainID() string         { return s.config.ChainID }
func (s *MidnightStrategy) NetworkName() string     { return s.config.NetworkName }
func (s *MidnightStrategy) Config() *ChainConfig    { return s.config }

// GetRequiredConfirmations is 1: a Midnight block is final when the node's finality gadget finalizes it, and the
// observer waits for exactly that, not for a count of blocks.
func (s *MidnightStrategy) GetRequiredConfirmations() int { return 1 }

func (s *MidnightStrategy) CreateAnchor(context.Context, *AnchorRequest) (*AnchorResult, error) {
	return nil, errMidnightNoAnchor
}

func (s *MidnightStrategy) SubmitProof(context.Context, [32]byte, *ProofSubmission) (*AnchorResult, error) {
	return nil, errMidnightNoAnchor
}

func (s *MidnightStrategy) ExecuteWithGovernance(context.Context, [32]byte, *ExecutionParams) (*AnchorResult, error) {
	return nil, errMidnightNoAnchor
}

func (s *MidnightStrategy) EstimateGas(context.Context, *AnchorRequest) (uint64, error) {
	return 0, errMidnightNoAnchor
}

// result maps an observation to the chain-agnostic result. Status 1 is SUCCESS only: a partial success is not the
// account's execute having landed.
func (s *MidnightStrategy) result(obs *midnight.Observation, final bool) *ObservationResult {
	status := uint8(2)
	if obs.Status == "SUCCESS" {
		status = 1
	}
	conf := 0
	if obs.FinalizedHeight >= obs.Height {
		conf = int(obs.FinalizedHeight-obs.Height) + 1
	}
	return &ObservationResult{
		TxHash: obs.TxHash, BlockNumber: obs.Height, BlockHash: obs.BlockHash,
		BlockTimestamp: time.UnixMilli(obs.BlockTimeMillis).UTC(), Status: status,
		Confirmations: conf, RequiredConfirmations: 1, IsFinalized: final,
		ResultHash: obs.ResultHash(), ObservedAt: time.Now().UTC(),
		ChainName: s.config.NetworkName, ChainIDNumeric: s.chainID, Midnight: obs,
	}
}

// GetTransactionReceipt reads the transaction once; IsFinalized says whether its block is final yet.
func (s *MidnightStrategy) GetTransactionReceipt(ctx context.Context, txHash string) (*ObservationResult, error) {
	obs, err := s.observer.Observe(ctx, txHash)
	if errors.Is(err, midnight.ErrNotFinal) {
		return s.result(obs, false), nil
	}
	if err != nil {
		return nil, err
	}
	return s.result(obs, true), nil
}

// ObserveTransaction waits until the transaction's block is finalized (or the context ends).
func (s *MidnightStrategy) ObserveTransaction(ctx context.Context, txHash string) (*ObservationResult, error) {
	for {
		obs, err := s.observer.Observe(ctx, txHash)
		if err == nil {
			return s.result(obs, true), nil
		}
		if !errors.Is(err, midnight.ErrNotFinal) && !errors.Is(err, midnight.ErrNotFound) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("midnight: observing %s: %w (last: %v)", txHash, ctx.Err(), err)
		case <-time.After(s.poll):
		}
	}
}

func (s *MidnightStrategy) ObserveTransactionAsync(ctx context.Context, txHash string,
	onFinalized func(*ObservationResult), onFailed func(error)) error {
	go func() {
		r, err := s.ObserveTransaction(ctx, txHash)
		if err != nil {
			if onFailed != nil {
				onFailed(err)
			}
			return
		}
		if onFinalized != nil {
			onFinalized(r)
		}
	}()
	return nil
}

// GetCurrentBlock is the node's finalized height.
func (s *MidnightStrategy) GetCurrentBlock(ctx context.Context) (uint64, error) {
	h, _, err := s.observer.FinalizedTime(ctx)
	return h, err
}

func (s *MidnightStrategy) HealthCheck(ctx context.Context) error {
	_, _, err := s.observer.FinalizedTime(ctx)
	return err
}
