// Copyright 2026 Certen Protocol

package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/certen/independant-validator/pkg/config"
	"github.com/certen/independant-validator/pkg/consensus"
	"github.com/certen/independant-validator/pkg/execution"
	"github.com/certen/independant-validator/pkg/midnight"
	"github.com/certen/independant-validator/pkg/midnightlane"
	"github.com/certen/independant-validator/pkg/strategy"
	"github.com/certen/independant-validator/pkg/supportedchains"
)

// =============================================================================
// Midnight
// =============================================================================
//
// Midnight networks are enabled by CERTEN_MIDNIGHT_CHAINS (supportedchains.MidnightEnabledEnv); none by default, and a
// validator with none configures nothing here. Each enabled network needs, by its chain id <ID>:
//
//	CERTEN_MIDNIGHT_<ID>_INDEXER_URL       this validator's own Midnight indexer (GraphQL, .../api/v4/graphql)
//	CERTEN_MIDNIGHT_<ID>_NODE_URL          this validator's own Midnight node (JSON-RPC over HTTP)
//	CERTEN_MIDNIGHT_<ID>_SUBMITTER_URL     its submitter sidecar (midnight repo, submitter/)
//	CERTEN_MIDNIGHT_<ID>_SUBMITTER_SECRET  the sidecar's shared secret (at least 32 characters)
//
// and, once for all networks, the roster (midnightlane.RosterEnv). The validator's JubJub key is MIDNIGHT_KEY_PATH
// (default data/midnight_key_<id>.hex), derived on first start from MIDNIGHT_KEY_SEED (hex) or else the BLS key's
// secret. Every one of these is refused at boot by name when missing or wrong: a validator that could not observe,
// sign or relay on an enabled network would refuse its members at random.

// midnightLaneForHTTP publishes the lane to main()'s HTTP mux, which is built before the validator starts.
var midnightLaneForHTTP atomic.Pointer[midnightlane.Lane]

// serveMidnightSign is the peer signing endpoint (midnightlane.SignPath).
func serveMidnightSign(w http.ResponseWriter, r *http.Request) {
	l := midnightLaneForHTTP.Load()
	if l == nil {
		http.Error(w, `{"refused":"this validator settles on no Midnight network"}`, http.StatusServiceUnavailable)
		return
	}
	l.ServeHTTP(w, r)
}

// midnightWiring is what the validator's Midnight networks need from the rest of the start.
type midnightWiring struct {
	lane      *midnightlane.Lane
	endpoints []strategy.MidnightEndpoint
}

func midnightEnv(id int64, suffix string) string {
	return "CERTEN_MIDNIGHT_" + strconv.FormatInt(id, 10) + "_" + suffix
}

func requiredEnv(name string) (string, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return "", fmt.Errorf("%s is not set", name)
	}
	return v, nil
}

// midnightKey loads or first derives this validator's JubJub key.
func midnightKey(cfg *config.Config) (*midnight.Key, error) {
	path := os.Getenv("MIDNIGHT_KEY_PATH")
	if path == "" {
		path = filepath.Join("data", fmt.Sprintf("midnight_key_%s.hex", cfg.ValidatorID))
	}
	var secret []byte
	if raw := strings.TrimPrefix(strings.TrimSpace(os.Getenv("MIDNIGHT_KEY_SEED")), "0x"); raw != "" {
		b, err := hex.DecodeString(raw)
		if err != nil {
			return nil, fmt.Errorf("MIDNIGHT_KEY_SEED is not hex: %w", err)
		}
		secret = b
	} else {
		b, err := blsKeySecret(cfg)
		if err != nil {
			return nil, fmt.Errorf("no Midnight key secret (MIDNIGHT_KEY_SEED unset): %w", err)
		}
		secret = b
	}
	return midnight.InitializeValidatorKey(cfg.ValidatorID, path, secret)
}

// wireMidnight builds the Midnight lane for the enabled networks and wires it into consensus. It returns nil when no
// Midnight network is enabled.
func wireMidnight(ctx context.Context, cfg *config.Config, validator *consensus.BFTValidator, certs midnightlane.Certificates) (*midnightWiring, error) {
	enabled, err := supportedchains.MidnightEnabledFromEnv()
	if err != nil {
		return nil, err
	}
	if len(enabled) == 0 {
		return nil, nil
	}
	roster, err := midnightlane.RosterFromEnv()
	if err != nil {
		return nil, err
	}
	key, err := midnightKey(cfg)
	if err != nil {
		return nil, err
	}
	if err := roster.CheckOwnKey(cfg.ValidatorID, key); err != nil {
		pk := key.PublicKey()
		return nil, fmt.Errorf("%w (this validator's Midnight public key is %s)", err, midnight.PointHex(pk))
	}
	w := &midnightWiring{}
	networks := map[int64]*midnightlane.Network{}
	for _, id := range enabled {
		c, _ := supportedchains.LookupMidnight(id)
		var ep midnight.Endpoints
		if ep.Indexer, err = requiredEnv(midnightEnv(id, "INDEXER_URL")); err != nil {
			return nil, err
		}
		if ep.Node, err = requiredEnv(midnightEnv(id, "NODE_URL")); err != nil {
			return nil, err
		}
		subURL, err := requiredEnv(midnightEnv(id, "SUBMITTER_URL"))
		if err != nil {
			return nil, err
		}
		secret, err := requiredEnv(midnightEnv(id, "SUBMITTER_SECRET"))
		if err != nil {
			return nil, err
		}
		obs, err := midnight.NewObserver(ep)
		if err != nil {
			return nil, fmt.Errorf("Midnight %d: %w", id, err)
		}
		sub, err := midnight.NewSubmitter(subURL, []byte(secret))
		if err != nil {
			return nil, fmt.Errorf("Midnight %d: %w", id, err)
		}
		want, pinned, perr := c.PinnedGenesis()
		if perr != nil {
			return nil, perr
		}
		networks[id] = &midnightlane.Network{ChainID: id, Observer: obs, Submitter: sub,
			Check: midnightNetworkCheck(id, c.Name, obs, sub, subURL, want, pinned)}
		w.endpoints = append(w.endpoints, strategy.MidnightEndpoint{ChainID: id, Endpoints: ep})
	}
	store := os.Getenv("MIDNIGHT_LANE_STORE")
	if store == "" {
		dir := cfg.DataDir
		if dir == "" {
			dir = "./data"
		}
		store = filepath.Join(dir, "midnight_lane.json")
	}
	lane, err := midnightlane.New(midnightlane.Config{
		ValidatorID: cfg.ValidatorID, Key: key, Roster: roster, Networks: networks, Certs: certs,
		Peers: execution.BatchAttestationPeersFromEnv(), StorePath: store, Codec: consensus.PendingAttestationCodec{},
		Attest: validator.RunMidnightMemberAttestation, Logf: log.Printf,
	})
	if err != nil {
		return nil, err
	}
	w.lane = lane
	validator.SetMidnightLane(lane)
	pk := key.PublicKey()
	log.Printf("🌘 [MIDNIGHT] lane ready on %v: %d validators, threshold %d, this validator's key %s (each network opens once its endpoints are checked)",
		enabled, len(roster.Entries), roster.Threshold, midnight.PointHex(pk))
	return w, nil
}

// midnightNetworkCheck is the lane's Check for one network (midnightlane.Network.Check): the node serves the genesis this
// build settles on, the indexer and the node agree on the finalized chain, and the submitter serves this chain. A
// different genesis or chain is ErrMisconfigured; anything out of reach (a submitter still syncing its wallet, an
// indexer down) is an outage the lane retries.
func midnightNetworkCheck(id int64, name string, obs *midnight.Observer, sub *midnight.Submitter, subURL, wantGenesis string,
	pinned bool) func(context.Context) error {
	return func(ctx context.Context) error {
		if pinned {
			got, err := obs.Genesis(ctx)
			if err != nil {
				return fmt.Errorf("reading its genesis: %w", err)
			}
			if "0x"+got != wantGenesis {
				return fmt.Errorf("%w: the node serves genesis 0x%s, this build settles on %s", midnightlane.ErrMisconfigured, got, wantGenesis)
			}
		}
		if _, err := obs.FinalizedHead(ctx); err != nil {
			return fmt.Errorf("its indexer and node cannot be read together: %w", err)
		}
		h, err := sub.Health(ctx)
		if err != nil {
			return fmt.Errorf("submitter %s: %w", subURL, err)
		}
		if h.ChainID != strconv.FormatInt(id, 10) {
			return fmt.Errorf("%w: submitter %s serves chain %s", midnightlane.ErrMisconfigured, subURL, h.ChainID)
		}
		log.Printf("🌘 [MIDNIGHT] %s (%d): indexer and node agree, submitter %s on network %s", name, id, subURL, h.Network)
		return nil
	}
}

// midnightSettlementsOf is the lane as the proof cycle uses it; a nil interface when no Midnight network is enabled
// (never a typed nil, which would read as configured).
func midnightSettlementsOf(w *midnightWiring) execution.MidnightSettlements {
	if w == nil {
		return nil
	}
	return w.lane
}
