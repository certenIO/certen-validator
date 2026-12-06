// Copyright 2026 Certen Protocol

package main

// Kernel intents, V1-only launch (certen-contracts kernel-spec/launch/INTENT_WIRE.md). Off unless KERNEL_V1_SET_FILE
// names a set file. Runs beside the legacy CERTEN_INTENT path and changes none of it: discovery hands it the block
// entries it already read (accumulate.SetKernelEntryTap), and peers reach it on its own route (attest.Endpoint).
//
//	KERNEL_V1_SET_FILE  the V1 set (validators, powers, proofs of possession, verifiers, kernels); checked at load
//	KERNEL_V1_KEY_FILE  this validator's V1 BLS secret (kernelkeygen), mode 0600; absent: certify and record, never
//	                    sign or relay
//
// Each chain's RPC URL comes from the environment variable the set file names for it (rpcEnv); the relaying key is
// the validator's existing ETH_PRIVATE_KEY. Neither value is ever logged.

import (
	"context"
	"crypto/ecdsa"
	"fmt"
	"log"
	"net/http"
	"os"
	"runtime"
	"strings"

	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"

	"github.com/certen/independant-validator/pkg/accumulate"
	"github.com/certen/independant-validator/pkg/config"
	"github.com/certen/independant-validator/pkg/consensus"
	"github.com/certen/independant-validator/pkg/database"
	"github.com/certen/independant-validator/pkg/kernel/attest"
	"github.com/certen/independant-validator/pkg/kernel/intents"
	"github.com/certen/independant-validator/pkg/kernel/outcome"
	"github.com/certen/independant-validator/pkg/kernel/relay"
	"github.com/certen/independant-validator/pkg/kernel/service"
	"github.com/certen/independant-validator/pkg/kernel/v1set"
)

// startKernelIntents wires the kernel-intent pipeline when it is configured. A configured pipeline that cannot start
// is an error (the operator asked for it); an unconfigured one is a no-op.
func startKernelIntents(ctx context.Context, cfg *config.Config, acc *accumulate.LiteClientAdapter, db *database.Client, mux *http.ServeMux) (*service.Service, error) {
	setPath := strings.TrimSpace(os.Getenv("KERNEL_V1_SET_FILE"))
	if setPath == "" {
		log.Println("[KERNEL] kernel intents off (KERNEL_V1_SET_FILE not set)")
		return nil, nil
	}
	set, err := v1set.Load(setPath)
	if err != nil {
		return nil, err
	}
	var signer *attest.Signer
	if keyPath := strings.TrimSpace(os.Getenv("KERNEL_V1_KEY_FILE")); keyPath != "" {
		key, err := v1set.LoadKey(keyPath, v1set.LoadOptions{SkipModeCheck: runtime.GOOS == "windows"})
		if err != nil {
			return nil, err
		}
		if signer, err = attest.NewSigner(set, key, cfg.ValidatorID); err != nil {
			return nil, err
		}
	} else {
		log.Println("[KERNEL] KERNEL_V1_KEY_FILE not set: kernel legs are certified and recorded, never signed or relayed")
	}

	node := intents.NewV3Node(acc.QueryV3)
	observer := &intents.Observer{Node: node, Set: set}
	mnChains, err := kernelMidnight(cfg, set, signer)
	if err != nil {
		return nil, err
	}
	if mnChains != nil {
		observer.Midnight = mnChains // never a typed nil: without Midnight chains the observer ignores Midnight legs
	}
	chains := map[string]service.Chain{}
	var relayKey *ecdsa.PrivateKey
	if signer != nil && cfg.EthPrivateKey != "" {
		if relayKey, err = crypto.HexToECDSA(strings.TrimPrefix(cfg.EthPrivateKey, "0x")); err != nil {
			return nil, fmt.Errorf("kernel relaying key: ETH_PRIVATE_KEY does not parse")
		}
	}
	for id, ch := range set.Chains {
		if ch.RPCEnv == "" {
			continue
		}
		url := strings.TrimSpace(os.Getenv(ch.RPCEnv))
		if url == "" {
			log.Printf("[KERNEL] chain %s: %s is empty; legs on it are certified and attested, not relayed or followed", id, ch.RPCEnv)
			continue
		}
		client, err := ethclient.DialContext(ctx, url)
		if err != nil {
			return nil, fmt.Errorf("kernel chain %s: dial: %w", id, err)
		}
		eth := &relay.Eth{Client: client, ChainID: ch.ChainID}
		if relayKey != nil {
			opts, err := bind.NewKeyedTransactorWithChainID(relayKey, ch.ChainID)
			if err != nil {
				return nil, fmt.Errorf("kernel chain %s: relaying key: %w", id, err)
			}
			eth.From = opts.From
			eth.SignTx = func(tx *types.Transaction) (*types.Transaction, error) { return opts.Signer(opts.From, tx) }
		} else {
			eth.From = common.Address{}
		}
		chains[id] = eth
	}

	var store service.Store
	if db != nil {
		store = &outcome.Repository{DB: db.DB()}
	}
	svc, err := service.New(service.Config{
		Set: set, Observer: observer, Signer: signer, Peers: cfg.AttestationPeers, Store: store, Chains: chains, Midnight: mnChains,
		Roster: consensus.BatchLeaderRoster(), Me: cfg.ValidatorID, Route: node.RoutePartition,
	})
	if err != nil {
		return nil, err
	}
	mux.Handle(attest.Endpoint, &attest.PeerHandler{Certifier: observer, Signer: signer})
	accumulate.SetKernelEntryTap(func(entries []accumulate.BlockEntry) {
		out := make([]intents.Entry, len(entries))
		for i, e := range entries {
			out[i] = intents.Entry{Data: e.Data, Partition: e.Partition, PartitionBlock: e.PartitionBlock}
			if !e.PartitionTime.IsZero() {
				out[i].PartitionTime = e.PartitionTime.Unix()
			}
		}
		svc.OnEntries(out)
	})
	if err := svc.Resume(ctx); err != nil {
		log.Printf("[KERNEL] resume: %v", err)
	}
	go svc.Run(ctx)
	h := set.SetHash()
	log.Printf("[KERNEL] kernel intents on: %d validators (power %d), %d chains, %d Midnight networks (%d read here), %d kernels, set hash %x, signer %v, relaying on %d chains",
		len(set.Validators), set.TotalPower, len(set.Chains), len(set.Midnight), len(mnChains), len(set.Kernels), h[:], signer != nil, len(chains))
	return svc, nil
}
