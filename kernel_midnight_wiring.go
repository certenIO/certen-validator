// Copyright 2026 Certen Protocol

package main

// Midnight networks of the kernel V1 set (MIDNIGHT-KERNEL.md 4). For each network the set file lists, the kernel
// pipeline reads the network from this validator's own indexer and node and relays through its submitter, with the
// same environment the Midnight lane uses (midnight_wiring.go):
//
//	CERTEN_MIDNIGHT_<ID>_INDEXER_URL, CERTEN_MIDNIGHT_<ID>_NODE_URL    required to serve the network (else its legs are
//	                                                                   ignored: never certified without the genuineness read)
//	CERTEN_MIDNIGHT_<ID>_SUBMITTER_URL, CERTEN_MIDNIGHT_<ID>_SUBMITTER_SECRET   optional: without them legs are certified,
//	                                                                   signed and followed, never relayed from here
//
// Before its first read a network must pass the lane's check: the node serves the genesis this build pins, and the
// submitter (when configured) serves this chain. The validator's Midnight key is the lane's (MIDNIGHT_KEY_PATH /
// MIDNIGHT_KEY_SEED); it signs a network's legs only when it is the key of its slot in that network's record.

import (
	"context"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"

	"github.com/certen/independant-validator/pkg/config"
	"github.com/certen/independant-validator/pkg/kernel/attest"
	"github.com/certen/independant-validator/pkg/kernel/mnkernel"
	"github.com/certen/independant-validator/pkg/kernel/v1set"
	"github.com/certen/independant-validator/pkg/midnight"
	"github.com/certen/independant-validator/pkg/supportedchains"
)

// kernelMidnight builds the Midnight chains of the set and gives the signer its Midnight key. It returns nil when the
// set lists no Midnight network or none is configured here.
func kernelMidnight(cfg *config.Config, set *v1set.Set, signer *attest.Signer) (mnkernel.Chains, error) {
	if len(set.Midnight) == 0 {
		return nil, nil
	}
	chains := mnkernel.Chains{}
	for _, n := range set.Midnight {
		id := n.ChainID.Int64()
		c, _ := supportedchains.LookupMidnight(id)
		indexer := strings.TrimSpace(os.Getenv(midnightEnv(id, "INDEXER_URL")))
		node := strings.TrimSpace(os.Getenv(midnightEnv(id, "NODE_URL")))
		if indexer == "" || node == "" {
			log.Printf("[KERNEL] Midnight %d: %s or %s is not set; its legs are ignored here", id, midnightEnv(id, "INDEXER_URL"), midnightEnv(id, "NODE_URL"))
			continue
		}
		obs, err := midnight.NewObserver(midnight.Endpoints{Indexer: indexer, Node: node})
		if err != nil {
			return nil, fmt.Errorf("kernel Midnight %d: %w", id, err)
		}
		var sub *midnight.Submitter
		subURL := strings.TrimSpace(os.Getenv(midnightEnv(id, "SUBMITTER_URL")))
		if secret := os.Getenv(midnightEnv(id, "SUBMITTER_SECRET")); subURL != "" && secret != "" {
			if sub, err = midnight.NewSubmitter(subURL, []byte(secret)); err != nil {
				return nil, fmt.Errorf("kernel Midnight %d: %w", id, err)
			}
		}
		want, pinned, err := c.PinnedGenesis()
		if err != nil {
			return nil, err
		}
		view := &mnkernel.ObserverView{O: obs, ChainID: uint64(id), Check: kernelMidnightCheck(id, obs, sub, want, pinned)}
		ch := &mnkernel.Chain{ChainID: uint64(id), View: view}
		if sub != nil && signer != nil {
			ch.Relay = sub
		}
		chains[uint64(id)] = ch
		log.Printf("[KERNEL] Midnight %s (%d): record %x (threshold %d), relaying %v", c.Name, id, n.RecordID[:8], n.Record.Threshold, ch.Relay != nil)
	}
	if len(chains) == 0 {
		return nil, nil
	}
	if signer != nil {
		key, err := midnightKey(cfg)
		if err != nil {
			return nil, fmt.Errorf("kernel Midnight key: %w", err)
		}
		if err := signer.WithMidnight(key); err != nil {
			pk := key.PublicKey()
			return nil, fmt.Errorf("%w (this validator's Midnight public key is %s)", err, midnight.PointHex(pk))
		}
	}
	return chains, nil
}

// kernelMidnightCheck: the node serves the pinned genesis, the indexer and node agree, and the submitter (if any)
// serves this chain.
func kernelMidnightCheck(id int64, obs *midnight.Observer, sub *midnight.Submitter, wantGenesis string, pinned bool) func(context.Context) error {
	return func(ctx context.Context) error {
		if pinned {
			got, err := obs.Genesis(ctx)
			if err != nil {
				return fmt.Errorf("reading its genesis: %w", err)
			}
			if "0x"+got != wantGenesis {
				return fmt.Errorf("the node serves genesis 0x%s, this build pins %s", got, wantGenesis)
			}
		}
		if _, err := obs.FinalizedHead(ctx); err != nil {
			return err
		}
		if sub != nil {
			h, err := sub.Health(ctx)
			if err != nil {
				return fmt.Errorf("submitter: %w", err)
			}
			if h.ChainID != strconv.FormatInt(id, 10) {
				return fmt.Errorf("the submitter serves chain %s", h.ChainID)
			}
		}
		return nil
	}
}
