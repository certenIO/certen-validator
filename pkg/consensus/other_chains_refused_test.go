package consensus

import (
	"errors"
	"strings"
	"testing"
)

// The settings the seven validators ran with until they were stopped on 2026-12-26 (CERTEN_SETTLEMENT_CHAINS, read from
// all seven containers).
const chainsAtTheStop = "11155111,84532,421614,2017"

// otherChains are the twelve networks for which this repository holds code or settings and on which CERTEN executes
// nothing (VR C13 WP5). A network without a numeric id of its own is tried with the one the old code gave it
// (pkg/execution getNetworkName), and Sui and Cardano, which had none, without: a leg has no other way to name them.
var otherChains = []struct {
	name string
	id   int64
}{
	{"solana-devnet", 103}, {"near-testnet", 398}, {"aptos-testnet", 2}, {"sui-testnet", 0}, {"cardano-preview", 0},
	{"ton-testnet", -3}, {"tron-shasta", 2494104990}, {"optimism-sepolia", 11155420}, {"bsc-testnet", 97},
	{"moonbase-alpha", 1287}, {"polygon-amoy", 80002}, {"hedera-testnet", 296},
}

// VR C13-A5: one intent for each of the twelve other networks, against the rules every validator applied before it queued
// or sent anything. Each is refused by name; the refusal is logged, so that a run of this test is the record.
func TestOneIntentOnEachOtherChainIsRefused(t *testing.T) {
	t.Setenv("CERTEN_SETTLEMENT_CHAINS", chainsAtTheStop)
	leg := func(name string, id int64) map[string]interface{} {
		l := chainLeg(id, id)
		l["chain"] = name
		return l
	}
	for _, c := range otherChains {
		t.Run(c.name, func(t *testing.T) {
			err := CheckIntentTargetChains(pinIntent(t, leg(c.name, c.id)))
			if !errors.Is(err, ErrUnsupportedTargetChain) {
				t.Fatalf("not refused: %v", err)
			}
			want := "CERTEN executes only on ethereum-sepolia (11155111), base-sepolia (84532), arbitrum-sepolia (421614), telcoin-adiri (2017)"
			if c.id == 0 {
				want = "leg 0 names no chain ID"
			}
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("refused for another reason: %v", err)
			}
			t.Logf("REFUSED %s (chain id %d): %v", c.name, c.id, err)
			// Beside a leg that is served, it still refuses the whole intent.
			if err := CheckIntentTargetChains(pinIntent(t, leg("base-sepolia", 84532), leg(c.name, c.id))); !errors.Is(err, ErrUnsupportedTargetChain) {
				t.Fatalf("admitted beside a served leg: %v", err)
			}
		})
	}
	// The near miss: the same intent on each network that was served passes.
	for _, id := range []int64{11155111, 84532, 421614, 2017} {
		if err := CheckIntentTargetChains(pinIntent(t, leg("a served network", id))); err != nil {
			t.Fatalf("served chain %d refused: %v", id, err)
		}
	}
}
