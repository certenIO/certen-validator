// Copyright 2026 Certen Protocol

package main

import (
	"fmt"
	"io"

	"github.com/certen/independant-validator/pkg/config"
	"github.com/certen/independant-validator/pkg/midnight"
)

// runMidnightPubkey is `validator midnight-pubkey`: it loads, or first derives and saves, this validator's Midnight
// JubJub key exactly as the validator does at start (midnightKey: MIDNIGHT_KEY_PATH, from MIDNIGHT_KEY_SEED or else the
// BLS key's secret), and prints only this validator's CERTEN_MIDNIGHT_VALIDATORS entry, "id:pubkey:1". The roster lists
// every validator's entry, and a validator enabled on a Midnight network refuses to start when its own key is not in
// it, so the entries are collected with this command before Midnight is enabled. Nothing secret is printed.
func runMidnightPubkey(args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "usage: validator midnight-pubkey")
		return 2
	}
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(stderr, "midnight-pubkey: loading the configuration: %v\n", err)
		return 1
	}
	line, err := midnightRosterEntry(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "midnight-pubkey: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, line)
	return 0
}

// midnightRosterEntry is this validator's roster entry, at power 1.
func midnightRosterEntry(cfg *config.Config) (string, error) {
	if cfg.ValidatorID == "" {
		return "", fmt.Errorf("no validator id (VALIDATOR_ID)")
	}
	key, err := midnightKey(cfg)
	if err != nil {
		return "", err
	}
	pk := key.PublicKey()
	return fmt.Sprintf("%s:%s:1", cfg.ValidatorID, midnight.PointHex(pk)), nil
}
