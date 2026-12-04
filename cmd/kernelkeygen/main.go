// Command kernelkeygen makes a validator's kernel V1 BLS key (INTENT_WIRE.md section 3, key custody).
//
//	kernelkeygen -out /secure/path/kernel-v1.key [-id validator-3] [-power 1]
//
// It writes a new random secret to -out (which must not exist) with mode 0600 and prints ONLY the public values an
// operator hands over for the set file, as one JSON object: the public key in EIP-2537 G2 encoding and its proof of
// possession in EIP-2537 G1 encoding (plus id and power when given, so the line can be pasted into "validators").
// The secret is never printed, logged or sent. Run it offline; keep the file where the validator's
// KERNEL_V1_KEY_FILE points.
package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/certen/independant-validator/pkg/kernel/kernelsign"
	"github.com/certen/independant-validator/pkg/kernel/v1set"
)

type output struct {
	ID                string `json:"id,omitempty"`
	PublicKey         string `json:"publicKey"`
	ProofOfPossession string `json:"proofOfPossession"`
	Power             uint64 `json:"power,omitempty"`
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "kernelkeygen:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("kernelkeygen", flag.ContinueOnError)
	out := fs.String("out", "", "path of the new secret key file (must not exist; written with mode 0600)")
	id := fs.String("id", "", "validator id, copied into the printed JSON")
	power := fs.Uint64("power", 0, "voting power, copied into the printed JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("-out is required")
	}
	k, err := v1set.GenerateKeyFile(*out)
	if err != nil {
		return err
	}
	pop, err := k.ProofOfPossession()
	if err != nil {
		return err
	}
	pub := k.PublicKey()
	if !v1set.VerifyProofOfPossession(pub, pop) {
		return errors.New("the proof of possession just made does not verify")
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(output{
		ID:                *id,
		PublicKey:         "0x" + hex.EncodeToString(kernelsign.EncodeG2(pub)),
		ProofOfPossession: "0x" + hex.EncodeToString(kernelsign.EncodeG1(pop)),
		Power:             *power,
	})
}
