package main

// EWA-F74 (R8, twin of certen-sdk packages/verify bindOutcomeBundleId, EWA-F70): the outcome evidence's anchor.bundleId is bound to the chain, on REAL
// data. testdata/ewa_f74 holds the outcome evidence the validators recorded for a real FICTIONAL tokenized-deposit payment on Base Sepolia (DAX gate run 2,
// scene D-01; sha256 c54dc35d940d48c676d5ef0dd5df05c5a8a835db53e21c7222c3924df0c8fb6e uncompressed). Its settled call emits exactly one LeafConsumed of the
// called account whose anchor id (topic 1) is the bundle id the file states. Before this check the Go reader only printed the bundle id, so a file with ONE
// hex digit of it changed built the same leg context.

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
)

const ewaF74BundleID = "0x2723c2455a7235f4c422b3b7ad8bba5dbd35b0ddd0ff34a1fa0a6c3ac16e04da"

func ewaF74Real(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "ewa_f74", "d01-gate-run-2.outcome-evidence.json.gz"))
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// one hex digit of the stated bundle id changed (the recorded tamper of the tcl stranger and of the SDK test)
func ewaF74Tampered(t *testing.T, text string) string {
	t.Helper()
	key := `"bundleId":"` + ewaF74BundleID + `"`
	i := strings.Index(text, key)
	if i < 0 {
		t.Fatal("the real file does not state the expected bundle id")
	}
	at := i + len(`"bundleId":"0x`) + 10
	d := byte('0')
	if text[at] == '0' {
		d = '1'
	}
	return text[:at] + string(d) + text[at+1:]
}

func ewaF74Write(t *testing.T, text string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "outcome.json")
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestOutcomeBundleIDTopicIsTheManifestLeafConsumed(t *testing.T) {
	if got := leafConsumedTopic0.Hex(); got != "0xf65d46899882fe56bab13370dcd464db22e179625c161992c07d962286f7ea73" {
		t.Fatalf("LeafConsumed topic0 %s", got)
	}
}

func TestOutcomeBundleIDRealFileIsBound(t *testing.T) {
	leg, err := settlementFromOutcomeFile(ewaF74Write(t, ewaF74Real(t)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := legContextFromOutcome(leg, nil)
	if err != nil {
		t.Fatalf("the real outcome evidence is refused: %v", err)
	}
	got, err := bindOutcomeBundleID(leg.ev, ctx.Tx, ctx.Receipt.Logs)
	if err != nil || got != "bound" {
		t.Fatalf("bind = %q, %v; want bound", got, err)
	}
}

func TestOutcomeBundleIDTamperIsRefusedByName(t *testing.T) {
	leg, err := settlementFromOutcomeFile(ewaF74Write(t, ewaF74Tampered(t, ewaF74Real(t))))
	if err != nil {
		t.Fatal(err)
	}
	_, err = legContextFromOutcome(leg, nil)
	want := regexp.MustCompile(`^outcome_bundle_id_mismatch: the outcome evidence states anchor\.bundleId 0x[0-9a-f]{64}, and the settled call LeafConsumed names anchor ` + ewaF74BundleID + `$`)
	if err == nil || !want.MatchString(err.Error()) {
		t.Fatalf("err = %v; want outcome_bundle_id_mismatch naming both ids", err)
	}
}

// R8 exact agreement with the SDK reader (outcomefile.ts field()/hash32): an ABSENT member is "anchor.bundleId is missing"; a present one that is not 32 bytes
// of hex (short, or the empty string) is "anchor.bundleId is not 32 bytes of hex".
func TestOutcomeBundleIDMissingOrShortIsRefused(t *testing.T) {
	real := ewaF74Real(t)
	for name, c := range map[string]struct{ text, want string }{
		"missing": {strings.Replace(real, `"bundleId":"`+ewaF74BundleID+`",`, "", 1), "anchor.bundleId is missing"},
		"short":   {strings.Replace(real, ewaF74BundleID, "0x1234", 1), "anchor.bundleId is not 32 bytes of hex"},
		"empty":   {strings.Replace(real, ewaF74BundleID, "", 1), "anchor.bundleId is not 32 bytes of hex"},
	} {
		leg, err := settlementFromOutcomeFile(ewaF74Write(t, c.text))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := legContextFromOutcome(leg, nil); err == nil || err.Error() != c.want {
			t.Fatalf("%s: err = %v; want %q", name, err, c.want)
		}
	}
}

func TestOutcomeBundleIDNoSingleLeafConsumedIsUnbound(t *testing.T) {
	leg, err := settlementFromOutcomeFile(ewaF74Write(t, ewaF74Real(t)))
	if err != nil {
		t.Fatal(err)
	}
	to := common.Address{}
	tx := types.NewTx(&types.LegacyTx{To: &to})
	got, err := bindOutcomeBundleID(leg.ev, tx, nil)
	if err != nil || got != "unbound" {
		t.Fatalf("bind = %q, %v; want unbound", got, err)
	}
}
