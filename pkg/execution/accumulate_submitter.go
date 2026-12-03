// Copyright 2025 Certen Protocol
//
// AccumulateSubmitter Implementation - Write-back to Accumulate Network
// Per CERTEN_COMPLETE_PROOF_CYCLE_SPEC.md Phase 9
//
// This implements the AccumulateSubmitter interface for submitting
// WriteData transactions back to the Accumulate network using proper
// Accumulate protocol types and binary-encoded signatures.

package execution

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/certen/independant-validator/pkg/accumulate"
	"gitlab.com/accumulatenetwork/accumulate/pkg/types/messaging"
	"gitlab.com/accumulatenetwork/accumulate/pkg/url"
	"gitlab.com/accumulatenetwork/accumulate/protocol"
)

// =============================================================================
// ACCUMULATE SUBMITTER IMPLEMENTATION
// =============================================================================

// AccumulateSubmitterImpl implements AccumulateSubmitter for real Accumulate network interaction
type AccumulateSubmitterImpl struct {
	mu sync.RWMutex

	// Accumulate client for network interaction
	client *accumulate.LiteClientAdapter

	// Signing credentials
	signingKey ed25519.PrivateKey
	publicKey  ed25519.PublicKey

	// Account configuration
	accountURL string // Principal account for write-back (e.g., "acc://certen.acme/proof-results")
	signerURL  string // Key page URL for signing (e.g., "acc://certen.acme/book/1")

	// Nonce and credit management
	nonceTracker  *NonceTracker
	creditChecker *CreditChecker

	// Configuration
	confirmationTimeout time.Duration
	maxRetries          int
	retryDelay          time.Duration

	// Logging
	logger *log.Logger
}

// AccumulateSubmitterConfig contains configuration for AccumulateSubmitter
type AccumulateSubmitterConfig struct {
	// Client configuration
	Client *accumulate.LiteClientAdapter

	// Signing credentials - must be valid Ed25519 key
	PrivateKey ed25519.PrivateKey

	// Account configuration
	AccountURL string // Data account for write-back
	SignerURL  string // Key page URL

	// Timing configuration
	ConfirmationTimeout time.Duration
	MaxRetries          int
	RetryDelay          time.Duration

	// Logger
	Logger *log.Logger
}

// NewAccumulateSubmitter creates a new AccumulateSubmitter implementation
func NewAccumulateSubmitter(cfg *AccumulateSubmitterConfig) (*AccumulateSubmitterImpl, error) {
	if cfg.Client == nil {
		return nil, fmt.Errorf("accumulate client is required")
	}

	if len(cfg.PrivateKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid Ed25519 private key: expected %d bytes, got %d", ed25519.PrivateKeySize, len(cfg.PrivateKey))
	}

	if cfg.AccountURL == "" {
		return nil, fmt.Errorf("account URL is required")
	}

	if cfg.SignerURL == "" {
		return nil, fmt.Errorf("signer URL is required")
	}

	// Extract public key from private key
	publicKey := cfg.PrivateKey.Public().(ed25519.PublicKey)

	// Set defaults
	confirmationTimeout := cfg.ConfirmationTimeout
	if confirmationTimeout == 0 {
		confirmationTimeout = 2 * time.Minute
	}

	maxRetries := cfg.MaxRetries
	if maxRetries == 0 {
		maxRetries = 3
	}

	retryDelay := cfg.RetryDelay
	if retryDelay == 0 {
		retryDelay = 5 * time.Second
	}

	logger := cfg.Logger
	if logger == nil {
		logger = log.New(log.Writer(), "[AccSubmitter] ", log.LstdFlags)
	}

	// Create nonce tracker
	nonceTracker := NewNonceTracker(cfg.SignerURL, cfg.Client, logger)

	// Create credit checker
	creditChecker := NewCreditChecker(cfg.SignerURL, cfg.Client, logger)

	submitter := &AccumulateSubmitterImpl{
		client:              cfg.Client,
		signingKey:          cfg.PrivateKey,
		publicKey:           publicKey,
		accountURL:          cfg.AccountURL,
		signerURL:           cfg.SignerURL,
		nonceTracker:        nonceTracker,
		creditChecker:       creditChecker,
		confirmationTimeout: confirmationTimeout,
		maxRetries:          maxRetries,
		retryDelay:          retryDelay,
		logger:              logger,
	}

	return submitter, nil
}

// ErrWriteBackNotSent: a write-back failed before anything was sent to Accumulate - it is certainly not there
// (RB4-F59). Any other submission error may have reached it.
var ErrWriteBackNotSent = errors.New("write-back not sent")

// SubmitTransaction submits a synthetic transaction to Accumulate
// Returns the transaction hash on success
func (s *AccumulateSubmitterImpl) SubmitTransaction(ctx context.Context, tx *SyntheticTransaction) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.logger.Printf("📤 Submitting WriteData transaction: %s", tx.ToHex())

	// Step 1: Check credit balance
	hasCredits, balance, err := s.creditChecker.HasSufficientCredits(ctx, MinCreditsForWriteData)
	if err != nil {
		return "", fmt.Errorf("%w: failed to check credits: %w", ErrWriteBackNotSent, err)
	}
	if !hasCredits {
		return "", fmt.Errorf("%w: insufficient credits: have %d, need %d", ErrWriteBackNotSent, balance, MinCreditsForWriteData)
	}
	s.logger.Printf("✅ Credit check passed: %d credits available", balance)

	// Step 2: Create the Accumulate Transaction with proper protocol types
	accTx, err := s.createAccumulateTransaction(tx)
	if err != nil {
		return "", fmt.Errorf("%w: failed to create Accumulate transaction: %w", ErrWriteBackNotSent, err)
	}

	// Step 3: Create and sign the signature using proper Accumulate signing
	timestamp := uint64(time.Now().UnixMicro())
	sig, err := s.createAndSignSignature(ctx, accTx, timestamp)
	if err != nil {
		return "", fmt.Errorf("%w: failed to create signature: %w", ErrWriteBackNotSent, err)
	}

	// Step 4: Create the envelope
	envelope := &messaging.Envelope{
		Transaction: []*protocol.Transaction{accTx},
		Signatures:  []protocol.Signature{sig},
	}

	// Step 5: Submit to Accumulate network via JSON-RPC
	txHash, err := s.submitEnvelope(ctx, envelope)
	if err != nil {
		return "", fmt.Errorf("failed to submit envelope: %w", err)
	}

	s.logger.Printf("✅ Transaction submitted: %s", txHash)
	return txHash, nil
}

// SubmitRawWriteData writes arbitrary pre-serialized data entries as a WriteData transaction
// to the submitter's configured account, reusing the same signing/submit path as
// SubmitTransaction. It is intended for lightweight writers (e.g. the block-checkpoint anchor)
// that do not need the full proof-result SyntheticTransaction envelope.
func (s *AccumulateSubmitterImpl) SubmitRawWriteData(ctx context.Context, entries [][]byte) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(entries) == 0 {
		return "", fmt.Errorf("no data entries to write")
	}

	principal, err := url.Parse(s.accountURL)
	if err != nil {
		return "", fmt.Errorf("invalid account URL %q: %w", s.accountURL, err)
	}

	accTx := &protocol.Transaction{
		Header: protocol.TransactionHeader{Principal: principal},
		Body:   &protocol.WriteData{Entry: &protocol.DoubleHashDataEntry{Data: entries}},
	}

	timestamp := uint64(time.Now().UnixMicro())
	sig, err := s.createAndSignSignature(ctx, accTx, timestamp)
	if err != nil {
		return "", fmt.Errorf("failed to sign raw write-data: %w", err)
	}

	envelope := &messaging.Envelope{
		Transaction: []*protocol.Transaction{accTx},
		Signatures:  []protocol.Signature{sig},
	}

	txHash, err := s.submitEnvelope(ctx, envelope)
	if err != nil {
		return "", fmt.Errorf("failed to submit raw write-data: %w", err)
	}
	return txHash, nil
}

// createAccumulateTransaction creates a proper Accumulate protocol Transaction
func (s *AccumulateSubmitterImpl) createAccumulateTransaction(tx *SyntheticTransaction) (*protocol.Transaction, error) {
	// Parse the account URL
	principal, err := url.Parse(s.accountURL)
	if err != nil {
		return nil, fmt.Errorf("invalid account URL: %w", err)
	}

	// Convert CertenDataEntry to Accumulate DoubleHashDataEntry format
	dataEntries := tx.Body.DataEntry.ToDoubleHashFormat()

	// Create the WriteData body with DoubleHashDataEntry
	writeDataBody := &protocol.WriteData{
		Entry: &protocol.DoubleHashDataEntry{
			Data: dataEntries,
		},
	}

	// Create the transaction (initiator will be set when we sign)
	accTx := &protocol.Transaction{
		Header: protocol.TransactionHeader{
			Principal: principal,
		},
		Body: writeDataBody,
	}

	s.logger.Printf("📝 Created WriteData transaction with %d data entries", len(dataEntries))
	return accTx, nil
}

// getKeyPageVersion queries the signer URL to get the current key page version
func (s *AccumulateSubmitterImpl) getKeyPageVersion(ctx context.Context) (uint64, error) {
	// Query the key page to get current version
	version, err := s.client.GetKeyPageVersion(ctx, s.signerURL)
	if err != nil {
		// A guessed version is rejected by the network once the page has changed (every key added or
		// removed bumps it), so the write-back fails here, naming why, rather than there.
		return 0, fmt.Errorf("key page version of %s: %w", s.signerURL, err)
	}
	s.logger.Printf("🔑 Key page version from query: %d", version)
	return version, nil
}

// createAndSignSignature creates and signs an ED25519 signature using Accumulate protocol
func (s *AccumulateSubmitterImpl) createAndSignSignature(ctx context.Context, tx *protocol.Transaction, timestamp uint64) (*protocol.ED25519Signature, error) {
	// Parse the signer URL
	signerURL, err := url.Parse(s.signerURL)
	if err != nil {
		return nil, fmt.Errorf("invalid signer URL: %w", err)
	}

	// Query current key page version - MUST be done before each signature
	keyPageVersion, err := s.getKeyPageVersion(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get key page version: %w", err)
	}

	// Create the signature object (without the actual signature bytes yet)
	sig := &protocol.ED25519Signature{
		PublicKey:     s.publicKey,
		Signer:        signerURL,
		SignerVersion: keyPageVersion,
		Timestamp:     timestamp,
	}

	// Compute the initiator hash from the signature metadata
	// This uses Accumulate's internal Initiator() method which does proper binary encoding
	initiatorHasher, err := sig.Initiator()
	if err != nil {
		return nil, fmt.Errorf("failed to compute initiator: %w", err)
	}
	initiatorHash := initiatorHasher.MerkleHash()

	// Set the transaction's initiator to the signature metadata hash
	copy(tx.Header.Initiator[:], initiatorHash)

	// Get the transaction hash (computed using Accumulate's binary encoding)
	txHash := tx.GetHash()

	// Sign using Accumulate's protocol signing function
	// SignED25519 computes: sign(SHA256(sigMetadataHash + txHash))
	protocol.SignED25519(sig, s.signingKey, nil, txHash)

	// Set the transaction hash in the signature
	sig.TransactionHash = *(*[32]byte)(txHash)

	s.logger.Printf("🔐 Signed transaction with ED25519 (initiator: %x...)", initiatorHash[:8])
	return sig, nil
}

// submitEnvelope submits the envelope to Accumulate via JSON-RPC
func (s *AccumulateSubmitterImpl) submitEnvelope(ctx context.Context, envelope *messaging.Envelope) (string, error) {
	// Build the submission in the exact format expected by Accumulate V3 API
	// Format: { "transaction": [...], "signatures": [...] }
	// This matches the JS SDK's client.submit() format

	// Convert transactions to the expected format
	txArray := make([]interface{}, 0, len(envelope.Transaction))
	for _, tx := range envelope.Transaction {
		txJSON, err := json.Marshal(tx)
		if err != nil {
			return "", fmt.Errorf("failed to marshal transaction: %w", err)
		}
		var txMap map[string]interface{}
		if err := json.Unmarshal(txJSON, &txMap); err != nil {
			return "", fmt.Errorf("failed to unmarshal transaction: %w", err)
		}
		txArray = append(txArray, txMap)
	}

	// Convert signatures to the expected format
	sigArray := make([]interface{}, 0, len(envelope.Signatures))
	for _, sig := range envelope.Signatures {
		sigJSON, err := json.Marshal(sig)
		if err != nil {
			return "", fmt.Errorf("failed to marshal signature: %w", err)
		}
		var sigMap map[string]interface{}
		if err := json.Unmarshal(sigJSON, &sigMap); err != nil {
			return "", fmt.Errorf("failed to unmarshal signature: %w", err)
		}
		sigArray = append(sigArray, sigMap)
	}

	// Build the submission request directly (not wrapped in "envelope")
	submission := map[string]interface{}{
		"transaction": txArray,
		"signatures":  sigArray,
	}

	submissionJSON, _ := json.MarshalIndent(submission, "", "  ")
	s.logger.Printf("🔍 [V3-SUBMIT] Submitting to Accumulate:\n%s", string(submissionJSON))

	// Submit using the client's SubmitDirect method
	txHash, err := s.client.SubmitDirect(ctx, submission)
	if err != nil {
		return "", fmt.Errorf("failed to submit to network: %w", err)
	}

	return txHash, nil
}

// GetTransactionStatus queries the status of a submitted transaction
func (s *AccumulateSubmitterImpl) GetTransactionStatus(ctx context.Context, txHash string) (string, error) {
	s.logger.Printf("🔍 Checking transaction status: %s", txHash)

	// Query transaction status from Accumulate
	status, err := s.client.GetTransactionStatus(ctx, txHash)
	if err != nil {
		return "", fmt.Errorf("failed to get transaction status: %w", err)
	}

	// Map Accumulate status to our standard status strings
	switch status {
	case "pending":
		return "pending", nil
	case "delivered":
		return "confirmed", nil
	case "failed":
		return "failed", nil
	default:
		return status, nil
	}
}

// =============================================================================
// DATA ENTRY FORMAT CONVERSION
// =============================================================================

// ToDoubleHashFormat converts CertenDataEntry to Accumulate's DoubleHashDataEntry format
// Returns [][]byte where each entry is the raw bytes of the data in "key=value" format
// This is the COMPREHENSIVE format with all proof data for independent verification
func (e *CertenDataEntry) ToDoubleHashFormat() [][]byte {
	entries := make([][]byte, 0, 51)

	// Helper to create labeled entries
	labeled := func(key, value string) []byte {
		return []byte(fmt.Sprintf("%s=%s", key, value))
	}

	// ==========================================================================
	// ENTRY IDENTIFICATION (Entries 0-2)
	// ==========================================================================
	// Version bump for multi-leg intents
	version := e.Version
	if e.LegCount > 1 {
		version = "2.1"
	}
	entries = append(entries, labeled("entry_type", e.EntryType))   // 0
	entries = append(entries, labeled("version", version))          // 1
	entries = append(entries, labeled("format", "certen_proof_v2")) // 2

	// ==========================================================================
	// INTENT REFERENCE (Entries 3-6)
	// ==========================================================================
	entries = append(entries, labeled("intent_id", e.IntentID))                          // 3
	entries = append(entries, labeled("intent_hash", e.IntentHash))                      // 4
	entries = append(entries, labeled("intent_tx_hash", e.IntentTxHash))                 // 5
	entries = append(entries, labeled("intent_block", fmt.Sprintf("%d", e.IntentBlock))) // 6

	// ==========================================================================
	// EXECUTION COMMITMENT (Entries 7-12)
	// ==========================================================================
	entries = append(entries, labeled("operation_id", e.OperationID))           // 7
	entries = append(entries, labeled("bundle_id", e.BundleID))                 // 8
	entries = append(entries, labeled("commitment_hash", e.CommitmentHash))     // 9
	entries = append(entries, labeled("anchor_contract", e.AnchorContract))     // 10
	entries = append(entries, labeled("function_selector", e.FunctionSelector)) // 11
	entries = append(entries, labeled("expected_value", e.ExpectedValue))       // 12

	// ==========================================================================
	// 3-STEP TRANSACTION DETAILS (Entries 13-21)
	// ==========================================================================
	entries = append(entries, labeled("step1_selector", e.Step1Selector))        // 13
	entries = append(entries, labeled("step1_contract", e.Step1Contract))        // 14
	entries = append(entries, labeled("step1_intent_hash", e.Step1IntentHash))   // 15
	entries = append(entries, labeled("step2_selector", e.Step2Selector))        // 16
	entries = append(entries, labeled("step2_contract", e.Step2Contract))        // 17
	entries = append(entries, labeled("step3_selector", e.Step3Selector))        // 18
	entries = append(entries, labeled("step3_contract", e.Step3Contract))        // 19
	entries = append(entries, labeled("step3_final_target", e.Step3FinalTarget)) // 20
	entries = append(entries, labeled("step3_final_value", e.Step3FinalValue))   // 21

	// ==========================================================================
	// ACTUAL EXECUTION RESULT (Entries 22-29)
	// ==========================================================================
	entries = append(entries, labeled("chain_name", e.ChainName))                        // 22
	entries = append(entries, labeled("chain_id", fmt.Sprintf("%d", e.ChainID)))         // 23
	entries = append(entries, labeled("tx_hash", e.TxHash))                              // 24
	entries = append(entries, labeled("block_number", fmt.Sprintf("%d", e.BlockNumber))) // 25
	entries = append(entries, labeled("block_hash", e.BlockHash))                        // 26
	entries = append(entries, labeled("success", fmt.Sprintf("%t", e.Success)))          // 27
	entries = append(entries, labeled("gas_used", fmt.Sprintf("%d", e.GasUsed)))         // 28
	entries = append(entries, labeled("tx_from", e.TxFrom))                              // 29

	// ==========================================================================
	// EVENT VERIFICATION (Entries 30-33)
	// ==========================================================================
	entries = append(entries, labeled("events_hash", e.EventsHash))                            // 30
	entries = append(entries, labeled("event_count", fmt.Sprintf("%d", e.EventCount)))         // 31
	entries = append(entries, labeled("transfer_executed_hash", e.TransferExecutedHash))       // 32
	entries = append(entries, labeled("events_verified", fmt.Sprintf("%t", e.EventsVerified))) // 33

	// ==========================================================================
	// STATE BINDING (Entries 34-36)
	// ==========================================================================
	entries = append(entries, labeled("state_root", e.StateRoot))               // 34
	entries = append(entries, labeled("receipts_root", e.ReceiptsRoot))         // 35
	entries = append(entries, labeled("transactions_root", e.TransactionsRoot)) // 36

	// ==========================================================================
	// GOVERNANCE PROOF (Entries 37-40)
	// ==========================================================================
	entries = append(entries, labeled("validator_count", fmt.Sprintf("%d", e.ValidatorCount))) // 37
	entries = append(entries, labeled("signed_power", e.SignedPower))                          // 38
	entries = append(entries, labeled("governance_proof_ref", e.GovernanceProofRef))           // 39
	entries = append(entries, labeled("threshold_met", fmt.Sprintf("%t", e.ThresholdMet)))     // 40

	// ==========================================================================
	// AUDIT REFERENCES (Entries 41-44)
	// ==========================================================================
	entries = append(entries, labeled("proof_artifact_id", e.ProofArtifactID))                 // 41
	entries = append(entries, labeled("anchor_proof_hash", e.AnchorProofHash))                 // 42
	entries = append(entries, labeled("previous_result_hash", e.PreviousResultHash))           // 43
	entries = append(entries, labeled("sequence_number", fmt.Sprintf("%d", e.SequenceNumber))) // 44

	// ==========================================================================
	// RESULT HASHES (Entries 45-47)
	// ==========================================================================
	entries = append(entries, labeled("result_hash", e.ResultHash))          // 45
	entries = append(entries, labeled("proof_cycle_hash", e.ProofCycleHash)) // 46
	schemaVersion := "2.0"
	if e.LegCount > 1 {
		schemaVersion = "2.1"
	}
	entries = append(entries, labeled("schema_version", schemaVersion)) // 47

	// ==========================================================================
	// FINALIZATION (Entries 48-50)
	// ==========================================================================
	entries = append(entries, labeled("confirmation_blocks", fmt.Sprintf("%d", e.ConfirmationBlocks))) // 48
	entries = append(entries, labeled("timestamp", fmt.Sprintf("%d", e.Timestamp)))                    // 49
	entries = append(entries, labeled("finalized_at", fmt.Sprintf("%d", e.FinalizedAt)))               // 50

	// ==========================================================================
	// MULTI-LEG PROOF DATA (Entries 51+ for multi-leg intents)
	// ==========================================================================
	if e.LegCount > 1 {
		entries = append(entries, labeled("leg_count", fmt.Sprintf("%d", e.LegCount)))
		entries = append(entries, labeled("multi_leg_result_hash", e.MultiLegResultHash))

		for i, leg := range e.LegProofs {
			prefix := fmt.Sprintf("leg_%d", i)
			entries = append(entries, labeled(prefix+"_chain_name", leg.ChainName))
			entries = append(entries, labeled(prefix+"_chain_id", fmt.Sprintf("%d", leg.ChainID)))
			entries = append(entries, labeled(prefix+"_tx_hash", leg.TxHash))
			entries = append(entries, labeled(prefix+"_block_number", fmt.Sprintf("%d", leg.BlockNumber)))
			entries = append(entries, labeled(prefix+"_block_hash", leg.BlockHash))
			entries = append(entries, labeled(prefix+"_success", fmt.Sprintf("%t", leg.Success)))
			entries = append(entries, labeled(prefix+"_gas_used", fmt.Sprintf("%d", leg.GasUsed)))
			entries = append(entries, labeled(prefix+"_events_hash", leg.EventsHash))
			entries = append(entries, labeled(prefix+"_event_count", fmt.Sprintf("%d", leg.EventCount)))
		}
	}

	// SEC-14: the VERIFIABLE quorum aggregate, APPENDED at the end so the fixed positional
	// layout (entries 0-50 and the multi-leg block) stays backward-compatible. These are
	// key=value like every other entry, so consumers locate them by key. Writing them lets a
	// consumer independently verify the >=2/3 BLS aggregate against the validator set instead
	// of trusting the self-reported threshold_met boolean.
	entries = append(entries, labeled("aggregate_signature", e.AggregateSignature))
	entries = append(entries, labeled("attestation_message_hash", e.AttestationMessageHash))
	entries = append(entries, labeled("validator_set_root", e.ValidatorSetRoot))
	entries = append(entries, labeled("attestation_snapshot_id", e.AttestationSnapshotID))
	entries = append(entries, labeled("validator_bitfield", e.ValidatorBitfield))
	entries = append(entries, labeled("total_power", e.TotalPower))
	entries = append(entries, labeled("threshold_numerator", fmt.Sprintf("%d", e.ThresholdNumerator)))
	entries = append(entries, labeled("threshold_denominator", fmt.Sprintf("%d", e.ThresholdDenominator)))

	// RB5-F18: the settlement's inclusion verdicts, computed from its verified trie proofs (ExternalChainProofSummary).
	// They were computed into the transaction body, which is never written, so no write-back stated them. They close
	// the always-present block above; the blocks below are present only when set and are located by key, as every
	// appended entry is.
	entries = append(entries, labeled("tx_inclusion_proof_valid", fmt.Sprintf("%t", e.TxInclusionProofValid)))
	entries = append(entries, labeled("receipt_inclusion_proof_valid", fmt.Sprintf("%t", e.ReceiptInclusionProofValid)))

	// OUTCOME - appended after every positional entry, and only when set, so a settlement's record is
	// unchanged. A member that never settled says so, with why (RB3-F49).
	if e.Outcome != "" {
		entries = append(entries, labeled("outcome", e.Outcome))
		entries = append(entries, labeled("outcome_reason", e.OutcomeReason))
	}

	// RB5-F14: what the SEC-14 fields are checked WITH, appended after everything else so no existing entry moves.
	// With them the quorum is verifiable from this entry alone (VerifyWriteBackQuorum); a write-back without them
	// predates RB5-F14 and states its quorum without the means to check it.
	if e.SignatureScheme != "" {
		entries = append(entries, labeled("attestation_message", e.AttestationMessage))
		entries = append(entries, labeled("validator_set", e.ValidatorSet))
		entries = append(entries, labeled("snapshot_block", fmt.Sprintf("%d", e.SnapshotBlock)))
		entries = append(entries, labeled("min_validators", fmt.Sprintf("%d", e.MinValidators)))
		entries = append(entries, labeled("signature_scheme", e.SignatureScheme))
		entries = append(entries, labeled("attestation_domain", e.AttestationDomain))
	}

	// MIDNIGHT SETTLEMENT - appended after everything else, and only on a Midnight member's settlement record, so no
	// existing entry moves: the one call it was settled by (its account's execute), and the leaf that call consumed.
	if e.MidnightAccount != "" {
		entries = append(entries, labeled("midnight_account", e.MidnightAccount))
		entries = append(entries, labeled("midnight_entry_point", e.MidnightEntryPoint))
		entries = append(entries, labeled("midnight_leaf", e.MidnightLeaf))
		entries = append(entries, labeled("midnight_block_time", fmt.Sprintf("%d", e.MidnightBlockTime)))
	}

	return entries
}

// ToAccumulateFormat converts CertenDataEntry to hex-encoded strings (for compatibility)
// This is the legacy format - prefer ToDoubleHashFormat for new code
func (e *CertenDataEntry) ToAccumulateFormat() []string {
	rawEntries := e.ToDoubleHashFormat()
	hexEntries := make([]string, len(rawEntries))
	for i, entry := range rawEntries {
		hexEntries[i] = hex.EncodeToString(entry)
	}
	return hexEntries
}

// =============================================================================
// HELPER FUNCTIONS
// =============================================================================

// GetAccountURL returns the account URL for write-back
func (s *AccumulateSubmitterImpl) GetAccountURL() string {
	return s.accountURL
}

// GetPublicKey returns the public key used for signing
func (s *AccumulateSubmitterImpl) GetPublicKey() ed25519.PublicKey {
	return s.publicKey
}

// GetPublicKeyHex returns the hex-encoded public key
func (s *AccumulateSubmitterImpl) GetPublicKeyHex() string {
	return hex.EncodeToString(s.publicKey)
}
