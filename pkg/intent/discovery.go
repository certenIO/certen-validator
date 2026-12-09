// Copyright 2025 Certen Protocol
//
// Intent Discovery Service - Monitor Accumulate blocks for CERTEN_INTENT transactions
// Discovers intent transactions and triggers validator consensus for processing
//
// PHASE 5 UPDATE: Intents are now routed to the batch system based on proofClass:
//   - on_demand → OnDemandHandler.ProcessTransaction (immediate anchoring)
//   - on_cadence → BatchCollector.AddOnCadenceTransaction (batched anchoring)
// This ensures PostgreSQL persistence, CertenAnchorProof assembly, and confirmation tracking.

package intent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/certen/independant-validator/pkg/entitlement"
	"github.com/certen/independant-validator/pkg/envvar"
	"io"
	"log"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/certen/independant-validator/accumulate-lite-client-2/liteclient/proof/govvote"
	"github.com/certen/independant-validator/pkg/accumulate"
	"github.com/certen/independant-validator/pkg/commitment"
	"github.com/certen/independant-validator/pkg/consensus"
	"github.com/certen/independant-validator/pkg/database"
	"github.com/certen/independant-validator/pkg/proof"
	proofv2 "github.com/certen/independant-validator/pkg/proof/v2"
)

// BFTConsensusProtocol interface for direct BFT consensus operations (to avoid import cycle)
// Per Golden Spec: Only the canonical method is supported - deprecated methods removed
type BFTConsensusProtocol interface {
	// ExecuteCanonicalIntentWithBFTConsensus is the ONLY supported method for BFT consensus.
	// It requires proper CertenIntent (canonical 4-blob structure) and CertenProof from the lite client.
	// Legacy methods with raw parameters violate the Golden Spec and have been removed.
	ExecuteCanonicalIntentWithBFTConsensus(ctx context.Context, certenIntent *consensus.CertenIntent, certenProof *proof.CertenProof, blockHeight uint64) error
}

// bftConsensusWithOutcome is the OPTIONAL extension a consensus implementation may
// offer: the same execution, plus the settlement outcome it always knew.
//
// STAGE 1. The error-only method above answers "did CONSENSUS commit", and this
// package was reading that answer as though it also covered the target-chain
// write. It does not, and the gap is measurable: on 2026-08-25 an intent was
// logged as "processed successfully and marked complete" fifty-one seconds before
// its transaction actually confirmed.
//
// A separate interface rather than a second method on BFTConsensusProtocol so
// that nothing implementing the original contract has to change to compile. Type
// asserted at the call site; absence just means the caller cannot distinguish
// pending from confirmed and must not claim either.
type bftConsensusWithOutcome interface {
	ExecuteCanonicalIntentWithOutcome(ctx context.Context, certenIntent *consensus.CertenIntent, certenProof *proof.CertenProof, blockHeight uint64) (consensus.TargetChainOutcome, error)
}

// executeCanonical runs the intent through consensus and reports what is known
// about the target-chain settlement.
//
// When the implementation does not offer the outcome, pending is returned — never
// confirmed. Assuming success from a missing signal is the whole family of bug
// this stage is closing.
func (id *IntentDiscovery) executeCanonical(
	ctx context.Context,
	intent *CertenIntent,
	certenProof *proof.CertenProof,
	blockHeight uint64,
) (consensus.TargetChainOutcome, error) {
	// The BFT stage is where v1's vote evidence for the intent comes into being: it sets certenProof.GovVoteEvidence once the G1 proof is
	// complete, before the block is signed and broadcast. So this is the first moment the shadow's page cross-check (v1's replayed pages
	// against v2's captured pages, PROOF_V2 section 11) has anything to compare, and it is asked here for the single- and the multi-leg
	// path alike, whatever the stage returns afterwards: the comparison does not depend on the settlement.
	defer id.crossCheckV1Pages(intent.IntentID, certenProof)
	if withOutcome, ok := id.bftConsensus.(bftConsensusWithOutcome); ok {
		return withOutcome.ExecuteCanonicalIntentWithOutcome(
			ctx, (*consensus.CertenIntent)(intent), certenProof, blockHeight)
	}
	err := id.bftConsensus.ExecuteCanonicalIntentWithBFTConsensus(
		ctx, (*consensus.CertenIntent)(intent), certenProof, blockHeight)
	if err != nil {
		return consensus.TargetChainFailed, err
	}
	return consensus.TargetChainPending, nil
}

const (
	CERTEN_INTENT_MEMO    = "CERTEN_INTENT"
	MAX_CONCURRENT_BLOCKS = 2000 // Job-channel BUFFER, not concurrency — see DefaultBlockWorkers

	// DefaultBlockWorkers is how many blocks are scanned concurrently.
	//
	// Raised from a hardcoded 3 on 2026-08-05. Each worker is blocked on a single
	// SearchCertenTransactions round trip (~675ms measured), so throughput is linear in this
	// number and costs no CPU — 3 workers gave 267 blocks/min, which needed roughly an hour to
	// clear that day's ~12,500-block backlog while the chain kept producing.
	//
	// 12 is deliberately moderate rather than maximal: the ceiling is what the Accumulate
	// endpoint will serve, not what this process can spawn, and a validator fleet of seven all
	// scanning hard is 7x whatever is set here. Raise via BLOCK_WORKERS after watching the
	// endpoint, not on principle.
	DefaultBlockWorkers = 12
	INTENT_BATCH_SIZE   = 5

	// DefaultIntentWorkers is the number of intents this validator processes at once. A block job used to process the
	// intents it found itself, one after another, and held its block worker for all of them: an intent takes minutes
	// (the production first intent of 2026-10-18 took six), the watermark could not pass the block, and a few such
	// blocks held every worker. A block job now only finds the intents, records their lifecycle rows and hands each to
	// these workers (handOffIntent); the same number as the block workers keeps the most intents processed at once what
	// it always was.
	DefaultIntentWorkers = 12

	// intentQueueDepth is how many handed-off intents wait for an intent worker. A full queue makes the block job wait
	// for room (handOffIntent) - the hold is then the queue's, and loud - and never drops the intent.
	intentQueueDepth = 256
)

// IntentDiscoveryConfig contains configuration for intent discovery
type IntentDiscoveryConfig struct {
	BlockPollInterval time.Duration `json:"block_poll_interval"`
	BFTTimeout        time.Duration `json:"bft_timeout"`
	// MaxConcurrentBlocks sizes the block job CHANNEL BUFFER. It does NOT bound concurrency
	// despite the name — see BlockWorkers, which does.
	MaxConcurrentBlocks int `json:"max_concurrent_blocks"`

	// BlockWorkers is the number of goroutines draining the block queue, and therefore the
	// actual scan throughput: each worker does one SearchCertenTransactions round trip per
	// block, ~675ms measured, so rate ≈ BlockWorkers / 0.675 blocks per second.
	//
	// Zero means DefaultBlockWorkers.
	BlockWorkers    int    `json:"block_workers"`
	IntentBatchSize int    `json:"intent_batch_size"`
	MinStartHeight  uint64 `json:"min_start_height"` // Minimum starting height fallback

	// IntentWorkers is the number of goroutines processing the intents block jobs hand off; zero means the same number as
	// BlockWorkers when that is set (the most intents processed at once is then what BLOCK_WORKERS has always set), else
	// DefaultIntentWorkers.
	IntentWorkers int `json:"intent_workers"`

	// on_demand consensus-bound proof retry policy.
	// on_demand (financial) intents REQUIRE the L1-L3 consensus-bound chained proof and
	// must never silently downgrade to a basic account proof. The dominant failure mode is
	// benign DN-anchoring latency / transient DN-BVN CometBFT RPC blips, so a failed chained
	// proof is retried — first in-line (absorbs the common few-second anchoring lag without
	// holding state), then off the block-worker critical path via a decoupled retry queue.
	ChainedProofInlineRetries   int           `json:"chained_proof_inline_retries"`   // in-line attempts per pass (on_demand only)
	ChainedProofInlineBackoff   time.Duration `json:"chained_proof_inline_backoff"`   // base in-line backoff (exponential, capped)
	ChainedProofRequeueAttempts int           `json:"chained_proof_requeue_attempts"` // decoupled requeue attempts before terminal fail
	ChainedProofRequeueBackoff  time.Duration `json:"chained_proof_requeue_backoff"`  // base requeue backoff (exponential, capped 5m)
}

// errChainedProofUnavailable marks a RETRYABLE failure to build the consensus-bound L1-L3
// chained proof for an on_demand intent (typically DN-anchoring latency or a transient
// DN/BVN CometBFT RPC blip). It is returned BEFORE any execution/anchor side effect, so the
// intent is safely requeued with backoff. See processIntent.
var errChainedProofUnavailable = errors.New("consensus-bound chained proof unavailable (retryable)")

// errChainedProofTerminal marks a NON-retryable inability to build the chained proof for an
// on_demand intent (no real proof builder configured, or the intent lacks a txHash/partition).
// Retrying cannot help; the intent fails closed.
var errChainedProofTerminal = errors.New("consensus-bound chained proof unattainable (terminal)")

// intentRetryJob carries an on_demand intent whose consensus-bound proof was not yet available,
// for decoupled retry off the block-worker critical path.
type intentRetryJob struct {
	intent      *CertenIntent
	blockHeight uint64
	attempts    int
	lastErr     error // why the intent is being retried: the cause recorded if its retry ends in failure
}

// IntentStatus represents the processing state of an intent
// Per E.4 remediation: Two-phase marking to handle processing failures
type IntentStatus int

const (
	IntentStatusPending    IntentStatus = iota // Not yet processed
	IntentStatusInProgress                     // Currently being processed
	IntentStatusCompleted                      // Successfully processed
	IntentStatusFailed                         // Processing failed, can be retried
	// IntentStatusFailedPermanent marks a failure no retry can fix — a
	// structural defect in bytes that are already final on Accumulate.
	// Terminal: never reprocessed.
	IntentStatusFailedPermanent
	// IntentStatusQueued: handed to the intent workers (handOffIntent) and not started by any. It holds the intent against
	// being handed off twice, exactly as InProgress does, but it is NOT in progress: nothing is running for it, so it is not
	// counted as in flight (the pause and key-rotation procedures read "in progress 0" as "nothing is running").
	IntentStatusQueued
)

func (s IntentStatus) String() string {
	switch s {
	case IntentStatusPending:
		return "pending"
	case IntentStatusInProgress:
		return "in_progress"
	case IntentStatusCompleted:
		return "completed"
	case IntentStatusFailed:
		return "failed"
	case IntentStatusFailedPermanent:
		return "failed_permanent"
	case IntentStatusQueued:
		return "queued"
	default:
		return "unknown"
	}
}

// IntentDiscovery monitors Accumulate blockchain for Certen transaction intents
type IntentDiscovery struct {
	client accumulate.Client
	// reprocess runs one intent's round for ReprocessIntent; nil is processIntent (tests replace it).
	reprocess      func(intent *CertenIntent, blockHeight uint64) (consensus.TargetChainOutcome, error)
	accumulateURL  string
	config         *IntentDiscoveryConfig
	ledgerStore    LedgerStoreInterface // For persistence
	logger         *log.Logger
	bftConsensus   BFTConsensusProtocol
	proofGenerator *proof.LiteClientProofGenerator
	validatorID    string

	// v2Shadow builds proof v2 beside v1 (RB6 Phase A); nil when not configured. Until the chain requires the v3 intent certificate it
	// can never fail or delay an intent; from then on it builds the certificate's proof v2, and an intent fails closed without it (proveV2).
	v2Shadow ProofV2Shadow
	// v2Gate decides when proof v2 stops being a shadow and is built for the intent certificate (v3).
	v2Gate ProofV2Gate

	// PHASE 5: Batch system integration for PostgreSQL persistence and proof assembly

	// Intent lifecycle tracking (PostgreSQL)
	repos *database.Repositories // For lifecycle status persistence

	// Block monitoring state
	lastProcessedBlock uint64
	lastQueuedBlock    uint64 // highest block height a tick has seen as the head
	finalizeCeiling    uint64 // watermark is not finalized past this (= latest - confirmLag); the last few heights stay re-scannable
	// chainHead is the latest height the last successful poll observed, and lastAdvanceAt is
	// when the watermark last moved. Together they answer "is discovery alive and keeping up",
	// which nothing could answer before — see Status().
	chainHead       uint64
	lastAdvanceAt   time.Time
	lastPollErr     string
	isMonitoring    bool
	stopCh          chan struct{}
	blockProcessCh  chan *BlockProcessJob
	processedBlocks map[uint64]bool // tracks out-of-order block completions for watermark
	watermarkMu     sync.Mutex      // protects lastProcessedBlock, lastQueuedBlock, processedBlocks, inFlight
	mu              sync.RWMutex

	// Intent tracking - E.4 remediation: Two-phase status tracking
	intentStatus map[string]IntentStatus // Tracks status of each intent
	intentCount  int64                   // Total intents discovered
	// crossChecked holds the intents whose v1 vote evidence has been handed to the shadow's page cross-check (crossCheckV1Pages);
	// guarded by mu, created on first use.
	crossChecked map[string]struct{}

	// Entitlement pre-screen (see entitlement_prescreen.go). Advisory only —
	// declines work this node would otherwise do, never admits anything.
	entitlementStore   *entitlement.Store
	entitlementEnforce func() bool

	// on_demand consensus-bound proof retry queue (decoupled from block workers). The queue is in memory;
	// every job on it is also kept in `retries` until it ends, and the kept retries are put back on the queue
	// when discovery starts (RB6-F12). This said the rewound watermark rediscovered an intent after a restart -
	// it does not: its block was passed as searched when the retry was queued, so a retry lost with the process
	// left the intent `authorized` for good. A second execution of a resumed intent is prevented where it would
	// happen - its committed ValidatorBlock is not broadcast again and a member with an outcome is not queued
	// again (RB3-F141).
	retryCh chan *intentRetryJob

	// intentCh carries the intents a block job has handed off - each kept in the retry journal first - to the intent
	// workers (intentWorker). It is what lets a block job end when its intents are found and recorded, not when the
	// slowest of them is processed (handOffIntent).
	intentCh chan *intentRetryJob
	// intentWG counts the running intent workers, so a stop can be waited for (startIntentWorkers, WaitIntentWorkers).
	intentWG sync.WaitGroup

	// retries keeps every queued retry until it ends (retry_journal.go, RB6-F12).
	retries RetryJournal

	// retryProcess runs one retried intent; nil is processIntent (tests replace it).
	retryProcess func(intent *CertenIntent, blockHeight uint64) (consensus.TargetChainOutcome, error)

	// failureWriter records an intent's terminal failure; nil is the lifecycle repository (tests replace it).
	failureWriter lifecycleStatusWriter

	// The lifecycle row of a discovered intent (lifecycle_upsert.go, RB8-F): lifecycleRows is the writer (nil is the
	// lifecycle repository; tests replace it), lifecyclePolicy bounds one write's retries, lifecycleQueue keeps the
	// writes that failed until they succeed, lifecycleOwed holds them in memory with their intents.
	lifecycleRows   lifecycleRowWriter
	lifecyclePolicy lifecycleRetryPolicy
	lifecycleQueue  RetryJournal
	lifecycleMu     sync.Mutex
	lifecycleOwed   map[string]*owedLifecycle

	// blockSearchTimeout bounds a block's search only; zero is defaultBlockSearchTimeout. blockProcess runs one
	// intent of a block; nil is processIntent (tests replace it).
	blockSearchTimeout time.Duration
	blockProcess       func(intent *CertenIntent, blockHeight uint64) (consensus.TargetChainOutcome, error)

	// unsearched keeps blocks whose search failed until they are searched (RB3-F125, unsearched_blocks.go).
	unsearched UnsearchedBlockStore

	// Intake pause (intake_pause.go, RB3-F8): the file whose presence pauses intake, and whether it
	// was present at the last look (guarded by watermarkMu).
	pauseFile string
	paused    bool

	// inFlight are the heights sent to the workers whose job has not finished (guarded by watermarkMu).
	// A tick queues no height that is in flight (RB3-F151): it used to queue the whole range from the
	// watermark to the head on every tick, so while the workers were behind - after a restart's rewind -
	// each tick added the same few hundred blocks again, the workers searched blocks the watermark had
	// long passed, and new blocks waited behind them until discovery reported itself stalled.
	inFlight map[uint64]bool

	// kernel records the kernel-format intents the search returns marked (kernel_intents.go): never converted to
	// CERTEN intents, handed to the archive when one is set.
	kernel kernelIntentRecord
}

// LedgerStoreInterface defines the interface for ledger operations needed by intent discovery
type LedgerStoreInterface interface {
	SaveIntentLastBlock(height uint64) error
	LoadIntentLastBlock() (uint64, error)
}

// BlockProcessJob represents a block processing job
type BlockProcessJob struct {
	PartitionURL string
	BlockHeight  uint64
	BlockData    *accumulate.Block
}

// CertenIntent uses the canonical type from protocol package
// All intent processing must use this single canonical type

// DefaultIntentDiscoveryConfig returns a default configuration for intent discovery
func DefaultIntentDiscoveryConfig() *IntentDiscoveryConfig {
	return &IntentDiscoveryConfig{
		BlockPollInterval: 5 * time.Second,
		// Bounds the WHOLE canonical workflow, the G0/G1/G2 govproof CLI round trips
		// included (G1 alone measured ~27s against the Kermit endpoint). Too small a value
		// gets G2 KILLED mid-flight, which leaves governance at G1 and makes HIGH-004 refuse
		// every value-moving intent. Keep in step with main.go's CERTEN_BFT_TIMEOUT default.
		BFTTimeout:          360 * time.Second,
		MaxConcurrentBlocks: MAX_CONCURRENT_BLOCKS,
		BlockWorkers:        DefaultBlockWorkers,
		IntentBatchSize:     INTENT_BATCH_SIZE,
		MinStartHeight:      946000, // Current testnet baseline
		// Short in-line retry catches the common few-second DN-anchoring lag without holding
		// a block worker long; the decoupled queue (10 attempts, 10s→5m exp backoff ≈ ~25min)
		// absorbs longer transient DN/BVN RPC outages off the critical path.
		ChainedProofInlineRetries:   3,
		ChainedProofInlineBackoff:   2 * time.Second,
		ChainedProofRequeueAttempts: 10,
		ChainedProofRequeueBackoff:  10 * time.Second,
	}
}

// intentWorkersFor is the intent worker count for a configuration that names none: the block worker count when one is set
// (BLOCK_WORKERS has always bounded how many intents are processed at once; an operator running N != 12 must not get 12),
// else DefaultIntentWorkers.
func intentWorkersFor(blockWorkers int) int {
	if blockWorkers > 0 {
		return blockWorkers
	}
	return DefaultIntentWorkers
}

// NewIntentDiscovery creates a new intent discovery service with configuration and persistence
func NewIntentDiscovery(
	client accumulate.Client,
	accumulateURL string,
	config *IntentDiscoveryConfig,
	ledgerStore LedgerStoreInterface,
	proofGen *proof.LiteClientProofGenerator,
	validatorID string,
) *IntentDiscovery {
	if config == nil {
		config = DefaultIntentDiscoveryConfig()
	}

	// Defensive defaults: callers that build IntentDiscoveryConfig directly (not via
	// DefaultIntentDiscoveryConfig) leave the on_demand proof-retry fields zero, which would
	// neuter the retry path to a single attempt. Backfill so on_demand intents always get the
	// full in-line + decoupled requeue policy regardless of how the config was constructed.
	if config.ChainedProofInlineRetries <= 0 {
		config.ChainedProofInlineRetries = 3
	}
	if config.ChainedProofInlineBackoff <= 0 {
		config.ChainedProofInlineBackoff = 2 * time.Second
	}
	if config.ChainedProofRequeueAttempts <= 0 {
		config.ChainedProofRequeueAttempts = 10
	}
	if config.ChainedProofRequeueBackoff <= 0 {
		config.ChainedProofRequeueBackoff = 10 * time.Second
	}
	if config.IntentWorkers <= 0 {
		config.IntentWorkers = intentWorkersFor(config.BlockWorkers)
	}

	return &IntentDiscovery{
		client:             client,
		accumulateURL:      accumulateURL,
		config:             config,
		ledgerStore:        ledgerStore,
		logger:             log.New(log.Writer(), "[INTENT-DISCOVERY] ", log.LstdFlags),
		proofGenerator:     proofGen,
		validatorID:        validatorID,
		intentStatus:       make(map[string]IntentStatus), // E.4 remediation: Two-phase status tracking
		lastProcessedBlock: 0,
		pauseFile:          intakePauseFile(),
	}
}

// NewIntentDiscoveryLegacy creates a new intent discovery service with legacy signature for backward compatibility
// DEPRECATED: Use NewIntentDiscovery with proper config and ledger store
func NewIntentDiscoveryLegacy(client accumulate.Client, accumulateURL string) *IntentDiscovery {
	return NewIntentDiscovery(client, accumulateURL, nil, nil, nil, "")
}

// SetBFTConsensus sets the BFT consensus for processing discovered intents
func (id *IntentDiscovery) SetBFTConsensus(consensus BFTConsensusProtocol) {
	id.bftConsensus = consensus
	id.logger.Printf("🎯 BFT consensus configured for intent processing")
}

// SetRepositories configures database repositories for intent lifecycle tracking
// ProofV2Shadow captures an intent's governing pages at discovery and builds its v2 proof after the v1 proof: in the
// background (Build) until the chain requires the v3 intent certificate, then at once for the certificate (Prove).
type ProofV2Shadow interface {
	// Capture reads the governing pages. keyBook and keyPage are the key book and page the intent declares (its governance data),
	// from which the certified key page is resolved; either may be empty.
	Capture(intentID, account, tx, keyBook, keyPage string)
	Build(intentID, account, tx, bvn string)
	Prove(ctx context.Context, intentID, account, tx, bvn string, maxMajors uint64) (*proofv2.Evidence, error)
}

// ProofV2CrossChecker is implemented by a shadow that compares the pages v1 replayed for an intent with the pages v2 captured
// (docs/proof/PROOF_V2.md §5.2: a disagreement on any page is stop-the-line). It never delays or fails an intent. Discovery asks once
// per intent, after the BFT stage has produced v1's vote evidence (crossCheckV1Pages).
type ProofV2CrossChecker interface {
	CrossCheck(intentID string, ev *govvote.Evidence)
}

// crossCheckV1Pages hands the shadow the vote evidence v1 produced for the intent, once, for the shadow's page cross-check. It is
// called after the BFT stage returns (executeCanonical), because that stage is what sets cp.GovVoteEvidence; it used to be asked for in
// proveV2, which runs before it on the same proof, so the cross-check never ran (C5-F1).
//
//   - Never without evidence: a stage that failed before producing any leaves the proof without, and nothing is asked.
//   - Once per intent for the life of the process. The retry loop only re-runs an intent whose proof was unavailable
//     (errChainedProofUnavailable, raised before this stage, so those passes carry no evidence); an intent whose stage failed after
//     it produced evidence (the broadcast of the certified block) is failed, not retried, and may be found again and run again. The
//     comparison is of v1's replay against v2's capture of the same pages, which a second pass would repeat.
//   - Fire and forget: the shadow runs the comparison in the background and reports it by name (counter and log); this never waits
//     for it, and nothing it finds reaches the intent.
func (id *IntentDiscovery) crossCheckV1Pages(intentID string, cp *proof.CertenProof) {
	cc, ok := id.v2Shadow.(ProofV2CrossChecker)
	if !ok || cp == nil || cp.GovVoteEvidence == nil {
		return
	}
	id.mu.Lock()
	if _, asked := id.crossChecked[intentID]; asked {
		id.mu.Unlock()
		return
	}
	if id.crossChecked == nil {
		id.crossChecked = make(map[string]struct{})
	}
	id.crossChecked[intentID] = struct{}{}
	id.mu.Unlock()
	cc.CrossCheck(intentID, cp.GovVoteEvidence)
}

// SetProofV2Shadow installs the proof v2 shadow.
func (id *IntentDiscovery) SetProofV2Shadow(s ProofV2Shadow) { id.v2Shadow = s }

// ProofV2Gate says, from the chain's committed state, whether the next block requires the v3 intent certificate, and
// how many major blocks of the Accumulate spine the chain has verified - what a proof v2 may build on.
type ProofV2Gate interface {
	ProofV2Bound() (required bool, maxMajors uint64, err error)
}

// SetProofV2Gate installs the gate; without one, no intent is proven for a v3 certificate.
func (id *IntentDiscovery) SetProofV2Gate(g ProofV2Gate) { id.v2Gate = g }

// ProofV2G1Gate is implemented by a gate that also knows the rules v15 cross-partition activation: whether the NEXT block requires
// evidence 2.1 in every v3 certificate (read from the same committed state the proposer builds certificates against, consensus
// G1ActivationContext). A gate without it (rules before v15) never asks for 2.1.
type ProofV2G1Gate interface {
	G1CrossPartitionRequired() (bool, error)
}

// ProofV2G1Prover is implemented by a shadow that can build evidence 2.1 for an intent's certificate. It is called, instead of Prove, only
// while the activation is in force (g1InForce is then true); an intent whose 2.1 evidence cannot be built is answered by a named state and
// retried, never certified under 2.0 or a weaker binding.
type ProofV2G1Prover interface {
	ProveG1(ctx context.Context, intentID, account, tx, bvn string, maxMajors uint64, g1InForce bool) (*proofv2.Evidence, error)
}

// ProofV2G1Capturer is implemented by a shadow whose capture can judge its closure budget for the document form the rules v15 activation makes of
// it (RB9-F6, B1): g1InForce is the gate's ProofV2G1Gate.G1CrossPartitionRequired, read by the shadow once, when the capture is complete. A shadow
// without it captures as before and judges the form a capture has without the activation.
type ProofV2G1Capturer interface {
	CaptureG1(intentID, account, tx, keyBook, keyPage string, g1InForce func() (bool, error))
}

// captureV2 starts an intent's capture with the activation signal proveV2 builds the certificate with, when the shadow and the gate both have one: the
// capture-time budget check is then judged for the document form the build and the signing will produce. Otherwise it is Capture, as it was.
func (id *IntentDiscovery) captureV2(intentID, account, tx, keyBook, keyPage string) {
	if c, ok := id.v2Shadow.(ProofV2G1Capturer); ok {
		if gg, ok := id.v2Gate.(ProofV2G1Gate); ok {
			c.CaptureG1(intentID, account, tx, keyBook, keyPage, gg.G1CrossPartitionRequired)
			return
		}
	}
	id.v2Shadow.Capture(intentID, account, tx, keyBook, keyPage)
}

func (id *IntentDiscovery) SetRepositories(repos *database.Repositories) {
	id.repos = repos
	if repos != nil {
		id.logger.Printf("✅ Intent lifecycle tracking enabled via PostgreSQL")
	}
}

// StartMonitoring begins monitoring Accumulate blockchain for Certen intents
// This method supports restart - each call creates fresh channels and workers
func (id *IntentDiscovery) StartMonitoring() {
	id.mu.Lock()
	if id.isMonitoring {
		id.mu.Unlock()
		id.logger.Printf("⚠️ Intent discovery already monitoring")
		return
	}

	// Reinitialize channels and state for restart capability
	id.isMonitoring = true
	id.stopCh = make(chan struct{})
	id.blockProcessCh = make(chan *BlockProcessJob, id.config.MaxConcurrentBlocks)
	id.retryCh = make(chan *intentRetryJob, 256)
	id.intentCh = make(chan *intentRetryJob, intentQueueDepth)
	id.processedBlocks = make(map[uint64]bool)
	id.inFlight = make(map[uint64]bool)
	id.lastQueuedBlock = id.lastProcessedBlock // reset queue tracker to current watermark
	// Keep intent status across restarts to avoid reprocessing
	// E.4 remediation: Two-phase status tracking
	if id.intentStatus == nil {
		id.intentStatus = make(map[string]IntentStatus)
	}

	id.mu.Unlock()

	id.logger.Printf("🔍 Starting Certen Intent Discovery Service...")
	id.logger.Printf("📡 Monitoring Accumulate network: %s", id.accumulateURL)
	id.logger.Printf("🎯 Looking for transactions with memo: %s", CERTEN_INTENT_MEMO)
	id.logger.Printf("📊 Configuration:")
	id.logger.Printf("   - Block Poll Interval: %v", id.config.BlockPollInterval)
	id.logger.Printf("   - BFT Timeout: %v", id.config.BFTTimeout)
	id.logger.Printf("   - Max Concurrent Blocks: %d", id.config.MaxConcurrentBlocks)
	id.logger.Printf("   - Intent Batch Size: %d", id.config.IntentBatchSize)
	id.logger.Printf("   - Min Start Height: %d", id.config.MinStartHeight)

	// Start block processor workers.
	//
	// THIS is the throughput limiter, and it was a hardcoded 3 while MaxConcurrentBlocks — the
	// field whose name reads like the throttle — only sizes the job channel. Someone raised
	// that from 10 to 2000 "to handle high block rate"; it changed nothing, because a deeper
	// queue does not drain faster. Measured 2026-08-05: 267 blocks/min across 3 workers, i.e.
	// ~675ms per block, entirely I/O-bound on one SearchCertenTransactions round trip each.
	//
	// Recovery from an outage is therefore (backlog / (rate - chain_rate)). At 3 workers the
	// two outages that day left a ~12,500-block backlog needing ~an hour to clear. Raising
	// concurrency scales that near-linearly until Accumulate pushes back, because the workers
	// are waiting on the network, not on CPU.
	workerCount := id.config.BlockWorkers
	if workerCount <= 0 {
		workerCount = DefaultBlockWorkers
	}
	go id.searchUnsearchedLoop()
	for i := 0; i < workerCount; i++ {
		workerID := fmt.Sprintf("worker-%d", i+1)
		id.logger.Printf("🔧 Starting block processor: %s", workerID)
		go id.blockProcessor(workerID)
	}
	id.logger.Printf("   - Block workers: %d (catch-up rate scales with this, not with "+
		"MaxConcurrentBlocks, which only sizes the queue)", workerCount)

	// Start the decoupled on_demand consensus-bound proof retry worker, and put back on its queue every retry
	// an earlier run left unfinished (RB6-F12).
	go id.retryWorker()
	intentWorkers := id.startIntentWorkers(id.config.IntentWorkers)
	id.logger.Printf("   - Intent workers: %d (a block job hands its intents to them and ends; it no longer waits for the slowest)", intentWorkers)
	go id.resumeRetriesLoop()
	go id.lifecycleQueueLoop()

	// Start main monitoring loop
	go id.monitoringLoop()

	id.logger.Printf("✅ Intent discovery service started successfully with 3 workers + retry worker")
}

// StopMonitoring stops the intent discovery service
func (id *IntentDiscovery) StopMonitoring() {
	id.mu.Lock()
	defer id.mu.Unlock()

	if !id.isMonitoring {
		return
	}

	id.logger.Printf("🛑 Stopping intent discovery service...")
	close(id.stopCh)
	id.isMonitoring = false
	id.logger.Printf("✅ Intent discovery service stopped")
}

// monitoringLoop main loop that monitors for new blocks
func (id *IntentDiscovery) monitoringLoop() {
	ticker := time.NewTicker(id.config.BlockPollInterval)
	defer ticker.Stop()

	id.logger.Printf("🔄 Starting intent discovery monitoring loop...")

	// E.3 remediation: Initialize starting block height with retry and exponential backoff.
	//
	// RB3-F116: until a starting height is known, discovery does not start. It used to fall back to
	// the configured minimum after five attempts, which is a height nobody chose for this chain.
	ctx := context.Background()
	for attempt := 1; ; attempt++ {
		err := id.initializeStartingHeight(ctx)
		// Health reports why discovery has not started, the way it reports a failing poll.
		id.watermarkMu.Lock()
		if err != nil {
			id.lastPollErr = "discovery not started: " + err.Error()
		} else {
			id.lastPollErr = ""
		}
		id.watermarkMu.Unlock()
		if err == nil {
			break
		}
		backoff := time.Duration(1<<min(attempt-1, 5)) * time.Second // 1s, 2s, 4s, 8s, 16s, then 32s
		id.logger.Printf("❌ Intent discovery NOT started: no starting height (attempt %d): %v, retrying in %v",
			attempt, err, backoff)
		select {
		case <-id.stopCh:
			id.logger.Printf("🛑 Intent discovery monitoring loop stopping before it started")
			return
		case <-time.After(backoff):
		}
	}

	for {
		select {
		case <-id.stopCh:
			id.logger.Printf("🛑 Intent discovery monitoring loop stopping")
			return
		case <-ticker.C:
			if err := id.checkForNewBlocks(ctx); err != nil {
				id.logger.Printf("⚠️ Error checking blocks: %v", err)
			}
			// Periodic checkpoint persist (workers also persist via advanceWatermark)
			if id.ledgerStore != nil {
				if err := id.ledgerStore.SaveIntentLastBlock(id.lastProcessedBlock); err != nil {
					id.logger.Printf("⚠️ Failed to persist block height: %v", err)
				}
			}
		}
	}
}

// initializeStartingHeight determines the starting block height using persistence
func (id *IntentDiscovery) initializeStartingHeight(ctx context.Context) error {
	var startHeight uint64

	// Try to load persisted height first
	if id.ledgerStore != nil {
		persistedHeight, err := id.ledgerStore.LoadIntentLastBlock()
		if err != nil {
			// RB3-F116: an unreadable watermark is not an absent one. Starting at the tip instead
			// never looks at any intent between the watermark and the tip.
			return fmt.Errorf("load the persisted discovery watermark: %w", err)
		} else if persistedHeight > 0 {
			startHeight = persistedHeight
			id.logger.Printf("📊 Loaded persisted last processed block: %d, will start from %d", persistedHeight, startHeight)
		}
	}

	// If no persisted height, determine from latest block
	if startHeight == 0 {
		latestBlock, err := id.client.GetLatestBlock(ctx)
		if err != nil {
			// No starting height is invented for a tip that could not be read; the caller retries.
			return fmt.Errorf("read the latest block to start discovery from: %w", err)
		} else {
			if latestBlock.Height > 5 {
				startHeight = latestBlock.Height - 5 // Start 5 blocks back to catch any missed
			}
			id.logger.Printf("📊 Starting from latest block - 5: %d (latest: %d)", startHeight, latestBlock.Height)

			// Ensure we're not starting too far in the past
			if startHeight < id.config.MinStartHeight {
				startHeight = id.config.MinStartHeight
				id.logger.Printf("📊 Adjusted to minimum starting height: %d", startHeight)
			}
		}

		// Persist the initial height
		if id.ledgerStore != nil {
			if err := id.ledgerStore.SaveIntentLastBlock(startHeight); err != nil {
				return fmt.Errorf("persist the initial discovery watermark %d: %w", startHeight, err)
			}
		}
	}

	// REWIND FOR IN-FLIGHT INTENTS.
	//
	// The watermark can be ahead of an intent whose round had not finished when the process
	// stopped - discovered, not yet queued. Without a rewind it is never rediscovered, and it is
	// neither settled, failed, nor retried. (Queued members survive a restart on their own: the
	// batch mempool is persisted, BATCH_MEMPOOL_PATH.)
	//
	// Re-processing a finished intent does the proof work again and nothing else (RB3-F141). Its
	// ValidatorBlock is not broadcast again - the app's committed-operation index answers that it
	// committed, and from execution rules v9 consensus refuses a second one - and its members are
	// not queued again - a member with a recorded outcome is answered as decided. Before those two
	// checks this was not so: rewound intents were rebuilt and committed a second time (161 bundles
	// in production), and an on-demand member re-queued after disposal was attested and written
	// back again.
	//
	// It also restores a RESTARTED PEER's ability to attest. A peer with an empty mempool
	// refuses every request for a period it should be able to reproduce, which is silent
	// quorum degradation — one or two restarts are absorbed by 5-of-7, a rolling deploy
	// touching three is not.
	rewind, err := intentRewindBlocks()
	if err != nil {
		return err
	}
	if rewind > 0 && startHeight > rewind {
		id.logger.Printf("⏪ Rewinding the discovery watermark %d blocks (from %d to %d) so intents "+
			"still in flight for a batch are re-derived rather than lost to the restart",
			rewind, startHeight, startHeight-rewind)
		startHeight -= rewind
	}

	id.lastProcessedBlock = startHeight
	id.lastQueuedBlock = startHeight
	id.finalizeCeiling = startHeight
	return nil
}

// intentRewindBlocks is how far back discovery restarts, in Accumulate blocks.
//
// It must comfortably exceed one batch settle window: the period width plus the settle grace
// plus the member pipeline. Overshooting only costs a re-scan; undershooting silently strands
// whatever was in flight.
//
// A value that is not a non-negative integer is refused; it used to become 600 without a word.
func intentRewindBlocks() (uint64, error) {
	return envvar.Uint64("INTENT_REWIND_BLOCKS", 600, 0)
}

// checkForNewBlocks scans every block from the watermark up to the latest directory
// height and queues each for processing. It MUST NOT advance the watermark past a
// height it has not searched.
//
// The previous implementation queried only the single latest directoryHeight per tick
// and jumped the watermark past every intermediate height, assuming those were empty
// CometBFT rounds. That is wrong for this network: Accumulate is event-driven
// (create_empty_blocks=false), and its DN minor blocks are dense/contiguous (verified
// against the v3 minor-block range query). The "skipped" heights are the REAL blocks
// that carry intents, so skipping them silently dropped any intent whose block was not
// exactly the latest height at poll time — the operator's "first intent after idle is
// not executed; a second submission is needed" symptom.
//
// A height with no Certen intent — or one that transiently fails to query — is a cheap
// no-op: SearchCertenTransactions catches per-partition errors and returns nothing, so
// the block simply advances. Because DN blocks are dense there is no efficiency loss
// versus enumerating them; a per-tick cap bounds the rare large catch-up.
func (id *IntentDiscovery) checkForNewBlocks(ctx context.Context) error {
	latestBlock, err := id.client.GetLatestBlock(ctx)
	if err != nil {
		// Record WHY discovery is not progressing. This is the first statement of every tick,
		// so a failure here queues nothing at all — the whole pipeline stops. Leaving it as a
		// bare returned error made a total outage look identical to an idle network.
		id.watermarkMu.Lock()
		id.lastPollErr = err.Error()
		id.watermarkMu.Unlock()
		return fmt.Errorf("failed to get latest block: %w", err)
	}
	latest := latestBlock.Height

	// A paused intake queues nothing (RB3-F8); the head is still recorded, so the lag stays visible.
	if paused, why := id.intakePaused(); paused {
		id.notePause(true, why)
		id.watermarkMu.Lock()
		id.lastPollErr = ""
		id.chainHead = latest
		id.watermarkMu.Unlock()
		return nil
	}
	id.notePause(false, "")

	id.watermarkMu.Lock()
	id.lastPollErr = ""
	id.chainHead = latest

	// Network switch detection (e.g., DevNet vs Kermit/Mainnet)
	if latest < id.lastProcessedBlock {
		id.logger.Printf("🔄 Network switch detected: current height %d < last processed %d", latest, id.lastProcessedBlock)
		id.lastProcessedBlock = latest
		id.lastQueuedBlock = latest
		id.finalizeCeiling = latest
		id.processedBlocks = make(map[uint64]bool)
		id.inFlight = make(map[uint64]bool)
		id.watermarkMu.Unlock()
		if id.ledgerStore != nil {
			if err := id.ledgerStore.SaveIntentLastBlock(latest); err != nil {
				id.logger.Printf("⚠️ Failed to persist reset height: %v", err)
			}
		}
		return nil
	}

	// Confirmation lag: finalize the watermark only up to (latest - confirmLag). The
	// last few heights stay unfinalized and are re-scanned on subsequent ticks, so an
	// intent whose block became queryable a tick after we first looked — or whose
	// search hit a transient per-partition error — is still caught. Re-scanning is
	// safe: discovered intents are de-duped by markInProgress/markCompleted, so a
	// re-scan can never re-execute an intent.
	const confirmLag = uint64(2)
	ceiling := latest
	if latest > confirmLag {
		ceiling = latest - confirmLag
	}
	id.finalizeCeiling = ceiling

	from := id.lastProcessedBlock + 1

	// Bound the burst on a large catch-up (cold start / long idle); the remaining
	// heights are picked up on subsequent ticks as the watermark advances.
	const maxPerTick = uint64(2000)
	hi := latest
	if from <= latest && hi-from+1 > maxPerTick {
		hi = from + maxPerTick - 1
	}
	id.lastQueuedBlock = latest
	// The heights this tick hands to the workers: every one from the watermark up that is neither in flight
	// nor already searched (RB3-F151). A block searched while it was above the finalize ceiling is not
	// marked searched (advanceWatermark), so it is searched again - the re-scan of the unconfirmed tip.
	if id.inFlight == nil {
		id.inFlight = make(map[uint64]bool)
	}
	var queue []uint64
	if from <= latest {
		for h := from; h <= hi; h++ {
			if id.inFlight[h] || id.processedBlocks[h] {
				continue
			}
			id.inFlight[h] = true
			queue = append(queue, h)
		}
	}
	id.watermarkMu.Unlock()

	if len(queue) == 0 {
		return nil
	}
	// Only log genuine forward progress (more than just the re-scan window), to avoid
	// per-tick noise while idle.
	if uint64(len(queue)) > confirmLag+1 {
		id.logger.Printf("🔎 Scanning %d blocks [%d -> %d] (latest %d, finalize<=%d)", len(queue), queue[0], queue[len(queue)-1], latest, ceiling)
	}

	for i, h := range queue {
		select {
		case id.blockProcessCh <- &BlockProcessJob{
			PartitionURL: "acc://dn.acme",
			BlockHeight:  h,
		}:
		case <-id.stopCh:
			// Nothing will search the rest; they are no longer in flight.
			id.releaseInFlight(queue[i:])
			return nil
		}
	}

	return nil
}

// releaseInFlight marks heights as no longer in flight, so a later tick queues them again.
func (id *IntentDiscovery) releaseInFlight(heights []uint64) {
	id.watermarkMu.Lock()
	defer id.watermarkMu.Unlock()
	for _, h := range heights {
		delete(id.inFlight, h)
	}
}

// blockProcessor processes blocks to find Certen intents
func (id *IntentDiscovery) blockProcessor(workerID string) {
	defer func() {
		if r := recover(); r != nil {
			id.logger.Printf("🚨 PANIC in block processor %s: %v", workerID, r)
		}
		id.logger.Printf("🛑 Block processor %s exited", workerID)
	}()

	id.logger.Printf("🔧 Block processor %s started and ready to process jobs", workerID)

	for {
		select {
		case <-id.stopCh:
			id.logger.Printf("🛑 Block processor %s stopping due to stop signal", workerID)
			return
		case job := <-id.blockProcessCh:
			// A job queued before a pause waits for it to lift (RB3-F8).
			if !id.waitWhilePaused() {
				return
			}
			id.logger.Printf("📦 Worker %s received job for block %d", workerID, job.BlockHeight)
			if err := id.searchBlock(job, workerID); err != nil {
				id.logger.Printf("❌ Worker %s failed to search block %d: %v", workerID, job.BlockHeight, err)
				// The watermark passes a block only once it is searched or kept to be searched
				// (RB3-F125). It used to pass it regardless, on the theory that it would "appear again
				// on a future polling cycle" - it never did, and its intents were lost.
				if !id.keepUnsearched(job.BlockHeight, err) {
					go id.requeueLater(job)
					continue
				}
			}
			id.advanceWatermark(job.BlockHeight)
		}
	}
}

// searchBlock searches one block. A panic in the search is a failed search (RB3-F151): the block is kept or
// handed back like any other failure, and the worker goes on. It used to end the worker - one fewer, for good
// - and the block was searched again only because every tick queued it again.
func (id *IntentDiscovery) searchBlock(job *BlockProcessJob, workerID string) (err error) {
	defer func() {
		if r := recover(); r != nil {
			id.logger.Printf("🚨 PANIC searching block %d in %s: %v\n%s", job.BlockHeight, workerID, r, debug.Stack())
			err = fmt.Errorf("search of block %d panicked: %v", job.BlockHeight, r)
		}
	}()
	return id.processBlock(job, workerID)
}

// keepUnsearched records a block whose search failed; false when it could not be kept (the caller then
// must not let the watermark pass it).
func (id *IntentDiscovery) keepUnsearched(height uint64, cause error) bool {
	if id.unsearched == nil {
		id.logger.Printf("🚨 [DISCOVERY] block %d could not be searched and there is no unsearched-block store; "+
			"it is searched again instead of passed", height)
		return false
	}
	if err := id.unsearched.Put(height, cause.Error()); err != nil {
		id.logger.Printf("🚨 [DISCOVERY] block %d could not be searched (%v) nor kept (%v); it is searched again "+
			"instead of passed", height, cause, err)
		return false
	}
	id.logger.Printf("⚠️ [DISCOVERY] block %d kept for another search: %v", height, cause)
	return true
}

// requeueLater hands a block that could be neither searched nor kept back to the workers after a pause.
func (id *IntentDiscovery) requeueLater(job *BlockProcessJob) {
	select {
	case <-id.stopCh:
	case <-time.After(unsearchedRetryInterval):
		select {
		case <-id.stopCh:
		case id.blockProcessCh <- job:
		}
	}
}

// unsearchedRetryInterval is how often kept blocks are searched again.
const unsearchedRetryInterval = 30 * time.Second

// SetUnsearchedBlocks gives discovery the store its unsearched blocks are kept in.
func (id *IntentDiscovery) SetUnsearchedBlocks(s UnsearchedBlockStore) { id.unsearched = s }

// SetRetryJournal gives discovery the journal its pending retries are kept in (RB6-F12). Without one a retry
// cannot outlive the process, so none is queued: the intent is recorded failed instead.
func (id *IntentDiscovery) SetRetryJournal(j RetryJournal) { id.retries = j }

// searchUnsearchedLoop searches kept blocks again until each is searched.
func (id *IntentDiscovery) searchUnsearchedLoop() {
	t := time.NewTicker(unsearchedRetryInterval)
	defer t.Stop()
	for {
		select {
		case <-id.stopCh:
			return
		case <-t.C:
			id.searchUnsearchedOnce()
		}
	}
}

// searchUnsearchedOnce searches every kept block once, lowest first.
func (id *IntentDiscovery) searchUnsearchedOnce() {
	if id.unsearched == nil {
		return
	}
	blocks, err := id.unsearched.List()
	if err != nil {
		id.logger.Printf("🚨 [DISCOVERY] unsearched blocks unreadable: %v", err)
		return
	}
	for _, b := range blocks {
		if err := id.processBlock(&BlockProcessJob{BlockHeight: b.Height}, "unsearched"); err != nil {
			if pErr := id.unsearched.Put(b.Height, err.Error()); pErr != nil {
				id.logger.Printf("🚨 [DISCOVERY] block %d: %v (and its attempt was not recorded: %v)", b.Height, err, pErr)
			}
			continue
		}
		if err := id.unsearched.Remove(b.Height); err != nil {
			id.logger.Printf("🚨 [DISCOVERY] block %d searched, but not removed from the unsearched blocks: %v", b.Height, err)
			continue
		}
		id.logger.Printf("✅ [DISCOVERY] block %d searched after %d failed attempt(s)", b.Height, b.Attempts)
	}
}

// BlockWorkersFromEnv reads BLOCK_WORKERS: unset means DefaultBlockWorkers, and a value that is not a
// positive integer is refused. It used to become the default with a log line - and the live validator
// never read it at all, building its discovery config without it, so "raise via BLOCK_WORKERS" did
// nothing (RB3-F71 sweep). main now reads it through here.
func BlockWorkersFromEnv() (int, error) {
	return envvar.Int("BLOCK_WORKERS", DefaultBlockWorkers, 1)
}

// DiscoveryStatus is a point-in-time view of whether block discovery is alive and keeping up.
type DiscoveryStatus struct {
	// Watermark is the highest contiguously-processed block.
	Watermark uint64
	// ChainHead is the latest height the last SUCCESSFUL poll saw. Zero means no poll has
	// ever succeeded.
	ChainHead uint64
	// LagBlocks is ChainHead - Watermark, floored at zero.
	LagBlocks uint64
	// SecondsSinceAdvance is how long since the watermark last moved. This is the number that
	// matters: a large lag while advancing is a node catching up, a small lag that stopped
	// advancing is a node that has died.
	SecondsSinceAdvance float64
	// LastPollError is non-empty when the most recent poll failed. A stalled watermark WITH an
	// error is an outage; without one it may simply be an idle chain.
	LastPollError string
	// Started is false until the first watermark advance, so a node that has only just booted
	// is not reported as stalled.
	Started bool
	// Unsearched is how many blocks are kept to be searched again, OldestUnsearched the lowest of them
	// and OldestUnsearchedSeconds how long it has waited (RB3-F125). UnsearchedError is set when the
	// store itself cannot be read.
	Unsearched              int
	OldestUnsearched        uint64
	OldestUnsearchedSeconds float64
	UnsearchedError         string
	// IntakePaused is true while intake is paused (RB3-F8); InProgress is how many intents are still
	// being processed - zero is "nothing in flight".
	IntakePaused bool
	InProgress   int
	// Queued is how many intents have been handed to the intent workers and not started by any. A paused intake leaves them
	// queued; they are not in flight, which is why they are not in InProgress.
	Queued int
	// KernelIntents is how many distinct kernel-format intents discovery has recorded since start (kernel_intents.go).
	KernelIntents uint64
}

// StallLagFloor is how far behind the head a node must be before a still watermark counts as a
// stall.
//
// A caught-up node legitimately stops advancing: the watermark is capped at the finalize ceiling
// (head - confirmLag), so once it reaches there it waits, and observed live on 2026-08-05 that
// wait routinely exceeds two minutes on every validator in the fleet even while the chain
// produces ~46 blocks/min. Time alone therefore cannot distinguish "idle and fine" from "dead",
// and a threshold that fires on healthy nodes is one operators learn to ignore.
//
// Set above confirmLag (2) with margin: at or under this the node has nothing to do.
const StallLagFloor = 10

// Stalled reports whether discovery has stopped making progress it SHOULD be making.
//
// Requires three things together, and each rules out a specific false alarm:
//
//   - Started — a node in its first seconds has never advanced. Without this, every restart
//     pages.
//   - SecondsSinceAdvance > threshold — the watermark is actually still.
//   - LagBlocks > StallLagFloor — and there is work it is failing to do. This is the condition
//     the first version of this function was missing, and it made every healthy caught-up
//     validator report STALLED within two minutes of catching up.
//
// A node that is behind AND frozen is a real stall and still fires. An endpoint outage is
// covered separately by LastPollError, which does not depend on lag at all — important because
// a node that boots into a dead upstream never advances and never learns a head, so its lag
// reads zero.
func (s DiscoveryStatus) Stalled(threshold time.Duration) bool {
	// A paused intake is still on purpose (RB3-F8).
	if !s.Started || s.IntakePaused {
		return false
	}
	if s.LagBlocks <= StallLagFloor {
		return false
	}
	return s.SecondsSinceAdvance > threshold.Seconds()
}

// Status returns the current discovery health. Safe to call from any goroutine.
func (id *IntentDiscovery) Status() DiscoveryStatus {
	inProgress := id.inProgress() // before watermarkMu: the two locks are never held together
	queued := id.queued()
	kernelIntents := id.KernelIntentsSeen()
	id.watermarkMu.Lock()
	defer id.watermarkMu.Unlock()

	st := DiscoveryStatus{
		Watermark:     id.lastProcessedBlock,
		ChainHead:     id.chainHead,
		LastPollError: id.lastPollErr,
		Started:       !id.lastAdvanceAt.IsZero(),
		IntakePaused:  id.paused,
		InProgress:    inProgress,
		Queued:        queued,
		KernelIntents: kernelIntents,
	}
	if id.unsearched != nil {
		if kept, err := id.unsearched.List(); err != nil {
			st.UnsearchedError = err.Error()
		} else if len(kept) > 0 {
			st.Unsearched, st.OldestUnsearched = len(kept), kept[0].Height
			st.OldestUnsearchedSeconds = time.Since(kept[0].FirstSeen).Seconds()
		}
	}
	if id.chainHead > id.lastProcessedBlock {
		st.LagBlocks = id.chainHead - id.lastProcessedBlock
	}
	if st.Started {
		st.SecondsSinceAdvance = time.Since(id.lastAdvanceAt).Seconds()
	}
	return st
}

// advanceWatermark marks a block height as processed and advances the lastProcessedBlock
// watermark through any contiguous sequence of completed blocks. This ensures blocks
// processed out-of-order by concurrent workers are properly tracked without skipping any.
func (id *IntentDiscovery) advanceWatermark(height uint64) {
	id.watermarkMu.Lock()
	defer id.watermarkMu.Unlock()

	// Its job has finished (RB3-F151).
	delete(id.inFlight, height)

	// Ignore stale blocks (already processed or from before a network switch reset)
	if height <= id.lastProcessedBlock || height > id.lastQueuedBlock {
		return
	}

	// A block searched while above the finalize ceiling is left unmarked, so the next tick searches it
	// again: an intent whose block became queryable a tick after the first look is still found.
	if height > id.finalizeCeiling {
		return
	}
	id.processedBlocks[height] = true

	// Advance lastProcessedBlock through contiguous completed blocks, but never past
	// the finalize ceiling (latest - confirmLag). Heights above the ceiling are left
	// unfinalized on purpose so they are re-scanned on subsequent ticks (safe: intents
	// are de-duped, so a re-scan cannot re-execute one).
	advanced := false
	for id.lastProcessedBlock+1 <= id.finalizeCeiling && id.processedBlocks[id.lastProcessedBlock+1] {
		delete(id.processedBlocks, id.lastProcessedBlock+1)
		id.lastProcessedBlock++
		advanced = true
	}

	if advanced {
		// Stamp the advance so staleness is observable. THIS is the signal that was missing
		// on 2026-08-05: ACCUMULATE_URL pointed at a dead port, GetLatestBlock failed on the
		// first line of every tick, and the watermark froze — silently, for hours, with the
		// containers still reporting healthy. Nothing anywhere said discovery had stopped.
		id.lastAdvanceAt = time.Now()
		id.logger.Printf("📊 Watermark advanced to block %d (%d blocks pending completion)",
			id.lastProcessedBlock, len(id.processedBlocks))
		if id.ledgerStore != nil {
			if err := id.ledgerStore.SaveIntentLastBlock(id.lastProcessedBlock); err != nil {
				id.logger.Printf("⚠️ Failed to persist watermark: %v", err)
			}
		}
	}
}

// processBlock processes a single block looking for Certen intents using comprehensive v3 API search
func (id *IntentDiscovery) processBlock(job *BlockProcessJob, workerID string) error {
	// This context is for the SEARCH. It used to live to the end of the function and be reused for the lifecycle write
	// of every intent of the block; the first intent's processing takes minutes, so every later intent's write ran on
	// an expired context (RB8-F, production 2026-10-18). Nothing after the search borrows it.
	searchTimeout := id.blockSearchTimeout
	if searchTimeout <= 0 {
		searchTimeout = defaultBlockSearchTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), searchTimeout)

	foundIntents := 0

	certenTransactions, err := id.client.SearchCertenTransactions(ctx, int64(job.BlockHeight))
	cancel()
	if err != nil {
		return err
	}

	for _, certenTx := range certenTransactions {
		// Filter to transactions in this specific block
		if certenTx.BlockHeight != int64(job.BlockHeight) { // Fixed: compare int64 to uint64
			continue
		}

		// A kernel-format intent is recorded as one and goes no further on this path (kernel_intents.go).
		if certenTx.Kernel != nil {
			id.recordKernelIntent(certenTx, job.BlockHeight)
			continue
		}

		id.logger.Printf("🎯 Worker %s found CERTEN transaction in block %d: %s from partition %s",
			workerID, job.BlockHeight, certenTx.Hash, certenTx.Partition)

		// Convert CertenTransaction to our internal Intent format
		intent, err := id.convertCertenTransactionToIntent(certenTx)
		if err != nil {
			id.logger.Printf("⚠️ Failed to convert CERTEN transaction to intent: %v", err)
			continue
		}

		// Intent lifecycle: record discovery as authorized (validator only sees delivered intents). The write is
		// retried on a context of its own per attempt and, if it still fails, owed on a queue discovery services
		// (lifecycle_upsert.go): the row is never left to a log line.
		if err := id.recordDiscoveryLifecycle(intent, job.BlockHeight); err != nil {
			id.logger.Printf("🚨 [LIFECYCLE] intent %s: %v", intent.IntentID, err)
		}

		// E.4 remediation: Two-phase marking to handle processing failures
		// Phase 1: Mark as in_progress - prevents concurrent processing
		if !id.markQueued(intent.IntentID) {
			status := id.getIntentStatus(intent.IntentID)
			id.logger.Printf("⚠️ Intent %s already %s, skipping", intent.IntentID, status.String())
			continue
		}

		id.logger.Printf("🎯 DISCOVERED NEW CERTEN INTENT in block %d!", job.BlockHeight)
		id.logger.Printf("   Intent ID: %s", intent.IntentID)
		id.logger.Printf("   Transaction: %s", intent.TransactionHash)
		id.logger.Printf("   Partition: %s", certenTx.Partition)
		id.logger.Printf("   Block Height: %d", job.BlockHeight)
		id.logger.Printf("   Intent Data: %+v", certenTx.IntentData)

		// Hand the intent to the intent workers and go on. Processing it takes minutes (consensus, the certificate wait, the
		// settlement), and this job used to do that itself, intent after intent: it held its block worker for the whole of the
		// slowest, the watermark could not pass the block, and the intents behind the first waited for it (RB8-H, the
		// remaining hold behind the 2026-10-18 lifecycle defect). The hand-off is kept in the retry journal before it is
		// queued, so an intent handed off is never lost with the process; the block is passed once every intent in it is
		// recorded and handed off, not once every one is processed.
		if err := id.handOffIntent(intent, job.BlockHeight); err != nil {
			// Not handed off, so not in progress: released for the next search of this block, which is kept for it.
			id.markFailed(intent.IntentID)
			return fmt.Errorf("intent %s of block %d could not be handed to the intent workers: %w", intent.IntentID, job.BlockHeight, err)
		}
		foundIntents++
	}

	if foundIntents > 0 {
		id.logger.Printf("✅ Worker %s found %d new intents in block %d and handed them to the intent workers",
			workerID, foundIntents, job.BlockHeight)
	}

	return nil
}

// errNoIntentWorkers: intents were found but nothing is running to process them.
var errNoIntentWorkers = errors.New("no intent workers are running")

// handOffIntent gives a found intent to the intent workers: kept in the retry journal first - so a hand-off outlives the
// process, exactly as a queued retry does (RB6-F12) - then queued. A full queue makes the caller wait for room, loudly, and
// never drops the intent; a stop while waiting leaves it kept for the next start. An intent that cannot be both kept and
// queued is an error, and the block is searched again.
func (id *IntentDiscovery) handOffIntent(intent *CertenIntent, blockHeight uint64) error {
	if id.intentCh == nil {
		return errNoIntentWorkers
	}
	job := &intentRetryJob{intent: intent, blockHeight: blockHeight}
	if err := id.keepRetry(job); err != nil {
		return err
	}
	select {
	case id.intentCh <- job:
		return nil
	default:
	}
	id.logger.Printf("⏳ [HANDOFF] intent %s of block %d waits for room in the intent queue (%d waiting for the intent workers)",
		intent.IntentID, blockHeight, len(id.intentCh))
	started := time.Now()
	select {
	case id.intentCh <- job:
		id.logger.Printf("[HANDOFF] intent %s of block %d queued after waiting %s", intent.IntentID, blockHeight,
			time.Since(started).Round(time.Millisecond))
		return nil
	case <-id.stopCh:
		return errors.New("stopped while waiting for room in the intent queue; the hand-off is kept for the next start")
	}
}

// requeueHandOff puts a hand-off the journal already keeps back on the intent queue (a start resuming it), waiting for room.
func (id *IntentDiscovery) requeueHandOff(job *intentRetryJob) error {
	if id.intentCh == nil {
		return errNoIntentWorkers
	}
	select {
	case id.intentCh <- job:
		return nil
	case <-id.stopCh:
		return errors.New("stopped while waiting for room in the intent queue")
	}
}

// startIntentWorkers starts n intent workers (zero: DefaultIntentWorkers) on id.intentCh and returns how many it started.
// They are counted, so a stop can be waited for.
func (id *IntentDiscovery) startIntentWorkers(n int) int {
	if n <= 0 {
		n = DefaultIntentWorkers
	}
	for i := 0; i < n; i++ {
		id.intentWG.Add(1)
		go id.intentWorker(fmt.Sprintf("intent-worker-%d", i+1))
	}
	return n
}

// WaitIntentWorkers returns when every intent worker has exited (after StopMonitoring: each finishes the intent it is
// running first, and processing an intent is not interruptible, so this can take as long as that intent).
func (id *IntentDiscovery) WaitIntentWorkers() { id.intentWG.Wait() }

// intentWorker processes the intents block jobs hand off, one at a time per worker.
func (id *IntentDiscovery) intentWorker(workerID string) {
	defer id.intentWG.Done()
	defer func() {
		if r := recover(); r != nil {
			id.logger.Printf("🚨 PANIC in intent worker %s: %v", workerID, r)
		}
		id.logger.Printf("🛑 Intent worker %s exited", workerID)
	}()
	for {
		select {
		case <-id.stopCh:
			return
		case job := <-id.intentCh:
			id.serveHandedOffIntent(job, workerID)
		}
	}
}

// serveHandedOffIntent runs one job so that a panic anywhere in it - the processing, the lifecycle write, the journal - is that
// job failing and not one worker fewer: the intent is released for the next search of its block, its journal entry stays kept
// for the next start, and the worker goes on to the next job (as a block search did for a panic, RB3-F151).
func (id *IntentDiscovery) serveHandedOffIntent(job *intentRetryJob, workerID string) {
	defer func() {
		if r := recover(); r != nil {
			id.logger.Printf("🚨 PANIC handling intent %s in worker %s: %v\n%s", job.intent.IntentID, workerID, r, debug.Stack())
			id.markFailedIfActive(job.intent.IntentID)
		}
	}()
	id.runHandedOffIntent(job, workerID)
}

// runHandedOffIntent processes one handed-off intent and ends it the way a block job used to: marked completed, or
// marked failed and either queued for another attempt at its proof or recorded failed in its lifecycle. Its journal entry
// ends with it; a failure that could not be recorded keeps the entry, so the next start resumes the intent rather than
// leave it `authorized`.
func (id *IntentDiscovery) runHandedOffIntent(job *intentRetryJob, workerID string) {
	intent := job.intent
	// A job queued before a pause waits for it to lift (RB3-F8); a stop leaves it kept.
	if !id.waitWhilePaused() {
		return
	}
	// From here the intent is in progress: a worker has started it. Until now it was only queued, and a paused intake
	// leaves it queued (RB3-F8: "in progress 0" means nothing is running).
	id.markStarted(intent.IntentID)
	id.logger.Printf("📦 Intent worker %s processing intent %s (block %d)", workerID, intent.IntentID, job.blockHeight)
	outcome, err := id.processHandedOff(job)
	if err != nil {
		id.logger.Printf("❌ Failed to process intent %s: %v", intent.IntentID, err)
		// E.4 remediation: Phase 2 (failure) - Mark as failed (allows re-acquire on retry),
		// unless the failure is structural and therefore final.
		id.markFailedClassified(intent.IntentID, err)

		// on_demand consensus-bound proof not yet available (benign DN-anchoring latency or a
		// transient DN/BVN CometBFT RPC blip): requeue off the worker critical path
		// instead of dropping the intent or silently downgrading to a basic proof. The error
		// is returned before any execution/anchor side effect, so the retry is replay-safe.
		if errors.Is(err, errChainedProofUnavailable) {
			id.logger.Printf("🔁 Intent %s requeued for consensus-bound proof retry", intent.IntentID)
			job.lastErr = err
			id.enqueueRetry(job)
			return
		}
		id.logger.Printf("   Intent %s marked as 'failed'", intent.IntentID)
		// Intent lifecycle: record the terminal failure.
		w := id.lifecycleFailureWriter()
		if w == nil {
			id.logger.Printf("🚨 [LIFECYCLE] intent %s failed but no lifecycle store is wired to record it; it stays kept for the next start", intent.IntentID)
			return
		}
		if lcErr := recordLifecycleFailed(w, intent.IntentID, err); lcErr != nil {
			id.logger.Printf("🚨 [LIFECYCLE] intent %s failed and the failure was not recorded (%v); it stays kept for the next start", intent.IntentID, lcErr)
			return
		}
		id.retryEnded(intent.IntentID)
		return
	}

	// E.4 remediation: Phase 2 (success) - Mark as completed.
	//
	// markCompleted is this PROCESS's in-memory dedup marker — "this node is
	// done handling this intent" — and stays where it is. What changes is the
	// sentence printed next to it.
	id.markCompleted(intent.IntentID)
	id.retryEnded(intent.IntentID)

	// STAGE 1. This line used to say "processed successfully and marked
	// complete" for every intent whose CONSENSUS committed, including the
	// ordinary case where the chain write had not resolved yet. On
	// 2026-08-25 it printed that at 07:33:41 for intent 1638327d…, whose
	// transaction confirmed at 07:34:32 — and it printed it directly beneath
	// a warning claiming the same settlement had failed. Both cannot be true,
	// and neither was.
	switch {
	case outcome == consensus.TargetChainOutcomeUnset:
		// Nothing reports no outcome with no error any more: a declined intent is an error, recorded
		// failed above (RB6-F12). Said by name should it ever happen, never read as a decline.
		id.logger.Printf("🚨 Intent %s got through consensus with no target-chain outcome reported", intent.IntentID)
	case outcome.IsConfirmed():
		id.logger.Printf("✅ Intent %s processed and its target-chain settlement is CONFIRMED",
			intent.IntentID)
	case outcome.IsFailed():
		id.logger.Printf("❌ Intent %s processed; target-chain settlement FAILED", intent.IntentID)
	default:
		// PENDING — the ordinary case. Name the resolver so the reader knows
		// where the terminal answer comes from and does not treat this as the
		// end of the story.
		id.logger.Printf("⏳ Intent %s processed; target-chain settlement is IN FLIGHT, not complete "+
			"— the proof cycle (Phase 7 observation, [SETTLEMENT-RESOLVED]) records the terminal "+
			"status and advances intent_lifecycle from 'settling'", intent.IntentID)
	}
}

// processHandedOff runs the intent. A panic in it is a failed intent, not a lost worker (RB3-F151 made the same rule for a
// block search).
func (id *IntentDiscovery) processHandedOff(job *intentRetryJob) (outcome consensus.TargetChainOutcome, err error) {
	defer func() {
		if r := recover(); r != nil {
			id.logger.Printf("🚨 PANIC processing intent %s: %v\n%s", job.intent.IntentID, r, debug.Stack())
			outcome, err = consensus.TargetChainFailed, fmt.Errorf("processing intent %s panicked: %v", job.intent.IntentID, r)
		}
	}()
	run := id.blockProcess
	if run == nil {
		run = id.processIntent
	}
	return run(job.intent, job.blockHeight)
}

// convertCertenTransactionToIntent converts a CertenTransaction from v3 API to canonical CertenIntent format
func (id *IntentDiscovery) convertCertenTransactionToIntent(certenTx *accumulate.CertenTransaction) (*CertenIntent, error) {
	if certenTx.Kernel != nil {
		return nil, fmt.Errorf("transaction %s: %w", certenTx.Hash, ErrKernelIntent)
	}
	// The whole decoded transaction, at LOG_LEVEL=debug only (RB5-F47).
	if accumulate.DebugLogging() {
		id.logger.Printf("🔍 [DEBUG-CONVERSION-INPUT] Converting CertenTransaction %s with %d IntentData elements: %+v",
			certenTx.Hash, len(certenTx.IntentData), certenTx.IntentData)
	}

	// Extract intent type from the transaction data
	intentType := "general" // Default

	// Initialize data containers for the 4 blobs using existing classification helpers
	var intentData, crossChainData, governanceData, replayData map[string]interface{}
	intentData = make(map[string]interface{})
	crossChainData = make(map[string]interface{})
	governanceData = make(map[string]interface{})
	replayData = make(map[string]interface{})

	// Extract the structured 4-blob data like legacy implementation
	// Legacy code properly extracts intentData, crossChainData, governanceData, replayData from the structured elements
	if intentDataBlob, ok := certenTx.IntentData["intentData"].(map[string]interface{}); ok {
		intentData = intentDataBlob
		id.logger.Printf("✅ [4-BLOB-EXTRACT] Found intentData blob with %d fields", len(intentData))
	}

	if crossChainBlob, ok := certenTx.IntentData["crossChainData"].(map[string]interface{}); ok {
		crossChainData = crossChainBlob
		id.logger.Printf("✅ [4-BLOB-EXTRACT] Found crossChainData blob with %d fields", len(crossChainData))
	}

	if governanceBlob, ok := certenTx.IntentData["governanceData"].(map[string]interface{}); ok {
		governanceData = governanceBlob
		id.logger.Printf("✅ [4-BLOB-EXTRACT] Found governanceData blob with %d fields", len(governanceData))
	}

	if replayBlob, ok := certenTx.IntentData["replayData"].(map[string]interface{}); ok {
		replayData = replayBlob
		id.logger.Printf("✅ [4-BLOB-EXTRACT] Found replayData blob with %d fields", len(replayData))
	}

	// A CERTEN intent is exactly the four JSON blobs, in order (data[0..3]: intent, cross-chain,
	// governance, replay) - what every client writes. Anything else is refused by name. When none of the
	// four was found this used to guess each element's role from its contents, and a transaction with
	// only some of them was built with the rest empty; the operation id is the hash of the four, so a
	// wrong guess made a different intent (RB3-F113).
	var missing, extra []string
	for _, name := range []string{"intentData", "crossChainData", "governanceData", "replayData"} {
		if _, ok := certenTx.IntentData[name].(map[string]interface{}); !ok {
			missing = append(missing, name)
		}
	}
	for key := range certenTx.IntentData {
		switch key {
		case "intentData", "crossChainData", "governanceData", "replayData":
		default:
			extra = append(extra, key)
		}
	}
	if len(missing) > 0 || len(extra) > 0 {
		sort.Strings(missing)
		sort.Strings(extra)
		return nil, fmt.Errorf("transaction %s is not a CERTEN intent of four JSON blobs (missing %v, unexpected %v)", certenTx.Hash, missing, extra)
	}

	// Use BuildCertenIntent to construct the canonical struct.
	// This handles field extraction + raw-JSON marshalling.
	// Canonicalization & operation_id computation are done later in the consensus pipeline.
	intent, err := BuildCertenIntent(
		certenTx.Hash,
		intentData,
		crossChainData,
		governanceData,
		replayData,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to build canonical CertenIntent: %w", err)
	}

	// Set partition info from CertenTransaction for L1-L3 proof generation
	// Normalize partition name to lowercase (e.g., "BVN0" -> "bvn0")
	if certenTx.Partition != "" {
		intent.Partition = strings.ToLower(certenTx.Partition)
	}
	// The BVN it was written on, for its L1-L3 proof (RB4-F46).
	intent.ProofPartition = certenTx.ProofPartition
	// Its block there: the member's commit block, whose time is BlockTime (RB5-F57).
	intent.ProofBlockIndex = certenTx.ProofBlockIndex
	// The minor block's own time, read with the block that carried the transaction: consensus data.
	intent.BlockTime = certenTx.Timestamp

	// Authoritative account: prefer the REAL transaction principal (the account the
	// writeData provably lives on, extracted from header.principal during discovery)
	// over the intent's self-declared organizationAdi. A malformed or spoofed intent
	// can declare a wrong / non-existent org ADI (e.g. "acc://o.acme"); trusting it
	// sends the L1 chained-proof lookup to an account that has no such entry, which
	// then stalls forever as "chained proof unavailable (retryable)". The discovered
	// principal (already including the /data suffix) is the source of truth - and without it there is
	// no account to prove: the declared organization is never used in its place (RB3-F112).
	if certenTx.AccountURL == "" {
		return nil, fmt.Errorf("transaction %s: no principal was read; the intent's declared organization is not an authority for which account to prove", certenTx.Hash)
	}
	{
		derived := intent.AccountURL
		intent.AccountURL = certenTx.AccountURL
		intent.OrganizationADI = strings.TrimSuffix(certenTx.AccountURL, "/data")
		if derived != "" && derived != certenTx.AccountURL {
			id.logger.Printf("🔗 [ACCOUNT] Proof account corrected to discovered principal %s (declared derived %q)",
				certenTx.AccountURL, derived)
		}
	}

	// Additional validation - ensure we have a proper intent ID
	if intent.IntentID == "" {
		return nil, fmt.Errorf("transaction %s produced invalid intent with empty IntentID", certenTx.Hash)
	}

	// Optional: For debugging purposes, compute the canonical 4-blob hash
	// Note: This is NOT stored in the intent; OperationCommitment will be computed
	// later in the consensus pipeline when building ValidatorBlock
	if id.logger != nil {
		// Marshal each blob for canonical hash computation (debugging only)
		intentJSON, _ := json.Marshal(intentData)
		crossJSON, _ := json.Marshal(crossChainData)
		govJSON, _ := json.Marshal(governanceData)
		replayJSON, _ := json.Marshal(replayData)

		// Canonicalize for debug hash
		canonIntent, _ := commitment.CanonicalizeJSON(intentJSON)
		canonCross, _ := commitment.CanonicalizeJSON(crossJSON)
		canonGov, _ := commitment.CanonicalizeJSON(govJSON)
		canonReplay, _ := commitment.CanonicalizeJSON(replayJSON)

		// Compute debug operation ID for logging
		_, debugOpID, debugErr := proof.ComputeCanonical4BlobHash(
			canonIntent, canonCross, canonGov, canonReplay,
		)
		if debugErr == nil {
			opID := "0x" + debugOpID

			// If intent.IntentID is empty, use the canonical operation hash as fallback
			if intent.IntentID == "" {
				intent.IntentID = opID
			}

			id.logger.Printf("🔄 Converted CERTEN transaction %s to intent %s (type: %s)",
				certenTx.Hash, intent.IntentID, intentType)
			id.logger.Printf("   Debug canonical operation_id: %s", opID)
			id.logger.Printf("   Intent has %d bytes intent data, %d bytes cross-chain data",
				len(intent.IntentData), len(intent.CrossChainData))
		}
	}

	return intent, nil
}

// parseCertenIntent has been removed - use convertCertenTransactionToIntent instead

// processIntent triggers consensus for the discovered intent
// PHASE 5: Now routes to batch system based on proofClass for PostgreSQL persistence
// Multi-Leg: Detects multi-leg intents and routes to chain-grouped leg processing
// chainedRetryBackoff returns an exponential backoff of base * 2^min(step, maxShift), capped
// at capDur. step is 0-based (first retry = step 0). Pure + bounded for deterministic testing.
func chainedRetryBackoff(base time.Duration, step, maxShift int, capDur time.Duration) time.Duration {
	if base <= 0 {
		base = time.Second
	}
	if step < 0 {
		step = 0
	}
	if step > maxShift {
		step = maxShift
	}
	d := base * time.Duration(1<<uint(step))
	if capDur > 0 && d > capDur {
		d = capDur
	}
	return d
}

// buildChainedCertenProof builds the L1-L3 consensus-bound CertenProof, retrying up to
// maxAttempts with exponential backoff to absorb DN-anchoring latency and transient DN/BVN
// CometBFT RPC failures. Fail-closed: returns the last error if every attempt fails (the
// underlying ProofBuilder is itself fail-closed — it recomputes each Merkle receipt and binds
// the BVN+DN consensus app_hash, so a returned proof is already cryptographically verified).
// proveV2 completes an intent's proof with its proof v2 once the chain requires the v3 intent certificate: built now,
// on the checkpoints the chain has verified, and the intent fails closed (retryably) without it, as it does without
// its chained proof. Before that, proof v2 is a shadow built in the background.
func (id *IntentDiscovery) proveV2(ctx context.Context, intentID, accountURL, txHash, partition string, cp *proof.CertenProof) error {
	required, maxMajors := false, uint64(0)
	if id.v2Gate != nil {
		var err error
		if required, maxMajors, err = id.v2Gate.ProofV2Bound(); err != nil {
			return fmt.Errorf("intent %s: %w: whether proof v2 is required: %v", intentID, errChainedProofUnavailable, err)
		}
	}
	switch {
	case required && id.v2Shadow == nil:
		return fmt.Errorf("intent %s: %w: the chain requires proof v2 and no prover is configured", intentID, errChainedProofTerminal)
	case required:
		// From the block after the rules v15 activation every v3 certificate must carry evidence 2.1; until then the certificate is built
		// exactly as before. An unreadable activation, or a prover that cannot build 2.1 while it is in force, retries the intent: it is
		// never proven under the other form.
		g1InForce := false
		if gg, ok := id.v2Gate.(ProofV2G1Gate); ok {
			var err error
			if g1InForce, err = gg.G1CrossPartitionRequired(); err != nil {
				return fmt.Errorf("intent %s: %w: whether evidence 2.1 is required: %v", intentID, errChainedProofUnavailable, err)
			}
		}
		var ev *proofv2.Evidence
		var err error
		switch p, can := id.v2Shadow.(ProofV2G1Prover); {
		case g1InForce && !can:
			return fmt.Errorf("intent %s: %w: evidence 2.1 is required and the prover cannot build it", intentID, errChainedProofUnavailable)
		case g1InForce:
			ev, err = p.ProveG1(ctx, intentID, accountURL, txHash, partition, maxMajors, true)
		default:
			ev, err = id.v2Shadow.Prove(ctx, intentID, accountURL, txHash, partition, maxMajors)
		}
		if err != nil {
			// The node no longer serves a governing page's admissible block (AGT-F104): failed at once, typed and with the cause kept
			// (%w). D2 fixes the admissible blocks by the transaction's own Directory anchor, so no retry can find a later one, and a
			// capture that kept pages is never replaced - retrying only repeats the refusal (proof_v2_history_test.go). Never executed
			// without its proof: the intent fails closed here, before any execution or anchor side effect.
			if ns := proofV2HistoryRefusal(err); ns != nil {
				return &ProofV2HistoryUnavailableError{Partition: ns.Partition, Height: ns.Block,
					Cause: fmt.Errorf("intent %s: %w: %w", intentID, errChainedProofTerminal, err)}
			}
			return fmt.Errorf("intent %s: %w: %v", intentID, errChainedProofUnavailable, err)
		}
		raw, err := json.Marshal(ev)
		if err != nil {
			return fmt.Errorf("intent %s: encode proof v2: %w", intentID, err)
		}
		cp.ProofV2 = raw
		id.logger.Printf("✅ [PROOF-V2] intent %s proven for its v3 certificate on %d verified major blocks", intentID, maxMajors)
	case id.v2Shadow != nil:
		id.v2Shadow.Build(intentID, accountURL, txHash, partition)
	}
	return nil
}

func (id *IntentDiscovery) buildChainedCertenProof(ctx context.Context, accountURL, txHash, partition, intentID string, maxAttempts int) (*proof.CertenProof, error) {
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	base := id.config.ChainedProofInlineBackoff
	if base <= 0 {
		base = 2 * time.Second
	}

	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		chainedProof, err := id.proofGenerator.GenerateChainedProof(ctx, accountURL, txHash, partition)
		if err == nil {
			complete := proof.ChainedProofToCompleteProof(chainedProof)
			id.logger.Printf("✅ [REAL-PROOF] L1-L4 chained proof generated for %s (attempt %d/%d):",
				intentID, attempt, maxAttempts)
			id.logger.Printf("   L1: TxChainIndex=%d, BVNMinorBlockIndex=%d",
				chainedProof.Layer1.TxChainIndex, chainedProof.Layer1.BVNMinorBlockIndex)
			id.logger.Printf("   L2: DNMinorBlockIndex=%d", chainedProof.Layer2.DNMinorBlockIndex)
			id.logger.Printf("   L3: DNConsensusHeight=%d", chainedProof.Layer3.DNConsensusHeight)
			if chainedProof.Layer4BVN != nil {
				id.logger.Printf("   L4-BVN: partition=%s signatures=%d threshold=%d",
					chainedProof.Layer4BVN.Partition, len(chainedProof.Layer4BVN.Signatures), chainedProof.Layer4BVN.Threshold)
			}
			if chainedProof.Layer4DN != nil {
				id.logger.Printf("   L4-DN:  partition=%s signatures=%d threshold=%d",
					chainedProof.Layer4DN.Partition, len(chainedProof.Layer4DN.Signatures), chainedProof.Layer4DN.Threshold)
			}

			req := &proof.ProofRequest{
				RequestID:       fmt.Sprintf("intent_%s", intentID),
				ProofType:       "chained_l1_l2_l3",
				TransactionHash: txHash,
				AccountURL:      accountURL,
			}
			adapter := proof.NewCertenProofAdapter(complete, req, id.validatorID)
			certenProof := adapter.ToCertenProof()
			if certenProof == nil {
				return nil, fmt.Errorf("chained proof adapter returned nil CertenProof for %s", intentID)
			}
			certenProof.LiteClientProof.ChainedProof = chainedProof
			return certenProof, nil
		}

		lastErr = err
		if attempt < maxAttempts {
			wait := chainedRetryBackoff(base, attempt-1, 30, 30*time.Second)
			id.logger.Printf("⏳ [REAL-PROOF] chained proof attempt %d/%d failed for %s: %v — retrying in %v",
				attempt, maxAttempts, intentID, err, wait)
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				return nil, fmt.Errorf("chained proof retry aborted for %s: %w", intentID, ctx.Err())
			case <-id.stopCh:
				return nil, fmt.Errorf("chained proof retry aborted for %s: shutting down", intentID)
			}
		}
	}
	return nil, lastErr
}

// enqueueRetry queues an intent for another attempt at its consensus-bound proof, kept in the retry journal first
// so the retry outlives this process (RB6-F12). A retry that cannot be both kept and queued is not dropped: its
// intent is recorded failed with the cause, so it never stays `authorized` with nothing left to move it. A full
// queue used to drop the retry with a log line claiming the intent "remains failed" - it was never recorded failed.
func (id *IntentDiscovery) enqueueRetry(job *intentRetryJob) {
	if id.retryCh == nil {
		id.abandonRetry(job, "no retry worker is running")
		return
	}
	if err := id.keepRetry(job); err != nil {
		id.abandonRetry(job, err.Error())
		return
	}
	select {
	case id.retryCh <- job:
	default:
		id.abandonRetry(job, fmt.Sprintf("the retry queue is full (%d waiting)", cap(id.retryCh)))
	}
}

// keepRetry records job in the retry journal.
func (id *IntentDiscovery) keepRetry(job *intentRetryJob) error {
	if id.retries == nil {
		return errors.New("no retry journal is configured, so the retry would not outlive this process")
	}
	last := ""
	if job.lastErr != nil {
		last = job.lastErr.Error()
	}
	if err := id.retries.Keep(PendingRetry{IntentID: job.intent.IntentID, BlockHeight: job.blockHeight,
		Attempts: job.attempts, LastError: last}); err != nil {
		return fmt.Errorf("the retry could not be kept: %w", err)
	}
	return nil
}

// retryEnded removes an ended retry from the journal.
func (id *IntentDiscovery) retryEnded(intentID string) {
	if id.retries == nil {
		return
	}
	if err := id.retries.Drop(intentID); err != nil {
		// Kept, it is resumed at the next start and ends again there; never lost.
		id.logger.Printf("⚠️ [RETRY] intent %s: its ended retry stays in the journal: %v", intentID, err)
	}
}

// abandonRetry ends a retry that cannot continue: its intent is recorded failed with the cause it was retried for.
func (id *IntentDiscovery) abandonRetry(job *intentRetryJob, why string) {
	cause := job.lastErr
	if cause == nil {
		cause = errChainedProofUnavailable
	}
	id.retryFailed(job, fmt.Errorf("%w; its retry on this validator ended: %s", cause, why))
}

// retryFailed records a retried intent's terminal failure and ends its retry. A failure that could not be recorded
// keeps the retry in the journal, so the next start resumes it rather than leave the intent `authorized`.
func (id *IntentDiscovery) retryFailed(job *intentRetryJob, cause error) {
	id.logger.Printf("❌ [RETRY] on_demand intent %s FAILED after %d attempt(s): %v", job.intent.IntentID, job.attempts, cause)
	w := id.lifecycleFailureWriter()
	if w == nil {
		id.logger.Printf("🚨 [LIFECYCLE] intent %s failed but no lifecycle store is wired to record it", job.intent.IntentID)
		return
	}
	if err := recordLifecycleFailed(w, job.intent.IntentID, cause); err != nil {
		id.logger.Printf("🚨 [LIFECYCLE] intent %s failed and the failure was not recorded (%v); its retry is kept for the next start",
			job.intent.IntentID, err)
		return
	}
	id.retryEnded(job.intent.IntentID)
}

// lifecycleFailureWriter is where terminal failures are recorded; nil when none is wired.
func (id *IntentDiscovery) lifecycleFailureWriter() lifecycleStatusWriter {
	if id.failureWriter != nil {
		return id.failureWriter
	}
	if id.repos != nil && id.repos.IntentLifecycle != nil {
		return id.repos.IntentLifecycle
	}
	return nil
}

// resumeRetriesLoop puts every retry an earlier run left unfinished back on the queue, rebuilding each intent from
// its block exactly as discovery built it. A block that cannot be searched now is tried again on the unsearched
// blocks' cadence until every kept retry is resumed.
func (id *IntentDiscovery) resumeRetriesLoop() {
	resumed := map[string]bool{}
	for !id.resumeRetriesOnce(resumed) {
		select {
		case <-id.stopCh:
			return
		case <-time.After(unsearchedRetryInterval):
		}
	}
}

// resumeRetriesOnce resumes every kept retry not resumed yet; it reports whether none is left.
func (id *IntentDiscovery) resumeRetriesOnce(resumed map[string]bool) bool {
	if id.retries == nil {
		return true
	}
	kept, err := id.retries.List()
	if err != nil {
		id.logger.Printf("🚨 [RETRY] the retry journal is unreadable: %v", err)
		return false
	}
	done := true
	for _, r := range kept {
		if resumed[r.IntentID] {
			continue
		}
		job := &intentRetryJob{intent: &CertenIntent{IntentID: r.IntentID}, blockHeight: r.BlockHeight, attempts: r.Attempts,
			lastErr: errChainedProofUnavailable}
		if r.LastError != "" {
			job.lastErr = errors.New(r.LastError)
		}
		ci, err := id.intentInBlock(r.BlockHeight, r.IntentID)
		switch {
		case errors.Is(err, errIntentNotInBlock):
			resumed[r.IntentID] = true
			id.abandonRetry(job, err.Error())
		case err != nil:
			id.logger.Printf("⚠️ [RETRY] intent %s: block %d cannot be searched to resume its retry yet: %v", r.IntentID, r.BlockHeight, err)
			done = false
		default:
			resumed[r.IntentID] = true
			job.intent = ci
			if r.Attempts == 0 && r.LastError == "" {
				// A hand-off that never ran (handOffIntent): not a retry, so it goes back to the intent workers and not behind a
				// retry's backoff. This process has not marked it, so it does; an intent a block search handed off already in
				// this run owns its own journal entry and is not queued twice.
				if !id.markQueued(r.IntentID) {
					id.logger.Printf("[HANDOFF] kept hand-off of intent %s (block %d) is already being handled by this run", r.IntentID, r.BlockHeight)
					continue
				}
				id.logger.Printf("🔁 [HANDOFF] resuming the hand-off of intent %s (block %d), which never ran", r.IntentID, r.BlockHeight)
				if err := id.requeueHandOff(job); err != nil {
					id.markFailed(r.IntentID)
					delete(resumed, r.IntentID)
					id.logger.Printf("⚠️ [HANDOFF] intent %s: %v; tried again later", r.IntentID, err)
					done = false
				}
				continue
			}
			id.logger.Printf("🔁 [RETRY] resuming the retry of intent %s (block %d, %d attempt(s) so far)", r.IntentID, r.BlockHeight, r.Attempts)
			id.enqueueRetry(job)
		}
	}
	return done
}

// errIntentNotInBlock is a kept retry whose intent its block does not carry.
var errIntentNotInBlock = errors.New("the intent is not in its block")

// intentInBlock rebuilds one intent from its block as discovery builds it.
func (id *IntentDiscovery) intentInBlock(height uint64, intentID string) (*CertenIntent, error) {
	intents, err := id.intentsOfBlock(height)
	if err != nil {
		return nil, err
	}
	for _, ci := range intents {
		if ci.IntentID == intentID {
			return ci, nil
		}
	}
	return nil, fmt.Errorf("%w: block %d carries no intent %s", errIntentNotInBlock, height, intentID)
}

// intentsOfBlock rebuilds every intent a block carries, as discovery builds them: one search of the block, the transactions
// of that block only, each converted exactly as discovery converts it, and one that does not convert (not a CERTEN intent of
// four blobs) skipped as discovery skips it.
func (id *IntentDiscovery) intentsOfBlock(height uint64) ([]*CertenIntent, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	txs, err := id.client.SearchCertenTransactions(ctx, int64(height))
	if err != nil {
		return nil, fmt.Errorf("search block %d: %w", height, err)
	}
	var intents []*CertenIntent
	for _, tx := range txs {
		if tx.BlockHeight != int64(height) {
			continue
		}
		ci, err := id.convertCertenTransactionToIntent(tx)
		if err != nil {
			continue
		}
		intents = append(intents, ci)
	}
	return intents, nil
}

// IntentsInBlock lists, as a set of intent ids, the intents a Directory Network block carries - found with the Accumulate
// client exactly as discovery's own retry finds one (intentInBlock): the id is the one discovery's conversion builds. A block
// that cannot be searched is an error, not an empty answer (RB8-G: `repair lifecycle-rows` owes a row only for an intent
// its block carries).
func IntentsInBlock(client accumulate.Client, height uint64) (map[string]bool, error) {
	id := &IntentDiscovery{client: client, logger: log.New(io.Discard, "", 0)}
	intents, err := id.intentsOfBlock(height)
	if err != nil {
		return nil, err
	}
	set := make(map[string]bool, len(intents))
	for _, ci := range intents {
		set[ci.IntentID] = true
	}
	return set, nil
}

// retryWorker drains the decoupled on_demand retry queue, re-attempting consensus-bound proof
// generation off the block-worker critical path. Safe to retry: the retryable error is returned
// before any execution/anchor side effect, and markInProgress + the persisted watermark prevent
// double-execution.
func (id *IntentDiscovery) retryWorker() {
	defer func() {
		if r := recover(); r != nil {
			id.logger.Printf("🚨 PANIC in intent retry worker: %v", r)
		}
		id.logger.Printf("🛑 Intent retry worker exited")
	}()
	id.logger.Printf("🔁 Intent retry worker started (on_demand consensus-bound proof requeue)")

	for {
		select {
		case <-id.stopCh:
			return
		case job := <-id.retryCh:
			id.handleRetryJob(job)
		}
	}
}

// handleRetryJob waits out the backoff for one retry job, re-processes the intent, and either
// marks it complete, re-enqueues it (if still retryable and attempts remain), or fails it closed.
func (id *IntentDiscovery) handleRetryJob(job *intentRetryJob) {
	job.attempts++
	maxAttempts := id.config.ChainedProofRequeueAttempts
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	base := id.config.ChainedProofRequeueBackoff
	if base <= 0 {
		base = 10 * time.Second
	}
	backoff := chainedRetryBackoff(base, job.attempts-1, 5, 5*time.Minute)

	select {
	case <-time.After(backoff):
	case <-id.stopCh:
		return
	}
	// A retry is an intent starting again: it waits for a paused intake too (RB3-F8).
	if !id.waitWhilePaused() {
		return
	}

	// Idempotency: skip if the intent already completed via any path. Its retry has ended either way: a path
	// processing it now ends it itself (and queues a retry of its own if it needs one).
	if id.getIntentStatus(job.intent.IntentID) == IntentStatusCompleted {
		id.retryEnded(job.intent.IntentID)
		return
	}
	if !id.markInProgress(job.intent.IntentID) {
		// Already in progress or completed elsewhere — do not double-process.
		id.retryEnded(job.intent.IntentID)
		return
	}

	id.logger.Printf("🔁 [RETRY %d/%d] Re-processing on_demand intent %s", job.attempts, maxAttempts, job.intent.IntentID)
	run := id.retryProcess
	if run == nil {
		run = id.processIntent
	}
	outcome, err := run(job.intent, job.blockHeight)
	if err == nil {
		id.markCompleted(job.intent.IntentID)
		id.retryEnded(job.intent.IntentID)
		// STAGE 1: "succeeded on retry" means the retry got the intent through
		// consensus. Whether its settlement has resolved is a separate fact and is
		// reported as one — this node's dedup marker is not a claim about the
		// target chain.
		id.logger.Printf("✅ [RETRY] on_demand intent %s got through consensus on retry %d/%d (target chain: %s)",
			job.intent.IntentID, job.attempts, maxAttempts, outcome.Normalize())
		return
	}

	id.markFailedClassified(job.intent.IntentID, err)
	job.lastErr = err
	if errors.Is(err, errChainedProofUnavailable) && job.attempts < maxAttempts {
		id.logger.Printf("⏳ [RETRY] on_demand intent %s proof still unavailable (attempt %d/%d): %v",
			job.intent.IntentID, job.attempts, maxAttempts, err)
		id.enqueueRetry(job)
		return
	}

	// Exhausted retries or terminal error — fail closed and record for alerting.
	id.retryFailed(job, err)
}

// processIntent runs one intent all the way through consensus.
//
// STAGE 1: returns the target-chain outcome alongside the error. A nil error means
// CONSENSUS committed; it says nothing about whether the chain write landed, and
// the caller used to read it as though it did.
// ReprocessIntent processes one intent again exactly as discovery processes it: found in its Directory Network
// block by the Accumulate transaction that carries it, converted as discovery converts it, and run through
// processIntent - so its round is re-derived and checked against the committed block. It exists for a repair that
// must reach one of the intent's members (RB4-F55; consensus.ArmMemberRepair). Nothing else in the block is
// touched; an intent being processed now, or permanently invalid, is refused; a transaction carrying another intent
// than the one named is refused.
func (id *IntentDiscovery) ReprocessIntent(ctx context.Context, dnBlock uint64, accumTxHash, intentID string) error {
	txs, err := id.client.SearchCertenTransactions(ctx, int64(dnBlock))
	if err != nil {
		return fmt.Errorf("search DN block %d: %w", dnBlock, err)
	}
	want := strings.ToLower(strings.TrimPrefix(accumTxHash, "0x"))
	for _, tx := range txs {
		if tx.BlockHeight != int64(dnBlock) || strings.ToLower(strings.TrimPrefix(tx.Hash, "0x")) != want {
			continue
		}
		ci, err := id.convertCertenTransactionToIntent(tx)
		if err != nil {
			return fmt.Errorf("transaction %s in DN block %d: %w", tx.Hash, dnBlock, err)
		}
		if ci.IntentID != intentID {
			return fmt.Errorf("transaction %s in DN block %d carries intent %s, not %s", tx.Hash, dnBlock, ci.IntentID, intentID)
		}
		id.mu.Lock()
		switch id.intentStatus[intentID] {
		case IntentStatusInProgress, IntentStatusQueued:
			id.mu.Unlock()
			return fmt.Errorf("intent %s is being processed now (or queued for it); not processed twice", intentID)
		case IntentStatusFailedPermanent:
			id.mu.Unlock()
			return fmt.Errorf("intent %s is permanently invalid; it is not processed again", intentID)
		}
		id.intentStatus[intentID] = IntentStatusInProgress
		id.mu.Unlock()

		id.logger.Printf("🔧 [REPROCESS] intent %s from DN block %d (transaction %s)", intentID, dnBlock, tx.Hash)
		run := id.reprocess
		if run == nil {
			run = id.processIntent
		}
		if _, err := run(ci, dnBlock); err != nil {
			id.markFailedClassified(intentID, err)
			return fmt.Errorf("reprocess intent %s: %w", intentID, err)
		}
		id.markCompleted(intentID)
		return nil
	}
	return fmt.Errorf("transaction %s is not in DN block %d", accumTxHash, dnBlock)
}

func (id *IntentDiscovery) processIntent(intent *CertenIntent, blockHeight uint64) (consensus.TargetChainOutcome, error) {
	id.logger.Printf("🚀 Processing Certen intent: %s", intent.IntentID)

	// ENTITLEMENT PRE-SCREEN.
	//
	// Cheap, local, and purely an optimisation — the authoritative gate is the
	// consensus rule in the ABCI app, which every validator runs and none can
	// skip. This one exists because building an L1-L4 chained proof is real CPU
	// (and, for on_demand, retries against Accumulate), and doing that work for
	// an intent that can never execute is free denial-of-service.
	//
	// Deliberately NOT a security boundary: it reads this node's cached
	// entitlement snapshot, which may lag. It only ever declines work this node
	// would otherwise do; it can never admit anything.
	if !id.entitlementPreScreen(intent) {
		// Refused before anything was spent - the same verdict the Phase 3 entitlement check would reach - and
		// returned as that refusal, so the caller records the intent failed as not_entitled. It used to return no
		// error and an unset outcome: the caller logged "declined before execution", wrote nothing, and the intent
		// stayed `authorized` for good with nothing left to move it (RB6-F12).
		return consensus.TargetChainFailed, fmt.Errorf("intent %s declined before any work: %w: principal %q holds no entitlement in this validator's current epoch",
			intent.IntentID, consensus.ErrNotEntitled, intent.AccountURL)
	}

	// Detect if this is a multi-leg intent
	isMultiLeg, err := intent.IsMultiLeg()
	if err != nil {
		id.logger.Printf("⚠️ Failed to detect multi-leg status for %s: %v", intent.IntentID, err)
	}

	// A multi-leg intent always takes the multi-leg path. It used to be gated on a leg-completion
	// handler being wired - a handler whose completion callbacks nothing called, so it coordinated
	// nothing; each chain member's outcome is recorded where it is known instead (RB3-F50).
	if isMultiLeg {
		return id.processMultiLegIntent(intent, blockHeight)
	}

	// The discovered principal, never the declared organization (RB3-F112).
	accountURL := intent.AccountURL
	if accountURL == "" {
		return consensus.TargetChainFailed, fmt.Errorf("intent %s: no discovered principal to prove", intent.IntentID)
	}
	id.logger.Printf("🏗️ Using data account for proof: %s", accountURL)

	// 1️⃣ Extract proof class - CRITICAL for routing
	proofClass, err := intent.GetProofClass()
	if err != nil {
		id.logger.Printf("❌ Failed to extract proof class for intent %s: %v", intent.IntentID, err)
		return consensus.TargetChainFailed, fmt.Errorf("extract proof class for intent %s: %w", intent.IntentID, err)
	}
	id.logger.Printf("📋 Intent %s has proofClass: %s", intent.IntentID, proofClass)

	// 2️⃣ Generate a REAL L1-L3 chained proof via lite client's ProofBuilder
	var certenProof *proof.CertenProof

	if id.proofGenerator != nil {
		ctx, cancel := context.WithTimeout(context.Background(), id.config.BFTTimeout)
		defer cancel()

		// REAL L1-L3 consensus-bound chained proof (requires txHash, partition, CometBFT binding).
		realProofApplicable := id.proofGenerator.HasRealProofBuilder() && intent.TransactionHash != "" && intent.ProofPartition != ""
		if realProofApplicable {
			// on_demand (financial) gets in-line retry to absorb DN-anchoring latency / transient
			// DN-BVN RPC blips; on_cadence makes a single attempt and may fall back to a basic proof.
			inlineAttempts := 1
			if proofClass == "on_demand" {
				inlineAttempts = id.config.ChainedProofInlineRetries
			}
			id.logger.Printf("🔗 [REAL-PROOF] Generating L1-L4 chained proof for %s (txHash=%s, partition=%s, attempts=%d)",
				intent.IntentID, intent.TransactionHash[:16]+"...", intent.ProofPartition, inlineAttempts)

			if id.v2Shadow != nil {
				keyBook, keyPage := declaredKeyPage(intent)
				id.captureV2(intent.IntentID, accountURL, intent.TransactionHash, keyBook, keyPage)
			}
			cp, perr := id.buildChainedCertenProof(ctx, accountURL, intent.TransactionHash, intent.ProofPartition, intent.IntentID, inlineAttempts)
			if perr != nil {
				id.logger.Printf("⚠️ [REAL-PROOF] L1-L4 chained proof unavailable for %s: %v", intent.IntentID, perr)
			} else {
				if err := id.proveV2(ctx, intent.IntentID, accountURL, intent.TransactionHash, intent.ProofPartition, cp); err != nil {
					return consensus.TargetChainFailed, err
				}
				certenProof = cp
				id.logger.Printf("✅ [REAL-PROOF] CertenProof created with L1-L4 chained proof for %s", intent.IntentID)
			}
		}

		// EVERY intent REQUIRES the consensus-bound chained proof, whatever its proof class.
		// None may silently downgrade to a basic account proof. If it is unavailable, fail
		// closed HERE — before any execution/anchor side effect — so the caller can requeue
		// (retryable, e.g. DN-anchoring latency / transient RPC) or surface a terminal failure
		// (misconfig).
		//
		// THIS USED TO APPLY TO on_demand ONLY. on_cadence fell through to the basic-proof
		// fallback below, so whenever the BVN CometBFT endpoint was unreachable it settled on a
		// proof with no L1-L3 consensus binding — and said so only in a log line that reads like
		// routine information. Observed live 2026-08-03: with the BVN RPC ports closed after a
		// testnet migration, on_demand refused and retried while on_cadence reported
		// "Falling back to basic proof" and proceeded to anchor and settle.
		//
		// That made proof strength depend on proof CLASS rather than on what was actually
		// proven, which is the opposite of the intended guarantee. Batched intents are not
		// cheaper to verify — they share an anchor and a BLS attestation, nothing else. Each
		// still carries its own operationID, its own executionCommitment and its own leaf, and
		// each must be backed by the same chained proof.
		if certenProof == nil {
			if !realProofApplicable {
				return consensus.TargetChainFailed, fmt.Errorf("intent %s (proofClass=%s): %w (realBuilder=%v txHash=%q proof partition=%q)",
					intent.IntentID, proofClass, errChainedProofTerminal,
					id.proofGenerator.HasRealProofBuilder(), intent.TransactionHash, intent.ProofPartition)
			}
			return consensus.TargetChainFailed, fmt.Errorf("intent %s (proofClass=%s): %w", intent.IntentID, proofClass, errChainedProofUnavailable)
		}

		// The basic-proof fallback that used to live here is DELETED.
		//
		// There is no "basic proof" in Certen — it was a proof-of-concept artifact from early
		// development. What it did in production was settle intents on an account proof with no
		// L1-L3 consensus binding whenever the chained proof was unavailable, and it announced
		// that with an informational log line. Worse, when the fallback itself failed it logged
		// "Proceeding without proof ... (proof failure allowed for cadence intents)" and carried
		// on with NO proof at all.
		//
		// Both behaviours were reachable only for on_cadence, so proof strength depended on
		// proof CLASS rather than on what had actually been proven. It is all or nothing:
		// certenProof is non-nil past this point or the intent has already failed closed above.
		if certenProof == nil {
			return consensus.TargetChainFailed, fmt.Errorf("intent %s (proofClass=%s): no CertenProof after the chained-proof "+
				"stage; refusing to proceed — Certen has no degraded proof mode",
				intent.IntentID, proofClass)
		}
	} else {
		// No proof generator at all. This is a hard error for EVERY proof class: an intent
		// cannot be settled without a Certen proof, and on_cadence is not a weaker tier.
		id.logger.Printf("❌ intent %s (proofClass=%s) REQUIRES a ProofGenerator but none is configured",
			intent.IntentID, proofClass)
		return consensus.TargetChainFailed, fmt.Errorf("intent %s (proofClass=%s) requires a ProofGenerator but none is configured",
			intent.IntentID, proofClass)
	}

	// 4️⃣ Execute via canonical BFT API – ValidatorBlock creation
	//
	// STAGE 1: the outcome is captured, not discarded. Completing this call means
	// CONSENSUS committed; whether the target-chain write landed is a separate
	// fact, and reading the first as the second is what produced "processed
	// successfully and marked complete" 51 seconds early.
	outcome := consensus.TargetChainOutcomeUnset
	if id.bftConsensus != nil {
		ctx, cancel := context.WithTimeout(context.Background(), id.config.BFTTimeout)
		defer cancel()

		outcome, err = id.executeCanonical(ctx, intent, certenProof, blockHeight)
		if err != nil {
			id.logger.Printf("❌ Canonical BFT consensus execution failed for intent %s: %v", intent.IntentID, err)
			return consensus.TargetChainFailed, err
		}

		id.logger.Printf("✅ Canonical BFT consensus execution completed for intent: %s (target chain: %s)",
			intent.IntentID, outcome.Normalize())
	} else {
		// An intent is never counted as processed without consensus. It used to be skipped here and
		// returned as handled, with an unset outcome (RB3 sweep).
		return consensus.TargetChainFailed, fmt.Errorf("intent %s: no BFT consensus is configured; it cannot be processed", intent.IntentID)
	}

	id.mu.Lock()
	id.intentCount++
	id.mu.Unlock()

	return outcome, nil
}

// =============================================================================
// Multi-Leg Intent Processing
// =============================================================================

// processMultiLegIntent handles intents with multiple legs
// Registers the legs, builds the L1-L3 chained proof fail-closed, and runs the intent through consensus,
// which settles one batch member per target chain.
func (id *IntentDiscovery) processMultiLegIntent(intent *CertenIntent, blockHeight uint64) (consensus.TargetChainOutcome, error) {
	id.logger.Printf("🔀 Processing multi-leg intent: %s", intent.IntentID)

	// Get execution mode
	execMode, err := intent.GetExecutionMode()
	if err != nil {
		execMode = "sequential"
	}
	id.logger.Printf("   Execution mode: %s", execMode)

	// Get leg count
	legCount, err := intent.GetLegCount()
	if err != nil {
		return consensus.TargetChainFailed, fmt.Errorf("get leg count: %w", err)
	}
	id.logger.Printf("   Leg count: %d", legCount)

	// Group legs by target chain
	legsGrouped, err := intent.GetLegsGroupedByChain()
	if err != nil {
		return consensus.TargetChainFailed, fmt.Errorf("group legs by chain: %w", err)
	}
	id.logger.Printf("   Chain groups: %v", func() []string {
		keys := make([]string, 0, len(legsGrouped))
		for k := range legsGrouped {
			keys = append(keys, k)
		}
		return keys
	}())

	// Generate proofs (same for all legs). The discovered principal, never the declared organization,
	// and the intent's own proof class, never a default (RB3-F112).
	accountURL := intent.AccountURL
	if accountURL == "" {
		return consensus.TargetChainFailed, fmt.Errorf("multi-leg intent %s: no discovered principal to prove", intent.IntentID)
	}

	proofClass, err := intent.GetProofClass()
	if err != nil {
		return consensus.TargetChainFailed, fmt.Errorf("extract proof class for multi-leg intent %s: %w", intent.IntentID, err)
	}

	// Generate CertenProof
	var certenProof *proof.CertenProof

	if id.proofGenerator != nil {
		ctx, cancel := context.WithTimeout(context.Background(), id.config.BFTTimeout)
		defer cancel()

		// REAL L1-L3 consensus-bound chained proof (same fail-closed policy as single-leg).
		realProofApplicable := id.proofGenerator.HasRealProofBuilder() && intent.TransactionHash != "" && intent.ProofPartition != ""
		if realProofApplicable {
			inlineAttempts := 1
			if proofClass == "on_demand" {
				inlineAttempts = id.config.ChainedProofInlineRetries
			}
			id.logger.Printf("🔗 [MULTI-LEG] Generating L1-L3 chained proof for %s (attempts=%d)", intent.IntentID, inlineAttempts)

			if id.v2Shadow != nil {
				keyBook, keyPage := declaredKeyPage(intent)
				id.captureV2(intent.IntentID, accountURL, intent.TransactionHash, keyBook, keyPage)
			}
			cp, perr := id.buildChainedCertenProof(ctx, accountURL, intent.TransactionHash, intent.ProofPartition, intent.IntentID, inlineAttempts)
			if perr != nil {
				id.logger.Printf("⚠️ [MULTI-LEG] L1-L3 chained proof unavailable for %s: %v", intent.IntentID, perr)
			} else {
				if err := id.proveV2(ctx, intent.IntentID, accountURL, intent.TransactionHash, intent.ProofPartition, cp); err != nil {
					return consensus.TargetChainFailed, err
				}
				certenProof = cp
				id.logger.Printf("✅ [MULTI-LEG] CertenProof created for all legs of %s", intent.IntentID)
			}
		}

		// EVERY multi-leg intent REQUIRES the consensus-bound chained proof — no silent
		// downgrade, whatever the proof class. Fail closed here; RegisterIntent (above) is
		// idempotent so the requeue is replay-safe.
		if certenProof == nil {
			if !realProofApplicable {
				return consensus.TargetChainFailed, fmt.Errorf("multi-leg intent %s (proofClass=%s): %w (realBuilder=%v txHash=%q proof partition=%q)",
					intent.IntentID, proofClass, errChainedProofTerminal,
					id.proofGenerator.HasRealProofBuilder(), intent.TransactionHash, intent.ProofPartition)
			}
			return consensus.TargetChainFailed, fmt.Errorf("multi-leg intent %s (proofClass=%s): %w", intent.IntentID, proofClass, errChainedProofUnavailable)
		}

		// The multi-leg basic-proof fallback is DELETED. There is no "basic proof" in Certen —
		// it was an early proof-of-concept, and in production it settled on_cadence multi-leg
		// intents with no L1-L3 consensus binding whenever the chained proof was unavailable.
		// Past this point certenProof is non-nil or the intent has already failed closed.
	} else {
		// No proof generator configured at all — no intent can proceed without a proof,
		// whatever its class.
		return consensus.TargetChainFailed, fmt.Errorf("multi-leg intent %s (proofClass=%s) requires a ProofGenerator but none is configured",
			intent.IntentID, proofClass)
	}

	// Execute via BFT consensus. STAGE 1: same rule as the single-leg path — the
	// settlement outcome is carried out rather than inferred from a nil error.
	outcome := consensus.TargetChainOutcomeUnset
	if id.bftConsensus != nil {
		ctx, cancel := context.WithTimeout(context.Background(), id.config.BFTTimeout)
		defer cancel()

		outcome, err = id.executeCanonical(ctx, intent, certenProof, blockHeight)
		if err != nil {
			id.logger.Printf("❌ BFT consensus failed for multi-leg intent %s: %v", intent.IntentID, err)
			return consensus.TargetChainFailed, err
		}
		id.logger.Printf("✅ BFT consensus completed for multi-leg intent: %s (target chain: %s)",
			intent.IntentID, outcome.Normalize())
	} else {
		return consensus.TargetChainFailed, fmt.Errorf("multi-leg intent %s: no BFT consensus is configured; it cannot be processed", intent.IntentID)
	}

	id.mu.Lock()
	id.intentCount++
	id.mu.Unlock()

	return outcome, nil
}

// Helper methods

// isCertenIntent checks if a transaction is a Certen intent (CRITICAL legacy method)
func (id *IntentDiscovery) isCertenIntent(tx *accumulate.Transaction) bool {
	// A kernel-format intent (item 0 a derivation index) is never a CERTEN intent, whatever its memo or item count: a
	// three-leg kernel intent has exactly four items (kernel_intents.go).
	if isKernelFormatBody(tx.Data) {
		return false
	}
	// Check for CERTEN_INTENT memo in transaction header
	// Accept both "CERTEN_INTENT" (canonical) and "certen-intent" (legacy) formats
	if header, ok := tx.Data["header"].(map[string]interface{}); ok {
		if memo, ok := header["memo"].(string); ok {
			if memo == CERTEN_INTENT_MEMO || strings.EqualFold(memo, "certen-intent") {
				return true
			}
		}
	}

	// Check for CERTEN_INTENT memo in transaction data (fallback)
	// Accept both "CERTEN_INTENT" (canonical) and "certen-intent" (legacy) formats
	if data, ok := tx.Data["memo"]; ok {
		if memo, ok := data.(string); ok {
			if memo == CERTEN_INTENT_MEMO || strings.EqualFold(memo, "certen-intent") {
				return true
			}
		}
	}

	// Also check if transaction type is writeData with correct structure
	if body, ok := tx.Data["body"].(map[string]interface{}); ok {
		if txType, ok := body["type"].(string); ok && txType == "writeData" {
			// Check for DoubleHashDataEntry with 4 data elements
			if entry, ok := body["entry"].(map[string]interface{}); ok {
				if entryType, ok := entry["type"].(string); ok && entryType == "doubleHash" {
					if data, ok := entry["data"].([]interface{}); ok && len(data) == 4 {
						return true
					}
				}
			}
		}
	}

	return false
}

// markInProgress atomically checks if an intent can be processed and marks it as in_progress
// E.4 remediation: Two-phase marking to handle processing failures
// Returns true if the intent was newly marked as in_progress, false if already processing/completed
func (id *IntentDiscovery) markInProgress(intentID string) bool {
	return id.acquire(intentID, IntentStatusInProgress)
}

// markQueued claims an intent for the intent workers exactly as markInProgress claims it for processing - the same intent is
// never handed off twice - but marks it queued, not in progress: no worker has started it (markStarted does that).
func (id *IntentDiscovery) markQueued(intentID string) bool {
	return id.acquire(intentID, IntentStatusQueued)
}

// markStarted moves a queued intent to in progress when a worker starts it.
func (id *IntentDiscovery) markStarted(intentID string) {
	id.mu.Lock()
	defer id.mu.Unlock()
	id.intentStatus[intentID] = IntentStatusInProgress
}

// acquire claims an intent in the given status; false when it is already queued, in progress, completed or unfixable.
func (id *IntentDiscovery) acquire(intentID string, to IntentStatus) bool {
	id.mu.Lock()
	defer id.mu.Unlock()

	status, exists := id.intentStatus[intentID]
	if exists {
		// Only allow processing if not already queued, in_progress or completed.
		// Failed intents CAN be retried — EXCEPT permanently invalid ones,
		// which no retry can fix and which would otherwise be rediscovered and
		// re-refused on every poll for the life of the process.
		if status == IntentStatusInProgress ||
			status == IntentStatusQueued ||
			status == IntentStatusCompleted ||
			status == IntentStatusFailedPermanent {
			return false // Already being processed, completed, or unfixable
		}
	}

	id.intentStatus[intentID] = to
	id.intentCount++
	return true
}

// markCompleted marks an intent as successfully completed
// E.4 remediation: Two-phase marking - final success state
func (id *IntentDiscovery) markCompleted(intentID string) {
	id.mu.Lock()
	defer id.mu.Unlock()
	id.intentStatus[intentID] = IntentStatusCompleted
}

// markFailed marks an intent as failed (can be retried later)
// E.4 remediation: Two-phase marking - failure state allows retry
//
// A permanently invalid intent is recorded as terminal instead, so it is not
// rediscovered and re-refused on every subsequent poll.
func (id *IntentDiscovery) markFailed(intentID string) {
	id.mu.Lock()
	defer id.mu.Unlock()
	id.intentStatus[intentID] = IntentStatusFailed
}

// markFailedIfActive is markFailed for a recovered panic: the intent is marked failed only while it is still queued or in
// progress (compare-and-set under the lock). A panic after the intent was processed and marked completed (the journal write
// that ends its retry, the log switch) leaves it completed, and a terminal failure stays terminal.
func (id *IntentDiscovery) markFailedIfActive(intentID string) {
	id.mu.Lock()
	defer id.mu.Unlock()
	switch id.intentStatus[intentID] {
	case IntentStatusQueued, IntentStatusInProgress:
		id.intentStatus[intentID] = IntentStatusFailed
	}
}

// markFailedTerminal records a failure that no retry can fix.
func (id *IntentDiscovery) markFailedTerminal(intentID string) {
	id.mu.Lock()
	defer id.mu.Unlock()
	id.intentStatus[intentID] = IntentStatusFailedPermanent
}

// markFailedClassified routes an intent to the retryable or terminal failure
// state based on the error. Classification lives here rather than at each call
// site so a new terminal condition only has to be wrapped, not wired.
func (id *IntentDiscovery) markFailedClassified(intentID string, err error) {
	if errors.Is(err, consensus.ErrIntentPermanentlyInvalid) {
		id.logger.Printf("⛔ Intent %s is permanently invalid; will not be retried: %v", intentID, err)
		id.markFailedTerminal(intentID)
		return
	}
	id.markFailed(intentID)
}

// getIntentStatus returns the current status of an intent
func (id *IntentDiscovery) getIntentStatus(intentID string) IntentStatus {
	id.mu.RLock()
	defer id.mu.RUnlock()
	return id.intentStatus[intentID]
}

// DEPRECATED: Use markInProgress for race-free two-phase processing
func (id *IntentDiscovery) markIfNew(intentID string) bool {
	return id.markInProgress(intentID)
}

// DEPRECATED: Use getIntentStatus instead
func (id *IntentDiscovery) isIntentProcessed(intentID string) bool {
	id.mu.RLock()
	defer id.mu.RUnlock()
	status := id.intentStatus[intentID]
	return status == IntentStatusCompleted || status == IntentStatusInProgress || status == IntentStatusQueued
}

// DEPRECATED: Use markCompleted instead
func (id *IntentDiscovery) markIntentProcessed(intentID string) {
	id.markCompleted(intentID)
}

// GetMetrics returns discovery service metrics
func (id *IntentDiscovery) GetMetrics() map[string]interface{} {
	id.mu.RLock()
	defer id.mu.RUnlock()

	// E.4 remediation: Count intents by status
	var inProgress, completed, failed int
	for _, status := range id.intentStatus {
		switch status {
		case IntentStatusInProgress:
			inProgress++
		case IntentStatusCompleted:
			completed++
		case IntentStatusFailed:
			failed++
		}
	}

	return map[string]interface{}{
		"is_monitoring":        id.isMonitoring,
		"last_processed_block": id.lastProcessedBlock,
		"intents_discovered":   id.intentCount,
		"intents_total":        len(id.intentStatus),
		"intents_in_progress":  inProgress,
		"intents_completed":    completed,
		"intents_failed":       failed,
		"accumulate_url":       id.accumulateURL,
	}
}

// Data categorization helper methods for proper blob separation

// isIntentData checks if data should go into intentData blob
func (id *IntentDiscovery) isIntentData(data map[string]interface{}) bool {
	// Check for known intent data fields
	_, hasKind := data["kind"]
	_, hasVersion := data["version"]
	_, hasIntentType := data["intentType"]
	_, hasOrganizationADI := data["organizationAdi"]
	_, hasDescription := data["description"]

	return hasKind || hasVersion || hasIntentType || hasOrganizationADI || hasDescription
}

// isCrossChainData checks if data should go into crossChainData blob
func (id *IntentDiscovery) isCrossChainData(data map[string]interface{}) bool {
	// Check for known cross-chain fields
	_, hasProtocol := data["protocol"]
	_, hasLegs := data["legs"]
	_, hasOperationGroupId := data["operationGroupId"]
	_, hasTargetChain := data["targetChain"]
	_, hasAtomicity := data["atomicity"]
	_, hasChainId := data["chainId"]

	return hasProtocol || hasLegs || hasOperationGroupId || hasTargetChain || hasAtomicity || hasChainId
}

// isGovernanceData checks if data should go into governanceData blob
func (id *IntentDiscovery) isGovernanceData(data map[string]interface{}) bool {
	// Check for known governance fields
	_, hasAuthorization := data["authorization"]
	_, hasGovernance := data["governance"]
	_, hasRequiredKeyBook := data["required_key_book"]
	_, hasRequiredKeyPage := data["required_key_page"]
	_, hasSignatureThreshold := data["signature_threshold"]
	_, hasRoles := data["roles"]

	return hasAuthorization || hasGovernance || hasRequiredKeyBook || hasRequiredKeyPage || hasSignatureThreshold || hasRoles
}

// isReplayData checks if data should go into replayData blob
func (id *IntentDiscovery) isReplayData(data map[string]interface{}) bool {
	// Check for known replay protection fields
	_, hasNonce := data["nonce"]
	_, hasClientNonce := data["clientNonce"]
	_, hasClientOperationId := data["clientOperationId"]
	_, hasCreatedAt := data["createdAt"]
	_, hasNotBefore := data["notBefore"]
	_, hasExpiresAt := data["expiresAt"]
	_, hasReplayProtection := data["replayProtection"]
	_, hasMaxExecutionDelay := data["maxExecutionDelaySeconds"]

	return hasNonce || hasClientNonce || hasClientOperationId || hasCreatedAt || hasNotBefore || hasExpiresAt || hasReplayProtection || hasMaxExecutionDelay
}

// DeclaredEffectsFrom collects what an intent's legs committed in advance to emitting (RB-4).
//
// Returns the JSON array to store, how many events were found, and an error if it could not be
// encoded. A NIL first return with a nil error is impossible: reaching this function at all means the
// envelope parsed, and that fact is what the caller records.
//
// ── WHY AN EMPTY ARRAY IS NOT NIL ───────────────────────────────────────────────────────────────────
//
// The caller stores nil as SQL NULL and `[]` as an empty JSON array, and those mean different things
// all the way to an auditor's report:
//
//	NULL  we do not know what this transaction committed to
//	[]    the envelope parsed and NOTHING was committed to — a native transfer, say
//
// An attestation on a leg that declared events proves those events OCCURRED, because the validator
// refuses to attest otherwise. So `[]` lets a downstream report say "the question does not arise",
// while NULL only lets it say "this cannot be answered". Collapsing them manufactures a claim out of
// silence, which is why `make(...)` here is deliberate and `var declared []T` would be a bug.
//
// Every leg is read, not just leg 0: a commitment is a commitment whichever leg made it.
func DeclaredEffectsFrom(envelope *consensus.CrossChainEnvelope) (json.RawMessage, int, error) {
	if envelope == nil {
		return nil, 0, nil
	}
	declared := make([]consensus.ExpectedEventPayload, 0)
	for _, l := range envelope.Legs {
		if l.ExecutionPayload == nil {
			continue
		}
		declared = append(declared, l.ExecutionPayload.ExpectedEvents...)
	}
	encoded, err := json.Marshal(declared)
	if err != nil {
		return nil, 0, err
	}
	return encoded, len(declared), nil
}

// lifecycleStatusWriter is the part of the lifecycle repository the terminal-failure write needs.
type lifecycleStatusWriter interface {
	UpdateStatus(ctx context.Context, intentID string, newStatus database.IntentLifecycleStatus,
		opts ...database.UpdateOption) error
}

// lifecycleWriteTimeout bounds the terminal-failure write made after an intent was processed.
const lifecycleWriteTimeout = 15 * time.Second

// recordLifecycleFailed records an intent's terminal failure on a context of its own.
//
// processBlock's context covers the block scan and lasts 30s; processIntent runs under the BFT
// timeout, which is minutes, so by the time it returns a failure that context has expired. Writing
// the failure on it failed every time with "context deadline exceeded", and failed intents were
// never recorded as failed.
func recordLifecycleFailed(w lifecycleStatusWriter, intentID string, cause error) error {
	ctx, cancel := context.WithTimeout(context.Background(), lifecycleWriteTimeout)
	defer cancel()
	return w.UpdateStatus(ctx, intentID, database.IntentLifecycleFailed,
		database.WithErrorMessage(lifecycleErrorMessage(cause)), database.WithFailureClass(failureClassOf(cause)))
}

// failureClassOf is why processing an intent failed, read from the typed error the failure carries - never
// from its message (RB4-F13). Its own defect first: a permanently invalid intent is refused whatever else
// went wrong. An error none of the classes types is CERTEN failing to process it.
func failureClassOf(err error) database.IntentFailureClass {
	switch {
	case errors.Is(err, consensus.ErrIntentPermanentlyInvalid):
		return database.FailureRefused
	case errors.Is(err, consensus.ErrNotEntitled):
		return database.FailureNotEntitled
	case errors.Is(err, consensus.ErrGovernanceUnsatisfied):
		return database.FailureGovernanceUnsatisfied
	case errors.Is(err, consensus.ErrGovernanceUnavailable):
		return database.FailureGovernanceUnavailable
	}
	return database.FailureProcessingFailed
}

// declaredKeyPage is the key book and page an intent's governance data declares; empty when it declares none or cannot be read.
func declaredKeyPage(ci *consensus.CertenIntent) (keyBook, keyPage string) {
	gov, err := ci.ParseGovernance()
	if err != nil || gov == nil {
		return "", ""
	}
	return gov.Authorization.RequiredKeyBook, gov.Authorization.RequiredKeyPage
}
