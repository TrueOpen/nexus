package probe

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"sync"
)

// The probe content (C5 §2.1 第 1、2、3 条):
//
//   - every template probe chain gets a system prompt written fresh for it by
//     a SystemPromptWriter (a model call off the user request path) from one
//     style seed of a pool of >= 500; the pool is a source of style, not a
//     stock of prompts, so a prompt is never sent twice and a template is used
//     at most once per Worker (MinerUsedFilter checks the SHA-256 and asks
//     for a new one on a collision);
//   - seeds and families used in a published conviction are retired for good;
//   - user turns come from private parametric generators, never from public
//     benchmark corpora;
//   - generation parameters are drawn as whole tuples from the recent real
//     requests of the model (joint, not per field), lengths likewise;
//   - a chain has 2..8 turns drawn from the real depth distribution, the
//     next turn continues on the Worker's own previous output, and the wait
//     between turns is drawn from the real inter-turn gaps;
//   - about 2% of probes replay a recent probe input with a fresh salt, as
//     client retries do.
//
// Prefix-clone probes (C5 §2.1 第 4 条, parameters 116 and 117) are not built:
// the user decided they stay off (整合版 §15).

// StyleSeed is one entry of the style seed pool.
type StyleSeed struct {
	ID        string
	FamilyID  string
	Industry  string
	Tone      string
	Structure string
}

// SystemPromptWriter writes a new system prompt in the style of a seed. It is
// a model call run by the probe generator's own worker pool, never on the
// path of a user request. attempt counts the retries after a collision.
type SystemPromptWriter interface {
	Write(ctx context.Context, seed StyleSeed, attempt int) (string, error)
}

// UserTurnWriter writes the next user turn of a chain from the system prompt
// and the conversation so far (the Worker's real outputs included).
type UserTurnWriter interface {
	NextTurn(ctx context.Context, systemPrompt string, history []Turn) (string, error)
}

// Turn is one exchange of a chain.
type Turn struct {
	User      string
	Assistant string
}

// SeedPool is the style seed pool with the retirement registry.
type SeedPool struct {
	mu       sync.Mutex
	seeds    []StyleSeed
	retired  map[string]bool // seed ids
	families map[string]bool // retired family ids
}

// MinSeedPool is the smallest active pool the design allows.
const MinSeedPool = 500

// NewSeedPool returns the pool; an active pool under MinSeedPool is refused.
func NewSeedPool(seeds []StyleSeed) (*SeedPool, error) {
	pool := &SeedPool{retired: map[string]bool{}, families: map[string]bool{}}
	seen := map[string]bool{}
	for _, seed := range seeds {
		if seed.ID == "" || seed.FamilyID == "" || seen[seed.ID] {
			return nil, errors.New("probe seeds: every seed needs a unique id and a family")
		}
		seen[seed.ID] = true
		pool.seeds = append(pool.seeds, seed)
	}
	if len(pool.seeds) < MinSeedPool {
		return nil, fmt.Errorf("probe seeds: %d seeds, at least %d are required", len(pool.seeds), MinSeedPool)
	}
	return pool, nil
}

// Retire takes a seed and its whole family out of use for good (a probe of
// it was published in a conviction).
func (p *SeedPool) Retire(seedID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, seed := range p.seeds {
		if seed.ID == seedID {
			p.retired[seed.ID] = true
			p.families[seed.FamilyID] = true
		}
	}
}

// Active counts the seeds still in use.
func (p *SeedPool) Active() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, seed := range p.seeds {
		if !p.retired[seed.ID] && !p.families[seed.FamilyID] {
			n++
		}
	}
	return n
}

// Pick draws one active seed uniformly.
func (p *SeedPool) Pick(random io.Reader) (StyleSeed, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	active := make([]StyleSeed, 0, len(p.seeds))
	for _, seed := range p.seeds {
		if !p.retired[seed.ID] && !p.families[seed.FamilyID] {
			active = append(active, seed)
		}
	}
	if len(active) == 0 {
		return StyleSeed{}, errors.New("probe seeds: no active seed")
	}
	return active[randomBelow(random, uint64(len(active)))], nil
}

// MinerUsedFilter remembers, per Worker, the SHA-256 of every system prompt
// it was sent, and every prompt sent anywhere: a prompt is never reused.
type MinerUsedFilter struct {
	mu     sync.Mutex
	any    map[Hash32]bool
	worker map[string]map[Hash32]bool
}

func NewMinerUsedFilter() *MinerUsedFilter {
	return &MinerUsedFilter{any: map[Hash32]bool{}, worker: map[string]map[Hash32]bool{}}
}

// Claim records prompt for worker; false when it was sent before.
func (f *MinerUsedFilter) Claim(worker, prompt string) bool {
	sum := sha256.Sum256([]byte(prompt))
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.any[sum] || f.worker[worker][sum] {
		return false
	}
	f.any[sum] = true
	if f.worker[worker] == nil {
		f.worker[worker] = map[Hash32]bool{}
	}
	f.worker[worker][sum] = true
	return true
}

// ErrNoFreshPrompt is returned when the writer keeps producing used prompts.
var ErrNoFreshPrompt = errors.New("probe generator: no fresh system prompt after the retry budget")

// Params is one tuple of generation parameters of an order.
type Params struct {
	MaxOutputTokens  uint32
	TemperatureMilli uint32
	TopPPpm          uint32
	TopK             uint32
	StopCount        int
	ResponseFormat   string
	InputTokens      uint32
}

// Empirical keeps the recent real values of one model in a ring and draws
// whole entries from it, so joint structure survives. Observe never blocks.
type Empirical[T any] struct {
	mu   sync.Mutex
	ring []T
	next int
	full bool
}

func NewEmpirical[T any](size int) *Empirical[T] {
	if size <= 0 {
		size = 4096
	}
	return &Empirical[T]{ring: make([]T, size)}
}

// Observe adds one real value (from a real order, never a probe).
func (e *Empirical[T]) Observe(v T) {
	if !e.mu.TryLock() {
		return // never hold up the request path
	}
	defer e.mu.Unlock()
	e.ring[e.next] = v
	e.next = (e.next + 1) % len(e.ring)
	e.full = e.full || e.next == 0
}

// Len is the number of observations held.
func (e *Empirical[T]) Len() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.full {
		return len(e.ring)
	}
	return e.next
}

// Sample draws one observed value.
func (e *Empirical[T]) Sample(random io.Reader) (T, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := e.next
	if e.full {
		n = len(e.ring)
	}
	var zero T
	if n == 0 {
		return zero, false
	}
	return e.ring[randomBelow(random, uint64(n))], true
}

// Traffic is what the generator learns from the real orders of one model.
type Traffic struct {
	Params     *Empirical[Params]
	Depth      *Empirical[int]    // turns of a conversation
	GapBlocks  *Empirical[uint64] // blocks between two turns
	GatewayHit *Empirical[bool]   // true for a gateway session order, false for a direct wallet one
}

func NewTraffic(size int) *Traffic {
	return &Traffic{Params: NewEmpirical[Params](size), Depth: NewEmpirical[int](size), GapBlocks: NewEmpirical[uint64](size), GatewayHit: NewEmpirical[bool](size)}
}

// MinChainTurns and MaxChainTurns bound a probe chain (C5 §2.1 第 1 条; deeper
// real conversations are residual 4).
const (
	MinChainTurns = 2
	MaxChainTurns = 8
	// MaxProbeInputTokens is the longest probe input (residual 4).
	MaxProbeInputTokens = 16_384
	// RetryShareBps is the share of probes that replay a recent probe input.
	RetryShareBps = 200
)

// ChainPlan is one planned probe chain to one Worker and model.
type ChainPlan struct {
	Worker       string
	ModelID      Hash32
	Kind         Kind
	SeedID       string
	SystemPrompt string
	Turns        int
	Params       Params
	// Gaps[i] is the wait in blocks before turn i+1 (len Turns-1).
	Gaps []uint64
	// Gateway: send through the shared gateway session pool; otherwise a
	// rotated direct wallet session.
	Gateway bool
}

// Generator plans probe chains.
type Generator struct {
	Seeds  *SeedPool
	Writer SystemPromptWriter
	Used   *MinerUsedFilter
	Random io.Reader
	// MaxRetries bounds the fresh-prompt attempts after collisions.
	MaxRetries int
}

// ErrNoTraffic is returned while the model has no real traffic to imitate:
// a probe drawn from no distribution would be recognisable.
var ErrNoTraffic = errors.New("probe generator: no real traffic of the model to imitate")

// Plan builds the next chain for worker and model.
func (g *Generator) Plan(ctx context.Context, worker string, modelID Hash32, kind Kind, traffic *Traffic) (ChainPlan, error) {
	random := g.Random
	if random == nil {
		random = rand.Reader
	}
	if traffic == nil || traffic.Params.Len() == 0 || traffic.Depth.Len() == 0 {
		return ChainPlan{}, ErrNoTraffic
	}
	if !kind.Valid() {
		return ChainPlan{}, fmt.Errorf("probe generator: kind %d", kind)
	}
	seed, err := g.Seeds.Pick(random)
	if err != nil {
		return ChainPlan{}, err
	}
	retries := g.MaxRetries
	if retries <= 0 {
		retries = 8
	}
	var prompt string
	for attempt := 0; ; attempt++ {
		if attempt > retries {
			return ChainPlan{}, ErrNoFreshPrompt
		}
		prompt, err = g.Writer.Write(ctx, seed, attempt)
		if err != nil {
			return ChainPlan{}, err
		}
		if prompt != "" && g.Used.Claim(worker, prompt) {
			break
		}
	}
	params, _ := traffic.Params.Sample(random)
	if params.InputTokens > MaxProbeInputTokens {
		params.InputTokens = MaxProbeInputTokens
	}
	depth, _ := traffic.Depth.Sample(random)
	depth = max(MinChainTurns, min(MaxChainTurns, depth))
	gaps := make([]uint64, depth-1)
	for i := range gaps {
		if gap, ok := traffic.GapBlocks.Sample(random); ok {
			gaps[i] = gap
		}
	}
	gateway := true
	if hit, ok := traffic.GatewayHit.Sample(random); ok {
		gateway = hit
	}
	return ChainPlan{
		Worker: worker, ModelID: modelID, Kind: kind, SeedID: seed.ID, SystemPrompt: prompt,
		Turns: depth, Params: params, Gaps: gaps, Gateway: gateway,
	}, nil
}

// PSI is the population stability index of two histograms over the same
// bins (proportions are smoothed so an empty bin does not divide by zero).
func PSI(expected, actual []float64) float64 {
	sum := func(xs []float64) float64 {
		s := 0.0
		for _, x := range xs {
			s += x
		}
		return s
	}
	te, ta := sum(expected), sum(actual)
	if te == 0 || ta == 0 || len(expected) != len(actual) {
		return 1
	}
	const eps = 1e-6
	psi := 0.0
	for i := range expected {
		e := max(expected[i]/te, eps)
		a := max(actual[i]/ta, eps)
		psi += (a - e) * math.Log(a/e)
	}
	return psi
}

// Histogram bins values by the sorted upper edges.
func Histogram(values []float64, edges []float64) []float64 {
	sorted := append([]float64(nil), edges...)
	sort.Float64s(sorted)
	out := make([]float64, len(sorted)+1)
	for _, v := range values {
		i := sort.SearchFloat64s(sorted, v)
		out[i]++
	}
	return out
}
