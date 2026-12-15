package dispatcher

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"

	"github.com/TrueOpen/nexus/internal/affinity"
	"github.com/TrueOpen/nexus/internal/dispatchdraw"
)

type profileAffinityRouter struct {
	router     *affinity.Router
	snapshotID [32]byte
	operators  map[string]struct{}
}

type orderAffinityAnchor struct {
	profile        dispatchdraw.Profile
	anchorScope    string
	conversationID string
	rootResponseID string
}

func profileModelKey(p dispatchdraw.Profile) string {
	return fmt.Sprintf("%x:v%d", p.ModelID[:], p.Version)
}

func (d *Dispatcher) initAffinity() error {
	if !d.cfg.Dispatch.EnablePrefixAffinity {
		return nil
	}
	salt := d.cfg.AffinitySalt
	var zero [32]byte
	if salt == zero {
		var err error
		salt, err = affinity.NewRandomSalt()
		if err != nil {
			return err
		}
	}
	d.affinitySalt = salt
	d.affinityRouters = make(map[dispatchdraw.Profile]*profileAffinityRouter)
	return nil
}

func (d *Dispatcher) profileRouter(pool *dispatchdraw.Pool) *profileAffinityRouter {
	if !d.cfg.Dispatch.EnablePrefixAffinity || pool == nil {
		return nil
	}
	d.affinityMu.Lock()
	defer d.affinityMu.Unlock()
	if d.affinityRouters == nil {
		return nil
	}
	pr, ok := d.affinityRouters[pool.Profile]
	if !ok {
		r, err := affinity.NewRouter(affinity.RouterConfig{
			Salt: d.affinitySalt,
		})
		if err != nil {
			return nil
		}
		pr = &profileAffinityRouter{
			router:    r,
			operators: make(map[string]struct{}),
		}
		d.affinityRouters[pool.Profile] = pr
	}

	needSync := pr.snapshotID != pool.Epoch.SnapshotID || len(pr.operators) != len(pool.Members)
	if !needSync {
		for _, m := range pool.Members {
			if _, exists := pr.operators[m.OperatorAddress]; !exists {
				needSync = true
				break
			}
		}
	}
	if needSync {
		nextOps := make(map[string]struct{}, len(pool.Members))
		specs := make([]affinity.WorkerSpec, 0, len(pool.Members))
		modelKey := profileModelKey(pool.Profile)
		for _, m := range pool.Members {
			op := m.OperatorAddress
			if op == "" {
				continue
			}
			if _, dup := nextOps[op]; dup {
				continue
			}
			nextOps[op] = struct{}{}
			specs = append(specs, affinity.WorkerSpec{
				ID:           op,
				OperatorAddr: op,
				Models:       []string{modelKey},
				Healthy:      true,
			})
		}
		for oldOp := range pr.operators {
			if _, keep := nextOps[oldOp]; !keep {
				pr.router.RemoveWorker(oldOp)
			}
		}
		if len(specs) > 0 {
			pr.router.UpsertWorkers(specs...)
		}
		pr.operators = nextOps
		pr.snapshotID = pool.Epoch.SnapshotID
	}
	return pr
}

// inspectOrderPrefix reads at most affinity.MaxInspectBytes from the order's stored INPUT to
// extract conversation/system-prompt or LoRA prefix affinity hints. Non-JSON or missing inputs
// return (_, false) so unstructured orders preserve pure VRF order.
func (d *Dispatcher) inspectOrderPrefix(ctx context.Context, o *order, profile dispatchdraw.Profile) (affinity.PrefixRequest, bool) {
	if d.cfg.Inputs == nil {
		return affinity.PrefixRequest{}, false
	}
	rc, size, err := d.cfg.Inputs.OpenInput(ctx, o.st.SessionID, o.st.TaskID, o.st.TaskHash)
	if err != nil || rc == nil {
		return affinity.PrefixRequest{}, false
	}
	defer func() { _ = rc.Close() }()
	if size == 0 {
		return affinity.PrefixRequest{}, false
	}
	limit := int64(affinity.MaxInspectBytes)
	if size < uint64(limit) {
		limit = int64(size)
	}
	buf, err := io.ReadAll(io.LimitReader(rc, limit))
	if err != nil || len(buf) == 0 {
		return affinity.PrefixRequest{}, false
	}
	userAddr := o.signed.GetOrder().GetUserAddress()
	sessionHex := o.st.SessionID
	if sessionHex == "" {
		sessionHex = hex.EncodeToString(o.signed.GetOrder().GetSessionId())
	}
	tenantID := userAddr
	if tenantID == "" {
		tenantID = sessionHex
	}
	req, ok := affinity.ExtractPrefixFromInput(buf, tenantID, profileModelKey(profile))
	if !ok {
		return affinity.PrefixRequest{}, false
	}
	// Scope Level-2 conversation_id anchors by both user_address and session_id so cross-user
	// conversation_ids cannot collide and a user cannot probe conversation_ids across distinct
	// sessions to pin a target worker.
	req.Text.AnchorScope = userAddr + "|" + sessionHex
	return req, true
}

// affinityPreferences returns ordered eligible operator addresses matching the order's prefix cache
// affinity (filtered to members present in firstRoster that are connected and currently hold at
// least one local free slot), and records any multi-turn text session anchor key on o so
// HandleDispatchAccept binds the anchor to the actual winning worker. Caller holds o.mu.
func (d *Dispatcher) affinityPreferences(
	ctx context.Context,
	o *order,
	pool *dispatchdraw.Pool,
	firstRoster *dispatchdraw.Roster,
) []string {
	if !d.cfg.Dispatch.EnablePrefixAffinity || pool == nil || firstRoster == nil {
		return nil
	}
	req, ok := d.inspectOrderPrefix(ctx, o, pool.Profile)
	if !ok {
		o.affinityAnchor = nil
		return nil
	}
	pr := d.profileRouter(pool)
	if pr == nil {
		return nil
	}

	// Update O(1) atomic availability and live slot queue depth for every operator in the pool
	// before routing so the consistent hash ring + P2C only selects handraised, connected workers
	// with free slots.
	anyHealthy := false
	for _, m := range pool.Members {
		op := m.OperatorAddress
		inRoster := firstRoster.Contains(m)
		connected := inRoster && d.cfg.Streams.Connected(op)
		var freeSlots, usedSlots uint32
		if connected {
			if cur, hasHR := d.cfg.Handraises.Current(op); hasHR && cur != nil {
				freeSlots = d.slots.free(op, cur, d.clock.Now())
				if adv := cur.GetFreeSlotCount(); adv > freeSlots {
					usedSlots = adv - freeSlots
				}
			}
		}
		healthy := connected && freeSlots > 0 && !d.billingPaused(o, op)
		if healthy {
			anyHealthy = true
		}
		pr.router.SetWorkerHealthy(op, healthy)
		pr.router.UpdateWorkerLoad(op, 0, 0, usedSlots)
	}
	if !anyHealthy {
		return nil
	}

	var (
		dec affinity.RouteDecision
		err error
	)
	if req.IsDiffusion {
		o.affinityAnchor = nil
		dec, err = pr.router.RouteDiffusionLoRA(req.Diffusion)
	} else {
		if req.Text.ConversationID != "" || req.Text.RootResponseID != "" {
			o.affinityAnchor = &orderAffinityAnchor{
				profile:        pool.Profile,
				anchorScope:    req.Text.AnchorScope,
				conversationID: req.Text.ConversationID,
				rootResponseID: req.Text.RootResponseID,
			}
		} else {
			o.affinityAnchor = nil
		}
		dec, err = pr.router.RouteText(req.Text)
	}
	if err != nil {
		return nil
	}

	prefs := make([]string, 0, 2+len(dec.Candidates))
	addPref := func(op string) {
		if op == "" {
			return
		}
		for _, existing := range prefs {
			if existing == op {
				return
			}
		}
		prefs = append(prefs, op)
	}
	addPref(dec.Primary.OperatorAddr)
	if dec.Secondary != nil {
		addPref(dec.Secondary.OperatorAddr)
	}
	for _, c := range dec.Candidates {
		addPref(c.OperatorAddr)
	}
	return prefs
}

// bindAcceptedAffinityAnchor updates the Level-2 multi-turn conversation anchor to the worker that
// actually accepted the order. Caller holds o.mu.
func (d *Dispatcher) bindAcceptedAffinityAnchor(o *order, operator string) {
	anchor := o.affinityAnchor
	if anchor == nil || operator == "" || !d.cfg.Dispatch.EnablePrefixAffinity {
		return
	}
	d.affinityMu.Lock()
	var router *affinity.Router
	if pr, ok := d.affinityRouters[anchor.profile]; ok && pr != nil {
		router = pr.router
	}
	d.affinityMu.Unlock()
	if router != nil {
		router.BindTextSessionAnchor(anchor.anchorScope, anchor.conversationID, anchor.rootResponseID, operator)
	}
}
