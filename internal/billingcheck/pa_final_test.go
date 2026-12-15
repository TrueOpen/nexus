package billingcheck

import (
	"net/http"
	"testing"

	"github.com/TrueOpen/wire/dispatch"
)

// Package A, audit round 1 #9: a text outcome derived from the Worker's own metadata is not final;
// only the one derived against the finalized token commitment is. The V1 outbox puts a VERIFIED on
// chain only when final.
func TestTextOutcomeIsFinalOnlyAgainstTheTokenCommitment(t *testing.T) {
	f := newTextFixture(t, nil)
	s, tk := f.task(0xA1)
	ids := byteIDs("Hi there")
	f.stream(s, tk, 0, "Hi there")
	if code := f.postMeta(s, tk, 10, ids, nil); code != http.StatusOK {
		t.Fatalf("worker-meta answered %d", code)
	}
	rec := f.await(s, tk, nil)
	if rec.BillingStatus != dispatch.BillingCheckStatusVerified || rec.Final {
		t.Fatalf("before the token commitment: want VERIFIED and not final, got %+v", rec)
	}
	if o, ok := f.svc.LookupSessionTaskOutcome(s, tk); !ok || o.Final {
		t.Fatalf("outcome before the commitment: %+v %v", o, ok)
	}
	h, err := dispatch.GeneratedTokenIDsHash(ids)
	if err != nil {
		t.Fatal(err)
	}
	f.svc.ObserveVerifiedWorkerTokenBundle(s, tk, 10, uint64(len(ids)), h, ids)
	rec = f.await(s, tk, func(r AttestationRecord) bool { return r.Final })
	if rec.BillingStatus != dispatch.BillingCheckStatusVerified {
		t.Fatalf("after the matching commitment: %+v", rec)
	}
	if o, ok := f.svc.LookupSessionTaskOutcome(s, tk); !ok || !o.Final {
		t.Fatalf("outcome after the commitment: %+v %v", o, ok)
	}
}
