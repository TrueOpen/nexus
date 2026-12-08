package app

import (
	"testing"

	"github.com/TrueOpen/nexus/internal/attempt"
	"github.com/TrueOpen/nexus/internal/lorastore"
)

type fakeTaskParticipants map[string]string // task id -> participant

func (f fakeTaskParticipants) TaskParticipant(_, taskID, operator string) bool {
	return f[taskID] == operator
}

type fakeAttempts map[string]attempt.Attempt

func (f fakeAttempts) Current(taskID string) (attempt.Attempt, bool) {
	a, ok := f[taskID]
	return a, ok
}

// A requester may take a reserved LoRA download slot when it works on a task the file is named by:
// the coordinator's recorded Worker or drawn panel member, or the winning attempt of an order not
// recorded yet (refused attempts and other sessions do not count).
func TestLoraParticipantSource(t *testing.T) {
	p := loraParticipantSource{
		tasks: fakeTaskParticipants{"t1": "member"},
		attempts: fakeAttempts{
			"t2": {SessionID: "s", Worker: "fresh-winner", Status: attempt.Pending},
			"t3": {SessionID: "s", Worker: "refused", Status: attempt.Rejected},
			"t4": {SessionID: "other", Worker: "elsewhere", Status: attempt.Pending},
		},
	}
	meta := lorastore.Meta{Refs: []lorastore.Ref{{SessionID: "s", TaskID: "t1"}, {SessionID: "s", TaskID: "t2"},
		{SessionID: "s", TaskID: "t3"}, {SessionID: "s", TaskID: "t4"}}}
	for requester, want := range map[string]bool{"member": true, "fresh-winner": true, "refused": false, "elsewhere": false, "stranger": false} {
		if got := p.participant(requester, meta); got != want {
			t.Fatalf("%s: %v, want %v", requester, got, want)
		}
	}
	if p.participant("member", lorastore.Meta{}) {
		t.Fatal("a file no task names has no participant")
	}
}
