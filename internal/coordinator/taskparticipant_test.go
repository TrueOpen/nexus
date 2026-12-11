package coordinator

import (
	"testing"

	"github.com/TrueOpen/nexus/internal/chaincli"
)

// TaskParticipant names the task's recorded Worker and the drawn members of its panel rounds, from
// memory; an undrawn round, another task or another operator is no participant (audit3 #6: the
// LoRA store reserves download slots for them).
func TestTaskParticipant(t *testing.T) {
	const (
		session = "sess-participant"
		task    = "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a"
		winner  = "trueopen1winnerworker"
	)
	c, _ := newTestCoordinator(t)
	if err := trackTestOrder(c, testCurrentOrder(session, task, testUserAddress)); err != nil {
		t.Fatal(err)
	}
	if c.TaskParticipant(session, task, winner) {
		t.Fatal("a participant before the record")
	}
	recordTestWinner(c, session, task, winner, 101)
	fsm, _ := c.getFSM(session, task)
	fsm.mu.Lock()
	fsm.panelRounds = map[uint32]chaincli.AnchorPanelRound{
		1: {AssignmentHeight: 150, ClosedHeight: 190, Members: []string{"trueopen1closedround"}},
		2: {AssignmentHeight: 200, Members: []string{"trueopen1member"}},
		3: {Members: []string{"trueopen1undrawn"}},
	}
	fsm.mu.Unlock()
	for operator, want := range map[string]bool{
		winner:                true,
		"trueopen1member":      true,
		"trueopen1closedround": false,
		"trueopen1undrawn":     false,
		"trueopen1other":       false,
		"":                     false,
	} {
		if got := c.TaskParticipant(session, task, operator); got != want {
			t.Fatalf("%q: participant %v, want %v", operator, got, want)
		}
	}
	if c.TaskParticipant(session, "another-task", winner) {
		t.Fatal("a participant of a task this Builder does not follow")
	}
}
