package taskdata

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/registeredkey"
	"github.com/TrueOpen/nexus/internal/signer"
)

// sessionStates answers the session lookup by session_id, like the chain.
type sessionStates struct {
	states map[string]registeredkey.State
	err    error
}

func (s *sessionStates) Lookup(_ context.Context, sessionID string, _ uint64) (registeredkey.State, error) {
	return s.states[sessionID], s.err
}

const (
	victimOtherSession = "a1" // another session of the task's user
	strangerSession    = "b2" // the session of another user
)

// backupFixture is a selected Task Builder that did not take the order: it has no local record of
// the task but stores its OUTPUT. The task's user has two sessions and another user one, each with
// a registered key of its own.
type backupFixture struct {
	*authorizerFixture
	keys       *sessionStates
	output     ObjectKey
	taskReads  int
	chainTask  chaincli.OnChainTask
	chainErr   error
	key        signer.Signer
	otherKey   signer.Signer
	stranger   signer.Signer
	strangerK  signer.Signer
	nextNonce  byte
	localFound bool
}

func fullSession(short string) string { return strings.Repeat(short, 32) }

func newBackupFixture(t *testing.T) *backupFixture {
	t.Helper()
	f := &backupFixture{
		authorizerFixture: newAuthorizerFixture(t),
		key:               testSigner(t, 40), otherKey: testSigner(t, 41),
		stranger: testSigner(t, 42), strangerK: testSigner(t, 43), nextNonce: 1,
	}
	registered := func(owner, key signer.Signer) registeredkey.State {
		address, err := UserAddressBytes(ethAddressOf(t, key))
		if err != nil {
			t.Fatal(err)
		}
		return registeredkey.State{Found: true, Owner: ethAddressOf(t, owner), Key: &address, ExpiryHeight: 200, SetHeight: 50}
	}
	f.keys = &sessionStates{states: map[string]registeredkey.State{
		testSessionID:                   registered(f.user, f.key),
		fullSession(victimOtherSession): registered(f.user, f.otherKey),
		fullSession(strangerSession):    registered(f.stranger, f.strangerK),
	}}
	f.output = f.metadata[ObjectKindOutput].Key
	f.chainTask = f.authority.task
	store := &Store{backend: f.backend}
	raw, err := json.Marshal(f.output)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.backend.Set(kv.NSTaskDataObjectIndex, objectIndexKey(testSessionID, testTaskID, ObjectKindOutput), raw); err != nil {
		t.Fatal(err)
	}
	env := &f.authorizer.cfg.SessionGrants
	env.SessionKeys = f.keys
	env.Chain = goldenGrantChain{height: 100}
	env.LocalTask = func(context.Context, string, string) (bool, error) { return f.localFound, nil }
	env.HeldOutput = store.HoldsOutput
	env.ChainTask = func(_ context.Context, taskID string) (chaincli.OnChainTask, error) {
		f.taskReads++
		if f.chainErr != nil {
			return chaincli.OnChainTask{}, f.chainErr
		}
		if taskID != f.chainTask.TaskID && f.chainTask.TaskID != "" {
			return chaincli.OnChainTask{}, chaincli.ErrNotFound
		}
		return f.chainTask, nil
	}
	return f
}

// ask sends a metadata and a fetch request for ref, for user and signed by key, and returns both
// results.
func (f *backupFixture) ask(t *testing.T, user, key signer.Signer, ref ObjectKey) (metadata, fetch error) {
	t.Helper()
	sign := func(method RequestMethod, body []byte) RequestAuth {
		request := userSignedRequest(t, user, method, ref, body, f.nextNonce, 110)
		f.nextNonce++
		digest, err := UserTaskDataRequestDigest(request, [32]byte{})
		if err != nil {
			t.Fatal(err)
		}
		request.Signature = signRecoverableForTest(t, key, digest)
		return request
	}
	metadata = f.authorizer.AuthorizeMetadata(context.Background(), sign(MethodGetMetadata, metadataBody(t, ref)), nil)
	body, err := TaskDataFetchBodyDigest(ref, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, fetch = f.authorizer.AuthorizeFetch(context.Background(), sign(MethodFetch, body[:]), nil)
	return metadata, fetch
}

func (f *backupFixture) wantRefused(t *testing.T, user, key signer.Signer, ref ObjectKey, want error) {
	t.Helper()
	metadata, fetch := f.ask(t, user, key, ref)
	if !errors.Is(metadata, want) || !errors.Is(fetch, want) {
		t.Fatalf("metadata = %v, fetch = %v; want %v", metadata, fetch, want)
	}
}

func TestBackupBuilderServesTheTasksOwnUser(t *testing.T) {
	f := newBackupFixture(t)
	if metadata, fetch := f.ask(t, f.user, f.key, f.output); metadata != nil || fetch != nil {
		t.Fatalf("metadata = %v, fetch = %v", metadata, fetch)
	}
	if f.taskReads != 2 {
		t.Fatalf("task reads = %d, want one per request", f.taskReads)
	}
}

// A valid registered key of another user opens nothing, whichever session and user it names.
func TestBackupBuilderRefusesAnotherUsersKey(t *testing.T) {
	f := newBackupFixture(t)
	own := f.output
	own.SessionID = fullSession(strangerSession)
	t.Run("names the task's session as itself", func(t *testing.T) {
		f.wantRefused(t, f.stranger, f.strangerK, f.output, ErrInvalidSignature)
	})
	t.Run("claims to be the task's user", func(t *testing.T) {
		f.wantRefused(t, f.user, f.strangerK, f.output, ErrInvalidSignature)
	})
	t.Run("names its own session", func(t *testing.T) {
		f.wantRefused(t, f.stranger, f.strangerK, own, ErrInvalidSignature)
	})
	t.Run("names its own session and the object is indexed under it", func(t *testing.T) {
		// Even a wrong index entry gives nothing away: the chain names the task's session.
		raw, err := json.Marshal(own)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.backend.Set(kv.NSTaskDataObjectIndex, objectIndexKey(own.SessionID, own.TaskID, ObjectKindOutput), raw); err != nil {
			t.Fatal(err)
		}
		f.taskReads = 0
		f.wantRefused(t, f.stranger, f.strangerK, own, ErrInvalidSignature)
		if f.taskReads == 0 {
			t.Fatal("the chain's record of the task was not read")
		}
	})
}

// The key of another session of the same user is refused, as on the Builder with a local record:
// the key must be the one registered on the task's session.
func TestBackupBuilderRefusesAnotherSessionOfTheUser(t *testing.T) {
	for _, local := range []bool{true, false} {
		f := newBackupFixture(t)
		f.localFound = local
		f.wantRefused(t, f.user, f.otherKey, f.output, ErrInvalidSignature)
	}
}

func TestBackupBuilderRefusesExpiredOrReplacedKeys(t *testing.T) {
	edit := func(f *backupFixture, change func(*registeredkey.State)) {
		state := f.keys.states[testSessionID]
		change(&state)
		f.keys.states[testSessionID] = state
	}
	t.Run("expired", func(t *testing.T) {
		f := newBackupFixture(t)
		edit(f, func(s *registeredkey.State) { s.ExpiryHeight = 99 })
		f.wantRefused(t, f.user, f.key, f.output, ErrSessionGrantExpired)
	})
	t.Run("cleared", func(t *testing.T) {
		f := newBackupFixture(t)
		edit(f, func(s *registeredkey.State) { s.Key = nil })
		f.wantRefused(t, f.user, f.key, f.output, ErrInvalidSignature)
	})
	t.Run("rotated", func(t *testing.T) {
		f := newBackupFixture(t)
		edit(f, func(s *registeredkey.State) { s.Key = &[20]byte{9} })
		f.wantRefused(t, f.user, f.key, f.output, ErrInvalidSignature)
	})
	t.Run("session closed", func(t *testing.T) {
		f := newBackupFixture(t)
		edit(f, func(s *registeredkey.State) { s.Closed = true })
		f.wantRefused(t, f.user, f.key, f.output, ErrInvalidSignature)
	})
}

func TestBackupBuilderRefusesWithoutTheChain(t *testing.T) {
	t.Run("height unreadable", func(t *testing.T) {
		f := newBackupFixture(t)
		f.authorizer.cfg.SessionGrants.Chain = goldenGrantChain{}
		f.wantRefused(t, f.user, f.key, f.output, ErrInvalidSignature)
	})
	t.Run("session unreadable", func(t *testing.T) {
		f := newBackupFixture(t)
		f.keys.err = registeredkey.ErrChainUnreadable
		f.wantRefused(t, f.user, f.key, f.output, ErrInvalidSignature)
	})
	t.Run("task unreadable", func(t *testing.T) {
		f := newBackupFixture(t)
		f.chainErr = errors.New("endpoint unavailable")
		f.wantRefused(t, f.user, f.key, f.output, ErrAuthorityUnavailable)
	})
	t.Run("task unknown to the chain", func(t *testing.T) {
		f := newBackupFixture(t)
		f.chainErr = chaincli.ErrNotFound
		f.wantRefused(t, f.user, f.key, f.output, ErrInvalidSignature)
	})
	t.Run("task reader not set", func(t *testing.T) {
		f := newBackupFixture(t)
		f.authorizer.cfg.SessionGrants.ChainTask = nil
		f.wantRefused(t, f.user, f.key, f.output, ErrInvalidSignature)
	})
	// A record without the task, session or user proves nothing, and a record of others refuses.
	for name, change := range map[string]func(*chaincli.OnChainTask){
		"no task id":    func(task *chaincli.OnChainTask) { task.TaskID = "" },
		"no session":    func(task *chaincli.OnChainTask) { task.SessionID = "" },
		"no user":       func(task *chaincli.OnChainTask) { task.Assignment.UserAddress = "" },
		"other session": func(task *chaincli.OnChainTask) { task.SessionID = fullSession(victimOtherSession) },
		"other user":    func(task *chaincli.OnChainTask) { task.Assignment.UserAddress = testBuilder },
	} {
		t.Run(name, func(t *testing.T) {
			f := newBackupFixture(t)
			change(&f.chainTask)
			f.wantRefused(t, f.user, f.key, f.output, ErrInvalidSignature)
		})
	}
}

// Only the OUTPUT stored for the task, under exactly the requested ref, is served, and a request
// for anything else reads no task from the chain.
func TestBackupBuilderServesOnlyTheStoredOutput(t *testing.T) {
	otherTask := strings.Repeat("c3", 32)
	refs := map[string]ObjectKey{}
	add := func(name string, change func(*ObjectKey)) {
		ref := readyMetadata(ObjectKindOutput).Key
		change(&ref)
		refs[name] = ref
	}
	add("input", func(k *ObjectKey) { *k = readyMetadata(ObjectKindInput).Key })
	add("evidence", func(k *ObjectKey) { *k = readyMetadata(ObjectKindEvidenceManifest).Key })
	add("another task", func(k *ObjectKey) { k.TaskID = otherTask })
	add("another order version", func(k *ObjectKey) { k.TaskHash = strings.Repeat("d4", 32) })
	add("another content hash", func(k *ObjectKey) { k.ContentHash = strings.Repeat("e5", 32) })
	for name, ref := range refs {
		t.Run(name, func(t *testing.T) {
			f := newBackupFixture(t)
			f.wantRefused(t, f.user, f.key, ref, ErrInvalidSignature)
			if f.taskReads != 0 {
				t.Fatalf("task reads = %d, want 0", f.taskReads)
			}
		})
	}
	t.Run("index unreadable", func(t *testing.T) {
		f := newBackupFixture(t)
		f.authorizer.cfg.SessionGrants.HeldOutput = func(ObjectRef) (bool, error) { return false, errors.New("disk") }
		f.wantRefused(t, f.user, f.key, f.output, ErrAuthorityUnavailable)
	})
}
