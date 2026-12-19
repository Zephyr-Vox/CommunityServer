package realtime_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zephyr.vox/server/ce/internal/api"
	"zephyr.vox/server/ce/internal/db"
	"zephyr.vox/server/ce/internal/realtime"
	"zephyr.vox/server/ce/internal/snowflake"
	"zephyr.vox/server/ce/internal/store"
)

func TestDurableIdempotencyCanonicalReplayAndRollback(t *testing.T) {
	stores := newStores(t)
	ctx := context.Background()
	user, err := stores.Users.CreateUser(ctx, "alice", "hash", "Alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := realtime.NewRequestIdentitySigner([]byte(strings.Repeat("s", 32)))
	if err != nil {
		t.Fatal(err)
	}
	durable, err := realtime.NewDurableIdempotency(stores, signer)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := realtime.NewHTTPCommandIdentity(
		user.ID,
		"POST",
		"/api/v2/servers/:server_id/groups",
		[]realtime.CanonicalField{{Name: "server_id", Value: testServerID}},
		[]realtime.CanonicalField{{Name: "If-Match", Value: `"group:10:1"`}},
		map[string]any{"position": 1, "name": "General"},
	)
	if err != nil {
		t.Fatal(err)
	}
	key := "durable-command-1"
	if _, err := realtime.NewHTTPMutationCommand(identity, key); err != nil {
		t.Fatalf("NewHTTPMutationCommand = %v", err)
	}
	body, err := realtime.CanonicalSuccessBody(map[string]any{"name": "General", "id": "10"})
	if err != nil {
		t.Fatal(err)
	}
	result := realtime.CanonicalCommandResult{
		CommandID: 42,
		Status:    201,
		Body:      body,
		Headers:   store.IdempotencyHeaders{ETag: `"group:10:1"`, Location: "/api/v2/servers/" + testServerID + "/groups/10", CacheControl: "no-store", Pragma: "no-cache"},
	}
	tx, err := stores.BeginTx(ctx)
	if err != nil {
		t.Fatal(err)
	}
	txStores := stores.WithTx(tx)
	if err := durable.Admit(ctx, txStores); err != nil {
		t.Fatal(err)
	}
	if err := durable.Save(ctx, txStores, identity, key, result); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	// Field and JSON object order cannot change the identity HMAC.
	reordered := identity
	reordered.CanonicalDTO = []byte(`{"name":"General","position":1}`)
	reordered.PreconditionHeaders = []realtime.CanonicalField{{Name: "if-match", Value: `"group:10:1"`}}
	replay, found, err := durable.Lookup(ctx, reordered, key)
	if err != nil || !found {
		t.Fatalf("lookup found=%t err=%v", found, err)
	}
	if replay.CommandID != 42 || replay.Status != 201 || string(replay.Body) != `{"code":"ok","data":{"id":"10","name":"General"}}` || replay.Headers.ETag != result.Headers.ETag || replay.Headers.Location != result.Headers.Location {
		t.Fatalf("canonical replay = %+v", replay)
	}

	changed := reordered
	changed.CanonicalDTO = []byte(`{"name":"Other","position":1}`)
	if _, found, err := durable.Lookup(ctx, changed, key); !found || !errors.Is(err, realtime.ErrIdempotencyMismatch) {
		t.Fatalf("identity mismatch found=%t err=%v", found, err)
	}

	mismatch := realtime.IdempotencyMismatchReplay()
	var mismatchEnv api.ErrorEnvelope
	if err := json.Unmarshal(mismatch.Body, &mismatchEnv); err != nil {
		t.Fatal(err)
	}
	if mismatch.Status != 409 || mismatchEnv.Code != api.CodeIdempotencyMismatch || mismatchEnv.Retryable {
		t.Fatalf("mismatch replay = %+v env = %+v", mismatch, mismatchEnv)
	}

	rollbackKey := "durable-command-2"
	tx, err = stores.BeginTx(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rolledBack := result
	rolledBack.CommandID = 43
	txStores = stores.WithTx(tx)
	if err := durable.Admit(ctx, txStores); err != nil {
		t.Fatal(err)
	}
	if err := durable.Save(ctx, txStores, identity, rollbackKey, rolledBack); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if _, found, err := durable.Lookup(ctx, identity, rollbackKey); err != nil || found {
		t.Fatalf("rolled back result found=%t err=%v", found, err)
	}

	noContent := result
	noContent.CommandID = 44
	noContent.Status = 204
	noContent.Body = nil
	tx, err = stores.BeginTx(ctx)
	if err != nil {
		t.Fatal(err)
	}
	txStores = stores.WithTx(tx)
	if err := durable.Admit(ctx, txStores); err != nil {
		t.Fatal(err)
	}
	if err := durable.Save(ctx, txStores, identity, "durable-command-3", noContent); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	noContentReplay, found, err := durable.Lookup(ctx, identity, "durable-command-3")
	if err != nil || !found || noContentReplay.Status != 204 || string(noContentReplay.Body) != "null" {
		t.Fatalf("no-content replay=%+v found=%t err=%v", noContentReplay, found, err)
	}
}

func TestActivationIdempotencyUsesInstallationIdentityWithoutPlaintext(t *testing.T) {
	stores := newStores(t)
	ctx := context.Background()
	installation, err := stores.Installation.Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := realtime.NewRequestIdentitySigner([]byte(strings.Repeat("s", 32)))
	if err != nil {
		t.Fatal(err)
	}
	durable, err := realtime.NewDurableActivationIdempotency(stores, signer)
	if err != nil {
		t.Fatal(err)
	}
	identity := realtime.InstallationCommandIdentity{
		InstallationID:     installation.InstallationID,
		ActivationCodeHash: strings.Repeat("a", 64),
		Method:             "POST",
		RouteTemplate:      "/api/v2/admin/activate/local",
		CanonicalDTO:       []byte(`{"username":"boss","password":"secret123","nickname":"Boss","device_id":"dev-1"}`),
	}
	key := "activation-key-0001"
	result := realtime.ActivationCommandResult{
		CommandID: 77,
		Status:    201,
		Body:      []byte(`{"user_id":"42","device_id":"dev-1"}`),
	}
	tx, err := stores.BeginTx(ctx)
	if err != nil {
		t.Fatal(err)
	}
	txStores := stores.WithTx(tx)
	if err := durable.Admit(ctx, txStores); err != nil {
		t.Fatal(err)
	}
	if err := durable.Save(ctx, txStores, identity, key, result); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	replay, found, err := durable.Lookup(ctx, identity, key)
	if err != nil || !found || replay.CommandID != result.CommandID || replay.Status != result.Status {
		t.Fatalf("activation replay=%+v found=%t err=%v", replay, found, err)
	}
	changedCode := identity
	changedCode.ActivationCodeHash = strings.Repeat("b", 64)
	if _, found, err := durable.Lookup(ctx, changedCode, key); !found || !errors.Is(err, realtime.ErrIdempotencyMismatch) {
		t.Fatalf("activation code mismatch found=%t err=%v", found, err)
	}
	changedPassword := identity
	changedPassword.CanonicalDTO = []byte(`{"username":"boss","password":"other123","nickname":"Boss","device_id":"dev-1"}`)
	if _, found, err := durable.Lookup(ctx, changedPassword, key); !found || !errors.Is(err, realtime.ErrIdempotencyMismatch) {
		t.Fatalf("activation request mismatch found=%t err=%v", found, err)
	}

	record, err := stores.ActivationIdempotency.Lookup(ctx, installation.InstallationID, key)
	if err != nil {
		t.Fatal(err)
	}
	stored := strings.Join([]string{record.ActivationCodeHash, record.RequestHMAC, string(record.ResultBody)}, "\n")
	if strings.Contains(stored, "secret123") || strings.Contains(stored, "BossPassword") || record.RequestHMAC == "" {
		t.Fatalf("activation record retained plaintext request data: %+v", record)
	}
}

func TestRegistrationIdempotencyUsesDedicatedStore(t *testing.T) {
	stores := newStores(t)
	ctx := context.Background()
	installation, err := stores.Installation.Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := realtime.NewRequestIdentitySigner([]byte(strings.Repeat("s", 32)))
	if err != nil {
		t.Fatal(err)
	}
	durable, err := realtime.NewDurableRegistrationIdempotency(stores, signer)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := realtime.NewRegistrationHTTPCommandIdentity(installation.InstallationID, "POST", "/api/v2/auth/local/register", map[string]string{
		"username": "alice", "password": "secret123", "device_id": "dev-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	key := "registration-key-01"
	result := realtime.CanonicalCommandResult{
		CommandID: 78,
		Status:    201,
		Body:      []byte(`{"user_id":"42","device_id":"dev-1"}`),
	}
	tx, err := stores.BeginTx(ctx)
	if err != nil {
		t.Fatal(err)
	}
	txStores := stores.WithTx(tx)
	if err := durable.Admit(ctx, txStores); err != nil {
		t.Fatal(err)
	}
	if err := durable.Save(ctx, txStores, identity, key, result); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	replay, found, err := durable.Lookup(ctx, identity, key)
	if err != nil || !found || replay.CommandID != result.CommandID || replay.Status != 201 {
		t.Fatalf("registration replay=%+v found=%t err=%v", replay, found, err)
	}
	changed := identity
	changed.CanonicalDTO = []byte(`{"username":"alice","password":"different","device_id":"dev-1"}`)
	if _, found, err := durable.Lookup(ctx, changed, key); !found || !errors.Is(err, realtime.ErrIdempotencyMismatch) {
		t.Fatalf("registration identity mismatch found=%t err=%v", found, err)
	}
	if _, err := stores.ActivationIdempotency.Lookup(ctx, installation.InstallationID, key); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("registration result leaked into activation store: %v", err)
	}
}

func TestRegistrationHTTPIdentityUsesDedicatedNamespace(t *testing.T) {
	const installationID = "0123456789abcdef0123456789abcdef"
	type request struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	first, err := realtime.NewRegistrationHTTPCommandIdentity(installationID, "POST", "/api/v2/auth/local/register", request{
		Username: "alice", Password: "secret123",
	})
	if err != nil {
		t.Fatal(err)
	}
	second, err := realtime.NewRegistrationHTTPCommandIdentity(installationID, "POST", "/api/v2/auth/local/register", request{
		Username: "alice", Password: "other123",
	})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := realtime.NewRequestIdentitySigner([]byte(strings.Repeat("s", 32)))
	if err != nil {
		t.Fatal(err)
	}
	firstHMAC, err := signer.SumRegistration(first)
	if err != nil {
		t.Fatal(err)
	}
	secondHMAC, err := signer.SumRegistration(second)
	if err != nil {
		t.Fatal(err)
	}
	if firstHMAC == secondHMAC {
		t.Fatal("public request HMAC did not bind the DTO")
	}
}

func TestSequencerPersistsReservedResultWithDomainTransaction(t *testing.T) {
	ctx := context.Background()
	stores := newStores(t)
	user, err := stores.Users.CreateUser(ctx, "alice", "hash", "Alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	state, err := realtime.NewStateStoreWithEpoch(ctx, stores, testEpoch)
	if err != nil {
		t.Fatal(err)
	}
	publication, err := realtime.NewStatePublication(state, realtime.NewStateRing(), realtime.NewVisibilityResolver(), func() int64 { return 123 })
	if err != nil {
		t.Fatal(err)
	}
	idGen, err := snowflake.New()
	if err != nil {
		t.Fatal(err)
	}
	fatal := make(chan error, 1)
	sequencer, err := realtime.NewPostCommitSequencer(publication, idGen, func(err error) { fatal <- err })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := sequencer.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	requestSigner, err := realtime.NewRequestIdentitySigner([]byte(strings.Repeat("s", 32)))
	if err != nil {
		t.Fatal(err)
	}
	durable, err := realtime.NewDurableIdempotency(stores, requestSigner)
	if err != nil {
		t.Fatal(err)
	}
	identity := realtime.HTTPCommandIdentity{
		PrincipalID:   user.ID,
		Method:        "POST",
		RouteTemplate: "/api/v2/servers/:server_id/groups",
		PathIDs:       []realtime.CanonicalField{{Name: "server_id", Value: testServerID}},
		CanonicalDTO:  []byte(`{"name":"Reserved"}`),
	}
	key := "reserved-result-01"

	completion, err := sequencer.Submit(ctx, realtime.PostCommitCommand{
		QueueBytes: 1,
		Execute: func(ctx context.Context, commandID int64, execution *realtime.CommandExecution) (realtime.CommandOutput, error) {
			tx, err := stores.BeginTx(ctx)
			if err != nil {
				return realtime.CommandOutput{}, err
			}
			committed := false
			defer func() {
				if !committed {
					_ = tx.Rollback()
				}
			}()
			txStores := stores.WithTx(tx)
			if err := durable.Admit(ctx, txStores); err != nil {
				return realtime.CommandOutput{}, err
			}
			group, err := txStores.Channels.CreateGroup(ctx, "Reserved", 1, "public")
			if err != nil {
				return realtime.CommandOutput{}, err
			}
			candidate, err := state.BuildPersistentCandidateFrom(ctx, txStores)
			if err != nil {
				return realtime.CommandOutput{}, err
			}
			etag, err := realtime.NumericEntityETag("group", group.ID, 1)
			if err != nil {
				return realtime.CommandOutput{}, err
			}
			groupDTO := realtime.SnapshotGroup{
				ID:         fmt.Sprint(group.ID),
				Name:       "Reserved",
				Position:   1,
				Visibility: "public",
				Version:    1,
				ETag:       etag,
			}
			flatGroup, err := json.Marshal(groupDTO)
			if err != nil {
				return realtime.CommandOutput{}, err
			}
			if _, err := execution.Reserve(realtime.PublicationRequest{
				Candidate: candidate,
				Events: []realtime.StateEventTemplate{{
					EventType: "group.created",
					Scope:     realtime.Scope{Type: "group", ID: group.ID},
					Data:      flatGroup,
				}},
			}); err != nil {
				return realtime.CommandOutput{}, err
			}
			body, err := realtime.CanonicalSuccessBody(groupDTO)
			if err != nil {
				return realtime.CommandOutput{}, err
			}
			if err := durable.Save(ctx, txStores, identity, key, realtime.CanonicalCommandResult{
				CommandID: commandID,
				Status:    201,
				Body:      body,
				Headers:   store.IdempotencyHeaders{ETag: etag},
			}); err != nil {
				return realtime.CommandOutput{}, err
			}
			if _, err := execution.Commit(tx); err != nil {
				return realtime.CommandOutput{}, err
			}
			committed = true
			return realtime.CommandOutput{Value: group.ID}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-fatal:
		t.Fatalf("unexpected sequencer failure: %v", err)
	default:
	}
	if completion.CommandID == 0 || completion.Publication.Checkpoint.GEID != 1 {
		t.Fatalf("completion = %+v", completion)
	}
	replay, found, err := durable.Lookup(ctx, identity, key)
	if err != nil || !found {
		t.Fatalf("durable lookup found=%t err=%v", found, err)
	}
	if replay.CommandID != completion.CommandID || replay.Status != 201 || replay.Headers.ETag == "" {
		t.Fatalf("durable replay = %+v completion=%+v", replay, completion)
	}
	if _, exists := publication.Capture().Version.Group(completion.Value.(int64)); !exists {
		t.Fatal("published candidate omitted transaction-created group")
	}
}

func TestDurableIdempotencyRejectsFullLiveWindowWithoutEviction(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 8, 19, 12, 0, 0, 0, time.UTC).UnixMilli()
	conn, err := store.Open(filepath.Join(t.TempDir(), "idempotency-cap.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := conn.Exec(db.SchemaSQL); err != nil {
		t.Fatal(err)
	}
	idGen, err := snowflake.New()
	if err != nil {
		t.Fatal(err)
	}
	stores := store.New(conn, idGen, func() int64 { return now })
	if err := stores.SeedAndVerify(ctx); err != nil {
		t.Fatal(err)
	}
	user, err := stores.Users.CreateUser(ctx, "alice", "hash", "Alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, `
WITH RECURSIVE sequence(number) AS (
    VALUES(1)
    UNION ALL
    SELECT number + 1 FROM sequence WHERE number < ?
)
INSERT INTO command_idempotency (
    principal_id, idempotency_key, endpoint, request_hmac, command_id, status,
    result_body, created_at, expires_at
)
SELECT ?, printf('cap-fill-%08d', number), 'POST /api/v2/cap', ?, number, 200,
       '{"code":"ok","data":{}}', ?, ?
FROM sequence;
`, store.MaxCommandIdempotencyRecords, user.ID, strings.Repeat("a", 64), now, now+store.CommandIdempotencyTTL.Milliseconds()); err != nil {
		t.Fatal(err)
	}

	tx, err := stores.BeginTx(ctx)
	if err != nil {
		t.Fatal(err)
	}
	err = stores.WithTx(tx).Idempotency.Admit(ctx)
	if !errors.Is(err, store.ErrCommandIdempotencyFull) {
		t.Fatalf("full live window admission = %v", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	record, err := stores.Idempotency.Lookup(ctx, user.ID, "cap-fill-00000001")
	if err != nil || record.CommandID != 1 {
		t.Fatalf("oldest live record was evicted: record=%+v err=%v", record, err)
	}
}
