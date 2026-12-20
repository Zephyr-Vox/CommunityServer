package stats_test

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zephyr.vox/server/ce/internal/db"
	"zephyr.vox/server/ce/internal/snowflake"
	"zephyr.vox/server/ce/internal/stats"
	"zephyr.vox/server/ce/internal/store"
)

type atomicClock struct {
	now atomic.Int64
}

func (c *atomicClock) get() int64            { return c.now.Load() }
func (c *atomicClock) set(ms int64)          { c.now.Store(ms) }
func (c *atomicClock) add(delta int64) int64 { return c.now.Add(delta) }

func newStatsStore(t *testing.T, clock *atomicClock) *store.Stores {
	t.Helper()
	conn, err := store.Open(filepath.Join(t.TempDir(), "stats.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if _, err := conn.Exec(db.SchemaSQL); err != nil {
		t.Fatal(err)
	}
	idGen, err := snowflake.New()
	if err != nil {
		t.Fatal(err)
	}
	return store.New(conn, idGen, clock.get)
}

func TestCollectorUTCMidnightSplitAndNoDoubleCount(t *testing.T) {
	clock := &atomicClock{}
	// 2026-12-20 23:59:50.000 UTC
	startMS := time.Date(2026, 12, 20, 23, 59, 50, 0, time.UTC).UnixMilli()
	clock.set(startMS)
	stores := newStatsStore(t, clock)

	collector, err := stats.NewCollector(stores.Stats, stats.Config{
		FlushInterval: -1, // manual deterministic flushes
		Now:           clock.get,
	})
	if err != nil {
		t.Fatal(err)
	}
	collector.Start()

	const userID int64 = 42
	const chID int64 = 100
	var sessID [16]byte
	sessID[0] = 1

	// Start online & join voice 10s before midnight. Duplicate starts/joins must be ignored.
	collector.RecordOnlineStart(userID, startMS)
	collector.RecordOnlineStart(userID, startMS+1_000)
	collector.RecordVoiceJoin(userID, chID, "Midnight Room", sessID, startMS)
	collector.RecordVoiceJoin(userID, chID, "Midnight Room", sessID, startMS+1_000)

	// Checkpoint flush at 2026-12-21 00:00:05.000 UTC (10s on Dec 20, 5s on Dec 21).
	checkpointMS := startMS + 15_000
	clock.set(checkpointMS)
	if err := collector.Flush(context.Background()); err != nil {
		t.Fatalf("checkpoint Flush: %v", err)
	}

	// Verify incremental checkpoint persisted without completing voice_session_logs yet.
	onlineMid, err := stores.Stats.ListUserOnlineDaily(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	if len(onlineMid) != 2 ||
		onlineMid[0].DayUtc != "2026-12-20" || onlineMid[0].OnlineMs != 10_000 || onlineMid[0].SessionCount != 1 ||
		onlineMid[1].DayUtc != "2026-12-21" || onlineMid[1].OnlineMs != 5_000 || onlineMid[1].SessionCount != 0 {
		t.Fatalf("online mid-checkpoint = %+v", onlineMid)
	}
	logsMid, err := stores.Stats.ListVoiceSessionLogsByUser(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	if len(logsMid) != 0 {
		t.Fatalf("expected 0 completed voice logs before leave, got %+v", logsMid)
	}

	// Advance another 10s (to 00:00:15.000 UTC), rename channel, then leave voice and go offline.
	endMS := checkpointMS + 10_000
	clock.set(endMS)
	collector.RecordChannelRenamed(chID, "After Midnight")
	collector.RecordVoiceLeave(userID, chID, sessID, "left", endMS)
	collector.RecordOnlineEnd(userID, endMS)
	// Duplicate end must be a no-op.
	collector.RecordOnlineEnd(userID, endMS+5_000)

	if err := collector.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Verify exact total online time (10s Dec 20 + 15s Dec 21 = 25s, session_count = 1).
	onlineFinal, err := stores.Stats.ListUserOnlineDaily(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	if len(onlineFinal) != 2 ||
		onlineFinal[0].OnlineMs != 10_000 || onlineFinal[0].SessionCount != 1 ||
		onlineFinal[1].OnlineMs != 15_000 || onlineFinal[1].SessionCount != 0 {
		t.Fatalf("online final = %+v", onlineFinal)
	}

	// Verify exact voice daily rollups (10s Dec 20 + 15s Dec 21 = 25s, join_count = 1).
	voiceFinal, err := stores.Stats.ListUserChannelVoiceDaily(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	if len(voiceFinal) != 2 ||
		voiceFinal[0].DayUtc != "2026-12-20" || voiceFinal[0].VoiceMs != 10_000 || voiceFinal[0].JoinCount != 1 ||
		voiceFinal[1].DayUtc != "2026-12-21" || voiceFinal[1].VoiceMs != 15_000 || voiceFinal[1].JoinCount != 0 ||
		voiceFinal[1].ChannelName != "After Midnight" {
		t.Fatalf("voice final = %+v", voiceFinal)
	}

	// Verify single completed voice_session_logs row with full 25s duration and renamed channel.
	logsFinal, err := stores.Stats.ListVoiceSessionLogsByUser(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	if len(logsFinal) != 1 {
		t.Fatalf("voice logs len = %d, want 1", len(logsFinal))
	}
	log := logsFinal[0]
	if log.ChannelID != chID || log.ChannelName != "After Midnight" || log.JoinedAt != startMS || log.LeftAt != endMS || log.DurationMs != 25_000 || log.LeaveReason != "left" {
		t.Fatalf("voice log = %+v", log)
	}
}

func TestCollectorMoveReplaceAndGracefulShutdownSettlement(t *testing.T) {
	clock := &atomicClock{}
	baseMS := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC).UnixMilli()
	clock.set(baseMS)
	stores := newStatsStore(t, clock)

	collector, err := stats.NewCollector(stores.Stats, stats.Config{
		FlushInterval: 20 * time.Millisecond,
		Now:           clock.get,
	})
	if err != nil {
		t.Fatal(err)
	}
	collector.Start()

	const userID int64 = 77
	const chA int64 = 201
	const chB int64 = 202
	s1 := [16]byte{1}
	s2 := [16]byte{2}
	s3 := [16]byte{3}

	// Online + join chA for 3s, then direct join chB (implicit move), then same-channel takeover on chB, then shutdown.
	collector.RecordOnlineStart(userID, baseMS)
	collector.RecordVoiceJoin(userID, chA, "Alpha", s1, baseMS)
	collector.RecordVoiceJoin(userID, chB, "Beta", s2, baseMS+3_000)
	collector.RecordVoiceJoin(userID, chB, "Beta", s3, baseMS+8_000)

	// Advance clock to +14s and shut down cleanly without explicit leave/offline.
	clock.set(baseMS + 14_000)
	if err := collector.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Second Close and post-Close recordings must be safe no-ops.
	if err := collector.Close(context.Background()); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	collector.RecordOnlineStart(userID, baseMS+20_000)
	collector.RecordVoiceJoin(userID, chA, "Alpha", s1, baseMS+20_000)

	onlineRows, err := stores.Stats.ListUserOnlineDaily(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	if len(onlineRows) != 1 || onlineRows[0].OnlineMs != 14_000 || onlineRows[0].SessionCount != 1 {
		t.Fatalf("online rows = %+v, want 14000ms / 1 session", onlineRows)
	}

	voiceRows, err := stores.Stats.ListUserChannelVoiceDaily(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	if len(voiceRows) != 2 {
		t.Fatalf("voice rows len = %d, want 2: %+v", len(voiceRows), voiceRows)
	}
	if voiceRows[0].ChannelID != chA || voiceRows[0].VoiceMs != 3_000 || voiceRows[0].JoinCount != 1 {
		t.Fatalf("chA row = %+v, want 3000ms / 1 join", voiceRows[0])
	}
	if voiceRows[1].ChannelID != chB || voiceRows[1].VoiceMs != 11_000 || voiceRows[1].JoinCount != 2 {
		t.Fatalf("chB row = %+v, want 11000ms / 2 joins", voiceRows[1])
	}

	logs, err := stores.Stats.ListVoiceSessionLogsByUser(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 3 {
		t.Fatalf("logs len = %d, want 3: %+v", len(logs), logs)
	}
	if logs[0].ChannelID != chA || logs[0].DurationMs != 3_000 || logs[0].LeaveReason != "moved" {
		t.Fatalf("log[0] = %+v, want chA 3000ms moved", logs[0])
	}
	if logs[1].ChannelID != chB || logs[1].DurationMs != 5_000 || logs[1].LeaveReason != "replaced" {
		t.Fatalf("log[1] = %+v, want chB 5000ms replaced", logs[1])
	}
	if logs[2].ChannelID != chB || logs[2].DurationMs != 6_000 || logs[2].LeaveReason != stats.ReasonServerShutdown {
		t.Fatalf("log[2] = %+v, want chB 6000ms server_shutdown", logs[2])
	}
}

func TestCollectorConcurrentStressAndQueueOverflow(t *testing.T) {
	clock := &atomicClock{}
	baseMS := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC).UnixMilli()
	clock.set(baseMS)
	stores := newStatsStore(t, clock)

	var overflowCount atomic.Int64
	collector, err := stats.NewCollector(stores.Stats, stats.Config{
		FlushInterval: 10 * time.Millisecond,
		QueueSize:     8,
		Now:           clock.get,
		OnError: func(err error) {
			if errors.Is(err, stats.ErrQueueFull) {
				overflowCount.Add(1)
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	collector.Start()

	var wg sync.WaitGroup
	for g := range 8 {
		uid := int64(500 + g)
		wg.Go(func() {
			var sid [16]byte
			sid[0] = byte(g + 1)
			for i := range 25 {
				ts := clock.add(5)
				collector.RecordOnlineStart(uid, ts)
				collector.RecordVoiceJoin(uid, 900+int64(i%3), "Stress", sid, ts)
				if i%5 == 0 {
					_ = collector.Flush(context.Background())
				}
				tsEnd := clock.add(10)
				collector.RecordVoiceLeave(uid, 900+int64(i%3), sid, "left", tsEnd)
				collector.RecordOnlineEnd(uid, tsEnd)
			}
		})
	}
	wg.Wait()

	if err := collector.Close(context.Background()); err != nil {
		t.Fatalf("Close under concurrent stress: %v", err)
	}
}
