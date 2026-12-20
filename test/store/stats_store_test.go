package store_test

import (
	"context"
	"strings"
	"testing"
	"unicode/utf8"

	"zephyr.vox/server/ce/internal/store"
)

func TestStatsStoreApplyBatchRollupsAndSessionLogs(t *testing.T) {
	stores, clock := newTestEnv(t)
	ctx := context.Background()

	user := mustCreateUser(t, stores, "stats_alice")
	ch, err := stores.Channels.Create(ctx, store.ChannelInput{
		Name:       "Lobby",
		Mode:       "voice",
		Visibility: "public",
		Capacity:   16,
		Position:   1,
	})
	if err != nil {
		t.Fatal(err)
	}

	// First batch: initial online session start + voice join checkpoint.
	err = stores.Stats.ApplyBatch(ctx, store.StatsBatch{
		OnlineDaily: []store.OnlineStatsDailyDelta{{
			DayUTC:       "2026-12-20",
			UserID:       user.ID,
			OnlineMS:     15_000,
			SessionCount: 1,
			UpdatedAt:    clock.get() + 15_000,
		}},
		VoiceDaily: []store.VoiceStatsDailyDelta{{
			DayUTC:      "2026-12-20",
			UserID:      user.ID,
			ChannelID:   ch.ID,
			ChannelName: "Lobby",
			VoiceMS:     10_000,
			JoinCount:   1,
			UpdatedAt:   clock.get() + 10_000,
		}},
	})
	if err != nil {
		t.Fatalf("first ApplyBatch: %v", err)
	}

	// Second batch: additive deltas with empty channel name preserved, plus completed stay log.
	err = stores.Stats.ApplyBatch(ctx, store.StatsBatch{
		OnlineDaily: []store.OnlineStatsDailyDelta{{
			DayUTC:       "2026-12-20",
			UserID:       user.ID,
			OnlineMS:     25_000,
			SessionCount: 0,
			UpdatedAt:    clock.get() + 40_000,
		}},
		VoiceDaily: []store.VoiceStatsDailyDelta{{
			DayUTC:      "2026-12-20",
			UserID:      user.ID,
			ChannelID:   ch.ID,
			ChannelName: "",
			VoiceMS:     5_500,
			JoinCount:   0,
			UpdatedAt:   clock.get() + 15_500,
		}},
		VoiceSessions: []store.VoiceSessionLogInput{{
			UserID:      user.ID,
			ChannelID:   ch.ID,
			ChannelName: "Lobby",
			JoinedAt:    clock.get(),
			LeftAt:      clock.get() + 15_500,
			LeaveReason: "left",
		}},
	})
	if err != nil {
		t.Fatalf("second ApplyBatch: %v", err)
	}

	onlineRows, err := stores.Stats.ListUserOnlineDaily(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(onlineRows) != 1 || onlineRows[0].OnlineMs != 40_000 || onlineRows[0].SessionCount != 1 {
		t.Fatalf("online rows = %+v, want online_ms=40000 session_count=1", onlineRows)
	}

	voiceRows, err := stores.Stats.ListUserChannelVoiceDaily(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(voiceRows) != 1 || voiceRows[0].VoiceMs != 15_500 || voiceRows[0].JoinCount != 1 || voiceRows[0].ChannelName != "Lobby" {
		t.Fatalf("voice rows = %+v, want voice_ms=15500 join_count=1 channel_name=Lobby", voiceRows)
	}

	logsByUser, err := stores.Stats.ListVoiceSessionLogsByUser(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(logsByUser) != 1 || logsByUser[0].DurationMs != 15_500 || logsByUser[0].LeaveReason != "left" || logsByUser[0].ChannelName != "Lobby" {
		t.Fatalf("logs by user = %+v", logsByUser)
	}
	logsByChan, err := stores.Stats.ListVoiceSessionLogsByChannel(ctx, ch.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(logsByChan) != 1 || logsByChan[0].ID != logsByUser[0].ID {
		t.Fatalf("logs by channel = %+v, want matching log ID %d", logsByChan, logsByUser[0].ID)
	}

	// Deleting the channel and user must NOT cascade-delete historical stats.
	if err := stores.Channels.Delete(ctx, ch.ID); err != nil {
		t.Fatalf("delete channel: %v", err)
	}
	if err := stores.Users.Delete(ctx, user.ID); err != nil {
		t.Fatalf("delete user: %v", err)
	}

	onlineAfter, err := stores.Stats.ListUserOnlineDaily(ctx, user.ID)
	if err != nil || len(onlineAfter) != 1 || onlineAfter[0].OnlineMs != 40_000 {
		t.Fatalf("online stats lost after delete: %+v, err=%v", onlineAfter, err)
	}
	voiceAfter, err := stores.Stats.ListUserChannelVoiceDaily(ctx, user.ID)
	if err != nil || len(voiceAfter) != 1 || voiceAfter[0].VoiceMs != 15_500 || voiceAfter[0].ChannelName != "Lobby" {
		t.Fatalf("voice stats lost after delete: %+v, err=%v", voiceAfter, err)
	}
	logsAfter, err := stores.Stats.ListVoiceSessionLogsByUser(ctx, user.ID)
	if err != nil || len(logsAfter) != 1 || logsAfter[0].DurationMs != 15_500 {
		t.Fatalf("voice session logs lost after delete: %+v, err=%v", logsAfter, err)
	}
}

func TestStatsStoreBatchAtomicityAndUnicodeTruncation(t *testing.T) {
	stores, clock := newTestEnv(t)
	ctx := context.Background()

	// Invalid negative delta inside the same batch must roll back earlier writes.
	err := stores.Stats.ApplyBatch(ctx, store.StatsBatch{
		OnlineDaily: []store.OnlineStatsDailyDelta{
			{DayUTC: "2026-12-20", UserID: 1001, OnlineMS: 5000, SessionCount: 1, UpdatedAt: clock.get()},
			{DayUTC: "2026-12-20", UserID: 1002, OnlineMS: -1, SessionCount: 1, UpdatedAt: clock.get()},
		},
	})
	if err == nil {
		t.Fatal("expected error for negative online delta")
	}
	rows, err := stores.Stats.ListUserOnlineDaily(ctx, 1001)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("batch was not rolled back: %+v", rows)
	}

	// Overlong Unicode channel name and reason are truncated by rune count to satisfy SQLite CHECKs.
	longName := strings.Repeat("语", 160)
	longReason := strings.Repeat("r", 90)
	err = stores.Stats.ApplyBatch(ctx, store.StatsBatch{
		VoiceDaily: []store.VoiceStatsDailyDelta{{
			DayUTC:      "2026-12-20",
			UserID:      1001,
			ChannelID:   2001,
			ChannelName: longName,
			VoiceMS:     1234,
			JoinCount:   1,
			UpdatedAt:   clock.get(),
		}},
		VoiceSessions: []store.VoiceSessionLogInput{{
			UserID:      1001,
			ChannelID:   2001,
			ChannelName: longName,
			JoinedAt:    clock.get(),
			LeftAt:      clock.get() + 1234,
			LeaveReason: longReason,
		}},
	})
	if err != nil {
		t.Fatalf("ApplyBatch with overlong unicode name/reason: %v", err)
	}
	voiceRows, err := stores.Stats.ListUserChannelVoiceDaily(ctx, 1001)
	if err != nil || len(voiceRows) != 1 || utf8.RuneCountInString(voiceRows[0].ChannelName) != 128 {
		t.Fatalf("voice rows = %+v, err=%v", voiceRows, err)
	}
	logs, err := stores.Stats.ListVoiceSessionLogsByUser(ctx, 1001)
	if err != nil || len(logs) != 1 || utf8.RuneCountInString(logs[0].LeaveReason) != 64 {
		t.Fatalf("logs = %+v, err=%v", logs, err)
	}
}
