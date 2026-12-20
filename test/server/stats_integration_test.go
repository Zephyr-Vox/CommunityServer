package server_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"zephyr.vox/server/ce/internal/snowflake"
	"zephyr.vox/server/ce/internal/stats"
	"zephyr.vox/server/ce/internal/store"
)

func createNamedLiveVoiceChannel(t *testing.T, run *liveRun, user liveUser, idemKey, name string, temporary bool) (idStr string, id int64, etag string) {
	t.Helper()
	body := fmt.Sprintf(`{"name":%q,"mode":"voice","temporary":%t,"visibility":"public","capacity":16,"position":1,"pinned":false}`, name, temporary)
	status, headers, raw := liveRequest(t, run, http.MethodPost, run.serverPath("/channels"), user.token, idemKey, body, nil)
	if status != http.StatusCreated {
		t.Fatalf("create channel %q status = %d, body = %s", name, status, raw)
	}
	created := liveData[struct {
		ID string `json:"id"`
	}](t, raw)
	parsed, err := strconv.ParseInt(created.ID, 10, 64)
	if err != nil {
		t.Fatalf("parse channel id %q: %v", created.ID, err)
	}
	return created.ID, parsed, headers.Get("ETag")
}

func syncLiveWSWithStatus(t *testing.T, run *liveRun, conn *websocket.Conn, cursor, status string) {
	t.Helper()
	if err := conn.WriteJSON(map[string]any{
		"op":   "cmd",
		"id":   "stats-sync-sub-0001",
		"name": "sync.subscribe",
		"meta": map[string]any{"server_id": run.serverID},
		"body": map[string]any{
			"cursor":           cursor,
			"initial_presence": map[string]any{"status": status},
		},
	}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		frame, err := readLiveWSFrame(conn, time.Until(deadline))
		if err != nil {
			t.Fatalf("waiting for sync.subscribe ok: %v", err)
		}
		if frame.Op == "err" && frame.ID == "stats-sync-sub-0001" {
			t.Fatalf("sync.subscribe failed: %s", string(frame.Body))
		}
		if frame.Op == "ok" && frame.ID == "stats-sync-sub-0001" {
			return
		}
	}
	t.Fatal("timed out waiting for sync.subscribe ok")
}

// TestLiveActivityStatsPersistence verifies end-to-end database statistics
// persistence without adding any public API routes:
//  1. Online presence duration is recorded for both normal ("online") and "invisible" users.
//  2. Voice join -> channel move -> explicit voice.leave -> channel rename -> re-join -> graceful shutdown
//     produces exact daily rollups and voice_session_logs with reasons "moved", "left", and "server_shutdown".
//  3. Deleting a temporary voice channel preserves its historical daily stats and session logs.
func TestLiveActivityStatsPersistence(t *testing.T) {
	run := startLiveRun(t)
	dbPath := run.cfg.Server.DBPath

	owner, member := bootstrapLiveUsers(t, run)
	lobbyIDStr, lobbyID, lobbyETag := createNamedLiveVoiceChannel(t, run, owner, "stats-ch-lobby-0001", "Lobby", false)
	tempIDStr, tempID, tempETag := createNamedLiveVoiceChannel(t, run, owner, "stats-ch-temp-00001", "Temp Squad", true)

	// Owner connects as "invisible" so we verify invisible users still accrue server online time.
	ownerCursor := snapshotCursor(t, run, owner)
	ownerWS, _ := openLiveWS(t, run, owner)
	syncLiveWSWithStatus(t, run, ownerWS, ownerCursor, "invisible")

	// Member connects online, joins Lobby, moves to Temp Squad, then explicitly leaves.
	memberCursor := snapshotCursor(t, run, member)
	memberWS, _ := openLiveWS(t, run, member)
	syncLiveWS(t, run, memberWS, memberCursor)

	_ = joinLiveVoice(t, run, memberWS, lobbyIDStr, "stats-join-lobby-01")
	time.Sleep(35 * time.Millisecond)

	// Move directly from Lobby to Temp Squad -> Lobby log gets reason "moved".
	tempSess := joinLiveVoice(t, run, memberWS, tempIDStr, "stats-join-temp-001")
	time.Sleep(35 * time.Millisecond)

	// Explicit voice.leave from Temp Squad -> Temp Squad log gets reason "left".
	leaveLiveVoice(t, run, memberWS, tempSess.idHex, "stats-leave-temp-01")

	// Delete Temp Squad before shutdown to verify stats survive channel deletion.
	delStatus, _, delBody := liveRequest(t, run, http.MethodDelete, run.serverPath("/channels/"+tempIDStr), owner.token, "stats-del-temp-0001", "", http.Header{"If-Match": []string{tempETag}})
	if delStatus != http.StatusNoContent {
		t.Fatalf("delete temp channel status = %d, body = %s", delStatus, delBody)
	}

	// Rename Lobby -> "Main Hall" before re-joining, then keep member active in voice until graceful shutdown.
	patchStatus, _, patchBody := liveRequest(t, run, http.MethodPatch, run.serverPath("/channels/"+lobbyIDStr), owner.token, "stats-ren-lobby-001", `{"name":"Main Hall"}`, http.Header{"If-Match": []string{lobbyETag}})
	if patchStatus != http.StatusOK {
		t.Fatalf("rename lobby status = %d, body = %s", patchStatus, patchBody)
	}
	_ = joinLiveVoice(t, run, memberWS, lobbyIDStr, "stats-join-main-001")
	time.Sleep(35 * time.Millisecond)

	// Trigger graceful server shutdown; active online & voice sessions must settle cleanly before DB close.
	if err := run.stop(); err != nil {
		t.Fatalf("graceful shutdown failed: %v", err)
	}
	_ = ownerWS.Close()
	_ = memberWS.Close()

	// Re-open SQLite directly and inspect persisted statistics tables.
	conn, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen db: %v", err)
	}
	defer conn.Close()
	idGen, err := snowflake.New()
	if err != nil {
		t.Fatal(err)
	}
	stores := store.New(conn, idGen, func() int64 { return time.Now().UnixMilli() })
	ctx := context.Background()

	// 1. Both owner ("invisible") and member ("online") must have online stats recorded.
	ownerOnline, err := stores.Stats.ListUserOnlineDaily(ctx, owner.id)
	if err != nil {
		t.Fatal(err)
	}
	if len(ownerOnline) == 0 || ownerOnline[0].SessionCount < 1 || ownerOnline[0].OnlineMs <= 0 {
		t.Fatalf("owner invisible online stats = %+v, want session_count>=1 and online_ms>0", ownerOnline)
	}

	memberOnline, err := stores.Stats.ListUserOnlineDaily(ctx, member.id)
	if err != nil {
		t.Fatal(err)
	}
	var memberOnlineMS, memberOnlineSessions int64
	for _, row := range memberOnline {
		memberOnlineMS += row.OnlineMs
		memberOnlineSessions += row.SessionCount
	}
	if memberOnlineSessions < 1 || memberOnlineMS <= 0 {
		t.Fatalf("member online stats = %+v, want positive duration and >=1 session", memberOnline)
	}

	// 2. Daily per-channel voice rollups must contain BOTH Lobby/Main Hall (2 joins) and deleted Temp Squad (1 join).
	voiceDaily, err := stores.Stats.ListUserChannelVoiceDaily(ctx, member.id)
	if err != nil {
		t.Fatal(err)
	}
	type channelTotals struct {
		name    string
		voiceMS int64
		joins   int64
	}
	totals := make(map[int64]channelTotals)
	for _, row := range voiceDaily {
		agg := totals[row.ChannelID]
		agg.name = row.ChannelName
		agg.voiceMS += row.VoiceMs
		agg.joins += row.JoinCount
		totals[row.ChannelID] = agg
	}
	lobbyAgg, ok := totals[lobbyID]
	if !ok || lobbyAgg.joins != 2 || lobbyAgg.voiceMS <= 0 || lobbyAgg.name != "Main Hall" {
		t.Fatalf("lobby daily rollup = %+v (ok=%v), want joins=2 voice_ms>0 name=Main Hall; all=%+v", lobbyAgg, ok, voiceDaily)
	}
	tempAgg, ok := totals[tempID]
	if !ok || tempAgg.joins != 1 || tempAgg.voiceMS <= 0 || tempAgg.name != "Temp Squad" {
		t.Fatalf("deleted temp channel daily rollup = %+v (ok=%v), want joins=1 voice_ms>0 name=Temp Squad; all=%+v", tempAgg, ok, voiceDaily)
	}

	// 3. voice_session_logs must record all 3 completed stays in order with exact reasons.
	logs, err := stores.Stats.ListVoiceSessionLogsByUser(ctx, member.id)
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 3 {
		rawLogs, _ := json.Marshal(logs)
		t.Fatalf("voice_session_logs len = %d, want 3: %s", len(logs), rawLogs)
	}
	if logs[0].ChannelID != lobbyID || logs[0].ChannelName != "Lobby" || logs[0].LeaveReason != "moved" || logs[0].DurationMs <= 0 {
		t.Fatalf("log[0] = %+v, want Lobby moved with positive duration", logs[0])
	}
	if logs[1].ChannelID != tempID || logs[1].ChannelName != "Temp Squad" || logs[1].LeaveReason != "left" || logs[1].DurationMs <= 0 {
		t.Fatalf("log[1] = %+v, want Temp Squad left with positive duration", logs[1])
	}
	if logs[2].ChannelID != lobbyID || logs[2].ChannelName != "Main Hall" || logs[2].LeaveReason != stats.ReasonServerShutdown || logs[2].DurationMs <= 0 {
		t.Fatalf("log[2] = %+v, want Main Hall server_shutdown with positive duration", logs[2])
	}

	// Daily voice_ms per channel must equal the exact sum of its voice_session_logs durations.
	if lobbyAgg.voiceMS != logs[0].DurationMs+logs[2].DurationMs {
		t.Fatalf("lobby daily voice_ms (%d) != sum of session logs (%d)", lobbyAgg.voiceMS, logs[0].DurationMs+logs[2].DurationMs)
	}
	if tempAgg.voiceMS != logs[1].DurationMs {
		t.Fatalf("temp daily voice_ms (%d) != session log (%d)", tempAgg.voiceMS, logs[1].DurationMs)
	}
}
