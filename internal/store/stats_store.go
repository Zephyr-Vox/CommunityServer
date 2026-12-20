package store

import (
	"context"
	"database/sql"
	"errors"
	"unicode/utf8"

	"zephyr.vox/server/ce/internal/db"
	"zephyr.vox/server/ce/internal/snowflake"
)

const (
	maxStatsChannelNameRunes = 128
	maxStatsLeaveReasonRunes = 64
)

// OnlineStatsDailyDelta represents an additive UTC-day online presence delta
// for one user.
type OnlineStatsDailyDelta struct {
	DayUTC       string
	UserID       int64
	OnlineMS     int64
	SessionCount int64
	UpdatedAt    int64
}

// VoiceStatsDailyDelta represents an additive UTC-day voice participation
// delta for one user in one channel.
type VoiceStatsDailyDelta struct {
	DayUTC      string
	UserID      int64
	ChannelID   int64
	ChannelName string
	VoiceMS     int64
	JoinCount   int64
	UpdatedAt   int64
}

// VoiceSessionLogInput describes one completed voice channel stay to persist
// in voice_session_logs.
type VoiceSessionLogInput struct {
	UserID      int64
	ChannelID   int64
	ChannelName string
	JoinedAt    int64
	LeftAt      int64
	LeaveReason string
}

// StatsBatch groups daily online deltas, daily channel voice deltas, and
// completed voice session logs to be persisted atomically.
type StatsBatch struct {
	OnlineDaily   []OnlineStatsDailyDelta
	VoiceDaily    []VoiceStatsDailyDelta
	VoiceSessions []VoiceSessionLogInput
}

// Empty reports whether batch contains no rows to persist.
func (b StatsBatch) Empty() bool {
	return len(b.OnlineDaily) == 0 && len(b.VoiceDaily) == 0 && len(b.VoiceSessions) == 0
}

// StatsStore persists daily user online rollups, daily per-channel voice
// rollups, and completed voice session history.
type StatsStore struct {
	conn  *sql.DB // nil on transaction-bound stores
	q     *db.Queries
	idGen *snowflake.IDGenerator
	now   func() int64
}

// ApplyBatch persists all deltas and completed voice session logs in batch.
// When called on a root store, the entire batch executes inside one SQLite
// transaction so periodic checkpoints and shutdown flushes are atomic.
func (s *StatsStore) ApplyBatch(ctx context.Context, batch StatsBatch) error {
	if s == nil || s.q == nil {
		return ErrInvalidStore
	}
	if batch.Empty() {
		return nil
	}
	if s.conn == nil {
		return s.applyBatchQueries(ctx, s.q, batch)
	}
	tx, err := s.conn.BeginTx(ctx, nil)
	if err != nil {
		return mapError(err)
	}
	defer tx.Rollback()
	if err := s.applyBatchQueries(ctx, s.q.WithTx(tx), batch); err != nil {
		return err
	}
	return mapError(tx.Commit())
}

// applyBatchQueries executes every delta upsert and session log insert against
// q within the caller's transaction boundary.
func (s *StatsStore) applyBatchQueries(ctx context.Context, q *db.Queries, batch StatsBatch) error {
	nowMS := s.currentTime()

	for _, delta := range batch.OnlineDaily {
		if delta.UserID <= 0 || delta.DayUTC == "" {
			continue
		}
		if delta.OnlineMS < 0 || delta.SessionCount < 0 {
			return errors.New("store: negative online stats delta")
		}
		if delta.OnlineMS == 0 && delta.SessionCount == 0 {
			continue
		}
		updatedAt := delta.UpdatedAt
		if updatedAt < 0 {
			updatedAt = nowMS
		}
		if err := q.UpsertUserOnlineStatsDaily(ctx, db.UpsertUserOnlineStatsDailyParams{
			DayUtc:       delta.DayUTC,
			UserID:       delta.UserID,
			OnlineMs:     delta.OnlineMS,
			SessionCount: delta.SessionCount,
			UpdatedAt:    updatedAt,
		}); err != nil {
			return mapError(err)
		}
	}

	for _, delta := range batch.VoiceDaily {
		if delta.UserID <= 0 || delta.ChannelID <= 0 || delta.DayUTC == "" {
			continue
		}
		if delta.VoiceMS < 0 || delta.JoinCount < 0 {
			return errors.New("store: negative voice stats delta")
		}
		if delta.VoiceMS == 0 && delta.JoinCount == 0 {
			continue
		}
		updatedAt := delta.UpdatedAt
		if updatedAt < 0 {
			updatedAt = nowMS
		}
		if err := q.UpsertUserChannelVoiceStatsDaily(ctx, db.UpsertUserChannelVoiceStatsDailyParams{
			DayUtc:      delta.DayUTC,
			UserID:      delta.UserID,
			ChannelID:   delta.ChannelID,
			ChannelName: truncateRunes(delta.ChannelName, maxStatsChannelNameRunes),
			VoiceMs:     delta.VoiceMS,
			JoinCount:   delta.JoinCount,
			UpdatedAt:   updatedAt,
		}); err != nil {
			return mapError(err)
		}
	}

	for _, logEntry := range batch.VoiceSessions {
		if logEntry.UserID <= 0 || logEntry.ChannelID <= 0 {
			continue
		}
		if s.idGen == nil {
			return ErrInvalidStore
		}
		id, err := s.idGen.Next()
		if err != nil {
			return err
		}
		joinedAt := max(logEntry.JoinedAt, 0)
		leftAt := max(logEntry.LeftAt, joinedAt)
		reason := truncateRunes(logEntry.LeaveReason, maxStatsLeaveReasonRunes)
		if reason == "" {
			reason = "unknown"
		}
		if err := q.InsertVoiceSessionLog(ctx, db.InsertVoiceSessionLogParams{
			ID:          id,
			UserID:      logEntry.UserID,
			ChannelID:   logEntry.ChannelID,
			ChannelName: truncateRunes(logEntry.ChannelName, maxStatsChannelNameRunes),
			JoinedAt:    joinedAt,
			LeftAt:      leftAt,
			DurationMs:  leftAt - joinedAt,
			LeaveReason: reason,
		}); err != nil {
			return mapError(err)
		}
	}
	return nil
}

// ListUserOnlineDaily returns all persisted daily online presence rollups for
// userID ordered by UTC day ascending.
func (s *StatsStore) ListUserOnlineDaily(ctx context.Context, userID int64) ([]db.UserOnlineStatsDaily, error) {
	if s == nil || s.q == nil {
		return nil, ErrInvalidStore
	}
	rows, err := s.q.ListUserOnlineStatsDaily(ctx, userID)
	if err != nil {
		return nil, mapError(err)
	}
	return rows, nil
}

// ListUserChannelVoiceDaily returns all persisted daily per-channel voice
// rollups for userID ordered by UTC day and channel ID ascending.
func (s *StatsStore) ListUserChannelVoiceDaily(ctx context.Context, userID int64) ([]db.UserChannelVoiceStatsDaily, error) {
	if s == nil || s.q == nil {
		return nil, ErrInvalidStore
	}
	rows, err := s.q.ListUserChannelVoiceStatsDaily(ctx, userID)
	if err != nil {
		return nil, mapError(err)
	}
	return rows, nil
}

// ListVoiceSessionLogsByUser returns completed voice channel stay logs for
// userID ordered chronologically ascending.
func (s *StatsStore) ListVoiceSessionLogsByUser(ctx context.Context, userID int64) ([]db.VoiceSessionLog, error) {
	if s == nil || s.q == nil {
		return nil, ErrInvalidStore
	}
	rows, err := s.q.ListVoiceSessionLogsByUser(ctx, userID)
	if err != nil {
		return nil, mapError(err)
	}
	return rows, nil
}

// ListVoiceSessionLogsByChannel returns completed voice channel stay logs for
// channelID ordered chronologically ascending.
func (s *StatsStore) ListVoiceSessionLogsByChannel(ctx context.Context, channelID int64) ([]db.VoiceSessionLog, error) {
	if s == nil || s.q == nil {
		return nil, ErrInvalidStore
	}
	rows, err := s.q.ListVoiceSessionLogsByChannel(ctx, channelID)
	if err != nil {
		return nil, mapError(err)
	}
	return rows, nil
}

// currentTime returns the store clock value or zero when no clock is installed.
func (s *StatsStore) currentTime() int64 {
	if s == nil || s.now == nil {
		return 0
	}
	return max(s.now(), 0)
}

// truncateRunes bounds s to at most maxRunes Unicode code points so values
// always satisfy SQLite's character-length CHECK constraints.
func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	count := 0
	for i := range s {
		if count == maxRunes {
			return s[:i]
		}
		count++
	}
	return s
}
