// Package stats aggregates per-user online duration and per-channel voice
// participation into daily UTC rollups and completed voice stay logs. It has
// no HTTP, Echo, config, or realtime dependency; application wiring feeds it
// state transitions asynchronously through a non-blocking queue.
package stats

import "time"

const millisPerDay = 24 * 60 * 60 * 1000

// daySlice is one UTC-day portion of a [startMS, endMS) duration interval.
type daySlice struct {
	dayUTC     string
	durationMS int64
}

// utcDayString formats a Unix-millisecond timestamp as a UTC YYYY-MM-DD key.
func utcDayString(tsMS int64) string {
	return time.UnixMilli(max(tsMS, 0)).UTC().Format(time.DateOnly)
}

// splitDurationByUTCDay splits [startMS, endMS) at UTC midnight boundaries so
// durations crossing midnight are attributed accurately to each UTC day.
// Non-positive intervals (including backward clock jumps) return nil.
func splitDurationByUTCDay(startMS, endMS int64) []daySlice {
	if startMS < 0 || endMS <= startMS {
		return nil
	}
	var slices []daySlice
	cursor := startMS
	for cursor < endMS {
		dayStart := (cursor / millisPerDay) * millisPerDay
		nextMidnight := dayStart + millisPerDay
		segmentEnd := min(endMS, nextMidnight)
		slices = append(slices, daySlice{
			dayUTC:     utcDayString(dayStart),
			durationMS: segmentEnd - cursor,
		})
		cursor = segmentEnd
	}
	return slices
}
