package relay

import (
	"sync"
	"time"

	"zephyr.vox/server/ce/internal/protocol"
)

const softAdmissionRetention = 2 * time.Minute

// softAdmission applies one global and bounded per-session token bucket before
// relay queue admission. Buckets are short-lived and capped so session churn
// cannot become a memory-growth vector.
type softAdmission struct {
	mu          sync.Mutex
	global      *protocol.TokenBucket
	sessions    map[[16]byte]*sessionBucket
	globalRate  int
	sessionRate int
	nextSweep   time.Time
	now         func() time.Time
}

type sessionBucket struct {
	bucket   *protocol.TokenBucket
	lastSeen time.Time
}

// newSoftAdmission creates a full global/session soft limiter.
func newSoftAdmission(globalRate, sessionRate int, now func() time.Time) *softAdmission {
	return &softAdmission{
		global:      protocol.NewTokenBucket(float64(globalRate), globalRate*2, now),
		sessions:    make(map[[16]byte]*sessionBucket, MaxTrackedSessions),
		globalRate:  globalRate,
		sessionRate: sessionRate,
		now:         now,
	}
}

// set changes both soft rates while retaining token state. When rates are
// unchanged it avoids a redundant full-table bucket update.
func (a *softAdmission) set(limits SoftLimits) {
	if a == nil {
		return
	}
	globalRate, sessionRate := limits.GlobalPacketsPerSec, limits.SessionPacketsPerSec
	if globalRate < 1 {
		globalRate = 1
	}
	if sessionRate < 1 {
		sessionRate = 1
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if globalRate == a.globalRate && sessionRate == a.sessionRate {
		return
	}
	a.globalRate = globalRate
	a.sessionRate = sessionRate
	a.global.SetRate(float64(globalRate), globalRate*2)
	now := a.now()
	var earliest time.Time
	for id, session := range a.sessions {
		if now.Sub(session.lastSeen) > softAdmissionRetention {
			delete(a.sessions, id)
			continue
		}
		if earliest.IsZero() || session.lastSeen.Before(earliest) {
			earliest = session.lastSeen
		}
		session.bucket.SetRate(float64(sessionRate), sessionRate*2)
	}
	if earliest.IsZero() {
		a.nextSweep = time.Time{}
	} else {
		a.nextSweep = earliest.Add(softAdmissionRetention)
	}
}

// allow checks per-session and table limits before consuming the shared global
// token bucket so a single overspeeding session cannot starve unrelated users
// under lowered soft limits.
func (a *softAdmission) allow(sessionID [16]byte, now time.Time) bool {
	if a == nil || sessionID == [16]byte{} {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	session := a.sessions[sessionID]
	if session != nil {
		session.lastSeen = now
		if !session.bucket.CanTakeAt(now) {
			return false
		}
		if !a.global.TakeAt(now) {
			return false
		}
		return session.bucket.TakeAt(now)
	}
	if len(a.sessions) >= MaxTrackedSessions {
		if a.nextSweep.IsZero() || !now.Before(a.nextSweep) {
			a.sweepLocked(now)
		}
		if len(a.sessions) >= MaxTrackedSessions {
			return false
		}
	}
	if !a.global.TakeAt(now) {
		return false
	}
	rate := a.sessionRate
	session = &sessionBucket{
		bucket:   protocol.NewTokenBucketAt(float64(rate), rate*2, a.now, now),
		lastSeen: now,
	}
	a.sessions[sessionID] = session
	expiry := now.Add(softAdmissionRetention)
	if a.nextSweep.IsZero() || expiry.Before(a.nextSweep) {
		a.nextSweep = expiry
	}
	return session.bucket.TakeAt(now)
}

// sweepLocked removes idle buckets after the fixed session retention window
// and records a cooldown so repeated full-table rejections remain O(1).
func (a *softAdmission) sweepLocked(now time.Time) {
	removed := 0
	var earliest time.Time
	for id, session := range a.sessions {
		if now.Sub(session.lastSeen) > softAdmissionRetention {
			delete(a.sessions, id)
			removed++
			continue
		}
		if earliest.IsZero() || session.lastSeen.Before(earliest) {
			earliest = session.lastSeen
		}
	}
	if earliest.IsZero() {
		a.nextSweep = time.Time{}
		return
	}
	a.nextSweep = earliest.Add(softAdmissionRetention)
	if removed == 0 {
		if minNext := now.Add(time.Second); a.nextSweep.Before(minNext) {
			a.nextSweep = minNext
		}
	}
}
