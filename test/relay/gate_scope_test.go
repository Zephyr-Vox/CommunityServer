package relay_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"zephyr.vox/server/ce/internal/protocol"
	"zephyr.vox/server/ce/internal/relay"
)

// TestRelayReleasesGateBeforeUDPSend proves that Relay.process releases the
// speaker's voiceRelayGate once authority/mute/membership validation finishes
// and does NOT hold it across Sender.Send syscalls.
func TestRelayReleasesGateBeforeUDPSend(t *testing.T) {
	source := testSource()
	target := source
	target.UserID = 8
	target.SessionID[0] = 3

	var gateMu sync.Mutex
	blocking := &blockingSendSender{started: make(chan struct{}), release: make(chan struct{})}
	r, err := relay.New(relay.Config{
		Sender:         blocking,
		SourceResolver: func(int64) (relay.Source, bool) { return source, true },
		MembershipResolver: func(channelID int64) relay.MembershipSnapshot {
			return relay.MembershipSnapshot{ChannelID: channelID, Members: []relay.Recipient{
				{UserID: source.UserID, SessionID: source.SessionID},
				{UserID: target.UserID, SessionID: target.SessionID},
			}}
		},
		MuteResolver:         func(relay.Source, uint8) bool { return false },
		Gate:                 mutexGate{mu: &gateMu},
		Capabilities:         testRegistry(t),
		GlobalPacketsPerSec:  100,
		SessionPacketsPerSec: 100,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close(context.Background()) })

	r.Handle(protocol.InboundFrame{UserID: source.UserID, SessionID: source.SessionID, Media: testMediaHeader(1, 1), Payload: []byte{1, 2}})

	select {
	case <-blocking.started:
	case <-time.After(time.Second):
		t.Fatal("relay did not reach Sender.Send")
	}

	// While Sender.Send is blocked, acquiring the speaker's gate MUST succeed immediately.
	if !gateMu.TryLock() {
		close(blocking.release)
		t.Fatal("voiceRelayGate was still held during Sender.Send")
	}
	gateMu.Unlock()
	close(blocking.release)
}

type mutexGate struct{ mu *sync.Mutex }

func (g mutexGate) AcquireVoiceRelayGate(int64) func() {
	g.mu.Lock()
	return g.mu.Unlock
}

type blockingSendSender struct {
	started chan struct{}
	release chan struct{}
}

func (s *blockingSendSender) Send([16]byte, protocol.MediaHeader, int64, []byte) error {
	close(s.started)
	<-s.release
	return nil
}
