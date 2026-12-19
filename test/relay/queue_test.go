package relay_test

import (
	"context"
	"testing"

	"zephyr.vox/server/ce/internal/protocol"
	"zephyr.vox/server/ce/internal/relay"
)

func TestQueueCopiesPayloadAndHonorsShardCapacity(t *testing.T) {
	queue := relay.NewQueue()
	source := relay.Source{UserID: 1}
	wantMedia := protocol.MediaHeader{
		StreamType:  1,
		CodecID:     protocol.CodecIDOpus,
		PtimeMS:     20,
		MediaFlags:  0,
		StreamEpoch: 4,
		ChannelSeq:  7,
	}
	payload := []byte{1, 2, 3}
	if !queue.Enqueue(0, relay.Frame{Source: source, Media: wantMedia, Payload: payload}) {
		t.Fatal("first frame was not admitted")
	}
	payload[0] = 9
	frame, ok := queue.Pop(context.Background(), 0)
	if !ok || frame.Media != wantMedia || frame.Payload[0] != 1 {
		t.Fatalf("popped frame = %+v, want copied payload and media header %+v", frame, wantMedia)
	}

	for index := 0; index < relay.MaxShardItems; index++ {
		if !queue.Enqueue(0, relay.Frame{Source: source, Media: testMediaHeader(1, uint16(index)), Payload: []byte{byte(index)}}) {
			t.Fatalf("frame %d was not admitted", index)
		}
	}
	if queue.Enqueue(0, relay.Frame{Source: source, Media: testMediaHeader(1, 0), Payload: []byte{1}}) {
		t.Fatal("queue admitted a frame beyond the shard item cap")
	}
	stats := queue.Stats()
	if stats.Items != relay.MaxShardItems || stats.ShardItems[0] != relay.MaxShardItems {
		t.Fatalf("queue stats = %+v", stats)
	}
}

func TestQueueCloseDiscardsPendingFrames(t *testing.T) {
	queue := relay.NewQueue()
	if !queue.Enqueue(3, relay.Frame{Source: relay.Source{UserID: 1}, Media: testMediaHeader(1, 1), Payload: []byte{1}}) {
		t.Fatal("frame was not admitted")
	}
	queue.Close()
	if queue.Enqueue(3, relay.Frame{Source: relay.Source{UserID: 1}, Media: testMediaHeader(1, 2), Payload: []byte{2}}) {
		t.Fatal("closed queue admitted a frame")
	}
	if _, ok := queue.Pop(context.Background(), 3); ok {
		t.Fatal("closed queue returned a discarded frame")
	}
	if stats := queue.Stats(); stats.Items != 0 || stats.Bytes != 0 {
		t.Fatalf("closed queue stats = %+v", stats)
	}
}
