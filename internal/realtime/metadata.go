package realtime

import (
	"context"
	"errors"
	"net"
	"sort"
	"strings"

	"github.com/labstack/echo/v5"

	versioninfo "zephyr.vox/server/ce"
	"zephyr.vox/server/ce/internal/api"
	"zephyr.vox/server/ce/internal/protocol"
)

// ErrInvalidMetadata reports invalid advertised endpoint or capability input.
var ErrInvalidMetadata = errors.New("realtime: invalid metadata")

// Metadata is the public process-level protocol discovery document returned by
// GET /api/v1/metadata. The single protocol_version covers HTTP, WebSocket and
// UDP, while realtime and voice timing fields eliminate hardcoded timeouts.
type Metadata struct {
	ProtocolVersion int              `json:"protocol_version"`
	Server          MetadataServer   `json:"server"`
	Auth            MetadataAuth     `json:"auth"`
	AvatarBasePath  string           `json:"avatar_base_path"`
	Realtime        MetadataRealtime `json:"realtime"`
	Voice           MetadataVoice    `json:"voice"`
	Features        []string         `json:"features"`
}

// MetadataServer identifies the running server brand and software version.
type MetadataServer struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// MetadataAuth reports public bootstrap, auth policy, and registration settings
// so clients complete discovery and onboarding in a single RTT.
type MetadataAuth struct {
	Mode               string                  `json:"mode"`
	RegistrationMode   string                  `json:"registration_mode"`
	ActivationRequired bool                    `json:"activation_required"`
	ZephyrPass         *MetadataAuthZephyrPass `json:"zephyrpass,omitempty"`
}

// MetadataAuthZephyrPass describes the ZephyrPass identity provider accepted by
// this server when auth.mode is hybrid or zephyrpass_only.
type MetadataAuthZephyrPass struct {
	Issuer         string `json:"issuer"`
	InstallationID string `json:"installation_id"`
	VerifiedClient bool   `json:"verified_client"`
}

// MetadataRealtime publishes authoritative WebSocket transport and sync
// timings enforced by this server instance.
type MetadataRealtime struct {
	WSPath               string `json:"ws_path"`
	PingIntervalMS       int64  `json:"ping_interval_ms"`
	LivenessTimeoutMS    int64  `json:"liveness_timeout_ms"`
	HelloTimeoutMS       int64  `json:"hello_timeout_ms"`
	ResyncRoundTimeoutMS int64  `json:"resync_round_timeout_ms"`
	MaxResyncRounds      int    `json:"max_resync_rounds"`
	MaxPendingCommands   int    `json:"max_pending_commands"`
	MaxFrameBytes        int    `json:"max_frame_bytes"`
	PresenceGraceMS      int64  `json:"presence_grace_ms"`
}

// MetadataVoice publishes UDP voice endpoint, timers, codecs, and stream types.
type MetadataVoice struct {
	Endpoint          VoiceEndpoint     `json:"endpoint"`
	SessionTTLMS      int64             `json:"session_ttl_ms"`
	PingIntervalMS    int64             `json:"ping_interval_ms"`
	LivenessTimeoutMS int64             `json:"liveness_timeout_ms"`
	DetachGraceMS     int64             `json:"detach_grace_ms"`
	ReplayWindow      int               `json:"replay_window"`
	MaxPacketSize     int               `json:"max_packet_size"`
	Codecs            []VoiceCodec      `json:"codecs"`
	StreamTypes       []VoiceStreamType `json:"stream_types"`
}

// VoiceEndpoint identifies the public UDP endpoint clients use after a WS
// voice.join. Host is always a validated advertised address, never a wildcard
// listen value or an HTTP Host header.
type VoiceEndpoint struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

// VoiceCodec describes one media codec capability supported by the current
// protocol implementation.
type VoiceCodec struct {
	Name      string `json:"name"`
	ClockRate int    `json:"clock_rate"`
	Channels  int    `json:"channels"`
	PTime     []int  `json:"ptime"`
}

// VoiceStreamType describes one registered non-control voice stream type.
type VoiceStreamType struct {
	ID       int    `json:"id"`
	Name     string `json:"name"`
	MuteKind string `json:"mute_kind"`
}

// NewMetadata creates the immutable v1 discovery response. advertisedHost is
// validated here as a final boundary because callers must not derive it from an
// untrusted request header.
func NewMetadata(advertisedHost string, voicePort int) (Metadata, error) {
	registry := protocol.NewChannelTypeRegistry()
	if err := registry.Register(1, protocol.Capabilities{Name: "mic", MuteKind: "voice"}); err != nil {
		return Metadata{}, err
	}
	if err := registry.Register(2, protocol.Capabilities{Name: "desktop_audio", MuteKind: "desktop_audio"}); err != nil {
		return Metadata{}, err
	}
	return NewMetadataFromRegistry(advertisedHost, voicePort, registry)
}

// NewMetadataFromRegistry creates discovery data from the exact immutable
// stream registry used by UDP packet validation and relay mute enforcement.
func NewMetadataFromRegistry(advertisedHost string, voicePort int, registry *protocol.ChannelTypeRegistry) (Metadata, error) {
	host := strings.TrimSpace(advertisedHost)
	if host == "" || host == "0.0.0.0" || host == "::" || host == "[::]" || voicePort < 1 || voicePort > 65535 || registry == nil {
		return Metadata{}, ErrInvalidMetadata
	}
	if net.ParseIP(host) == nil && !validMetadataDNSName(host) {
		return Metadata{}, ErrInvalidMetadata
	}
	streams := registry.Snapshot()
	streamTypes := make([]VoiceStreamType, 0, len(streams))
	for id, capabilities := range streams {
		if capabilities.Name == "" || capabilities.MuteKind == "" {
			return Metadata{}, ErrInvalidMetadata
		}
		streamTypes = append(streamTypes, VoiceStreamType{ID: int(id), Name: capabilities.Name, MuteKind: capabilities.MuteKind})
	}
	sort.Slice(streamTypes, func(i, j int) bool { return streamTypes[i].ID < streamTypes[j].ID })
	return Metadata{
		ProtocolVersion: 1,
		Server: MetadataServer{
			Name:    "ZephyrVox",
			Version: versioninfo.Version,
		},
		Auth: MetadataAuth{
			Mode:               "hybrid",
			RegistrationMode:   "invite_only",
			ActivationRequired: false,
		},
		AvatarBasePath: "/api/v1/avatars",
		Realtime: MetadataRealtime{
			WSPath:               "/api/v1/ws",
			PingIntervalMS:       websocketPingInterval.Milliseconds(),
			LivenessTimeoutMS:    websocketLivenessWindow.Milliseconds(),
			HelloTimeoutMS:       websocketHelloTimeout.Milliseconds(),
			ResyncRoundTimeoutMS: websocketResyncTimeout.Milliseconds(),
			MaxResyncRounds:      websocketMaxResyncRounds,
			MaxPendingCommands:   MaxWebSocketResponseItems,
			MaxFrameBytes:        maxSyncReplayBytes,
			PresenceGraceMS:      DefaultPresenceGrace.Milliseconds(),
		},
		Voice: MetadataVoice{
			Endpoint:          VoiceEndpoint{Host: host, Port: voicePort},
			SessionTTLMS:      protocol.SessionTTL.Milliseconds(),
			PingIntervalMS:    5000,
			LivenessTimeoutMS: 20000,
			DetachGraceMS:     DefaultVoiceDetachGrace.Milliseconds(),
			ReplayWindow:      128,
			MaxPacketSize:     protocol.MaxPacketSize,
			Codecs: []VoiceCodec{{
				Name:      "opus",
				ClockRate: 48000,
				Channels:  2,
				PTime:     []int{10, 20, 40, 60},
			}},
			StreamTypes: streamTypes,
		},
		Features: []string{},
	}, nil
}

// MetadataHandler handles public GET /api/v1/metadata using a static snapshot.
func MetadataHandler(metadata Metadata) echo.HandlerFunc {
	return MetadataHandlerWithProvider(func(context.Context) (Metadata, error) {
		return metadata, nil
	})
}

// MetadataHandlerWithProvider handles public GET /api/v1/metadata while letting
// the application supply dynamic fields such as auth.activation_required.
func MetadataHandlerWithProvider(provider func(context.Context) (Metadata, error)) echo.HandlerFunc {
	return func(c *echo.Context) error {
		if provider == nil {
			return api.NewError(api.CodeInternal, 500, "metadata unavailable")
		}
		metadata, err := provider(c.Request().Context())
		if err != nil {
			return err
		}
		return api.OK(c, 200, metadata)
	}
}

// validMetadataDNSName accepts the ASCII DNS form used by the configuration
// layer without importing config into realtime.
func validMetadataDNSName(name string) bool {
	if len(name) == 0 || len(name) > 253 || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") || strings.Contains(name, "..") {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') || (character >= '0' && character <= '9') || character == '-' {
				continue
			}
			return false
		}
	}
	return true
}
