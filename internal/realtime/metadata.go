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

// ErrInvalidMetadata reports invalid advertised endpoint, server ID, or
// capability input.
var ErrInvalidMetadata = errors.New("realtime: invalid metadata")

// Metadata is the public Protocol v2 gateway discovery document returned by
// GET /api/v2/metadata. Global metadata intentionally omits any static UDP
// voice endpoint; endpoints are negotiated per voice.join / voice.attach.
type Metadata struct {
	ProtocolVersion int              `json:"protocol_version"`
	Topology        string           `json:"topology"`
	Gateway         MetadataGateway  `json:"gateway"`
	DefaultServer   *MetadataServer  `json:"default_server,omitempty"`
	Auth            MetadataAuth     `json:"auth"`
	MediaBaseURL    string           `json:"media_base_url"`
	Realtime        MetadataRealtime `json:"realtime"`
	Voice           MetadataVoice    `json:"voice"`
	Features        []string         `json:"features"`
}

// MetadataGateway identifies the running gateway software brand and version.
type MetadataGateway struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// MetadataServer publishes public community server display metadata on
// GET /api/v2/metadata so clients can render the custom server name and icon
// before login or activation.
type MetadataServer struct {
	ID       string  `json:"id"`
	Name     string  `json:"name"`
	Icon     *string `json:"icon"`
	IconHash *string `json:"icon_hash"`
}

// MetadataAuth reports public bootstrap, auth policy, and registration settings
// so clients complete discovery and onboarding in one RTT.
type MetadataAuth struct {
	Mode               string                  `json:"mode"`
	RegistrationMode   string                  `json:"registration_mode"`
	ActivationRequired bool                    `json:"activation_required"`
	ZephyrPass         *MetadataAuthZephyrPass `json:"zephyrpass,omitempty"`
}

// MetadataAuthZephyrPass describes the ZephyrPass identity provider accepted by
// this server when auth.mode is hybrid or zephyrpass_only.
type MetadataAuthZephyrPass struct {
	Issuer          string `json:"issuer"`
	Audience        string `json:"audience"`
	VerifiedClient  bool   `json:"verified_client"`
	RequireServerFP bool   `json:"require_server_fp"`
}

// MetadataRealtime publishes authoritative WebSocket transport and sync
// timings enforced by this server instance.
type MetadataRealtime struct {
	WSURL                 string `json:"ws_url"`
	PingIntervalMS        int64  `json:"ping_interval_ms"`
	LivenessTimeoutMS     int64  `json:"liveness_timeout_ms"`
	HelloTimeoutMS        int64  `json:"hello_timeout_ms"`
	ResyncRoundTimeoutMS  int64  `json:"resync_round_timeout_ms"`
	MaxResyncRounds       int    `json:"max_resync_rounds"`
	MaxInflightCommands   int    `json:"max_inflight_commands"`
	MaxInboundFrameBytes  int    `json:"max_inbound_frame_bytes"`
	MaxOutboundFrameBytes int    `json:"max_outbound_frame_bytes"`
	PresenceGraceMS       int64  `json:"presence_grace_ms"`
}

// MetadataVoice publishes UDP voice timers, codecs, and stream types.
type MetadataVoice struct {
	SessionTTLMS      int64             `json:"session_ttl_ms"`
	PingIntervalMS    int64             `json:"ping_interval_ms"`
	LivenessTimeoutMS int64             `json:"liveness_timeout_ms"`
	DetachGraceMS     int64             `json:"detach_grace_ms"`
	ReplayWindow      int               `json:"replay_window"`
	MaxPacketSize     int               `json:"max_packet_size"`
	Codecs            []VoiceCodec      `json:"codecs"`
	StreamTypes       []VoiceStreamType `json:"stream_types"`
}

// VoiceEndpoint identifies the UDP endpoint returned per voice.join /
// voice.attach negotiation. Host is always a validated advertised address,
// never a wildcard listen value or an untrusted HTTP Host header.
type VoiceEndpoint struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

// ValidateVoiceEndpoint validates an advertised UDP host and port.
func ValidateVoiceEndpoint(host string, port int) (VoiceEndpoint, error) {
	host = strings.TrimSpace(host)
	if host == "" || host == "0.0.0.0" || host == "::" || host == "[::]" || port < 1 || port > 65535 {
		return VoiceEndpoint{}, ErrInvalidMetadata
	}
	if net.ParseIP(host) == nil && !validMetadataDNSName(host) {
		return VoiceEndpoint{}, ErrInvalidMetadata
	}
	return VoiceEndpoint{Host: host, Port: port}, nil
}

// VoiceCodec describes one numeric-ID media codec capability supported by ZVX2.
type VoiceCodec struct {
	ID        int    `json:"id"`
	Name      string `json:"name"`
	ClockRate int    `json:"clock_rate"`
	Channels  int    `json:"channels"`
	PTimeMS   []int  `json:"ptime_ms"`
}

// VoiceStreamType describes one registered non-control voice stream type.
type VoiceStreamType struct {
	ID       int    `json:"id"`
	Name     string `json:"name"`
	MuteKind string `json:"mute_kind"`
}

// NewMetadata creates the immutable Protocol v2 discovery document for
// defaultServerID using the standard mic and desktop_audio stream types.
func NewMetadata(defaultServerID string) (Metadata, error) {
	registry := protocol.NewChannelTypeRegistry()
	if err := registry.Register(1, protocol.Capabilities{Name: "mic", MuteKind: "voice"}); err != nil {
		return Metadata{}, err
	}
	if err := registry.Register(2, protocol.Capabilities{Name: "desktop_audio", MuteKind: "desktop_audio"}); err != nil {
		return Metadata{}, err
	}
	return NewMetadataFromRegistry(defaultServerID, registry)
}

// NewMetadataFromRegistry creates Protocol v2 discovery data from the exact
// immutable stream registry used by ZVX2 UDP packet validation and relay mute
// enforcement.
func NewMetadataFromRegistry(defaultServerID string, registry *protocol.ChannelTypeRegistry) (Metadata, error) {
	if !validServerID(defaultServerID) || registry == nil {
		return Metadata{}, ErrInvalidMetadata
	}
	streams := registry.Snapshot()
	streamTypes := make([]VoiceStreamType, 0, len(streams))
	for id, capabilities := range streams {
		if capabilities.Name == "" || capabilities.MuteKind == "" {
			return Metadata{}, ErrInvalidMetadata
		}
		streamTypes = append(streamTypes, VoiceStreamType{
			ID:       int(id),
			Name:     capabilities.Name,
			MuteKind: capabilities.MuteKind,
		})
	}
	sort.Slice(streamTypes, func(i, j int) bool { return streamTypes[i].ID < streamTypes[j].ID })
	return Metadata{
		ProtocolVersion: 2,
		Topology:        "community",
		Gateway: MetadataGateway{
			Name:    "ZephyrVox",
			Version: versioninfo.Version,
		},
		DefaultServer: &MetadataServer{
			ID:   defaultServerID,
			Name: "ZephyrVox",
		},
		Auth: MetadataAuth{
			Mode:               "hybrid",
			RegistrationMode:   "invite_only",
			ActivationRequired: false,
		},
		MediaBaseURL: "/api/v2/media",
		Realtime: MetadataRealtime{
			WSURL:                 "/api/v2/ws",
			PingIntervalMS:        websocketPingInterval.Milliseconds(),
			LivenessTimeoutMS:     websocketLivenessWindow.Milliseconds(),
			HelloTimeoutMS:        websocketHelloTimeout.Milliseconds(),
			ResyncRoundTimeoutMS:  websocketResyncTimeout.Milliseconds(),
			MaxResyncRounds:       websocketMaxResyncRounds,
			MaxInflightCommands:   MaxWebSocketResponseItems,
			MaxInboundFrameBytes:  MaxInboundWebSocketMessage,
			MaxOutboundFrameBytes: maxSyncReplayBytes,
			PresenceGraceMS:       DefaultPresenceGrace.Milliseconds(),
		},
		Voice: MetadataVoice{
			SessionTTLMS:      protocol.SessionTTL.Milliseconds(),
			PingIntervalMS:    5000,
			LivenessTimeoutMS: protocol.LivenessTimeout.Milliseconds(),
			DetachGraceMS:     DefaultVoiceDetachGrace.Milliseconds(),
			ReplayWindow:      128,
			MaxPacketSize:     protocol.MaxPacketSize,
			Codecs: []VoiceCodec{{
				ID:        int(protocol.CodecIDOpus),
				Name:      "opus",
				ClockRate: 48000,
				Channels:  2,
				PTimeMS:   []int{10, 20, 40, 60},
			}},
			StreamTypes: streamTypes,
		},
		Features: []string{"voice", "temporary_channels"},
	}, nil
}

// MetadataHandler handles public GET /api/v2/metadata using a static snapshot.
func MetadataHandler(metadata Metadata) echo.HandlerFunc {
	return MetadataHandlerWithProvider(func(context.Context) (Metadata, error) {
		return metadata, nil
	})
}

// MetadataHandlerWithProvider handles public GET /api/v2/metadata while letting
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
