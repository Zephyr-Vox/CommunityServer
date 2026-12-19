// Package servercard generates ZephyrVox Protocol v2 join URLs.
//
// A join URL carries everything a client needs to bootstrap a server
// connection: the control-plane address, the transport scheme, the server's
// SPKI fingerprint (mandatory for CommunityServer TLS — CommunityServer does
// not support WebPKI), an optional server identifier, and an optional invite
// code. The fingerprint is the trust anchor: the URL is a machine-readable
// envelope that the client verifies byte-for-byte.
//
// Two schemes exist on purpose:
//
//	zephyrvox://  plaintext; must NOT carry fp
//	zephyrvoxs:// pinned self-signed TLS on CommunityServer; must carry fp
//
// The scheme is the client's transport decision. A TLS URL that fails to
// connect must never fall back to plaintext, and a plaintext URL for a server
// that requires TLS must be rejected by the client.
//
// This package is pure: no Echo, no config, no network I/O.
package servercard

import (
	"encoding/hex"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
)

const (
	// SchemePlain is the plaintext join URL scheme.
	SchemePlain = "zephyrvox"
	// SchemeTLS is the TLS join URL scheme. CommunityServer does not support
	// WebPKI, so TLS cards emitted by CommunityServer always require fp.
	SchemeTLS = "zephyrvoxs"
	// protocolVersion is the current Protocol v2 join URL layout version.
	protocolVersion = "2"
)

// Card is a constructed Protocol v2 join URL. Host is stored without IPv6
// brackets ("::1", not "[::1]"); String re-adds them when needed.
type Card struct {
	Scheme      string // SchemePlain or SchemeTLS
	Host        string // bare hostname or IP, no brackets
	Port        int    // control-plane HTTP port, 1-65535
	Fingerprint string // SPKI SHA-256 hex, 64 chars; required for CommunityServer TLS
	ServerID    string // optional lowercase server identifier ([a-z0-9_-]{1,64})
	Invite      string // optional invite code; empty means absent
}

// New validates join parameters and returns a canonical Protocol v2 Card.
// CommunityServer does not support WebPKI, so tls == true always requires a
// valid 64-hex SPKI fingerprint.
func New(host string, port int, fingerprint, serverID, invite string, tls bool) (Card, error) {
	host = strings.TrimSpace(host)
	// Accept "[::1]" as a convenience for users copying an address, but store
	// the bare form so net.JoinHostPort does not double-bracket it.
	if strings.HasPrefix(host, "[") {
		if !strings.HasSuffix(host, "]") || len(host) < 3 {
			return Card{}, errors.New("servercard: malformed IPv6 host")
		}
		host = host[1 : len(host)-1]
	}
	if host == "" {
		return Card{}, errors.New("servercard: host is required")
	}
	if strings.Contains(host, ":") && net.ParseIP(host) == nil {
		return Card{}, errors.New("servercard: host must not contain a port")
	}
	if port < 1 || port > 65535 {
		return Card{}, errors.New("servercard: port must be 1-65535")
	}
	fingerprint = strings.ToLower(strings.TrimSpace(fingerprint))
	if tls {
		if err := validateFingerprint(fingerprint); err != nil {
			return Card{}, err
		}
	} else if fingerprint != "" {
		return Card{}, errors.New("servercard: plaintext URLs must not carry a fingerprint")
	}
	serverID = strings.TrimSpace(serverID)
	if serverID != "" && !validServerID(serverID) {
		return Card{}, errors.New("servercard: server must be 1-64 chars of [a-z0-9_-]")
	}
	invite = strings.TrimSpace(invite)
	scheme := SchemePlain
	if tls {
		scheme = SchemeTLS
	}
	return Card{
		Scheme:      scheme,
		Host:        host,
		Port:        port,
		Fingerprint: fingerprint,
		ServerID:    serverID,
		Invite:      invite,
	}, nil
}

// String renders the canonical join URL with the fixed Protocol v2 query order:
// v -> fp -> server -> invite.
func (c Card) String() string {
	query := make([]string, 0, 4)
	query = append(query, "v="+protocolVersion)
	if c.Scheme == SchemeTLS {
		query = append(query, "fp="+url.QueryEscape(c.Fingerprint))
	}
	if c.ServerID != "" {
		query = append(query, "server="+url.QueryEscape(c.ServerID))
	}
	if c.Invite != "" {
		query = append(query, "invite="+url.QueryEscape(c.Invite))
	}
	return (&url.URL{
		Scheme:   c.Scheme,
		Host:     net.JoinHostPort(c.Host, strconv.Itoa(c.Port)),
		RawQuery: strings.Join(query, "&"),
	}).String()
}

// TLS reports whether this card pins a fingerprint and must use TLS.
func (c Card) TLS() bool {
	return c.Scheme == SchemeTLS
}

// validateFingerprint rejects non-canonical SPKI SHA-256 fingerprint strings.
func validateFingerprint(fp string) error {
	if len(fp) != 64 {
		return errors.New("servercard: fp must be 64 hex characters")
	}
	if _, err := hex.DecodeString(fp); err != nil {
		return errors.New("servercard: fp must be 64 hex characters")
	}
	return nil
}

// validServerID checks whether s matches ^[a-z0-9_-]{1,64}$.
func validServerID(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			continue
		}
		return false
	}
	return true
}
