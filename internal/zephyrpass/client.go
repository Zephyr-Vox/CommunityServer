package zephyrpass

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	maxDiscoveryBytes = 256 << 10
	maxJWKSBytes      = 256 << 10
	maxAPIBytes       = 1 << 20
	maxAvatarBytes    = 2 << 20
	maxBatchIDs       = 100
	jwksRetryCooldown = 10 * time.Second
)

// ClientConfig configures a Client targeting one ZephyrPass issuer.
type ClientConfig struct {
	Issuer              string
	ClientID            string
	ClientSecret        string
	JWKSRefreshInterval time.Duration
	RequestTimeout      time.Duration
}

// Client handles discovery, cached Ed25519 JWKS keys, confidential service
// calls, and SSRF-safe avatar downloads against one ZephyrPass issuer.
type Client struct {
	issuer              string
	clientID            string
	clientSecret        string
	jwksRefreshInterval time.Duration
	transport           *http.Transport
	httpClient          *http.Client
	avatarClient        *http.Client

	mu          sync.RWMutex
	discovery   DiscoveryDoc
	keys        map[string]ed25519.PublicKey
	lastRefresh time.Time
}

// NewClient constructs a Client from cfg without performing network I/O.
// Call Bootstrap before serving ZephyrPass requests.
func NewClient(cfg ClientConfig) (*Client, error) {
	issuer := strings.TrimRight(strings.TrimSpace(cfg.Issuer), "/")
	parsed, err := url.Parse(issuer)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil, fmt.Errorf("%w: invalid issuer %q", ErrInvalidConfig, cfg.Issuer)
	}
	if (cfg.ClientID == "") != (cfg.ClientSecret == "") {
		return nil, fmt.Errorf("%w: client_id and client_secret must both be set or both be empty", ErrInvalidConfig)
	}
	timeout := cfg.RequestTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	refresh := cfg.JWKSRefreshInterval
	if refresh <= 0 {
		refresh = 5 * time.Minute
	}
	transport := newPooledTransport()
	return &Client{
		issuer:              issuer,
		clientID:            strings.TrimSpace(cfg.ClientID),
		clientSecret:        strings.TrimSpace(cfg.ClientSecret),
		jwksRefreshInterval: refresh,
		transport:           transport,
		httpClient: &http.Client{
			Timeout:   timeout,
			Transport: transport,
		},
		avatarClient: &http.Client{
			Timeout:   timeout,
			Transport: transport,
			// Never follow redirects when fetching avatars so a remote 3xx cannot bypass prefix validation.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		keys: make(map[string]ed25519.PublicKey),
	}, nil
}

// newPooledTransport returns a cloned HTTP/2-capable transport with higher per-host
// connection reuse so ticket verification, batch directory sync, and concurrent
// avatar mirroring share warm keep-alive connections against the ZephyrPass origin.
func newPooledTransport() *http.Transport {
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		tr := base.Clone()
		tr.MaxIdleConns = 64
		tr.MaxIdleConnsPerHost = 16
		tr.MaxConnsPerHost = 32
		tr.IdleConnTimeout = 90 * time.Second
		tr.ForceAttemptHTTP2 = true
		return tr
	}
	return &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 16,
		MaxConnsPerHost:     32,
		IdleConnTimeout:     90 * time.Second,
		ForceAttemptHTTP2:   true,
	}
}

// CloseIdleConnections releases idle keep-alive connections held by the
// pooled HTTP transport during graceful server shutdown.
func (c *Client) CloseIdleConnections() {
	if c == nil || c.transport == nil {
		return
	}
	c.transport.CloseIdleConnections()
}

// Issuer returns the normalized ZephyrPass issuer URL.
func (c *Client) Issuer() string { return c.issuer }

// Verified reports whether confidential client credentials are configured.
func (c *Client) Verified() bool { return c.clientID != "" && c.clientSecret != "" }

// AvatarBaseURL returns the cached avatar origin prefix from discovery.
func (c *Client) AvatarBaseURL() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.discovery.AvatarBaseURL
}

// Bootstrap fetches and validates /.well-known/zephyrpass-configuration and the
// initial Ed25519 JWKS. Returning an error lets callers fail fast at startup.
func (c *Client) Bootstrap(ctx context.Context) error {
	doc, err := c.fetchDiscovery(ctx)
	if err != nil {
		return err
	}
	keys, err := c.fetchJWKS(ctx, doc.JWKSURI)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.discovery = doc
	c.keys = keys
	c.lastRefresh = time.Now()
	c.mu.Unlock()
	return nil
}

// RefreshJWKS reloads the published Ed25519 key set. When force is false,
// refreshes within jwksRetryCooldown are skipped to prevent unknown-kid storms.
func (c *Client) RefreshJWKS(ctx context.Context, force bool) error {
	c.mu.RLock()
	jwksURI := c.discovery.JWKSURI
	last := c.lastRefresh
	c.mu.RUnlock()
	if jwksURI == "" {
		return c.Bootstrap(ctx)
	}
	if !force && time.Since(last) < jwksRetryCooldown {
		return nil
	}
	keys, err := c.fetchJWKS(ctx, jwksURI)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.keys = keys
	c.lastRefresh = time.Now()
	c.mu.Unlock()
	return nil
}

// RunJWKSLoop refreshes JWKS periodically until ctx is cancelled.
func (c *Client) RunJWKSLoop(ctx context.Context, onError func(error)) {
	ticker := time.NewTicker(c.jwksRefreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := c.RefreshJWKS(ctx, true); err != nil && onError != nil && ctx.Err() == nil {
				onError(err)
			}
		}
	}
}

// publicKey returns the cached Ed25519 public key for kid.
func (c *Client) publicKey(kid string) (ed25519.PublicKey, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	k, ok := c.keys[kid]
	return k, ok
}

// fetchDiscovery downloads and validates the ZephyrPass discovery document.
func (c *Client) fetchDiscovery(ctx context.Context) (DiscoveryDoc, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.issuer+"/.well-known/zephyrpass-configuration", nil)
	if err != nil {
		return DiscoveryDoc{}, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return DiscoveryDoc{}, fmt.Errorf("%w: fetch discovery: %v", ErrRemoteUnavailable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return DiscoveryDoc{}, fmt.Errorf("%w: discovery returned HTTP %d", ErrRemoteUnavailable, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDiscoveryBytes+1))
	if err != nil || len(body) > maxDiscoveryBytes {
		return DiscoveryDoc{}, fmt.Errorf("%w: unreadable discovery body", ErrInvalidConfig)
	}
	var doc DiscoveryDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return DiscoveryDoc{}, fmt.Errorf("%w: decode discovery: %v", ErrInvalidConfig, err)
	}
	doc.Issuer = strings.TrimRight(strings.TrimSpace(doc.Issuer), "/")
	doc.JWKSURI = strings.TrimSpace(doc.JWKSURI)
	doc.AvatarBaseURL = strings.TrimRight(strings.TrimSpace(doc.AvatarBaseURL), "/")
	doc.TokenVerifyEndpoint = strings.TrimSpace(doc.TokenVerifyEndpoint)
	doc.UsersBatchEndpoint = strings.TrimSpace(doc.UsersBatchEndpoint)
	if doc.Issuer != c.issuer {
		return DiscoveryDoc{}, fmt.Errorf("%w: discovery issuer %q does not match configured %q", ErrInvalidConfig, doc.Issuer, c.issuer)
	}
	if !validHTTPURL(doc.JWKSURI) || !validHTTPURL(doc.AvatarBaseURL) {
		return DiscoveryDoc{}, fmt.Errorf("%w: invalid jwks_uri or avatar_base_url", ErrInvalidConfig)
	}
	if c.Verified() && (!validHTTPURL(doc.TokenVerifyEndpoint) || !validHTTPURL(doc.UsersBatchEndpoint)) {
		return DiscoveryDoc{}, fmt.Errorf("%w: discovery missing token_verify_endpoint or users_batch_endpoint", ErrInvalidConfig)
	}
	return doc, nil
}

// fetchJWKS downloads and parses Ed25519 OKP keys from jwksURI.
func (c *Client) fetchJWKS(ctx context.Context, jwksURI string) (map[string]ed25519.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: fetch jwks: %v", ErrRemoteUnavailable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: jwks returned HTTP %d", ErrRemoteUnavailable, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes+1))
	if err != nil || len(body) > maxJWKSBytes {
		return nil, fmt.Errorf("%w: unreadable jwks body", ErrInvalidConfig)
	}
	var set jwkSet
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, fmt.Errorf("%w: decode jwks: %v", ErrInvalidConfig, err)
	}
	keys := make(map[string]ed25519.PublicKey, len(set.Keys))
	for _, k := range set.Keys {
		if k.Kty != "OKP" || k.Crv != "Ed25519" || k.Kid == "" || k.X == "" {
			continue
		}
		if k.Alg != "" && k.Alg != "EdDSA" {
			continue
		}
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		raw, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			continue
		}
		keys[k.Kid] = ed25519.PublicKey(raw)
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: jwks contains no Ed25519 signing keys", ErrInvalidConfig)
	}
	return keys, nil
}

// VerifyRemoteTicket redeems a ticket against POST /api/v1/tokens/verify using
// HTTP Basic Auth. Only available when client_id and client_secret are set.
func (c *Client) VerifyRemoteTicket(ctx context.Context, rawToken, expectedAudience, expectedServerFP string) (VerifiedTicket, error) {
	c.mu.RLock()
	endpoint := c.discovery.TokenVerifyEndpoint
	c.mu.RUnlock()
	if !c.Verified() || endpoint == "" {
		return VerifiedTicket{}, ErrInvalidConfig
	}
	payload, err := json.Marshal(verifyRequest{
		Token:    strings.TrimSpace(rawToken),
		Audience: strings.TrimSpace(expectedAudience),
		ServerFP: strings.ToLower(strings.TrimSpace(expectedServerFP)),
	})
	if err != nil {
		return VerifiedTicket{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return VerifiedTicket{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth(c.clientID, c.clientSecret)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return VerifiedTicket{}, fmt.Errorf("%w: verify ticket: %v", ErrRemoteUnavailable, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIBytes+1))
	if err != nil || len(body) > maxAPIBytes {
		return VerifiedTicket{}, ErrRemoteUnavailable
	}
	var env envelope[verifyResponse]
	if err := json.Unmarshal(body, &env); err != nil {
		return VerifiedTicket{}, fmt.Errorf("%w: decode verify response: %v", ErrRemoteUnavailable, err)
	}
	if resp.StatusCode != http.StatusOK {
		switch env.Code {
		case "auth.token_expired":
			return VerifiedTicket{}, ErrTicketExpired
		case "auth.account_banned":
			return VerifiedTicket{}, ErrAccountUnavailable
		case "auth.unauthorized", "request.invalid_parameters", "auth.forbidden":
			return VerifiedTicket{}, ErrTicketInvalid
		case "oauth.invalid_client":
			return VerifiedTicket{}, fmt.Errorf("%w: invalid zephyrpass client credentials", ErrRemoteUnavailable)
		default:
			return VerifiedTicket{}, fmt.Errorf("%w: verify returned HTTP %d (%s)", ErrRemoteUnavailable, resp.StatusCode, env.Code)
		}
	}
	data := env.Data
	if data.Sub == "" || data.JTI == "" || data.Audience == "" {
		return VerifiedTicket{}, ErrTicketInvalid
	}
	if expectedAudience != "" && data.Audience != expectedAudience {
		return VerifiedTicket{}, ErrTicketInvalid
	}
	if expectedServerFP != "" && subtle.ConstantTimeCompare([]byte(strings.ToLower(data.ServerFP)), []byte(strings.ToLower(expectedServerFP))) != 1 {
		return VerifiedTicket{}, ErrTicketInvalid
	}
	return VerifiedTicket{
		Sub:            data.Sub,
		Audience:       data.Audience,
		JTI:            data.JTI,
		AuthVersion:    data.AuthVersion,
		ProfileVersion: data.ProfileVersion,
		ServerFP:       strings.ToLower(data.ServerFP),
		ExpiresAtMS:    data.ExpiresAt,
		Profile:        data.Profile,
	}, nil
}

// BatchPublicUsers fetches Tier-1 public profiles and statuses for ids in
// chunks of 100 using HTTP Basic Auth.
func (c *Client) BatchPublicUsers(ctx context.Context, ids []string) ([]PublicUser, error) {
	c.mu.RLock()
	endpoint := c.discovery.UsersBatchEndpoint
	c.mu.RUnlock()
	if !c.Verified() || endpoint == "" {
		return nil, ErrInvalidConfig
	}
	if len(ids) == 0 {
		return nil, nil
	}
	out := make([]PublicUser, 0, len(ids))
	for start := 0; start < len(ids); start += maxBatchIDs {
		end := min(start+maxBatchIDs, len(ids))
		payload, err := json.Marshal(batchUsersRequest{IDs: ids[start:end]})
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.SetBasicAuth(c.clientID, c.clientSecret)

		resp, err := c.httpClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("%w: batch users: %v", ErrRemoteUnavailable, err)
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxAPIBytes+1))
		resp.Body.Close()
		if readErr != nil || len(body) > maxAPIBytes {
			return nil, ErrRemoteUnavailable
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("%w: batch users returned HTTP %d", ErrRemoteUnavailable, resp.StatusCode)
		}
		var env envelope[batchUsersResponse]
		if err := json.Unmarshal(body, &env); err != nil {
			return nil, fmt.Errorf("%w: decode batch users: %v", ErrRemoteUnavailable, err)
		}
		out = append(out, env.Data.Users...)
	}
	return out, nil
}

// FetchAvatar downloads one JPEG avatar from the discovered avatar_base_url,
// refusing redirects, non-matching prefixes, oversized payloads, non-JPEG
// bytes, and SHA-256 digests that differ from expectedHash.
func (c *Client) FetchAvatar(ctx context.Context, avatarURL, expectedHash string) ([]byte, error) {
	base := c.AvatarBaseURL()
	expected := strings.ToLower(strings.TrimSpace(expectedHash))
	if base == "" || !strings.HasPrefix(avatarURL, base+"/") || len(expected) != 64 {
		return nil, ErrInvalidAvatar
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, avatarURL, nil)
	if err != nil {
		return nil, ErrInvalidAvatar
	}
	resp, err := c.avatarClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: fetch avatar: %v", ErrRemoteUnavailable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: avatar returned HTTP %d", ErrInvalidAvatar, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAvatarBytes+1))
	if err != nil || len(body) == 0 || len(body) > maxAvatarBytes {
		return nil, ErrInvalidAvatar
	}
	if http.DetectContentType(body) != "image/jpeg" {
		return nil, ErrInvalidAvatar
	}
	sum := sha256.Sum256(body)
	actual := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {
		return nil, ErrInvalidAvatar
	}
	return body, nil
}

// validHTTPURL reports whether raw is an absolute http or https URL with a host.
func validHTTPURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Host != "" && (u.Scheme == "http" || u.Scheme == "https")
}
