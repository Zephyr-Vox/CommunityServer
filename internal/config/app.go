package config

import (
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/viper"
)

//go:embed default_app.toml
var defaultAppTOML []byte

// App is the validated server configuration loaded from zephyr.toml.
type App struct {
	JWTSecret        string
	AuthMode         string // "local_only", "hybrid", or "zephyrpass_only"
	AccessTokenTTL   time.Duration
	RefreshTokenTTL  time.Duration
	LoginRateLimit   float64 // requests per minute
	RegistrationMode string  // "open" or "invite_only"
	ZephyrPass       ZephyrPassConfig
	Server           ServerConfig
	Storage          StorageConfig
	Avatar           AvatarConfig
	Voice            VoiceConfig
	Log              LogConfig
}

const (
	// AuthModeLocalOnly accepts only local username/password authentication.
	AuthModeLocalOnly = "local_only"
	// AuthModeHybrid accepts both local credentials and ZephyrPass tickets.
	AuthModeHybrid = "hybrid"
	// AuthModeZephyrPassOnly accepts only ZephyrPass ticket authentication.
	AuthModeZephyrPassOnly = "zephyrpass_only"

	// RegistrationModeOpen allows registration without an invite code.
	RegistrationModeOpen = "open"
	// RegistrationModeInviteOnly requires a valid invite code for new members.
	RegistrationModeInviteOnly = "invite_only"

	// DefaultZephyrPassIssuer is the official ZephyrPass identity provider URL.
	DefaultZephyrPassIssuer = "https://pass.zephyrvox.top"

	// TLSModeOff disables TLS entirely: the control plane is plaintext and no
	// certificate is generated or loaded.
	TLSModeOff = "off"
	// TLSModeRequired serves TLS only; plaintext requests never connect.
	TLSModeRequired = "required"

	// defaultTLSCertValidYears is the auto-generated certificate lifetime.
	// It is an availability default, not a security claim: renewal reuses the
	// same private key, so key lifetime is controlled by rotation policy.
	defaultTLSCertValidYears = 10
)

// ZephyrPassConfig configures integration with a ZephyrPass identity provider.
// ClientID and ClientSecret are optional; when both are set, the server uses
// verified ticket redemption (/api/v1/tokens/verify) and periodic profile
// refresh (/api/v1/users/batch).
type ZephyrPassConfig struct {
	Issuer              string
	ClientID            string
	ClientSecret        string
	JWKSRefreshInterval time.Duration
	ProfileSyncInterval time.Duration
	RequestTimeout      time.Duration
}

// AuthAllowsLocal reports whether local username/password auth is permitted.
func (a *App) AuthAllowsLocal() bool {
	return a.AuthMode == AuthModeLocalOnly || a.AuthMode == AuthModeHybrid
}

// AuthAllowsZephyrPass reports whether ZephyrPass ticket auth is permitted.
func (a *App) AuthAllowsZephyrPass() bool {
	return a.AuthMode == AuthModeHybrid || a.AuthMode == AuthModeZephyrPassOnly
}

// ZephyrPassVerified reports whether confidential AppID/AppSecret credentials
// are configured for remote ticket verification and background user sync.
func (z ZephyrPassConfig) Verified() bool {
	return z.ClientID != "" && z.ClientSecret != ""
}

// ServerConfig configures the listeners. HTTP binds today; voice_port is
// reserved for the future voice channel and is not used by the server yet
// (the transport — KCP, WebRTC, ... — is an implementation detail).
type ServerConfig struct {
	Host              string   // listen host, e.g. "0.0.0.0"
	AdvertisedHost    string   // client-reachable voice endpoint host, never a wildcard listener
	HTTPPort          int      // HTTP/REST listener port
	VoicePort         int      // future voice channel listener port
	DBPath            string   // SQLite database file path
	TLSMode           string   // "off" or "required"
	TLSCert           string   // PEM certificate path; empty + empty key = auto mode
	TLSKey            string   // PEM private key path; empty + empty cert = auto mode
	TLSCertPath       string   // auto-mode certificate store path
	TLSCertValidYears int      // auto-mode certificate validity in years
	TLSCertExtraSANs  []string // additional DNS names / IPs appended to defaults
	WSAllowedOrigins  []string // optional allowed HTTP Origin values for WS upgrades
}

// StorageConfig configures the local object storage backend.
type StorageConfig struct {
	BaseDir string
}

// AvatarConfig configures avatar uploads and transcoding. All fields are
// operational parameters the administrator tunes per deployment; there are
// no hidden constants in the image package.
type AvatarConfig struct {
	MaxUploadSize           int64 // request body limit in bytes; default 10 MiB
	MaxDimension            int   // source image max side in pixels; rejects decompression bombs
	TargetSize              int   // output avatar side in pixels (square)
	Quality                 int   // JPEG quality, 0-100
	MaxConcurrentTranscodes int   // concurrent decode/encode pipelines; default 2
}

// VoiceConfig configures protocol transport limits without importing the
// transport package. Server assembly converts these values into protocol DTOs.
type VoiceConfig struct {
	Limits VoiceLimitsConfig
}

// VoiceLimitsConfig contains validated hard ingress and per-session budgets.
type VoiceLimitsConfig struct {
	GlobalIngressPacketsPerSec int
	GlobalIngressBurst         int
	SourcePacketsPerSec        int
	SourceBurst                int
	SourceEntryLimit           int
	SourceEntryTTL             time.Duration
	SessionPacketsPerSec       int
	SessionBurst               int
}

// LogConfig configures the human-readable log pipeline. Path empty means
// console-only output (no file persistence).
type LogConfig struct {
	Level       slog.Level // minimum level: Debug/Info/Warn/Error
	Path        string     // log directory; live file is zephyr.log
	ArchiveKeep int        // -1 keep all archives, 0 no archives, N keep newest N
}

type appConfig struct {
	JWTSecret string `mapstructure:"jwt_secret"`
	Server    struct {
		Host              string   `mapstructure:"host"`
		AdvertisedHost    string   `mapstructure:"advertised_host"`
		HTTPPort          int      `mapstructure:"http_port"`
		VoicePort         int      `mapstructure:"voice_port"`
		DBPath            string   `mapstructure:"db_path"`
		TLSMode           string   `mapstructure:"tls_mode"`
		TLSCert           string   `mapstructure:"tls_cert"`
		TLSKey            string   `mapstructure:"tls_key"`
		TLSCertPath       string   `mapstructure:"tls_cert_path"`
		TLSCertValidYears *int     `mapstructure:"tls_cert_valid_years"`
		TLSCertExtraSANs  []string `mapstructure:"tls_cert_extra_sans"`
		WSAllowedOrigins  []string `mapstructure:"ws_allowed_origins"`
	} `mapstructure:"server"`
	Storage struct {
		BaseDir string `mapstructure:"base_dir"`
	} `mapstructure:"storage"`
	Avatar struct {
		MaxUploadSize           *int64 `mapstructure:"max_upload_size"`
		MaxDimension            *int   `mapstructure:"max_dimension"`
		TargetSize              *int   `mapstructure:"target_size"`
		Quality                 *int   `mapstructure:"quality"`
		MaxConcurrentTranscodes *int   `mapstructure:"max_concurrent_transcodes"`
	} `mapstructure:"avatar"`
	Voice struct {
		Limits struct {
			GlobalIngressPacketsPerSec *int    `mapstructure:"global_ingress_packets_per_sec"`
			GlobalIngressBurst         *int    `mapstructure:"global_ingress_burst"`
			SourcePacketsPerSec        *int    `mapstructure:"source_packets_per_sec"`
			SourceBurst                *int    `mapstructure:"source_burst"`
			SourceEntryLimit           *int    `mapstructure:"source_entry_limit"`
			SourceEntryTTL             *string `mapstructure:"source_entry_ttl"`
			SessionPacketsPerSec       *int    `mapstructure:"session_packets_per_sec"`
			SessionBurst               *int    `mapstructure:"session_burst"`
		} `mapstructure:"limits"`
	} `mapstructure:"voice"`
	Auth struct {
		Mode             string  `mapstructure:"mode"`
		AccessTokenTTL   string  `mapstructure:"access_token_ttl"`
		RefreshTokenTTL  string  `mapstructure:"refresh_token_ttl"`
		LoginRateLimit   float64 `mapstructure:"login_rate_limit"`
		RegistrationMode string  `mapstructure:"registration_mode"`
	} `mapstructure:"auth"`
	ZephyrPass struct {
		Issuer              *string `mapstructure:"issuer"`
		ClientID            string  `mapstructure:"client_id"`
		ClientSecret        string  `mapstructure:"client_secret"`
		JWKSRefreshInterval *string `mapstructure:"jwks_refresh_interval"`
		ProfileSyncInterval *string `mapstructure:"profile_sync_interval"`
		RequestTimeout      *string `mapstructure:"request_timeout"`
	} `mapstructure:"zephyrpass"`
	Log struct {
		Level       string  `mapstructure:"level"`
		Path        *string `mapstructure:"path"`
		ArchiveKeep *int    `mapstructure:"archive_keep"`
	} `mapstructure:"log"`
}

// LoadApp reads the server configuration from path. If the file does not
// exist, a default is generated with a fresh random JWT secret; existing files
// are never overwritten.
func LoadApp(path string) (*App, error) {
	if err := ensureDefaultAppFile(path); err != nil {
		return nil, err
	}

	v := viper.New()
	v.SetConfigFile(path)
	if err := v.ReadInConfig(); err != nil {
		return nil, fmt.Errorf("config: read app %s: %w", path, err)
	}

	var cfg appConfig
	if err := v.Unmarshal(&cfg); err != nil {
		return nil, fmt.Errorf("config: parse app %s: %w", path, err)
	}
	return newApp(cfg)
}

// newApp validates parsed configuration and builds its runtime representation.
func newApp(cfg appConfig) (*App, error) {
	accessTTL, refreshTTL, err := validateApp(cfg)
	if err != nil {
		return nil, err
	}
	logLevel, logPath, logKeep, err := validateLog(cfg)
	if err != nil {
		return nil, err
	}
	avatar, err := validateAvatar(cfg)
	if err != nil {
		return nil, err
	}
	voice, err := validateVoice(cfg)
	if err != nil {
		return nil, err
	}
	serverCfg, err := validateServerTLS(cfg)
	if err != nil {
		return nil, err
	}
	authMode, zpCfg, err := validateZephyrPass(cfg)
	if err != nil {
		return nil, err
	}
	mode := cfg.Auth.RegistrationMode
	if mode == "" {
		mode = RegistrationModeInviteOnly
	}
	return &App{
		JWTSecret:        cfg.JWTSecret,
		AuthMode:         authMode,
		AccessTokenTTL:   accessTTL,
		RefreshTokenTTL:  refreshTTL,
		LoginRateLimit:   cfg.Auth.LoginRateLimit,
		RegistrationMode: mode,
		ZephyrPass:       zpCfg,
		Server:           serverCfg,
		Storage:          StorageConfig{BaseDir: cfg.Storage.BaseDir},
		Avatar:           avatar,
		Voice:            voice,
		Log: LogConfig{
			Level:       logLevel,
			Path:        logPath,
			ArchiveKeep: logKeep,
		},
	}, nil
}

const (
	maxVoicePacketsPerSec    = 1_000_000
	maxVoiceBurst            = 2_000_000
	maxVoiceSourceEntryLimit = 1_048_576
	maxVoiceSourceEntryTTL   = 24 * time.Hour
)

// validateVoice applies hard transport defaults and rejects any explicit
// non-positive or out-of-range limit so misconfiguration cannot overflow
// admission bursts or cause unbounded table memory. It remains
// transport-agnostic by using config DTOs.
func validateVoice(cfg appConfig) (VoiceConfig, error) {
	limits := VoiceLimitsConfig{
		GlobalIngressPacketsPerSec: 20_000,
		GlobalIngressBurst:         40_000,
		SourcePacketsPerSec:        1_200,
		SourceBurst:                2_400,
		SourceEntryLimit:           4_096,
		SourceEntryTTL:             2 * time.Minute,
		SessionPacketsPerSec:       300,
		SessionBurst:               600,
	}
	assign := func(name string, source *int, target *int, maxVal int) error {
		if source == nil {
			return nil
		}
		if *source <= 0 {
			return fmt.Errorf("config: voice.limits.%s must be positive", name)
		}
		if *source > maxVal {
			return fmt.Errorf("config: voice.limits.%s exceeds maximum %d", name, maxVal)
		}
		*target = *source
		return nil
	}
	raw := cfg.Voice.Limits
	for _, field := range []struct {
		name   string
		source *int
		target *int
		maxVal int
	}{
		{"global_ingress_packets_per_sec", raw.GlobalIngressPacketsPerSec, &limits.GlobalIngressPacketsPerSec, maxVoicePacketsPerSec},
		{"global_ingress_burst", raw.GlobalIngressBurst, &limits.GlobalIngressBurst, maxVoiceBurst},
		{"source_packets_per_sec", raw.SourcePacketsPerSec, &limits.SourcePacketsPerSec, maxVoicePacketsPerSec},
		{"source_burst", raw.SourceBurst, &limits.SourceBurst, maxVoiceBurst},
		{"source_entry_limit", raw.SourceEntryLimit, &limits.SourceEntryLimit, maxVoiceSourceEntryLimit},
		{"session_packets_per_sec", raw.SessionPacketsPerSec, &limits.SessionPacketsPerSec, maxVoicePacketsPerSec},
		{"session_burst", raw.SessionBurst, &limits.SessionBurst, maxVoiceBurst},
	} {
		if err := assign(field.name, field.source, field.target, field.maxVal); err != nil {
			return VoiceConfig{}, err
		}
	}
	if raw.SourceEntryTTL != nil {
		ttl, err := time.ParseDuration(*raw.SourceEntryTTL)
		if err != nil || ttl <= 0 {
			return VoiceConfig{}, fmt.Errorf("config: voice.limits.source_entry_ttl must be a positive duration")
		}
		if ttl > maxVoiceSourceEntryTTL {
			return VoiceConfig{}, fmt.Errorf("config: voice.limits.source_entry_ttl exceeds maximum %s", maxVoiceSourceEntryTTL)
		}
		limits.SourceEntryTTL = ttl
	}
	return VoiceConfig{Limits: limits}, nil
}

// validateServerTLS fills TLS defaults and validates the [server] TLS block.
// It is separate from validateApp so basic listener checks stay readable and
// the TLS defaults are applied in exactly one place.
func validateServerTLS(cfg appConfig) (ServerConfig, error) {
	s := ServerConfig{
		Host:           cfg.Server.Host,
		AdvertisedHost: strings.TrimSpace(cfg.Server.AdvertisedHost),
		HTTPPort:       cfg.Server.HTTPPort,
		VoicePort:      cfg.Server.VoicePort,
		DBPath:         cfg.Server.DBPath,
	}
	if s.AdvertisedHost == "" || s.AdvertisedHost == "0.0.0.0" || s.AdvertisedHost == "::" || s.AdvertisedHost == "[::]" || (net.ParseIP(s.AdvertisedHost) == nil && !validDNSName(s.AdvertisedHost)) {
		return ServerConfig{}, errors.New("config: server.advertised_host must be a client-reachable DNS name or IP address")
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.Server.TLSMode))
	if mode == "" {
		// Secure default: an existing hand-written config without tls_mode
		// must not silently downgrade to plaintext.
		mode = TLSModeRequired
	}
	if mode != TLSModeOff && mode != TLSModeRequired {
		return ServerConfig{}, errors.New(`config: server.tls_mode must be "off" or "required"`)
	}
	s.TLSMode = mode
	s.TLSCert = cfg.Server.TLSCert
	s.TLSKey = cfg.Server.TLSKey
	if mode == TLSModeOff {
		if s.TLSCert != "" || s.TLSKey != "" {
			return ServerConfig{}, errors.New("config: server.tls_cert and server.tls_key must be empty when tls_mode = off")
		}
	} else if (s.TLSCert == "") != (s.TLSKey == "") {
		return ServerConfig{}, errors.New("config: server.tls_cert and server.tls_key must both be set or both be empty")
	}

	path := strings.TrimSpace(cfg.Server.TLSCertPath)
	if path == "" {
		path = filepath.Join(filepath.Dir(s.DBPath), "tls")
	}
	s.TLSCertPath = path

	years := defaultTLSCertValidYears
	if cfg.Server.TLSCertValidYears != nil {
		years = *cfg.Server.TLSCertValidYears
	}
	if years < 1 || years > 100 {
		return ServerConfig{}, errors.New("config: server.tls_cert_valid_years must be 1-100")
	}
	s.TLSCertValidYears = years

	sans := make([]string, 0, len(cfg.Server.TLSCertExtraSANs))
	for _, san := range cfg.Server.TLSCertExtraSANs {
		san = strings.ToLower(strings.TrimSpace(san))
		if san == "" {
			continue
		}
		if net.ParseIP(san) != nil {
			sans = append(sans, san)
			continue
		}
		if !validDNSName(san) {
			return ServerConfig{}, errors.New("config: server.tls_cert_extra_sans contains an invalid DNS name")
		}
		sans = append(sans, san)
	}
	s.TLSCertExtraSANs = sans
	origins := make([]string, 0, len(cfg.Server.WSAllowedOrigins))
	for _, origin := range cfg.Server.WSAllowedOrigins {
		origin = strings.TrimSpace(origin)
		if origin == "" {
			continue
		}
		if origin != "*" {
			parsed, err := url.Parse(origin)
			if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
				return ServerConfig{}, errors.New("config: server.ws_allowed_origins entries must be '*' or valid http/https origins")
			}
			origin = parsed.Scheme + "://" + strings.ToLower(parsed.Host)
		}
		origins = append(origins, origin)
	}
	s.WSAllowedOrigins = origins
	return s, nil
}

// validDNSName reports whether name is a valid DNS name for a certificate
// SAN: ASCII letters/digits/hyphens per label, labels 1-63 chars, total at
// most 253 chars, and at most one leftmost "*." wildcard. IP literals are
// handled by net.ParseIP before this is called.
func validDNSName(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	if strings.HasPrefix(name, "*.") {
		name = name[2:]
		if name == "" {
			return false
		}
	} else if strings.Contains(name, "*") {
		return false
	}
	if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") || strings.Contains(name, "..") {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if !validDNSLabel(label) {
			return false
		}
	}
	return true
}

// validDNSLabel reports whether label is a valid ASCII DNS label.
func validDNSLabel(label string) bool {
	if len(label) < 1 || len(label) > 63 {
		return false
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for _, r := range label {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' {
			continue
		}
		return false
	}
	return true
}

// validateApp checks every config value and returns the parsed token TTLs.
// registration_mode is allowed to be empty here; newApp fills the default.
func validateApp(cfg appConfig) (accessTTL, refreshTTL time.Duration, err error) {
	if len(cfg.JWTSecret) < 32 {
		return 0, 0, errors.New("config: jwt_secret must be at least 32 characters")
	}
	accessTTL, err = time.ParseDuration(cfg.Auth.AccessTokenTTL)
	if err != nil || accessTTL <= 0 {
		return 0, 0, fmt.Errorf("config: invalid access_token_ttl %q", cfg.Auth.AccessTokenTTL)
	}
	refreshTTL, err = time.ParseDuration(cfg.Auth.RefreshTokenTTL)
	if err != nil || refreshTTL <= 0 {
		return 0, 0, fmt.Errorf("config: invalid refresh_token_ttl %q", cfg.Auth.RefreshTokenTTL)
	}
	if cfg.Auth.LoginRateLimit <= 0 {
		return 0, 0, errors.New("config: login_rate_limit must be positive")
	}
	mode := cfg.Auth.RegistrationMode
	if mode != "" && mode != RegistrationModeOpen && mode != RegistrationModeInviteOnly {
		return 0, 0, errors.New(`config: registration_mode must be "open" or "invite_only"`)
	}
	if cfg.Server.Host == "" {
		return 0, 0, errors.New("config: server.host must not be empty")
	}
	if cfg.Server.HTTPPort < 1 || cfg.Server.HTTPPort > 65535 {
		return 0, 0, errors.New("config: server.http_port must be 1-65535")
	}
	if cfg.Server.VoicePort < 1 || cfg.Server.VoicePort > 65535 {
		return 0, 0, errors.New("config: server.voice_port must be 1-65535")
	}
	if cfg.Server.DBPath == "" {
		return 0, 0, errors.New("config: server.db_path must not be empty")
	}
	if cfg.Storage.BaseDir == "" {
		return 0, 0, errors.New("config: storage.base_dir must not be empty")
	}
	return accessTTL, refreshTTL, nil
}

// validateZephyrPass normalizes auth.mode and validates the [zephyrpass] block.
// An unset auth.mode defaults to hybrid using DefaultZephyrPassIssuer so new
// servers integrate seamlessly with ZephyrPass unless configured otherwise.
func validateZephyrPass(cfg appConfig) (string, ZephyrPassConfig, error) {
	mode := strings.ToLower(strings.TrimSpace(cfg.Auth.Mode))
	if mode == "" {
		mode = AuthModeHybrid
	}
	switch mode {
	case AuthModeLocalOnly, AuthModeHybrid, AuthModeZephyrPassOnly:
	default:
		return "", ZephyrPassConfig{}, fmt.Errorf(`config: auth.mode must be %q, %q, or %q`, AuthModeLocalOnly, AuthModeHybrid, AuthModeZephyrPassOnly)
	}

	z := ZephyrPassConfig{
		Issuer:              DefaultZephyrPassIssuer,
		ClientID:            strings.TrimSpace(cfg.ZephyrPass.ClientID),
		ClientSecret:        strings.TrimSpace(cfg.ZephyrPass.ClientSecret),
		JWKSRefreshInterval: 5 * time.Minute,
		ProfileSyncInterval: 15 * time.Minute,
		RequestTimeout:      10 * time.Second,
	}
	if cfg.ZephyrPass.Issuer != nil {
		z.Issuer = strings.TrimRight(strings.TrimSpace(*cfg.ZephyrPass.Issuer), "/")
	}
	if (z.ClientID == "") != (z.ClientSecret == "") {
		return "", ZephyrPassConfig{}, errors.New("config: zephyrpass.client_id and zephyrpass.client_secret must both be set or both be empty")
	}
	if cfg.ZephyrPass.JWKSRefreshInterval != nil {
		d, err := time.ParseDuration(*cfg.ZephyrPass.JWKSRefreshInterval)
		if err != nil || d <= 0 {
			return "", ZephyrPassConfig{}, errors.New("config: zephyrpass.jwks_refresh_interval must be a positive duration")
		}
		z.JWKSRefreshInterval = d
	}
	if cfg.ZephyrPass.ProfileSyncInterval != nil {
		d, err := time.ParseDuration(*cfg.ZephyrPass.ProfileSyncInterval)
		if err != nil || d <= 0 {
			return "", ZephyrPassConfig{}, errors.New("config: zephyrpass.profile_sync_interval must be a positive duration")
		}
		z.ProfileSyncInterval = d
	}
	if cfg.ZephyrPass.RequestTimeout != nil {
		d, err := time.ParseDuration(*cfg.ZephyrPass.RequestTimeout)
		if err != nil || d <= 0 {
			return "", ZephyrPassConfig{}, errors.New("config: zephyrpass.request_timeout must be a positive duration")
		}
		z.RequestTimeout = d
	}
	if mode != AuthModeLocalOnly {
		parsed, err := url.Parse(z.Issuer)
		if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			return "", ZephyrPassConfig{}, errors.New("config: zephyrpass.issuer must be a valid http or https URL")
		}
	}
	return mode, z, nil
}

// validateAvatar parses the [avatar] section. Pointers distinguish "unset"
// (use the default) from an explicit invalid value: an explicit 0 or negative
// number is an error, an absent key keeps the default.
func validateAvatar(cfg appConfig) (AvatarConfig, error) {
	a := AvatarConfig{
		MaxUploadSize:           10 << 20, // 10 MiB
		MaxDimension:            2048,
		TargetSize:              256,
		Quality:                 85,
		MaxConcurrentTranscodes: 2,
	}
	if cfg.Avatar.MaxUploadSize != nil {
		if *cfg.Avatar.MaxUploadSize <= 0 {
			return AvatarConfig{}, errors.New("config: avatar.max_upload_size must be positive")
		}
		a.MaxUploadSize = *cfg.Avatar.MaxUploadSize
	}
	if cfg.Avatar.MaxDimension != nil {
		if *cfg.Avatar.MaxDimension <= 0 {
			return AvatarConfig{}, errors.New("config: avatar.max_dimension must be positive")
		}
		a.MaxDimension = *cfg.Avatar.MaxDimension
	}
	if cfg.Avatar.TargetSize != nil {
		if *cfg.Avatar.TargetSize <= 0 {
			return AvatarConfig{}, errors.New("config: avatar.target_size must be positive")
		}
		a.TargetSize = *cfg.Avatar.TargetSize
	}
	if cfg.Avatar.Quality != nil {
		if *cfg.Avatar.Quality < 0 || *cfg.Avatar.Quality > 100 {
			return AvatarConfig{}, errors.New("config: avatar.quality must be 0-100")
		}
		a.Quality = *cfg.Avatar.Quality
	}
	if cfg.Avatar.MaxConcurrentTranscodes != nil {
		if *cfg.Avatar.MaxConcurrentTranscodes < 1 || *cfg.Avatar.MaxConcurrentTranscodes > 32 {
			return AvatarConfig{}, errors.New("config: avatar.max_concurrent_transcodes must be 1-32")
		}
		a.MaxConcurrentTranscodes = *cfg.Avatar.MaxConcurrentTranscodes
	}
	return a, nil
}

// validateLog parses the [log] section, applying defaults when keys are
// absent. Pointers distinguish "unset" (default) from an explicit 0: an
// empty path means console-only and archive_keep = 0 means no archives.
func validateLog(cfg appConfig) (slog.Level, string, int, error) {
	levelName := cfg.Log.Level
	if levelName == "" {
		levelName = "info"
	}
	var level slog.Level
	switch levelName {
	case "debug":
		level = slog.LevelDebug
	case "info":
		level = slog.LevelInfo
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		return 0, "", 0, fmt.Errorf(`config: log.level must be "debug", "info", "warn" or "error"`)
	}

	path := "./data/logs"
	if cfg.Log.Path != nil {
		path = *cfg.Log.Path
	}
	keep := 7
	if cfg.Log.ArchiveKeep != nil {
		keep = *cfg.Log.ArchiveKeep
	}
	if keep < -1 {
		return 0, "", 0, errors.New("config: log.archive_keep must be -1, 0, or a positive integer")
	}
	return level, path, keep, nil
}

// ensureDefaultAppFile creates path with a fresh secret when it is absent.
func ensureDefaultAppFile(path string) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("config: stat app %s: %w", path, err)
	}

	secret, err := randomHex(32)
	if err != nil {
		return fmt.Errorf("config: generate jwt secret: %w", err)
	}
	content := strings.Replace(string(defaultAppTOML), `jwt_secret = ""`, fmt.Sprintf("jwt_secret = %q", secret), 1)

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("config: create config dir: %w", err)
	}
	// 0600 because the file contains a signing secret.
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		return fmt.Errorf("config: write default app %s: %w", path, err)
	}
	return nil
}

// randomHex returns n cryptographically random bytes encoded as hexadecimal.
func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
