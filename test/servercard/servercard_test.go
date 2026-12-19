package servercard_test

import (
	"strings"
	"testing"

	"zephyr.vox/server/ce/internal/servercard"
)

const testFP = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestNewPlainFormatsCanonicalURL(t *testing.T) {
	c, err := servercard.New("vox.example.com", 8745, "", "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.String(); got != "zephyrvox://vox.example.com:8745?v=2" {
		t.Fatalf("String = %q", got)
	}
	if c.TLS() {
		t.Fatal("plain card must not report TLS")
	}
}

func TestNewPlainWithServerAndInvite(t *testing.T) {
	c, err := servercard.New("vox.example.com", 8745, "", "srv-01", "abc123", false)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.String(); got != "zephyrvox://vox.example.com:8745?v=2&server=srv-01&invite=abc123" {
		t.Fatalf("String = %q", got)
	}
}

func TestNewTLSFormatsCanonicalURL(t *testing.T) {
	c, err := servercard.New("vox.example.com", 8745, testFP, "", "", true)
	if err != nil {
		t.Fatal(err)
	}
	want := "zephyrvoxs://vox.example.com:8745?v=2&fp=" + testFP
	if got := c.String(); got != want {
		t.Fatalf("String = %q, want %q", got, want)
	}
	if !c.TLS() {
		t.Fatal("TLS card must report TLS")
	}
}

func TestNewTLSWithServerAndInviteOrder(t *testing.T) {
	c, err := servercard.New("vox.example.com", 8745, testFP, "community_main", "abc123", true)
	if err != nil {
		t.Fatal(err)
	}
	want := "zephyrvoxs://vox.example.com:8745?v=2&fp=" + testFP + "&server=community_main&invite=abc123"
	if got := c.String(); got != want {
		t.Fatalf("String = %q, want %q", got, want)
	}
}

func TestNewNormalizesBracketedIPv6AndFingerprint(t *testing.T) {
	c, err := servercard.New("[::1]", 8745, strings.ToUpper(testFP), "", "", true)
	if err != nil {
		t.Fatal(err)
	}
	if c.Host != "::1" {
		t.Fatalf("host = %q, want bare ::1", c.Host)
	}
	if c.Fingerprint != testFP {
		t.Fatalf("fingerprint = %q, want lowercase", c.Fingerprint)
	}
	want := "zephyrvoxs://[::1]:8745?v=2&fp=" + testFP
	if got := c.String(); got != want {
		t.Fatalf("String = %q, want %q", got, want)
	}
}

func TestNewEscapesInvite(t *testing.T) {
	c, err := servercard.New("vox.example.com", 8745, "", "", "a/b c", false)
	if err != nil {
		t.Fatal(err)
	}
	want := "zephyrvox://vox.example.com:8745?v=2&invite=a%2Fb+c"
	if got := c.String(); got != want {
		t.Fatalf("String = %q, want %q", got, want)
	}
}

func TestNewOmitsEmptyInvite(t *testing.T) {
	c, err := servercard.New("vox.example.com", 8745, testFP, "   ", "   ", true)
	if err != nil {
		t.Fatal(err)
	}
	if c.Invite != "" || c.ServerID != "" {
		t.Fatalf("serverID=%q invite=%q, want both empty after trim", c.ServerID, c.Invite)
	}
	want := "zephyrvoxs://vox.example.com:8745?v=2&fp=" + testFP
	if got := c.String(); got != want {
		t.Fatalf("String = %q, want %q", got, want)
	}
}

func TestNewRejectsInvalidCombinations(t *testing.T) {
	tests := []struct {
		name     string
		host     string
		port     int
		fp       string
		serverID string
		invite   string
		tls      bool
	}{
		{"empty host", "", 8745, "", "", "", false},
		{"port zero", "vox.example.com", 0, "", "", "", false},
		{"port too large", "vox.example.com", 70000, "", "", "", false},
		{"tls without fp (CE no WebPKI)", "vox.example.com", 8745, "", "", "", true},
		{"plain with fp", "vox.example.com", 8745, testFP, "", "", false},
		{"host contains port", "vox.example.com:8745", 8745, "", "", "", false},
		{"malformed ipv6", "[::1", 8745, "", "", "", false},
		{"bad fp length", "vox.example.com", 8745, strings.Repeat("0", 63), "", "", true},
		{"bad fp chars", "vox.example.com", 8745, strings.Repeat("g", 64), "", "", true},
		{"bad server id uppercase", "vox.example.com", 8745, "", "Srv-1", "", false},
		{"bad server id chars", "vox.example.com", 8745, "", "srv/1", "", false},
		{"server id too long", "vox.example.com", 8745, "", strings.Repeat("a", 65), "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := servercard.New(tt.host, tt.port, tt.fp, tt.serverID, tt.invite, tt.tls); err == nil {
				t.Fatal("New must reject this input")
			}
		})
	}
}
