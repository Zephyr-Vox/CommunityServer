package zephyrpass

import (
	"context"
	"crypto/subtle"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"zephyr.vox/server/ce/internal/store"
)

// ConsumeFunc marks a locally verified single-use ticket JTI as redeemed inside
// the caller's commit transaction. Remote verifiers return nil because
// ZephyrPass already consumed the JTI atomically.
type ConsumeFunc func(ctx context.Context, txStores *store.Stores) error

// TicketVerifier abstracts zero-config local JWKS verification and confidential
// remote verification (/api/v1/tokens/verify).
type TicketVerifier interface {
	Verify(ctx context.Context, rawToken, expectedAudience, expectedServerFP string) (VerifiedTicket, ConsumeFunc, error)
}

// LocalJWKSVerifier verifies zephyrpass-ticket+jwt offline using the cached
// JWKS and records redeemed JTIs in consumed_ticket_jtis inside the commit tx.
type LocalJWKSVerifier struct {
	client *Client
	store  *store.ZephyrPassStore
	now    func() time.Time
}

// NewLocalJWKSVerifier constructs a zero-config TicketVerifier.
func NewLocalJWKSVerifier(client *Client, zpStore *store.ZephyrPassStore, now func() time.Time) *LocalJWKSVerifier {
	if now == nil {
		now = time.Now
	}
	return &LocalJWKSVerifier{client: client, store: zpStore, now: now}
}

// Verify validates signature, issuer, typ, audience, expiry, optional TLS SPKI
// fingerprint binding, and prior JTI consumption, returning a transactional
// ConsumeFunc so missing-invite retries do not burn zero-config tickets.
func (v *LocalJWKSVerifier) Verify(ctx context.Context, rawToken, expectedAudience, expectedServerFP string) (VerifiedTicket, ConsumeFunc, error) {
	tokenStr := strings.TrimSpace(rawToken)
	if tokenStr == "" || expectedAudience == "" {
		return VerifiedTicket{}, nil, ErrTicketInvalid
	}
	claims, err := v.parseWithRefresh(ctx, tokenStr)
	if err != nil {
		return VerifiedTicket{}, nil, err
	}
	if len(claims.Audience) != 1 || claims.Audience[0] != expectedAudience {
		return VerifiedTicket{}, nil, ErrTicketInvalid
	}
	expectedFP := strings.ToLower(strings.TrimSpace(expectedServerFP))
	if expectedFP != "" {
		claimFP := strings.ToLower(strings.TrimSpace(claims.ServerFP))
		if len(claimFP) != 64 || subtle.ConstantTimeCompare([]byte(claimFP), []byte(expectedFP)) != 1 {
			return VerifiedTicket{}, nil, ErrTicketInvalid
		}
	}
	if claims.ID == "" || claims.Subject == "" || claims.ExpiresAt == nil {
		return VerifiedTicket{}, nil, ErrTicketInvalid
	}
	subID, err := strconv.ParseInt(claims.Subject, 10, 64)
	if err != nil || subID <= 0 {
		return VerifiedTicket{}, nil, ErrTicketInvalid
	}
	used, err := v.store.HasConsumedTicketJTI(ctx, claims.ID)
	if err != nil {
		return VerifiedTicket{}, nil, err
	}
	if used {
		return VerifiedTicket{}, nil, ErrTicketInvalid
	}
	// Retain the JTI slightly past exp to match the JWT parser's clock leeway.
	expiresAtMS := claims.ExpiresAt.Time.Add(10 * time.Second).UnixMilli()
	jti := claims.ID
	consume := func(txCtx context.Context, txStores *store.Stores) error {
		inserted, err := txStores.ZephyrPass.ConsumeTicketJTI(txCtx, jti, expiresAtMS)
		if err != nil {
			return err
		}
		if !inserted {
			return ErrTicketInvalid
		}
		return nil
	}
	return VerifiedTicket{
		Sub:            claims.Subject,
		Audience:       expectedAudience,
		JTI:            jti,
		AuthVersion:    claims.AuthVersion,
		ProfileVersion: claims.ProfileVersion,
		ServerFP:       strings.ToLower(strings.TrimSpace(claims.ServerFP)),
		ExpiresAtMS:    claims.ExpiresAt.Time.UnixMilli(),
		Profile:        claims.Profile,
	}, consume, nil
}

// parseWithRefresh parses a ticket and retries once after a cooldown-guarded
// JWKS reload if the signing kid is not yet cached.
func (v *LocalJWKSVerifier) parseWithRefresh(ctx context.Context, tokenStr string) (*TicketClaims, error) {
	var unknownKID bool
	parse := func() (*TicketClaims, error) {
		unknownKID = false
		tok, err := jwt.ParseWithClaims(
			tokenStr,
			&TicketClaims{},
			func(t *jwt.Token) (any, error) {
				if t.Method != jwt.SigningMethodEdDSA {
					return nil, ErrTicketInvalid
				}
				typ, _ := t.Header["typ"].(string)
				if typ != TokenTypeTicket {
					return nil, ErrTicketInvalid
				}
				kid, _ := t.Header["kid"].(string)
				pub, ok := v.client.publicKey(kid)
				if !ok {
					unknownKID = true
					return nil, ErrTicketInvalid
				}
				return pub, nil
			},
			jwt.WithIssuer(v.client.Issuer()),
			jwt.WithLeeway(5*time.Second),
			jwt.WithTimeFunc(v.now),
		)
		if err != nil {
			if errors.Is(err, jwt.ErrTokenExpired) {
				return nil, ErrTicketExpired
			}
			return nil, ErrTicketInvalid
		}
		claims, ok := tok.Claims.(*TicketClaims)
		if !ok || !tok.Valid {
			return nil, ErrTicketInvalid
		}
		return claims, nil
	}
	claims, err := parse()
	if err != nil && unknownKID {
		if refreshErr := v.client.RefreshJWKS(ctx, false); refreshErr == nil {
			return parse()
		}
	}
	return claims, err
}

// RemoteVerifier redeems tickets via ZephyrPass POST /api/v1/tokens/verify so
// verified CommunityServers get atomic server-side replay protection and live
// status/version checks.
type RemoteVerifier struct {
	client *Client
}

// NewRemoteVerifier constructs a confidential TicketVerifier.
func NewRemoteVerifier(client *Client) *RemoteVerifier {
	return &RemoteVerifier{client: client}
}

// Verify delegates validation and atomic JTI consumption to ZephyrPass.
func (v *RemoteVerifier) Verify(ctx context.Context, rawToken, expectedAudience, expectedServerFP string) (VerifiedTicket, ConsumeFunc, error) {
	ticket, err := v.client.VerifyRemoteTicket(ctx, rawToken, expectedAudience, expectedServerFP)
	if err != nil {
		return VerifiedTicket{}, nil, err
	}
	return ticket, nil, nil
}
