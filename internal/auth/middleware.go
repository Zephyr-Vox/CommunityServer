package auth

import (
	"math"

	"github.com/labstack/echo/v5"
	"github.com/labstack/echo/v5/middleware"
)

// IPRateLimit returns an independent per-IP rate limiter with the given
// requests per minute. Each call creates its own memory store, so separate
// public endpoints do not consume one another's budget, and burst is floored
// at 5 so low per-minute rates do not collapse to a burst of 1.
func IPRateLimit(perMinute float64) echo.MiddlewareFunc {
	perSecond := perMinute / 60.0
	burst := int(math.Ceil(perSecond))
	if burst < 5 {
		burst = 5
	}
	return middleware.RateLimiter(middleware.NewRateLimiterMemoryStoreWithConfig(middleware.RateLimiterMemoryStoreConfig{
		Rate:  perSecond,
		Burst: burst,
	}))
}
