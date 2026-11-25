package brute

import (
	"context"
	"time"
)

// defaultRatePerSecond is the safety rate applied when neither
// brute.rate_per_second nor brute.delay_ms is configured. Brute forcing must
// always be slow: account lockout and service degradation are out of scope.
const defaultRatePerSecond = 5.0

// bruteLimiter spaces credential probes by at least max(1/rate_per_second,
// delay_ms). It is intentionally not concurrency safe: a brute force run is
// sequential by design.
type bruteLimiter struct {
	interval time.Duration
	next     time.Time
}

// newBruteLimiter builds a limiter honouring both configured knobs. The
// stricter (larger) interval wins.
func newBruteLimiter(ratePerSecond float64, delayMS int) *bruteLimiter {
	interval := time.Duration(0)
	if ratePerSecond > 0 {
		interval = time.Duration(float64(time.Second) / ratePerSecond)
	}
	if delayMS > 0 {
		if d := time.Duration(delayMS) * time.Millisecond; d > interval {
			interval = d
		}
	}
	if interval <= 0 {
		interval = time.Duration(float64(time.Second) / defaultRatePerSecond)
	}
	if interval < time.Millisecond {
		interval = time.Millisecond
	}
	return &bruteLimiter{interval: interval}
}

// wait sleeps until the next allowed probe.
func (l *bruteLimiter) wait(ctx context.Context) error {
	if l == nil {
		return nil
	}
	now := time.Now()
	if l.next.Before(now) {
		l.next = now
	}
	delay := l.next.Sub(now)
	l.next = l.next.Add(l.interval)
	if delay <= 0 {
		return nil
	}
	return sleepCtx(ctx, delay)
}

// sleepCtx sleeps for d unless the context is cancelled first.
func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
