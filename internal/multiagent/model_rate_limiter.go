package multiagent

import (
	"context"
	"sync"
	"time"

	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/schema"
)

// rateLimitedAgenticModel wraps an AgenticModel with concurrency and rate limiting.
// It prevents overwhelming AI providers with too many simultaneous requests.
type rateLimitedAgenticModel struct {
	inner     model.AgenticModel
	semaphore chan struct{}
	limiter   *tokenBucketLimiter
}

type tokenBucketLimiter struct {
	mu       sync.Mutex
	tokens   float64
	maxBurst float64
	refillHz float64
	lastFill time.Time
}

func newTokenBucketLimiter(rpm int) *tokenBucketLimiter {
	rps := float64(rpm) / 60.0
	return &tokenBucketLimiter{
		tokens:   rps,
		maxBurst: rps,
		refillHz: rps,
		lastFill: time.Now(),
	}
}

func (l *tokenBucketLimiter) Wait(ctx context.Context) error {
	for {
		l.mu.Lock()
		now := time.Now()
		elapsed := now.Sub(l.lastFill).Seconds()
		l.tokens += elapsed * l.refillHz
		if l.tokens > l.maxBurst {
			l.tokens = l.maxBurst
		}
		l.lastFill = now
		if l.tokens >= 1.0 {
			l.tokens -= 1.0
			l.mu.Unlock()
			return nil
		}
		waitSec := (1.0 - l.tokens) / l.refillHz
		l.mu.Unlock()

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(waitSec * float64(time.Second))):
		}
	}
}

// newRateLimitedAgenticModel creates a concurrency + rate limited wrapper.
// maxConcurrent: max simultaneous model calls (0 = no limit).
// rpm: requests per minute (0 = no rate limit).
func newRateLimitedAgenticModel(inner model.AgenticModel, maxConcurrent, rpm int) model.AgenticModel {
	if maxConcurrent <= 0 && rpm <= 0 {
		return inner
	}
	m := &rateLimitedAgenticModel{inner: inner}
	if maxConcurrent > 0 {
		m.semaphore = make(chan struct{}, maxConcurrent)
	}
	if rpm > 0 {
		m.limiter = newTokenBucketLimiter(rpm)
	}
	return m
}

func (m *rateLimitedAgenticModel) acquire(ctx context.Context) error {
	if m.limiter != nil {
		if err := m.limiter.Wait(ctx); err != nil {
			return err
		}
	}
	if m.semaphore != nil {
		select {
		case m.semaphore <- struct{}{}:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (m *rateLimitedAgenticModel) release() {
	if m.semaphore != nil {
		<-m.semaphore
	}
}

func (m *rateLimitedAgenticModel) Generate(ctx context.Context, input []*schema.AgenticMessage, opts ...model.Option) (*schema.AgenticMessage, error) {
	if err := m.acquire(ctx); err != nil {
		return nil, err
	}
	defer m.release()
	return m.inner.Generate(ctx, input, opts...)
}

func (m *rateLimitedAgenticModel) Stream(ctx context.Context, input []*schema.AgenticMessage, opts ...model.Option) (*schema.StreamReader[*schema.AgenticMessage], error) {
	if err := m.acquire(ctx); err != nil {
		return nil, err
	}
	// Release after the stream is fully consumed, not after Stream() returns.
	sr, err := m.inner.Stream(ctx, input, opts...)
	if err != nil {
		m.release()
		return nil, err
	}
	return wrapStreamRelease(sr, m.release), nil
}

func wrapStreamRelease(sr *schema.StreamReader[*schema.AgenticMessage], release func()) *schema.StreamReader[*schema.AgenticMessage] {
	out, sw := schema.Pipe[*schema.AgenticMessage](1)
	go func() {
		defer sw.Close()
		defer release()
		for {
			chunk, err := sr.Recv()
			if err != nil {
				return
			}
			if sw.Send(chunk, nil) {
				return
			}
		}
	}()
	return out
}
