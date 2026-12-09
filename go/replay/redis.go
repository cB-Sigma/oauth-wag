package replay

import (
	"context"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
)

// Redis is a Cache shared by several gateway instances. It uses
// SET key 1 NX PX <ttl>, which is atomic on the server. The TTL is computed
// from the gateway's clock, so the Redis server's clock does not matter.
//
// Configure the client without automatic retries (MaxRetries: -1): a retried
// SET NX whose first attempt did apply would report a false replay. With
// asynchronous replication a failover can lose recent keys; use a primary
// with persistence or accept that window.
type Redis struct {
	client redis.UniversalClient
	prefix string
	now    func() time.Time
}

// NewRedis wraps a go-redis client. Keys from wag.ReplayKey already carry
// the shared "oauth-wag:jti:" prefix, so prefix is normally empty.
func NewRedis(client redis.UniversalClient, prefix string) *Redis {
	return &Redis{client: client, prefix: prefix, now: time.Now}
}

// Claim implements Cache.
func (r *Redis) Claim(ctx context.Context, key string, until time.Time) (bool, error) {
	ttl := until.Sub(r.now())
	if ttl <= 0 {
		// Already expired: nothing to record, and the validator rejects
		// expired assertions before this point anyway.
		return false, errors.New("replay: deadline is in the past")
	}
	// Round up to whole milliseconds so the key never expires early.
	ttl = (ttl + time.Millisecond - 1).Truncate(time.Millisecond)
	err := r.client.SetArgs(ctx, r.prefix+key, "1", redis.SetArgs{Mode: "NX", TTL: ttl}).Err()
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, redis.Nil):
		return false, nil
	default:
		return false, err
	}
}

// Ping checks connectivity (readiness probes).
func (r *Redis) Ping(ctx context.Context) error { return r.client.Ping(ctx).Err() }
