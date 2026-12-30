package resolver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/0xERR0R/blocky/cache"
	"github.com/0xERR0R/blocky/cache/prefetching"
	"github.com/0xERR0R/blocky/config"
	expirationcache "github.com/0xERR0R/expiration-cache"
	"github.com/miekg/dns"
)

// delegationCache keeps the delegations of zones, encoded, by the name of the zone. A nil
// delegationCache keeps nothing.
type delegationCache struct {
	cfg     *config.RecursionCaching
	entries cache.ExpiringCache[[]byte]
	// removeLocal removes an entry from this instance only: Redis and the other instances get the
	// delegation that replaces it
	removeLocal func(zone string)
}

// newDelegationCache returns a cache that calls reload for a frequently used zone that expires, if
// prefetching is enabled. reload returns nil if it fails.
func newDelegationCache(
	ctx context.Context, cfg *config.RecursionCaching,
	reload func(ctx context.Context, zone string) *delegation, decorator CacheDecorator,
) (*delegationCache, error) {
	c := &delegationCache{cfg: cfg}
	options := expirationcache.Options{
		MaxSize: uint(max(cfg.MaxItemsCount, 0)),
		Shards:  cache.ShardCount(),
	}

	if cfg.Prefetch {
		local := prefetching.NewPrefetchingCache(ctx, prefetching.PrefetchingOptions[[]byte]{
			Options:               options,
			PrefetchExpires:       cfg.PrefetchExpires.ToDuration(),
			PrefetchThreshold:     cfg.PrefetchThreshold,
			PrefetchMaxItemsCount: max(cfg.PrefetchMaxItemsCount, 0),
			// each query asks for its name and all names above it, and most of them are no zone
			CountHitsOnly: true,
			ReloadFn: func(ctx context.Context, zone string) (*[]byte, time.Duration) {
				d := reload(ctx, zone)
				if d == nil {
					return nil, 0
				}

				return encodeDelegation(d), c.lifetime(d)
			},
		})
		c.entries, c.removeLocal = local, local.Remove
	} else {
		local := expirationcache.NewCache[[]byte](ctx, options)
		c.entries, c.removeLocal = local, local.Remove
	}

	if decorator != nil {
		decorated, err := decorator(c.entries)
		if err != nil {
			return nil, fmt.Errorf("failed to apply decorator to the recursion cache: %w", err)
		}

		c.entries = decorated
	}

	return c, nil
}

// lifetime returns how long d is kept
func (c *delegationCache) lifetime(d *delegation) time.Duration {
	ttl := max(time.Until(d.expires), c.cfg.MinTTL.ToDuration())

	if c.cfg.MaxTTL.IsAboveZero() {
		ttl = min(ttl, c.cfg.MaxTTL.ToDuration())
	}

	return ttl
}

// get returns the delegation of zone, or nil if it is not known
func (c *delegationCache) get(zone string) *delegation {
	if c == nil {
		return nil
	}

	// the cache returns expired entries until its cleanup runs
	encoded, ttl := c.entries.Get(zone)
	if encoded == nil || ttl <= 0 {
		return nil
	}

	// an entry can come from Redis, so it may be none of this version
	d, err := decodeDelegation(*encoded)
	if err != nil || d.zone != zone {
		c.removeLocal(zone)

		return nil
	}

	d.expires = time.Now().Add(ttl)

	return d
}

// put keeps d. The cache takes nothing that has expired already.
func (c *delegationCache) put(d *delegation) {
	if c == nil {
		return
	}

	if ttl := c.lifetime(d); ttl > 0 {
		c.entries.Put(d.zone, encodeDelegation(d), ttl)
	}
}

func (c *delegationCache) remove(zone string) {
	if c != nil {
		c.removeLocal(zone)
	}
}

func (c *delegationCache) clear() {
	if c != nil {
		c.entries.Clear()
	}
}

// encodedDelegation is the cached form of a delegation. The cache itself keeps when it expires.
type encodedDelegation struct {
	Zone    string              `json:"z"`
	Servers []encodedNameServer `json:"s"`
}

type encodedNameServer struct {
	Name    string     `json:"n"`
	IPs     []net.IP   `json:"i,omitempty"`
	Pending []dns.Type `json:"p,omitempty"`
}

func encodeDelegation(d *delegation) *[]byte {
	encoded := encodedDelegation{Zone: d.zone, Servers: make([]encodedNameServer, len(d.servers))}
	for i, server := range d.servers {
		encoded.Servers[i] = encodedNameServer{Name: server.name, IPs: server.ips, Pending: server.pending}
	}

	// cannot fail: every address that a record or JSON brings is valid. An empty entry would be a miss.
	data, _ := json.Marshal(encoded) //nolint:errchkjson

	return &data
}

func decodeDelegation(data []byte) (*delegation, error) {
	var encoded encodedDelegation
	if err := json.Unmarshal(data, &encoded); err != nil {
		return nil, fmt.Errorf("can't decode delegation: %w", err)
	}

	if len(encoded.Servers) == 0 {
		return nil, errors.New("delegation without name servers")
	}

	d := &delegation{zone: encoded.Zone, servers: make([]nameServer, len(encoded.Servers))}
	for i, server := range encoded.Servers {
		d.servers[i] = nameServer{name: server.Name, ips: server.IPs, pending: server.Pending}
	}

	return d, nil
}
