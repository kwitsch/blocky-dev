package resolver

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/0xERR0R/blocky/cache"
	"github.com/0xERR0R/blocky/config"
	"github.com/alicebob/miniredis/v2"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	goredis "github.com/redis/go-redis/v9"
)

var _ = Describe("Cache of the RecursiveResolver", func() {
	const zone = "example.com."

	var (
		ctx     context.Context
		cfg     config.RecursionCaching
		servers *simulatedServers
	)

	// newDelegationFor returns a delegation of zone that expires after ttl
	newDelegationFor := func(ttl time.Duration) *delegation {
		return &delegation{zone: zone, expires: time.Now().Add(ttl), servers: []nameServer{
			{name: "ns.example.com.", ips: []net.IP{net.ParseIP(simulatedExampleCom), net.ParseIP("2a00::1")}},
			{name: "ns.example.org.", pending: []dns.Type{dns.Type(dns.TypeAAAA)}},
		}}
	}

	newCache := func(decorator CacheDecorator) *delegationCache {
		GinkgoHelper()

		c, err := newDelegationCache(ctx, &cfg, func(context.Context, string) *delegation { return nil }, decorator)
		Expect(err).Should(Succeed())

		return c
	}

	newSUT := func(decorator CacheDecorator) *RecursiveResolver {
		GinkgoHelper()

		res, err := NewRecursiveResolver(ctx, config.Recursion{Enable: true, Caching: cfg},
			config.Duration(time.Second), config.IPVersionV4, decorator)
		Expect(err).Should(Succeed())

		sut := res.(*RecursiveResolver)
		sut.root = &delegation{zone: ".", servers: []nameServer{
			{name: "a.root-servers.net.", ips: []net.IP{net.ParseIP(simulatedRoot)}},
		}}
		sut.exchange = servers.exchange

		return sut
	}

	resolve := func(sut *RecursiveResolver, name string) {
		GinkgoHelper()

		_, err := sut.Resolve(ctx, newRequest(name, dns.Type(dns.TypeA)))
		Expect(err).Should(Succeed())
	}

	BeforeEach(func() {
		var cancel context.CancelFunc

		ctx, cancel = context.WithCancel(context.Background())
		DeferCleanup(cancel)

		var err error

		cfg, err = config.WithDefaults[config.RecursionCaching]()
		Expect(err).Should(Succeed())

		servers = &simulatedServers{handlers: map[string]func(*dns.Msg) *dns.Msg{
			simulatedRoot: serving(".", records("com. 172800 IN NS ns.com.", "ns.com. 172800 IN A "+simulatedCom)),
			simulatedCom: serving("com.", records(
				"example.com. 3600 IN NS ns.example.com.",
				"ns.example.com. 3600 IN A "+simulatedExampleCom,
				"glueless.com. 3600 IN NS ns.example.com.",
			)),
			simulatedExampleCom: serving(zone, records(
				"www.example.com. 300 IN A 9.0.113.1",
				"ns.example.com. 300 IN A "+simulatedExampleCom,
			)),
		}}
	})

	It("returns what was put, with the time that is left", func() {
		c := newCache(nil)
		c.put(newDelegationFor(time.Hour))

		known := c.get(zone)
		Expect(known).ShouldNot(BeNil())
		Expect(known.expires).Should(BeTemporally("~", time.Now().Add(time.Hour), 10*time.Second))

		expected := newDelegationFor(time.Hour)
		expected.expires = known.expires
		Expect(known).Should(Equal(expected))

		c.remove(zone)
		Expect(c.get(zone)).Should(BeNil())

		c.put(newDelegationFor(time.Hour))
		c.clear()
		Expect(c.get(zone)).Should(BeNil())
	})

	DescribeTable("limits the time",
		func(minTTL, maxTTL, ttl, expected time.Duration) {
			cfg.MinTTL, cfg.MaxTTL = config.Duration(minTTL), config.Duration(maxTTL)

			Expect(newCache(nil).lifetime(newDelegationFor(ttl))).Should(BeNumerically("~", expected, time.Second))
		},
		Entry("to minTTL", time.Hour, 24*time.Hour, time.Minute, time.Hour),
		Entry("to maxTTL", time.Duration(0), time.Hour, 48*time.Hour, time.Hour),
		Entry("not between them", time.Minute, 24*time.Hour, time.Hour, time.Hour),
		Entry("not without maxTTL", time.Duration(0), time.Duration(0), 480*time.Hour, 480*time.Hour),
	)

	It("keeps added addresses no longer than the delegation, and not in place of a newer one", func() {
		cfg.MinTTL = config.Duration(time.Hour)
		c := newCache(nil)
		added := newDelegationFor(time.Hour)
		added.servers[1].ips = []net.IP{net.ParseIP("9.0.0.9")}

		c.update(added)
		Expect(c.get(zone)).Should(BeNil())

		c.entries.Put(zone, encodeDelegation(newDelegationFor(0)), time.Minute)
		c.update(added)
		Expect(c.get(zone).servers[1].ips).Should(HaveLen(1))
		Expect(c.get(zone).expires).Should(BeTemporally("<=", time.Now().Add(time.Minute)))

		newer := newDelegationFor(time.Hour)
		newer.servers[0].name = "new.example.com."
		c.put(newer)
		c.update(added)
		Expect(c.get(zone).servers[0].name).Should(Equal("new.example.com."))
	})

	DescribeTable("ignores an entry that it cannot use",
		func(entry string) {
			c := newCache(nil)
			data := []byte(entry)
			c.entries.Put(zone, &data, time.Hour)

			Expect(c.get(zone)).Should(BeNil())
			Expect(c.entries.TotalCount()).Should(BeZero())
		},
		Entry("no JSON", "?"),
		Entry("no name servers", `{"z":"example.com."}`),
		Entry("invalid address", `{"z":"example.com.","s":[{"n":"ns.example.com.","i":["1.2.3"]}]}`),
		Entry("another zone", `{"z":"example.org.","s":[{"n":"ns.example.org."}]}`),
	)

	It("returns the error of the decorator", func() {
		_, err := NewRecursiveResolver(ctx, config.Recursion{Caching: cfg}, config.Duration(time.Second),
			config.IPVersionV4, func(cache.ExpiringCache[[]byte]) (cache.ExpiringCache[[]byte], error) {
				return nil, errors.New("simulated error")
			})
		Expect(err).Should(MatchError(ContainSubstring("simulated error")))
	})

	It("reloads no zone before the resolver is complete", func() {
		cfg.Prefetch = true
		cfg.PrefetchThreshold = 0

		// with this timeout, a reload fails before it asks a server, and the zone is removed
		_, err := NewRecursiveResolver(ctx, config.Recursion{Enable: true, Caching: cfg}, config.Duration(1),
			config.IPVersionV4, func(inner cache.ExpiringCache[[]byte]) (cache.ExpiringCache[[]byte], error) {
				inner.Put(zone, encodeDelegation(newDelegationFor(0)), time.Millisecond)

				// longer than the cleanup interval of the cache
				Consistently(inner.TotalCount, "11s", "100ms").Should(Equal(1))

				return inner, nil
			})
		Expect(err).Should(Succeed())
	})

	It("is not used if it is disabled", func() {
		cfg.MaxTTL = -1
		sut := newSUT(nil)

		resolve(sut, "www.example.com.")
		resolve(sut, "www.example.com.")
		sut.FlushCaches(ctx)

		Expect(servers.asked).Should(HaveLen(6))
	})

	It("starts at the root servers after a flush", func() {
		sut := newSUT(nil)

		resolve(sut, "www.example.com.")
		sut.FlushCaches(ctx)
		resolve(sut, "www.example.com.")

		Expect(servers.asked).Should(HaveLen(6))
	})

	Describe("reload of a zone", func() {
		It("asks the parent zone", func() {
			sut := newSUT(nil)
			resolve(sut, "www.example.com.")
			servers.forget()

			reloaded := sut.reloadDelegation(ctx, zone)
			Expect(reloaded).ShouldNot(BeNil())
			Expect(reloaded.zone).Should(Equal(zone))
			Expect(reloaded.servers[0].ips[0].String()).Should(Equal(simulatedExampleCom))
			Expect(servers.asked).Should(Equal([]string{simulatedCom + " example.com. NS"}))
		})

		It("looks up the address of a name server without one", func() {
			reloaded := newSUT(nil).reloadDelegation(ctx, "glueless.com.")
			Expect(reloaded).ShouldNot(BeNil())
			Expect(reloaded.servers[0].ips[0].String()).Should(Equal(simulatedExampleCom))
		})

		It("returns nothing if the zone does not exist any more", func() {
			Expect(newSUT(nil).reloadDelegation(ctx, "missing.com.")).Should(BeNil())
		})

		It("returns nothing if no server replies, or after a panic", func() {
			sut := newSUT(nil)

			servers.handlers = nil
			Expect(sut.reloadDelegation(ctx, zone)).Should(BeNil())

			sut.exchange = func(context.Context, *dns.Msg, net.IP) (*dns.Msg, error) { panic("simulated panic") }
			Expect(sut.reloadDelegation(ctx, zone)).Should(BeNil())
		})
	})

	Describe("shared through Redis", func() {
		const channel = "recursion_test"

		var (
			srv   *miniredis.Miniredis
			share CacheDecorator
		)

		BeforeEach(func() {
			var err error

			srv, err = miniredis.Run()
			Expect(err).Should(Succeed())
			DeferCleanup(srv.Close)

			client := goredis.NewClient(&goredis.Options{Addr: srv.Addr()})
			DeferCleanup(client.Close)

			share = func(inner cache.ExpiringCache[[]byte]) (cache.ExpiringCache[[]byte], error) {
				return cache.NewRedisExpiringByteCache(ctx, inner, client,
					cache.RedisOptions[[]byte]{Prefix: "test:", Channel: channel})
			}
		})

		It("brings the zones to running and to new instances", func() {
			first, second := newSUT(share), newSUT(share)

			Eventually(func() int { return srv.PubSubNumSub(channel)[channel] }, "3s").Should(Equal(2))

			resolve(first, "www.example.com.")
			Eventually(func() *delegation { return second.delegations.get(zone) }, "3s").ShouldNot(BeNil())
			servers.forget()

			resolve(second, "www.example.com.")
			resolve(newSUT(share), "www.example.com.")
			Expect(servers.asked).Should(Equal([]string{
				simulatedExampleCom + " www.example.com. A", simulatedExampleCom + " www.example.com. A",
			}))
		})

		It("brings no zone for longer than maxTTL", func() {
			newCache(share).put(newDelegationFor(time.Hour))
			Eventually(func() bool { return srv.Exists("test:" + zone) }, "3s").Should(BeTrue())

			cfg.MaxTTL = config.Duration(time.Minute)
			known := newCache(share).get(zone)
			Expect(known).ShouldNot(BeNil())
			Expect(known.expires).Should(BeTemporally("<=", time.Now().Add(time.Minute)))
		})

		It("gets the zones that are reloaded", func() {
			cfg.Prefetch = true
			cfg.PrefetchThreshold = 0
			sut := newSUT(share)

			// expires at once, so the next cleanup of the cache reloads it
			sut.delegations.put(newDelegationFor(50 * time.Millisecond))
			Eventually(func() time.Duration { return srv.TTL("test:" + zone) }, "15s").
				Should(BeNumerically(">", 50*time.Minute))
			Eventually(func() *delegation { return sut.delegations.get(zone) }, "3s").ShouldNot(BeNil())
		})
	})
})
