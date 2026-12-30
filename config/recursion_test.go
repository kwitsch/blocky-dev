package config

import (
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("Recursion", func() {
	var cfg Upstreams

	suiteBeforeEach()

	BeforeEach(func() {
		cfg = mustDefault[Upstreams]()
		cfg.Recursion.Enable = true
	})

	It("is disabled by default", func() {
		cfg = mustDefault[Upstreams]()

		Expect(cfg.Recursion.IsEnabled()).Should(BeFalse())
		Expect(cfg.GroupCount()).Should(BeZero())
	})

	DescribeTable("has a group name",
		func(name string, groups UpstreamGroups, expected string) {
			cfg.Recursion.Name = name
			cfg.Groups = groups

			Expect(cfg.RecursionGroup()).Should(Equal(expected))
			Expect(cfg.GroupCount()).Should(Equal(len(groups) + 1))
		},
		Entry("default without other groups", "", nil, "default"),
		Entry("recursion with other groups", "", UpstreamGroups{"default": nil}, "recursion"),
		Entry("as configured without other groups", "own", nil, "own"),
		Entry("as configured with other groups", "own", UpstreamGroups{"default": nil}, "own"),
	)

	It("resets caching options that make no sense", func() {
		cfg.Recursion.Caching = RecursionCaching{
			MinTTL: Duration(2 * time.Hour), MaxTTL: Duration(time.Hour), MaxItemsCount: -1,
			Prefetch: true, PrefetchThreshold: 5, PrefetchMaxItemsCount: 0,
		}

		Expect(cfg.validate(logger)).Should(Succeed())
		Expect(cfg.Recursion.Caching).Should(Equal(RecursionCaching{
			MinTTL: Duration(time.Hour), MaxTTL: Duration(time.Hour), MaxItemsCount: 10000,
			Prefetch: true, PrefetchExpires: Duration(2 * time.Hour), PrefetchThreshold: 5, PrefetchMaxItemsCount: 10000,
		}))
	})

	DescribeTable("is logged",
		func(change func(), expected ...string) {
			change()
			cfg.LogConfig(logger)

			for _, message := range expected {
				Expect(hook.Messages).Should(ContainElement(ContainSubstring(message)))
			}
		},
		Entry("with caching", func() {}, "default: recursive", "maxTTL: 1 day", "prefetch: false"),
		Entry("with prefetching", func() { cfg.Recursion.Caching.Prefetch = true }, "prefetchThreshold: 5"),
		Entry("without caching", func() { cfg.Recursion.Caching.MaxTTL = -1 }, "caching: disabled"),
	)
})
