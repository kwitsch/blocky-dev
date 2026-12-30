package config

import (
	"fmt"

	"github.com/sirupsen/logrus"
)

const recursionGroupName = "recursion"

// Recursion configures the upstream group that resolves names itself, starting at the DNS root servers
type Recursion struct {
	// If true, blocky has an upstream group that resolves names recursively, starting at the DNS root servers.
	Enable bool `default:"false" yaml:"enable"`
	// Name of the upstream group. Default: "default" without other upstream groups, otherwise "recursion".
	Name string `yaml:"name"`
	// Cache for the intermediate results: the name servers of each zone and their addresses.
	Caching RecursionCaching `yaml:"caching"`
}

// RecursionCaching configures the cache for the name servers of the zones
type RecursionCaching struct {
	// Minimum time that the name servers of a zone are cached, even if the TTL of their records is smaller.
	MinTTL Duration `yaml:"minTTL"`
	// Maximum time that the name servers of a zone are cached. If <0, caching is disabled. If 0, the TTL is used.
	MaxTTL Duration `default:"24h" yaml:"maxTTL"`
	// Maximum number of cached zones (soft limit).
	MaxItemsCount int `default:"10000" yaml:"maxItemsCount"`
	// If true, the name servers of frequently used zones are looked up again when they expire.
	Prefetch bool `default:"false" yaml:"prefetch"`
	// Time window used to track how often a zone is used for prefetch eligibility.
	PrefetchExpires Duration `default:"2h" yaml:"prefetchExpires"`
	// A zone is prefetched if it was used more often than this within prefetchExpires. 0: every cached zone is.
	PrefetchThreshold int `default:"5" yaml:"prefetchThreshold"`
	// Maximum number of zones tracked for prefetching (soft limit).
	PrefetchMaxItemsCount int `default:"10000" yaml:"prefetchMaxItemsCount"`
}

// IsEnabled implements `config.Configurable`.
func (c *Recursion) IsEnabled() bool {
	return c.Enable
}

// LogConfig implements `config.Configurable`.
func (c *Recursion) LogConfig(logger *logrus.Entry) {
	if !c.Caching.IsEnabled() {
		logger.Info("caching: disabled")

		return
	}

	logger.Info("caching:")
	logger.Info("  minTTL: ", c.Caching.MinTTL)
	logger.Info("  maxTTL: ", c.Caching.MaxTTL)
	logger.Info("  maxItemsCount: ", c.Caching.MaxItemsCount)
	logger.Info("  prefetch: ", c.Caching.Prefetch)

	if c.Caching.Prefetch {
		logger.Info("  prefetchExpires: ", c.Caching.PrefetchExpires)
		logger.Info("  prefetchThreshold: ", c.Caching.PrefetchThreshold)
		logger.Info("  prefetchMaxItemsCount: ", c.Caching.PrefetchMaxItemsCount)
	}
}

// IsEnabled reports whether the name servers of the zones are cached
func (c *RecursionCaching) IsEnabled() bool {
	return c.MaxTTL.IsAtLeastZero()
}

func (c *RecursionCaching) validate(logger *logrus.Entry) {
	const path = "upstreams.recursion.caching"

	defaults := mustDefault[RecursionCaching]()

	if !c.IsEnabled() {
		logger.Warnf("%s is disabled: every query that is resolved recursively starts at the DNS root servers", path)

		return
	}

	if c.MaxItemsCount <= 0 {
		logger.Warnf("%s.maxItemsCount <= 0, setting to %d", path, defaults.MaxItemsCount)
		c.MaxItemsCount = defaults.MaxItemsCount
	}

	if c.MaxTTL.IsAboveZero() && c.MinTTL > c.MaxTTL {
		logger.Warnf("%s.minTTL > maxTTL, setting to %s", path, c.MaxTTL)
		c.MinTTL = c.MaxTTL
	}

	if !c.Prefetch {
		return
	}

	if !c.PrefetchExpires.IsAboveZero() {
		logger.Warnf("%s.prefetchExpires <= 0, setting to %s", path, defaults.PrefetchExpires)
		c.PrefetchExpires = defaults.PrefetchExpires
	}

	if c.PrefetchMaxItemsCount <= 0 {
		logger.Warnf("%s.prefetchMaxItemsCount <= 0, setting to %d", path, defaults.PrefetchMaxItemsCount)
		c.PrefetchMaxItemsCount = defaults.PrefetchMaxItemsCount
	}
}

// RecursionGroup returns the name of the upstream group that resolves recursively
func (c *Upstreams) RecursionGroup() string {
	switch {
	case c.Recursion.Name != "":
		return c.Recursion.Name
	case len(c.Groups) == 0:
		return UpstreamDefaultCfgName
	default:
		return recursionGroupName
	}
}

// GroupCount returns the number of upstream groups, with the one that resolves recursively
func (c *Upstreams) GroupCount() int {
	if c.Recursion.IsEnabled() {
		return len(c.Groups) + 1
	}

	return len(c.Groups)
}

// validateRecursion rejects a name that another upstream group has
func (c *Upstreams) validateRecursion(logger *logrus.Entry) error {
	if !c.Recursion.IsEnabled() {
		return nil
	}

	name := c.RecursionGroup()
	if _, exists := c.Groups[name]; exists {
		return fmt.Errorf("upstreams.recursion: there is already an upstream group '%s' in upstreams.groups, "+
			"please set another upstreams.recursion.name", name)
	}

	if c.Recursion.Name == "" && len(c.Groups) > 0 {
		logger.Warnf("upstreams.recursion.name is not set: only clients with the name '%s' are resolved recursively", name)
	}

	c.Recursion.Caching.validate(logger)

	return nil
}
