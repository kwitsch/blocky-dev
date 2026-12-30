package resolver

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/log"
	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/resolver/rootservers"
	"github.com/0xERR0R/blocky/util"
	expirationcache "github.com/0xERR0R/expiration-cache"
	rootmodel "github.com/kwitsch/dnsroot/pkg/model"
	"github.com/miekg/dns"
)

const (
	recursiveResolverType = "recursive"

	rootZone = "."

	maxRecursionQueries = 64             // outgoing queries for one Resolve call, nested lookups included
	maxRecursionAliases = 10             // CNAMEs followed for one name
	maxRecursionDepth   = 5              // nesting of lookups for name server addresses
	maxGluelessLookups  = 3              // name servers without address looked up per delegation
	recursionTimeouts   = 5              // overall deadline, as a multiple of upstreams.timeout
	maxDelegationTTL    = 24 * time.Hour // longest time that a delegation is used
	delegationCacheSize = 10000
)

// RecursiveResolver resolves names itself: it asks the authoritative servers, starting at the DNS
// root servers. It is the last resolver of the chain, in place of the upstream groups.
type RecursiveResolver struct {
	configurable[*config.Recursion]
	typed

	root        *delegation
	qTypes      []dns.Type    // address types to look up for name servers
	timeout     time.Duration // for one query to one server
	delegations *expirationcache.ExpirationLRUCache[delegation]
	// exchange sends query to port 53 of server; a field so that tests can simulate the servers
	exchange func(ctx context.Context, query *dns.Msg, server net.IP) (*dns.Msg, error)
}

// delegation names the servers of a zone. A cached delegation is never modified, only replaced.
type delegation struct {
	zone    string // canonical name
	servers []nameServer
	expires time.Time
}

// nameServer is a server of a zone
type nameServer struct {
	name string   // canonical name
	ips  []net.IP // empty: has to be looked up
}

// NewRecursiveResolver returns a new resolver instance. timeout limits one query to one server, and
// ipVersion selects the address families of the servers. No server is asked before the first query.
func NewRecursiveResolver(
	ctx context.Context, cfg config.Recursion, timeout config.Duration, ipVersion config.IPVersion,
) (Resolver, error) {
	qTypes := ipVersion.QTypes()

	root, err := newRootDelegation(rootservers.AllServers(), qTypes)
	if err != nil {
		return nil, err
	}

	// without a Timeout, dns.Client ends every read after 2s, even if the context allows more
	client := &dnsUpstreamClient{
		tcpClient: &dns.Client{Net: transportTCP, Timeout: timeout.ToDuration()},
		udpClient: &dns.Client{Net: transportUDP, Timeout: timeout.ToDuration()},
	}

	return &RecursiveResolver{
		configurable: withConfig(&cfg),
		typed:        withType(recursiveResolverType),

		root:        root,
		qTypes:      qTypes,
		timeout:     timeout.ToDuration(),
		delegations: expirationcache.NewCache[delegation](ctx, expirationcache.Options{MaxSize: delegationCacheSize}),
		exchange: func(ctx context.Context, query *dns.Msg, server net.IP) (*dns.Msg, error) {
			reply, _, err := client.callExternal(ctx, query, client.fmtURL(server, defaultDNSPort, ""))

			return reply, err
		},
	}, nil
}

// newRootDelegation returns the delegation of the root zone to servers, with their addresses of qTypes
func newRootDelegation(servers []*rootmodel.RootServer, qTypes []dns.Type) (*delegation, error) {
	root := &delegation{zone: rootZone, servers: make([]nameServer, 0, len(servers))}

	for _, server := range servers {
		ips := make([]net.IP, 0, len(qTypes))

		for _, qType := range qTypes {
			address := server.A
			if qType == dns.Type(dns.TypeAAAA) {
				address = server.AAAA
			}

			ip := net.ParseIP(address)
			if ip == nil {
				return nil, fmt.Errorf("invalid address %q of root server %s", address, server.Name)
			}

			ips = append(ips, ip)
		}

		root.servers = append(root.servers, nameServer{name: dns.CanonicalName(server.Name), ips: ips})
	}

	return root, nil
}

// Resolve resolves the question of request, from the closest known zone down
func (r *RecursiveResolver) Resolve(ctx context.Context, request *model.Request) (*model.Response, error) {
	if !servesRecursively(request.Req) {
		return model.NewResponseWithRcode(request, dns.RcodeRefused, model.ResponseTypeRESOLVED,
			"REFUSED (recursive)"), nil
	}

	ctx, _ = r.log(ctx)

	ctx, cancel := context.WithTimeout(ctx, recursionTimeouts*r.timeout)
	defer cancel()

	question := request.Req.Question[0]
	opt := request.Req.IsEdns0()
	run := &recursion{resolver: r, queries: maxRecursionQueries}

	result, err := run.resolve(ctx, question.Name, question.Qtype, opt != nil && opt.Do())
	if err != nil {
		return nil, fmt.Errorf("recursive resolution of %s failed: %w", util.Obfuscate(question.Name), err)
	}

	response := model.NewResponseWithRcode(request, result.rcode, model.ResponseTypeRESOLVED, "RESOLVED (recursive)")

	// two aliases can have the same DNAME record or the same proof
	response.Res.Answer = dns.Dedup(result.answer, nil)
	response.Res.Ns = dns.Dedup(result.ns, nil)

	if opt != nil {
		response.Res.SetEdns0(upstreamUDPBufferFloor, opt.Do())
	}

	return response, nil
}

// servesRecursively reports whether recursion can answer query. A query with RD clear asks for what
// the server knows already (RFC 1034 §4.3.1), and the root servers are those of class IN.
func servesRecursively(query *dns.Msg) bool {
	if !query.RecursionDesired || len(query.Question) != 1 {
		return false
	}

	question := query.Question[0]

	return question.Qclass == dns.ClassINET && question.Qtype != dns.TypeAXFR && question.Qtype != dns.TypeIXFR
}

// closestDelegation returns the closest known zone whose servers can be asked for name: the parent
// zone holds the DS RRset of a zone
func (r *RecursiveResolver) closestDelegation(name string, qtype uint16) *delegation {
	zone := dns.CanonicalName(name)
	if qtype == dns.TypeDS {
		zone = parentName(zone)
	}

	for ; zone != rootZone; zone = parentName(zone) {
		// the cache returns expired entries until its cleanup runs
		if known, ttl := r.delegations.Get(zone); known != nil && ttl > 0 {
			return known
		}
	}

	return r.root
}

// parentName returns name without its first label
func parentName(name string) string {
	next, end := dns.NextLabel(name, 0)
	if end {
		return rootZone
	}

	return name[next:]
}

// learn stores d, which a reply brought, without the addresses that connectIPVersion rules out
func (r *RecursiveResolver) learn(d *delegation) {
	for i := range d.servers {
		d.servers[i].ips = slices.DeleteFunc(d.servers[i].ips, func(ip net.IP) bool {
			qType := dns.Type(dns.TypeAAAA)
			if ip.To4() != nil {
				qType = dns.Type(dns.TypeA)
			}

			return !slices.Contains(r.qTypes, qType)
		})
	}

	r.store(d)
}

// store keeps d until it expires. The cache takes nothing that has expired already.
func (r *RecursiveResolver) store(d *delegation) {
	r.delegations.Put(d.zone, d, time.Until(d.expires))
}

// withAddresses returns a copy of d in which the server at index has ips, which expire at expires
func (d *delegation) withAddresses(index int, ips []net.IP, expires time.Time) *delegation {
	updated := *d
	updated.servers = slices.Clone(d.servers)
	updated.servers[index].ips = ips

	if expires.Before(updated.expires) {
		updated.expires = expires
	}

	return &updated
}

// limitError ends a whole recursion, with all its nested lookups: one of its limits is reached
type limitError struct {
	limit string
	cause error // may be nil
}

func (e *limitError) Error() string {
	if e.cause != nil {
		return fmt.Sprintf("limit reached: %s: %s", e.limit, e.cause)
	}

	return "limit reached: " + e.limit
}

func (e *limitError) Unwrap() error {
	return e.cause
}

// isLimit reports whether err ends the whole recursion
func isLimit(err error) bool {
	_, ok := errors.AsType[*limitError](err)

	return ok
}

// recursion is the work for one Resolve call: its remaining queries, shared by nested lookups
type recursion struct {
	resolver *RecursiveResolver
	queries  int
}

// resolve looks name up and follows its aliases. The result is that of the last name, with the
// records of the aliases before its answer. A target is always looked up anew, even if the reply
// with the alias holds records of it: they may be of another zone.
func (r *recursion) resolve(ctx context.Context, name string, qtype uint16, do bool) (replyResult, error) {
	var answer, proofs []dns.RR

	// the name itself and the aliases
	for range maxRecursionAliases + 1 {
		result, err := r.lookup(ctx, name, qtype, do, 0)
		if err != nil {
			return replyResult{}, err
		}

		answer = append(answer, result.answer...)

		if result.kind != replyAlias {
			result.answer = answer
			result.ns = slices.Concat(proofs, result.ns)

			return result, nil
		}

		if do {
			proofs = append(proofs, denialRecords(result.ns)...)
		}

		name = result.target
	}

	return replyResult{}, &limitError{limit: fmt.Sprintf("%d aliases", maxRecursionAliases)}
}

// lookup asks for name, from the closest known zone down, until a server answers. It follows no
// alias. Each referral leads to a zone further below that contains the name, so the loop ends.
func (r *recursion) lookup(
	ctx context.Context, name string, qtype uint16, do bool, depth int,
) (replyResult, error) {
	if depth > maxRecursionDepth {
		return replyResult{}, &limitError{limit: fmt.Sprintf("nesting depth of %d", maxRecursionDepth)}
	}

	l := &nameLookup{run: r, name: name, qtype: qtype, do: do, depth: depth, asked: make(map[string]struct{})}
	zone := r.resolver.closestDelegation(name, qtype)

	for {
		result, err := l.askZone(ctx, zone)
		if err != nil {
			return replyResult{}, err
		}

		if result.kind != replyReferral {
			return result, nil
		}

		zone = result.referral
		r.resolver.learn(zone)
	}
}

// spend takes one query from the budget. It fails when the recursion has to end.
func (r *recursion) spend(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return &limitError{limit: "overall deadline", cause: err}
	}

	if r.queries == 0 {
		return &limitError{limit: fmt.Sprintf("%d outgoing queries", maxRecursionQueries)}
	}

	r.queries--

	return nil
}

// nameLookup is the lookup of one name and type
type nameLookup struct {
	run   *recursion
	name  string
	qtype uint16
	do    bool
	depth int
	asked map[string]struct{} // addresses: each is asked once
}

// askZone returns the first usable reply of the servers of zone. Without one it forgets the
// delegation, so that the next query learns from the parent zone which servers the zone has now.
func (l *nameLookup) askZone(ctx context.Context, zone *delegation) (replyResult, error) {
	result, err := l.askZoneServers(ctx, zone)
	if err != nil {
		l.run.resolver.delegations.Remove(zone.zone)

		return replyResult{}, fmt.Errorf("no usable reply for zone %s: %w", util.Obfuscate(zone.zone), err)
	}

	return result, nil
}

// askZoneServers asks the servers of zone with known addresses, and then those whose address has to
// be looked up
func (l *nameLookup) askZoneServers(ctx context.Context, zone *delegation) (replyResult, error) {
	known := make([]net.IP, 0, len(zone.servers))
	for _, server := range zone.servers {
		known = append(known, server.ips...)
	}

	result, err := l.askAddresses(ctx, zone.zone, known)
	if err == nil || isLimit(err) {
		return result, err
	}

	lookups := 0

	for i, server := range zone.servers {
		// the address of a server within the zone comes with the delegation, or cannot be resolved
		if len(server.ips) > 0 || dns.IsSubDomain(zone.zone, server.name) {
			continue
		}

		if lookups == maxGluelessLookups {
			break
		}

		lookups++

		ips, expires, lookupErr := l.addressesOf(ctx, server.name)
		if isLimit(lookupErr) {
			return replyResult{}, lookupErr
		}

		if lookupErr != nil {
			err = lookupErr

			continue
		}

		zone = zone.withAddresses(i, ips, expires)
		l.run.resolver.store(zone)

		result, err = l.askAddresses(ctx, zone.zone, ips)
		if err == nil || isLimit(err) {
			return result, err
		}
	}

	return replyResult{}, err
}

// addressesOf looks up the addresses of a name server, of the first type that it has any of
func (l *nameLookup) addressesOf(ctx context.Context, server string) ([]net.IP, time.Time, error) {
	err := fmt.Errorf("no address of name server %s", util.Obfuscate(server))

	for _, qType := range l.run.resolver.qTypes {
		result, lookupErr := l.run.lookup(ctx, server, uint16(qType), l.do, l.depth+1)
		if isLimit(lookupErr) {
			return nil, time.Time{}, lookupErr
		}

		if lookupErr != nil {
			err = lookupErr

			continue
		}

		if ips, ttl := addressRecords(result.answer, server); len(ips) > 0 {
			return ips, time.Now().Add(time.Duration(ttl) * time.Second), nil
		}
	}

	return nil, time.Time{}, err
}

// askAddresses returns the first usable reply of the servers of zone at ips
func (l *nameLookup) askAddresses(ctx context.Context, zone string, ips []net.IP) (replyResult, error) {
	err := errors.New("no name server with a usable address")

	for _, ip := range inAskingOrder(ips) {
		address := ip.String()
		if _, done := l.asked[address]; done || !isPublicIP(ip) {
			continue
		}

		l.asked[address] = struct{}{}

		result, askErr := l.ask(ctx, zone, ip)
		if askErr == nil || isLimit(askErr) {
			return result, askErr
		}

		err = fmt.Errorf("server %s: %w", address, askErr)

		if logger := log.FromCtx(ctx); isDebugEnabled(logger) {
			logger.Debugf("zone %s, asking the next server: %s", util.Obfuscate(zone), err)
		}
	}

	return replyResult{}, err
}

// ask sends the question to a server of zone and returns what its reply says, if it is usable
func (l *nameLookup) ask(ctx context.Context, zone string, server net.IP) (replyResult, error) {
	if err := l.run.spend(ctx); err != nil {
		return replyResult{}, err
	}

	// a message of its own, with a new ID and nothing of the client but the question and the DO bit
	query := new(dns.Msg)
	query.SetQuestion(l.name, l.qtype)
	query.RecursionDesired = false
	query.SetEdns0(upstreamUDPBufferFloor, l.do)

	queryCtx, cancel := context.WithTimeout(ctx, l.run.resolver.timeout)
	defer cancel()

	reply, err := l.run.resolver.exchange(queryCtx, query, server)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return replyResult{}, &limitError{limit: "overall deadline", cause: ctxErr}
		}

		return replyResult{}, err
	}

	result := classifyReply(query, reply, zone)
	if result.kind == replyUnusable {
		return replyResult{}, errors.New(result.reason)
	}

	return result, nil
}

// inAskingOrder returns ips in random order, to spread the load, but IPv4 before IPv6: a host without
// working IPv6 is common, and each server on a silent path costs a full timeout
func inAskingOrder(ips []net.IP) []net.IP {
	ordered := slices.Clone(ips)

	//nolint:gosec // pseudo-randomness is good enough
	rand.Shuffle(len(ordered), func(i, j int) { ordered[i], ordered[j] = ordered[j], ordered[i] })

	family := func(ip net.IP) int {
		if ip.To4() != nil {
			return 0
		}

		return 1
	}

	slices.SortStableFunc(ordered, func(a, b net.IP) int { return cmp.Compare(family(a), family(b)) })

	return ordered
}

// nat64Prefix returns the well-known prefix of addresses that a NAT64 gateway translates to the IPv4
// address in their last 4 bytes (RFC 6052)
func nat64Prefix() netip.Prefix {
	return netip.MustParsePrefix("64:ff9b::/96")
}

// specialPurposePrefixes returns the ranges of the IANA special-purpose address registries that are
// global unicast and not covered by isBlockedIP, and the deprecated IPv6 forms of local or embedded
// IPv4 addresses
func specialPurposePrefixes() []netip.Prefix {
	return []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),       // this network
		netip.MustParsePrefix("100.64.0.0/10"),   // shared address space (CGNAT)
		netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
		netip.MustParsePrefix("192.0.2.0/24"),    // documentation
		netip.MustParsePrefix("192.88.99.0/24"),  // 6to4 relay anycast
		netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
		netip.MustParsePrefix("198.51.100.0/24"), // documentation
		netip.MustParsePrefix("203.0.113.0/24"),  // documentation
		netip.MustParsePrefix("240.0.0.0/4"),     // reserved
		netip.MustParsePrefix("::/96"),           // IPv4-compatible
		netip.MustParsePrefix("64:ff9b:1::/48"),  // local-use NAT64
		netip.MustParsePrefix("100::/64"),        // discard-only
		netip.MustParsePrefix("100:0:0:1::/64"),  // dummy prefix
		netip.MustParsePrefix("2001::/23"),       // IETF protocol assignments
		netip.MustParsePrefix("2001:db8::/32"),   // documentation
		netip.MustParsePrefix("2002::/16"),       // 6to4
		netip.MustParsePrefix("3fff::/20"),       // documentation
		netip.MustParsePrefix("5f00::/16"),       // segment routing
		netip.MustParsePrefix("fec0::/10"),       // site-local
	}
}

// isPublicIP reports whether a name server may be asked at ip. Without this check a foreign zone
// could make blocky send queries to itself or to hosts in the LAN.
func isPublicIP(ip net.IP) bool {
	if !ip.IsGlobalUnicast() || isBlockedIP(ip) {
		return false
	}

	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}

	addr = addr.Unmap()

	if nat64Prefix().Contains(addr) {
		bytes := addr.As16()

		return isPublicIP(net.IP(bytes[12:]))
	}

	return !slices.ContainsFunc(specialPurposePrefixes(), func(prefix netip.Prefix) bool {
		return prefix.Contains(addr)
	})
}
