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

	"github.com/0xERR0R/blocky/cache"
	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/log"
	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/resolver/rootservers"
	"github.com/0xERR0R/blocky/util"
	expirationcache "github.com/0xERR0R/expiration-cache"
	rootmodel "github.com/kwitsch/dnsroot/pkg/model"
	"github.com/miekg/dns"
	"golang.org/x/sync/singleflight"
)

const (
	recursiveResolverType = "recursive"

	rootZone = "."

	maxRecursionQueries = 64 // outgoing queries for one Resolve call, nested lookups included
	maxRecursionAliases = 10 // CNAMEs followed for one name
	maxRecursionDepth   = 5  // nesting of lookups for name server addresses
	maxGluelessLookups  = 3  // name servers without address looked up per delegation
	maxStaleTimeouts    = 2  // silent servers of a cached delegation, before the parent zone is asked
	recursionTimeouts   = 5  // overall deadline, as a multiple of upstreams.timeout

	maxRecursions = 1000 // concurrent recursions; each has one open query at a time

	// recursionFailureTTL is how long a failed resolution is not tried again: at least 1 second and
	// at most 5 minutes (RFC 9520 §3.2)
	recursionFailureTTL = 5 * time.Second
)

var errTooManyRecursions = fmt.Errorf("limit reached: %d concurrent recursions", maxRecursions)

// RecursiveResolver resolves names itself: it asks the authoritative servers, starting at the DNS
// root servers. It is an upstream group, or the last resolver of the chain if there is no other group.
type RecursiveResolver struct {
	configurable[*config.Recursion]
	typed

	root        *delegation
	qTypes      []dns.Type         // address types to look up for name servers
	timeout     time.Duration      // for one query to one server
	delegations *delegationCache   // nil: no caching
	flights     singleflight.Group // one recursion for identical concurrent questions
	slots       chan struct{}      // holds an element for each running recursion
	failures    *expirationcache.ExpirationLRUCache[error]
	// exchange sends query to port 53 of server; a field so that tests can simulate the servers
	exchange func(ctx context.Context, query *dns.Msg, server net.IP) (*dns.Msg, error)
}

// delegation names the servers of a zone
type delegation struct {
	zone    string // canonical name
	servers []nameServer
	expires time.Time
}

// nameServer is a server of a zone
type nameServer struct {
	name string   // canonical name
	ips  []net.IP // empty: has to be looked up
	// address types not looked up yet: they are only if no address in ips gives a usable reply
	pending []dns.Type
}

// NewRecursiveResolver returns a new resolver instance. timeout limits one query to one server, and
// ipVersion selects the address families of the servers. decorator optionally wraps the cache of the
// delegations. No server is asked before the first query.
func NewRecursiveResolver(
	ctx context.Context, cfg config.Recursion, timeout config.Duration, ipVersion config.IPVersion,
	decorator CacheDecorator,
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

	r := &RecursiveResolver{
		configurable: withConfig(&cfg),
		typed:        withType(recursiveResolverType),

		root:    root,
		qTypes:  qTypes,
		timeout: timeout.ToDuration(),
		slots:   make(chan struct{}, maxRecursions),
		failures: expirationcache.NewCache[error](ctx, expirationcache.Options{
			Shards: cache.ShardCount(),
		}),
		exchange: func(ctx context.Context, query *dns.Msg, server net.IP) (*dns.Msg, error) {
			reply, _, err := client.callExternal(ctx, query, client.fmtURL(server, defaultDNSPort, ""))

			return reply, err
		},
	}

	if cfg.Caching.IsEnabled() {
		// the decorator can take long to load entries, and the cache already reloads expired ones then:
		// a reload has to wait until r is complete
		complete := make(chan struct{})
		defer close(complete)

		reload := func(ctx context.Context, zone string) *delegation {
			<-complete

			return r.reloadDelegation(ctx, zone)
		}

		r.delegations, err = newDelegationCache(ctx, &cfg.Caching, reload, decorator)
		if err != nil {
			return nil, err
		}
	}

	return r, nil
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

	question := request.Req.Question[0]
	opt := request.Req.IsEdns0()

	result, err := r.resolveShared(ctx, question.Name, question.Qtype, opt != nil && opt.Do())
	if err != nil {
		return nil, fmt.Errorf("recursive resolution of %s failed: %w", util.Obfuscate(question.Name), err)
	}

	response := model.NewResponseWithRcode(request, result.rcode, model.ResponseTypeRESOLVED, "RESOLVED (recursive)")

	// two aliases can have the same DNAME record or the same proof
	// the records are shared with other callers, and each response can be modified
	response.Res.Answer = dns.Dedup(copyRecords(result.answer), nil)
	response.Res.Ns = dns.Dedup(copyRecords(result.ns), nil)

	if opt != nil {
		response.Res.SetEdns0(upstreamUDPBufferFloor, opt.Do())
	}

	return response, nil
}

// resolveShared resolves the question, with one recursion for identical concurrent questions: many
// open queries for one question would make a forged reply more likely to match (RFC 5452 §5). The
// recursion does not end with the context of a caller, only at its overall deadline. The result is
// shared and must not be modified. A failure is kept for a short time, so that clients which repeat
// their query do not cause a full recursion each time (RFC 9520).
func (r *RecursiveResolver) resolveShared(
	ctx context.Context, name string, qtype uint16, do bool,
) (replyResult, error) {
	key := fmt.Sprintf("%s %d %t", dns.CanonicalName(name), qtype, do)

	if failure, ttl := r.failures.Get(key); failure != nil && ttl > 0 {
		return replyResult{}, *failure
	}

	flight := r.flights.DoChan(key, func() (_ any, err error) {
		// singleflight raises a panic of this function again in a goroutine where nothing can recover
		// it, which would end the process
		defer func() {
			if val := recover(); val != nil {
				err = fmt.Errorf("panic occurred: %v", val)
			}
		}()

		select {
		case r.slots <- struct{}{}:
			defer func() { <-r.slots }()
		default:
			// not kept as a failure: it says nothing about the question
			return nil, errTooManyRecursions
		}

		sharedCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recursionTimeouts*r.timeout)
		defer cancel()

		result, err := r.newRecursion().resolve(sharedCtx, name, qtype, do)
		if err != nil {
			r.failures.Put(key, &err, recursionFailureTTL)
		}

		return result, err
	})

	select {
	case <-ctx.Done():
		return replyResult{}, ctx.Err()
	case shared := <-flight:
		if shared.Err != nil {
			return replyResult{}, shared.Err
		}

		result, ok := shared.Val.(replyResult)
		if !ok {
			return replyResult{}, fmt.Errorf("unexpected result of type %T", shared.Val)
		}

		return result, nil
	}
}

// copyRecords returns a deep copy of rrs
func copyRecords(rrs []dns.RR) []dns.RR {
	copies := make([]dns.RR, len(rrs))
	for i, rr := range rrs {
		copies[i] = dns.Copy(rr)
	}

	return copies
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
		if known := r.delegations.get(zone); known != nil {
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

// withoutUnusable removes the addresses that connectIPVersion rules out from d, which a reply brought
func (r *RecursiveResolver) withoutUnusable(d *delegation) *delegation {
	for i := range d.servers {
		d.servers[i].ips = slices.DeleteFunc(d.servers[i].ips, func(ip net.IP) bool {
			qType := dns.Type(dns.TypeAAAA)
			if ip.To4() != nil {
				qType = dns.Type(dns.TypeA)
			}

			return !slices.Contains(r.qTypes, qType)
		})
	}

	return d
}

// reloadDelegation asks the parent zone for the servers of zone, whose cached delegation has expired
func (r *RecursiveResolver) reloadDelegation(ctx context.Context, zone string) (reloaded *delegation) {
	ctx, logger := r.log(ctx)

	// the cache calls this in a goroutine where nothing else recovers a panic
	defer func() {
		if val := recover(); val != nil {
			logger.Errorf("panic occurred while prefetching the name servers of a zone: %v", val)

			reloaded = nil
		}
	}()

	ctx, cancel := context.WithTimeout(ctx, recursionTimeouts*r.timeout)
	defer cancel()

	reloaded, err := r.newRecursion().delegationOf(ctx, zone)
	if err != nil {
		logger.Debugf("can't prefetch the name servers of zone %s: %s", util.Obfuscate(zone), err)

		return nil
	}

	return reloaded
}

// FlushCaches forgets the name servers of all zones, and the failed resolutions
func (r *RecursiveResolver) FlushCaches(ctx context.Context) {
	_, logger := r.log(ctx)

	logger.Debug("flush caches")
	r.delegations.clear()
	r.failures.Clear()
}

// withAddresses returns a copy of d in which the server at index has ips, which expire at expires,
// and the address types pending
func (d *delegation) withAddresses(index int, ips []net.IP, pending []dns.Type, expires time.Time) *delegation {
	updated := *d
	updated.servers = slices.Clone(d.servers)
	updated.servers[index].ips = ips
	updated.servers[index].pending = pending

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

// recursion is the work for one question: its remaining queries, shared by nested lookups, and the
// name servers whose address is being looked up
type recursion struct {
	resolver  *RecursiveResolver
	queries   int
	lookingUp map[string]struct{}
	learned   map[string]struct{} // zones whose delegation is no older than this recursion
}

func (r *RecursiveResolver) newRecursion() *recursion {
	return &recursion{
		resolver:  r,
		queries:   maxRecursionQueries,
		lookingUp: make(map[string]struct{}),
		learned:   make(map[string]struct{}),
	}
}

// learn keeps d, which a reply brought
func (r *recursion) learn(d *delegation) {
	r.learned[d.zone] = struct{}{}
	r.resolver.delegations.put(r.resolver.withoutUnusable(d))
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
	// no limitError: only this name server is of no use, another one of the zone may be
	if depth > maxRecursionDepth {
		return replyResult{}, fmt.Errorf("limit reached: nesting depth of %d", maxRecursionDepth)
	}

	l := &nameLookup{run: r, name: name, qtype: qtype, do: do, depth: depth}

	return l.descend(ctx, r.resolver.closestDelegation(name, qtype), "")
}

// delegationOf asks for the servers of zone, from the closest known zone above it down. If none has
// an address, it looks up that of one of them.
func (r *recursion) delegationOf(ctx context.Context, zone string) (*delegation, error) {
	l := &nameLookup{run: r, name: zone, qtype: dns.TypeNS}

	result, err := l.descend(ctx, r.resolver.closestDelegation(parentName(zone), dns.TypeNS), zone)
	if err != nil {
		return nil, err
	}

	if result.kind != replyReferral {
		return nil, fmt.Errorf("no referral to zone %s", util.Obfuscate(zone))
	}

	return l.withAnyAddress(ctx, r.resolver.withoutUnusable(result.referral)), nil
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
	run      *recursion
	name     string
	qtype    uint16
	do       bool
	depth    int
	asked    map[string]struct{} // addresses of the current zone: each is asked once, and once more after a timeout
	timedOut []net.IP            // addresses of the current zone that did not reply in time

	mayBeStale bool // the current zone was cached before this recursion
}

// descend asks the servers of zone, and follows their referrals until a server answers, or refers to
// the zone until. A cached delegation without a usable reply is only forgotten once a zone above it
// replies: if none does, the network is down, and the delegation is still good afterwards.
func (l *nameLookup) descend(ctx context.Context, zone *delegation, until string) (replyResult, error) {
	var silent []string // cached zones without a usable reply

	for {
		result, err := l.askZone(ctx, zone)
		if err == nil {
			for _, name := range silent {
				l.run.resolver.delegations.remove(name)
			}

			silent = nil
		}

		switch {
		case err != nil && (isLimit(err) || !l.run.mayBeStale(zone)):
			return replyResult{}, err
		case err != nil:
			// the zone may have got other servers since its delegation was cached: its parent zone knows
			silent = append(silent, zone.zone)
			zone = l.run.resolver.closestDelegation(parentName(zone.zone), dns.TypeNS)
		case result.kind != replyReferral || result.referral.zone == until:
			return result, nil
		default:
			zone = result.referral
			l.run.learn(zone)
		}
	}
}

// mayBeStale reports whether zone was cached before this recursion
func (r *recursion) mayBeStale(zone *delegation) bool {
	_, learned := r.learned[zone.zone]

	return !learned && zone.zone != rootZone
}

// askZone returns the first usable reply of the servers of zone. Without one it forgets the delegation,
// unless that may be stale and descend goes on with the parent zone. Such a delegation gets no second
// try, and few silent servers end it: the time is needed to ask the parent zone, and then the servers
// that it names.
func (l *nameLookup) askZone(ctx context.Context, zone *delegation) (replyResult, error) {
	l.asked = make(map[string]struct{})
	l.timedOut = nil
	l.mayBeStale = l.run.mayBeStale(zone)

	result, err := l.askZoneServers(ctx, zone)
	if err != nil && !isLimit(err) && !l.mayBeStale {
		result, err = l.askTimedOut(ctx, zone.zone, err)
	}

	if err != nil {
		// a stale delegation whose lookups use up a limit would do so each time
		if isLimit(err) || !l.mayBeStale {
			l.run.resolver.delegations.remove(zone.zone)
		}

		return replyResult{}, fmt.Errorf("no usable reply for zone %s: %w", util.Obfuscate(zone.zone), err)
	}

	return result, nil
}

// givesUp reports whether enough servers of a delegation that may be stale were silent
func (l *nameLookup) givesUp() bool {
	return l.mayBeStale && len(l.timedOut) >= maxStaleTimeouts
}

// askTimedOut asks the servers of zone that did not reply in time once more, with the full timeout: a
// UDP packet may have been lost. Without any such server it returns err.
func (l *nameLookup) askTimedOut(ctx context.Context, zone string, err error) (replyResult, error) {
	for _, ip := range l.timedOut {
		result, askErr := l.ask(ctx, zone, ip, l.run.resolver.timeout)
		if askErr == nil || isLimit(askErr) {
			return result, askErr
		}

		err = fmt.Errorf("server %s: %w", ip, askErr)
	}

	return replyResult{}, err
}

// askZoneServers asks the servers of zone with known addresses, and then those whose addresses have to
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

	for _, i := range inLookupOrder(zone.servers) {
		server := zone.servers[i]

		qTypes := server.pending
		if len(server.ips) == 0 {
			qTypes = l.run.resolver.qTypes
		}

		// the address of a server within the zone comes with the delegation, or cannot be resolved
		if len(qTypes) == 0 || dns.IsSubDomain(zone.zone, server.name) {
			continue
		}

		if lookups == maxGluelessLookups || l.givesUp() {
			break
		}

		lookups++

		result, zone, err = l.askLookedUp(ctx, zone, i, qTypes)
		if err == nil || isLimit(err) {
			return result, err
		}
	}

	return replyResult{}, err
}

// askLookedUp looks up the addresses of qTypes of the server of zone at index, one type after the
// other, and asks them. The next type is only looked up without a usable reply: the server may be
// unreachable with one address family, and a lookup may cost as much as the overall deadline allows.
// It returns zone with the addresses found.
func (l *nameLookup) askLookedUp(
	ctx context.Context, zone *delegation, index int, qTypes []dns.Type,
) (replyResult, *delegation, error) {
	server := zone.servers[index]
	ips := server.ips

	var err error

	for i, qType := range qTypes {
		found, expires, lookupErr := l.addressesOf(ctx, server.name, qType)
		if isLimit(lookupErr) {
			return replyResult{}, zone, lookupErr
		}

		if lookupErr != nil {
			err = lookupErr

			continue
		}

		ips = slices.Concat(ips, found)
		zone = zone.withAddresses(index, ips, qTypes[i+1:], expires)
		l.run.resolver.delegations.update(zone)

		result, askErr := l.askAddresses(ctx, zone.zone, found)
		if askErr == nil || isLimit(askErr) {
			return result, zone, askErr
		}

		err = askErr
	}

	return replyResult{}, zone, err
}

// withAnyAddress returns d with the addresses of one of its servers, if it has no address yet and they
// can be looked up
func (l *nameLookup) withAnyAddress(ctx context.Context, d *delegation) *delegation {
	if slices.ContainsFunc(d.servers, func(server nameServer) bool { return len(server.ips) > 0 }) {
		return d
	}

	qTypes := l.run.resolver.qTypes
	lookups := 0

	for _, i := range inLookupOrder(d.servers) {
		server := d.servers[i]
		if dns.IsSubDomain(d.zone, server.name) {
			continue
		}

		if lookups == maxGluelessLookups {
			break
		}

		lookups++

		if ips, expires, err := l.addressesOf(ctx, server.name, qTypes[0]); err == nil {
			return d.withAddresses(i, ips, qTypes[1:], expires)
		}
	}

	return d
}

// addressesOf looks up the addresses of qType of a name server
func (l *nameLookup) addressesOf(ctx context.Context, server string, qType dns.Type) ([]net.IP, time.Time, error) {
	name := util.Obfuscate(server)

	// a cycle can be answered from cached delegations alone, which the query budget does not limit
	if _, cycle := l.run.lookingUp[server]; cycle {
		return nil, time.Time{}, fmt.Errorf("name server %s is already being looked up", name)
	}

	l.run.lookingUp[server] = struct{}{}
	defer delete(l.run.lookingUp, server)

	result, err := l.run.lookup(ctx, server, uint16(qType), l.do, l.depth+1)
	if err != nil {
		return nil, time.Time{}, err
	}

	ips, ttl := addressRecords(result.answer, server)
	if len(ips) == 0 {
		return nil, time.Time{}, fmt.Errorf("no address of name server %s", name)
	}

	return ips, time.Now().Add(time.Duration(ttl) * time.Second), nil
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

		// half of the timeout, so that a silent server costs less: it is asked again if no other helps
		result, askErr := l.ask(ctx, zone, ip, l.run.resolver.timeout/2)
		if askErr == nil || isLimit(askErr) {
			return result, askErr
		}

		if isTimeout(askErr) {
			l.timedOut = append(l.timedOut, ip)
		}

		err = fmt.Errorf("server %s: %w", address, askErr)

		if l.givesUp() {
			break
		}

		if logger := log.FromCtx(ctx); isDebugEnabled(logger) {
			logger.Debugf("zone %s, asking the next server: %s", util.Obfuscate(zone), err)
		}
	}

	return replyResult{}, err
}

// ask sends the question to a server of zone and returns what its reply says, if it is usable
func (l *nameLookup) ask(
	ctx context.Context, zone string, server net.IP, timeout time.Duration,
) (replyResult, error) {
	if err := l.run.spend(ctx); err != nil {
		return replyResult{}, err
	}

	// a message of its own, with a new ID and nothing of the client but the question and the DO bit
	query := new(dns.Msg)
	query.SetQuestion(l.name, l.qtype)
	query.RecursionDesired = false
	query.SetEdns0(upstreamUDPBufferFloor, l.do)

	queryCtx, cancel := context.WithTimeout(ctx, timeout)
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

// inLookupOrder returns the indexes of servers in the order in which their addresses are looked up:
// random, but first one server of each domain. Only a few are looked up, and those of one domain
// often fail together, as they belong to one DNS provider.
func inLookupOrder(servers []nameServer) []int {
	//nolint:gosec // pseudo-randomness is good enough
	order := rand.Perm(len(servers))
	rank := make([]int, len(servers)) // how many servers of the same domain come before
	seen := make(map[string]int, len(servers))

	for _, i := range order {
		domain := parentName(servers[i].name)
		rank[i] = seen[domain]
		seen[domain]++
	}

	slices.SortStableFunc(order, func(a, b int) int { return cmp.Compare(rank[a], rank[b]) })

	return order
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
