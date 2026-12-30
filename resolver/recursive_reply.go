package resolver

import (
	"math"
	"net"
	"slices"
	"time"

	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
)

// Limits of what is kept of a delegation. A foreign zone chooses how large its referrals are, and
// they are cached.
const (
	maxNameServers       = 20 // of one zone
	maxAddressesPerOwner = 8  // of one name server
)

// maxRecordTTL is the largest TTL of a record, in seconds (RFC 2181 §8)
const maxRecordTTL = math.MaxInt32

// replyKind says what a reply of an authoritative server means for the lookup of a name
type replyKind int

const (
	replyUnusable  replyKind = iota // another server has to be asked
	replyReferral                   // the servers of a zone below have to be asked
	replyAnswer                     // the name has records of the queried type
	replyAlias                      // the name is an alias
	replyNameError                  // the name does not exist, or its alias would be too long
	replyNoData                     // the name has no records of the queried type
)

// replyResult is what is taken from a reply of an authoritative server
type replyResult struct {
	kind     replyKind
	reason   string      // of replyUnusable
	rcode    int         // of the reply
	answer   []dns.RR    // records of the name, and the DNAME records above it
	ns       []dns.RR    // authority records of the zone
	target   string      // of replyAlias
	referral *delegation // of replyReferral
}

// classifyReply says what reply means for query, which was sent to a server of zone (a canonical
// name). It takes only what that server is responsible for, so that no server can place data of
// another zone: the records of the queried name, authority records of the zone, and as glue the
// addresses of name servers within the zone.
func classifyReply(query, reply *dns.Msg, zone string) replyResult {
	if reason := unusableReason(query, reply); reason != "" {
		return replyResult{kind: replyUnusable, reason: reason}
	}

	question := query.Question[0]
	name := dns.CanonicalName(question.Name)

	if cut := referredZone(reply, name, zone); cut != "" {
		// the zone above the cut holds the DS RRset, so its servers must not refer to the zone below
		if question.Qtype == dns.TypeDS && cut == name {
			return replyResult{kind: replyUnusable, reason: "referral to the child zone for a DS query"}
		}

		return replyResult{kind: replyReferral, referral: newDelegation(reply, cut, zone)}
	}

	if !reply.Authoritative {
		return replyResult{kind: replyUnusable, reason: "not authoritative"}
	}

	result := replyResult{kind: replyNoData, rcode: reply.Rcode, ns: recordsWithin(reply.Ns, zone)}

	isName := func(owner string) bool { return owner == name }
	dnames := recordsOf(reply.Answer, dns.TypeDNAME, func(owner string) bool {
		return owner != name && dns.IsSubDomain(owner, name) && dns.IsSubDomain(zone, owner)
	})

	if answer := recordsOf(reply.Answer, question.Qtype, isName); len(answer) > 0 {
		result.kind = replyAnswer
		result.answer = slices.Concat(dnames, answer)

		return result
	}

	if aliases := recordsOf(reply.Answer, dns.TypeCNAME, isName); len(aliases) > 0 {
		result.kind = replyAlias
		result.answer = slices.Concat(dnames, aliases)
		result.target = util.ExtractRecordsFromSlice[*dns.CNAME](aliases)[0].Target

		return result
	}

	if reply.Rcode != dns.RcodeSuccess {
		result.kind = replyNameError
		result.answer = dnames
	}

	return result
}

// unusableReason returns why nothing can be taken from reply, or "" if it answers query
func unusableReason(query, reply *dns.Msg) string {
	switch {
	case !isReplyTo(query, reply):
		return "not the reply to the query"
	case reply.Truncated:
		return "truncated"
	case util.IsFailureRcode(reply.Rcode):
		return util.RcodeName(reply.Rcode)
	default:
		return ""
	}
}

// referredZone returns the zone that reply refers to, or "" if it is no referral. That zone is
// strictly below zone, and it is name or above it, so every referral leads closer to name.
func referredZone(reply *dns.Msg, name, zone string) string {
	isName := func(owner string) bool { return owner == name }

	if reply.Rcode != dns.RcodeSuccess || len(recordsOf(reply.Answer, dns.TypeANY, isName)) > 0 ||
		len(util.ExtractRecordsFromSlice[*dns.SOA](reply.Ns)) > 0 {
		return ""
	}

	for _, ns := range util.ExtractRecordsFromSlice[*dns.NS](reply.Ns) {
		owner := dns.CanonicalName(ns.Hdr.Name)
		if ns.Hdr.Class == dns.ClassINET && owner != zone &&
			dns.IsSubDomain(zone, owner) && dns.IsSubDomain(owner, name) {
			return owner
		}
	}

	return ""
}

// newDelegation returns the delegation of the zone cut in reply, which a server of zone sent. The
// address of a name server outside zone is not taken from the reply: it has to be looked up.
func newDelegation(reply *dns.Msg, cut, zone string) *delegation {
	result := &delegation{zone: cut}
	ttl := uint32(maxRecordTTL)

	// indexed once: scanning the whole section for every name server would take quadratic time
	glue := make(map[string][]dns.RR)

	for _, rr := range reply.Extra {
		owner := dns.CanonicalName(rr.Header().Name)
		glue[owner] = append(glue[owner], rr)
	}

	for _, ns := range util.ExtractRecordsFromSlice[*dns.NS](reply.Ns) {
		if len(result.servers) == maxNameServers {
			break
		}

		if ns.Hdr.Class != dns.ClassINET || dns.CanonicalName(ns.Hdr.Name) != cut {
			continue
		}

		ttl = min(ttl, ns.Hdr.Ttl)
		server := nameServer{name: dns.CanonicalName(ns.Ns)}

		if dns.IsSubDomain(zone, server.name) {
			ips, glueTTL := addressRecords(glue[server.name], server.name)
			server.ips = ips
			ttl = min(ttl, glueTTL)
		}

		result.servers = append(result.servers, server)
	}

	result.expires = time.Now().Add(time.Duration(ttl) * time.Second)

	return result
}

// addressRecords returns the addresses of owner (a canonical name) in rrs, and for how many
// seconds they may be used. It returns maxAddressesPerOwner at most.
func addressRecords(rrs []dns.RR, owner string) (ips []net.IP, ttl uint32) {
	ttl = uint32(maxRecordTTL)

	for _, rr := range rrs {
		if len(ips) == maxAddressesPerOwner {
			break
		}

		header := rr.Header()
		if header.Class != dns.ClassINET || dns.CanonicalName(header.Name) != owner {
			continue
		}

		switch v := rr.(type) {
		case *dns.A:
			ips = append(ips, v.A)
		case *dns.AAAA:
			ips = append(ips, v.AAAA)
		default:
			continue
		}

		ttl = min(ttl, header.Ttl)
	}

	return ips, ttl
}

// recordsOf returns the records of rrType (every type for ANY) whose canonical owner name owns
// accepts, with the RRSIG records that cover them. Signatures alone are no result.
func recordsOf(rrs []dns.RR, rrType uint16, owns func(owner string) bool) []dns.RR {
	var (
		kept  []dns.RR
		found bool
	)

	for _, rr := range rrs {
		header := rr.Header()
		if header.Class != dns.ClassINET || !owns(dns.CanonicalName(header.Name)) {
			continue
		}

		if rrType == dns.TypeANY || header.Rrtype == rrType {
			found = true
		} else if !covers(rr, rrType) {
			continue
		}

		kept = append(kept, rr)
	}

	if !found {
		return nil
	}

	return kept
}

// recordsWithin returns the records whose owner is within zone
func recordsWithin(rrs []dns.RR, zone string) []dns.RR {
	var kept []dns.RR

	for _, rr := range rrs {
		if rr.Header().Class == dns.ClassINET && dns.IsSubDomain(zone, rr.Header().Name) {
			kept = append(kept, rr)
		}
	}

	return kept
}

// denialRecords returns the NSEC and NSEC3 records and the RRSIG records that cover them. With an
// answer they prove that it was expanded from a wildcard.
func denialRecords(rrs []dns.RR) []dns.RR {
	var kept []dns.RR

	for _, rr := range rrs {
		rrType := rr.Header().Rrtype
		if rrType == dns.TypeNSEC || rrType == dns.TypeNSEC3 ||
			covers(rr, dns.TypeNSEC) || covers(rr, dns.TypeNSEC3) {
			kept = append(kept, rr)
		}
	}

	return kept
}

// covers reports whether rr is an RRSIG record that covers rrType
func covers(rr dns.RR, rrType uint16) bool {
	sig, ok := rr.(*dns.RRSIG)

	return ok && sig.TypeCovered == rrType
}
