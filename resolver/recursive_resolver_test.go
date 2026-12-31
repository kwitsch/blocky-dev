package resolver

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync/atomic"
	"time"

	"github.com/0xERR0R/blocky/config"
	. "github.com/0xERR0R/blocky/helpertest"
	"github.com/0xERR0R/blocky/log"
	"github.com/0xERR0R/blocky/model"
	rootmodel "github.com/kwitsch/dnsroot/pkg/model"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

const (
	simulatedRoot       = "198.41.0.4"
	simulatedCom        = "9.0.2.1"
	simulatedOrg        = "9.0.2.2"
	simulatedExampleCom = "9.51.100.1"
	simulatedExampleOrg = "9.51.100.2"
)

// simulatedServers stands for the authoritative servers of the Internet: a handler for each
// address. A server without handler, or whose handler returns nil, does not respond.
type simulatedServers struct {
	handlers map[string]func(query *dns.Msg) *dns.Msg
	queries  []*dns.Msg
	asked    []string // "<address> <name> <type>" of each query
}

func (s *simulatedServers) exchange(_ context.Context, query *dns.Msg, server net.IP) (*dns.Msg, error) {
	question := query.Question[0]
	s.queries = append(s.queries, query.Copy())
	s.asked = append(s.asked, fmt.Sprintf("%s %s %s", server, question.Name, dns.TypeToString[question.Qtype]))

	if handler, ok := s.handlers[server.String()]; ok {
		if reply := handler(query); reply != nil {
			return reply, nil
		}
	}

	return nil, errors.New("simulated timeout")
}

// forget forgets the queries so far
func (s *simulatedServers) forget() {
	s.queries, s.asked = nil, nil
}

// serving returns the handler of an authoritative server of zone with the given records. NS records
// below zone are delegations; their glue is each address record that zone has for the name server.
func serving(zone string, rrs []dns.RR) func(query *dns.Msg) *dns.Msg {
	return func(query *dns.Msg) *dns.Msg {
		question := query.Question[0]
		reply := new(dns.Msg)
		reply.SetReply(query)

		for _, rr := range rrs {
			ns, ok := rr.(*dns.NS)
			if !ok || ns.Hdr.Name == zone || !dns.IsSubDomain(ns.Hdr.Name, question.Name) ||
				(question.Qtype == dns.TypeDS && ns.Hdr.Name == question.Name) {
				continue
			}

			reply.Ns = append(reply.Ns, ns)

			for _, glue := range rrs {
				rrType := glue.Header().Rrtype
				if glue.Header().Name == ns.Ns && (rrType == dns.TypeA || rrType == dns.TypeAAAA) {
					reply.Extra = append(reply.Extra, glue)
				}
			}
		}

		if len(reply.Ns) > 0 {
			return reply
		}

		reply.Authoritative = true
		reply.Rcode = dns.RcodeNameError

		for _, rr := range rrs {
			if rr.Header().Name != question.Name {
				continue
			}

			reply.Rcode = dns.RcodeSuccess

			rrType := rr.Header().Rrtype
			if rrType == question.Qtype || rrType == dns.TypeCNAME || covers(rr, question.Qtype) {
				reply.Answer = append(reply.Answer, rr)
			}
		}

		if len(reply.Answer) == 0 {
			reply.Ns = records(zone + " 900 IN SOA ns.invalid. hostmaster.invalid. 1 7200 900 1209600 900")
		}

		return reply
	}
}

var _ = Describe("RecursiveResolver", func() {
	var (
		sut     *RecursiveResolver
		servers *simulatedServers
		ctx     context.Context
	)

	newSUT := func(ipVersion config.IPVersion) *RecursiveResolver {
		cfg, err := config.WithDefaults[config.Recursion]()
		Expect(err).Should(Succeed())

		cfg.Enable = true

		res, err := NewRecursiveResolver(ctx, cfg, config.Duration(time.Second), ipVersion, nil)
		Expect(err).Should(Succeed())

		return res.(*RecursiveResolver)
	}

	resolve := func(name string, qType uint16) (*model.Response, error) {
		return sut.Resolve(ctx, newRequest(name, dns.Type(qType)))
	}

	// resolved is resolve for a name that must resolve
	resolved := func(name string, qType uint16) *model.Response {
		GinkgoHelper()

		response, err := resolve(name, qType)
		Expect(err).Should(Succeed())

		return response
	}

	BeforeEach(func() {
		var cancel context.CancelFunc

		ctx, cancel = context.WithCancel(context.Background())
		DeferCleanup(cancel)

		servers = &simulatedServers{handlers: map[string]func(*dns.Msg) *dns.Msg{
			simulatedRoot: serving(".", records(
				"com. 172800 IN NS ns.com.",
				"ns.com. 172800 IN A "+simulatedCom,
				"org. 172800 IN NS ns.org.",
				"ns.org. 172800 IN A "+simulatedOrg,
			)),
			simulatedCom: serving("com.", records(
				"example.com. 3600 IN NS ns.example.com.",
				"ns.example.com. 3600 IN A "+simulatedExampleCom,
				"example.com. 3600 IN DS 12345 13 2 "+
					"0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
			)),
			simulatedOrg: serving("org.", records(
				"example.org. 3600 IN NS ns.example.org.",
				"ns.example.org. 3600 IN A "+simulatedExampleOrg,
			)),
			simulatedExampleCom: serving("example.com.", records(
				"www.example.com. 300 IN A 9.0.113.1",
				"near.example.com. 300 IN CNAME www.example.com.",
				"away.example.com. 300 IN CNAME www.example.org.",
				"loop1.example.com. 300 IN CNAME loop2.example.com.",
				"loop2.example.com. 300 IN CNAME loop1.example.com.",
			)),
			simulatedExampleOrg: serving("example.org.", records(
				"www.example.org. 300 IN A 9.0.113.2",
				"ns.example.org. 300 IN A "+simulatedExampleOrg,
			)),
		}}

		sut = newSUT(config.IPVersionV4)
		sut.root = &delegation{zone: ".", servers: []nameServer{
			{name: "a.root-servers.net.", ips: []net.IP{net.ParseIP(simulatedRoot)}},
		}}
		sut.exchange = servers.exchange
	})

	Describe("Type", func() {
		It("follows conventions", func() {
			expectValidResolverType(sut)
			Expect(sut.Type()).Should(Equal("recursive"))
		})
	})

	Describe("IsEnabled", func() {
		It("is true", func() {
			Expect(sut.IsEnabled()).Should(BeTrue())
		})
	})

	Describe("LogConfig", func() {
		It("logs something", func() {
			logger, hook := log.NewMockEntry()

			sut.LogConfig(logger)

			Expect(hook.Messages).ShouldNot(BeEmpty())
		})
	})

	Describe("root servers", func() {
		DescribeTable("have the addresses that connectIPVersion allows",
			func(ipVersion config.IPVersion, count int) {
				root := newSUT(ipVersion).root

				addresses := 0
				for _, server := range root.servers {
					addresses += len(server.ips)
				}

				Expect(root.zone).Should(Equal("."))
				Expect(root.servers).Should(HaveLen(13))
				Expect(addresses).Should(Equal(count))
			},
			Entry("v4", config.IPVersionV4, 13),
			Entry("v6", config.IPVersionV6, 13),
			Entry("dual", config.IPVersionDual, 26),
		)

		It("must have valid addresses", func() {
			invalid := []*rootmodel.RootServer{{Name: "A.ROOT-SERVERS.NET", A: "198.41.0"}}

			_, err := newRootDelegation(invalid, config.IPVersionV4.QTypes())
			Expect(err).Should(MatchError(ContainSubstring("A.ROOT-SERVERS.NET")))
		})
	})

	Describe("iteration", func() {
		It("goes from the root servers to the servers of the zone", func() {
			response := resolved("www.example.com.", dns.TypeA)

			Expect(response).Should(SatisfyAll(
				BeDNSRecord("www.example.com.", A, "9.0.113.1"),
				HaveResponseType(model.ResponseTypeRESOLVED),
				HaveReason("RESOLVED (recursive)"),
				HaveReturnCode(dns.RcodeSuccess),
			))
			Expect(response.Res.Authoritative).Should(BeFalse())
			Expect(response.Res.AuthenticatedData).Should(BeFalse())
			Expect(servers.asked).Should(Equal([]string{
				simulatedRoot + " www.example.com. A",
				simulatedCom + " www.example.com. A",
				simulatedExampleCom + " www.example.com. A",
			}))
		})

		It("sends queries of its own", func() {
			request := newRequest("www.example.com.", dns.Type(dns.TypeA))
			request.Req.SetEdns0(4096, false)
			request.Req.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_SUBNET{
				Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.ParseIP("9.0.113.0").To4(),
			}}

			_, err := sut.Resolve(ctx, request)
			Expect(err).Should(Succeed())
			Expect(servers.queries).Should(HaveLen(3))

			for _, query := range servers.queries {
				Expect(query.RecursionDesired).Should(BeFalse())
				Expect(query.IsEdns0()).ShouldNot(BeNil())
				Expect(query.IsEdns0().UDPSize()).Should(BeNumerically("==", upstreamUDPBufferFloor))
				Expect(query.IsEdns0().Do()).Should(BeFalse())
				Expect(query.IsEdns0().Option).Should(BeEmpty())
			}
		})

		It("starts at the closest zone that it knows", func() {
			resolved("www.example.com.", dns.TypeA)
			servers.forget()

			resolved("deep.below.example.com.", dns.TypeA)
			Expect(servers.asked).Should(Equal([]string{simulatedExampleCom + " deep.below.example.com. A"}))
		})

		It("does not keep a delegation with TTL 0", func() {
			servers.handlers[simulatedCom] = serving("com.", records(
				"example.com. 0 IN NS ns.example.com.",
				"ns.example.com. 3600 IN A "+simulatedExampleCom,
			))

			resolved("www.example.com.", dns.TypeA)
			servers.forget()

			resolved("www.example.com.", dns.TypeA)
			Expect(servers.asked).Should(Equal([]string{
				simulatedCom + " www.example.com. A", simulatedExampleCom + " www.example.com. A",
			}))
		})

		It("keeps the SOA record of a name that does not exist", func() {
			response := resolved("missing.example.com.", dns.TypeA)

			Expect(response).Should(SatisfyAll(HaveNoAnswer(), HaveReturnCode(dns.RcodeNameError)))
			Expect(response.Res.Ns).Should(HaveLen(1))
			Expect(response.Res.Ns[0].Header().Rrtype).Should(Equal(dns.TypeSOA))
		})

		It("keeps the SOA record of a name without data", func() {
			response := resolved("www.example.com.", dns.TypeAAAA)

			Expect(response).Should(SatisfyAll(HaveNoAnswer(), HaveReturnCode(dns.RcodeSuccess)))
			Expect(response.Res.Ns).Should(HaveLen(1))
			Expect(response.Res.Ns[0].Header().Rrtype).Should(Equal(dns.TypeSOA))
		})

		It("asks the parent zone for DS and the zone for DNSKEY", func() {
			resolved("www.example.com.", dns.TypeA)
			servers.forget()

			Expect(resolved("example.com.", dns.TypeDS).Res.Answer).Should(HaveLen(1))
			resolved("example.com.", dns.TypeDNSKEY)
			Expect(servers.asked).Should(Equal([]string{
				simulatedCom + " example.com. DS", simulatedExampleCom + " example.com. DNSKEY",
			}))
		})

		It("asks the root servers for records of the root", func() {
			resolved("www.example.com.", dns.TypeA)
			servers.forget()

			resolved(".", dns.TypeDNSKEY)
			Expect(servers.asked).Should(Equal([]string{simulatedRoot + " . DNSKEY"}))
		})
	})

	Describe("aliases", func() {
		It("are followed within a zone", func() {
			response := resolved("near.example.com.", dns.TypeA)

			Expect(response.Res.Answer).Should(Equal(records(
				"near.example.com. 300 IN CNAME www.example.com.",
				"www.example.com. 300 IN A 9.0.113.1",
			)))
		})

		It("are followed to another zone", func() {
			response := resolved("away.example.com.", dns.TypeA)

			Expect(response.Res.Answer).Should(Equal(records(
				"away.example.com. 300 IN CNAME www.example.org.",
				"www.example.org. 300 IN A 9.0.113.2",
			)))
		})

		It("are followed from a DNAME record", func() {
			servers.handlers[simulatedExampleCom] = func(query *dns.Msg) *dns.Msg {
				reply := new(dns.Msg)
				reply.SetReply(query)
				reply.Authoritative = true
				reply.Answer = records(
					"old.example.com. 300 IN DNAME example.org.",
					"www.old.example.com. 0 IN CNAME www.example.org.",
				)

				return reply
			}

			Expect(resolved("www.old.example.com.", dns.TypeA).Res.Answer).Should(Equal(records(
				"old.example.com. 300 IN DNAME example.org.",
				"www.old.example.com. 0 IN CNAME www.example.org.",
				"www.example.org. 300 IN A 9.0.113.2",
			)))
		})

		It("are the answer to a query for CNAME", func() {
			Expect(resolved("away.example.com.", dns.TypeCNAME).Res.Answer).Should(Equal(records(
				"away.example.com. 300 IN CNAME www.example.org.",
			)))
		})

		It("end with an error in a loop", func() {
			_, err := resolve("loop1.example.com.", dns.TypeA)

			Expect(err).Should(MatchError(ContainSubstring("10 aliases")))
			// root and com. once, and example.com. for the name and each of the 10 aliases
			Expect(servers.asked).Should(HaveLen(13))
		})
	})

	Describe("name servers without address", func() {
		// foreign.com. has the name server ns.example.org., which com. knows no address for
		BeforeEach(func() {
			servers.handlers[simulatedCom] = serving("com.", records(
				"foreign.com. 3600 IN NS ns.example.org.",
				// glue outside the zone of the server that sends it
				"ns.example.org. 3600 IN A 9.0.113.66",
			))

			exampleOrg := servers.handlers[simulatedExampleOrg]
			foreign := serving("foreign.com.", records("www.foreign.com. 300 IN A 9.0.113.3"))

			servers.handlers[simulatedExampleOrg] = func(query *dns.Msg) *dns.Msg {
				if dns.IsSubDomain("foreign.com.", query.Question[0].Name) {
					return foreign(query)
				}

				return exampleOrg(query)
			}
		})

		It("are looked up, and glue outside the zone is ignored", func() {
			Expect(resolved("www.foreign.com.", dns.TypeA)).Should(BeDNSRecord("www.foreign.com.", A, "9.0.113.3"))
			Expect(servers.asked).Should(Equal([]string{
				simulatedRoot + " www.foreign.com. A",
				simulatedCom + " www.foreign.com. A",
				simulatedRoot + " ns.example.org. A",
				simulatedOrg + " ns.example.org. A",
				simulatedExampleOrg + " ns.example.org. A",
				simulatedExampleOrg + " www.foreign.com. A",
			}))
		})

		It("are not looked up again while the address is known", func() {
			resolved("www.foreign.com.", dns.TypeA)
			servers.forget()

			resolved("other.foreign.com.", dns.TypeA)
			Expect(servers.asked).Should(Equal([]string{simulatedExampleOrg + " other.foreign.com. A"}))
		})

		It("are asked at their IPv6 address if the IPv4 address is unreachable", func() {
			const v6 = "2a00::3"

			sut.qTypes = config.IPVersionDual.QTypes()
			servers.handlers[simulatedOrg] = serving("org.", records(
				"example.org. 3600 IN NS ns.example.org.",
				"ns.example.org. 3600 IN A "+simulatedExampleOrg,
				"v6.org. 3600 IN NS ns.v6.org.",
				"ns.v6.org. 3600 IN A 9.51.100.3",
			))
			servers.handlers["9.51.100.3"] = serving("v6.org.", records(
				"ns.v6.org. 300 IN A 9.51.100.4", // does not respond
				"ns.v6.org. 300 IN AAAA "+v6,
			))
			servers.handlers[simulatedCom] = serving("com.", records("six.com. 3600 IN NS ns.v6.org."))
			servers.handlers[v6] = serving("six.com.", records("www.six.com. 300 IN A 9.0.113.6"))

			Expect(resolved("www.six.com.", dns.TypeA)).Should(BeDNSRecord("www.six.com.", A, "9.0.113.6"))
			Expect(servers.asked).Should(ContainElement("9.51.100.4 www.six.com. A"))
		})

		It("are not looked up for AAAA while the IPv4 address works", func() {
			sut.qTypes = config.IPVersionDual.QTypes()
			aaaaQueries := 0
			sut.exchange = func(ctx context.Context, query *dns.Msg, server net.IP) (*dns.Msg, error) {
				if query.Question[0].Qtype == dns.TypeAAAA {
					aaaaQueries++

					return nil, context.DeadlineExceeded
				}

				return servers.exchange(ctx, query, server)
			}

			Expect(resolved("www.foreign.com.", dns.TypeA)).Should(BeDNSRecord("www.foreign.com.", A, "9.0.113.3"))
			Expect(aaaaQueries).Should(BeZero())
		})

		It("are looked up for AAAA once the known IPv4 address is unreachable", func() {
			const v6 = "2a00::3"

			sut.qTypes = config.IPVersionDual.QTypes()
			servers.handlers[simulatedCom] = serving("com.", records("six.com. 3600 IN NS ns.example.org."))
			servers.handlers[v6] = serving("six.com.", records("www.six.com. 300 IN A 9.0.113.6"))

			exampleOrg := serving("example.org.", records(
				"ns.example.org. 300 IN A 9.51.100.4",
				"ns.example.org. 300 IN AAAA "+v6,
			))
			servers.handlers[simulatedExampleOrg] = exampleOrg
			servers.handlers["9.51.100.4"] = servers.handlers[v6]

			resolved("www.six.com.", dns.TypeA)
			delete(servers.handlers, "9.51.100.4")
			servers.forget()

			Expect(resolved("other.six.com.", dns.TypeA)).Should(HaveReturnCode(dns.RcodeNameError))
			Expect(servers.asked).Should(ContainElement(v6 + " other.six.com. A"))
		})

		It("are looked up in the domain of each DNS provider", func() {
			// more servers of a dead provider than are looked up, always in the same order
			zone := make([]string, 0, 9)
			for i := range 8 {
				zone = append(zone, fmt.Sprintf("multi.com. 3600 IN NS ns%d.dead.org.", i))
			}

			servers.handlers[simulatedCom] = serving("com.", records(append(zone, "multi.com. 3600 IN NS ns.example.org.")...))

			exampleOrg := servers.handlers[simulatedExampleOrg]
			multi := serving("multi.com.", records("www.multi.com. 300 IN A 9.0.113.9"))
			servers.handlers[simulatedExampleOrg] = func(query *dns.Msg) *dns.Msg {
				if dns.IsSubDomain("multi.com.", query.Question[0].Name) {
					return multi(query)
				}

				return exampleOrg(query)
			}

			for range 20 {
				Expect(resolved("www.multi.com.", dns.TypeA)).Should(BeDNSRecord("www.multi.com.", A, "9.0.113.9"))

				reloaded := sut.reloadDelegation(ctx, "multi.com.")
				Expect(reloaded).ShouldNot(BeNil())
				Expect(reloaded.servers[8].ips).Should(HaveLen(1))
				sut.FlushCaches(ctx)
			}
		})

		It("are skipped within their own zone", func() {
			servers.handlers[simulatedCom] = serving("com.", records("noglue.com. 3600 IN NS ns.noglue.com."))

			_, err := resolve("www.noglue.com.", dns.TypeA)
			Expect(err).Should(MatchError(ContainSubstring("noglue.com.")))
			Expect(servers.asked).Should(HaveLen(2))
		})
	})

	Describe("servers that give no usable reply", func() {
		const second = "2a00::2"

		var usual func(*dns.Msg) *dns.Msg

		// two.com. has a server with an IPv4 address, which is asked first, and one with an IPv6 address
		BeforeEach(func() {
			sut.qTypes = config.IPVersionDual.QTypes()
			servers.handlers[simulatedCom] = serving("com.", records(
				"two.com. 3600 IN NS ns1.two.com.",
				"two.com. 3600 IN NS ns2.two.com.",
				"ns1.two.com. 3600 IN AAAA "+second,
				"ns2.two.com. 3600 IN A 9.51.100.11",
			))

			usual = serving("two.com.", records("www.two.com. 300 IN A 9.0.113.4"))
			servers.handlers[second] = usual
		})

		DescribeTable("are followed by the next one",
			func(change func(reply *dns.Msg) *dns.Msg) {
				servers.handlers["9.51.100.11"] = func(query *dns.Msg) *dns.Msg { return change(usual(query)) }

				Expect(resolved("www.two.com.", dns.TypeA).Res.Answer).Should(Equal(records("www.two.com. 300 IN A 9.0.113.4")))
				Expect(servers.asked[2:]).Should(Equal([]string{
					"9.51.100.11 www.two.com. A", second + " www.two.com. A",
				}))
			},
			Entry("no reply", func(*dns.Msg) *dns.Msg { return nil }),
			Entry("SERVFAIL", func(reply *dns.Msg) *dns.Msg {
				reply.Rcode = dns.RcodeServerFailure

				return reply
			}),
			Entry("lame", func(reply *dns.Msg) *dns.Msg {
				reply.Authoritative = false

				return reply
			}),
			Entry("truncated", func(reply *dns.Msg) *dns.Msg {
				reply.Truncated = true

				return reply
			}),
			Entry("reply to another query", func(reply *dns.Msg) *dns.Msg {
				reply.Id++

				return reply
			}),
			Entry("upward referral", func(reply *dns.Msg) *dns.Msg {
				reply.Authoritative, reply.Answer = false, nil
				reply.Ns = records(". 3600 IN NS a.root-servers.net.")

				return reply
			}),
			Entry("sideways referral", func(reply *dns.Msg) *dns.Msg {
				reply.Authoritative, reply.Answer = false, nil
				reply.Ns = records("example.com. 3600 IN NS ns.example.com.")

				return reply
			}),
		)

		It("end the lookup if the parent zone knows no other one", func() {
			resolved("www.example.org.", dns.TypeA)
			servers.forget()

			handler := servers.handlers[simulatedExampleOrg]
			delete(servers.handlers, simulatedExampleOrg)

			_, err := resolve("www.example.org.", dns.TypeA)
			Expect(err).Should(MatchError(SatisfyAll(
				ContainSubstring("zone example.org."),
				ContainSubstring("simulated timeout"),
			)))
			Expect(servers.asked).Should(Equal([]string{
				simulatedExampleOrg + " www.example.org. A",
				simulatedOrg + " www.example.org. A",
				simulatedExampleOrg + " www.example.org. A",
			}))

			servers.forget()
			servers.handlers[simulatedExampleOrg] = handler

			// another name: the failure of the first one is kept
			resolved("ns.example.org.", dns.TypeA)
			Expect(servers.asked).Should(Equal([]string{
				simulatedOrg + " ns.example.org. A", simulatedExampleOrg + " ns.example.org. A",
			}))
		})
	})

	It("asks the parent zone for the servers of a zone that has moved since it was cached", func() {
		resolved("www.example.org.", dns.TypeA)
		servers.forget()

		const moved = "9.51.100.22"

		servers.handlers[moved] = servers.handlers[simulatedExampleOrg]
		delete(servers.handlers, simulatedExampleOrg)
		servers.handlers[simulatedOrg] = serving("org.", records(
			"example.org. 3600 IN NS ns.example.org.",
			"ns.example.org. 3600 IN A "+moved,
		))

		resolved("www.example.org.", dns.TypeA)
		Expect(servers.asked).Should(Equal([]string{
			simulatedExampleOrg + " www.example.org. A",
			simulatedOrg + " www.example.org. A",
			moved + " www.example.org. A",
		}))
	})

	It("keeps the cached zones while the network is down", func() {
		resolved("www.example.org.", dns.TypeA)

		working := servers.handlers
		servers.handlers = nil

		_, err := resolve("other.example.org.", dns.TypeA)
		Expect(err).Should(HaveOccurred())

		servers.handlers = working
		servers.forget()

		resolved("www.example.org.", dns.TypeA)
		Expect(servers.asked).Should(Equal([]string{simulatedExampleOrg + " www.example.org. A"}))
	})

	It("forgets a cached zone that the parent zone does not know any more", func() {
		resolved("www.example.org.", dns.TypeA)
		delete(servers.handlers, simulatedExampleOrg)
		servers.handlers[simulatedOrg] = serving("org.", nil)

		Expect(resolved("www.example.org.", dns.TypeA)).Should(HaveReturnCode(dns.RcodeNameError))
		Expect(sut.delegations.get("example.org.")).Should(BeNil())
		Expect(sut.delegations.get("org.")).ShouldNot(BeNil())
	})

	Describe("a failed resolution", func() {
		BeforeEach(func() {
			delete(servers.handlers, simulatedExampleCom)

			_, err := resolve("www.example.com.", dns.TypeA)
			Expect(err).Should(HaveOccurred())
			servers.forget()
		})

		It("is not tried again for a short time", func() {
			_, err := resolve("WWW.example.com.", dns.TypeA)
			Expect(err).Should(MatchError(ContainSubstring("simulated timeout")))
			Expect(servers.asked).Should(BeEmpty())

			_, ttl := sut.failures.Get("www.example.com. 1 false")
			Expect(ttl).Should(BeNumerically("~", recursionFailureTTL, time.Second))
		})

		It("does not affect another question", func() {
			_, err := resolve("www.example.com.", dns.TypeAAAA)
			Expect(err).Should(HaveOccurred())
			Expect(servers.asked).ShouldNot(BeEmpty())
		})

		It("is tried again after a flush", func() {
			sut.FlushCaches(ctx)

			_, err := resolve("www.example.com.", dns.TypeA)
			Expect(err).Should(HaveOccurred())
			Expect(servers.asked).ShouldNot(BeEmpty())
		})
	})

	It("asks the parent zone in time if many servers of a cached zone are silent", func() {
		silent := &delegation{zone: "example.org.", expires: time.Now().Add(time.Hour)}
		for i := range 10 {
			silent.servers = append(silent.servers, nameServer{
				name: fmt.Sprintf("old%d.example.org.", i), ips: []net.IP{net.ParseIP(fmt.Sprintf("9.51.100.%d", 100+i))},
			})
		}

		sut.delegations.put(silent)

		timeouts := 0
		sut.exchange = func(ctx context.Context, query *dns.Msg, server net.IP) (*dns.Msg, error) {
			if _, ok := servers.handlers[server.String()]; !ok {
				timeouts++

				return nil, context.DeadlineExceeded
			}

			return servers.exchange(ctx, query, server)
		}

		Expect(resolved("www.example.org.", dns.TypeA)).Should(BeDNSRecord("www.example.org.", A, "9.0.113.2"))
		Expect(timeouts).Should(Equal(maxStaleTimeouts))
	})

	It("asks the parent zone at the address of a server that is not responsible for the zone any more", func() {
		sut.delegations.put(&delegation{zone: "example.org.", expires: time.Now().Add(time.Hour), servers: []nameServer{
			{name: "ns.org.", ips: []net.IP{net.ParseIP(simulatedOrg)}},
		}})
		// refers to example.org. again, which is no answer of a server of that zone
		Expect(resolved("www.example.org.", dns.TypeA)).Should(BeDNSRecord("www.example.org.", A, "9.0.113.2"))
	})

	It("takes no records of another zone", func() {
		usual := servers.handlers[simulatedExampleCom]
		servers.handlers[simulatedExampleCom] = func(query *dns.Msg) *dns.Msg {
			reply := usual(query)
			reply.Answer = append(reply.Answer, records("www.example.org. 300 IN A 9.0.113.66")...)
			reply.Ns = append(reply.Ns, records("org. 300 IN NS ns.example.com.")...)
			reply.Extra = append(reply.Extra, records("ns.org. 300 IN A 9.0.113.66")...)

			return reply
		}

		response := resolved("away.example.com.", dns.TypeA)
		Expect(response.Res.Answer).Should(Equal(records(
			"away.example.com. 300 IN CNAME www.example.org.",
			"www.example.org. 300 IN A 9.0.113.2",
		)))
		Expect(response.Res.Ns).Should(BeEmpty())
		Expect(response.Res.Extra).Should(BeEmpty())
	})

	DescribeTable("never asks a server at an address that is not public",
		func(record string) {
			sut.qTypes = config.IPVersionDual.QTypes()
			servers.handlers[simulatedCom] = serving("com.", records(
				"rebind.com. 3600 IN NS ns.rebind.com.",
				"ns.rebind.com. 3600 IN "+record,
			))

			_, err := resolve("www.rebind.com.", dns.TypeA)
			Expect(err).Should(HaveOccurred())
			Expect(servers.asked).Should(HaveLen(2)) // root and com.
		},
		Entry("loopback", "A 127.0.0.1"),
		Entry("private", "A 192.168.178.1"),
		Entry("link-local", "A 169.254.1.1"),
		Entry("unspecified", "A 0.0.0.0"),
		Entry("multicast", "A 224.0.0.251"),
		Entry("IPv6 loopback", "AAAA ::1"),
		Entry("IPv6 unique local", "AAAA fd00::1"),
		Entry("shared address space", "A 100.64.0.1"),
		Entry("benchmarking", "A 198.19.0.1"),
		Entry("IETF protocol assignments", "A 192.0.0.8"),
		Entry("reserved", "A 240.0.0.1"),
		Entry("NAT64 of a private address", "AAAA 64:ff9b::c0a8:b201"),
		Entry("local-use NAT64", "AAAA 64:ff9b:1::1"),
		Entry("6to4", "AAAA 2002:c0a8:b201::1"),
	)

	Describe("limits", func() {
		It("ends after 64 queries", func() {
			var zone []string

			// 10 name servers with 8 addresses each
			for i := range 80 {
				if i%maxAddressesPerOwner == 0 {
					zone = append(zone, fmt.Sprintf("many.com. 3600 IN NS ns%d.many.com.", i/maxAddressesPerOwner))
				}

				zone = append(zone, fmt.Sprintf("ns%d.many.com. 3600 IN A 9.0.113.%d", i/maxAddressesPerOwner, i+1))
			}

			servers.handlers[simulatedCom] = serving("com.", records(zone...))

			_, err := resolve("www.many.com.", dns.TypeA)
			Expect(err).Should(MatchError(ContainSubstring("64 outgoing queries")))
			Expect(servers.asked).Should(HaveLen(64))
		})

		It("looks up the address of 3 name servers of a zone", func() {
			zone := make([]string, 0, 20)
			for i := range 20 {
				zone = append(zone, fmt.Sprintf("glueless.com. 3600 IN NS missing%d.example.org.", i))
			}

			servers.handlers[simulatedCom] = serving("com.", records(zone...))

			_, err := resolve("www.glueless.com.", dns.TypeA)
			Expect(err).Should(MatchError(ContainSubstring("glueless.com.")))
			// root and com., then root, org. and example.org., then example.org. for two more names
			Expect(servers.asked).Should(HaveLen(7))
		})

		It("ends with name servers that depend on each other", func() {
			servers.handlers[simulatedCom] = serving("com.", records(
				"a.com. 3600 IN NS ns.b.com.",
				"b.com. 3600 IN NS ns.a.com.",
			))

			_, err := resolve("www.a.com.", dns.TypeA)
			Expect(err).Should(MatchError(ContainSubstring("is already being looked up")))
			Expect(servers.asked).Should(HaveLen(3))
		})

		It("goes on with the next name server after a cycle", func() {
			servers.handlers[simulatedCom] = serving("com.", records(
				"a.com. 3600 IN NS ns.b.com.",
				"a.com. 3600 IN NS ns.example.org.",
				"b.com. 3600 IN NS ns.a.com.",
			))
			servers.handlers[simulatedExampleOrg] = serving("example.org.", records(
				"ns.example.org. 300 IN A 9.51.100.9",
			))
			servers.handlers["9.51.100.9"] = serving("a.com.", records("www.a.com. 300 IN A 9.0.113.7"))
			servers.handlers[simulatedOrg] = serving("org.", records(
				"example.org. 3600 IN NS ns.example.org.",
				"ns.example.org. 3600 IN A "+simulatedExampleOrg,
			))

			Expect(resolved("www.a.com.", dns.TypeA)).Should(BeDNSRecord("www.a.com.", A, "9.0.113.7"))
		})

		It("ends a chain of name servers at the nesting depth", func() {
			zone := make([]string, 0, 8)
			for i := range 8 {
				zone = append(zone, fmt.Sprintf("z%d.com. 3600 IN NS ns.z%d.com.", i, i+1))
			}

			servers.handlers[simulatedCom] = serving("com.", records(zone...))

			_, err := resolve("www.z0.com.", dns.TypeA)
			Expect(err).Should(MatchError(ContainSubstring("nesting depth of 5")))
		})

		It("refuses more concurrent recursions than allowed", func() {
			started, release := make(chan struct{}), make(chan struct{})
			first := make(chan error, 1)

			Expect(sut.slots).Should(HaveCap(maxRecursions))
			sut.slots = make(chan struct{}, 1)
			sut.timeout = time.Minute
			sut.exchange = func(ctx context.Context, query *dns.Msg, server net.IP) (*dns.Msg, error) {
				if server.String() == simulatedRoot && query.Question[0].Name == "www.example.com." {
					close(started)
					<-release
				}

				return servers.exchange(ctx, query, server)
			}

			go func() {
				_, err := resolve("www.example.com.", dns.TypeA)
				first <- err
			}()

			Eventually(started).Should(BeClosed())

			_, err := resolve("www.example.org.", dns.TypeA)
			Expect(err).Should(MatchError(errTooManyRecursions))

			close(release)
			Eventually(first).Should(Receive(Succeed()))
			Eventually(func() int { return len(sut.slots) }).Should(BeZero())

			// the refusal is not kept
			resolved("www.example.org.", dns.TypeA)
		})

		It("ends at the overall deadline", func() {
			sut.timeout = 10 * time.Millisecond
			sut.root = &delegation{zone: ".", servers: []nameServer{{name: "a.root-servers.net."}}}

			for i := range 50 {
				sut.root.servers[0].ips = append(sut.root.servers[0].ips, net.ParseIP(fmt.Sprintf("9.0.113.%d", i+1)))
			}

			asked := 0
			sut.exchange = func(ctx context.Context, _ *dns.Msg, _ net.IP) (*dns.Msg, error) {
				asked++

				<-ctx.Done()

				return nil, ctx.Err()
			}

			_, err := resolve("www.example.com.", dns.TypeA)
			Expect(err).Should(MatchError(ContainSubstring("overall deadline")))
			Expect(err).Should(MatchError(context.DeadlineExceeded))
			// half of the timeout for each
			Expect(asked).Should(BeNumerically("<=", 11))
		})
	})

	It("returns an error if the recursion panics", func() {
		sut.exchange = func(context.Context, *dns.Msg, net.IP) (*dns.Msg, error) {
			panic("simulated panic")
		}

		_, err := resolve("www.example.com.", dns.TypeA)
		Expect(err).Should(MatchError(ContainSubstring("panic occurred: simulated panic")))
	})

	Describe("lost replies", func() {
		It("are asked for again", func() {
			lost := false
			sut.exchange = func(ctx context.Context, query *dns.Msg, server net.IP) (*dns.Msg, error) {
				if server.String() == simulatedExampleCom && !lost {
					lost = true

					return nil, context.DeadlineExceeded
				}

				return servers.exchange(ctx, query, server)
			}

			Expect(resolved("www.example.com.", dns.TypeA)).Should(BeDNSRecord("www.example.com.", A, "9.0.113.1"))
		})

		It("are asked for only once more", func() {
			asked := 0
			sut.exchange = func(context.Context, *dns.Msg, net.IP) (*dns.Msg, error) {
				asked++

				return nil, context.DeadlineExceeded
			}

			_, err := resolve("www.example.com.", dns.TypeA)
			Expect(err).Should(MatchError(context.DeadlineExceeded))
			Expect(asked).Should(Equal(2))
		})
	})

	Describe("identical concurrent questions", func() {
		var (
			asked   atomic.Int32
			release chan struct{}
		)

		BeforeEach(func() {
			asked.Store(0)
			release = make(chan struct{})
			sut.timeout = time.Minute
			sut.exchange = func(ctx context.Context, query *dns.Msg, server net.IP) (*dns.Msg, error) {
				// the first query waits, so that the other questions arrive while it is open
				if asked.Add(1) == 1 {
					<-release
				}

				return servers.exchange(ctx, query, server)
			}
		})

		It("share one recursion, and each has its own response", func() {
			responses := make(chan *model.Response, 5)

			for range cap(responses) {
				go func() {
					defer GinkgoRecover()

					responses <- resolved("www.example.com.", dns.TypeA)
				}()
			}

			Consistently(asked.Load, "100ms").Should(BeNumerically("<=", 1))
			close(release)

			records := map[dns.RR]struct{}{}

			for range cap(responses) {
				var response *model.Response

				Eventually(responses).Should(Receive(&response))
				Expect(response).Should(BeDNSRecord("www.example.com.", A, "9.0.113.1"))

				records[response.Res.Answer[0]] = struct{}{}
			}

			Expect(records).Should(HaveLen(cap(responses)))
			Expect(asked.Load()).Should(BeNumerically("==", 3))
		})

		It("do not end for all when one caller gives up", func() {
			cancelled, cancel := context.WithCancel(ctx)
			first := make(chan error, 1)
			second := make(chan *model.Response, 1)

			go func() {
				_, err := sut.Resolve(cancelled, newRequest("www.example.com.", dns.Type(dns.TypeA)))
				first <- err
			}()

			Eventually(asked.Load).Should(BeNumerically("==", 1))

			go func() {
				defer GinkgoRecover()

				second <- resolved("www.example.com.", dns.TypeA)
			}()

			Consistently(second, "100ms").ShouldNot(Receive())
			cancel()
			Eventually(first).Should(Receive(MatchError(context.Canceled)))
			close(release)

			Eventually(second).Should(Receive(BeDNSRecord("www.example.com.", A, "9.0.113.1")))
			Expect(asked.Load()).Should(BeNumerically("==", 3))
		})
	})

	Describe("refused queries", func() {
		DescribeTable("are answered without asking a server",
			func(change func(query *dns.Msg)) {
				request := newRequest("www.example.com.", dns.Type(dns.TypeA))
				change(request.Req)

				response, err := sut.Resolve(ctx, request)
				Expect(err).Should(Succeed())
				Expect(response).Should(SatisfyAll(
					HaveNoAnswer(),
					HaveReturnCode(dns.RcodeRefused),
					HaveResponseType(model.ResponseTypeRESOLVED),
				))
				Expect(servers.asked).Should(BeEmpty())
			},
			Entry("RD clear", func(query *dns.Msg) { query.RecursionDesired = false }),
			Entry("class CH", func(query *dns.Msg) { query.Question[0].Qclass = dns.ClassCHAOS }),
			Entry("AXFR", func(query *dns.Msg) { query.Question[0].Qtype = dns.TypeAXFR }),
			Entry("IXFR", func(query *dns.Msg) { query.Question[0].Qtype = dns.TypeIXFR }),
		)
	})

	Describe("DNSSEC records", func() {
		const sigTail = " 300 20300101000000 20200101000000 12345 example.com. c2ln"

		var (
			alias = []string{
				"wild.example.com. 300 IN CNAME target.example.com.",
				"wild.example.com. 300 IN RRSIG CNAME 13 2" + sigTail,
			}
			target = []string{
				"target.example.com. 300 IN A 9.0.113.5",
				"target.example.com. 300 IN RRSIG A 13 3" + sigTail,
			}
			proof = []string{
				"target.example.com. 300 IN NSEC www.example.com. A RRSIG NSEC",
				"target.example.com. 300 IN RRSIG NSEC 13 3" + sigTail,
			}
		)

		BeforeEach(func() {
			servers.handlers[simulatedExampleCom] = func(query *dns.Msg) *dns.Msg {
				reply := new(dns.Msg)
				reply.SetReply(query)
				reply.Authoritative = true
				reply.SetEdns0(4096, true)

				if query.Question[0].Name == "wild.example.com." {
					reply.Answer = records(alias...)
					reply.Ns = records(append([]string{"example.com. 300 IN NS ns.example.com."}, proof...)...)
				} else {
					reply.Answer = records(target...)
				}

				return reply
			}
		})

		It("are kept with the proof of a wildcard expansion", func() {
			request := newRequest("wild.example.com.", dns.Type(dns.TypeA))
			request.Req.SetEdns0(4096, true)

			response, err := sut.Resolve(ctx, request)
			Expect(err).Should(Succeed())
			Expect(response.Res.Answer).Should(Equal(records(slices.Concat(alias, target)...)))
			Expect(response.Res.Ns).Should(Equal(records(proof...)))

			Expect(response.Res.Extra).Should(HaveLen(1))
			Expect(response.Res.IsEdns0().Do()).Should(BeTrue())
			Expect(response.Res.IsEdns0().UDPSize()).Should(BeNumerically("==", upstreamUDPBufferFloor))

			for _, query := range servers.queries {
				Expect(query.IsEdns0().Do()).Should(BeTrue())
			}
		})

		It("bring no OPT record to a client that sent none", func() {
			Expect(resolved("wild.example.com.", dns.TypeA).Res.IsEdns0()).Should(BeNil())
		})

		It("are found on the right side of a zone cut by the DNSSEC resolver", func() {
			// newKey returns a key of zone, and the function that signs a record with it
			newKey := func(zone string) (*dns.DNSKEY, func(rr dns.RR) []dns.RR) {
				key := &dns.DNSKEY{
					Hdr:   dns.RR_Header{Name: zone, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 300},
					Flags: 257, Protocol: 3, Algorithm: dns.ECDSAP256SHA256,
				}

				priv, err := key.Generate(256)
				for err == nil && key.KeyTag() == 0 { // RRSIG.Sign refuses key tag 0
					priv, err = key.Generate(256)
				}

				Expect(err).Should(Succeed())

				return key, func(rr dns.RR) []dns.RR {
					sig := &dns.RRSIG{
						Algorithm: key.Algorithm, KeyTag: key.KeyTag(), SignerName: zone,
						Inception:  uint32(time.Now().Add(-time.Hour).Unix()),
						Expiration: uint32(time.Now().Add(time.Hour).Unix()),
					}
					Expect(sig.Sign(priv.(crypto.Signer), []dns.RR{rr})).Should(Succeed())

					return []dns.RR{rr, sig}
				}
			}

			comKey, signedByCom := newKey("com.")
			exampleKey, signedByExample := newKey("example.com.")

			servers.handlers[simulatedCom] = serving("com.", slices.Concat(
				signedByCom(comKey),
				signedByCom(exampleKey.ToDS(dns.SHA256)),
				records(
					"example.com. 3600 IN NS ns.example.com.",
					"ns.example.com. 3600 IN A "+simulatedExampleCom,
				),
			))
			servers.handlers[simulatedExampleCom] = serving("example.com.", slices.Concat(
				signedByExample(exampleKey),
				signedByExample(records("www.example.com. 300 IN A 9.0.113.1")[0]),
			))

			cfg, err := config.WithDefaults[config.DNSSEC]()
			Expect(err).Should(Succeed())

			cfg.Validate = true
			cfg.TrustAnchors = []string{comKey.String()}

			validating, err := NewDNSSECResolver(ctx, cfg, config.ECS{}, sut)
			Expect(err).Should(Succeed())
			validating.Next(sut)

			response, err := validating.Resolve(ctx, newRequest("www.example.com.", dns.Type(dns.TypeA)))
			Expect(err).Should(Succeed())
			Expect(response).Should(BeDNSRecord("www.example.com.", A, "9.0.113.1"))
			Expect(response.Res.AuthenticatedData).Should(BeTrue())

			Expect(servers.asked).Should(ContainElements(
				simulatedCom+" com. DNSKEY",
				simulatedCom+" example.com. DS",
				simulatedExampleCom+" example.com. DNSKEY",
			))
			Expect(servers.asked).ShouldNot(ContainElement(simulatedExampleCom + " example.com. DS"))
		})
	})
})
