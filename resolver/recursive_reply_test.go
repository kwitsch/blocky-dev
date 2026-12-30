package resolver

import (
	"fmt"
	"slices"
	"time"

	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// records parses resource records in zone file format
func records(lines ...string) []dns.RR {
	GinkgoHelper()

	rrs := make([]dns.RR, 0, len(lines))

	for _, line := range lines {
		rr, err := dns.NewRR(line)
		Expect(err).Should(Succeed())

		rrs = append(rrs, rr)
	}

	return rrs
}

var _ = Describe("classifyReply", func() {
	const (
		soa     = "com. 900 IN SOA ns.com. hostmaster.com. 1 7200 900 1209600 900"
		sigTail = " 300 20300101000000 20200101000000 12345 example.com. c2ln"
	)

	var query, reply *dns.Msg

	// asked sets the query for name, and an authoritative reply without records to it
	asked := func(name string, qType uint16) {
		query = util.NewMsgWithQuestion(name, dns.Type(qType))
		reply = new(dns.Msg)
		reply.SetReply(query)
		reply.Authoritative = true
	}

	// classified returns what the reply says when the servers of com. were asked
	classified := func() replyResult { return classifyReply(query, reply, "com.") }

	BeforeEach(func() {
		asked("www.example.com.", dns.TypeA)
	})

	DescribeTable("takes no reply that is not usable",
		func(change func()) {
			reply.Answer = records("www.example.com. 300 IN A 192.0.2.1")
			change()

			result := classified()
			Expect(result.kind).Should(Equal(replyUnusable))
			Expect(result.reason).ShouldNot(BeEmpty())
			Expect(result.answer).Should(BeEmpty())
		},
		Entry("reply to another query", func() { reply.Id++ }),
		Entry("truncated", func() { reply.Truncated = true }),
		Entry("SERVFAIL", func() { reply.Rcode = dns.RcodeServerFailure }),
		Entry("REFUSED", func() { reply.Rcode = dns.RcodeRefused }),
		Entry("not authoritative", func() { reply.Authoritative = false }),
	)

	Describe("referral", func() {
		BeforeEach(func() {
			reply.Authoritative = false
			reply.Ns = records(
				"example.com. 3600 IN NS NS1.example.com.",
				"example.com. 3600 IN NS ns2.example.com.",
				"example.com. 3600 IN NS ns.example.org.",
			)
			reply.Extra = records(
				"ns1.example.com. 600 IN A 192.0.2.1",
				"ns1.example.com. 700 IN AAAA 2001:db8::1",
				"ns.example.org. 5 IN A 192.0.2.66",
				"other.example.com. 5 IN A 192.0.2.67",
			)
		})

		It("names the servers of the zone with the glue that the server is responsible for", func() {
			result := classified()
			Expect(result.kind).Should(Equal(replyReferral))
			Expect(result.referral.zone).Should(Equal("example.com."))
			Expect(result.referral.servers).Should(HaveLen(3))

			Expect(result.referral.servers[0].name).Should(Equal("ns1.example.com."))
			Expect(result.referral.servers[0].ips).Should(HaveLen(2))
			Expect(result.referral.servers[0].ips[0].String()).Should(Equal("192.0.2.1"))
			Expect(result.referral.servers[0].ips[1].String()).Should(Equal("2001:db8::1"))

			Expect(result.referral.servers[1].name).Should(Equal("ns2.example.com."))
			Expect(result.referral.servers[1].ips).Should(BeEmpty())

			Expect(result.referral.servers[2].name).Should(Equal("ns.example.org."))
			Expect(result.referral.servers[2].ips).Should(BeEmpty())
		})

		It("keeps a limited number of name servers and addresses", func() {
			reply.Ns, reply.Extra = nil, nil

			for i := range maxNameServers + 1 {
				reply.Ns = append(reply.Ns, records(fmt.Sprintf("example.com. 3600 IN NS ns%d.example.com.", i))...)
			}

			for i := range maxAddressesPerOwner + 1 {
				reply.Extra = append(reply.Extra, records(fmt.Sprintf("ns0.example.com. 600 IN A 192.0.2.%d", i+1))...)
			}

			servers := classified().referral.servers
			Expect(servers).Should(HaveLen(maxNameServers))
			Expect(servers[0].ips).Should(HaveLen(maxAddressesPerOwner))
		})

		It("lives as long as its shortest TTL", func() {
			expected := time.Now().Add(600 * time.Second)

			Expect(classified().referral.expires).Should(BeTemporally("~", expected, 10*time.Second))
		})

		It("lives as long as a TTL can be", func() {
			reply.Ns = records("example.com. 4294967295 IN NS ns.example.org.")
			expected := time.Now().Add(maxRecordTTL * time.Second)

			Expect(classified().referral.expires).Should(BeTemporally("~", expected, 10*time.Second))
		})

		It("is over at once with TTL 0", func() {
			reply.Ns = records("example.com. 0 IN NS ns.example.org.")

			Expect(classified().referral.expires).Should(BeTemporally("<=", time.Now()))
		})

		DescribeTable("is not followed to a zone that is not on the way to the name",
			func(owner string) {
				reply.Ns = records(owner + " 3600 IN NS ns.example.org.")

				Expect(classified().kind).Should(Equal(replyUnusable))
			},
			Entry("upward", "."),
			Entry("the same zone", "com."),
			Entry("another zone", "org."),
			Entry("a sibling", "example2.com."),
			Entry("below the name", "a.www.example.com."),
		)

		It("is not followed to the child side of the zone cut for a DS query", func() {
			asked("example.com.", dns.TypeDS)
			reply.Authoritative = false
			reply.Ns = records("example.com. 3600 IN NS ns.example.org.")

			Expect(classified().kind).Should(Equal(replyUnusable))
		})

		It("is followed to a zone above the name for a DS query", func() {
			asked("sub.example.com.", dns.TypeDS)
			reply.Authoritative = false
			reply.Ns = records("example.com. 3600 IN NS ns.example.org.")

			Expect(classified().kind).Should(Equal(replyReferral))
		})
	})

	Describe("answer", func() {
		It("keeps the RRset of the question and its signatures", func() {
			wanted := records(
				"WWW.example.com. 300 IN A 192.0.2.1",
				"www.example.com. 300 IN A 192.0.2.2",
				"www.example.com. 300 IN RRSIG A 13 3"+sigTail,
			)
			reply.Answer = slices.Concat(wanted, records(
				"www.example.com. 300 IN RRSIG AAAA 13 3"+sigTail,
				"www.example.com. 300 IN TXT \"other type\"",
				"mail.example.com. 300 IN A 192.0.2.3",
			))

			result := classified()
			Expect(result.kind).Should(Equal(replyAnswer))
			Expect(result.answer).Should(Equal(wanted))
		})

		It("keeps every record of the name for ANY", func() {
			asked("www.example.com.", dns.TypeANY)
			reply.Answer = records(
				"www.example.com. 300 IN A 192.0.2.1",
				"www.example.com. 300 IN TXT \"text\"",
				"mail.example.com. 300 IN A 192.0.2.3",
			)

			result := classified()
			Expect(result.kind).Should(Equal(replyAnswer))
			Expect(result.answer).Should(HaveLen(2))
		})

		It("keeps only authority records of the zone", func() {
			reply.Answer = records("www.example.com. 300 IN A 192.0.2.1")
			reply.Ns = records("example.com. 300 IN NS ns.example.org.", "org. 300 IN NS ns.evil.org.")

			Expect(classified().ns).Should(Equal(records("example.com. 300 IN NS ns.example.org.")))
		})

		It("is what a query for CNAME gets, with the DNAME that the record comes from", func() {
			asked("www.old.com.", dns.TypeCNAME)
			reply.Answer = records("old.com. 300 IN DNAME example.com.", "www.old.com. 0 IN CNAME www.example.com.")

			result := classified()
			Expect(result.kind).Should(Equal(replyAnswer))
			Expect(result.answer).Should(HaveLen(2))
		})
	})

	Describe("alias", func() {
		It("names its target and leaves out the records of the target", func() {
			alias := records("www.example.com. 300 IN CNAME web.example.org.")
			reply.Answer = slices.Concat(alias, records("web.example.org. 300 IN A 192.0.2.66"))

			result := classified()
			Expect(result.kind).Should(Equal(replyAlias))
			Expect(result.target).Should(Equal("web.example.org."))
			Expect(result.answer).Should(Equal(alias))
		})

		It("is an alias also if its target does not exist", func() {
			reply.Rcode = dns.RcodeNameError
			reply.Answer = records("www.example.com. 300 IN CNAME gone.example.com.")

			Expect(classified().kind).Should(Equal(replyAlias))
		})

		It("keeps the DNAME record of the zone that it comes from", func() {
			asked("www.old.com.", dns.TypeA)
			reply.Answer = records(
				"com. 300 IN DNAME evil.org.",
				"old.com. 300 IN DNAME example.com.",
				"org. 300 IN DNAME evil.org.",
				"www.old.com. 0 IN CNAME www.example.com.",
			)

			result := classifyReply(query, reply, "old.com.")
			Expect(result.kind).Should(Equal(replyAlias))
			Expect(result.answer).Should(Equal(records(
				"old.com. 300 IN DNAME example.com.",
				"www.old.com. 0 IN CNAME www.example.com.",
			)))
		})
	})

	Describe("no answer", func() {
		BeforeEach(func() {
			reply.Ns = records(soa)
		})

		It("is a name error with NXDOMAIN", func() {
			reply.Rcode = dns.RcodeNameError

			result := classified()
			Expect(result.kind).Should(Equal(replyNameError))
			Expect(result.rcode).Should(Equal(dns.RcodeNameError))
			Expect(result.ns).Should(Equal(records(soa)))
		})

		It("is a name error with YXDOMAIN, with the DNAME record", func() {
			reply.Rcode = dns.RcodeYXDomain
			reply.Answer = records("example.com. 300 IN DNAME example.org.")

			result := classified()
			Expect(result.kind).Should(Equal(replyNameError))
			Expect(result.answer).Should(HaveLen(1))
		})

		It("is no data otherwise", func() {
			result := classified()
			Expect(result.kind).Should(Equal(replyNoData))
			Expect(result.rcode).Should(Equal(dns.RcodeSuccess))
			Expect(result.ns).Should(Equal(records(soa)))
		})

		It("is no data also with the NS RRset of a zone below", func() {
			reply.Ns = append(reply.Ns, records("example.com. 300 IN NS ns.example.org.")...)

			Expect(classified().kind).Should(Equal(replyNoData))
		})
	})

	It("finds the records that prove a denial", func() {
		proof := records(
			"*.example.com. 300 IN NSEC www.example.com. A RRSIG NSEC",
			"*.example.com. 300 IN RRSIG NSEC 13 2"+sigTail,
		)
		others := records(soa, "example.com. 300 IN RRSIG SOA 13 2"+sigTail)

		Expect(denialRecords(slices.Concat(others, proof))).Should(Equal(proof))
	})
})
