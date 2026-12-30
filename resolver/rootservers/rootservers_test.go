package rootservers

import (
	"net"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

func TestRootServers(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "Root Servers Suite")
}

var _ = Describe("Generated root servers", func() {
	It("lists the 13 root servers with an IPv4 and an IPv6 address each", func() {
		servers := AllServers()
		Expect(servers).Should(HaveLen(13))

		for _, server := range servers {
			Expect(server.Name).Should(HaveSuffix(".ROOT-SERVERS.NET"))
			Expect(net.ParseIP(server.A).To4()).ShouldNot(BeNil(), server.Name)
			Expect(net.ParseIP(server.AAAA)).ShouldNot(BeNil(), server.Name)
			Expect(net.ParseIP(server.AAAA).To4()).Should(BeNil(), server.Name)
		}

		Expect(AllA()).Should(HaveLen(13))
		Expect(AllAAAA()).Should(HaveLen(13))
	})
})
