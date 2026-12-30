package resolver

import (
	"net"
	"time"
)

// maxDelegationTTL is the longest time that a delegation is used
const maxDelegationTTL = 24 * time.Hour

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
