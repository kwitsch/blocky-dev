// Package rootservers holds the names and addresses of the DNS root servers, where recursive
// resolution starts.
//
// dnsroot generates the list from the root hints file of InterNIC, which it downloads. The generated
// file is committed, and `make generate` leaves it as it is: its content depends on the date and on
// the network. Refresh it with `go generate ./resolver/rootservers`.
package rootservers

//go:generate go tool dnsroot
