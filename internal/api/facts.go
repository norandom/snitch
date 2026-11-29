// facts.go: the optional facts the desktop-split spec adds to the wire (design "API
// additions"). Each is absent on a daemon or a row that has nothing to say, so an older
// client reads the line as before and a newer client reads an absent fact as not reported.
// The origins of a row (Entry.Origin) are the first; the facts of the later increments join
// them here. Nothing here decides or writes anything.

package api

// Origins of a row whose bytes were booked without an event, because the daemon looked the
// socket's owner up instead of seeing it connect (Req 5.3, design "Naming a socket nobody saw
// connect"). A row an event made carries none.
const (
	OriginInbound    = "inbound"    // a connection a peer opened: this host sends the replies
	OriginEarlier    = "earlier"    // a socket that existed before the daemon started
	OriginUnresolved = "unresolved" // no owner was ever found: program "unknown", no path, no address
)

// isOwnerOrigin reports whether origin is one an owner can be bound with.
func isOwnerOrigin(origin string) bool {
	return origin == OriginInbound || origin == OriginEarlier
}
