package fixture

import "net"

// Static fixture; never built or run.
func probe() {
	_, _ = net.Dial("tcp", "192.0.2.10:443")
}
