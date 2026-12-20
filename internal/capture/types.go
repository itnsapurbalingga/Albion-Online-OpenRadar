package capture

import "time"

const (
	// AlbionPort is the primary Albion game UDP port (default 5056).
	AlbionPort = 5056
	// AlbionPorts are the Albion game UDP ports captured by default
	// (5055 client->server, 5056 server->client).
	AlbionPorts = "5055,5056"
	SnapLen     = 65536
	Promiscuous = false
	ReadTimeout = 100 * time.Millisecond
)

// PacketHandler is invoked for each captured Albion UDP payload. serverToClient
// is true when the packet flows from the game server to the client (source port
// is an Albion port), false for client->server (destination port is an Albion
// port). Direction is needed by the MITM proxy to apply the correct decryption
// session and to extract the XorCode from server->client KeySync events.
type PacketHandler func(payload []byte, serverToClient bool)

// IsAlbionPort reports whether p is one of the Albion game UDP ports (5055 or 5056).
func IsAlbionPort(p uint16) bool {
	return p == 5055 || p == 5056
}

// SyntheticTunInterfaceName is the name of the synthetic Android TUN
// interface (see pcap_android.go).
const SyntheticTunInterfaceName = "tun0"

// NetworkInterface describes one capturable interface. On desktop it comes
// from libpcap enumeration; on Android a single synthetic entry represents
// the local VPN tunnel.
type NetworkInterface struct {
	Name        string
	Description string
	Address     string
	Device      string
}
