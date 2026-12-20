package mitm

// Config holds the configuration for the Photon MITM proxy.
//
// The MITM proxy is disabled by default (Enabled = false), matching the
// project's decision to remain a passive pcap radar. Enable it only when
// running in a controlled environment where the game client's UDP traffic can
// be routed through this proxy.
type Config struct {
	// Enabled switches the MITM proxy on. When false, the proxy is a no-op
	// and all packets flow through the normal passive capture path.
	Enabled bool

	// ListenAddr is the UDP address the proxy binds to. The Albion client
	// must be pointed at this address instead of the real game server.
	ListenAddr string

	// ServerAddr is the real Albion game server UDP address. The proxy
	// forwards decrypted/re-encrypted traffic to this address.
	ServerAddr string

	// LocalAddr is the local bind address for the proxy's upstream
	// connection to the game server.
	LocalAddr string

	// DHPPrimeHex is the Diffie-Hellman prime as a hex string.
	// Oakley 768-bit (RFC 2409 group 2).
	DHPPrimeHex string

	// DHGenerator is the Diffie-Hellman generator (22 for Oakley 768-bit).
	DHGenerator int
}

// DefaultConfig returns a configuration with the MITM proxy disabled and the
// standard Oakley 768-bit DH parameters.
func DefaultConfig() Config {
	return Config{
		Enabled:     false,
		ListenAddr:  "0.0.0.0:5056",
		ServerAddr:  "",
		LocalAddr:   "0.0.0.0:0",
		DHPPrimeHex: "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6D25A00D5683D342F7029B2ECFE4875657E7D25E3AD46E7DEC2AC802F6F2D81D9C7AC34A0169E95E4B5B9C5BD1C864CE4D59C57E8FB4D6CED38AEBEC1905AA961EF324CD6E5BF11C0A50EB8D0C6C3E5997A8DD0C6B97EF0D0F0B887082A9C7E6C8C3E1F2B7D5F4F0C1E91E72C2AF34A0C4E3C7E2E3C4A8C2E",
		DHGenerator: 22,
	}
}
