package mitm

import (
	"net"
	"testing"
	"time"
)

// startEchoServer returns the address of a UDP echo server that prepends
// "echo:" to every datagram. It stands in for the Albion game server.
func startEchoServer(t *testing.T) (string, func()) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen echo server: %v", err)
	}
	stop := func() { _ = conn.Close() }
	go func() {
		buf := make([]byte, 65535)
		for {
			n, raddr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			resp := make([]byte, 0, n+5)
			resp = append(resp, "echo:"...)
			resp = append(resp, buf[:n]...)
			if _, err := conn.WriteToUDP(resp, raddr); err != nil {
				return
			}
		}
	}()
	return conn.LocalAddr().String(), stop
}

// freeUDPAddr returns a loopback UDP address that was free a moment ago.
func freeUDPAddr(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("reserve udp port: %v", err)
	}
	addr := conn.LocalAddr().String()
	if err := conn.Close(); err != nil {
		t.Fatalf("close probe: %v", err)
	}
	return addr
}

// TestProxyRelaysServerResponsesToClient verifies the in-path relay: a client
// sending to the proxy gets the game server's reply back, so a redirected
// client keeps working even before DH rewriting (decryption) lands.
func TestProxyRelaysServerResponsesToClient(t *testing.T) {
	serverAddr, stop := startEchoServer(t)
	defer stop()

	listenAddr := freeUDPAddr(t)
	p, err := NewProxy(Config{
		Enabled:     true,
		ListenAddr:  listenAddr,
		ServerAddr:  serverAddr,
		LocalAddr:   "0.0.0.0:0",
		DHPPrimeHex: DefaultConfig().DHPPrimeHex,
		DHGenerator: 22,
	}, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}
	if err := p.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = p.Stop() }()

	client, err := net.Dial("udp", listenAddr)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer client.Close()
	if err := client.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}

	if _, err := client.Write([]byte("hello")); err != nil {
		t.Fatalf("write to proxy: %v", err)
	}
	buf := make([]byte, 1024)
	n, err := client.Read(buf)
	if err != nil {
		t.Fatalf("read relayed response: %v", err)
	}
	if got := string(buf[:n]); got != "echo:hello" {
		t.Fatalf("relayed = %q, want %q", got, "echo:hello")
	}
}
