package capture

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// ServePCAP accepts PCAP-over-TCP streams, such as PCAPdroid's TCP Exporter,
// and forwards Albion UDP payloads to handler. Only private-network peers are
// accepted because the stream is unauthenticated. Ports is a comma-separated
// list of UDP ports to accept (default "5055,5056").
func ServePCAP(ctx context.Context, listener net.Listener, handler PacketHandler, reportError func(error), ports ...string) error {
	portSet := defaultPortSet()
	if len(ports) > 0 && ports[0] != "" {
		portSet = ParsePortSet(ports[0])
	}

	stopListener := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stopListener()

	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("accept mobile PCAP connection: %w", err)
		}
		if !privatePeer(conn.RemoteAddr()) {
			_ = conn.Close()
			continue
		}

		stopConn := context.AfterFunc(ctx, func() { _ = conn.Close() })
		err = readPCAPStream(conn, handler, portSet)
		stopConn()
		_ = conn.Close()
		if err != nil && ctx.Err() == nil {
			if reportError != nil {
				reportError(fmt.Errorf("read mobile PCAP stream: %w", err))
			}
		}
		if ctx.Err() != nil {
			return nil
		}
	}
}

// defaultPortSet returns the default set of Albion UDP ports (5055, 5056).
func defaultPortSet() map[int]bool {
	return ParsePortSet(AlbionPorts)
}

// ParsePortSet parses a comma-separated port string into a set of port numbers.
func ParsePortSet(s string) map[int]bool {
	set := make(map[int]bool)
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil || p < 1 || p > 65535 {
			continue
		}
		set[p] = true
	}
	return set
}

// BuildUDPPortFilter builds a pcap BPF filter capturing UDP on any of the
// given ports, e.g. "udp port 5055 or udp port 5056".
func BuildUDPPortFilter(ports string) string {
	set := ParsePortSet(ports)
	// Sort for deterministic output.
	var nums []int
	for p := range set {
		nums = append(nums, p)
	}
	for i := 0; i < len(nums); i++ {
		for j := i + 1; j < len(nums); j++ {
			if nums[j] < nums[i] {
				nums[i], nums[j] = nums[j], nums[i]
			}
		}
	}
	parts := make([]string, len(nums))
	for i, p := range nums {
		parts[i] = fmt.Sprintf("udp port %d", p)
	}
	return strings.Join(parts, " or ")
}

func privatePeer(addr net.Addr) bool {
	tcpAddr, ok := addr.(*net.TCPAddr)
	if !ok {
		return false
	}
	ip, ok := netip.AddrFromSlice(tcpAddr.IP)
	return ok && ip.Unmap().IsPrivate()
}

func readPCAPStream(source io.Reader, handler PacketHandler, portSet map[int]bool) error {
	reader, err := pcapgo.NewReader(source)
	if err != nil {
		return fmt.Errorf("read PCAP header: %w", err)
	}
	for {
		data, _, err := reader.ReadPacketData()
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		packet := gopacket.NewPacket(data, reader.LinkType(), gopacket.Default)
		udpLayer := packet.Layer(layers.LayerTypeUDP)
		if udpLayer == nil {
			continue
		}
		udp, ok := udpLayer.(*layers.UDP)
		if !ok || len(udp.Payload) == 0 {
			continue
		}
		if !portSet[int(udp.SrcPort)] && !portSet[int(udp.DstPort)] {
			continue
		}
		// Direction: if the destination is an Albion port, it's client->server;
		// if the source is an Albion port, it's server->client.
		serverToClient := false
		if IsAlbionPort(uint16(udp.SrcPort)) && !IsAlbionPort(uint16(udp.DstPort)) {
			serverToClient = true
		}
		handler(udp.Payload, serverToClient)
	}
}
