package capture

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// ServePCAP accepts PCAP-over-TCP streams, such as PCAPdroid's TCP Exporter,
// and forwards Albion UDP payloads to handler. Only private-network peers are
// accepted because the stream is unauthenticated.
func ServePCAP(ctx context.Context, listener net.Listener, handler PacketHandler, reportError func(error)) error {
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
		err = readPCAPStream(conn, handler)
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

func privatePeer(addr net.Addr) bool {
	tcpAddr, ok := addr.(*net.TCPAddr)
	if !ok {
		return false
	}
	ip, ok := netip.AddrFromSlice(tcpAddr.IP)
	return ok && ip.Unmap().IsPrivate()
}

// maxMobilePCAPSnapLen bounds the capture length declared by an untrusted PCAP
// stream. A manipulated global header can otherwise advertise a huge snaplen,
// which pcapgo then uses to size per-packet allocations and crash the process.
const maxMobilePCAPSnapLen = 65536

func readPCAPStream(source io.Reader, handler PacketHandler) error {
	reader, err := pcapgo.NewReader(source)
	if err != nil {
		return fmt.Errorf("read PCAP header: %w", err)
	}
	if snap := reader.Snaplen(); snap == 0 || snap > maxMobilePCAPSnapLen {
		return fmt.Errorf("invalid PCAP snap length: %d (max %d)", snap, maxMobilePCAPSnapLen)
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
		if !ok || (udp.SrcPort != AlbionPort && udp.DstPort != AlbionPort) || len(udp.Payload) == 0 {
			continue
		}
		handler(udp.Payload)
	}
}
