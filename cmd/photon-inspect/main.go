// Command photon-inspect is a read-only, passive UDP Photon packet
// structure inspector. It captures your own Albion traffic on UDP ports
// (default 5055 and 5056) and reports the Photon packet/command/message/event
// structure.
//
// CRITICAL LIMITATION: this tool CANNOT recover player positions.
//
// Player positions are protected by two encryption layers (see
// docs/technical/PLAYER_POSITIONS_MITM.md):
//
//   Layer 1 — Photon AES-256-CBC on all Albion UDP traffic.
//   Layer 2 — an 8-byte XorCode (arrives via KeySync event 602) XOR-wraps
//             positions in events 29 (NewCharacter) and 3 (Move).
//
// Both the AES key (derived from a Diffie-Hellman exchange) and the XorCode
// never appear decrypted on the wire. A passive pcap listener therefore sees
// only encrypted payloads. Decrypting positions requires the Photon MITM
// proxy (internal/mitm), which the project builds; run the radar with MITM
// enabled and feed it traffic from pcap or a PCAPdroid TCP relay. This
// inspector is read-only and does not perform decryption or MITM.
//
// This inspector reports outer structure only (packet length, command types,
// message types, event codes where visible). Payloads remain encrypted.

package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"

	"github.com/nospy/albion-openradar/internal/capture"
)

// Photon constants mirror internal/photon/packet.go so the inspector stays
// consistent with the project's parser.
const (
	photonHeaderLength   = 12
	commandHeaderLength  = 12
	fragmentHeaderLength = 20

	cmdDisconnect     = byte(4)
	cmdSendReliable   = byte(6)
	cmdSendUnreliable = byte(7)
	cmdSendFragment   = byte(8)

	msgRequest     = byte(2)
	msgResponse    = byte(3)
	msgEvent       = byte(4)
	msgResponseAlt = byte(7)
	msgEncrypted   = byte(131)
)

const (
	albionPorts = "5055,5056"
	snapLen     = 65535
	readTimeout = 100 * time.Millisecond
	promiscuous = true
)

// eventCode names for the codes this inspector most often surfaces.
// Event codes are single bytes on the wire (0-255), so the map is keyed by
// int for readability but only values <= 255 can appear.
var eventCodeName = map[int]string{
	1:   "Leave",
	2:   "JoinFinished",
	3:   "Move",
	4:   "Teleport",
	6:   "HealthUpdate",
	7:   "HealthUpdates",
	29:  "NewCharacter",
	60:  "HarvestCancel",
	61:  "HarvestFinished",
	90:  "CharacterEquipmentChanged",
	123: "NewMob",
}

// inspectionResult is one JSON line emitted per captured packet.
type inspectionResult struct {
	Timestamp  string         `json:"ts"`
	Src        string         `json:"src"`
	Dst        string         `json:"dst"`
	PacketLen  int            `json:"packet_len"`
	PayloadLen int            `json:"payload_len"`
	Encrypted  bool           `json:"encrypted"`
	Photon     *photonSummary `json:"photon,omitempty"`
}

// photonSummary is the decoded outer Photon structure.
type photonSummary struct {
	Flags        byte         `json:"flags"`
	CommandCount int          `json:"command_count"`
	Commands     []cmdSummary `json:"commands,omitempty"`
}

type cmdSummary struct {
	CmdType    byte   `json:"cmd_type"`
	ChannelID  byte   `json:"channel_id"`
	CmdLen     int    `json:"cmd_len"`
	MsgType    byte   `json:"msg_type,omitempty"`
	MsgTypeStr string `json:"msg_type_str,omitempty"`
	Encrypted  bool   `json:"encrypted,omitempty"`
	EventCode  *byte  `json:"event_code,omitempty"`
	EventName  string `json:"event_name,omitempty"`
	OpCode     *byte  `json:"op_code,omitempty"`
}

func msgTypeName(t byte) string {
	switch t {
	case msgRequest:
		return "request"
	case msgResponse:
		return "response"
	case msgEvent:
		return "event"
	case msgResponseAlt:
		return "response_alt"
	case msgEncrypted:
		return "encrypted"
	default:
		return fmt.Sprintf("unknown(%d)", t)
	}
}

// parsePhoton decodes the outer Photon packet structure from a UDP payload.
// It never attempts to decrypt payloads.
func parsePhoton(payload []byte) (*photonSummary, error) {
	if len(payload) < photonHeaderLength {
		return nil, fmt.Errorf("payload shorter than photon header: %d", len(payload))
	}

	ps := &photonSummary{}

	offset := 2 // skip peerId
	ps.Flags = payload[offset]
	offset++
	ps.CommandCount = int(payload[offset])
	offset++
	offset += 8 // skip timestamp + challenge

	if ps.Flags == 1 {
		// Fully encrypted Photon packet; no commands readable.
		return ps, nil
	}

	for i := 0; i < ps.CommandCount; i++ {
		cs, next, ok := handleCommand(payload, offset)
		if !ok {
			break
		}
		ps.Commands = append(ps.Commands, *cs)
		offset = next
	}
	return ps, nil
}

func handleCommand(src []byte, offset int) (*cmdSummary, int, bool) {
	cs := &cmdSummary{}
	if !available(src, offset, commandHeaderLength) {
		return cs, offset, false
	}
	cs.CmdType = src[offset]
	offset += 4 // cmdType, channelId, commandFlags, reserved
	cs.ChannelID = src[offset-3]
	cmdLen := int(binary.BigEndian.Uint32(src[offset:]))
	offset += 4
	offset += 4 // reliableSequenceNumber
	cmdLen -= commandHeaderLength
	cs.CmdLen = cmdLen
	if cmdLen < 0 || !available(src, offset, cmdLen) {
		return cs, offset, false
	}

	switch cs.CmdType {
	case cmdDisconnect:
		return cs, offset + cmdLen, true
	case cmdSendUnreliable:
		if cmdLen < 4 {
			return cs, offset + cmdLen, false
		}
		offset += 4
		cmdLen -= 4
		fallthrough
	case cmdSendReliable:
		return handleSendReliable(src, offset, cmdLen, cs)
	case cmdSendFragment:
		return handleSendFragment(src, offset, cmdLen, cs)
	default:
		return cs, offset + cmdLen, true
	}
}

func handleSendReliable(src []byte, offset, cmdLen int, cs *cmdSummary) (*cmdSummary, int, bool) {
	if cmdLen < 2 || !available(src, offset, cmdLen) {
		return cs, offset + cmdLen, true
	}
	offset++ // signalByte
	cs.MsgType = src[offset]
	offset++
	cs.MsgTypeStr = msgTypeName(cs.MsgType)
	cmdLen -= 2

	if !available(src, offset, cmdLen) {
		return cs, offset + cmdLen, true
	}

	if cs.MsgType == msgEncrypted {
		cs.Encrypted = true
		return cs, offset + cmdLen, true
	}

	data := src[offset : offset+cmdLen]
	offset += cmdLen

	switch cs.MsgType {
	case msgEvent:
		if len(data) > 0 {
			ec := data[0]
			cs.EventCode = &ec
			if name, ok := eventCodeName[int(ec)]; ok {
				cs.EventName = name
			}
		}
	case msgRequest:
		if len(data) > 0 {
			oc := data[0]
			cs.OpCode = &oc
		}
	case msgResponse, msgResponseAlt:
		if len(data) > 0 {
			oc := data[0]
			cs.OpCode = &oc
		}
	}
	return cs, offset, true
}

func handleSendFragment(src []byte, offset, cmdLen int, cs *cmdSummary) (*cmdSummary, int, bool) {
	if cmdLen < fragmentHeaderLength || !available(src, offset, fragmentHeaderLength) {
		return cs, offset + cmdLen, true
	}
	offset += 4 // startSeq
	cmdLen -= 4
	offset += 4 // fragmentCount
	cmdLen -= 4
	offset += 4 // fragmentNumber
	cmdLen -= 4
	offset += 4 // totalLen
	cmdLen -= 4
	offset += 4 // fragOffset
	cmdLen -= 4
	fragLen := cmdLen
	if fragLen < 0 || !available(src, offset, fragLen) {
		return cs, offset + fragLen, true
	}
	offset += fragLen
	return cs, offset, true
}

func available(src []byte, offset, count int) bool {
	return count >= 0 && offset >= 0 && len(src)-offset >= count
}

func main() {
	ifaceName := flag.String("i", "", "interface name (e.g. eth0, wlan0). If empty, lists interfaces and exits.")
	list := flag.Bool("list", false, "list available interfaces and exit")
	jsonOut := flag.Bool("json", false, "emit JSON lines instead of human-readable output")
	ports := flag.String("ports", capture.AlbionPorts, "comma-separated UDP ports to capture (default 5055,5056)")
	relay := flag.String("relay", "", "TCP listen address for PCAP-over-TCP relay (e.g. :5057), e.g. from PCAPdroid TCP Exporter")
	flag.Parse()

	var enc *json.Encoder

	devices, err := pcap.FindAllDevs()
	if err != nil {
		log.Fatalf("list devices: %v", err)
	}
	if len(devices) == 0 {
		log.Fatal("no pcap devices found")
	}

	if *list || *ifaceName == "" {
		fmt.Printf("Available interfaces (UDP %s capture):\n", *ports)
		for _, d := range devices {
			var addrs []string
			for _, a := range d.Addresses {
				if ip4 := a.IP.To4(); ip4 != nil {
					addrs = append(addrs, ip4.String())
				}
			}
			fmt.Printf("  %-20s %s  %v\n", d.Name, d.Description, addrs)
		}
		if *ifaceName == "" {
			os.Exit(0)
		}
	}

	_ = capture.ParsePortSet(*ports)

	// report prints one inspected packet to stdout.
	report := func(src, dst net.UDPAddr, pkt []byte) {
		photon, err := parsePhoton(pkt)
		res := inspectionResult{
			Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
			Src:        src.String(),
			Dst:        dst.String(),
			PacketLen:  len(pkt),
			PayloadLen: len(pkt),
			Photon:     photon,
		}
		if err != nil {
			res.Encrypted = true
		}
		if *jsonOut {
			_ = enc.Encode(res)
		} else {
			fmt.Printf("%s %s -> %s payload=%d", res.Timestamp, res.Src, res.Dst, res.PayloadLen)
			if photon != nil {
				fmt.Printf(" flags=%d cmds=%d", photon.Flags, photon.CommandCount)
				for _, c := range photon.Commands {
					fmt.Printf(" cmd=%d ch=%d msg=%s", c.CmdType, c.ChannelID, c.MsgTypeStr)
					if c.Encrypted {
						fmt.Printf(" encrypted")
					}
					if c.EventCode != nil {
						fmt.Printf(" event=%d(%s)", *c.EventCode, c.EventName)
					}
					if c.OpCode != nil {
						fmt.Printf(" op=%d", *c.OpCode)
					}
				}
			}
			fmt.Println()
		}
	}

	if *relay != "" {
		// Relay mode: accept PCAP-over-TCP streams (e.g. PCAPdroid TCP Exporter)
		// and inspect each captured Albion UDP payload.
		ln, err := net.Listen("tcp", *relay)
		if err != nil {
			log.Fatalf("listen on %q: %v", *relay, err)
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		enc = json.NewEncoder(os.Stdout)
		fmt.Fprintf(os.Stderr, "[photon-inspect] relay listening on %s (Ctrl+C to stop)\n", *relay)
		fmt.Fprintln(os.Stderr, "[photon-inspect] NOTE: payloads are AES-encrypted; player positions are NOT recoverable.")

		if err := capture.ServePCAP(ctx, ln, func(payload []byte, serverToClient bool) {
			// ServePCAP already hands us the UDP payload only; we don't have
			// IPs/ports here, so report with placeholder endpoints.
			report(net.UDPAddr{}, net.UDPAddr{}, payload)
		}, nil); err != nil && ctx.Err() == nil {
			log.Fatalf("relay error: %v", err)
		}
		fmt.Fprintln(os.Stderr, "\n[photon-inspect] relay stopped")
		return
	}

	var target *pcap.Interface
	for i := range devices {
		if devices[i].Name == *ifaceName {
			target = &devices[i]
			break
		}
	}
	if target == nil {
		log.Fatalf("interface %q not found", *ifaceName)
	}

	handle, err := pcap.OpenLive(target.Name, capture.SnapLen, capture.Promiscuous, capture.ReadTimeout)
	if err != nil {
		log.Fatalf("open device %q: %v", target.Name, err)
	}
	defer handle.Close()

	if err := handle.SetBPFFilter(capture.BuildUDPPortFilter(*ports)); err != nil {
		log.Fatalf("set BPF filter: %v", err)
	}

	source := gopacket.NewPacketSource(handle, handle.LinkType())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	enc = json.NewEncoder(os.Stdout)
	fmt.Fprintf(os.Stderr, "[photon-inspect] listening on %s udp/%s (Ctrl+C to stop)\n", target.Name, *ports)
	fmt.Fprintln(os.Stderr, "[photon-inspect] NOTE: payloads are AES-encrypted; player positions are NOT recoverable.")

	for {
		select {
		case <-ctx.Done():
			fmt.Fprintln(os.Stderr, "\n[photon-inspect] stopped")
			return
		case pkt, ok := <-source.Packets():
			if !ok {
				return
			}
			udpLayer := pkt.Layer(layers.LayerTypeUDP)
			if udpLayer == nil {
				continue
			}
			udp, _ := udpLayer.(*layers.UDP)
			if udp == nil || len(udp.Payload) == 0 {
				continue
			}

			// Source/destination IPs live on the network layer (IPv4/IPv6).
			var srcIP, dstIP net.IP
			if ip4 := pkt.Layer(layers.LayerTypeIPv4); ip4 != nil {
				ip4p, _ := ip4.(*layers.IPv4)
				srcIP = ip4p.SrcIP
				dstIP = ip4p.DstIP
			} else if ip6 := pkt.Layer(layers.LayerTypeIPv6); ip6 != nil {
				ip6p, _ := ip6.(*layers.IPv6)
				srcIP = ip6p.SrcIP
				dstIP = ip6p.DstIP
			}

			src := net.UDPAddr{IP: srcIP, Port: int(udp.SrcPort)}
			dst := net.UDPAddr{IP: dstIP, Port: int(udp.DstPort)}

			report(src, dst, udp.Payload)
		}
	}
}
