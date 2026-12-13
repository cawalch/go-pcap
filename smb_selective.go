package pcap

import (
	"bytes"
	"fmt"
)

const smbSelectivePrefixBytes = 12

var (
	smb1Magic         = []byte{0xff, 'S', 'M', 'B'}
	smb3CompressMagic = []byte{0xfc, 'S', 'M', 'B'}
	httpConnectPrefix = []byte("CONNECT ")
	proxyV1Prefix     = []byte("PROXY ")
	proxyV2Prefix     = []byte("\r\n\r\n\x00\r\nQUIT\n")
)

func hasSMBMagic(b []byte) bool {
	return bytes.HasPrefix(b, smb2Magic) ||
		bytes.HasPrefix(b, smb3TransformMagic) ||
		bytes.HasPrefix(b, smb1Magic) ||
		bytes.HasPrefix(b, smb3CompressMagic)
}

func hasSMBOpeningPrefix(prefix []byte) bool {
	if len(prefix) < 3 {
		return false
	}
	// Explicit proxy tunnels unwrapped by proxyStream (HTTP CONNECT, SOCKS5)
	// and PROXY protocol v1/v2 prefaces.
	if bytes.HasPrefix(prefix, httpConnectPrefix) ||
		(prefix[0] == 5 && prefix[1] >= 1 && prefix[1] <= 16) ||
		bytes.HasPrefix(prefix, proxyV1Prefix) ||
		bytes.HasPrefix(prefix, proxyV2Prefix) {
		return true
	}
	if len(prefix) < 4 {
		return false
	}
	switch prefix[0] {
	case 0x85:
		// NetBIOS Session Keep-Alive (4-byte header, zero payload).
		return prefix[1] == 0 && prefix[2] == 0 && prefix[3] == 0
	case 0x00:
		// NetBIOS Session Message: 4-byte header followed by SMB1/2/3 magic.
		return len(prefix) >= 8 && hasSMBMagic(prefix[4:])
	default:
		// Bare SMB2 or SMB3 transform header without NetBIOS framing.
		return bytes.HasPrefix(prefix, smb2Magic) || bytes.HasPrefix(prefix, smb3TransformMagic)
	}
}

// Defer TCP payload reads until an opening's client or server direction begins
// with an SMB, NetBIOS keep-alive, or proxy prefix. Existing flow, segment, and
// read limits bound the scan.
type smbSelectivePayloads struct {
	budget   scanReadBudget
	openings [][2][]httpSelectivePayloadRef
}

func (p *smbSelectivePayloads) read(source ipFrameSource, ref *httpSelectivePayloadRef, offset int, dst []byte) error {
	if source.reader == nil {
		start := ref.offset + int64(offset)
		copy(dst, source.data[start:start+int64(len(dst))])
		return nil
	}
	n := copy(dst, ref.prefix[min(offset, len(ref.prefix)):])
	return readExactAt(&p.budget, dst[n:], ref.offset+int64(offset+n), source.capture.fileSize)
}

func (p *smbSelectivePayloads) matchesDirection(source ipFrameSource, refs []httpSelectivePayloadRef, segments []TCPSegmentInput) (bool, error) {
	if len(segments) == 0 {
		return false, nil
	}
	var inline [8]int
	lengths := inline[:min(len(segments), len(inline))]
	if len(segments) > len(inline) {
		lengths = make([]int, len(segments))
	}
	for i := range refs {
		lengths[i] = refs[i].length
	}
	var buf [smbSelectivePrefixBytes]byte
	var readErr error
	end, gapped := 0, false
	_, _, err := assembleTCPRanges(segments, lengths, smbSelectivePrefixBytes, func(i, limit int, seq uint32, gap bool) {
		gapped = gapped || gap
		if gapped || readErr != nil {
			return
		}
		start := segments[i].Seq
		if segments[i].Flags&TCPFlagSYN != 0 {
			start++
		}
		readErr = p.read(source, &refs[i], int(seq-start), buf[end:limit])
		end = limit
	})
	if err != nil {
		return false, err
	}
	return readErr == nil && hasSMBOpeningPrefix(buf[:end]), readErr
}

func (p *smbSelectivePayloads) matchesOpening(source ipFrameSource, refs [2][]httpSelectivePayloadRef, entry *flowSegments) (bool, error) {
	match, err := p.matchesDirection(source, refs[0], entry.client)
	if err != nil || match {
		return match, err
	}
	return p.matchesDirection(source, refs[1], entry.server)
}

func (p *smbSelectivePayloads) materializeOpening(source ipFrameSource, refs [2][]httpSelectivePayloadRef, entry *flowSegments) error {
	for dir, segments := range [2][]TCPSegmentInput{entry.client, entry.server} {
		for j := range refs[dir] {
			ref := &refs[dir][j]
			if ref.length == 0 {
				continue
			}
			seg := &segments[j]
			if source.reader == nil {
				seg.Payload = source.data[ref.offset : ref.offset+int64(ref.length)]
				continue
			}
			if len(ref.prefix) == ref.length {
				seg.Payload = ref.prefix
				continue
			}
			if err := p.budget.check(int64(ref.length - len(ref.prefix))); err != nil {
				return err
			}
			seg.Payload = make([]byte, ref.length)
			if err := p.read(source, ref, 0, seg.Payload); err != nil {
				return err
			}
		}
	}
	return nil
}

func collectSelectiveSMBStreams(source ipFrameSource, meta *[]streamMetadata, trackWire tcpWireMode) ([]TCPStream, error) {
	var p smbSelectivePayloads
	var table flowIndexTable
	var inline [8]tcpFlowUsage
	usage := inline[:0]
	var collected []flowSegments
	var wire []tcpWireCapture
	var interfaces map[tcpObservationKey]*tcpStreamOpening

	collect := func(pkt PacketRecord, frame Frame, prefix []byte) error {
		key, canonical := makeCanonicalFlowKey(frame.IPProtocol, frame.SrcAddr, frame.SrcPort, frame.DstAddr, frame.DstPort)
		flowIdx, _, err := table.lookupOrInsert(key)
		if err != nil {
			return err
		}
		if frame.IPProtocol != IPProtoTCP || !frame.hasPorts || frame.Anomalies.IPFragment || frame.Anomalies.TruncatedLayer || frame.Anomalies.InvalidTCPDataOffset {
			return nil
		}

		if flowIdx >= len(usage) {
			usage = append(usage, make([]tcpFlowUsage, flowIdx+1-len(usage))...)
		}
		state := &usage[flowIdx]
		active := &state.tcpStreamOpening
		if pkt.InterfaceID != 0 && source.capture.SeparateTCPInterfaces {
			if interfaces == nil {
				interfaces = make(map[tcpObservationKey]*tcpStreamOpening)
			}
			obsKey := tcpObservationKey{flow: key, interfaceID: pkt.InterfaceID}
			active = interfaces[obsKey]
			if active == nil {
				opening := new(tcpStreamOpening)
				interfaces[obsKey] = opening
				active = opening
			}
		}
		if changed := active.opening.observe(&frame, canonical); active.slot == 0 || changed {
			if len(collected) >= MaxFlows {
				return fmt.Errorf("%w: exceeds %d TCP connections", ErrFlowLimit, MaxFlows)
			}
			active.slot = len(collected) + 1
			collected = append(collected, flowSegments{
				flowIndex: flowIdx, firstPacket: pkt.Index,
				srcAddr: frame.SrcAddr, dstAddr: frame.DstAddr,
				srcPort: frame.SrcPort, dstPort: frame.DstPort,
				canonical: canonical,
			})
			p.openings = append(p.openings, [2][]httpSelectivePayloadRef{})
			if trackWire != tcpWireNone {
				wire = append(wire, tcpWireCapture{})
			}
		}
		if err := state.budget.addSegment(tcpSide(canonical)); err != nil {
			return err
		}
		slot := active.slot - 1
		entry := &collected[slot]
		dir, segments := 0, &entry.client
		if canonical != entry.canonical {
			dir, segments = 1, &entry.server
		}
		*segments = append(*segments, TCPSegmentInput{Seq: frame.TCPSeq, Flags: frame.TCPFlags})
		p.openings[slot][dir] = append(p.openings[slot][dir], httpSelectivePayloadRef{
			offset: pkt.PayloadOffset + int64(frame.PayloadOffset),
			length: int(frame.PayloadLength),
			prefix: bytes.Clone(prefix),
		})
		if trackWire != tcpWireNone {
			wire[slot].observe(dir, len(*segments)-1, pkt.Index, &frame, frame.PayloadLength != 0, trackWire, 0)
		}
		return nil
	}

	var err error
	if source.needsPayload != nil {
		if err := source.capture.validateContainer(); err != nil {
			return nil, err
		}
		if source.reader == nil {
			return nil, fmt.Errorf("%w: nil ReaderAt", ErrInvalidHeader)
		}
		if source.capture.PacketCount == 0 {
			return nil, nil
		}
		p.budget = scanReadBudget{r: source.reader, remaining: MaxReaderAtScanBytes}
		err = source.capture.walkScopedFlowPrefixes(&p.budget, source.scope, func(pkt PacketRecord, f Frame, raw []byte) error {
			start := int(f.PayloadOffset)
			return collect(pkt, f, raw[start:min(len(raw), start+int(f.PayloadLength))])
		})
	} else {
		err = source.walk(func(pkt PacketRecord, f Frame, _ []byte) error {
			return collect(pkt, f, nil)
		})
	}
	if err != nil || len(collected) == 0 {
		return nil, err
	}

	var streams []TCPStream
	if meta != nil {
		*meta = nil
	}
	remaining := int64(MaxTotalStreamBytes)
	for i := range collected {
		entry := &collected[i]
		refs := p.openings[i]
		p.openings[i] = [2][]httpSelectivePayloadRef{}
		match, err := p.matchesOpening(source, refs, entry)
		if err != nil {
			return nil, err
		}
		if !match {
			continue
		}
		if err := p.materializeOpening(source, refs, entry); err != nil {
			return nil, err
		}
		st := TCPStream{
			FlowIndex: entry.flowIndex, SrcAddr: entry.srcAddr, DstAddr: entry.dstAddr,
			SrcPort: entry.srcPort, DstPort: entry.dstPort,
		}
		info := streamMetadata{firstPacket: entry.firstPacket}
		state := &usage[entry.flowIndex]
		for dir, segments := range [2][]TCPSegmentInput{entry.client, entry.server} {
			side := tcpSide(entry.canonical)
			if dir == 1 {
				side = 1 - side
			}
			prefix := 0
			var written tcpWriteObserver
			if meta != nil {
				var packets []tcpPacketEvidence
				if trackWire != tcpWireNone {
					packets = wire[i].packets[dir]
				}
				gapped := false
				written = func(segment, end int, seq uint32, gap bool) {
					gapped = gapped || gap
					if !gapped {
						prefix = end
						if len(packets) != 0 {
							info.wire[dir].add(end, seq, packets[segment])
						}
					}
				}
			}
			buf, err := state.budget.reassemble(side, segments, &remaining, written)
			if err != nil {
				return nil, err
			}
			if dir == 0 {
				st.Client, info.clientPrefix = buf, prefix
			} else {
				st.Server, info.serverPrefix = buf, prefix
			}
		}
		streams = append(streams, st)
		if meta != nil {
			*meta = append(*meta, info)
		}
	}
	return streams, nil
}
