package pcap

import (
	"bytes"
	"fmt"
	"slices"
)

const tcpReassemblerTailBytes = 2048

// TCPReassemblerOptions configures byte and segment ceilings for a
// [TCPStreamReassembler]. Zero or negative fields use package defaults, and
// values above package ceilings are clamped to those ceilings.
type TCPReassemblerOptions struct {
	// MaxBufferedBytes limits the total payload bytes held in the out-of-order
	// reorder buffer. Defaults to [MaxFlowStreamBytes] when <= 0 and is clamped
	// to [MaxFlowStreamBytes].
	MaxBufferedBytes int

	// MaxStreamBytes limits the total reassembled bytes delivered for this
	// direction. Defaults to [MaxFlowStreamBytes] when <= 0 and is clamped to
	// [MaxFlowStreamBytes].
	MaxStreamBytes int

	// MaxSegments limits the total segments accepted by [TCPStreamReassembler.Push].
	// Defaults to [MaxSegmentsPerFlow] when <= 0 and is clamped to
	// [MaxSegmentsPerFlow].
	MaxSegments int
}

// TCPStreamStats reports cumulative delivery, buffering, and anomaly counters
// for a [TCPStreamReassembler].
type TCPStreamStats struct {
	DeliveredBytes uint64
	BufferedBytes  int
	GapCount       int
	GapBytes       uint64
	OverlapCount   int
	OverlapBytes   uint64
	Anomalies      StreamAnomalies
}

type bufferedTCPSegment struct {
	seq             uint32
	data            []byte
	invalidChecksum bool
}

// TCPStreamReassembler incrementally reassembles one direction of a TCP stream.
// Callers own the reassembler instance and feed segments via [TCPStreamReassembler.Push].
//
// In-order segments with no pending buffered overlap are delivered directly to
// the callback without copying or heap allocation. Out-of-order segments are
// copied into a bounded reorder buffer capped at [TCPReassemblerOptions.MaxBufferedBytes].
//
// Eviction policy: when buffering a new out-of-order segment would exceed
// MaxBufferedBytes, the reassembler sets [StreamAnomalies.Truncated], advances
// past the oldest blocking sequence gap (recording [StreamAnomalies.SequenceGap],
// GapCount, and GapBytes), and drains contiguous buffered segments until the
// new segment fits within MaxBufferedBytes. If a single out-of-order segment
// exceeds MaxBufferedBytes after draining the buffer, the reassembler skips the
// gap to that segment and delivers it directly (subject to MaxStreamBytes).
//
// Midstream pickup: when data arrives before any SYN segment, the first payload
// segment establishes the initial expected sequence number and sets
// [StreamAnomalies.MidstreamPickup]. Segments arriving later with lower sequence
// numbers cannot be prepended to already-delivered bytes and are counted as
// retransmissions.
//
// Overlap resolution: buffered overlaps retain the first-captured bytes with no
// caller-reported checksum mismatch, or the first-captured bytes when all copies
// have invalid checksums, matching [ReassembleTCP]. Retransmissions that overlap
// recently delivered bytes (within a fixed 2048-byte contiguous tail window) are
// also checked for [StreamAnomalies.OverlapConflict].
//
// Slices passed to the deliver callback may alias the input payload or internal
// buffers and are only valid for the duration of the callback; callers that
// retain bytes must copy them.
type TCPStreamReassembler struct {
	maxBufferedBytes int
	maxStreamBytes   int
	maxSegments      int

	started bool
	hasSYN  bool
	nextSeq uint32

	segments      int
	delivered     int
	bufferedBytes int
	gapCount      int
	gapBytes      uint64
	overlapCount  int
	overlapBytes  uint64
	anomalies     StreamAnomalies

	buf []bufferedTCPSegment

	// Fixed-size ring buffer of the most recent contiguous delivered bytes,
	// used to detect OverlapConflict on retransmissions without heap allocation.
	tail    [tcpReassemblerTailBytes]byte
	tailPos int
	tailLen int
}

// NewTCPStreamReassembler returns a caller-owned incremental TCP reassembler
// for one stream direction with options normalized to package ceilings.
func NewTCPStreamReassembler(opts TCPReassemblerOptions) *TCPStreamReassembler {
	r := &TCPStreamReassembler{}
	r.initOptions(opts)
	return r
}

func (r *TCPStreamReassembler) initOptions(opts TCPReassemblerOptions) {
	maxBuf := opts.MaxBufferedBytes
	if maxBuf <= 0 || maxBuf > MaxFlowStreamBytes {
		maxBuf = MaxFlowStreamBytes
	}
	maxStream := opts.MaxStreamBytes
	if maxStream <= 0 || maxStream > MaxFlowStreamBytes {
		maxStream = MaxFlowStreamBytes
	}
	maxSegs := opts.MaxSegments
	if maxSegs <= 0 || maxSegs > MaxSegmentsPerFlow {
		maxSegs = MaxSegmentsPerFlow
	}
	r.maxBufferedBytes = maxBuf
	r.maxStreamBytes = maxStream
	r.maxSegments = maxSegs
}

func (r *TCPStreamReassembler) ensureInitialized() {
	if r.maxSegments == 0 {
		r.initOptions(TCPReassemblerOptions{})
	}
}

// Reset clears all reassembly state, buffered segments, and counters while
// retaining the configured options.
func (r *TCPStreamReassembler) Reset() {
	r.started = false
	r.hasSYN = false
	r.nextSeq = 0
	r.segments = 0
	r.delivered = 0
	r.bufferedBytes = 0
	r.gapCount = 0
	r.gapBytes = 0
	r.overlapCount = 0
	r.overlapBytes = 0
	r.anomalies = StreamAnomalies{}
	for i := range r.buf {
		r.buf[i].data = nil
	}
	r.buf = r.buf[:0]
	r.tailPos = 0
	r.tailLen = 0
}

// Stats returns a snapshot of delivery, buffering, and anomaly counters.
func (r *TCPStreamReassembler) Stats() TCPStreamStats {
	return TCPStreamStats{
		DeliveredBytes: uint64(r.delivered),
		BufferedBytes:  r.bufferedBytes,
		GapCount:       r.gapCount,
		GapBytes:       r.gapBytes,
		OverlapCount:   r.overlapCount,
		OverlapBytes:   r.overlapBytes,
		Anomalies:      r.anomalies,
	}
}

// Push processes one directional TCP segment and invokes deliver zero or more
// times with contiguous reassembled byte slices. It returns [ErrReassemblyLimit]
// if accepting the segment would exceed [TCPReassemblerOptions.MaxSegments].
func (r *TCPStreamReassembler) Push(seg TCPSegmentInput, deliver func([]byte)) error {
	r.ensureInitialized()
	if r.segments >= r.maxSegments {
		return fmt.Errorf("%w: %d segments exceed %d", ErrReassemblyLimit, r.segments+1, r.maxSegments)
	}
	r.segments++

	seq := seg.Seq
	isSYN := (seg.Flags & TCPFlagSYN) != 0
	if isSYN {
		seq++
	}

	if !r.started {
		if isSYN {
			r.started = true
			r.hasSYN = true
			r.nextSeq = seq
			if len(seg.Payload) == 0 {
				return nil
			}
		} else {
			if len(seg.Payload) == 0 {
				return nil
			}
			r.started = true
			r.hasSYN = false
			r.nextSeq = seq
			r.anomalies.MidstreamPickup = true
		}
	} else if len(seg.Payload) == 0 {
		return nil
	}

	payload := seg.Payload
	for {
		delta := int64(int32(seq - r.nextSeq))
		if delta < 0 {
			overlap := -delta
			r.anomalies.Retransmission = true
			r.overlapCount++
			if overlap >= int64(len(payload)) {
				r.overlapBytes += uint64(len(payload))
				if r.checkTailConflict(seq, payload) {
					r.anomalies.OverlapConflict = true
				}
				return nil
			}
			r.overlapBytes += uint64(overlap)
			if r.checkTailConflict(seq, payload[:overlap]) {
				r.anomalies.OverlapConflict = true
			}
			seq = r.nextSeq
			payload = payload[overlap:]
			delta = 0
		}

		if r.delivered >= r.maxStreamBytes {
			r.anomalies.Truncated = true
			return nil
		}

		if delta == 0 {
			if len(r.buf) == 0 {
				r.deliverDirect(payload, deliver)
				return nil
			}
			firstGap := int64(int32(r.buf[0].seq - r.nextSeq))
			if int64(len(payload)) <= firstGap {
				r.deliverDirect(payload, deliver)
				r.drainContiguous(deliver)
				return nil
			}
			if firstGap > 0 {
				r.deliverDirect(payload[:firstGap], deliver)
				if r.delivered >= r.maxStreamBytes {
					r.clearBuffer(true)
					return nil
				}
				seq = r.nextSeq
				payload = payload[firstGap:]
			}
			// Remaining payload starts at r.nextSeq == r.buf[0].seq and overlaps
			// buffered data; merge it into r.buf and drain.
			if r.insertOrEvict(seq, payload, seg.InvalidChecksum, deliver) {
				r.drainContiguous(deliver)
				return nil
			}
			continue
		}

		// delta > 0: out-of-order segment.
		if r.insertOrEvict(seq, payload, seg.InvalidChecksum, deliver) {
			return nil
		}
	}
}

// Flush drains any remaining buffered out-of-order segments in sequence order,
// recording [StreamAnomalies.SequenceGap], GapCount, and GapBytes for each
// skipped gap.
func (r *TCPStreamReassembler) Flush(deliver func([]byte)) {
	for len(r.buf) > 0 {
		if r.delivered >= r.maxStreamBytes {
			r.clearBuffer(true)
			return
		}
		gap := int64(int32(r.buf[0].seq - r.nextSeq))
		if gap > 0 {
			r.anomalies.SequenceGap = true
			r.gapCount++
			r.gapBytes += uint64(gap)
			r.nextSeq = r.buf[0].seq
			r.resetTail()
		}
		r.drainContiguous(deliver)
	}
}

// insertOrEvict either merges (seq, payload) into r.buf and returns true, or
// evicts the oldest blocking gap to free space and returns false so the caller
// can re-evaluate (seq, payload) against the advanced nextSeq.
func (r *TCPStreamReassembler) insertOrEvict(seq uint32, payload []byte, invalidChecksum bool, deliver func([]byte)) bool {
	segStart := int64(int32(seq - r.nextSeq))
	segEnd := segStart + int64(len(payload))
	newBytes := r.countNewBytes(segStart, segEnd)

	if newBytes > 0 && r.bufferedBytes+newBytes > r.maxBufferedBytes {
		r.anomalies.Truncated = true
		if len(r.buf) > 0 {
			gap := int64(int32(r.buf[0].seq - r.nextSeq))
			if gap > 0 {
				r.anomalies.SequenceGap = true
				r.gapCount++
				r.gapBytes += uint64(gap)
				r.nextSeq = r.buf[0].seq
				r.resetTail()
			}
			r.drainContiguous(deliver)
			return false
		}
		// Buffer is already empty, yet this single out-of-order segment exceeds
		// MaxBufferedBytes. Skip the gap to this segment and deliver directly.
		if segStart > 0 {
			r.anomalies.SequenceGap = true
			r.gapCount++
			r.gapBytes += uint64(segStart)
			r.nextSeq = seq
			r.resetTail()
		}
		r.deliverDirect(payload, deliver)
		return true
	}

	r.mergeBuffered(segStart, segEnd, payload, invalidChecksum)
	return true
}

func (r *TCPStreamReassembler) countNewBytes(segStart, segEnd int64) int {
	pos := segStart
	newBytes := 0
	for i := range r.buf {
		bStart := int64(int32(r.buf[i].seq - r.nextSeq))
		bEnd := bStart + int64(len(r.buf[i].data))
		if bEnd <= pos {
			continue
		}
		if bStart >= segEnd {
			break
		}
		if bStart > pos {
			newBytes += int(bStart - pos)
		}
		pos = min(segEnd, bEnd)
		if pos >= segEnd {
			break
		}
	}
	if pos < segEnd {
		newBytes += int(segEnd - pos)
	}
	return newBytes
}

func (r *TCPStreamReassembler) mergeBuffered(segStart, segEnd int64, payload []byte, invalidChecksum bool) {
	pos := segStart
	overlapped := false
	i := 0
	for i < len(r.buf) && pos < segEnd {
		bStart := int64(int32(r.buf[i].seq - r.nextSeq))
		bEnd := bStart + int64(len(r.buf[i].data))
		if bEnd <= pos {
			i++
			continue
		}
		if bStart >= segEnd {
			break
		}
		if bStart > pos {
			chunk := bytes.Clone(payload[pos-segStart : bStart-segStart])
			r.buf = slices.Insert(r.buf, i, bufferedTCPSegment{
				seq:             r.nextSeq + uint32(pos),
				data:            chunk,
				invalidChecksum: invalidChecksum,
			})
			r.bufferedBytes += len(chunk)
			i++
			pos = bStart
		}

		ovStart := max(pos, bStart)
		ovEnd := min(segEnd, bEnd)
		overlapped = true
		r.overlapBytes += uint64(ovEnd - ovStart)

		existing := r.buf[i].data[ovStart-bStart : ovEnd-bStart]
		incoming := payload[ovStart-segStart : ovEnd-segStart]
		if !bytes.Equal(existing, incoming) {
			r.anomalies.OverlapConflict = true
		}

		if r.buf[i].invalidChecksum && !invalidChecksum {
			copy(existing, incoming)
			switch {
			case ovStart == bStart && ovEnd == bEnd:
				r.buf[i].invalidChecksum = false
			case ovStart == bStart:
				data := r.buf[i].data
				midLen := ovEnd - bStart
				r.buf[i].data = data[:midLen]
				r.buf[i].invalidChecksum = false
				r.buf = slices.Insert(r.buf, i+1, bufferedTCPSegment{
					seq:             r.nextSeq + uint32(ovEnd),
					data:            data[midLen:],
					invalidChecksum: true,
				})
				i++
			case ovEnd == bEnd:
				data := r.buf[i].data
				preLen := ovStart - bStart
				r.buf[i].data = data[:preLen]
				r.buf = slices.Insert(r.buf, i+1, bufferedTCPSegment{
					seq:             r.nextSeq + uint32(ovStart),
					data:            data[preLen:],
					invalidChecksum: false,
				})
				i++
			default:
				data := r.buf[i].data
				preLen := ovStart - bStart
				midEnd := ovEnd - bStart
				r.buf[i].data = data[:preLen]
				r.buf = slices.Insert(r.buf, i+1,
					bufferedTCPSegment{
						seq:             r.nextSeq + uint32(ovStart),
						data:            data[preLen:midEnd],
						invalidChecksum: false,
					},
					bufferedTCPSegment{
						seq:             r.nextSeq + uint32(ovEnd),
						data:            data[midEnd:],
						invalidChecksum: true,
					},
				)
				i += 2
			}
		}

		pos = ovEnd
		i++
	}

	if pos < segEnd {
		chunk := bytes.Clone(payload[pos-segStart : segEnd-segStart])
		r.buf = slices.Insert(r.buf, i, bufferedTCPSegment{
			seq:             r.nextSeq + uint32(pos),
			data:            chunk,
			invalidChecksum: invalidChecksum,
		})
		r.bufferedBytes += len(chunk)
	}

	if overlapped {
		r.anomalies.Retransmission = true
		r.overlapCount++
	}
}

func (r *TCPStreamReassembler) deliverDirect(payload []byte, deliver func([]byte)) {
	rem := r.maxStreamBytes - r.delivered
	if rem <= 0 {
		r.anomalies.Truncated = true
		return
	}
	n := len(payload)
	if n > rem {
		n = rem
		r.anomalies.Truncated = true
	}
	chunk := payload[:n]
	r.recordTail(chunk)
	r.delivered += n
	r.nextSeq += uint32(n)
	if deliver != nil {
		deliver(chunk)
	}
}

func (r *TCPStreamReassembler) drainContiguous(deliver func([]byte)) {
	consumed := 0
	for consumed < len(r.buf) {
		b := &r.buf[consumed]
		if b.seq != r.nextSeq {
			break
		}
		data := b.data
		r.bufferedBytes -= len(data)
		b.data = nil
		consumed++

		if r.delivered >= r.maxStreamBytes {
			r.anomalies.Truncated = true
			continue
		}
		rem := r.maxStreamBytes - r.delivered
		n := len(data)
		if n > rem {
			n = rem
			r.anomalies.Truncated = true
		}
		chunk := data[:n]
		r.recordTail(chunk)
		r.delivered += n
		r.nextSeq += uint32(n)
		if deliver != nil {
			deliver(chunk)
		}
		if r.delivered >= r.maxStreamBytes {
			if consumed < len(r.buf) {
				r.anomalies.Truncated = true
			}
			for i := consumed; i < len(r.buf); i++ {
				r.buf[i].data = nil
			}
			r.buf = r.buf[:0]
			r.bufferedBytes = 0
			return
		}
	}
	if consumed > 0 {
		remaining := copy(r.buf, r.buf[consumed:])
		for i := remaining; i < len(r.buf); i++ {
			r.buf[i].data = nil
		}
		r.buf = r.buf[:remaining]
	}
}

func (r *TCPStreamReassembler) clearBuffer(markTruncated bool) {
	if markTruncated && len(r.buf) > 0 {
		r.anomalies.Truncated = true
	}
	for i := range r.buf {
		r.buf[i].data = nil
	}
	r.buf = r.buf[:0]
	r.bufferedBytes = 0
}

func (r *TCPStreamReassembler) resetTail() {
	r.tailPos = 0
	r.tailLen = 0
}

func (r *TCPStreamReassembler) recordTail(p []byte) {
	if len(p) == 0 {
		return
	}
	if len(p) >= len(r.tail) {
		copy(r.tail[:], p[len(p)-len(r.tail):])
		r.tailPos = 0
		r.tailLen = len(r.tail)
		return
	}
	first := copy(r.tail[r.tailPos:], p)
	if first < len(p) {
		copy(r.tail[:], p[first:])
	}
	r.tailPos = (r.tailPos + len(p)) % len(r.tail)
	r.tailLen = min(r.tailLen+len(p), len(r.tail))
}

func (r *TCPStreamReassembler) checkTailConflict(seq uint32, p []byte) bool {
	if r.tailLen == 0 || len(p) == 0 {
		return false
	}
	distFromEnd := int64(int32(r.nextSeq - seq))
	if distFromEnd <= 0 {
		return false
	}
	var pStart int64
	if distFromEnd > int64(r.tailLen) {
		pStart = distFromEnd - int64(r.tailLen)
		if pStart >= int64(len(p)) {
			return false
		}
	}
	d := int(distFromEnd - pStart)
	ringIdx := (r.tailPos - d + len(r.tail)) % len(r.tail)
	rem := p[pStart:]
	n1 := min(len(rem), len(r.tail)-ringIdx)
	if !bytes.Equal(r.tail[ringIdx:ringIdx+n1], rem[:n1]) {
		return true
	}
	if n1 < len(rem) && !bytes.Equal(r.tail[:len(rem)-n1], rem[n1:]) {
		return true
	}
	return false
}
