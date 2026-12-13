package pcap

import (
	"bytes"
	"errors"
	"slices"
	"testing"
)

func runIncremental(t *testing.T, opts TCPReassemblerOptions, segs []TCPSegmentInput) ([]byte, TCPStreamStats, error) {
	t.Helper()
	r := NewTCPStreamReassembler(opts)
	var out []byte
	deliver := func(p []byte) {
		out = append(out, p...)
	}
	for _, seg := range segs {
		if err := r.Push(seg, deliver); err != nil {
			return out, r.Stats(), err
		}
	}
	r.Flush(deliver)
	return out, r.Stats(), nil
}

func TestTCPStreamReassemblerParity(t *testing.T) {
	cases := []struct {
		name           string
		maxStreamBytes int
		segs           []TCPSegmentInput
	}{
		{
			name: "in-order with SYN",
			segs: []TCPSegmentInput{
				{Seq: 1000, Flags: TCPFlagSYN},
				{Seq: 1001, Flags: TCPFlagACK, Payload: []byte("hello ")},
				{Seq: 1007, Flags: TCPFlagACK, Payload: []byte("world")},
			},
		},
		{
			name: "out-of-order with SYN",
			segs: []TCPSegmentInput{
				{Seq: 1000, Flags: TCPFlagSYN},
				{Seq: 1006, Flags: TCPFlagACK, Payload: []byte("world")},
				{Seq: 1001, Flags: TCPFlagACK, Payload: []byte("hello")},
			},
		},
		{
			name: "SYN with Fast Open data",
			segs: []TCPSegmentInput{
				{Seq: 500, Flags: TCPFlagSYN, Payload: []byte("fast")},
				{Seq: 505, Flags: TCPFlagACK, Payload: []byte(" open")},
			},
		},
		{
			name: "midstream pickup in-order",
			segs: []TCPSegmentInput{
				{Seq: 200, Flags: TCPFlagACK, Payload: []byte("abc")},
				{Seq: 203, Flags: TCPFlagACK, Payload: []byte("def")},
			},
		},
		{
			name: "midstream pickup out-of-order after first segment",
			segs: []TCPSegmentInput{
				{Seq: 200, Flags: TCPFlagACK, Payload: []byte("abc")},
				{Seq: 206, Flags: TCPFlagACK, Payload: []byte("ghi")},
				{Seq: 203, Flags: TCPFlagACK, Payload: []byte("def")},
			},
		},
		{
			name: "32-bit sequence wraparound in-order",
			segs: []TCPSegmentInput{
				{Seq: 0xfffffff7, Flags: TCPFlagSYN},
				{Seq: 0xfffffff8, Flags: TCPFlagACK, Payload: []byte("hello ")},
				{Seq: 0xfffffffe, Flags: TCPFlagACK, Payload: []byte("world!")},
				{Seq: 0x00000004, Flags: TCPFlagACK, Payload: []byte(" wrapped")},
			},
		},
		{
			name: "32-bit sequence wraparound out-of-order",
			segs: []TCPSegmentInput{
				{Seq: 0xfffffff7, Flags: TCPFlagSYN},
				{Seq: 0x00000004, Flags: TCPFlagACK, Payload: []byte(" wrapped")},
				{Seq: 0xfffffffe, Flags: TCPFlagACK, Payload: []byte("world!")},
				{Seq: 0xfffffff8, Flags: TCPFlagACK, Payload: []byte("hello ")},
			},
		},
		{
			name: "identical retransmission",
			segs: []TCPSegmentInput{
				{Seq: 10, Flags: TCPFlagSYN},
				{Seq: 11, Flags: TCPFlagACK, Payload: []byte("abcdef")},
				{Seq: 11, Flags: TCPFlagACK, Payload: []byte("abcdef")},
			},
		},
		{
			name: "conflicting retransmission with tail",
			segs: []TCPSegmentInput{
				{Seq: 10, Flags: TCPFlagSYN},
				{Seq: 11, Flags: TCPFlagACK, Payload: []byte("SAFE_COMMAND")},
				{Seq: 11, Flags: TCPFlagACK, Payload: []byte("EVIL_PAYLOAD_TAIL")},
			},
		},
		{
			name: "partial overlap bridging delivered and buffered",
			segs: []TCPSegmentInput{
				{Seq: 10, Flags: TCPFlagSYN},
				{Seq: 11, Flags: TCPFlagACK, Payload: []byte("hello")},
				{Seq: 20, Flags: TCPFlagACK, Payload: []byte("WORLD")},
				{Seq: 14, Flags: TCPFlagACK, Payload: []byte("lo1234WO")},
			},
		},
		{
			name: "nested buffered overlap capture order",
			segs: []TCPSegmentInput{
				{Seq: 9, Flags: TCPFlagSYN},
				{Seq: 14, Flags: TCPFlagACK, Payload: []byte("AA")},
				{Seq: 12, Flags: TCPFlagACK, Payload: []byte("bbbbbb")},
				{Seq: 10, Flags: TCPFlagACK, Payload: []byte("cccccccccc")},
			},
		},
		{
			name: "buffered invalid-checksum overwritten by valid",
			segs: []TCPSegmentInput{
				{Seq: 30, Flags: TCPFlagSYN},
				{Seq: 40, Flags: TCPFlagACK, InvalidChecksum: true, Payload: []byte("stale bytes")},
				{Seq: 41, Flags: TCPFlagACK, InvalidChecksum: false, Payload: []byte("fresh")},
				{Seq: 31, Flags: TCPFlagACK, Payload: []byte("012345678")},
			},
		},
		{
			name: "buffered valid-checksum retained over invalid",
			segs: []TCPSegmentInput{
				{Seq: 30, Flags: TCPFlagSYN},
				{Seq: 40, Flags: TCPFlagACK, InvalidChecksum: false, Payload: []byte("stale bytes")},
				{Seq: 41, Flags: TCPFlagACK, InvalidChecksum: true, Payload: []byte("fresh")},
				{Seq: 31, Flags: TCPFlagACK, Payload: []byte("012345678")},
			},
		},
		{
			name: "buffered both invalid-checksum retains first",
			segs: []TCPSegmentInput{
				{Seq: 30, Flags: TCPFlagSYN},
				{Seq: 40, Flags: TCPFlagACK, InvalidChecksum: true, Payload: []byte("stale bytes")},
				{Seq: 41, Flags: TCPFlagACK, InvalidChecksum: true, Payload: []byte("fresh")},
				{Seq: 31, Flags: TCPFlagACK, Payload: []byte("012345678")},
			},
		},
		{
			name: "buffered invalid-checksum prefix and suffix splits",
			segs: []TCPSegmentInput{
				{Seq: 10, Flags: TCPFlagSYN},
				{Seq: 20, Flags: TCPFlagACK, InvalidChecksum: true, Payload: []byte("0123456789")},
				{Seq: 20, Flags: TCPFlagACK, InvalidChecksum: false, Payload: []byte("AB")},
				{Seq: 28, Flags: TCPFlagACK, InvalidChecksum: false, Payload: []byte("YZ")},
			},
		},
		{
			name: "sequence gaps drained on flush",
			segs: []TCPSegmentInput{
				{Seq: 500, Flags: TCPFlagACK, Payload: []byte("part1")},
				{Seq: 510, Flags: TCPFlagACK, Payload: []byte("part2")},
				{Seq: 525, Flags: TCPFlagACK, Payload: []byte("part3")},
			},
		},
		{
			name:           "MaxStreamBytes truncation in-order",
			maxStreamBytes: 6,
			segs: []TCPSegmentInput{
				{Seq: 1, Flags: TCPFlagSYN},
				{Seq: 2, Flags: TCPFlagACK, Payload: []byte("0123456789abcdef")},
			},
		},
		{
			name:           "MaxStreamBytes truncation across drain",
			maxStreamBytes: 8,
			segs: []TCPSegmentInput{
				{Seq: 1, Flags: TCPFlagSYN},
				{Seq: 7, Flags: TCPFlagACK, Payload: []byte("56789")},
				{Seq: 2, Flags: TCPFlagACK, Payload: []byte("01234")},
			},
		},
		{
			name: "empty segments ignored before and after SYN",
			segs: []TCPSegmentInput{
				{Seq: 1, Flags: TCPFlagACK},
				{Seq: 10, Flags: TCPFlagSYN},
				{Seq: 11, Flags: TCPFlagACK},
				{Seq: 11, Flags: TCPFlagACK, Payload: []byte("ok")},
				{Seq: 13, Flags: TCPFlagFIN | TCPFlagACK},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			budget := int64(MaxFlowStreamBytes)
			if tc.maxStreamBytes > 0 {
				budget = int64(tc.maxStreamBytes)
			}
			want, _, err := reassembleTCPWithBudget(tc.segs, budget, nil)
			if err != nil {
				t.Fatalf("reassembleTCPWithBudget() err = %v", err)
			}

			got, stats, err := runIncremental(t, TCPReassemblerOptions{MaxStreamBytes: tc.maxStreamBytes}, tc.segs)
			if err != nil {
				t.Fatalf("incremental err = %v", err)
			}
			if !bytes.Equal(got, want.Data) {
				t.Fatalf("data = %q, want %q", got, want.Data)
			}
			if stats.DeliveredBytes != uint64(len(got)) {
				t.Fatalf("DeliveredBytes = %d, want %d", stats.DeliveredBytes, len(got))
			}
			if stats.BufferedBytes != 0 {
				t.Fatalf("BufferedBytes after Flush = %d, want 0", stats.BufferedBytes)
			}
			if stats.Anomalies != want.Anomalies {
				t.Fatalf("Anomalies = %+v, want %+v", stats.Anomalies, want.Anomalies)
			}
			if stats.GapCount != want.GapCount || stats.GapBytes != want.GapBytes {
				t.Fatalf("gaps = (%d, %d), want (%d, %d)", stats.GapCount, stats.GapBytes, want.GapCount, want.GapBytes)
			}
			if stats.OverlapCount != want.OverlapCount || stats.OverlapBytes != want.OverlapBytes {
				t.Fatalf("overlaps = (%d, %d), want (%d, %d)", stats.OverlapCount, stats.OverlapBytes, want.OverlapCount, want.OverlapBytes)
			}
		})
	}
}

func TestTCPStreamReassemblerLimits(t *testing.T) {
	// MaxSegments enforced.
	r := NewTCPStreamReassembler(TCPReassemblerOptions{MaxSegments: 3})
	for i := range 3 {
		if err := r.Push(TCPSegmentInput{Seq: uint32(i), Flags: TCPFlagACK, Payload: []byte("a")}, nil); err != nil {
			t.Fatalf("Push(%d) unexpected err = %v", i, err)
		}
	}
	if err := r.Push(TCPSegmentInput{Seq: 3, Flags: TCPFlagACK, Payload: []byte("b")}, nil); !errors.Is(err, ErrReassemblyLimit) {
		t.Fatalf("Push(3) err = %v, want ErrReassemblyLimit", err)
	}

	// Zero-value reassembler uses defaults safely.
	var zero TCPStreamReassembler
	var got []byte
	if err := zero.Push(TCPSegmentInput{Seq: 10, Flags: TCPFlagSYN}, nil); err != nil {
		t.Fatalf("zero.Push(SYN) err = %v", err)
	}
	if err := zero.Push(TCPSegmentInput{Seq: 11, Flags: TCPFlagACK, Payload: []byte("hello")}, func(p []byte) {
		got = append(got, p...)
	}); err != nil {
		t.Fatalf("zero.Push(data) err = %v", err)
	}
	if string(got) != "hello" || zero.Stats().DeliveredBytes != 5 {
		t.Fatalf("zero reassembler got %q, stats=%+v", got, zero.Stats())
	}

	// Oversized options are clamped to package ceilings.
	clamped := NewTCPStreamReassembler(TCPReassemblerOptions{
		MaxBufferedBytes: MaxFlowStreamBytes + 1024,
		MaxStreamBytes:   MaxFlowStreamBytes + 1024,
		MaxSegments:      MaxSegmentsPerFlow + 10,
	})
	if clamped.maxBufferedBytes != MaxFlowStreamBytes ||
		clamped.maxStreamBytes != MaxFlowStreamBytes ||
		clamped.maxSegments != MaxSegmentsPerFlow {
		t.Fatalf("clamped options = (%d, %d, %d), want (%d, %d, %d)",
			clamped.maxBufferedBytes, clamped.maxStreamBytes, clamped.maxSegments,
			MaxFlowStreamBytes, MaxFlowStreamBytes, MaxSegmentsPerFlow)
	}
}

func TestTCPStreamReassemblerMaxBufferedBytesEviction(t *testing.T) {
	const maxBuf = 20
	r := NewTCPStreamReassembler(TCPReassemblerOptions{
		MaxBufferedBytes: maxBuf,
		MaxStreamBytes:   1024,
	})

	var delivered []byte
	deliver := func(p []byte) {
		delivered = append(delivered, p...)
	}

	// SYN expects seq 100. Missing [100..110) stalls delivery.
	if err := r.Push(TCPSegmentInput{Seq: 99, Flags: TCPFlagSYN}, deliver); err != nil {
		t.Fatal(err)
	}

	// Push 5 out-of-order segments of 10 bytes each with gaps between them.
	for i := range 5 {
		seq := uint32(110 + i*15) // 10 bytes payload + 5 byte gap
		payload := bytes.Repeat([]byte{byte('A' + i)}, 10)
		if err := r.Push(TCPSegmentInput{Seq: seq, Flags: TCPFlagACK, Payload: payload}, deliver); err != nil {
			t.Fatalf("Push(%d) err = %v", i, err)
		}
		if stats := r.Stats(); stats.BufferedBytes > maxBuf {
			t.Fatalf("after Push(%d): BufferedBytes = %d exceeds MaxBufferedBytes %d", i, stats.BufferedBytes, maxBuf)
		}
	}

	// Duplicate of currently buffered segment should not increase BufferedBytes or fail.
	if err := r.Push(TCPSegmentInput{Seq: 110 + 4*15, Flags: TCPFlagACK, Payload: bytes.Repeat([]byte{'E'}, 10)}, deliver); err != nil {
		t.Fatal(err)
	}
	if stats := r.Stats(); stats.BufferedBytes > maxBuf {
		t.Fatalf("after duplicate: BufferedBytes = %d exceeds MaxBufferedBytes %d", stats.BufferedBytes, maxBuf)
	}

	r.Flush(deliver)
	stats := r.Stats()
	if stats.BufferedBytes != 0 {
		t.Fatalf("BufferedBytes after Flush = %d, want 0", stats.BufferedBytes)
	}
	if !stats.Anomalies.Truncated || !stats.Anomalies.SequenceGap {
		t.Fatalf("Anomalies = %+v, want Truncated=true and SequenceGap=true", stats.Anomalies)
	}
	if stats.GapCount != 5 || stats.GapBytes != 10+4*5 {
		t.Fatalf("gaps = (%d, %d), want (5, 30)", stats.GapCount, stats.GapBytes)
	}
	want := "AAAAAAAAAABBBBBBBBBBCCCCCCCCCCDDDDDDDDDDEEEEEEEEEE"
	if string(delivered) != want {
		t.Fatalf("delivered = %q, want %q", delivered, want)
	}
}

func TestTCPStreamReassemblerSingleOversizedOutOfOrderSegment(t *testing.T) {
	r := NewTCPStreamReassembler(TCPReassemblerOptions{MaxBufferedBytes: 4})
	var delivered []byte
	deliver := func(p []byte) { delivered = append(delivered, p...) }

	if err := r.Push(TCPSegmentInput{Seq: 10, Flags: TCPFlagSYN}, deliver); err != nil {
		t.Fatal(err)
	}
	// Out-of-order segment (gap of 5) with 10 bytes > MaxBufferedBytes (4).
	if err := r.Push(TCPSegmentInput{Seq: 16, Flags: TCPFlagACK, Payload: []byte("0123456789")}, deliver); err != nil {
		t.Fatal(err)
	}
	stats := r.Stats()
	if stats.BufferedBytes != 0 {
		t.Fatalf("BufferedBytes = %d, want 0", stats.BufferedBytes)
	}
	if string(delivered) != "0123456789" || !stats.Anomalies.Truncated || !stats.Anomalies.SequenceGap || stats.GapBytes != 5 {
		t.Fatalf("delivered=%q stats=%+v", delivered, stats)
	}
}

func TestTCPStreamReassemblerDuplicateAtFullBufferNoEviction(t *testing.T) {
	r := NewTCPStreamReassembler(TCPReassemblerOptions{MaxBufferedBytes: 10})
	var delivered []byte
	deliver := func(p []byte) { delivered = append(delivered, p...) }

	_ = r.Push(TCPSegmentInput{Seq: 0, Flags: TCPFlagSYN}, deliver)
	// Fill buffer exactly with [10..20).
	_ = r.Push(TCPSegmentInput{Seq: 10, Flags: TCPFlagACK, Payload: []byte("0123456789")}, deliver)
	// Exact duplicate of [10..20) adds 0 new bytes; must not evict.
	_ = r.Push(TCPSegmentInput{Seq: 10, Flags: TCPFlagACK, Payload: []byte("0123456789")}, deliver)
	stats := r.Stats()
	if len(delivered) != 0 || stats.BufferedBytes != 10 || stats.Anomalies.Truncated || stats.Anomalies.SequenceGap || !stats.Anomalies.Retransmission {
		t.Fatalf("unexpected eviction on duplicate: delivered=%q stats=%+v", delivered, stats)
	}
}

func TestTCPStreamReassemblerResetAndBufferOwnership(t *testing.T) {
	r := NewTCPStreamReassembler(TCPReassemblerOptions{MaxBufferedBytes: 64, MaxStreamBytes: 64, MaxSegments: 16})

	// Mutate caller slice after buffering out-of-order segment to verify copy.
	buf := []byte("world")
	_ = r.Push(TCPSegmentInput{Seq: 10, Flags: TCPFlagSYN}, nil)
	_ = r.Push(TCPSegmentInput{Seq: 16, Flags: TCPFlagACK, Payload: buf}, nil)
	copy(buf, "XXXXX")

	var out []byte
	_ = r.Push(TCPSegmentInput{Seq: 11, Flags: TCPFlagACK, Payload: []byte("hello")}, func(p []byte) {
		out = append(out, p...)
	})
	if string(out) != "helloworld" {
		t.Fatalf("out = %q, want \"helloworld\" (buffered data corrupted by caller mutation)", out)
	}

	// Reset and reuse on a new stream.
	r.Reset()
	if stats := r.Stats(); stats != (TCPStreamStats{}) {
		t.Fatalf("Stats() after Reset = %+v, want zero", stats)
	}
	out = out[:0]
	_ = r.Push(TCPSegmentInput{Seq: 500, Flags: TCPFlagSYN}, nil)
	_ = r.Push(TCPSegmentInput{Seq: 501, Flags: TCPFlagACK, Payload: []byte("fresh")}, func(p []byte) {
		out = append(out, p...)
	})
	if string(out) != "fresh" || r.Stats().DeliveredBytes != 5 || r.Stats().Anomalies.Any() {
		t.Fatalf("after Reset: out=%q stats=%+v", out, r.Stats())
	}
}

func TestTCPStreamReassemblerInOrderZeroAllocs(t *testing.T) {
	payload := make([]byte, 100)
	for i := range payload {
		payload[i] = byte(i)
	}
	r := NewTCPStreamReassembler(TCPReassemblerOptions{})
	var total int
	deliver := func(p []byte) {
		total += len(p)
	}

	allocs := testing.AllocsPerRun(100, func() {
		r.Reset()
		if err := r.Push(TCPSegmentInput{Seq: 0xfffffff0, Flags: TCPFlagSYN}, deliver); err != nil {
			t.Fatal(err)
		}
		seq := uint32(0xfffffff1)
		for range 50 {
			if err := r.Push(TCPSegmentInput{Seq: seq, Flags: TCPFlagACK, Payload: payload}, deliver); err != nil {
				t.Fatal(err)
			}
			seq += uint32(len(payload))
		}
		r.Flush(deliver)
	})
	if allocs != 0 {
		t.Fatalf("in-order fast path allocated %.1f allocs/run, want 0", allocs)
	}
	if total == 0 {
		t.Fatal("expected delivered bytes > 0")
	}
}

func makeBenchmarkSegments(count, payloadSize int) []TCPSegmentInput {
	payload := make([]byte, payloadSize)
	for i := range payload {
		payload[i] = byte(i)
	}
	segs := make([]TCPSegmentInput, count)
	for i := range segs {
		segs[i] = TCPSegmentInput{
			Seq:     uint32(1 + i*payloadSize),
			Flags:   TCPFlagACK,
			Payload: payload,
		}
	}
	return segs
}

func BenchmarkTCPStreamReassemblerIncremental(b *testing.B) {
	const (
		numSegments = 2000
		payloadSize = 100
		wantBytes   = numSegments * payloadSize
	)
	base := makeBenchmarkSegments(numSegments, payloadSize)

	for _, reordered := range []bool{false, true} {
		name := "InOrder"
		input := base
		if reordered {
			name = "ReorderedTail"
			input = slices.Clone(base)
			last := len(input) - 1
			input[last-1], input[last] = input[last], input[last-1]
		}
		b.Run(name, func(b *testing.B) {
			r := NewTCPStreamReassembler(TCPReassemblerOptions{})
			b.ReportAllocs()
			for b.Loop() {
				r.Reset()
				var delivered int
				deliver := func(p []byte) {
					delivered += len(p)
				}
				for i := range input {
					if err := r.Push(input[i], deliver); err != nil {
						b.Fatal(err)
					}
				}
				r.Flush(deliver)
				if delivered != wantBytes {
					b.Fatalf("delivered = %d, want %d", delivered, wantBytes)
				}
			}
		})
	}
}

func BenchmarkReassembleTCPGrowingPrefixes(b *testing.B) {
	const (
		numSegments = 2000
		payloadSize = 100
		wantBytes   = numSegments * payloadSize
	)
	input := makeBenchmarkSegments(numSegments, payloadSize)
	b.ReportAllocs()
	for b.Loop() {
		var lastLen int
		for i := range input {
			stream, err := ReassembleTCP(input[:i+1])
			if err != nil {
				b.Fatal(err)
			}
			lastLen = len(stream.Data)
		}
		if lastLen != wantBytes {
			b.Fatalf("final len = %d, want %d", lastLen, wantBytes)
		}
	}
}
