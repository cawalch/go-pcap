package pcap

import (
	"bytes"
	"encoding/binary"
	"io"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"testing"
)

func loadFixtureEthernetFrames(t *testing.T, path string) [][]byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(raw)
	if err != nil {
		t.Fatal(err)
	}
	pkts, err := c.Packets(raw)
	if err != nil {
		t.Fatal(err)
	}
	frames := make([][]byte, 0, len(pkts))
	for _, pkt := range pkts {
		payload, err := c.PacketPayload(raw, pkt)
		if err != nil {
			t.Fatal(err)
		}
		if pkt.LinkType == LinkTypeEthernet {
			frames = append(frames, bytes.Clone(payload))
			continue
		}
		f, err := decodeCaptureFrame(payload, pkt.LinkType)
		if err != nil || f.IPVersion == 0 {
			t.Fatalf("%s packet %d: unsupported frame (link=%d, err=%v)", path, pkt.Index, pkt.LinkType, err)
		}
		var ipOff int
		var etherType [2]byte
		found := false
		for _, layer := range f.LayerSlices() {
			if layer.Proto == LayerIPv4 {
				ipOff = int(layer.Offset)
				etherType = [2]byte{0x08, 0x00}
				found = true
				break
			}
			if layer.Proto == LayerIPv6 {
				ipOff = int(layer.Offset)
				etherType = [2]byte{0x86, 0xdd}
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("%s packet %d: no IP layer", path, pkt.Index)
		}
		eth := make([]byte, 14+len(payload)-ipOff)
		copy(eth[0:6], []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02})
		copy(eth[6:12], []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01})
		copy(eth[12:14], etherType[:])
		copy(eth[14:], payload[ipOff:])
		frames = append(frames, eth)
	}
	return frames
}

func remapPacketIndices(orig []int, idxMap []int) []int {
	if orig == nil {
		return nil
	}
	out := make([]int, len(orig))
	for i, idx := range orig {
		out[i] = idxMap[idx]
	}
	return out
}

func remapPacketIndex(orig int, idxMap []int) int {
	if orig < 0 {
		return orig
	}
	return idxMap[orig]
}

func remapQUICCoverage(orig QUICConnectionCoverage, idxMap []int, flowOffset int) QUICConnectionCoverage {
	orig.FlowIndex += flowOffset
	orig.InitialPacketIndex = remapPacketIndex(orig.InitialPacketIndex, idxMap)
	orig.Client1RTT.PacketIndex = remapPacketIndex(orig.Client1RTT.PacketIndex, idxMap)
	orig.Server1RTT.PacketIndex = remapPacketIndex(orig.Server1RTT.PacketIndex, idxMap)
	orig.ServerHandshake.PacketIndex = remapPacketIndex(orig.ServerHandshake.PacketIndex, idxMap)
	return orig
}

func remapKeyedQUICRecords(orig []KeyedQUICRecord, idxMap []int, flowOffset int) []KeyedQUICRecord {
	if orig == nil {
		return nil
	}
	out := make([]KeyedQUICRecord, len(orig))
	for i, rec := range orig {
		rec.FlowIndex += flowOffset
		if rec.Client != nil {
			rec.Client = slices.Clone(rec.Client)
			for j := range rec.Client {
				rec.Client[j].PacketIndex = idxMap[rec.Client[j].PacketIndex]
			}
		}
		if rec.Server != nil {
			rec.Server = slices.Clone(rec.Server)
			for j := range rec.Server {
				rec.Server[j].PacketIndex = idxMap[rec.Server[j].PacketIndex]
			}
		}
		if rec.ALPN != nil {
			alpn := *rec.ALPN
			alpn.PacketIndices = remapPacketIndices(alpn.PacketIndices, idxMap)
			rec.ALPN = &alpn
		}
		out[i] = rec
	}
	return out
}

func remapHTTP3Message(orig *HTTP3MessageEvidence, idxMap []int) *HTTP3MessageEvidence {
	if orig == nil {
		return nil
	}
	cp := *orig
	cp.PacketIndices = remapPacketIndices(cp.PacketIndices, idxMap)
	cp.QPACKPacketIndices = remapPacketIndices(cp.QPACKPacketIndices, idxMap)
	return &cp
}

func remapHTTP3Transactions(orig []KeyedHTTP3Transaction, idxMap []int, flowOffset int) []KeyedHTTP3Transaction {
	if orig == nil {
		return nil
	}
	out := make([]KeyedHTTP3Transaction, len(orig))
	for i, tx := range orig {
		tx.FlowIndex += flowOffset
		tx.ALPNPacketIndices = remapPacketIndices(tx.ALPNPacketIndices, idxMap)
		tx.Request = remapHTTP3Message(tx.Request, idxMap)
		tx.Response = remapHTTP3Message(tx.Response, idxMap)
		out[i] = tx
	}
	return out
}

func remapDoQTransactions(orig []DoQTransaction, idxMap []int, flowOffset int) []DoQTransaction {
	if orig == nil {
		return nil
	}
	out := make([]DoQTransaction, len(orig))
	for i, tx := range orig {
		tx.FlowIndex += flowOffset
		tx.ALPNPacketIndex = idxMap[tx.ALPNPacketIndex]
		tx.Query.PacketIndices = remapPacketIndices(tx.Query.PacketIndices, idxMap)
		tx.Reply.PacketIndices = remapPacketIndices(tx.Reply.PacketIndices, idxMap)
		out[i] = tx
	}
	return out
}

func remapDoHMessage(orig DoHMessage, idxMap []int) DoHMessage {
	orig.PacketIndices = remapPacketIndices(orig.PacketIndices, idxMap)
	orig.QPACKPacketIndices = remapPacketIndices(orig.QPACKPacketIndices, idxMap)
	if orig.TLSRecords != nil {
		orig.TLSRecords = slices.Clone(orig.TLSRecords)
		for i := range orig.TLSRecords {
			orig.TLSRecords[i].PacketIndices = remapPacketIndices(orig.TLSRecords[i].PacketIndices, idxMap)
		}
	}
	return orig
}

func remapDoHTransactions(orig []DoHTransaction, idxMap []int, flowOffset int) []DoHTransaction {
	if orig == nil {
		return nil
	}
	out := make([]DoHTransaction, len(orig))
	for i, tx := range orig {
		tx.FlowIndex += flowOffset
		if tx.Transport == DoHHTTP2 {
			tx.HTTP2ID.OpeningPacket = idxMap[tx.HTTP2ID.OpeningPacket]
		}
		tx.ALPNPacketIndices = remapPacketIndices(tx.ALPNPacketIndices, idxMap)
		tx.Query = remapDoHMessage(tx.Query, idxMap)
		tx.Reply = remapDoHMessage(tx.Reply, idxMap)
		out[i] = tx
	}
	return out
}

func remapDoTMessage(orig *DNSOverTLSMessage, idxMap []int, flowOffset int) *DNSOverTLSMessage {
	if orig == nil {
		return nil
	}
	cp := *orig
	cp.FlowIndex += flowOffset
	cp.PacketIndex = remapPacketIndex(cp.PacketIndex, idxMap)
	cp.PacketIndices = remapPacketIndices(cp.PacketIndices, idxMap)
	if cp.Records != nil {
		cp.Records = slices.Clone(cp.Records)
		for i := range cp.Records {
			cp.Records[i].PacketIndices = remapPacketIndices(cp.Records[i].PacketIndices, idxMap)
		}
	}
	return &cp
}

func remapDoTAnalysis(orig DNSOverTLSAnalysis, idxMap []int, flowOffset int) DNSOverTLSAnalysis {
	out := DNSOverTLSAnalysis{
		Transactions: make([]DNSOverTLSTransaction, len(orig.Transactions)),
		Openings:     make([]DNSOverTLSOpeningCoverage, len(orig.Openings)),
	}
	for i, tx := range orig.Transactions {
		tx.OpeningPacket = idxMap[tx.OpeningPacket]
		tx.Query = remapDoTMessage(tx.Query, idxMap, flowOffset)
		tx.Reply = remapDoTMessage(tx.Reply, idxMap, flowOffset)
		out.Transactions[i] = tx
	}
	for i, op := range orig.Openings {
		op.OpeningPacket = idxMap[op.OpeningPacket]
		op.FlowIndex += flowOffset
		out.Openings[i] = op
	}
	if len(orig.Transactions) == 0 {
		out.Transactions = nil
	}
	if len(orig.Openings) == 0 {
		out.Openings = nil
	}
	return out
}

func TestTenantQUICAndKeyedQUICAndHTTP3AndDoQ(t *testing.T) {
	h3Frames := loadFixtureEthernetFrames(t, "testdata/quic-migration-h3.pcap")
	h3Keys, err := os.ReadFile("testdata/quic-migration-h3.keys")
	if err != nil {
		t.Fatal(err)
	}
	doqFrames := loadFixtureEthernetFrames(t, "testdata/doq-exchanges.pcap")
	doqKeys, err := os.ReadFile("testdata/doq-exchanges.keys")
	if err != nil {
		t.Fatal(err)
	}

	// Build single-tenant baselines from the same Ethernet frames.
	baseH3Raw := keyedCapture(t, h3Keys, h3Frames)
	baseH3Cap, err := New(baseH3Raw)
	if err != nil {
		t.Fatal(err)
	}
	baseH3QUIC, err := baseH3Cap.QUIC(baseH3Raw)
	if err != nil || len(baseH3QUIC) == 0 {
		t.Fatalf("baseline H3 QUIC = %d, %v", len(baseH3QUIC), err)
	}
	baseH3Keyed, err := baseH3Cap.KeyedQUIC(baseH3Raw, nil)
	if err != nil || len(baseH3Keyed) == 0 {
		t.Fatalf("baseline H3 KeyedQUIC = %d, %v", len(baseH3Keyed), err)
	}
	baseH3ALPN, err := baseH3Cap.KeyedQUICWithALPN(baseH3Raw, nil)
	if err != nil || len(baseH3ALPN) == 0 {
		t.Fatalf("baseline H3 KeyedQUICWithALPN = %d, %v", len(baseH3ALPN), err)
	}
	baseH3Analysis, err := baseH3Cap.AnalyzeKeyedQUIC(baseH3Raw, nil)
	if err != nil || len(baseH3Analysis.Connections) == 0 {
		t.Fatalf("baseline H3 AnalyzeKeyedQUIC = %d, %v", len(baseH3Analysis.Connections), err)
	}
	baseH3Tx, err := baseH3Cap.KeyedHTTP3Transactions(baseH3Raw, nil)
	if err != nil || len(baseH3Tx) == 0 {
		t.Fatalf("baseline H3 KeyedHTTP3Transactions = %d, %v", len(baseH3Tx), err)
	}

	baseDoQRaw := keyedCapture(t, doqKeys, doqFrames)
	baseDoQCap, err := New(baseDoQRaw)
	if err != nil {
		t.Fatal(err)
	}
	baseDoQQUIC, err := baseDoQCap.QUIC(baseDoQRaw)
	if err != nil || len(baseDoQQUIC) == 0 {
		t.Fatalf("baseline DoQ QUIC = %d, %v", len(baseDoQQUIC), err)
	}
	baseDoQKeyed, err := baseDoQCap.KeyedQUIC(baseDoQRaw, nil)
	if err != nil || len(baseDoQKeyed) == 0 {
		t.Fatalf("baseline DoQ KeyedQUIC = %d, %v", len(baseDoQKeyed), err)
	}
	baseDoQALPN, err := baseDoQCap.KeyedQUICWithALPN(baseDoQRaw, nil)
	if err != nil || len(baseDoQALPN) == 0 {
		t.Fatalf("baseline DoQ KeyedQUICWithALPN = %d, %v", len(baseDoQALPN), err)
	}
	baseDoQAnalysis, err := baseDoQCap.AnalyzeKeyedQUIC(baseDoQRaw, nil)
	if err != nil || len(baseDoQAnalysis.Connections) == 0 {
		t.Fatalf("baseline DoQ AnalyzeKeyedQUIC = %d, %v", len(baseDoQAnalysis.Connections), err)
	}
	baseDoQTx, err := baseDoQCap.DoQTransactions(baseDoQRaw, nil)
	if err != nil || len(baseDoQTx) == 0 {
		t.Fatalf("baseline DoQ DoQTransactions = %d, %v", len(baseDoQTx), err)
	}

	// Prepend a dummy UDP flow to tenant A so its QUIC flow indices shift by +1.
	udpDummy := buildEthernetIPv4UDPFrame([4]byte{192, 0, 2, 99}, [4]byte{198, 51, 100, 99}, 50000, 53, make([]byte, 16))
	var tenantA, tenantB [][]byte
	tenantA = append(tenantA, tenantTagVLAN(udpDummy, 10))
	for _, f := range h3Frames {
		tenantA = append(tenantA, tenantTagVLAN(f, 10))
	}
	for _, f := range doqFrames {
		tenantB = append(tenantB, tenantTagVLAN(f, 20))
	}

	frames, idxA, idxB := tenantInterleave(tenantA, tenantB)
	mapA := idxA[1:] // skip leading dummy UDP packet
	mapB := idxB
	// Embed H3 keys in PcapNG DSB; supply DoQ keys via extraKeyLog.
	raw := keyedCapture(t, h3Keys, frames)
	c, err := New(raw)
	if err != nil {
		t.Fatal(err)
	}

	viewA, err := c.SelectTenant(TenantScope{VLANs: []uint16{10}})
	if err != nil {
		t.Fatal(err)
	}
	viewB, err := c.SelectTenant(TenantScope{VLANs: []uint16{20}})
	if err != nil {
		t.Fatal(err)
	}
	viewEmpty, err := c.SelectTenant(TenantScope{VLANs: []uint16{30}})
	if err != nil {
		t.Fatal(err)
	}

	// 1. QUIC / QUICFromReaderAt
	quicA := checkReaderParity(t, raw, viewA.QUIC, viewA.QUICFromReaderAt)
	wantQuicA := slices.Clone(baseH3QUIC)
	for i := range wantQuicA {
		wantQuicA[i].FlowIndex++
	}
	if !reflect.DeepEqual(quicA, wantQuicA) {
		t.Fatalf("tenant A QUIC mismatch:\ngot  %+v\nwant %+v", quicA, wantQuicA)
	}

	quicB := checkReaderParity(t, raw, viewB.QUIC, viewB.QUICFromReaderAt)
	if !reflect.DeepEqual(quicB, baseDoQQUIC) {
		t.Fatalf("tenant B QUIC mismatch:\ngot  %+v\nwant %+v", quicB, baseDoQQUIC)
	}

	quicEmpty := checkReaderParity(t, raw, viewEmpty.QUIC, viewEmpty.QUICFromReaderAt)
	if len(quicEmpty) != 0 {
		t.Fatalf("empty tenant QUIC = %+v, want empty", quicEmpty)
	}

	// 2. KeyedQUIC / KeyedQUICFromReaderAt
	keyedA := checkReaderParity(t, raw,
		func(d []byte) ([]KeyedQUICRecord, error) { return viewA.KeyedQUIC(d, doqKeys) },
		func(r io.ReaderAt) ([]KeyedQUICRecord, error) { return viewA.KeyedQUICFromReaderAt(r, doqKeys) },
	)
	if want := remapKeyedQUICRecords(baseH3Keyed, mapA, 1); !reflect.DeepEqual(keyedA, want) {
		t.Fatalf("tenant A KeyedQUIC mismatch")
	}

	keyedB := checkReaderParity(t, raw,
		func(d []byte) ([]KeyedQUICRecord, error) { return viewB.KeyedQUIC(d, doqKeys) },
		func(r io.ReaderAt) ([]KeyedQUICRecord, error) { return viewB.KeyedQUICFromReaderAt(r, doqKeys) },
	)
	if want := remapKeyedQUICRecords(baseDoQKeyed, mapB, 0); !reflect.DeepEqual(keyedB, want) {
		t.Fatalf("tenant B KeyedQUIC mismatch")
	}

	keyedEmpty := checkReaderParity(t, raw,
		func(d []byte) ([]KeyedQUICRecord, error) { return viewEmpty.KeyedQUIC(d, doqKeys) },
		func(r io.ReaderAt) ([]KeyedQUICRecord, error) { return viewEmpty.KeyedQUICFromReaderAt(r, doqKeys) },
	)
	if len(keyedEmpty) != 0 {
		t.Fatalf("empty tenant KeyedQUIC = %d, want 0", len(keyedEmpty))
	}

	// 3. KeyedQUICWithALPN / KeyedQUICWithALPNFromReaderAt
	alpnA := checkReaderParity(t, raw,
		func(d []byte) ([]KeyedQUICRecord, error) { return viewA.KeyedQUICWithALPN(d, doqKeys) },
		func(r io.ReaderAt) ([]KeyedQUICRecord, error) { return viewA.KeyedQUICWithALPNFromReaderAt(r, doqKeys) },
	)
	if want := remapKeyedQUICRecords(baseH3ALPN, mapA, 1); !reflect.DeepEqual(alpnA, want) {
		t.Fatalf("tenant A KeyedQUICWithALPN mismatch")
	}

	alpnB := checkReaderParity(t, raw,
		func(d []byte) ([]KeyedQUICRecord, error) { return viewB.KeyedQUICWithALPN(d, doqKeys) },
		func(r io.ReaderAt) ([]KeyedQUICRecord, error) { return viewB.KeyedQUICWithALPNFromReaderAt(r, doqKeys) },
	)
	if want := remapKeyedQUICRecords(baseDoQALPN, mapB, 0); !reflect.DeepEqual(alpnB, want) {
		t.Fatalf("tenant B KeyedQUICWithALPN mismatch")
	}

	// 4. AnalyzeKeyedQUIC / AnalyzeKeyedQUICFromReaderAt
	anA := checkTenantValueParity(t, raw,
		func(d []byte) (KeyedQUICAnalysis, error) { return viewA.AnalyzeKeyedQUIC(d, doqKeys) },
		func(r io.ReaderAt) (KeyedQUICAnalysis, error) { return viewA.AnalyzeKeyedQUICFromReaderAt(r, doqKeys) },
	)
	wantCovA := make([]QUICConnectionCoverage, len(baseH3Analysis.Connections))
	for i, cov := range baseH3Analysis.Connections {
		wantCovA[i] = remapQUICCoverage(cov, mapA, 1)
	}
	if !reflect.DeepEqual(anA.Connections, wantCovA) {
		t.Fatalf("tenant A AnalyzeKeyedQUIC coverage = %+v, want %+v", anA.Connections, wantCovA)
	}

	anB := checkTenantValueParity(t, raw,
		func(d []byte) (KeyedQUICAnalysis, error) { return viewB.AnalyzeKeyedQUIC(d, doqKeys) },
		func(r io.ReaderAt) (KeyedQUICAnalysis, error) { return viewB.AnalyzeKeyedQUICFromReaderAt(r, doqKeys) },
	)
	wantCovB := make([]QUICConnectionCoverage, len(baseDoQAnalysis.Connections))
	for i, cov := range baseDoQAnalysis.Connections {
		wantCovB[i] = remapQUICCoverage(cov, mapB, 0)
	}
	if !reflect.DeepEqual(anB.Connections, wantCovB) {
		t.Fatalf("tenant B AnalyzeKeyedQUIC coverage = %+v, want %+v", anB.Connections, wantCovB)
	}

	// Without doqKeys, tenant B reports MissingKey coverage and zero keyed records.
	anBNoKey := checkTenantValueParity(t, raw,
		func(d []byte) (KeyedQUICAnalysis, error) { return viewB.AnalyzeKeyedQUIC(d, nil) },
		func(r io.ReaderAt) (KeyedQUICAnalysis, error) { return viewB.AnalyzeKeyedQUICFromReaderAt(r, nil) },
	)
	if len(anBNoKey.Connections) != len(baseDoQAnalysis.Connections) ||
		anBNoKey.Connections[0].RecordIndex != -1 ||
		anBNoKey.Connections[0].Client1RTT.State != QUICProtectionMissingKey {
		t.Fatalf("tenant B without key = %+v", anBNoKey.Connections)
	}

	anEmpty := checkTenantValueParity(t, raw,
		func(d []byte) (KeyedQUICAnalysis, error) { return viewEmpty.AnalyzeKeyedQUIC(d, doqKeys) },
		func(r io.ReaderAt) (KeyedQUICAnalysis, error) {
			return viewEmpty.AnalyzeKeyedQUICFromReaderAt(r, doqKeys)
		},
	)
	if len(anEmpty.Connections) != 0 {
		t.Fatalf("empty tenant AnalyzeKeyedQUIC = %+v, want empty", anEmpty.Connections)
	}

	// 5. KeyedHTTP3Transactions / KeyedHTTP3TransactionsFromReaderAt
	h3A := checkReaderParity(t, raw,
		func(d []byte) ([]KeyedHTTP3Transaction, error) { return viewA.KeyedHTTP3Transactions(d, doqKeys) },
		func(r io.ReaderAt) ([]KeyedHTTP3Transaction, error) {
			return viewA.KeyedHTTP3TransactionsFromReaderAt(r, doqKeys)
		},
	)
	if want := remapHTTP3Transactions(baseH3Tx, mapA, 1); !reflect.DeepEqual(h3A, want) {
		t.Fatalf("tenant A KeyedHTTP3Transactions mismatch")
	}
	if fromAn, err := anA.HTTP3Transactions(); err != nil || !reflect.DeepEqual(fromAn, h3A) {
		t.Fatalf("tenant A AnalyzeKeyedQUIC.HTTP3Transactions = (%d, %v), want match", len(fromAn), err)
	}
	h3B := checkReaderParity(t, raw,
		func(d []byte) ([]KeyedHTTP3Transaction, error) { return viewB.KeyedHTTP3Transactions(d, doqKeys) },
		func(r io.ReaderAt) ([]KeyedHTTP3Transaction, error) {
			return viewB.KeyedHTTP3TransactionsFromReaderAt(r, doqKeys)
		},
	)
	if len(h3B) != 0 {
		t.Fatalf("tenant B KeyedHTTP3Transactions = %d, want 0 (tenant B is DoQ)", len(h3B))
	}

	// 6. DoQTransactions / DoQTransactionsFromReaderAt
	doqB := checkReaderParity(t, raw,
		func(d []byte) ([]DoQTransaction, error) { return viewB.DoQTransactions(d, doqKeys) },
		func(r io.ReaderAt) ([]DoQTransaction, error) { return viewB.DoQTransactionsFromReaderAt(r, doqKeys) },
	)
	if want := remapDoQTransactions(baseDoQTx, mapB, 0); !reflect.DeepEqual(doqB, want) {
		t.Fatalf("tenant B DoQTransactions mismatch")
	}
	if fromAn, err := anB.DoQTransactions(); err != nil || !reflect.DeepEqual(fromAn, doqB) {
		t.Fatalf("tenant B AnalyzeKeyedQUIC.DoQTransactions = (%d, %v), want match", len(fromAn), err)
	}
	doqA := checkReaderParity(t, raw,
		func(d []byte) ([]DoQTransaction, error) { return viewA.DoQTransactions(d, doqKeys) },
		func(r io.ReaderAt) ([]DoQTransaction, error) { return viewA.DoQTransactionsFromReaderAt(r, doqKeys) },
	)
	if len(doqA) != 0 {
		t.Fatalf("tenant A DoQTransactions = %d, want 0 (tenant A is HTTP/3)", len(doqA))
	}
	doqEmpty := checkReaderParity(t, raw,
		func(d []byte) ([]DoQTransaction, error) { return viewEmpty.DoQTransactions(d, doqKeys) },
		func(r io.ReaderAt) ([]DoQTransaction, error) {
			return viewEmpty.DoQTransactionsFromReaderAt(r, doqKeys)
		},
	)
	if len(doqEmpty) != 0 {
		t.Fatalf("empty tenant DoQTransactions = %d, want 0", len(doqEmpty))
	}
}

func TestTenantKeyedQUICDuplicateTrafficIsolation(t *testing.T) {
	// Duplicate the exact same QUIC migration + HTTP/3 traffic across two VXLAN
	// tenants (identical inner 5-tuples, CIDs, ClientHello randoms, and 1-RTT
	// packets). Both passes of scanKeyedQUIC must strictly isolate each tenant.
	h3Frames := loadFixtureEthernetFrames(t, "testdata/quic-migration-h3.pcap")
	h3Keys, err := os.ReadFile("testdata/quic-migration-h3.keys")
	if err != nil {
		t.Fatal(err)
	}
	baseRaw := keyedCapture(t, h3Keys, h3Frames)
	baseCap, err := New(baseRaw)
	if err != nil {
		t.Fatal(err)
	}
	baseALPN, err := baseCap.KeyedQUICWithALPN(baseRaw, nil)
	if err != nil || len(baseALPN) == 0 {
		t.Fatalf("baseline KeyedQUICWithALPN = %d, %v", len(baseALPN), err)
	}
	baseH3, err := baseCap.KeyedHTTP3Transactions(baseRaw, nil)
	if err != nil || len(baseH3) == 0 {
		t.Fatalf("baseline KeyedHTTP3Transactions = %d, %v", len(baseH3), err)
	}

	outerA, outerB := [4]byte{203, 0, 113, 1}, [4]byte{203, 0, 113, 2}
	udpDummy := buildEthernetIPv4UDPFrame([4]byte{192, 0, 2, 99}, [4]byte{198, 51, 100, 99}, 50000, 53, make([]byte, 16))
	var tenantA, tenantB [][]byte
	tenantA = append(tenantA, tenantWrapVXLAN(outerA, outerB, 1001, udpDummy))
	for _, f := range h3Frames {
		tenantA = append(tenantA, tenantWrapVXLAN(outerA, outerB, 1001, f))
		tenantB = append(tenantB, tenantWrapVXLAN(outerA, outerB, 2002, f))
	}

	frames, idxA, idxB := tenantInterleave(tenantA, tenantB)
	mapA := idxA[1:]
	mapB := idxB
	raw := keyedCapture(t, h3Keys, frames)
	c, err := New(raw)
	if err != nil {
		t.Fatal(err)
	}

	vxA := VXLANScope{VNI: 1001, EndpointA: netip.AddrFrom4(outerA), EndpointB: netip.AddrFrom4(outerB)}
	vxB := VXLANScope{VNI: 2002, EndpointA: netip.AddrFrom4(outerA), EndpointB: netip.AddrFrom4(outerB)}
	viewA, err := c.SelectTenant(TenantScope{VXLAN: &vxA})
	if err != nil {
		t.Fatal(err)
	}
	viewB, err := c.SelectTenant(TenantScope{VXLAN: &vxB})
	if err != nil {
		t.Fatal(err)
	}

	gotA := checkReaderParity(t, raw,
		func(d []byte) ([]KeyedQUICRecord, error) { return viewA.KeyedQUICWithALPN(d, nil) },
		func(r io.ReaderAt) ([]KeyedQUICRecord, error) { return viewA.KeyedQUICWithALPNFromReaderAt(r, nil) },
	)
	if want := remapKeyedQUICRecords(baseALPN, mapA, 1); !reflect.DeepEqual(gotA, want) {
		t.Fatalf("tenant A duplicate-traffic KeyedQUICWithALPN mismatch")
	}

	gotB := checkReaderParity(t, raw,
		func(d []byte) ([]KeyedQUICRecord, error) { return viewB.KeyedQUICWithALPN(d, nil) },
		func(r io.ReaderAt) ([]KeyedQUICRecord, error) { return viewB.KeyedQUICWithALPNFromReaderAt(r, nil) },
	)
	if want := remapKeyedQUICRecords(baseALPN, mapB, 0); !reflect.DeepEqual(gotB, want) {
		t.Fatalf("tenant B duplicate-traffic KeyedQUICWithALPN mismatch")
	}

	txA := checkReaderParity(t, raw,
		func(d []byte) ([]KeyedHTTP3Transaction, error) { return viewA.KeyedHTTP3Transactions(d, nil) },
		func(r io.ReaderAt) ([]KeyedHTTP3Transaction, error) {
			return viewA.KeyedHTTP3TransactionsFromReaderAt(r, nil)
		},
	)
	if want := remapHTTP3Transactions(baseH3, mapA, 1); !reflect.DeepEqual(txA, want) {
		t.Fatalf("tenant A duplicate-traffic KeyedHTTP3Transactions mismatch")
	}

	txB := checkReaderParity(t, raw,
		func(d []byte) ([]KeyedHTTP3Transaction, error) { return viewB.KeyedHTTP3Transactions(d, nil) },
		func(r io.ReaderAt) ([]KeyedHTTP3Transaction, error) {
			return viewB.KeyedHTTP3TransactionsFromReaderAt(r, nil)
		},
	)
	if want := remapHTTP3Transactions(baseH3, mapB, 0); !reflect.DeepEqual(txB, want) {
		t.Fatalf("tenant B duplicate-traffic KeyedHTTP3Transactions mismatch")
	}
}

func TestTenantDoHTransactions(t *testing.T) {
	dohFrames := loadFixtureEthernetFrames(t, "testdata/doh-exchanges.pcapng")
	dohKeys, err := os.ReadFile("testdata/doh-exchanges.keys")
	if err != nil {
		t.Fatal(err)
	}
	baseRaw := keyedCapture(t, dohKeys, dohFrames)
	baseCap, err := New(baseRaw)
	if err != nil {
		t.Fatal(err)
	}
	baseDoH, err := baseCap.DoHTransactions(baseRaw, nil)
	if err != nil || len(baseDoH) == 0 {
		t.Fatalf("baseline DoHTransactions = %d, %v", len(baseDoH), err)
	}
	var hasH2, hasH3 bool
	for _, row := range baseDoH {
		hasH2 = hasH2 || row.Transport == DoHHTTP2
		hasH3 = hasH3 || row.Transport == DoHHTTP3
	}
	if !hasH2 || !hasH3 {
		t.Fatalf("baseline DoH missing transport coverage: hasH2=%v hasH3=%v", hasH2, hasH3)
	}

	outerA, outerB := [4]byte{203, 0, 113, 11}, [4]byte{203, 0, 113, 12}
	udpDummy := buildEthernetIPv4UDPFrame([4]byte{192, 0, 2, 99}, [4]byte{198, 51, 100, 99}, 50000, 53, make([]byte, 16))
	var tenantA, tenantB [][]byte
	tenantA = append(tenantA, tenantWrapVXLAN(outerA, outerB, 401, udpDummy))
	for _, f := range dohFrames {
		tenantA = append(tenantA, tenantWrapVXLAN(outerA, outerB, 401, f))
		tenantB = append(tenantB, tenantWrapVXLAN(outerA, outerB, 402, f))
	}

	frames, idxA, idxB := tenantInterleave(tenantA, tenantB)
	mapA := idxA[1:]
	mapB := idxB
	raw := buildPCAPNGFixture(binary.LittleEndian, nil, frames)
	c, err := New(raw)
	if err != nil {
		t.Fatal(err)
	}

	vxA := VXLANScope{VNI: 401, EndpointA: netip.AddrFrom4(outerA), EndpointB: netip.AddrFrom4(outerB)}
	vxB := VXLANScope{VNI: 402, EndpointA: netip.AddrFrom4(outerA), EndpointB: netip.AddrFrom4(outerB)}
	vxEmpty := VXLANScope{VNI: 403, EndpointA: netip.AddrFrom4(outerA), EndpointB: netip.AddrFrom4(outerB)}

	viewA, err := c.SelectTenant(TenantScope{VXLAN: &vxA})
	if err != nil {
		t.Fatal(err)
	}
	viewB, err := c.SelectTenant(TenantScope{VXLAN: &vxB})
	if err != nil {
		t.Fatal(err)
	}
	viewEmpty, err := c.SelectTenant(TenantScope{VXLAN: &vxEmpty})
	if err != nil {
		t.Fatal(err)
	}

	gotA := checkReaderParity(t, raw,
		func(d []byte) ([]DoHTransaction, error) { return viewA.DoHTransactions(d, dohKeys) },
		func(r io.ReaderAt) ([]DoHTransaction, error) { return viewA.DoHTransactionsFromReaderAt(r, dohKeys) },
	)
	if want := remapDoHTransactions(baseDoH, mapA, 1); !reflect.DeepEqual(gotA, want) {
		t.Fatalf("tenant A DoHTransactions mismatch")
	}

	gotB := checkReaderParity(t, raw,
		func(d []byte) ([]DoHTransaction, error) { return viewB.DoHTransactions(d, dohKeys) },
		func(r io.ReaderAt) ([]DoHTransaction, error) { return viewB.DoHTransactionsFromReaderAt(r, dohKeys) },
	)
	if want := remapDoHTransactions(baseDoH, mapB, 0); !reflect.DeepEqual(gotB, want) {
		t.Fatalf("tenant B DoHTransactions mismatch")
	}

	gotEmpty := checkReaderParity(t, raw,
		func(d []byte) ([]DoHTransaction, error) { return viewEmpty.DoHTransactions(d, dohKeys) },
		func(r io.ReaderAt) ([]DoHTransaction, error) {
			return viewEmpty.DoHTransactionsFromReaderAt(r, dohKeys)
		},
	)
	if len(gotEmpty) != 0 {
		t.Fatalf("empty tenant DoHTransactions = %d, want 0", len(gotEmpty))
	}

	if _, err := viewA.DoHTransactionsFromReaderAt(nil, dohKeys); err == nil {
		t.Fatal("DoHTransactionsFromReaderAt(nil) = nil, want error")
	}
}

func TestTenantAnalyzeDNSOverTLS(t *testing.T) {
	dotFrames := loadFixtureEthernetFrames(t, "testdata/dot-exchanges.pcap")
	dotKeys, err := os.ReadFile("testdata/dot-exchanges.keys")
	if err != nil {
		t.Fatal(err)
	}
	baseRaw := keyedCapture(t, dotKeys, dotFrames)
	baseCap, err := New(baseRaw)
	if err != nil {
		t.Fatal(err)
	}
	baseDoT, err := baseCap.AnalyzeDNSOverTLS(baseRaw, nil)
	if err != nil || len(baseDoT.Openings) == 0 || len(baseDoT.Transactions) == 0 {
		t.Fatalf("baseline AnalyzeDNSOverTLS = (%d openings, %d tx), %v", len(baseDoT.Openings), len(baseDoT.Transactions), err)
	}

	udpDummy := buildEthernetIPv4UDPFrame([4]byte{192, 0, 2, 99}, [4]byte{198, 51, 100, 99}, 50000, 53, make([]byte, 16))
	var tenantA, tenantB [][]byte
	tenantA = append(tenantA, tenantTagVLAN(udpDummy, 501))
	for _, f := range dotFrames {
		tenantA = append(tenantA, tenantTagVLAN(f, 501))
		tenantB = append(tenantB, tenantTagVLAN(f, 502))
	}

	frames, idxA, idxB := tenantInterleave(tenantA, tenantB)
	mapA := idxA[1:]
	mapB := idxB
	raw := buildPCAPNGFixture(binary.LittleEndian, nil, frames)
	c, err := New(raw)
	if err != nil {
		t.Fatal(err)
	}

	viewA, err := c.SelectTenant(TenantScope{VLANs: []uint16{501}})
	if err != nil {
		t.Fatal(err)
	}
	viewB, err := c.SelectTenant(TenantScope{VLANs: []uint16{502}})
	if err != nil {
		t.Fatal(err)
	}
	viewEmpty, err := c.SelectTenant(TenantScope{VLANs: []uint16{503}})
	if err != nil {
		t.Fatal(err)
	}

	gotA := checkTenantValueParity(t, raw,
		func(d []byte) (DNSOverTLSAnalysis, error) { return viewA.AnalyzeDNSOverTLS(d, dotKeys) },
		func(r io.ReaderAt) (DNSOverTLSAnalysis, error) {
			return viewA.AnalyzeDNSOverTLSFromReaderAt(r, dotKeys)
		},
	)
	if want := remapDoTAnalysis(baseDoT, mapA, 1); !reflect.DeepEqual(gotA, want) {
		t.Fatalf("tenant A AnalyzeDNSOverTLS mismatch")
	}

	gotB := checkTenantValueParity(t, raw,
		func(d []byte) (DNSOverTLSAnalysis, error) { return viewB.AnalyzeDNSOverTLS(d, dotKeys) },
		func(r io.ReaderAt) (DNSOverTLSAnalysis, error) {
			return viewB.AnalyzeDNSOverTLSFromReaderAt(r, dotKeys)
		},
	)
	if want := remapDoTAnalysis(baseDoT, mapB, 0); !reflect.DeepEqual(gotB, want) {
		t.Fatalf("tenant B AnalyzeDNSOverTLS mismatch")
	}

	// Without keys, tenant B reports openings with MissingKey and zero transactions.
	gotBNoKey := checkTenantValueParity(t, raw,
		func(d []byte) (DNSOverTLSAnalysis, error) { return viewB.AnalyzeDNSOverTLS(d, nil) },
		func(r io.ReaderAt) (DNSOverTLSAnalysis, error) { return viewB.AnalyzeDNSOverTLSFromReaderAt(r, nil) },
	)
	if len(gotBNoKey.Transactions) != 0 || len(gotBNoKey.Openings) != len(baseDoT.Openings) ||
		gotBNoKey.Openings[0].ClientCoverage.End.Reason != TLSCoverageMissingKey {
		t.Fatalf("tenant B without key = %+v", gotBNoKey)
	}

	gotEmpty := checkTenantValueParity(t, raw,
		func(d []byte) (DNSOverTLSAnalysis, error) { return viewEmpty.AnalyzeDNSOverTLS(d, dotKeys) },
		func(r io.ReaderAt) (DNSOverTLSAnalysis, error) {
			return viewEmpty.AnalyzeDNSOverTLSFromReaderAt(r, dotKeys)
		},
	)
	if len(gotEmpty.Openings) != 0 || len(gotEmpty.Transactions) != 0 {
		t.Fatalf("empty tenant AnalyzeDNSOverTLS = %+v, want empty", gotEmpty)
	}

	if _, err := viewA.AnalyzeDNSOverTLSFromReaderAt(nil, dotKeys); err == nil {
		t.Fatal("AnalyzeDNSOverTLSFromReaderAt(nil) = nil, want error")
	}
}

func TestTenantQUICAndEncryptedDNSReaderAtSkipsOtherInterface(t *testing.T) {
	var buffer bytes.Buffer
	w, err := NewPCAPNGWriter(&buffer, PCAPNGWriterOptions{LinkType: LinkTypeEthernet})
	if err != nil {
		t.Fatal(err)
	}
	other, err := w.AddInterface(PCAPNGWriterOptions{LinkType: LinkTypeEthernet})
	if err != nil {
		t.Fatal(err)
	}
	a, b := [4]byte{192, 0, 2, 1}, [4]byte{198, 51, 100, 1}
	if err := w.WritePacket(PacketRecord{InterfaceID: other}, buildEthernetIPv4UDPFrame(a, b, 50000, 443, make([]byte, 512))); err != nil {
		t.Fatal(err)
	}
	if err := w.WritePacket(PacketRecord{InterfaceID: other}, buildEthernetIPv4TCPFrame(a, b, 50001, 853, 1, 0, TCPFlagACK, make([]byte, 512))); err != nil {
		t.Fatal(err)
	}
	raw := buffer.Bytes()
	c, err := New(raw)
	if err != nil {
		t.Fatal(err)
	}
	view, err := c.SelectTenant(TenantScope{InterfaceID: 0})
	if err != nil {
		t.Fatal(err)
	}
	packets, err := c.Packets(raw)
	if err != nil {
		t.Fatal(err)
	}
	r := tenantRestrictedReader{ReaderAt: bytes.NewReader(raw), packet: packets[0]}

	if rows, err := view.QUICFromReaderAt(r); err != nil || len(rows) != 0 {
		t.Fatalf("QUIC = %+v, %v", rows, err)
	}
	if rows, err := view.KeyedQUICFromReaderAt(r, nil); err != nil || len(rows) != 0 {
		t.Fatalf("KeyedQUIC = %+v, %v", rows, err)
	}
	if rows, err := view.KeyedQUICWithALPNFromReaderAt(r, nil); err != nil || len(rows) != 0 {
		t.Fatalf("KeyedQUICWithALPN = %+v, %v", rows, err)
	}
	if an, err := view.AnalyzeKeyedQUICFromReaderAt(r, nil); err != nil || len(an.Connections) != 0 {
		t.Fatalf("AnalyzeKeyedQUIC = %+v, %v", an, err)
	}
	if rows, err := view.KeyedHTTP3TransactionsFromReaderAt(r, nil); err != nil || len(rows) != 0 {
		t.Fatalf("KeyedHTTP3Transactions = %+v, %v", rows, err)
	}
	if rows, err := view.DoHTransactionsFromReaderAt(r, nil); err != nil || len(rows) != 0 {
		t.Fatalf("DoHTransactions = %+v, %v", rows, err)
	}
	if rows, err := view.DoQTransactionsFromReaderAt(r, nil); err != nil || len(rows) != 0 {
		t.Fatalf("DoQTransactions = %+v, %v", rows, err)
	}
	rTCP := tenantRestrictedReader{ReaderAt: bytes.NewReader(raw), packet: packets[1]}
	if an, err := view.AnalyzeDNSOverTLSFromReaderAt(rTCP, nil); err != nil || len(an.Openings) != 0 || len(an.Transactions) != 0 {
		t.Fatalf("AnalyzeDNSOverTLS = %+v, %v", an, err)
	}
}
