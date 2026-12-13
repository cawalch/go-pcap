package pcap

import (
	"bytes"
	"encoding/binary"
	"io"
	"net/netip"
	"reflect"
	"slices"
	"testing"
)

func tenantTagVLAN(frame []byte, vlan uint16) []byte {
	tag := []byte{0x81, 0x00, byte(vlan >> 8), byte(vlan)}
	return slices.Concat(frame[:12], tag, frame[12:])
}

func tenantWrapVXLAN(src, dst [4]byte, vni uint32, inner []byte) []byte {
	hdr := []byte{0x08, 0, 0, 0, byte(vni >> 16), byte(vni >> 8), byte(vni), 0}
	return buildEthernetIPv4UDPFrame(src, dst, 43000, 4789, slices.Concat(hdr, inner))
}

func checkTenantValueParity[T any](t *testing.T, raw []byte, fromBytes func([]byte) (T, error), fromReader func(io.ReaderAt) (T, error)) T {
	t.Helper()
	got, err := fromBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	other, err := fromReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, other) {
		t.Fatalf("slice = %+v; ReaderAt = %+v", got, other)
	}
	return got
}

func tenantInterleave(a, b [][]byte) (frames [][]byte, idxA, idxB []int) {
	for i := 0; i < len(a) || i < len(b); i++ {
		if i < len(a) {
			idxA = append(idxA, len(frames))
			frames = append(frames, a[i])
		}
		if i < len(b) {
			idxB = append(idxB, len(frames))
			frames = append(frames, b[i])
		}
	}
	return frames, idxA, idxB
}

func TestTenantHTTP2Transactions(t *testing.T) {
	buildH2 := func(path, reqBody, respBody string) [][]byte {
		op := newH2TestOpening(1000)
		// :method POST (0x83), :scheme http (0x86), :path <path>, :authority tenant.example
		reqHdr := append([]byte{0x83, 0x86, 4, byte(len(path))}, path...)
		reqHdr = append(reqHdr, 1, 14)
		reqHdr = append(reqHdr, "tenant.example"...)
		op.frame(0, HTTP2FrameHeaders, 4, 1, reqHdr)
		op.frame(0, HTTP2FrameData, 1, 1, []byte(reqBody))
		// :status 200 (0x88)
		op.frame(1, HTTP2FrameHeaders, 4, 1, []byte{0x88})
		op.frame(1, HTTP2FrameData, 1, 1, []byte(respBody))
		return op.frames
	}

	rawA := buildH2("/alpha", "req-a", "resp-a")
	rawB := buildH2("/beta", "req-b", "resp-b")

	// Add a preceding UDP flow only on tenant A so tenant A's HTTP/2 flow gets
	// FlowIndex 1 while tenant B's HTTP/2 flow gets FlowIndex 0.
	udpDummy := buildEthernetIPv4UDPFrame([4]byte{192, 0, 2, 99}, [4]byte{198, 51, 100, 99}, 50000, 53, make([]byte, 16))
	var tenantA, tenantB [][]byte
	tenantA = append(tenantA, tenantTagVLAN(udpDummy, 10))
	for _, f := range rawA {
		tenantA = append(tenantA, tenantTagVLAN(f, 10))
	}
	for _, f := range rawB {
		tenantB = append(tenantB, tenantTagVLAN(f, 20))
	}

	frames, idxA, idxB := tenantInterleave(tenantA, tenantB)
	raw := buildPCAPNGFixture(binary.LittleEndian, nil, frames)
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

	rowsA := checkReaderParity(t, raw, viewA.HTTP2Transactions, viewA.HTTP2TransactionsFromReaderAt)
	rowsB := checkReaderParity(t, raw, viewB.HTTP2Transactions, viewB.HTTP2TransactionsFromReaderAt)
	rowsEmpty := checkReaderParity(t, raw, viewEmpty.HTTP2Transactions, viewEmpty.HTTP2TransactionsFromReaderAt)

	if len(rowsEmpty) != 0 {
		t.Fatalf("unselected tenant got %+v, want empty", rowsEmpty)
	}
	// tenantA[0] is the UDP dummy; rawA packets start at tenantA[1] (idxA[1:]).
	// Within rawA: 0=SYN, 1=SYNACK, 2=preface+SETTINGS, 3=server SETTINGS, 4=req HEADERS, 5=req DATA, 6=resp HEADERS, 7=resp DATA.
	if len(rowsA) != 1 {
		t.Fatalf("tenant A rows = %+v, want 1", rowsA)
	}
	a := rowsA[0]
	wantPacketsA := []int{idxA[5], idxA[6], idxA[7], idxA[8]}
	if a.FlowIndex != 1 || a.StreamID != 1 || a.Request.Path != "/alpha" || string(a.Request.Body) != "req-a" ||
		a.Request.PacketIndex != idxA[5] || a.Pairing != HTTP2ResponseConfirmed || a.StatusCode != 200 ||
		a.Response == nil || string(a.Response.Body) != "resp-a" || a.Response.PacketIndex != idxA[7] ||
		!slices.Equal(a.PacketIndices, wantPacketsA) {
		t.Fatalf("tenant A row = %+v, want packets %v", a, wantPacketsA)
	}

	if len(rowsB) != 1 {
		t.Fatalf("tenant B rows = %+v, want 1", rowsB)
	}
	b := rowsB[0]
	wantPacketsB := []int{idxB[4], idxB[5], idxB[6], idxB[7]}
	if b.FlowIndex != 0 || b.StreamID != 1 || b.Request.Path != "/beta" || string(b.Request.Body) != "req-b" ||
		b.Request.PacketIndex != idxB[4] || b.Pairing != HTTP2ResponseConfirmed || b.StatusCode != 200 ||
		b.Response == nil || string(b.Response.Body) != "resp-b" || b.Response.PacketIndex != idxB[6] ||
		!slices.Equal(b.PacketIndices, wantPacketsB) {
		t.Fatalf("tenant B row = %+v, want packets %v", b, wantPacketsB)
	}
}

func TestTenantKeyedHTTP1AndAnalysis(t *testing.T) {
	// Identical 5-tuples on two VXLAN tenants: tenant A uses TLS 1.3 (embedded
	// keylog), tenant B uses TLS 1.2 (extra keylog).
	fA := newKeyedFixture(t, TLSVersion13)
	fA.send(false, TCPFlagACK, fA.seal(false, 0, TLSRecordApplicationData, "GET /tenant-a HTTP/1.1\r\nHost: a.example\r\n\r\n"))
	fA.send(true, TCPFlagACK|TCPFlagFIN, fA.seal(true, 0, TLSRecordApplicationData, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nalpha"))

	fB := newKeyedFixture(t, TLSVersion12)
	fB.send(false, TCPFlagACK, fB.seal(false, 0, TLSRecordApplicationData, "GET /tenant-b HTTP/1.1\r\nHost: b.example\r\n\r\n"))
	fB.send(true, TCPFlagACK|TCPFlagFIN, fB.seal(true, 0, TLSRecordApplicationData, "HTTP/1.1 201 Created\r\nContent-Length: 4\r\n\r\nbeta"))

	outerA, outerB := [4]byte{203, 0, 113, 1}, [4]byte{203, 0, 113, 2}
	udpDummy := buildEthernetIPv4UDPFrame([4]byte{192, 0, 2, 99}, [4]byte{198, 51, 100, 99}, 50000, 53, make([]byte, 16))

	var tenantA, tenantB [][]byte
	tenantA = append(tenantA, tenantWrapVXLAN(outerA, outerB, 101, udpDummy))
	for _, pkt := range fA.packets {
		tenantA = append(tenantA, tenantWrapVXLAN(outerA, outerB, 101, pkt))
	}
	for _, pkt := range fB.packets {
		tenantB = append(tenantB, tenantWrapVXLAN(outerA, outerB, 202, pkt))
	}

	frames, idxA, idxB := tenantInterleave(tenantA, tenantB)
	raw := keyedCapture(t, fA.keys, frames)
	c, err := New(raw)
	if err != nil {
		t.Fatal(err)
	}

	vxA := VXLANScope{VNI: 101, EndpointA: netip.AddrFrom4(outerA), EndpointB: netip.AddrFrom4(outerB)}
	vxB := VXLANScope{VNI: 202, EndpointA: netip.AddrFrom4(outerA), EndpointB: netip.AddrFrom4(outerB)}
	vxEmpty := VXLANScope{VNI: 303, EndpointA: netip.AddrFrom4(outerA), EndpointB: netip.AddrFrom4(outerB)}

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

	txA := checkReaderParity(t, raw,
		func(d []byte) ([]KeyedHTTP1Transaction, error) { return viewA.KeyedHTTP1Transactions(d, fB.keys) },
		func(r io.ReaderAt) ([]KeyedHTTP1Transaction, error) {
			return viewA.KeyedHTTP1TransactionsFromReaderAt(r, fB.keys)
		},
	)
	anA := checkTenantValueParity(t, raw,
		func(d []byte) (KeyedHTTP1Analysis, error) { return viewA.AnalyzeKeyedHTTP1(d, fB.keys) },
		func(r io.ReaderAt) (KeyedHTTP1Analysis, error) {
			return viewA.AnalyzeKeyedHTTP1FromReaderAt(r, fB.keys)
		},
	)
	if !reflect.DeepEqual(anA.Transactions, txA) {
		t.Fatalf("tenant A analysis transactions differ: %+v vs %+v", anA.Transactions, txA)
	}
	// tenantA[0] is UDP dummy; fA.packets[0] (SYN) is at idxA[1], req at idxA[6], resp at idxA[7].
	if len(txA) != 1 || txA[0].ID.OpeningPacket != idxA[1] || txA[0].Request.FlowIndex != 1 ||
		txA[0].Request.Target != "/tenant-a" || txA[0].Pairing != HTTP1ResponseConfirmed ||
		txA[0].Response == nil || string(txA[0].Response.Body) != "alpha" ||
		!slices.Equal(txA[0].PacketIndices, []int{idxA[6], idxA[7]}) {
		t.Fatalf("tenant A keyed HTTP/1 = %+v", txA)
	}
	if len(anA.Openings) != 1 || anA.Openings[0].OpeningPacket != idxA[1] || anA.Openings[0].FlowIndex != 1 {
		t.Fatalf("tenant A openings = %+v", anA.Openings)
	}

	// Without fB.keys, tenant B should report 1 opening with MissingKey and 0 transactions.
	anBNoKey := checkTenantValueParity(t, raw,
		func(d []byte) (KeyedHTTP1Analysis, error) { return viewB.AnalyzeKeyedHTTP1(d, nil) },
		func(r io.ReaderAt) (KeyedHTTP1Analysis, error) { return viewB.AnalyzeKeyedHTTP1FromReaderAt(r, nil) },
	)
	if len(anBNoKey.Transactions) != 0 || len(anBNoKey.Openings) != 1 ||
		anBNoKey.Openings[0].OpeningPacket != idxB[0] || anBNoKey.Openings[0].FlowIndex != 0 ||
		anBNoKey.Openings[0].ClientCoverage.End.Reason != TLSCoverageMissingKey {
		t.Fatalf("tenant B without key = %+v", anBNoKey)
	}

	txB := checkReaderParity(t, raw,
		func(d []byte) ([]KeyedHTTP1Transaction, error) { return viewB.KeyedHTTP1Transactions(d, fB.keys) },
		func(r io.ReaderAt) ([]KeyedHTTP1Transaction, error) {
			return viewB.KeyedHTTP1TransactionsFromReaderAt(r, fB.keys)
		},
	)
	anB := checkTenantValueParity(t, raw,
		func(d []byte) (KeyedHTTP1Analysis, error) { return viewB.AnalyzeKeyedHTTP1(d, fB.keys) },
		func(r io.ReaderAt) (KeyedHTTP1Analysis, error) {
			return viewB.AnalyzeKeyedHTTP1FromReaderAt(r, fB.keys)
		},
	)
	if !reflect.DeepEqual(anB.Transactions, txB) {
		t.Fatalf("tenant B analysis transactions differ: %+v vs %+v", anB.Transactions, txB)
	}
	if len(txB) != 1 || txB[0].ID.OpeningPacket != idxB[0] || txB[0].Request.FlowIndex != 0 ||
		txB[0].Request.Target != "/tenant-b" || txB[0].Pairing != HTTP1ResponseConfirmed ||
		txB[0].Response == nil || string(txB[0].Response.Body) != "beta" ||
		!slices.Equal(txB[0].PacketIndices, []int{idxB[5], idxB[6]}) {
		t.Fatalf("tenant B keyed HTTP/1 = %+v", txB)
	}
	if len(anB.Openings) != 1 || anB.Openings[0].OpeningPacket != idxB[0] || anB.Openings[0].FlowIndex != 0 {
		t.Fatalf("tenant B openings = %+v", anB.Openings)
	}

	anEmpty := checkTenantValueParity(t, raw,
		func(d []byte) (KeyedHTTP1Analysis, error) { return viewEmpty.AnalyzeKeyedHTTP1(d, fB.keys) },
		func(r io.ReaderAt) (KeyedHTTP1Analysis, error) {
			return viewEmpty.AnalyzeKeyedHTTP1FromReaderAt(r, fB.keys)
		},
	)
	if len(anEmpty.Transactions) != 0 || len(anEmpty.Openings) != 0 {
		t.Fatalf("unselected tenant got %+v, want empty", anEmpty)
	}
}

func TestTenantKeyedHTTP2AndAnalysis(t *testing.T) {
	buildKeyedH2 := func(version uint16, path, body string) *keyedH2Fixture {
		f := newKeyedH2(t, version)
		reqHdr := append([]byte{0x82, 0x87, 4, byte(len(path))}, path...)
		reqHdr = append(reqHdr, 1, 10)
		reqHdr = append(reqHdr, "h2.example"...)
		f.send(false, TCPFlagACK, f.record(false, buildHTTP2Frame(HTTP2FrameHeaders, 5, 1, reqHdr)))
		f.send(true, TCPFlagACK, f.record(true, buildHTTP2Frame(HTTP2FrameHeaders, 4, 1, []byte{0x88})))
		f.send(true, TCPFlagACK, f.record(true, buildHTTP2Frame(HTTP2FrameData, 1, 1, []byte(body))))
		return f
	}

	fA := buildKeyedH2(TLSVersion13, "/h2-a", "body-a")
	fB := buildKeyedH2(TLSVersion12, "/h2-b", "body-b")

	udpDummy := buildEthernetIPv4UDPFrame([4]byte{192, 0, 2, 99}, [4]byte{198, 51, 100, 99}, 50000, 53, make([]byte, 16))
	var tenantA, tenantB [][]byte
	tenantA = append(tenantA, tenantTagVLAN(udpDummy, 110))
	for _, pkt := range fA.packets {
		tenantA = append(tenantA, tenantTagVLAN(pkt, 110))
	}
	for _, pkt := range fB.packets {
		tenantB = append(tenantB, tenantTagVLAN(pkt, 220))
	}

	frames, idxA, idxB := tenantInterleave(tenantA, tenantB)
	raw := keyedCapture(t, fA.keys, frames)
	c, err := New(raw)
	if err != nil {
		t.Fatal(err)
	}

	viewA, err := c.SelectTenant(TenantScope{VLANs: []uint16{110}})
	if err != nil {
		t.Fatal(err)
	}
	viewB, err := c.SelectTenant(TenantScope{VLANs: []uint16{220}})
	if err != nil {
		t.Fatal(err)
	}
	viewEmpty, err := c.SelectTenant(TenantScope{VLANs: []uint16{330}})
	if err != nil {
		t.Fatal(err)
	}

	txA := checkReaderParity(t, raw,
		func(d []byte) ([]KeyedHTTP2Transaction, error) { return viewA.KeyedHTTP2Transactions(d, fB.keys) },
		func(r io.ReaderAt) ([]KeyedHTTP2Transaction, error) {
			return viewA.KeyedHTTP2TransactionsFromReaderAt(r, fB.keys)
		},
	)
	anA := checkTenantValueParity(t, raw,
		func(d []byte) (KeyedHTTP2Analysis, error) { return viewA.AnalyzeKeyedHTTP2(d, fB.keys) },
		func(r io.ReaderAt) (KeyedHTTP2Analysis, error) {
			return viewA.AnalyzeKeyedHTTP2FromReaderAt(r, fB.keys)
		},
	)
	if !reflect.DeepEqual(anA.Transactions, txA) {
		t.Fatalf("tenant A analysis transactions differ: %+v vs %+v", anA.Transactions, txA)
	}
	// fA.packets: 0..4 handshake, 5 client preface+settings, 6 server settings, 7 req HEADERS, 8 resp HEADERS, 9 resp DATA.
	// Offset by +1 in idxA because tenantA[0] is the UDP dummy.
	if len(txA) != 1 || txA[0].ID.OpeningPacket != idxA[1] || txA[0].ID.StreamID != 1 || txA[0].FlowIndex != 1 ||
		txA[0].Request.Path != "/h2-a" || txA[0].Pairing != HTTP2ResponseConfirmed || txA[0].StatusCode != 200 ||
		txA[0].Response == nil || string(txA[0].Response.Body) != "body-a" ||
		!slices.Equal(txA[0].PacketIndices, []int{idxA[8], idxA[9], idxA[10]}) {
		t.Fatalf("tenant A keyed HTTP/2 = %+v", txA)
	}
	if len(anA.Openings) != 1 || anA.Openings[0].OpeningPacket != idxA[1] || anA.Openings[0].FlowIndex != 1 {
		t.Fatalf("tenant A openings = %+v", anA.Openings)
	}

	// Without fB.keys, tenant B reports its opening with MissingKey and no rows.
	anBNoKey := checkTenantValueParity(t, raw,
		func(d []byte) (KeyedHTTP2Analysis, error) { return viewB.AnalyzeKeyedHTTP2(d, nil) },
		func(r io.ReaderAt) (KeyedHTTP2Analysis, error) { return viewB.AnalyzeKeyedHTTP2FromReaderAt(r, nil) },
	)
	if len(anBNoKey.Transactions) != 0 || len(anBNoKey.Openings) != 1 ||
		anBNoKey.Openings[0].OpeningPacket != idxB[0] || anBNoKey.Openings[0].FlowIndex != 0 ||
		anBNoKey.Openings[0].ClientCoverage.End.Reason != TLSCoverageMissingKey {
		t.Fatalf("tenant B without key = %+v", anBNoKey)
	}

	txB := checkReaderParity(t, raw,
		func(d []byte) ([]KeyedHTTP2Transaction, error) { return viewB.KeyedHTTP2Transactions(d, fB.keys) },
		func(r io.ReaderAt) ([]KeyedHTTP2Transaction, error) {
			return viewB.KeyedHTTP2TransactionsFromReaderAt(r, fB.keys)
		},
	)
	anB := checkTenantValueParity(t, raw,
		func(d []byte) (KeyedHTTP2Analysis, error) { return viewB.AnalyzeKeyedHTTP2(d, fB.keys) },
		func(r io.ReaderAt) (KeyedHTTP2Analysis, error) {
			return viewB.AnalyzeKeyedHTTP2FromReaderAt(r, fB.keys)
		},
	)
	if !reflect.DeepEqual(anB.Transactions, txB) {
		t.Fatalf("tenant B analysis transactions differ: %+v vs %+v", anB.Transactions, txB)
	}
	if len(txB) != 1 || txB[0].ID.OpeningPacket != idxB[0] || txB[0].ID.StreamID != 1 || txB[0].FlowIndex != 0 ||
		txB[0].Request.Path != "/h2-b" || txB[0].Pairing != HTTP2ResponseConfirmed || txB[0].StatusCode != 200 ||
		txB[0].Response == nil || string(txB[0].Response.Body) != "body-b" ||
		!slices.Equal(txB[0].PacketIndices, []int{idxB[7], idxB[8], idxB[9]}) {
		t.Fatalf("tenant B keyed HTTP/2 = %+v", txB)
	}
	if len(anB.Openings) != 1 || anB.Openings[0].OpeningPacket != idxB[0] || anB.Openings[0].FlowIndex != 0 {
		t.Fatalf("tenant B openings = %+v", anB.Openings)
	}

	anEmpty := checkTenantValueParity(t, raw,
		func(d []byte) (KeyedHTTP2Analysis, error) { return viewEmpty.AnalyzeKeyedHTTP2(d, fB.keys) },
		func(r io.ReaderAt) (KeyedHTTP2Analysis, error) {
			return viewEmpty.AnalyzeKeyedHTTP2FromReaderAt(r, fB.keys)
		},
	)
	if len(anEmpty.Transactions) != 0 || len(anEmpty.Openings) != 0 {
		t.Fatalf("unselected tenant got %+v, want empty", anEmpty)
	}
}

func TestTenantSMB2Evidence(t *testing.T) {
	local, peer := [4]byte{192, 0, 2, 1}, [4]byte{198, 51, 100, 2}
	buildSMB := func(shareName, fileName string) [][]byte {
		const clientStart, serverStart = 1001, 5001
		share := smbSessionFrame(smbNameRequest(SMB2CommandTreeConnect, shareName))
		file := smbSessionFrame(smbNameRequest(SMB2CommandCreate, fileName))
		cut := len(file) / 2
		return [][]byte{
			buildEthernetIPv4TCPFrame(local, peer, 51000, 445, clientStart-1, serverStart, TCPFlagSYN, nil),
			buildEthernetIPv4TCPFrame(peer, local, 445, 51000, serverStart-1, clientStart, TCPFlagSYN|TCPFlagACK, nil),
			buildEthernetIPv4TCPFrame(local, peer, 51000, 445, clientStart, serverStart, TCPFlagACK, share),
			buildEthernetIPv4TCPFrame(local, peer, 51000, 445, clientStart+uint32(len(share)), serverStart, TCPFlagACK, file[:cut]),
			buildEthernetIPv4TCPFrame(local, peer, 51000, 445, clientStart+uint32(len(share)+cut), serverStart, TCPFlagACK, file[cut:]),
		}
	}

	outerA, outerB := [4]byte{203, 0, 113, 10}, [4]byte{203, 0, 113, 20}
	udpDummy := buildEthernetIPv4UDPFrame([4]byte{192, 0, 2, 99}, [4]byte{198, 51, 100, 99}, 50000, 53, make([]byte, 16))

	var tenantA, tenantB [][]byte
	tenantA = append(tenantA, tenantWrapVXLAN(outerA, outerB, 501, udpDummy))
	for _, pkt := range buildSMB(`\\alpha\share`, "alpha.txt") {
		tenantA = append(tenantA, tenantWrapVXLAN(outerA, outerB, 501, pkt))
	}
	for _, pkt := range buildSMB(`\\beta\share`, "beta.txt") {
		tenantB = append(tenantB, tenantWrapVXLAN(outerA, outerB, 502, pkt))
	}

	frames, idxA, idxB := tenantInterleave(tenantA, tenantB)
	raw := buildPCAPNGFixture(binary.LittleEndian, nil, frames)
	c, err := New(raw)
	if err != nil {
		t.Fatal(err)
	}

	vxA := VXLANScope{VNI: 501, EndpointA: netip.AddrFrom4(outerA), EndpointB: netip.AddrFrom4(outerB)}
	vxB := VXLANScope{VNI: 502, EndpointA: netip.AddrFrom4(outerA), EndpointB: netip.AddrFrom4(outerB)}
	vxEmpty := VXLANScope{VNI: 503, EndpointA: netip.AddrFrom4(outerA), EndpointB: netip.AddrFrom4(outerB)}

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

	rowsA := checkReaderParity(t, raw, viewA.SMB2Evidence, viewA.SMB2EvidenceFromReaderAt)
	rowsB := checkReaderParity(t, raw, viewB.SMB2Evidence, viewB.SMB2EvidenceFromReaderAt)
	rowsEmpty := checkReaderParity(t, raw, viewEmpty.SMB2Evidence, viewEmpty.SMB2EvidenceFromReaderAt)

	if len(rowsEmpty) != 0 {
		t.Fatalf("unselected tenant got %+v, want empty", rowsEmpty)
	}
	if len(rowsA) != 2 ||
		rowsA[0].FlowIndex != 1 || rowsA[0].OpeningPacket != idxA[1] || rowsA[0].PacketIndex != idxA[3] ||
		!slices.Equal(rowsA[0].PacketIndices, []int{idxA[3]}) || rowsA[0].Message.ShareName != `\\alpha\share` ||
		rowsA[1].FlowIndex != 1 || rowsA[1].OpeningPacket != idxA[1] || rowsA[1].PacketIndex != idxA[4] ||
		!slices.Equal(rowsA[1].PacketIndices, []int{idxA[4], idxA[5]}) || rowsA[1].Message.FileName != "alpha.txt" {
		t.Fatalf("tenant A SMB2 = %+v", rowsA)
	}
	if len(rowsB) != 2 ||
		rowsB[0].FlowIndex != 0 || rowsB[0].OpeningPacket != idxB[0] || rowsB[0].PacketIndex != idxB[2] ||
		!slices.Equal(rowsB[0].PacketIndices, []int{idxB[2]}) || rowsB[0].Message.ShareName != `\\beta\share` ||
		rowsB[1].FlowIndex != 0 || rowsB[1].OpeningPacket != idxB[0] || rowsB[1].PacketIndex != idxB[3] ||
		!slices.Equal(rowsB[1].PacketIndices, []int{idxB[3], idxB[4]}) || rowsB[1].Message.FileName != "beta.txt" {
		t.Fatalf("tenant B SMB2 = %+v", rowsB)
	}
}

func TestTenantProtocolsReaderAtSkipsOtherInterface(t *testing.T) {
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
	if err := w.WritePacket(PacketRecord{InterfaceID: other}, buildEthernetIPv4TCPFrame(a, b, 50000, 445, 1, 0, TCPFlagACK, make([]byte, 512))); err != nil {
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

	if rows, err := view.HTTP2TransactionsFromReaderAt(r); err != nil || len(rows) != 0 {
		t.Fatalf("HTTP2 = %+v, %v", rows, err)
	}
	if rows, err := view.KeyedHTTP1TransactionsFromReaderAt(r, nil); err != nil || len(rows) != 0 {
		t.Fatalf("KeyedHTTP1 = %+v, %v", rows, err)
	}
	if an, err := view.AnalyzeKeyedHTTP1FromReaderAt(r, nil); err != nil || len(an.Transactions) != 0 || len(an.Openings) != 0 {
		t.Fatalf("AnalyzeKeyedHTTP1 = %+v, %v", an, err)
	}
	if rows, err := view.KeyedHTTP2TransactionsFromReaderAt(r, nil); err != nil || len(rows) != 0 {
		t.Fatalf("KeyedHTTP2 = %+v, %v", rows, err)
	}
	if an, err := view.AnalyzeKeyedHTTP2FromReaderAt(r, nil); err != nil || len(an.Transactions) != 0 || len(an.Openings) != 0 {
		t.Fatalf("AnalyzeKeyedHTTP2 = %+v, %v", an, err)
	}
	if rows, err := view.SMB2EvidenceFromReaderAt(r); err != nil || len(rows) != 0 {
		t.Fatalf("SMB2 = %+v, %v", rows, err)
	}
}
