package pcap

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestSMB2EvidenceAfterUnrelatedTCP(t *testing.T) {
	f := tempCaptureFile(t, nil)
	w, err := NewPCAPWriter(f, LinkTypeEthernet, 65535)
	if err != nil {
		t.Fatal(err)
	}
	const payloadBytes = 60 << 10
	src, dst := [4]byte{192, 0, 2, 10}, [4]byte{192, 0, 2, 20}
	noise := buildEthernetIPv4TCPFrame(src, dst, 30000, 22, 0, 0, TCPFlagACK, make([]byte, payloadBytes))
	for i, offset := 0, 0; offset <= MaxReaderAtScanBytes; i, offset = i+1, offset+payloadBytes {
		binary.BigEndian.PutUint16(noise[34:], uint16(30000+i%8)) // Spread noise across 8 unrelated TCP flows.
		binary.BigEndian.PutUint32(noise[38:], uint32(offset+1))
		if err := w.WritePacket(0, noise); err != nil {
			t.Fatal(err)
		}
	}

	share := smbNameRequest(SMB2CommandTreeConnect, `\\files.example\share`)
	binary.LittleEndian.PutUint64(share[24:], 7)
	req := smbSessionFrame(share)
	respBody := bytes.Clone(share[:64])
	binary.LittleEndian.PutUint32(respBody[16:], 1)
	resp := smbSessionFrame(respBody)
	transform := smbSessionFrame(smbTransformPacket())

	const clientStart, serverStart = 1001, 5001
	smbFrames := [][]byte{
		buildEthernetIPv4TCPFrame(src, dst, 51000, 445, clientStart-1, 0, TCPFlagSYN, nil),
		buildEthernetIPv4TCPFrame(dst, src, 445, 51000, serverStart-1, clientStart, TCPFlagSYN|TCPFlagACK, nil),
		buildEthernetIPv4TCPFrame(src, dst, 51000, 445, clientStart, serverStart, TCPFlagACK, req),
		buildEthernetIPv4TCPFrame(dst, src, 445, 51000, serverStart, clientStart+uint32(len(req)), TCPFlagACK, resp),
		buildEthernetIPv4TCPFrame(dst, src, 445, 51000, serverStart+uint32(len(resp)), clientStart+uint32(len(req)), TCPFlagACK, transform),
	}
	for _, frame := range smbFrames {
		if err := w.WritePacket(0, frame); err != nil {
			t.Fatal(err)
		}
	}

	raw, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewFromReaderAt(f, int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	records, err := c.SMB(raw)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := c.SMB2Evidence(raw)
	if err != nil || len(rows) != 3 || len(records) != 3 {
		t.Fatalf("slice = %d evidence, %d records, %v", len(rows), len(records), err)
	}
	base := c.PacketCount - len(smbFrames)
	if rows[0].FlowIndex != 8 || rows[0].OpeningPacket != base || rows[0].PacketIndex != base+2 ||
		rows[0].StreamOffset != 4 || rows[0].WireLength != len(share) ||
		!slices.Equal(rows[0].PacketIndices, []int{base + 2}) ||
		rows[0].Message.ShareName != `\\files.example\share` ||
		rows[1].FlowIndex != 8 || rows[1].PacketIndex != base+3 || !rows[1].Message.IsResponse ||
		rows[2].FlowIndex != 8 || rows[2].PacketIndex != base+4 || !rows[2].Message.IsEncrypted ||
		rows[2].StreamOffset != len(resp)+4 || rows[2].WireLength != 52 {
		t.Fatalf("unexpected evidence = %+v", rows)
	}
	for i := range rows {
		if rows[i].SMB2Record != records[i] {
			t.Fatalf("record %d mismatch: %+v != %+v", i, rows[i].SMB2Record, records[i])
		}
	}

	r := &measuredFile{File: f}
	got, err := c.SMB2EvidenceFromReaderAt(r)
	if err != nil || !reflect.DeepEqual(got, rows) || r.bytesRead >= 1<<20 {
		t.Fatalf("ReaderAt = %d rows, %v after %d bytes (%d calls)", len(got), err, r.bytesRead, r.calls)
	}
	t.Logf("ReaderAt fetched %d bytes (%d calls) from a %d-byte capture", r.bytesRead, r.calls, len(raw))
}

func TestSMB2SelectiveOpenings(t *testing.T) {
	// Cross fileWindowSize so the scan uses its selective path.
	src, dst := [4]byte{192, 0, 2, 10}, [4]byte{192, 0, 2, 20}
	noise := buildEthernetIPv4TCPFrame(src, dst, 30000, 22, 1, 0, TCPFlagACK, make([]byte, 60<<10))
	frames := [][]byte{noise, noise}

	share := smbNameRequest(SMB2CommandTreeConnect, `\\host\share`)
	file := smbNameRequest(SMB2CommandCreate, "report.pdf")
	transform := smbTransformPacket()

	// Opening 1: NetBIOS + SMB2 prefix split across 3 out-of-order segments,
	// with the first segment clipped by SYN past the 256-byte frame prefix.
	const clipped = 300
	framedShare := smbSessionFrame(share)
	beforeSYN := uint32(101)
	beforeSYN -= clipped
	frames = append(frames,
		buildEthernetIPv4TCPFrame(src, dst, 40001, 445, 100, 0, TCPFlagSYN, nil),
		buildEthernetIPv4TCPFrame(dst, src, 445, 40001, 200, 101, TCPFlagSYN|TCPFlagACK, nil),
		buildEthernetIPv4TCPFrame(src, dst, 40001, 445, 101+6, 201, TCPFlagACK, framedShare[6:]),
		buildEthernetIPv4TCPFrame(src, dst, 40001, 445, 101+3, 201, TCPFlagACK, framedShare[3:6]),
		buildEthernetIPv4TCPFrame(src, dst, 40001, 445, beforeSYN, 201, TCPFlagACK, []byte(strings.Repeat("0", clipped)+string(framedShare[:3]))),
	)

	// Opening 2: NetBIOS Session Keep-Alive (0x85 0x00 0x00 0x00) followed by SMB2.
	keepAlive := []byte{0x85, 0x00, 0x00, 0x00}
	frames = append(frames,
		buildEthernetIPv4TCPFrame(src, dst, 40002, 445, 1, 1, TCPFlagACK, append(keepAlive, smbSessionFrame(file)...)),
	)

	// Opening 3: Bare SMB2 without NetBIOS framing, plus bare SMB3 transform on server side.
	frames = append(frames,
		buildEthernetIPv4TCPFrame(src, dst, 40003, 445, 1, 1, TCPFlagACK, share),
		buildEthernetIPv4TCPFrame(dst, src, 445, 40003, 1, 1, TCPFlagACK, transform),
	)

	// Opening 4: HTTP CONNECT proxy with server reply observed first (reversed direction).
	const connectReq = "CONNECT host.example:445 HTTP/1.1\r\nHost: host.example:445\r\n\r\n"
	const connectReply = "HTTP/1.1 200 Connection Established\r\n\r\n"
	frames = append(frames,
		buildEthernetIPv4TCPFrame(dst, src, 8080, 40004, 1, 1, TCPFlagACK, []byte(connectReply)),
		buildEthernetIPv4TCPFrame(src, dst, 40004, 8080, 1, 1, TCPFlagACK, append([]byte(connectReq), smbSessionFrame(share)...)),
	)

	// Opening 5: SOCKS5 proxy wrapping SMB2.
	socksClient := []byte{
		5, 1, 0, // greeting: VER=5, NMETHODS=1, NO AUTH
		5, 1, 0, 1, 198, 51, 100, 2, 0x01, 0xbd, // CONNECT 198.51.100.2:445
	}
	socksServer := []byte{
		5, 0, // greeting reply: NO AUTH
		5, 0, 0, 1, 0, 0, 0, 0, 0, 0, // CONNECT reply: succeeded
	}
	frames = append(frames,
		buildEthernetIPv4TCPFrame(src, dst, 40005, 1080, 1, 1, TCPFlagACK, append(socksClient, smbSessionFrame(file)...)),
		buildEthernetIPv4TCPFrame(dst, src, 1080, 40005, 1, 1, TCPFlagACK, socksServer),
	)

	// Opening 6: SMB1 Negotiate followed by SMB2 in the same direction.
	smb1Neg := append([]byte{0xff, 'S', 'M', 'B'}, make([]byte, 32)...)
	frames = append(frames,
		buildEthernetIPv4TCPFrame(src, dst, 40006, 445, 1, 1, TCPFlagACK, append(smbSessionFrame(smb1Neg), smbSessionFrame(file)...)),
	)

	// Opening 7: Truncated/gapped NetBIOS prefix (ignored cleanly).
	frames = append(frames,
		buildEthernetIPv4TCPFrame(src, dst, 40007, 445, 1, 1, TCPFlagACK, framedShare[:4]),
		buildEthernetIPv4TCPFrame(src, dst, 40007, 445, 1+8, 1, TCPFlagACK, framedShare[8:]),
	)

	// Opening 8: Non-SMB client direction, SMB2 on server direction (midstream).
	frames = append(frames,
		buildEthernetIPv4TCPFrame(src, dst, 40008, 445, 1, 1, TCPFlagACK, []byte("unrelated-client-bytes")),
		buildEthernetIPv4TCPFrame(dst, src, 445, 40008, 1, 1, TCPFlagACK, smbSessionFrame(transform)),
	)

	raw := buildClassicPCAP(binary.LittleEndian, false, LinkTypeEthernet, 65535, frames)
	c, err := New(raw)
	if err != nil {
		t.Fatal(err)
	}
	records, err := c.SMB(raw)
	if err != nil {
		t.Fatal(err)
	}
	rows := checkReaderParity(t, raw, c.SMB2Evidence, c.SMB2EvidenceFromReaderAt)
	if len(rows) != 8 || len(records) != 8 {
		t.Fatalf("got %d evidence rows and %d legacy rows, want 8: %+v", len(rows), len(records), rows)
	}
	for i := range rows {
		if rows[i].SMB2Record != records[i] {
			t.Fatalf("row %d mismatch: %+v != %+v", i, rows[i].SMB2Record, records[i])
		}
	}
	if rows[0].Message.ShareName != `\\host\share` || // Opening 1: split/clipped NetBIOS+SMB2
		rows[1].Message.FileName != "report.pdf" || rows[1].StreamOffset != 8 || // Opening 2: Keep-Alive + SMB2
		rows[2].Message.ShareName != `\\host\share` || rows[2].StreamOffset != 0 || // Opening 3: bare SMB2
		!rows[3].Message.IsEncrypted || rows[3].StreamOffset != 0 || // Opening 3: bare SMB3 transform
		rows[4].Message.ShareName != `\\host\share` || rows[4].StreamOffset != len(connectReq)+4 || // Opening 4: HTTP CONNECT
		rows[5].Message.FileName != "report.pdf" || rows[5].StreamOffset != len(socksClient)+4 || // Opening 5: SOCKS5
		rows[6].Message.FileName != "report.pdf" || rows[6].StreamOffset != len(smbSessionFrame(smb1Neg))+4 || // Opening 6: SMB1 + SMB2
		!rows[7].Message.IsEncrypted || rows[7].FlowIndex != 8 { // Opening 8: server-side SMB3 transform
		t.Fatalf("unexpected selective rows: %+v", rows)
	}
}

func TestSMB2SelectiveTenantCaptureParity(t *testing.T) {
	var buf bytes.Buffer
	w, err := NewPCAPNGWriter(&buf, PCAPNGWriterOptions{LinkType: LinkTypeEthernet})
	if err != nil {
		t.Fatal(err)
	}
	ifB, err := w.AddInterface(PCAPNGWriterOptions{LinkType: LinkTypeEthernet})
	if err != nil {
		t.Fatal(err)
	}

	src, dst := [4]byte{192, 0, 2, 10}, [4]byte{192, 0, 2, 20}
	noise := buildEthernetIPv4TCPFrame(src, dst, 30000, 22, 1, 0, TCPFlagACK, make([]byte, 60<<10))
	shareA := smbSessionFrame(smbNameRequest(SMB2CommandTreeConnect, `\\tenant-a\share`))
	shareB := smbSessionFrame(smbNameRequest(SMB2CommandTreeConnect, `\\tenant-b\share`))

	// Write enough noise to cross fileWindowSize on both interfaces.
	for range 2 {
		if err := w.WritePacket(PacketRecord{InterfaceID: 0}, noise); err != nil {
			t.Fatal(err)
		}
		if err := w.WritePacket(PacketRecord{InterfaceID: ifB}, noise); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.WritePacket(PacketRecord{InterfaceID: 0}, buildEthernetIPv4TCPFrame(src, dst, 41000, 445, 1, 1, TCPFlagACK, shareA)); err != nil {
		t.Fatal(err)
	}
	if err := w.WritePacket(PacketRecord{InterfaceID: ifB}, buildEthernetIPv4TCPFrame(src, dst, 42000, 445, 1, 1, TCPFlagACK, shareB)); err != nil {
		t.Fatal(err)
	}

	raw := buf.Bytes()
	c, err := New(raw)
	if err != nil {
		t.Fatal(err)
	}
	viewA, err := c.SelectTenant(TenantScope{InterfaceID: 0})
	if err != nil {
		t.Fatal(err)
	}
	viewB, err := c.SelectTenant(TenantScope{InterfaceID: ifB})
	if err != nil {
		t.Fatal(err)
	}
	viewEmpty, err := c.SelectTenant(TenantScope{InterfaceID: 0, VLANs: []uint16{999}})
	if err != nil {
		t.Fatal(err)
	}

	rA := &measuredReaderAt{Reader: bytes.NewReader(raw)}
	rowsA := checkReaderParity(t, raw, viewA.SMB2Evidence, func(_ io.ReaderAt) ([]SMB2Evidence, error) {
		return viewA.SMB2EvidenceFromReaderAt(rA)
	})
	rowsB := checkReaderParity(t, raw, viewB.SMB2Evidence, viewB.SMB2EvidenceFromReaderAt)
	rowsEmpty := checkReaderParity(t, raw, viewEmpty.SMB2Evidence, viewEmpty.SMB2EvidenceFromReaderAt)

	if len(rowsA) != 1 || rowsA[0].FlowIndex != 1 || rowsA[0].Message.ShareName != `\\tenant-a\share` ||
		len(rowsB) != 1 || rowsB[0].FlowIndex != 1 || rowsB[0].Message.ShareName != `\\tenant-b\share` ||
		len(rowsEmpty) != 0 {
		t.Fatalf("tenant rows A=%+v B=%+v empty=%+v", rowsA, rowsB, rowsEmpty)
	}
	if rA.bytesRead >= 16<<10 {
		t.Fatalf("tenant A ReaderAt read %d bytes, expected selective skip of 60 KiB noise", rA.bytesRead)
	}
}

func TestSMB2SelectiveReaderAtBudget(t *testing.T) {
	// Capture larger than fileWindowSize with an SMB2 opening whose payload
	// requires reading beyond the initial 256-byte frame prefix.
	src, dst := [4]byte{192, 0, 2, 10}, [4]byte{192, 0, 2, 20}
	noise := buildEthernetIPv4TCPFrame(src, dst, 30000, 22, 1, 0, TCPFlagACK, make([]byte, 60<<10))
	share := smbNameRequest(SMB2CommandTreeConnect, `\\host\share`)
	// Pad a valid SMB2 frame to 16 KiB so materialization must read beyond the 256-byte prefix.
	largeSMB := smbSessionFrame(append(share, make([]byte, 16<<10)...))
	frames := [][]byte{
		noise,
		noise,
		buildEthernetIPv4TCPFrame(src, dst, 50000, 445, 1, 1, TCPFlagACK, largeSMB),
	}
	raw := buildClassicPCAP(binary.LittleEndian, false, LinkTypeEthernet, 65535, frames)
	c, err := New(raw)
	if err != nil {
		t.Fatal(err)
	}

	// Exhaust budget during the opening prefix walk.
	walkBudget := &scanReadBudget{r: bytes.NewReader(raw), remaining: 256}
	if rows, err := c.SMB2EvidenceFromReaderAt(walkBudget); rows != nil || !errors.Is(err, ErrPacketLimit) {
		t.Fatalf("prefix walk budget = %v, %v; want ErrPacketLimit", rows, err)
	}

	// Allow prefix walk to finish, then exhaust budget when materializing the 16 KiB SMB2 frame.
	materializeBudget := &scanReadBudget{r: bytes.NewReader(raw), remaining: 4096}
	if rows, err := c.SMB2EvidenceFromReaderAt(materializeBudget); rows != nil || !errors.Is(err, ErrPacketLimit) {
		t.Fatalf("materialize budget = %v, %v; want ErrPacketLimit", rows, err)
	}

	// Nil ReaderAt returns ErrInvalidHeader.
	if rows, err := c.SMB2EvidenceFromReaderAt(nil); rows != nil || !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("nil ReaderAt = %v, %v; want ErrInvalidHeader", rows, err)
	}
}

func TestHasSMBOpeningPrefix(t *testing.T) {
	cases := []struct {
		name   string
		prefix []byte
		want   bool
	}{
		{"netbios-smb2", []byte{0x00, 0x00, 0x00, 0x40, 0xfe, 'S', 'M', 'B'}, true},
		{"netbios-smb3-transform", []byte{0x00, 0x00, 0x00, 0x34, 0xfd, 'S', 'M', 'B'}, true},
		{"netbios-smb1", []byte{0x00, 0x00, 0x00, 0x40, 0xff, 'S', 'M', 'B'}, true},
		{"netbios-smb3-compress", []byte{0x00, 0x00, 0x00, 0x40, 0xfc, 'S', 'M', 'B'}, true},
		{"netbios-short", []byte{0x00, 0x00, 0x00, 0x03, 0xfe, 'S', 'M'}, false},
		{"netbios-zeros", make([]byte, 12), false},
		{"netbios-keepalive", []byte{0x85, 0x00, 0x00, 0x00}, true},
		{"netbios-keepalive-bad", []byte{0x85, 0x00, 0x00, 0x01}, false},
		{"bare-smb2", []byte{0xfe, 'S', 'M', 'B', 0x40, 0x00}, true},
		{"bare-smb3-transform", []byte{0xfd, 'S', 'M', 'B', 0x00, 0x00}, true},
		{"http-connect", []byte("CONNECT host"), true},
		{"socks5", []byte{5, 1, 0}, true},
		{"socks5-zero-methods", []byte{5, 0, 0}, false},
		{"proxy-v1", []byte("PROXY TCP4 1"), true},
		{"proxy-v2", []byte("\r\n\r\n\x00\r\nQUIT\n"), true},
		{"http-get", []byte("GET / HTTP/1"), false},
		{"ssh", []byte("SSH-2.0-Open"), false},
		{"tls", []byte{0x16, 0x03, 0x01, 0x00, 0x50}, false},
		{"empty", nil, false},
	}
	for _, tc := range cases {
		if got := hasSMBOpeningPrefix(tc.prefix); got != tc.want {
			t.Errorf("%s: hasSMBOpeningPrefix(%x) = %v, want %v", tc.name, tc.prefix, got, tc.want)
		}
	}
}
