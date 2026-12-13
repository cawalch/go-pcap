package pcap

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestHTTP2TransactionsAfterUnrelatedTCP(t *testing.T) {
	f := tempCaptureFile(t, nil)
	w, err := NewPCAPWriter(f, LinkTypeEthernet, 65535)
	if err != nil {
		t.Fatal(err)
	}
	const payloadBytes = 60 << 10
	src, dst := [4]byte{192, 0, 2, 10}, [4]byte{192, 0, 2, 20}
	noise := buildEthernetIPv4TCPFrame(src, dst, 30000, 22, 0, 0, TCPFlagACK, make([]byte, payloadBytes))
	for i, offset := 0, 0; offset <= MaxReaderAtScanBytes; i, offset = i+1, offset+payloadBytes {
		binary.BigEndian.PutUint16(noise[34:], uint16(30000+i%8)) // Spread noise across multiple unrelated TCP flows.
		binary.BigEndian.PutUint32(noise[38:], uint32(offset+1))  // Ethernet and IPv4 headers, then TCP sequence.
		if err := w.WritePacket(0, noise); err != nil {
			t.Fatal(err)
		}
	}
	opening := newH2TestOpening(100)
	opening.frame(0, HTTP2FrameHeaders, 4, 1, []byte{0x83, 0x86, 0x84}) // POST /
	opening.frame(0, HTTP2FrameData, 1, 1, []byte("ping"))
	opening.frame(1, HTTP2FrameHeaders, 4, 1, []byte{0x88}) // 200
	opening.frame(1, HTTP2FrameData, 1, 1, []byte("pong"))
	for _, frame := range opening.frames {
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
	rows, err := c.HTTP2Transactions(raw)
	if err != nil || len(rows) != 1 {
		t.Fatalf("slice = %d transactions, %v", len(rows), err)
	}
	row := rows[0]
	if row.Pairing != HTTP2ResponseConfirmed || row.StatusCode != 200 || row.FlowIndex != 8 ||
		row.Request.Method != "POST" || row.Request.Path != "/" || string(row.Request.Body) != "ping" ||
		row.Response == nil || string(row.Response.Body) != "pong" ||
		!slices.Equal(row.PacketIndices, []int{c.PacketCount - 4, c.PacketCount - 3, c.PacketCount - 2, c.PacketCount - 1}) {
		t.Fatalf("transaction = %+v", row)
	}

	r := &measuredFile{File: f}
	got, err := c.HTTP2TransactionsFromReaderAt(r)
	if err != nil || !reflect.DeepEqual(got, rows) || r.bytesRead > 1<<20 {
		t.Fatalf("ReaderAt = %d transactions, %v after %d bytes (%d calls)", len(got), err, r.bytesRead, r.calls)
	}
	t.Logf("ReaderAt fetched %d bytes (%d calls) from a %d-byte capture", r.bytesRead, r.calls, len(raw))

	var sliceExport, readerExport bytes.Buffer
	if err := c.ExtractHTTP2TransactionPCAPNG(raw, &sliceExport, row.ID()); err != nil {
		t.Fatal(err)
	}
	if err := c.ExtractHTTP2TransactionPCAPNGFromReaderAt(f, &readerExport, row.ID()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sliceExport.Bytes(), readerExport.Bytes()) {
		t.Fatal("ReaderAt export differs from slice export")
	}
	exported := readerExport.Bytes()
	reopened, err := New(exported)
	if err != nil {
		t.Fatal(err)
	}
	replayed := checkReaderParity(t, exported, reopened.HTTP2Transactions, reopened.HTTP2TransactionsFromReaderAt)
	if len(replayed) != 1 || replayed[0].Pairing != HTTP2ResponseConfirmed ||
		string(replayed[0].Request.Body) != "ping" ||
		replayed[0].Response == nil || string(replayed[0].Response.Body) != "pong" {
		t.Fatalf("replayed = %+v", replayed)
	}
}

func TestHTTP2SelectiveOpenings(t *testing.T) {
	// Cross a read window so the scan uses its selective path.
	src, dst := [4]byte{192, 0, 2, 10}, [4]byte{192, 0, 2, 20}
	noise := buildEthernetIPv4TCPFrame(src, dst, 30000, 22, 1, 0, TCPFlagACK, make([]byte, 60<<10))
	noise = slices.Concat(noise[:12], []byte{0x81, 0, 0, 42}, noise[12:])
	frames := [][]byte{noise, noise}

	settings := buildHTTP2Frame(HTTP2FrameSettings, 0, 0, nil)
	reqOne := buildHTTP2Frame(HTTP2FrameHeaders, 5, 1, []byte{0x82, 0x86, 0x84}) // GET /
	respOK := buildHTTP2Frame(HTTP2FrameHeaders, 5, 1, []byte{0x88})             // 200

	// Opening 1: 24-byte preface split across 3 segments arriving out of order,
	// with the first segment clipped by SYN past the 256-byte frame prefix.
	const clipped = 300
	beforeSYN := uint32(101)
	beforeSYN -= clipped
	preface := HTTP2ClientPreface
	frames = append(frames,
		txFrame(false, 100, 0, TCPFlagSYN, ""),
		txFrame(true, 200, 101, TCPFlagSYN|TCPFlagACK, ""),
		txFrame(true, 201, 101+uint32(len(preface)+len(settings)+len(reqOne)), TCPFlagACK, string(append(bytes.Clone(settings), respOK...))),
		txFrame(false, 101+15, 201, TCPFlagACK, string(append(append(bytes.Clone(preface[15:]), settings...), reqOne...))),
		txFrame(false, 101+6, 201, TCPFlagACK, string(preface[6:15])),
		txFrame(false, beforeSYN, 201, TCPFlagACK, strings.Repeat("0", clipped)+string(preface[:6])),
	)

	// Opening 2: truncated preface (only 20 bytes) should be ignored.
	frames = append(frames,
		txFrame(false, 1000, 0, TCPFlagSYN, ""),
		txFrame(true, 2000, 1001, TCPFlagSYN|TCPFlagACK, ""),
		txFrame(false, 1001, 2001, TCPFlagACK, string(preface[:20])),
	)

	// Opening 3: gapped preface (bytes 10..15 missing) should be ignored.
	frames = append(frames,
		txFrame(false, 3000, 0, TCPFlagSYN, ""),
		txFrame(true, 4000, 3001, TCPFlagSYN|TCPFlagACK, ""),
		txFrame(false, 3001, 4001, TCPFlagACK, string(preface[:10])),
		txFrame(false, 3001+15, 4001, TCPFlagACK, string(append(append(bytes.Clone(preface[15:]), settings...), reqOne...))),
	)

	// Opening 4: clean second HTTP/2 exchange on the same 4-tuple.
	second := newH2TestOpening(5000)
	second.frame(0, HTTP2FrameHeaders, 5, 1, []byte{0x82, 0x86, 0x85}) // GET /index.html
	second.frame(1, HTTP2FrameHeaders, 5, 1, []byte{0x88})             // 200
	frames = append(frames, second.frames...)

	rows := h2TestRows(t, frames)
	if len(rows) != 2 ||
		rows[0].Pairing != HTTP2ResponseConfirmed || rows[0].Request.Path != "/" || rows[0].StatusCode != 200 ||
		rows[1].Pairing != HTTP2ResponseConfirmed || rows[1].Request.Path != "/index.html" || rows[1].StatusCode != 200 {
		t.Fatalf("transactions = %+v", rows)
	}
}

func TestHTTP2SelectiveReaderAtBudget(t *testing.T) {
	// Build a capture larger than fileWindowSize with an HTTP/2 opening whose
	// DATA frame requires reading beyond the initial 256-byte frame prefix.
	src, dst := [4]byte{192, 0, 2, 10}, [4]byte{192, 0, 2, 20}
	noise := buildEthernetIPv4TCPFrame(src, dst, 30000, 22, 1, 0, TCPFlagACK, make([]byte, 60<<10))
	opening := newH2TestOpening(100)
	opening.frame(0, HTTP2FrameHeaders, 4, 1, []byte{0x83, 0x86, 0x84}) // POST /
	opening.frame(0, HTTP2FrameData, 1, 1, bytes.Repeat([]byte{'a'}, 16<<10))
	opening.frame(1, HTTP2FrameHeaders, 5, 1, []byte{0x88})

	frames := append([][]byte{noise, noise}, opening.frames...)
	raw := buildClassicPCAP(binary.LittleEndian, false, LinkTypeEthernet, 65535, frames)
	c, err := New(raw)
	if err != nil {
		t.Fatal(err)
	}

	// Exhaust budget during the opening prefix walk.
	walkBudget := &scanReadBudget{r: bytes.NewReader(raw), remaining: 256}
	if rows, err := scanHTTP2Transactions(c.tcpReaderAt(walkBudget), nil); rows != nil || !errors.Is(err, ErrPacketLimit) {
		t.Fatalf("prefix walk budget = %v, %v; want ErrPacketLimit", rows, err)
	}

	// Allow prefix walk to finish, then exhaust budget when materializing the 16 KiB DATA frame.
	materializeBudget := &scanReadBudget{r: bytes.NewReader(raw), remaining: 4096}
	if rows, err := scanHTTP2Transactions(c.tcpReaderAt(materializeBudget), nil); rows != nil || !errors.Is(err, ErrPacketLimit) {
		t.Fatalf("materialize budget = %v, %v; want ErrPacketLimit", rows, err)
	}
}
