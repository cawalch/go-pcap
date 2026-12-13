package pcap

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"reflect"
	"slices"
	"testing"
)

func TestKeyedHTTP1ResponseArtifactCoverage(t *testing.T) {
	const entity = "report alpha\n"
	const full = "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n" + entity
	gzip := compressHTTPTestBody(t, "gzip", []byte(entity))
	chunkedGzip := fmt.Sprintf("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n%x\r\n%s\r\n0\r\n\r\n", len(gzip), gzip)
	oversized := bytes.Repeat([]byte{'x'}, MaxHTTPBodyBytes+1)
	compressed := compressHTTPTestBody(t, "gzip", oversized)
	decodedLimit := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\nContent-Encoding: gzip\r\n\r\n%s", len(compressed), compressed)

	for _, tc := range []struct {
		name, request, response, body string
		state                         HTTPBodyState
		coverage                      HTTPArtifactCoverage
	}{
		{"content length", txGET, full, entity, HTTPBodyComplete, HTTPArtifactComplete},
		{"chunked gzip", txGET, chunkedGzip, entity, HTTPBodyComplete, HTTPArtifactComplete},
		{"empty entity", txGET, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", "", HTTPBodyComplete, HTTPArtifactComplete},
		{"missing response", txGET, "", "", HTTPBodyUnknown, HTTPArtifactUnavailable},
		{"clipped entity", txGET, full[:len(full)-6], "report ", HTTPBodyPartial, HTTPArtifactPartial},
		{"no retained prefix", txGET, full[:len(full)-len(entity)], "", HTTPBodyPartial, HTTPArtifactUnavailable},
		{"decoded limit", txGET, decodedLimit, string(oversized[:MaxHTTPBodyBytes]), HTTPBodyPartial, HTTPArtifactPartial},
		{"unsupported coding", txGET, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Encoding: br\r\n\r\nabc", "", HTTPBodyUnsupported, HTTPArtifactUnavailable},
		{"invalid chunk", txGET, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nG\r\nabc\r\n", "", HTTPBodyUnknown, HTTPArtifactUnavailable},
		{"range", txGET, "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 7-12/13\r\nContent-Length: 6\r\n\r\nalpha\n", "alpha\n", HTTPBodyComplete, HTTPArtifactPartial},
		{"206 alone", txGET, "HTTP/1.1 206 Partial Content\r\nContent-Length: 6\r\n\r\nalpha\n", "alpha\n", HTTPBodyComplete, HTTPArtifactPartial},
		{"206 empty", txGET, "HTTP/1.1 206 Partial Content\r\nContent-Length: 0\r\n\r\n", "", HTTPBodyComplete, HTTPArtifactUnavailable},
		{"range marker on 200", txGET, "HTTP/1.1 200 OK\r\ncontent-range: bytes 7-12/13\r\nContent-Length: 6\r\n\r\nalpha\n", "alpha\n", HTTPBodyComplete, HTTPArtifactPartial},
		{"HEAD", "HEAD / HTTP/1.1\r\n\r\n", full[:len(full)-len(entity)], "", HTTPBodyComplete, HTTPArtifactUnavailable},
		{"CONNECT", "CONNECT trace.example:443 HTTP/1.1\r\n\r\n", "HTTP/1.1 200 Connection Established\r\n\r\ntunnel", "", HTTPBodyComplete, HTTPArtifactUnavailable},
		{"switching protocols", txGET, "HTTP/1.1 101 Switching Protocols\r\n\r\nprotocol bytes", "", HTTPBodyComplete, HTTPArtifactUnavailable},
		{"no content", txGET, "HTTP/1.1 204 No Content\r\n\r\n", "", HTTPBodyComplete, HTTPArtifactUnavailable},
		{"reset content", txGET, "HTTP/1.1 205 Reset Content\r\nContent-Length: 0\r\n\r\n", "", HTTPBodyComplete, HTTPArtifactUnavailable},
		{"not modified", txGET, "HTTP/1.1 304 Not Modified\r\nContent-Length: 13\r\n\r\n", "", HTTPBodyComplete, HTTPArtifactUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newKeyedFixture(t, TLSVersion13)
			f.send(false, TCPFlagACK, f.seal(false, 0, TLSRecordApplicationData, tc.request))
			if tc.response != "" {
				f.send(true, TCPFlagACK, f.seal(true, 0, TLSRecordApplicationData, tc.response))
			}
			rows := keyedScan(t, f.packets, f.keys, nil)
			if len(rows) != 1 {
				t.Fatalf("transactions = %d", len(rows))
			}
			tx := rows[0]
			a := tx.ResponseArtifact()
			if a.Coverage != tc.coverage || a.BodyState != tc.state || !bytes.Equal(a.Body, []byte(tc.body)) {
				t.Fatalf("coverage = %v, body state = %v, body = %q", a.Coverage, a.BodyState, a.Body)
			}
			if a.ID != tx.ID || !slices.Equal(a.ExchangePacketIndices, tx.PacketIndices) {
				t.Fatalf("id/packets mismatch: %+v", a)
			}
			if tc.response == "" {
				if a.ResponsePlaintextOffset != -1 || a.ResponseRecords != nil {
					t.Fatalf("unconfirmed response locator = %d, records = %v", a.ResponsePlaintextOffset, a.ResponseRecords)
				}
			} else {
				if a.ResponsePlaintextOffset != tx.ResponsePlaintextOffset || len(a.ResponseRecords) == 0 || &a.ResponseRecords[0] != &tx.ResponseRecords[0] {
					t.Fatalf("confirmed response locator = %d, records = %v", a.ResponsePlaintextOffset, a.ResponseRecords)
				}
			}
			if len(a.Body) != 0 && &a.Body[0] != &tx.Response.Body[0] {
				t.Fatal("artifact body does not alias transaction body")
			}
			if len(a.ExchangePacketIndices) != 0 && &a.ExchangePacketIndices[0] != &tx.PacketIndices[0] {
				t.Fatal("artifact packets do not alias transaction packets")
			}
		})
	}

	// Unconfirmed pairing with non-nil Response still yields unavailable and -1 locator.
	unconfirmed := KeyedHTTP1Transaction{
		ID:                      KeyedHTTP1TransactionID{OpeningPacket: 1, RecordWireOffset: 2, OffsetInRecord: 3},
		Request:                 HTTP1RequestEvidence{Method: "GET"},
		Response:                &HTTP1ResponseEvidence{StatusCode: 200, Body: []byte("x"), BodyState: HTTPBodyComplete},
		Pairing:                 HTTP1ResponseAmbiguous,
		ResponsePlaintextOffset: 10,
		ResponseRecords:         []TLSRecordEvidence{{WireStart: 1, WireEnd: 2}},
		PacketIndices:           []int{4},
	}
	if a := unconfirmed.ResponseArtifact(); a.Coverage != HTTPArtifactUnavailable || a.BodyState != HTTPBodyUnknown ||
		a.Body != nil || a.ResponsePlaintextOffset != -1 || a.ResponseRecords != nil || !slices.Equal(a.ExchangePacketIndices, []int{4}) {
		t.Fatalf("unconfirmed artifact = %+v", a)
	}
}

func TestKeyedHTTP1ResponseArtifactFixture(t *testing.T) {
	raw, err := os.ReadFile("testdata/keyed-http1.pcapng")
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(raw)
	if err != nil {
		t.Fatal(err)
	}
	rows := checkReaderParity(t, raw,
		func(b []byte) ([]KeyedHTTP1Transaction, error) { return c.KeyedHTTP1Transactions(b, nil) },
		func(r io.ReaderAt) ([]KeyedHTTP1Transaction, error) {
			return c.KeyedHTTP1TransactionsFromReaderAt(r, nil)
		},
	)
	if len(rows) != 2 {
		t.Fatalf("transactions = %d", len(rows))
	}
	// First is 204 No Content -> unavailable; second is 201 Created ("reply") -> complete.
	a0 := rows[0].ResponseArtifact()
	if a0.Coverage != HTTPArtifactUnavailable || a0.BodyState != HTTPBodyComplete || a0.Body != nil ||
		a0.ResponsePlaintextOffset != rows[0].ResponsePlaintextOffset || len(a0.ResponseRecords) == 0 {
		t.Fatalf("first artifact = %+v", a0)
	}
	a1 := rows[1].ResponseArtifact()
	if a1.Coverage != HTTPArtifactComplete || a1.BodyState != HTTPBodyComplete || string(a1.Body) != "reply" ||
		a1.ResponsePlaintextOffset != rows[1].ResponsePlaintextOffset || len(a1.ResponseRecords) == 0 {
		t.Fatalf("second artifact = %+v", a1)
	}
	if &a1.Body[0] != &rows[1].Response.Body[0] || &a1.ResponseRecords[0] != &rows[1].ResponseRecords[0] || &a1.ExchangePacketIndices[0] != &rows[1].PacketIndices[0] {
		t.Fatal("fixture artifact does not alias transaction slices")
	}
}

func TestHTTP2ResponseArtifactCoverage(t *testing.T) {
	baseHeaders := []HTTPHeader{{":status", "200"}}
	for _, tc := range []struct {
		name     string
		tx       HTTP2Transaction
		wantCov  HTTPArtifactCoverage
		wantBody string
		wantSt   HTTPBodyState
		wantPkt  int
		wantOff  int
	}{
		{
			name: "complete",
			tx: HTTP2Transaction{
				StreamID: 1, Request: HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Method: "GET"}, PacketIndex: 4},
				Response:   &HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Status: "200", Headers: baseHeaders}, PacketIndex: 6, PacketPayloadOffset: 9, Body: []byte("hello"), BodyState: HTTPBodyComplete, EndStream: true},
				StatusCode: 200, Pairing: HTTP2ResponseConfirmed, PacketIndices: []int{4, 6}, SharedPackets: true,
			},
			wantCov: HTTPArtifactComplete, wantBody: "hello", wantSt: HTTPBodyComplete, wantPkt: 6, wantOff: 9,
		},
		{
			name: "empty complete",
			tx: HTTP2Transaction{
				StreamID: 1, Request: HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Method: "GET"}},
				Response:   &HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Status: "200", Headers: baseHeaders}, PacketIndex: 2, BodyState: HTTPBodyComplete, EndStream: true},
				StatusCode: 200, Pairing: HTTP2ResponseConfirmed, PacketIndices: []int{1, 2},
			},
			wantCov: HTTPArtifactComplete, wantBody: "", wantSt: HTTPBodyComplete, wantPkt: 2, wantOff: 0,
		},
		{
			name: "partial truncated",
			tx: HTTP2Transaction{
				StreamID: 1, Request: HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Method: "GET"}},
				Response:   &HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Status: "200", Headers: baseHeaders}, PacketIndex: 2, Body: []byte("pre"), BodyState: HTTPBodyPartial},
				StatusCode: 200, Pairing: HTTP2ResponseConfirmed, PacketIndices: []int{1, 2},
			},
			wantCov: HTTPArtifactPartial, wantBody: "pre", wantSt: HTTPBodyPartial, wantPkt: 2, wantOff: 0,
		},
		{
			name: "partial body limit",
			tx: HTTP2Transaction{
				StreamID: 1, Request: HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Method: "GET"}},
				Response:   &HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Status: "200", Headers: baseHeaders}, PacketIndex: 2, Body: []byte("capped"), BodyState: HTTPBodyPartial, BodyLimitExceeded: true, EndStream: true},
				StatusCode: 200, Pairing: HTTP2ResponseConfirmed, PacketIndices: []int{1, 2},
			},
			wantCov: HTTPArtifactPartial, wantBody: "capped", wantSt: HTTPBodyPartial, wantPkt: 2, wantOff: 0,
		},
		{
			name: "empty partial becomes unavailable",
			tx: HTTP2Transaction{
				StreamID: 1, Request: HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Method: "GET"}},
				Response:   &HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Status: "200", Headers: baseHeaders}, PacketIndex: 2, BodyState: HTTPBodyPartial},
				StatusCode: 200, Pairing: HTTP2ResponseConfirmed, PacketIndices: []int{1, 2},
			},
			wantCov: HTTPArtifactUnavailable, wantBody: "", wantSt: HTTPBodyPartial, wantPkt: 2, wantOff: 0,
		},
		{
			name: "206 partial content",
			tx: HTTP2Transaction{
				StreamID: 1, Request: HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Method: "GET"}},
				Response:   &HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Status: "206", Headers: []HTTPHeader{{":status", "206"}}}, PacketIndex: 2, Body: []byte("part"), BodyState: HTTPBodyComplete, EndStream: true},
				StatusCode: 206, Pairing: HTTP2ResponseConfirmed, PacketIndices: []int{1, 2},
			},
			wantCov: HTTPArtifactPartial, wantBody: "part", wantSt: HTTPBodyComplete, wantPkt: 2, wantOff: 0,
		},
		{
			name: "206 empty becomes unavailable",
			tx: HTTP2Transaction{
				StreamID: 1, Request: HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Method: "GET"}},
				Response:   &HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Status: "206", Headers: []HTTPHeader{{":status", "206"}}}, PacketIndex: 2, BodyState: HTTPBodyComplete, EndStream: true},
				StatusCode: 206, Pairing: HTTP2ResponseConfirmed, PacketIndices: []int{1, 2},
			},
			wantCov: HTTPArtifactUnavailable, wantBody: "", wantSt: HTTPBodyComplete, wantPkt: 2, wantOff: 0,
		},
		{
			name: "content-range on 200",
			tx: HTTP2Transaction{
				StreamID: 1, Request: HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Method: "GET"}},
				Response:   &HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Status: "200", Headers: []HTTPHeader{{":status", "200"}, {"Content-Range", "bytes 0-3/10"}}}, PacketIndex: 2, Body: []byte("part"), BodyState: HTTPBodyComplete, EndStream: true},
				StatusCode: 200, Pairing: HTTP2ResponseConfirmed, PacketIndices: []int{1, 2},
			},
			wantCov: HTTPArtifactPartial, wantBody: "part", wantSt: HTTPBodyComplete, wantPkt: 2, wantOff: 0,
		},
		{
			name: "HEAD",
			tx: HTTP2Transaction{
				StreamID: 1, Request: HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Method: "HEAD"}},
				Response:   &HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Status: "200", Headers: baseHeaders}, PacketIndex: 2, BodyState: HTTPBodyComplete, EndStream: true},
				StatusCode: 200, Pairing: HTTP2ResponseConfirmed, PacketIndices: []int{1, 2},
			},
			wantCov: HTTPArtifactUnavailable, wantBody: "", wantSt: HTTPBodyComplete, wantPkt: 2, wantOff: 0,
		},
		{
			name: "CONNECT 200",
			tx: HTTP2Transaction{
				StreamID: 1, Request: HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Method: "CONNECT"}},
				Response:   &HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Status: "200", Headers: baseHeaders}, PacketIndex: 2, BodyState: HTTPBodyComplete, EndStream: true},
				StatusCode: 200, Pairing: HTTP2ResponseConfirmed, PacketIndices: []int{1, 2},
			},
			wantCov: HTTPArtifactUnavailable, wantBody: "", wantSt: HTTPBodyComplete, wantPkt: 2, wantOff: 0,
		},
		{
			name: "204 no content",
			tx: HTTP2Transaction{
				StreamID: 1, Request: HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Method: "GET"}},
				Response:   &HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Status: "204", Headers: []HTTPHeader{{":status", "204"}}}, PacketIndex: 2, BodyState: HTTPBodyComplete, EndStream: true},
				StatusCode: 204, Pairing: HTTP2ResponseConfirmed, PacketIndices: []int{1, 2},
			},
			wantCov: HTTPArtifactUnavailable, wantBody: "", wantSt: HTTPBodyComplete, wantPkt: 2, wantOff: 0,
		},
		{
			name: "205 reset content",
			tx: HTTP2Transaction{
				StreamID: 1, Request: HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Method: "GET"}},
				Response:   &HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Status: "205", Headers: []HTTPHeader{{":status", "205"}}}, PacketIndex: 2, BodyState: HTTPBodyComplete, EndStream: true},
				StatusCode: 205, Pairing: HTTP2ResponseConfirmed, PacketIndices: []int{1, 2},
			},
			wantCov: HTTPArtifactUnavailable, wantBody: "", wantSt: HTTPBodyComplete, wantPkt: 2, wantOff: 0,
		},
		{
			name: "304 not modified",
			tx: HTTP2Transaction{
				StreamID: 1, Request: HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Method: "GET"}},
				Response:   &HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Status: "304", Headers: []HTTPHeader{{":status", "304"}}}, PacketIndex: 2, BodyState: HTTPBodyComplete, EndStream: true},
				StatusCode: 304, Pairing: HTTP2ResponseConfirmed, PacketIndices: []int{1, 2},
			},
			wantCov: HTTPArtifactUnavailable, wantBody: "", wantSt: HTTPBodyComplete, wantPkt: 2, wantOff: 0,
		},
		{
			name: "unsupported encoding",
			tx: HTTP2Transaction{
				StreamID: 1, Request: HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Method: "GET"}},
				Response:   &HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Status: "200", Headers: baseHeaders}, PacketIndex: 2, BodyState: HTTPBodyUnsupported, EndStream: true},
				StatusCode: 200, Pairing: HTTP2ResponseConfirmed, PacketIndices: []int{1, 2},
			},
			wantCov: HTTPArtifactUnavailable, wantBody: "", wantSt: HTTPBodyUnsupported, wantPkt: 2, wantOff: 0,
		},
		{
			name: "nil response",
			tx: HTTP2Transaction{
				StreamID: 1, Request: HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Method: "GET"}},
				Pairing: HTTP2ResponseUnseen, PacketIndices: []int{1},
			},
			wantCov: HTTPArtifactUnavailable, wantBody: "", wantSt: HTTPBodyUnknown, wantPkt: -1, wantOff: -1,
		},
		{
			name: "unconfirmed pairing",
			tx: HTTP2Transaction{
				StreamID: 1, Request: HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Method: "GET"}},
				Response:   &HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Status: "200", Headers: baseHeaders}, PacketIndex: 2, Body: []byte("x"), BodyState: HTTPBodyComplete},
				StatusCode: 200, Pairing: HTTP2ResponseAmbiguous, PacketIndices: []int{1},
			},
			wantCov: HTTPArtifactUnavailable, wantBody: "", wantSt: HTTPBodyUnknown, wantPkt: -1, wantOff: -1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := tc.tx.ResponseArtifact()
			if a.ID != tc.tx.ID() || a.Coverage != tc.wantCov || a.BodyState != tc.wantSt || string(a.Body) != tc.wantBody ||
				a.ResponsePacketIndex != tc.wantPkt || a.ResponsePacketPayloadOffset != tc.wantOff ||
				!slices.Equal(a.ExchangePacketIndices, tc.tx.PacketIndices) || a.SharedPackets != tc.tx.SharedPackets {
				t.Fatalf("got %+v", a)
			}
			if len(a.Body) != 0 && &a.Body[0] != &tc.tx.Response.Body[0] {
				t.Fatal("artifact body does not alias transaction body")
			}
			if len(a.ExchangePacketIndices) != 0 && &a.ExchangePacketIndices[0] != &tc.tx.PacketIndices[0] {
				t.Fatal("artifact packets do not alias transaction packets")
			}
		})
	}
}

func TestHTTP2ResponseArtifactFixture(t *testing.T) {
	raw, err := os.ReadFile("testdata/deployments/http2-transactions.pcapng")
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(raw)
	if err != nil {
		t.Fatal(err)
	}
	rows := checkReaderParity(t, raw, c.HTTP2Transactions, c.HTTP2TransactionsFromReaderAt)
	if len(rows) != 2 {
		t.Fatalf("transactions = %d", len(rows))
	}
	want := []HTTP2ResponseArtifact{
		{
			ID: HTTP2TransactionID{6, 0, 1}, Coverage: HTTPArtifactComplete, BodyState: HTTPBodyComplete,
			Body: []byte("one"), ResponsePacketIndex: 12, ResponsePacketPayloadOffset: 0,
			ExchangePacketIndices: []int{6, 7, 9, 11, 12, 13}, SharedPackets: true,
		},
		{
			ID: HTTP2TransactionID{6, 50, 3}, Coverage: HTTPArtifactComplete, BodyState: HTTPBodyComplete,
			Body: []byte("two"), ResponsePacketIndex: 10, ResponsePacketPayloadOffset: 0,
			ExchangePacketIndices: []int{6, 7, 8, 10}, SharedPackets: true,
		},
	}
	for i, tx := range rows {
		a := tx.ResponseArtifact()
		if !reflect.DeepEqual(a, want[i]) {
			t.Fatalf("row %d artifact = %+v, want %+v", i, a, want[i])
		}
		if &a.Body[0] != &tx.Response.Body[0] || &a.ExchangePacketIndices[0] != &tx.PacketIndices[0] {
			t.Fatalf("row %d artifact does not alias transaction slices", i)
		}
	}
}

func TestKeyedHTTP2ResponseArtifactCoverage(t *testing.T) {
	ranges := []HTTP2PlaintextRange{{Start: 10, End: 30}}
	records := []TLSRecordEvidence{{WireStart: 50, WireEnd: 80, PlaintextStart: 0, PlaintextEnd: 30, PacketIndices: []int{5}}}
	for _, tc := range []struct {
		name     string
		tx       KeyedHTTP2Transaction
		wantCov  HTTPArtifactCoverage
		wantBody string
		wantSt   HTTPBodyState
		wantOff  int
		wantMeta bool
	}{
		{
			name: "complete",
			tx: KeyedHTTP2Transaction{
				ID:      KeyedHTTP2TransactionID{OpeningPacket: 0, RecordWireOffset: 10, OffsetInRecord: 0, StreamID: 1},
				Request: HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Method: "GET"}},
				Response: &HTTP2MessageEvidence{
					HTTP2HeaderBlock: HTTP2HeaderBlock{Status: "200", Headers: []HTTPHeader{{":status", "200"}}},
					Body:             []byte("payload"), BodyState: HTTPBodyComplete, EndStream: true,
				},
				StatusCode: 200, Pairing: HTTP2ResponseConfirmed,
				ResponsePlaintextOffset: 10, ResponseRanges: ranges, ResponseRecords: records,
				PacketIndices: []int{3, 5}, SharedRecords: true, SharedPackets: true,
			},
			wantCov: HTTPArtifactComplete, wantBody: "payload", wantSt: HTTPBodyComplete, wantOff: 10, wantMeta: true,
		},
		{
			name: "partial truncated",
			tx: KeyedHTTP2Transaction{
				Request: HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Method: "GET"}},
				Response: &HTTP2MessageEvidence{
					HTTP2HeaderBlock: HTTP2HeaderBlock{Status: "200", Headers: []HTTPHeader{{":status", "200"}}},
					Body:             []byte("pre"), BodyState: HTTPBodyPartial,
				},
				StatusCode: 200, Pairing: HTTP2ResponseConfirmed,
				ResponsePlaintextOffset: 10, ResponseRanges: ranges, ResponseRecords: records,
				PacketIndices: []int{3, 5},
			},
			wantCov: HTTPArtifactPartial, wantBody: "pre", wantSt: HTTPBodyPartial, wantOff: 10, wantMeta: true,
		},
		{
			name: "empty partial becomes unavailable",
			tx: KeyedHTTP2Transaction{
				Request: HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Method: "GET"}},
				Response: &HTTP2MessageEvidence{
					HTTP2HeaderBlock: HTTP2HeaderBlock{Status: "200", Headers: []HTTPHeader{{":status", "200"}}},
					BodyState:        HTTPBodyPartial,
				},
				StatusCode: 200, Pairing: HTTP2ResponseConfirmed,
				ResponsePlaintextOffset: 10, ResponseRanges: ranges, ResponseRecords: records,
				PacketIndices: []int{3, 5},
			},
			wantCov: HTTPArtifactUnavailable, wantBody: "", wantSt: HTTPBodyPartial, wantOff: 10, wantMeta: true,
		},
		{
			name: "206 range",
			tx: KeyedHTTP2Transaction{
				Request: HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Method: "GET"}},
				Response: &HTTP2MessageEvidence{
					HTTP2HeaderBlock: HTTP2HeaderBlock{Status: "206", Headers: []HTTPHeader{{":status", "206"}, {"content-range", "bytes 0-3/8"}}},
					Body:             []byte("part"), BodyState: HTTPBodyComplete, EndStream: true,
				},
				StatusCode: 206, Pairing: HTTP2ResponseConfirmed,
				ResponsePlaintextOffset: 10, ResponseRanges: ranges, ResponseRecords: records,
				PacketIndices: []int{3, 5},
			},
			wantCov: HTTPArtifactPartial, wantBody: "part", wantSt: HTTPBodyComplete, wantOff: 10, wantMeta: true,
		},
		{
			name: "content-range on 200",
			tx: KeyedHTTP2Transaction{
				Request: HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Method: "GET"}},
				Response: &HTTP2MessageEvidence{
					HTTP2HeaderBlock: HTTP2HeaderBlock{Status: "200", Headers: []HTTPHeader{{":status", "200"}, {"content-range", "bytes 0-3/8"}}},
					Body:             []byte("part"), BodyState: HTTPBodyComplete, EndStream: true,
				},
				StatusCode: 200, Pairing: HTTP2ResponseConfirmed,
				ResponsePlaintextOffset: 10, ResponseRanges: ranges, ResponseRecords: records,
				PacketIndices: []int{3, 5},
			},
			wantCov: HTTPArtifactPartial, wantBody: "part", wantSt: HTTPBodyComplete, wantOff: 10, wantMeta: true,
		},
		{
			name: "HEAD",
			tx: KeyedHTTP2Transaction{
				Request: HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Method: "HEAD"}},
				Response: &HTTP2MessageEvidence{
					HTTP2HeaderBlock: HTTP2HeaderBlock{Status: "200", Headers: []HTTPHeader{{":status", "200"}}},
					BodyState:        HTTPBodyComplete, EndStream: true,
				},
				StatusCode: 200, Pairing: HTTP2ResponseConfirmed,
				ResponsePlaintextOffset: 10, ResponseRanges: ranges, ResponseRecords: records,
				PacketIndices: []int{3, 5},
			},
			wantCov: HTTPArtifactUnavailable, wantBody: "", wantSt: HTTPBodyComplete, wantOff: 10, wantMeta: true,
		},
		{
			name: "204 no content",
			tx: KeyedHTTP2Transaction{
				Request: HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Method: "GET"}},
				Response: &HTTP2MessageEvidence{
					HTTP2HeaderBlock: HTTP2HeaderBlock{Status: "204", Headers: []HTTPHeader{{":status", "204"}}},
					BodyState:        HTTPBodyComplete, EndStream: true,
				},
				StatusCode: 204, Pairing: HTTP2ResponseConfirmed,
				ResponsePlaintextOffset: 10, ResponseRanges: ranges, ResponseRecords: records,
				PacketIndices: []int{3, 5},
			},
			wantCov: HTTPArtifactUnavailable, wantBody: "", wantSt: HTTPBodyComplete, wantOff: 10, wantMeta: true,
		},
		{
			name: "205 reset content",
			tx: KeyedHTTP2Transaction{
				Request: HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Method: "GET"}},
				Response: &HTTP2MessageEvidence{
					HTTP2HeaderBlock: HTTP2HeaderBlock{Status: "205", Headers: []HTTPHeader{{":status", "205"}}},
					BodyState:        HTTPBodyComplete, EndStream: true,
				},
				StatusCode: 205, Pairing: HTTP2ResponseConfirmed,
				ResponsePlaintextOffset: 10, ResponseRanges: ranges, ResponseRecords: records,
				PacketIndices: []int{3, 5},
			},
			wantCov: HTTPArtifactUnavailable, wantBody: "", wantSt: HTTPBodyComplete, wantOff: 10, wantMeta: true,
		},
		{
			name: "304 not modified",
			tx: KeyedHTTP2Transaction{
				Request: HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Method: "GET"}},
				Response: &HTTP2MessageEvidence{
					HTTP2HeaderBlock: HTTP2HeaderBlock{Status: "304", Headers: []HTTPHeader{{":status", "304"}}},
					BodyState:        HTTPBodyComplete, EndStream: true,
				},
				StatusCode: 304, Pairing: HTTP2ResponseConfirmed,
				ResponsePlaintextOffset: 10, ResponseRanges: ranges, ResponseRecords: records,
				PacketIndices: []int{3, 5},
			},
			wantCov: HTTPArtifactUnavailable, wantBody: "", wantSt: HTTPBodyComplete, wantOff: 10, wantMeta: true,
		},
		{
			name: "unconfirmed pairing",
			tx: KeyedHTTP2Transaction{
				Request: HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Method: "GET"}},
				Response: &HTTP2MessageEvidence{
					HTTP2HeaderBlock: HTTP2HeaderBlock{Status: "200", Headers: []HTTPHeader{{":status", "200"}}},
					Body:             []byte("x"), BodyState: HTTPBodyComplete,
				},
				StatusCode: 200, Pairing: HTTP2ResponseAmbiguous,
				ResponsePlaintextOffset: 10, ResponseRanges: ranges, ResponseRecords: records,
				PacketIndices: []int{3},
			},
			wantCov: HTTPArtifactUnavailable, wantBody: "", wantSt: HTTPBodyUnknown, wantOff: -1, wantMeta: false,
		},
		{
			name: "nil response",
			tx: KeyedHTTP2Transaction{
				Request: HTTP2MessageEvidence{HTTP2HeaderBlock: HTTP2HeaderBlock{Method: "GET"}},
				Pairing: HTTP2ResponseUnseen, ResponsePlaintextOffset: -1,
				PacketIndices: []int{3},
			},
			wantCov: HTTPArtifactUnavailable, wantBody: "", wantSt: HTTPBodyUnknown, wantOff: -1, wantMeta: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := tc.tx.ResponseArtifact()
			if a.ID != tc.tx.ID || a.Coverage != tc.wantCov || a.BodyState != tc.wantSt || string(a.Body) != tc.wantBody ||
				a.ResponsePlaintextOffset != tc.wantOff || a.SharedRecords != tc.tx.SharedRecords || a.SharedPackets != tc.tx.SharedPackets ||
				!slices.Equal(a.ExchangePacketIndices, tc.tx.PacketIndices) {
				t.Fatalf("got %+v", a)
			}
			if tc.wantMeta {
				if len(a.ResponseRanges) == 0 || &a.ResponseRanges[0] != &tc.tx.ResponseRanges[0] ||
					len(a.ResponseRecords) == 0 || &a.ResponseRecords[0] != &tc.tx.ResponseRecords[0] {
					t.Fatalf("response metadata not aliased: %+v", a)
				}
			} else if a.ResponseRanges != nil || a.ResponseRecords != nil {
				t.Fatalf("unexpected response metadata: %+v", a)
			}
			if len(a.Body) != 0 && &a.Body[0] != &tc.tx.Response.Body[0] {
				t.Fatal("artifact body does not alias transaction body")
			}
			if len(a.ExchangePacketIndices) != 0 && &a.ExchangePacketIndices[0] != &tc.tx.PacketIndices[0] {
				t.Fatal("artifact packets do not alias transaction packets")
			}
		})
	}
}

func TestKeyedHTTP2ResponseArtifactFixture(t *testing.T) {
	raw, err := os.ReadFile("testdata/keyed-http2.pcapng")
	if err != nil {
		t.Fatal(err)
	}
	rows := keyedH2Rows(t, raw, nil)
	if len(rows) != 2 {
		t.Fatalf("transactions = %d", len(rows))
	}
	// Stream 1 is POST /one -> 200 "download"; stream 3 is GET /two -> 204 No Content.
	a0 := rows[0].ResponseArtifact()
	if a0.ID != rows[0].ID || a0.Coverage != HTTPArtifactComplete || a0.BodyState != HTTPBodyComplete ||
		string(a0.Body) != "download" || a0.ResponsePlaintextOffset != 33 || !a0.SharedRecords || !a0.SharedPackets ||
		!slices.Equal(a0.ExchangePacketIndices, []int{7, 8, 9, 10, 11, 12, 13}) ||
		!slices.Equal(a0.ResponseRanges, []HTTP2PlaintextRange{{19, 79}}) || len(a0.ResponseRecords) == 0 {
		t.Fatalf("stream 1 artifact = %+v", a0)
	}
	if &a0.Body[0] != &rows[0].Response.Body[0] || &a0.ResponseRanges[0] != &rows[0].ResponseRanges[0] ||
		&a0.ResponseRecords[0] != &rows[0].ResponseRecords[0] || &a0.ExchangePacketIndices[0] != &rows[0].PacketIndices[0] {
		t.Fatal("stream 1 artifact does not alias transaction slices")
	}
	a1 := rows[1].ResponseArtifact()
	if a1.ID != rows[1].ID || a1.Coverage != HTTPArtifactUnavailable || a1.BodyState != HTTPBodyComplete ||
		a1.Body != nil || a1.ResponsePlaintextOffset != 9 || !a1.SharedRecords || !a1.SharedPackets ||
		!slices.Equal(a1.ExchangePacketIndices, []int{7, 10}) ||
		!slices.Equal(a1.ResponseRanges, []HTTP2PlaintextRange{{9, 19}}) || len(a1.ResponseRecords) == 0 {
		t.Fatalf("stream 3 artifact = %+v", a1)
	}
}

func TestKeyedHTTP3ResponseArtifactCoverage(t *testing.T) {
	reqSec := func(method string) *HTTP3MessageEvidence {
		return &HTTP3MessageEvidence{
			Sections: []HTTP3SectionEvidence{{
				QPACKFieldSection: QPACKFieldSection{State: QPACKDecoded, Headers: []HTTPHeader{{":method", method}, {":scheme", "https"}, {":path", "/"}}},
				Kind:              HTTP3InitialSection,
			}},
		}
	}
	respSec := func(status string, extra ...HTTPHeader) []HTTP3SectionEvidence {
		hdrs := append([]HTTPHeader{{":status", status}}, extra...)
		return []HTTP3SectionEvidence{{
			QPACKFieldSection: QPACKFieldSection{State: QPACKDecoded, Headers: hdrs},
			Kind:              HTTP3InitialSection,
		}}
	}
	alpn := []int{1}
	respPkts := []int{8, 9}
	qpackPkts := []int{3, 5}

	for _, tc := range []struct {
		name     string
		tx       KeyedHTTP3Transaction
		wantCov  HTTPArtifactCoverage
		wantBody string
		wantSt   HTTPBodyState
	}{
		{
			name: "complete",
			tx: KeyedHTTP3Transaction{
				ConnectionIndex: 1, StreamID: 0, Request: reqSec("GET"), ALPNPacketIndices: alpn, StatusCode: 200,
				Response: &HTTP3MessageEvidence{
					Sections: respSec("200"), PacketIndices: respPkts, QPACKPacketIndices: qpackPkts,
					Body: []byte("h3-body"), BodyState: HTTPBodyComplete, EndStream: true, SharedPackets: true,
				},
			},
			wantCov: HTTPArtifactComplete, wantBody: "h3-body", wantSt: HTTPBodyComplete,
		},
		{
			name: "empty complete",
			tx: KeyedHTTP3Transaction{
				ConnectionIndex: 0, StreamID: 4, Request: reqSec("GET"), ALPNPacketIndices: alpn, StatusCode: 200,
				Response: &HTTP3MessageEvidence{
					Sections: respSec("200"), PacketIndices: respPkts, BodyState: HTTPBodyComplete, EndStream: true,
				},
			},
			wantCov: HTTPArtifactComplete, wantBody: "", wantSt: HTTPBodyComplete,
		},
		{
			name: "partial truncated",
			tx: KeyedHTTP3Transaction{
				StreamID: 0, Request: reqSec("GET"), ALPNPacketIndices: alpn, StatusCode: 200,
				Response: &HTTP3MessageEvidence{
					Sections: respSec("200"), PacketIndices: respPkts, Body: []byte("ab"), BodyState: HTTPBodyPartial,
				},
			},
			wantCov: HTTPArtifactPartial, wantBody: "ab", wantSt: HTTPBodyPartial,
		},
		{
			name: "empty partial becomes unavailable",
			tx: KeyedHTTP3Transaction{
				StreamID: 0, Request: reqSec("GET"), ALPNPacketIndices: alpn, StatusCode: 200,
				Response: &HTTP3MessageEvidence{
					Sections: respSec("200"), PacketIndices: respPkts, BodyState: HTTPBodyPartial,
				},
			},
			wantCov: HTTPArtifactUnavailable, wantBody: "", wantSt: HTTPBodyPartial,
		},
		{
			name: "206 partial content",
			tx: KeyedHTTP3Transaction{
				StreamID: 0, Request: reqSec("GET"), ALPNPacketIndices: alpn, StatusCode: 206,
				Response: &HTTP3MessageEvidence{
					Sections: respSec("206", HTTPHeader{"content-range", "bytes 0-3/10"}), PacketIndices: respPkts,
					Body: []byte("part"), BodyState: HTTPBodyComplete, EndStream: true,
				},
			},
			wantCov: HTTPArtifactPartial, wantBody: "part", wantSt: HTTPBodyComplete,
		},
		{
			name: "content-range on 200",
			tx: KeyedHTTP3Transaction{
				StreamID: 0, Request: reqSec("GET"), ALPNPacketIndices: alpn, StatusCode: 200,
				Response: &HTTP3MessageEvidence{
					Sections: respSec("200", HTTPHeader{"Content-Range", "bytes 0-3/10"}), PacketIndices: respPkts,
					Body: []byte("part"), BodyState: HTTPBodyComplete, EndStream: true,
				},
			},
			wantCov: HTTPArtifactPartial, wantBody: "part", wantSt: HTTPBodyComplete,
		},
		{
			name: "gap downgrades complete to partial",
			tx: KeyedHTTP3Transaction{
				StreamID: 0, Request: reqSec("GET"), ALPNPacketIndices: alpn, StatusCode: 200,
				Response: &HTTP3MessageEvidence{
					Sections: respSec("200"), PacketIndices: respPkts, Body: []byte("ab"), BodyState: HTTPBodyComplete, Gap: true,
				},
			},
			wantCov: HTTPArtifactPartial, wantBody: "ab", wantSt: HTTPBodyComplete,
		},
		{
			name: "reset with empty body becomes unavailable",
			tx: KeyedHTTP3Transaction{
				StreamID: 0, Request: reqSec("GET"), ALPNPacketIndices: alpn, StatusCode: 200,
				Response: &HTTP3MessageEvidence{
					Sections: respSec("200"), PacketIndices: respPkts, BodyState: HTTPBodyComplete, Reset: true,
				},
			},
			wantCov: HTTPArtifactUnavailable, wantBody: "", wantSt: HTTPBodyComplete,
		},
		{
			name: "invalid response",
			tx: KeyedHTTP3Transaction{
				StreamID: 0, Request: reqSec("GET"), ALPNPacketIndices: alpn, StatusCode: 200,
				Response: &HTTP3MessageEvidence{
					Sections: respSec("200"), PacketIndices: respPkts, Body: []byte("x"), BodyState: HTTPBodyComplete, Invalid: true,
				},
			},
			wantCov: HTTPArtifactUnavailable, wantBody: "", wantSt: HTTPBodyComplete,
		},
		{
			name: "HEAD",
			tx: KeyedHTTP3Transaction{
				StreamID: 0, Request: reqSec("HEAD"), ALPNPacketIndices: alpn, StatusCode: 200,
				Response: &HTTP3MessageEvidence{
					Sections: respSec("200"), PacketIndices: respPkts, BodyState: HTTPBodyComplete, EndStream: true,
				},
			},
			wantCov: HTTPArtifactUnavailable, wantBody: "", wantSt: HTTPBodyComplete,
		},
		{
			name: "CONNECT 200",
			tx: KeyedHTTP3Transaction{
				StreamID: 0, Request: reqSec("CONNECT"), ALPNPacketIndices: alpn, StatusCode: 200,
				Response: &HTTP3MessageEvidence{
					Sections: respSec("200"), PacketIndices: respPkts, BodyState: HTTPBodyComplete, EndStream: true,
				},
			},
			wantCov: HTTPArtifactUnavailable, wantBody: "", wantSt: HTTPBodyComplete,
		},
		{
			name: "204 no content",
			tx: KeyedHTTP3Transaction{
				StreamID: 0, Request: reqSec("GET"), ALPNPacketIndices: alpn, StatusCode: 204,
				Response: &HTTP3MessageEvidence{
					Sections: respSec("204"), PacketIndices: respPkts, BodyState: HTTPBodyComplete, EndStream: true,
				},
			},
			wantCov: HTTPArtifactUnavailable, wantBody: "", wantSt: HTTPBodyComplete,
		},
		{
			name: "205 reset content",
			tx: KeyedHTTP3Transaction{
				StreamID: 0, Request: reqSec("GET"), ALPNPacketIndices: alpn, StatusCode: 205,
				Response: &HTTP3MessageEvidence{
					Sections: respSec("205"), PacketIndices: respPkts, BodyState: HTTPBodyComplete, EndStream: true,
				},
			},
			wantCov: HTTPArtifactUnavailable, wantBody: "", wantSt: HTTPBodyComplete,
		},
		{
			name: "304 not modified",
			tx: KeyedHTTP3Transaction{
				StreamID: 0, Request: reqSec("GET"), ALPNPacketIndices: alpn, StatusCode: 304,
				Response: &HTTP3MessageEvidence{
					Sections: respSec("304"), PacketIndices: respPkts, BodyState: HTTPBodyComplete, EndStream: true,
				},
			},
			wantCov: HTTPArtifactUnavailable, wantBody: "", wantSt: HTTPBodyComplete,
		},
		{
			name: "unobserved status",
			tx: KeyedHTTP3Transaction{
				StreamID: 0, Request: reqSec("GET"), ALPNPacketIndices: alpn, StatusCode: 0,
				Response: &HTTP3MessageEvidence{
					Sections:      []HTTP3SectionEvidence{{QPACKFieldSection: QPACKFieldSection{State: QPACKBlocked}, Kind: HTTP3UnclassifiedSection}},
					PacketIndices: respPkts, BodyState: HTTPBodyUnknown,
				},
			},
			wantCov: HTTPArtifactUnavailable, wantBody: "", wantSt: HTTPBodyUnknown,
		},
		{
			name: "nil response",
			tx: KeyedHTTP3Transaction{
				ConnectionIndex: 2, StreamID: 4, Request: reqSec("GET"), ALPNPacketIndices: alpn,
			},
			wantCov: HTTPArtifactUnavailable, wantBody: "", wantSt: HTTPBodyUnknown,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := tc.tx.ResponseArtifact()
			if a.ConnectionIndex != tc.tx.ConnectionIndex || a.StreamID != tc.tx.StreamID ||
				a.Coverage != tc.wantCov || a.BodyState != tc.wantSt || string(a.Body) != tc.wantBody ||
				!slices.Equal(a.ALPNPacketIndices, tc.tx.ALPNPacketIndices) {
				t.Fatalf("got %+v", a)
			}
			if tc.tx.Response == nil {
				if a.ResponsePacketIndices != nil || a.ResponseQPACKPacketIndices != nil || a.SharedPackets {
					t.Fatalf("nil response artifact = %+v", a)
				}
			} else {
				if !slices.Equal(a.ResponsePacketIndices, tc.tx.Response.PacketIndices) ||
					!slices.Equal(a.ResponseQPACKPacketIndices, tc.tx.Response.QPACKPacketIndices) ||
					a.SharedPackets != tc.tx.Response.SharedPackets {
					t.Fatalf("response metadata = %+v", a)
				}
				if len(a.ResponsePacketIndices) != 0 && &a.ResponsePacketIndices[0] != &tc.tx.Response.PacketIndices[0] {
					t.Fatal("response packets do not alias transaction")
				}
				if len(a.ResponseQPACKPacketIndices) != 0 && &a.ResponseQPACKPacketIndices[0] != &tc.tx.Response.QPACKPacketIndices[0] {
					t.Fatal("QPACK packets do not alias transaction")
				}
			}
			if len(a.Body) != 0 && &a.Body[0] != &tc.tx.Response.Body[0] {
				t.Fatal("artifact body does not alias transaction body")
			}
			if len(a.ALPNPacketIndices) != 0 && &a.ALPNPacketIndices[0] != &tc.tx.ALPNPacketIndices[0] {
				t.Fatal("ALPN packets do not alias transaction")
			}
		})
	}
}

func TestKeyedHTTP3ResponseArtifactFixtures(t *testing.T) {
	t.Run("http3-framing", func(t *testing.T) {
		raw, err := os.ReadFile("testdata/http3-framing.pcapng")
		if err != nil {
			t.Fatal(err)
		}
		c, err := New(raw)
		if err != nil {
			t.Fatal(err)
		}
		rows := checkReaderParity(t, raw,
			func(b []byte) ([]KeyedHTTP3Transaction, error) { return c.KeyedHTTP3Transactions(b, nil) },
			func(r io.ReaderAt) ([]KeyedHTTP3Transaction, error) {
				return c.KeyedHTTP3TransactionsFromReaderAt(r, nil)
			},
		)
		if len(rows) != 1 {
			t.Fatalf("transactions = %d", len(rows))
		}
		a := rows[0].ResponseArtifact()
		if a.ConnectionIndex != 0 || a.StreamID != 0 || a.Coverage != HTTPArtifactComplete ||
			a.BodyState != HTTPBodyComplete || string(a.Body) != "response" ||
			!slices.Equal(a.ResponsePacketIndices, []int{11}) || !slices.Equal(a.ALPNPacketIndices, []int{1}) {
			t.Fatalf("artifact = %+v", a)
		}
		if &a.Body[0] != &rows[0].Response.Body[0] || &a.ResponsePacketIndices[0] != &rows[0].Response.PacketIndices[0] ||
			&a.ALPNPacketIndices[0] != &rows[0].ALPNPacketIndices[0] {
			t.Fatal("artifact does not alias transaction slices")
		}
	})

	t.Run("quic-migration-h3", func(t *testing.T) {
		raw, err := os.ReadFile("testdata/quic-migration-h3.pcap")
		if err != nil {
			t.Fatal(err)
		}
		keys, err := os.ReadFile("testdata/quic-migration-h3.keys")
		if err != nil {
			t.Fatal(err)
		}
		c, err := New(raw)
		if err != nil {
			t.Fatal(err)
		}
		rows := checkReaderParity(t, raw,
			func(b []byte) ([]KeyedHTTP3Transaction, error) { return c.KeyedHTTP3Transactions(b, keys) },
			func(r io.ReaderAt) ([]KeyedHTTP3Transaction, error) {
				return c.KeyedHTTP3TransactionsFromReaderAt(r, keys)
			},
		)
		if len(rows) == 0 {
			t.Fatal("expected keyed HTTP/3 transactions in quic-migration-h3.pcap")
		}
		var sawComplete bool
		for i, tx := range rows {
			a := tx.ResponseArtifact()
			if a.ConnectionIndex != tx.ConnectionIndex || a.StreamID != tx.StreamID ||
				!slices.Equal(a.ALPNPacketIndices, tx.ALPNPacketIndices) {
				t.Fatalf("row %d artifact = %+v", i, a)
			}
			if a.Coverage == HTTPArtifactComplete {
				sawComplete = true
				if len(a.Body) != 0 && &a.Body[0] != &tx.Response.Body[0] {
					t.Fatalf("row %d artifact body does not alias transaction", i)
				}
			}
		}
		if !sawComplete {
			t.Fatalf("expected at least one complete HTTP/3 response artifact in %d rows", len(rows))
		}
	})
}
