package pcap

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// HTTPArtifactCoverage describes the available scan input for an HTTP response
// representation across HTTP/1, HTTP/2, and HTTP/3 transactions.
type HTTPArtifactCoverage = HTTP1ArtifactCoverage

const (
	// HTTPArtifactUnavailable indicates there is no observable scan input.
	HTTPArtifactUnavailable HTTPArtifactCoverage = HTTP1ArtifactUnavailable
	// HTTPArtifactPartial indicates a retained prefix or range. A scan of
	// these bytes covers only the available portion of the representation.
	HTTPArtifactPartial HTTPArtifactCoverage = HTTP1ArtifactPartial
	// HTTPArtifactComplete indicates a complete decoded representation,
	// including one with zero bytes.
	HTTPArtifactComplete HTTPArtifactCoverage = HTTP1ArtifactComplete
)

func httpResponseArtifactCoverage(method string, status int, headers []HTTPHeader, state HTTPBodyState, body []byte) (HTTPArtifactCoverage, []byte) {
	if httpResponseHasNoBody(method, status) || status == http.StatusResetContent {
		return HTTPArtifactUnavailable, nil
	}
	var coverage HTTPArtifactCoverage
	switch state {
	case HTTPBodyComplete:
		coverage = HTTPArtifactComplete
		if status == http.StatusPartialContent || slices.ContainsFunc(headers, func(h HTTPHeader) bool {
			return strings.EqualFold(h.Name, "Content-Range")
		}) {
			coverage = HTTPArtifactPartial
		}
	case HTTPBodyPartial:
		coverage = HTTPArtifactPartial
	default:
		return HTTPArtifactUnavailable, nil
	}
	if coverage == HTTPArtifactPartial && len(body) == 0 {
		return HTTPArtifactUnavailable, nil
	}
	return coverage, body
}

func http2ResponseStatus(code int, raw string) int {
	if code > 0 {
		return code
	}
	if len(raw) != 3 {
		return 0
	}
	parsed, err := strconv.Atoi(raw)
	if err != nil || parsed < 100 || parsed > 599 {
		return 0
	}
	return parsed
}

// KeyedHTTP1ResponseArtifact contains the bounded, decoded scan input from a
// keyed TLS HTTP/1 transaction. ID identifies the request in the original
// capture. Coverage describes the representation. BodyState describes HTTP
// entity decoding even when the response semantics supply no entity.
type KeyedHTTP1ResponseArtifact struct {
	ID        KeyedHTTP1TransactionID
	Coverage  HTTPArtifactCoverage
	BodyState HTTPBodyState
	// Body contains the available decoded bytes. len(Body) is the available
	// length, which can be less than the full representation length. Scan
	// offsets count from the first retained byte, including for ranges.
	Body []byte
	// ResponsePlaintextOffset locates the first status-line byte in the
	// recovered server plaintext stream. It is -1 when no final response is
	// confirmed.
	ResponsePlaintextOffset int
	// ResponseRecords lists the authenticated server TLS records supplying
	// the response, as in [KeyedHTTP1Transaction.ResponseRecords].
	ResponseRecords []TLSRecordEvidence
	// ExchangePacketIndices lists the original packets supplying the known
	// exchange, as in [KeyedHTTP1Transaction.PacketIndices]. These references
	// do not map decoded offsets to wire offsets.
	ExchangePacketIndices []int
}

// ResponseArtifact selects scan input from an existing keyed HTTP/1
// transaction. It uses the bytes retained by the transaction scan under its
// existing limits and performs no packet reads. Body, ResponseRecords, and
// ExchangePacketIndices alias the slices owned by the transaction for both
// byte-slice and ReaderAt scans. Copy them before modifying them independently
// of the transaction. Responses with no entity by HTTP semantics have
// unavailable coverage. A 206 response or a response with Content-Range has at
// most partial artifact coverage, even when its decoded entity is complete.
func (t KeyedHTTP1Transaction) ResponseArtifact() KeyedHTTP1ResponseArtifact {
	a := KeyedHTTP1ResponseArtifact{
		ID:                      t.ID,
		ResponsePlaintextOffset: -1,
		ExchangePacketIndices:   t.PacketIndices,
	}
	r := t.Response
	if t.Pairing != HTTP1ResponseConfirmed || r == nil {
		return a
	}
	a.ResponsePlaintextOffset = t.ResponsePlaintextOffset
	a.ResponseRecords = t.ResponseRecords
	a.BodyState = r.BodyState
	a.Coverage, a.Body = httpResponseArtifactCoverage(t.Request.Method, r.StatusCode, r.Headers, r.BodyState, r.Body)
	return a
}

// HTTP2ResponseArtifact contains the bounded, decoded scan input from a
// cleartext HTTP/2 transaction. ID identifies the opening request in the
// original capture. Coverage describes the representation. BodyState describes
// HTTP entity decoding even when the response semantics supply no entity.
type HTTP2ResponseArtifact struct {
	ID        HTTP2TransactionID
	Coverage  HTTPArtifactCoverage
	BodyState HTTPBodyState
	// Body contains the available decoded bytes. len(Body) is the available
	// length, which can be less than the full representation length. Scan
	// offsets count from the first retained byte, including for ranges.
	Body []byte
	// ResponsePacketIndex and ResponsePacketPayloadOffset locate the initial
	// final-response HEADERS frame in the original capture. Both are zero-based
	// and both are -1 when no final response is confirmed.
	ResponsePacketIndex, ResponsePacketPayloadOffset int
	// ExchangePacketIndices lists the original packets supplying the known
	// exchange, as in [HTTP2Transaction.PacketIndices]. SharedPackets reports
	// that a selected packet also carries other TCP payload. These references
	// do not map decoded offsets to wire offsets.
	ExchangePacketIndices []int
	SharedPackets         bool
}

// ResponseArtifact selects scan input from an existing cleartext HTTP/2
// transaction. It uses the bytes retained by the transaction scan under its
// existing limits and performs no packet reads. Body and ExchangePacketIndices
// alias the slices owned by the transaction for both byte-slice and ReaderAt
// scans. Copy them before modifying them independently of the transaction.
// Responses with no entity by HTTP semantics have unavailable coverage. A 206
// response or a response with Content-Range has at most partial artifact
// coverage, even when its decoded entity is complete.
func (t HTTP2Transaction) ResponseArtifact() HTTP2ResponseArtifact {
	a := HTTP2ResponseArtifact{
		ID:                          t.ID(),
		ResponsePacketIndex:         -1,
		ResponsePacketPayloadOffset: -1,
		ExchangePacketIndices:       t.PacketIndices,
		SharedPackets:               t.SharedPackets,
	}
	r := t.Response
	if t.Pairing != HTTP2ResponseConfirmed || r == nil {
		return a
	}
	a.ResponsePacketIndex, a.ResponsePacketPayloadOffset = r.PacketIndex, r.PacketPayloadOffset
	a.BodyState = r.BodyState
	status := http2ResponseStatus(t.StatusCode, r.Status)
	if status == 0 {
		return a
	}
	a.Coverage, a.Body = httpResponseArtifactCoverage(t.Request.Method, status, r.Headers, r.BodyState, r.Body)
	return a
}

// KeyedHTTP2ResponseArtifact contains the bounded, decoded scan input from a
// keyed TLS HTTP/2 transaction. ID identifies the opening request in the
// original capture. Coverage describes the representation. BodyState describes
// HTTP entity decoding even when the response semantics supply no entity.
type KeyedHTTP2ResponseArtifact struct {
	ID        KeyedHTTP2TransactionID
	Coverage  HTTPArtifactCoverage
	BodyState HTTPBodyState
	// Body contains the available decoded bytes. len(Body) is the available
	// length, which can be less than the full representation length. Scan
	// offsets count from the first retained byte, including for ranges.
	Body []byte
	// ResponsePlaintextOffset locates the initial final-response HEADERS frame
	// in the recovered server plaintext stream. It is -1 when no final response
	// is confirmed.
	ResponsePlaintextOffset int
	// ResponseRanges and ResponseRecords locate the selected server frames and
	// authenticated TLS records, as in [KeyedHTTP2Transaction].
	ResponseRanges  []HTTP2PlaintextRange
	ResponseRecords []TLSRecordEvidence
	// ExchangePacketIndices lists the original packets supplying the known
	// exchange, as in [KeyedHTTP2Transaction.PacketIndices]. SharedRecords and
	// SharedPackets follow [KeyedHTTP2Transaction]. These references do not map
	// decoded offsets to wire offsets.
	ExchangePacketIndices []int
	SharedRecords         bool
	SharedPackets         bool
}

// ResponseArtifact selects scan input from an existing keyed HTTP/2
// transaction. It uses the bytes retained by the transaction scan under its
// existing limits and performs no packet reads. Body, ResponseRanges,
// ResponseRecords, and ExchangePacketIndices alias the slices owned by the
// transaction for both byte-slice and ReaderAt scans. Copy them before
// modifying them independently of the transaction. Responses with no entity by
// HTTP semantics have unavailable coverage. A 206 response or a response with
// Content-Range has at most partial artifact coverage, even when its decoded
// entity is complete.
func (t KeyedHTTP2Transaction) ResponseArtifact() KeyedHTTP2ResponseArtifact {
	a := KeyedHTTP2ResponseArtifact{
		ID:                      t.ID,
		ResponsePlaintextOffset: -1,
		ExchangePacketIndices:   t.PacketIndices,
		SharedRecords:           t.SharedRecords,
		SharedPackets:           t.SharedPackets,
	}
	r := t.Response
	if t.Pairing != HTTP2ResponseConfirmed || r == nil {
		return a
	}
	a.ResponsePlaintextOffset = t.ResponsePlaintextOffset
	a.ResponseRanges = t.ResponseRanges
	a.ResponseRecords = t.ResponseRecords
	a.BodyState = r.BodyState
	status := http2ResponseStatus(t.StatusCode, r.Status)
	if status == 0 {
		return a
	}
	a.Coverage, a.Body = httpResponseArtifactCoverage(t.Request.Method, status, r.Headers, r.BodyState, r.Body)
	return a
}

// KeyedHTTP3ResponseArtifact contains the bounded, decoded scan input from a
// keyed QUIC HTTP/3 transaction. ConnectionIndex and StreamID identify the
// request stream in the original keyed scan. Coverage describes the
// representation. BodyState describes HTTP entity decoding even when the
// response semantics supply no entity.
type KeyedHTTP3ResponseArtifact struct {
	ConnectionIndex int
	StreamID        uint64
	Coverage        HTTPArtifactCoverage
	BodyState       HTTPBodyState
	// Body contains the available decoded bytes. len(Body) is the available
	// length, which can be less than the full representation length. Scan
	// offsets count from the first retained byte, including for ranges.
	Body []byte
	// ResponsePacketIndices and ResponseQPACKPacketIndices list the original
	// packets supplying the response stream and its QPACK context, as in
	// [HTTP3MessageEvidence]. ALPNPacketIndices locates the "h3" negotiation.
	// SharedPackets follows [HTTP3MessageEvidence.SharedPackets]. These
	// references do not map decoded offsets to wire offsets.
	ResponsePacketIndices      []int
	ResponseQPACKPacketIndices []int
	ALPNPacketIndices          []int
	SharedPackets              bool
}

// ResponseArtifact selects scan input from an existing keyed HTTP/3
// transaction. It uses the bytes retained by the transaction scan under its
// existing limits and performs no packet reads. Body, ResponsePacketIndices,
// ResponseQPACKPacketIndices, and ALPNPacketIndices alias the slices owned by
// the transaction for both byte-slice and ReaderAt scans. Copy them before
// modifying them independently of the transaction. Responses with no entity by
// HTTP semantics, unobserved or invalid responses, and streams without a
// decoded final status have unavailable coverage. A 206 response, a response
// with Content-Range, or a response with a stream gap or reset has at most
// partial artifact coverage, even when its decoded entity is complete.
func (t KeyedHTTP3Transaction) ResponseArtifact() KeyedHTTP3ResponseArtifact {
	a := KeyedHTTP3ResponseArtifact{
		ConnectionIndex:   t.ConnectionIndex,
		StreamID:          t.StreamID,
		ALPNPacketIndices: t.ALPNPacketIndices,
	}
	r := t.Response
	if r == nil {
		return a
	}
	a.ResponsePacketIndices = r.PacketIndices
	a.ResponseQPACKPacketIndices = r.QPACKPacketIndices
	a.SharedPackets = r.SharedPackets
	a.BodyState = r.BodyState
	if r.Invalid {
		return a
	}
	var headers []HTTPHeader
	var statusStr string
	for _, sec := range r.Sections {
		if sec.Kind == HTTP3InitialSection {
			headers = sec.Headers
			for _, h := range sec.Headers {
				if h.Name == ":status" {
					statusStr = h.Value
					break
				}
			}
			break
		}
	}
	status := http2ResponseStatus(t.StatusCode, statusStr)
	if status == 0 {
		return a
	}
	var method string
	if t.Request != nil {
		for _, sec := range t.Request.Sections {
			if sec.Kind == HTTP3InitialSection {
				for _, h := range sec.Headers {
					if h.Name == ":method" {
						method = h.Value
						break
					}
				}
				break
			}
		}
	}
	coverage, body := httpResponseArtifactCoverage(method, status, headers, r.BodyState, r.Body)
	if (r.Gap || r.Reset) && coverage == HTTPArtifactComplete {
		coverage = HTTPArtifactPartial
		if len(body) == 0 {
			return a
		}
	}
	a.Coverage, a.Body = coverage, body
	return a
}
