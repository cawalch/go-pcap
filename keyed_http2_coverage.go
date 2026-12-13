package pcap

import (
	"io"
	"net/netip"
)

// KeyedHTTP2OpeningCoverage describes an observed TCP opening with paired TLS
// hellos. OpeningPacket and FlowIndex refer to the original capture. Endpoints
// are the observed TCP endpoints. An opening can have zero HTTP/2 rows.
type KeyedHTTP2OpeningCoverage struct {
	OpeningPacket, FlowIndex       int
	Client, Server                 netip.AddrPort
	ClientCoverage, ServerCoverage TLSDirectionCoverage
}

// KeyedHTTP2Analysis holds authenticated HTTP/2 transactions and analysis
// coverage for recognized TLS openings in capture order.
type KeyedHTTP2Analysis struct {
	Transactions []KeyedHTTP2Transaction
	Openings     []KeyedHTTP2OpeningCoverage
}

// AnalyzeKeyedHTTP2 finds HTTP/2 evidence and TLS opening coverage in one scan.
// It uses the key sources and limits of [Capture.KeyedHTTP2Transactions].
// It returns a zero result on a terminal scan or analysis error.
func (c *Capture) AnalyzeKeyedHTTP2(data, extraKeyLog []byte) (KeyedHTTP2Analysis, error) {
	return analyzeKeyedHTTP2(ipFrameSource{capture: c, data: data}, extraKeyLog)
}

// AnalyzeKeyedHTTP2FromReaderAt is the seekable equivalent of [Capture.AnalyzeKeyedHTTP2].
// Its reads share [MaxReaderAtScanBytes].
func (c *Capture) AnalyzeKeyedHTTP2FromReaderAt(r io.ReaderAt, extraKeyLog []byte) (KeyedHTTP2Analysis, error) {
	return analyzeKeyedHTTP2(c.tcpReaderAt(r), extraKeyLog)
}

func analyzeKeyedHTTP2(source ipFrameSource, keys []byte) (KeyedHTTP2Analysis, error) {
	streams, err := scanTLSProvenance(source, keys)
	if err != nil {
		return KeyedHTTP2Analysis{}, err
	}
	rows, err := keyedHTTP2Transactions(streams)
	if err != nil || len(streams) == 0 {
		return KeyedHTTP2Analysis{}, err
	}
	openings := make([]KeyedHTTP2OpeningCoverage, len(streams))
	for i := range streams {
		s := &streams[i]
		openings[i] = KeyedHTTP2OpeningCoverage{
			OpeningPacket: s.openingPacket, FlowIndex: s.FlowIndex,
			Client: netip.AddrPortFrom(s.SrcAddr, s.SrcPort), Server: netip.AddrPortFrom(s.DstAddr, s.DstPort),
			ClientCoverage: annotatedTLSCoverage(&s.client, len(s.Client.Data)),
			ServerCoverage: annotatedTLSCoverage(&s.server, len(s.Server.Data)),
		}
	}
	return KeyedHTTP2Analysis{Transactions: rows, Openings: openings}, nil
}
