package pcap_test

import (
	"bytes"
	"fmt"
	"os"

	pcap "github.com/cawalch/go-pcap"
)

func ExampleCapture_AnalyzeKeyedHTTP2() {
	raw, err := os.ReadFile("testdata/keyed-http2.pcapng")
	if err != nil {
		panic(err)
	}
	c, err := pcap.New(raw)
	if err != nil {
		panic(err)
	}
	observed, err := c.AnalyzeKeyedHTTP2(raw, nil)
	if err != nil {
		panic(err)
	}
	keyless := *c
	keyless.Secrets = nil
	opaque, err := keyless.AnalyzeKeyedHTTP2(raw, nil)
	if err != nil {
		panic(err)
	}
	classify := func(a pcap.KeyedHTTP2Analysis, marker []byte) {
		for _, row := range a.Transactions {
			if row.Request.Path != "/one" || row.Response == nil ||
				row.Response.BodyState != pcap.HTTPBodyComplete || row.Response.BodyLimitExceeded {
				continue
			}
			fmt.Printf("complete response, marker match=%t, packets=%v\n", bytes.Contains(row.Response.Body, marker), row.PacketIndices)
			return
		}
		for _, opening := range a.Openings {
			if opening.ClientCoverage.End.Reason == pcap.TLSCoverageMissingKey {
				fmt.Printf("unknown, missing key at opening packet %d\n", opening.OpeningPacket)
				return
			}
		}
		fmt.Println("unknown, complete response unavailable")
	}
	classify(observed, []byte("download"))
	classify(observed, []byte("absent"))
	classify(opaque, []byte("download"))
	// Output:
	// complete response, marker match=true, packets=[7 8 9 10 11 12 13]
	// complete response, marker match=false, packets=[7 8 9 10 11 12 13]
	// unknown, missing key at opening packet 0
}
