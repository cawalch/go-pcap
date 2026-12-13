package pcap_test

import (
	"fmt"

	pcap "github.com/cawalch/go-pcap"
)

func ExampleTCPStreamReassembler() {
	r := pcap.NewTCPStreamReassembler(pcap.TCPReassemblerOptions{
		MaxBufferedBytes: 64 << 10,
		MaxStreamBytes:   1 << 20,
	})

	var stream []byte
	deliver := func(p []byte) {
		stream = append(stream, p...)
	}

	segments := []pcap.TCPSegmentInput{
		{Seq: 1000, Flags: pcap.TCPFlagSYN},
		{Seq: 1007, Flags: pcap.TCPFlagACK, Payload: []byte("world")},
		{Seq: 1001, Flags: pcap.TCPFlagACK, Payload: []byte("hello ")},
	}
	for _, seg := range segments {
		if err := r.Push(seg, deliver); err != nil {
			fmt.Println("error:", err)
			return
		}
	}
	r.Flush(deliver)

	stats := r.Stats()
	fmt.Printf("data=%q delivered=%d anomalies=%v\n", stream, stats.DeliveredBytes, stats.Anomalies.Any())
	// Output:
	// data="hello world" delivered=11 anomalies=false
}
