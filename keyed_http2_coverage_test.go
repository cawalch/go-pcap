package pcap

import (
	"bytes"
	"os"
	"reflect"
	"slices"
	"testing"
)

func analyzeKeyedH2Parity(t *testing.T, raw, extra []byte) KeyedHTTP2Analysis {
	t.Helper()
	c, err := New(raw)
	if err != nil {
		t.Fatal(err)
	}
	a, err := c.AnalyzeKeyedHTTP2(raw, extra)
	if err != nil {
		t.Fatal(err)
	}
	r := bytes.NewReader(raw)
	cFile, err := NewFromReaderAt(r, r.Size())
	if err != nil {
		t.Fatal(err)
	}
	b, err := cFile.AnalyzeKeyedHTTP2FromReaderAt(r, extra)
	if err != nil || !reflect.DeepEqual(a, b) {
		t.Fatalf("ReaderAt coverage differs: %v", err)
	}
	rows, err := c.KeyedHTTP2Transactions(raw, extra)
	if err != nil || !reflect.DeepEqual(rows, a.Transactions) {
		t.Fatalf("transaction selection differs: %v", err)
	}
	return a
}

func TestKeyedHTTP2AnalysisFixtures(t *testing.T) {
	for _, path := range []string{"testdata/keyed-http2.pcapng", "testdata/keyed-http2-export.pcapng"} {
		t.Run(path, func(t *testing.T) {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			a := analyzeKeyedH2Parity(t, raw, nil)
			if len(a.Transactions) != 2 || len(a.Openings) != 1 {
				t.Fatalf("fixture analysis: %d transactions, %d openings", len(a.Transactions), len(a.Openings))
			}
			opening := a.Openings[0]
			if opening.OpeningPacket != 0 || opening.FlowIndex != 0 ||
				opening.Client != a.Transactions[0].Source || opening.Server != a.Transactions[0].Destination ||
				opening.ClientCoverage.Bytes == 0 || opening.ClientCoverage.End.Reason != TLSCoverageCapturedEnd ||
				opening.ServerCoverage.Bytes == 0 || opening.ServerCoverage.End.Reason != TLSCoverageCapturedEnd {
				t.Fatalf("unexpected fixture opening coverage: %+v", opening)
			}

			c, err := New(raw)
			if err != nil {
				t.Fatal(err)
			}
			if len(c.Secrets) == 0 {
				t.Fatal("fixture missing embedded secrets")
			}
			keyless := *c
			keyless.Secrets = nil
			opaque, err := keyless.AnalyzeKeyedHTTP2(raw, nil)
			if err != nil || len(opaque.Transactions) != 0 || len(opaque.Openings) != 1 ||
				opaque.Openings[0].ClientCoverage.End.Reason != TLSCoverageMissingKey ||
				opaque.Openings[0].ServerCoverage.End.Reason != TLSCoverageMissingKey {
				t.Fatalf("keyless fixture coverage: %+v, err=%v", opaque, err)
			}
			reopened, err := keyless.AnalyzeKeyedHTTP2(raw, c.Secrets[0].Data)
			if err != nil || !reflect.DeepEqual(reopened, a) {
				t.Fatalf("external key log differs: %+v, err=%v", reopened, err)
			}
		})
	}
}

func TestKeyedHTTP2Analysis(t *testing.T) {
	f := newKeyedH2(t, TLSVersion13)
	f.multiplex()
	for _, name := range []string{"empty", "keyless", "response-keyless", "wrong-key", "truncated", "gap", "authentication", "complete"} {
		t.Run(name, func(t *testing.T) {
			keys, frames := f.keys, slices.Clone(f.packets)
			switch name {
			case "empty":
				keys, frames = nil, nil
			case "keyless":
				keys = nil
			case "response-keyless":
				var clientOnly []byte
				for line := range bytes.SplitSeq(keys, []byte("\n")) {
					if bytes.HasPrefix(line, []byte("CLIENT_")) {
						clientOnly = append(clientOnly, line...)
						clientOnly = append(clientOnly, '\n')
					}
				}
				keys = clientOnly
			case "wrong-key":
				var wrong []byte
				for line := range bytes.SplitSeq(keys, []byte("\n")) {
					fields := bytes.Fields(line)
					if len(fields) != 3 {
						continue
					}
					secret := bytes.Clone(fields[2])
					if secret[len(secret)-1] == '0' {
						secret[len(secret)-1] = '1'
					} else {
						secret[len(secret)-1] = '0'
					}
					wrong = append(wrong, fields[0]...)
					wrong = append(wrong, ' ')
					wrong = append(wrong, fields[1]...)
					wrong = append(wrong, ' ')
					wrong = append(wrong, secret...)
					wrong = append(wrong, '\n')
				}
				keys = wrong
			case "truncated":
				frames[13] = frames[13][:len(frames[13])-1]
			case "gap":
				frames = slices.Delete(frames, 12, 13)
			case "authentication":
				frames[13] = bytes.Clone(frames[13])
				frames[13][len(frames[13])-1] ^= 1
			}
			raw := keyedCapture(t, keys, frames)
			a := analyzeKeyedH2Parity(t, raw, nil)
			if name == "empty" {
				if len(a.Openings) != 0 || len(a.Transactions) != 0 {
					t.Fatal("empty capture reported evidence")
				}
				return
			}
			if len(a.Openings) != 1 || a.Openings[0].OpeningPacket != 0 {
				t.Fatalf("got openings %+v", a.Openings)
			}
			opening := a.Openings[0]
			client, server := opening.ClientCoverage, opening.ServerCoverage
			wantServer := TLSCoverageCapturedEnd
			switch name {
			case "keyless":
				wantServer = TLSCoverageMissingKey
				if len(a.Transactions) != 0 || client.Bytes != 0 || client.End.Reason != TLSCoverageMissingKey {
					t.Fatalf("keyless client coverage %+v, rows %d", client, len(a.Transactions))
				}
			case "response-keyless":
				wantServer = TLSCoverageMissingKey
				if len(a.Transactions) != 2 || server.Bytes != 0 {
					t.Fatalf("response-keyless coverage %+v, rows %d", server, len(a.Transactions))
				}
			case "wrong-key":
				wantServer = TLSCoverageAuthenticationFailed
				if len(a.Transactions) != 0 || client.Bytes != 0 || client.End.Reason != TLSCoverageAuthenticationFailed {
					t.Fatalf("wrong-key client coverage %+v, rows %d", client, len(a.Transactions))
				}
			case "truncated":
				wantServer = TLSCoverageTruncated
			case "gap":
				wantServer = TLSCoverageTCPGap
			case "authentication":
				wantServer = TLSCoverageAuthenticationFailed
			}
			if server.End.Reason != wantServer || server.End.WireOffset < 0 || server.AuthenticatedClose {
				t.Fatalf("expected server coverage reason %d, got %+v", wantServer, server)
			}
			if name != "keyless" && name != "wrong-key" && (client.Bytes == 0 || client.End.Reason != TLSCoverageCapturedEnd) {
				t.Fatalf("client lost complete records: %+v", client)
			}
		})
	}
}

func TestKeyedHTTP2AnalysisUnsupportedCipher(t *testing.T) {
	data, err := os.ReadFile("testdata/tls/cipher-coverage.pcapng")
	if err != nil {
		t.Fatal(err)
	}
	withKeys := analyzeKeyedH2Parity(t, data, nil)
	if len(withKeys.Openings) != 4 || len(withKeys.Transactions) != 0 {
		t.Fatalf("cipher coverage reported %d openings, %d transactions", len(withKeys.Openings), len(withKeys.Transactions))
	}
	for _, i := range []int{1, 3} {
		opening := withKeys.Openings[i]
		if opening.FlowIndex != i {
			t.Fatalf("opening %d refers to flow %d", i, opening.FlowIndex)
		}
		for _, direction := range []TLSDirectionCoverage{opening.ClientCoverage, opening.ServerCoverage} {
			if direction.Bytes != 0 || direction.End.Reason != TLSCoverageUnsupported {
				t.Fatalf("ChaCha20 flow %d coverage = %+v", i, direction)
			}
		}
	}

	c, err := New(data)
	if err != nil {
		t.Fatal(err)
	}
	withoutKeys := *c
	withoutKeys.Secrets = nil
	keyless, err := withoutKeys.AnalyzeKeyedHTTP2(data, nil)
	if err != nil || len(keyless.Openings) != 4 || len(keyless.Transactions) != 0 {
		t.Fatalf("keyless cipher coverage reported %d openings, %d transactions, err=%v", len(keyless.Openings), len(keyless.Transactions), err)
	}
	for _, i := range []int{0, 2} {
		opening := keyless.Openings[i]
		for _, direction := range []TLSDirectionCoverage{opening.ClientCoverage, opening.ServerCoverage} {
			if direction.Bytes != 0 || direction.End.Reason != TLSCoverageMissingKey {
				t.Fatalf("keyless AES-GCM flow %d coverage = %+v", i, direction)
			}
		}
	}
}

func TestKeyedHTTP2AnalysisOpaqueEpochAndAlerts(t *testing.T) {
	for _, tc := range []struct {
		name   string
		alert  string
		reason TLSCoverageReason
	}{
		{"close before captured tail", "\x01\x00", TLSCoverageClosed},
		{"fatal alert", "\x02\x28", TLSCoverageAlert},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newKeyedH2(t, TLSVersion13)
			f.send(true, TCPFlagACK, f.seal(true, f.epoch[1], TLSRecordAlert, tc.alert))
			f.epoch[1]++
			f.send(true, TCPFlagACK, f.seal(true, f.epoch[1], TLSRecordApplicationData, "tail"))
			raw := keyedCapture(t, f.keys, f.packets)
			a := analyzeKeyedH2Parity(t, raw, nil)
			if len(a.Openings) != 1 {
				t.Fatalf("opening coverage unavailable: %+v", a.Openings)
			}
			end := a.Openings[0].ServerCoverage
			if end.End.Reason != tc.reason || end.AuthenticatedClose != (tc.reason == TLSCoverageClosed) {
				t.Fatalf("alert coverage %+v", end)
			}
		})
	}

	f := newKeyedH2(t, TLSVersion13)
	f.multiplex()
	var appKeys []byte
	for line := range bytes.SplitSeq(f.keys, []byte("\n")) {
		if bytes.HasPrefix(line, []byte("SERVER_TRAFFIC_SECRET_0 ")) {
			appKeys = append(appKeys, line...)
		}
	}
	raw := keyedCapture(t, appKeys, f.packets)
	a := analyzeKeyedH2Parity(t, raw, nil)
	if len(a.Openings) != 1 {
		t.Fatalf("opening coverage unavailable: %+v", a.Openings)
	}
	coverage := a.Openings[0].ServerCoverage
	if coverage.Bytes == 0 || coverage.Before.Reason != TLSCoverageUnknown || coverage.Before.WireOffset < 0 {
		t.Fatalf("opaque epoch has a known boundary and ambiguous cause: %+v", coverage)
	}
}

func TestKeyedHTTP2AnalysisShortReaderAt(t *testing.T) {
	raw, err := os.ReadFile("testdata/keyed-http2.pcapng")
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewFromReaderAt(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	a, err := c.AnalyzeKeyedHTTP2FromReaderAt(bytes.NewReader(raw[:len(raw)/2]), nil)
	if err == nil || len(a.Transactions) != 0 || len(a.Openings) != 0 {
		t.Fatalf("short ReaderAt returned %+v, err=%v", a, err)
	}
}
