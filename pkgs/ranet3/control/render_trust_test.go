// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"fmt"
	"io"
	"strings"
	"testing"
)

const trustPath = "/etc/ranet3/trust.cose"

// trustDebugLines is RenderTrustDebug's view of a held snapshot with every
// count present and a refusal
var trustDebugLines = []string{
	"Path       /etc/ranet3/trust.cose",
	"Height     3",
	"Previous   0a0b",
	"Digest     0c0d",
	"Algorithm  Ed25519 (-19)",
	"Key        SHA256:AAAA",
	"Read at    2026-11-30T05:00:00Z",
	"Nodes      2 in 1 organizations, 0 sharing a key",
	"Refused    height 4 (older) at 2026-11-30T05:01:00Z",
}

func trustViews(nodes, organizations, shared *int, refused bool) (*TrustStatus, TrustDebug) {
	height, refusedHeight := uint64(3), uint64(4)
	var refusal *TrustRefusalView
	if refused {
		refusal = &TrustRefusalView{Reason: "older", At: "2026-11-30T05:01:00Z", Height: &refusedHeight}
	}
	status := &TrustStatus{Path: trustPath, Height: &height, Nodes: nodes, Organizations: organizations, Shared: shared, Refused: refusal}
	debug := TrustDebug{Path: trustPath, Height: &height, Previous: "0a0b", Digest: "0c0d", Algorithm: "Ed25519", Key: "SHA256:AAAA",
		ReadAt: "2026-11-30T05:00:00Z", Nodes: nodes, Organizations: organizations, Shared: shared, Refused: refusal}
	return status, debug
}

// rendered returns the output of render and fails the test where render panics
func rendered(t *testing.T, what string, render func(io.Writer)) (out string) {
	t.Helper()
	defer func() {
		if got := recover(); got != nil {
			t.Errorf("%s panicked: %v", what, got)
		}
	}()
	var b strings.Builder
	render(&b)
	return b.String()
}

// With the node, organization and shared counts all present both renderers
// print them, and the refusal after them
func TestTrustRenderersPrintCountsWhenAllArePresent(t *testing.T) {
	nodes, organizations, shared := 2, 1, 0
	status, debug := trustViews(&nodes, &organizations, &shared, true)
	const line = "/etc/ranet3/trust.cose, height 3, 2 nodes in 1 organizations, 0 sharing a key, refused height 4 (older)"
	if got := trustLine(status); got != line {
		t.Errorf("status line %q, want %q", got, line)
	}
	want := strings.Join(trustDebugLines, "\n") + "\n"
	if got := rendered(t, "RenderTrustDebug", func(w io.Writer) { RenderTrustDebug(w, debug) }); got != want {
		t.Errorf("debug view:\n%s\nwant:\n%s", got, want)
	}
}

// Each of the seven combinations short of all three counts prints neither the
// count part of the status line nor the debug view's Nodes row, without a
// panic, and leaves the rest of both, the refusal among it, as it was
func TestTrustRenderersOmitIncompleteCounts(t *testing.T) {
	for present := range 7 {
		for _, refused := range []bool{false, true} {
			nodes, organizations, shared := 2, 1, 0
			var n, o, s *int
			if present&1 != 0 {
				n = &nodes
			}
			if present&2 != 0 {
				o = &organizations
			}
			if present&4 != 0 {
				s = &shared
			}
			t.Run(fmt.Sprintf("nodes %t organizations %t shared %t refused %t", n != nil, o != nil, s != nil, refused), func(t *testing.T) {
				status, debug := trustViews(n, o, s, refused)
				line := trustPath + ", height 3"
				var lines []string
				for _, row := range trustDebugLines {
					if strings.HasPrefix(row, "Nodes ") || !refused && strings.HasPrefix(row, "Refused ") {
						continue
					}
					lines = append(lines, row)
				}
				if refused {
					line += ", refused height 4 (older)"
				}
				if got := rendered(t, "trustLine", func(w io.Writer) { io.WriteString(w, trustLine(status)) }); got != line {
					t.Errorf("status line %q, want %q", got, line)
				}
				want := strings.Join(lines, "\n") + "\n"
				if got := rendered(t, "RenderTrustDebug", func(w io.Writer) { RenderTrustDebug(w, debug) }); got != want {
					t.Errorf("debug view:\n%s\nwant:\n%s", got, want)
				}
			})
		}
	}
}

func TestTrustDebugNamesMLDSAAlgorithms(t *testing.T) {
	height := uint64(3)
	for algorithm, line := range map[string]string{
		"ML-DSA-44": "Algorithm  ML-DSA-44 (-48)\n",
		"ML-DSA-65": "Algorithm  ML-DSA-65 (-49)\n",
		"ML-DSA-87": "Algorithm  ML-DSA-87 (-50)\n",
	} {
		var out strings.Builder
		RenderTrustDebug(&out, TrustDebug{Path: trustPath, Height: &height, Algorithm: algorithm})
		if !strings.Contains(out.String(), line) {
			t.Fatalf("debug view missing %q in %q", line, out.String())
		}
	}
}

func TestTrustNotesNameUnlistedStoredSigner(t *testing.T) {
	height := uint64(5)
	var notes strings.Builder
	renderTrustNotes(&notes, &TrustStatus{Path: trustPath, Height: &height, StoredSignerStatus: "signer not listed"})
	if got, want := notes.String(), "Trust: signer not listed\n"; got != want {
		t.Fatalf("notes %q, want %q", got, want)
	}
}

func TestTrustSignaturePolicyViews(t *testing.T) {
	height := uint64(3)
	status := &TrustStatus{Path: trustPath, Height: &height, Floor: "pq", Family: "pq"}
	if got := trustLine(status); got != trustPath+", height 3" {
		t.Fatalf("status row includes configured policy: %q", got)
	}
	var notes strings.Builder
	renderTrustNotes(&notes, status)
	if got, want := notes.String(), "Trust: signature floor pq\nTrust: signer family pq\n"; got != want {
		t.Fatalf("policy notes %q, want %q", got, want)
	}
	var out strings.Builder
	RenderTrustDebug(&out, TrustDebug{Path: trustPath, Height: &height, Algorithm: "ML-DSA-65", Floor: "pq", Family: "pq"})
	for _, line := range []string{"Floor      pq\n", "Family     pq\n"} {
		if !strings.Contains(out.String(), line) {
			t.Fatalf("debug view missing %q in %q", line, out.String())
		}
	}
	unset, debug := trustViews(nil, nil, nil, false)
	notes.Reset()
	renderTrustNotes(&notes, unset)
	out.Reset()
	RenderTrustDebug(&out, debug)
	if notes.Len() != 0 || strings.Contains(out.String(), "Floor") || strings.Contains(out.String(), "Family") {
		t.Fatalf("policy shown without a configured floor: notes %q, debug %q", notes.String(), out.String())
	}
}
