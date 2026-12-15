// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

// caseName is one benchmark of one package, by the package's path in the module and the benchmark's full name as the testing package prints it
type caseName struct {
	Package string `json:"package"`
	Name    string `json:"name"`
}

// smallSet is the set every change of code or of a dependency runs, the per-packet paths and the lookups on them
// ESP runs the cipher a node offers first. The source lookup runs the scan of one source and the index over 1024, whose
// table fills in a fraction of a second where one of 16384 took over two of a run's four minutes on a shared machine,
// filled again in each of the case's processes. The 16384 runs where sadr or a package it imports changes, and in each sweep
var smallSet = []caseName{
	{"esp", "BenchmarkESPEncrypt/AES_GCM_256/bytes=64"},
	{"esp", "BenchmarkESPEncrypt/AES_GCM_256/bytes=1400"},
	{"esp", "BenchmarkESPDecrypt/AES_GCM_256/bytes=64"},
	{"esp", "BenchmarkESPDecrypt/AES_GCM_256/bytes=1400"},
	{"internal/client", "BenchmarkInboundEmit/batch=1"},
	{"internal/client", "BenchmarkInboundEmit/batch=128"},
	{"internal/netstack", "BenchmarkClassify/IPv4_from_one_source"},
	{"internal/netstack", "BenchmarkClassify/IPv6_from_one_source"},
	{"internal/netstack", "BenchmarkClassify/IPv4_one_packet_from_one_source"},
	{"internal/netstack", "BenchmarkClassify/IPv6_along_a_path_of_1_segment_over_a_learned_default_from_one_source"},
	{"internal/netstack", "BenchmarkPeerSenderRoundTrip"},
	{"sadr", "BenchmarkLookupBySourceCount/1"},
	{"sadr", "BenchmarkLookupBySourceCount/1024"},
	{"transport", "BenchmarkHubReceivesESP/a_mux's_SPI"},
	{"transport", "BenchmarkHubReceivesESP/a_mux's_SPI_one_a_call"},
	{"internal/babel", "BenchmarkReceiveHello/neighbors=8/prefixes=16384"},
}

// rootOnly names the benchmarks the runner cannot run, each of which skips without root in a network namespace of its own
// and times the kernel's path for ranet3's packets rather than ranet3's code, which the lab's namespace and hardware runs measure
var rootOnly = map[caseName]bool{
	{"internal/egress/kernel", "BenchmarkBorderChainOnAnUnderlayPacket"}: true,
	{"internal/egress/kernel", "BenchmarkEntryChainSendIntoTheTun"}:      true,
	{"internal/egress/kernel", "BenchmarkNoneSetMovesByOneLAN"}:          true,
	{"internal/egress/kernel", "BenchmarkUplinkSend"}:                    true,
	{"internal/kernel", "BenchmarkFallbackForward"}:                      true,
	{"internal/kernel", "BenchmarkFallbackInboundReplies"}:               true,
	{"internal/kernel", "BenchmarkFallbackRouteGet"}:                     true,
	{"internal/kernel", "BenchmarkFallbackSendIntoTheTun"}:               true,
	{"internal/kernel", "BenchmarkFallbackSendRetracted"}:                true,
	{"internal/kernel", "BenchmarkFallbackSendToTheLAN"}:                 true,
	{"internal/kernel", "BenchmarkRouteGetBatch"}:                        true,
}
