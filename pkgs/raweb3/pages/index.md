---
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: CC-BY-4.0
title: "RANet3"
description: "Userspace IPsec, Babel and SRv6 on Linux and macOS."
created: 2026-10-06
updated: 2026-12-26
vetted: 2026-12-26
layout: bare
og:
  title: "High-performance policy-routed IPsec mesh SD-WAN"
---

<h1>High-performance <span class="block">policy-routed</span> IPsec mesh SD-WAN</h1>

<div class="examples" role="group" aria-label="Routing comparison">
<button type="button" class="playback" hidden><span>Pause</span> <span class="sr-only">animation</span></button>
<section>
<h2><a class="arrow" href="/docs/segment-routing/">Segment routing</a></h2>
<p>A must send this traffic through B, even when the direct link to C costs less. Babel routes to each SID.</p>
<ui-srv6-route></ui-srv6-route>
<pre><code><span class="text-acc">[[cap.segment.steer]]</span>
from   = "3fff::1/128"
to     = "3fff:1::/64"
source = "3fff::1"
via    = ["3fff::2", "3fff::3"]</code></pre>
</section>
<section class="unsteered">
<h2><a class="arrow" href="/docs/routing/#link-cost">Babel ETX</a></h2>
<p>Without the policy, A can reach C directly or via B. C advertises the subnet at metric 0.</p>
<ui-babel-route></ui-babel-route>
<pre><code><span class="text-acc">[cap.babel]</span>
quality = "etx"
<span class="text-acc">[cap.babel.cost]</span>
rx         = 96
rtt.weight = 0</code></pre>
</section>
<p class="key">ETX (expected transmission count) raises link costs for Hello loss in either direction. The RTT penalty is off here. Solid lines show the route after convergence. Dashed links are up but unused.</p>
</div>
<script type="module" src="/route.js"></script>

<div class="overview">
<p>RANet3 runs IPsec and routing in userspace on Linux and macOS. Post-quantum options include hybrid key exchange with <span class="whitespace-nowrap">ML-KEM</span> and <span class="whitespace-nowrap">ML-DSA</span> signatures for peer authentication and trust documents.</p>
<p>We test interoperability with strongSwan and Linux XFRM for IPsec, BIRD for Babel and the Linux kernel for SRv6.</p>
</div>
