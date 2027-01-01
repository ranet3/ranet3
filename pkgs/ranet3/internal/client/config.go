// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

package client

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/egress"
	kernelexit "ranet3.com/pkgs/ranet3/internal/egress/kernel"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/packet"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// refuseExitModeHere refuses an exit mode this platform lacks, or the parts
// of cap.exit it does not support, and sourced where it has no policy rules.
// Startup checks it ahead of every other capability's platform refusal, so
// cap.exit beside overlay is reported as cap.exit. Fallback goes first, so a
// missing switch is reported before the exit mode it would have carried.
func refuseExitModeHere(cfg *config.Config) error {
	if cfg.Cap.Exit != nil {
		if because := cfg.AnExit(); because != "" && forwardedFollowsTheMode {
			return fmt.Errorf("config: this node is an exit (%s), and cap.exit is refused on an exit on macOS, which routes a socket bound to no address and no interface by its destination alone, so what this host's services answer to sessions from outside would follow the path: remove cap.exit, or stop offering the exit", because)
		}
		mode, err := cfg.ExitPolicy()
		if err != nil {
			return err
		}
		// only the fallback diagnostic distinguishes omission from explicit "none"
		probe := *mode
		if cfg.Cap.Exit.Fallback == nil {
			probe.Fallback = ""
		}
		if err := kernel.RefuseFallback(probe); err != nil {
			return err
		}
		if err := kernel.RefuseExitMode(*mode); err != nil {
			return err
		}
	}
	if cfg.Cap.Table != nil {
		return kernel.RefuseSourced(*cfg.Cap.Table)
	}
	return nil
}

// refuseExitUnentered refuses, where entryRuns is false, a cap.route announcement that counts as a default, which makes this node an exit whose kernel forwards what it carries
// the tun read there drops every source this node does not own, the replies of that traffic among them, which the entry rule passes where it runs
// carriesEgress is whether the build carries other nodes' traffic through cap.egress all the same, as darwin's userspace exit does from sockets of its own, whose replies never cross the tun
// where it carries none, cap.egress is refused at the start and needs a restart to change, and an egress segment needs cap.egress, so this is the one way left to be an exit
func refuseExitUnentered(cfg *config.Config, entryRuns, carriesEgress bool) error {
	if entryRuns {
		return nil
	}
	announced := cfg.ExitReason(cfg.Overlay).Announced
	if !announced.IsValid() {
		return nil
	}
	if carriesEgress {
		return fmt.Errorf("config: cap.route announces %s, which counts as a default and asks this node to carry other nodes' traffic out of the mesh, and this build for %s carries that traffic only through cap.egress, since it runs no entry chain to pass the replies of what its kernel forwards into the mesh", announced, runtime.GOOS)
	}
	return fmt.Errorf("config: cap.route announces %s, which counts as a default and asks this node to carry other nodes' traffic out of the mesh, and this build for %s carries no exit, since it runs no entry chain to pass that traffic's replies into the mesh", announced, runtime.GOOS)
}

// refuseForwardedHere refuses a cap.exit forward entry naming the tun or a link a default leaves by, as the watch reads the host now
func refuseForwardedHere(cfg *config.Config, tun string, network networkSource) error {
	if cfg.Cap.Exit == nil || network == nil {
		return nil
	}
	mode, err := cfg.ExitPolicy()
	if err != nil {
		return err
	}
	state, _ := network.State()
	return mode.RefuseNamed(tun, state)
}

func checkTrustBase(cfg *config.Config) error {
	if err := refuseExitModeHere(cfg); err != nil {
		return err
	}
	if err := refuseCapturedHere(cfg); err != nil {
		return err
	}
	if err := refuseExitUnentered(cfg, kernelexit.EntryRuns, carriesEgress); err != nil {
		return err
	}
	if err := kernelexit.RefuseBorder(cfg.Border()); err != nil {
		return err
	}
	return refuseEgressAdvertisedUnconditionally(cfg)
}

func checkTrustMembership(cfg *config.Config, keys []trustdoc.DeviceSigner, x *trustdoc.Index) ([]error, error) {
	result, err := checkMembership(cfg, keys, trustMembers{x})
	if err != nil {
		return nil, err
	}
	return result.skip, errors.Join(append(result.refuse, result.aliases...)...)
}

type memberTarget struct {
	family   string
	dialable bool
}

type members interface {
	Keys(identity.Identity) ([]trustdoc.DeviceVerifier, error)
	Verifier(identity.Identity, trustdoc.DeviceAlgorithm) (trustdoc.DeviceVerifier, error)
	Keyless(identity.Identity) bool
	Nodes() []identity.Identity
	Targets(identity.Identity) []memberTarget
}

type trustMembers struct{ *trustdoc.Index }

func (x trustMembers) Targets(id identity.Identity) []memberTarget {
	targets := x.Index.Targets(id)
	out := make([]memberTarget, 0, len(targets))
	for _, target := range targets {
		out = append(out, memberTarget{target.Family, target.Address != nil})
	}
	return out
}

type membershipProblems struct {
	refuse, skip, aliases []error
}

func checkMembership(cfg *config.Config, keys []trustdoc.DeviceSigner, x members) (membershipProblems, error) {
	families, err := checkLocalMembership(cfg, keys, x)
	if err != nil {
		return membershipProblems{}, err
	}
	return checkMembershipPeers(cfg, x, families), nil
}

func checkMembershipPeers(cfg *config.Config, x members, families map[string]struct{}) membershipProblems {
	refuse, skip := checkPeers(effectiveMemberPeers(cfg, x), x, families)
	return membershipProblems{refuse, skip, checkAliases(cfg.Auth.Aliases, x)}
}

func warnReloadMembership(problems membershipProblems) {
	for _, category := range [][]error{problems.refuse, problems.skip} {
		for _, problem := range category {
			slog.Warn(fmt.Sprintf("reload: %v, each dialer toward it gives up at the next pass that finds it unsupported", problem))
		}
	}
	for _, problem := range problems.aliases {
		slog.Warn(fmt.Sprintf("reload: %v, so no handshake can use it", problem))
	}
}

// warnKeyless reports ignored configuration entries once per start or reload.
// A present node without a key is not an absent node or a usable IKE peer.
func warnKeyless(cfg *config.Config, x *trustdoc.Index) {
	for _, node := range cfg.Babel().Cost.Extra.Nodes() {
		if x.Keyless(node) {
			slog.Warn(fmt.Sprintf("trust: ignoring cap.babel.cost.extra for keyless node %s", node))
		}
	}
	for entry, named := range cfg.Auth.Aliases.Entries() {
		if x.Keyless(named) {
			slog.Warn(fmt.Sprintf("trust: ignoring %s for keyless node %s", entry, named.Node()))
		}
	}
	for _, peer := range cfg.Dial.To {
		if x.Keyless(peer) {
			slog.Warn(fmt.Sprintf("trust: ignoring dial.to %s for keyless node %s", peer, peer.Node()))
		}
	}
}

func checkAliases(aliases ike.Aliases, x members) []error {
	var problems []error
	for entry, named := range aliases.Entries() {
		if _, err := x.Keys(named.Node()); err != nil {
			if x.Keyless(named) {
				continue
			}
			problems = append(problems, fmt.Errorf("config: %s names %s, a node the trust document does not name", entry, named))
			continue
		}
		if named != named.Node() && len(x.Targets(named)) == 0 {
			problems = append(problems, fmt.Errorf("config: %s names %s, an endpoint the trust document does not list", entry, named))
		}
	}
	return problems
}

// checkLocalMembership rejects a node or local endpoint absent from the trust
// document and reports the address families its endpoints cover.
func checkLocalMembership(cfg *config.Config, keys []trustdoc.DeviceSigner, x members) (map[string]struct{}, error) {
	for _, privateKey := range keys {
		publicKey, err := x.Verifier(cfg.Node, privateKey.Algorithm)
		if err != nil {
			return nil, fmt.Errorf("config: auth.keys: %w", err)
		}
		if !privateKey.Public().Equal(publicKey) {
			return nil, fmt.Errorf("config: auth.keys does not match the key the trust document holds for %s", cfg.Node)
		}
	}
	localFamilies := make(map[string]struct{}, len(cfg.Link.Endpoints))
	for i, local := range cfg.LocalEndpoints() {
		endpoint := cfg.Link.Endpoints[i]
		registered := x.Targets(local)
		if len(registered) == 0 || registered[0].family != endpoint.Family {
			return nil, fmt.Errorf("config: link.endpoints %q/%s does not match the trust document", endpoint.Serial, endpoint.Family)
		}
		localFamilies[endpoint.Family] = struct{}{}
	}
	if err := checkAuthKeys(cfg, keys, localFamilies); err != nil {
		return nil, err
	}
	if err := checkExtraCost(cfg, x); err != nil {
		return nil, err
	}
	return localFamilies, nil
}

// checkAuthKeys refuses a written cap.crypto.ike.sig naming no algorithm of a key of auth.keys, under which this node signs no AUTH
// and aliases under which an IKE_AUTH request this node sends passes the reassembly limit of its peer at the floor of the families of its endpoints
// draft-ietf-ipsecme-ikev2-pqc-auth-12 section 8: "When such authentication is mandatory, an implementation MUST NOT fall back to authentication using a traditional algorithm if a suitable PQC signature algorithm cannot be negotiated."
func checkAuthKeys(cfg *config.Config, keys []trustdoc.DeviceSigner, localFamilies map[string]struct{}) error {
	crypto := cfg.Crypto()
	lists, err := crypto.Suites()
	if err != nil {
		return err
	}
	if crypto.IKE.Sig != nil && !slices.ContainsFunc(keys, func(key trustdoc.DeviceSigner) bool { return slices.Contains(lists.Sig(), key.Algorithm) }) {
		return fmt.Errorf("config: cap.crypto.ike.sig names %s, and auth.keys holds a key of none of them", strings.Join(crypto.IKE.Sig, ", "))
	}
	_, ipv4 := localFamilies["ip4"]
	return cfg.Auth.Aliases.CheckAuthBudget(lists, keys, ipv4)
}

func checkExtraCost(cfg *config.Config, x members) error {
	extra := cfg.Babel().Cost.Extra
	known := make(map[string]struct{})
	for _, node := range x.Nodes() {
		organization, _ := node.NodeParts()
		known[organization] = struct{}{}
	}
	for _, organization := range slices.Sorted(maps.Keys(extra.Org)) {
		if _, ok := known[organization]; !ok {
			return fmt.Errorf("config: cap.babel cost.extra org %q is not an organization of the trust document", organization)
		}
	}
	for _, node := range extra.Nodes() {
		if _, err := x.Keys(node); err != nil {
			if x.Keyless(node) {
				continue
			}
			return fmt.Errorf("config: cap.babel cost.extra node %s is not a node of the trust document", node)
		}
	}
	return nil
}

// refuseEgressAdvertisedUnconditionally rejects a prefix cap.egress offers to
// carry that cap.route announces as well. The capability withholds a prefix
// whose translation chain does not read back as written, so that this node
// stops attracting traffic it would have to drop. An unconditional
// announcement of the same prefix takes that back and leaves the withholding
// reporting as working while changing nothing on the wire.
//
// It is here rather than in either capability because each half is in a
// different block, which is the one check neither can make for itself.
func refuseEgressAdvertisedUnconditionally(cfg *config.Config) error {
	if cfg.Egress() == nil {
		return nil
	}
	for _, entry := range cfg.Egress().Advertise {
		for _, announced := range cfg.Routes().Announced() {
			if announced.Masked() != entry.Prefix {
				continue
			}
			return fmt.Errorf("config: cap.egress advertise %s is announced by cap.route as well, which would advertise it whether or not its translation rule is installed", entry)
		}
	}
	return nil
}

// MeshAddresses is the address of each host prefix cap.route announces and each host address cap.table assigns, once, which cap.egress translates into the mesh under and status reports
// an address cap.table assigns with a shorter length is left out
// the announced ones count because a node that configures its tun externally assigns nothing
func MeshAddresses(cfg *config.Config) []netip.Addr {
	out := []netip.Addr{}
	for _, prefix := range slices.Concat(cfg.Routes().Announced(), assignedPrefixes(cfg)) {
		// a shorter prefix cap.route announces is a range this node carries
		// traffic for, and translating to its base address would send
		// replies to a host that may not exist
		if prefix.IsSingleIP() && !slices.Contains(out, prefix.Addr()) {
			out = append(out, prefix.Addr())
		}
	}
	return out
}

// assignedPrefixes is every prefix cap.table assigns, the ones cap.route announces among them where it asks for those
func assignedPrefixes(cfg *config.Config) []netip.Prefix {
	if cfg.Cap.Table == nil {
		return nil
	}
	return cfg.Cap.Table.Assigned(cfg.Routes().Announced())
}

// assignedAddresses is every address cap.table assigns, whatever the length of its prefix, each of which the speaker takes as owned by this node
// and the mesh as one its tun holds
func assignedAddresses(cfg *config.Config) []netip.Addr {
	assigned := assignedPrefixes(cfg)
	out := make([]netip.Addr, 0, len(assigned))
	for _, prefix := range assigned {
		out = append(out, prefix.Addr())
	}
	return out
}

// answerSources is the router-id of each family, RFC 1812 section 2.2.7, a cap.table address before a host prefix cap.route announces
// and the End SID of cap.segment local that transit's IPv6 errors come from
// each the first address of its kind a router forwards packets from, as InvalidSource says, that is no IPv4 address mapped into IPv6 and that an announced prefix with no source, and that does not count as a default with the overlay, covers
// a sender's strict reverse path check drops an answer from any other, which the mesh does not route back to this node
// it walks the node's addresses apart from MeshAddresses, which takes host prefixes alone and the announced ones first
// since a cap.table address leads, whatever the length of the prefix it is assigned in
func answerSources(cfg *config.Config) netstack.AnswerSources {
	routes, overlay := cfg.Routes(), cfg.Overlay
	covered := func(address netip.Addr) bool {
		return !packet.InvalidSource(address) && !address.Is4In6() && slices.ContainsFunc(routes.Announce, func(entry schema.Announce) bool {
			return !entry.From.IsValid() && !schema.CapturesTheMachine(entry.Prefix.Prefix, overlay) && entry.Prefix.Contains(address)
		})
	}
	candidates := assignedPrefixes(cfg)
	for _, entry := range routes.Announce {
		if entry.Prefix.IsSingleIP() {
			candidates = append(candidates, entry.Prefix.Prefix)
		}
	}
	var sources netstack.AnswerSources
	for _, prefix := range candidates {
		address := prefix.Addr()
		switch {
		// a network's base address names no host, RFC 1812 section 4.2.2.11, and over IPv6 it is the Subnet-Router anycast address, RFC 4291 section 2.6.1
		// nor does an IPv4 network's all-ones host, its directed broadcast, which the same section bars as a source address
		case !prefix.IsSingleIP() && prefix.Masked().Addr() == address, directedBroadcast(prefix), !covered(address):
		case address.Is4() && !sources.Router4.IsValid():
			sources.Router4 = address
		case address.Is6() && !sources.Router6.IsValid():
			sources.Router6 = address
		}
	}
	for _, segment := range cfg.Segments().Local {
		if segment.Behavior == srv6.BehaviorEnd && covered(segment.SID.Addr) {
			sources.SID = segment.SID.Addr
			break
		}
	}
	return sources
}

// directedBroadcast reports whether prefix's address is the all-ones host of its IPv4 network, RFC 1812 section 4.2.2.11
// a /31 has none, its two addresses being its two hosts, RFC 3021
func directedBroadcast(prefix netip.Prefix) bool {
	if !prefix.Addr().Is4() || prefix.Bits() >= 31 {
		return false
	}
	address := prefix.Addr().As4()
	host := uint32(1)<<(32-prefix.Bits()) - 1
	return (uint32(address[0])<<24|uint32(address[1])<<16|uint32(address[2])<<8|uint32(address[3]))&host == host
}

// effectivePeers is who this node dials: the configured list, or when all is set that list followed by every other node the trust document names
// this node is never in it, and the document's order is kept, so one pair of files gives one order on every start
func effectivePeers(cfg *config.Config, x *trustdoc.Index) []identity.Identity {
	return effectiveMemberPeers(cfg, trustMembers{x})
}

func effectiveMemberPeers(cfg *config.Config, x members) []identity.Identity {
	peers, _ := memberPeers(cfg, x)
	return peers
}

func memberPeers(cfg *config.Config, x members) ([]identity.Identity, int) {
	explicit := cfg.Dial.To
	var peers []identity.Identity
	filtered := false
	for i, peer := range explicit {
		if x.Keyless(peer) {
			if !filtered {
				peers = make([]identity.Identity, 0, len(explicit)+len(x.Nodes()))
				peers = append(peers, explicit[:i]...)
				filtered = true
			}
			continue
		}
		if filtered {
			peers = append(peers, peer)
		}
	}
	if !filtered {
		peers = explicit
	}
	explicitCount := len(peers)
	if !cfg.Dial.All {
		return peers, explicitCount
	}
	if !filtered {
		peers = slices.Clone(peers)
	}
	for _, node := range x.Nodes() {
		// an explicit entry wins for its node, since it can pin a serial and a generated one would dial every endpoint
		if node == cfg.Node || x.Keyless(node) || slices.ContainsFunc(explicit, func(peer identity.Identity) bool { return peer.Node() == node }) {
			continue
		}
		peers = append(peers, node)
	}
	return peers, explicitCount
}

type dial struct {
	// path names the dialer, and is the path of the session it opens where the peer is an endpoint
	path    string
	local   config.Endpoint
	localID identity.Identity
	// peer is a node, or the one endpoint of it dial.to pins
	peer identity.Identity
	// generated marks a peer dial.all took from the trust document
	generated bool
}

func dials(cfg *config.Config, x *trustdoc.Index) []dial {
	peers, explicit := memberPeers(cfg, trustMembers{x})
	locals := cfg.LocalEndpoints()
	out := make([]dial, 0, len(cfg.Link.Endpoints)*len(peers))
	for i, local := range cfg.Link.Endpoints {
		for j, peer := range peers {
			out = append(out, dial{path: identity.Path(peer, locals[i]), local: local, localID: locals[i],
				peer: peer, generated: j >= explicit})
		}
	}
	return out
}

// checkPeers refuses explicit peers the document cannot support and reports
// peers with no usable endpoint for a local address family.
func checkPeers(peers []identity.Identity, x members, localFamilies map[string]struct{}) (refuse, skip []error) {
	for _, peer := range peers {
		if _, err := x.Keys(peer.Node()); err != nil {
			if x.Keyless(peer) {
				continue
			}
			refuse = append(refuse, fmt.Errorf("config: peer node %s not found", peer.Node()))
			continue
		}
		targets := x.Targets(peer)
		if peer != peer.Node() {
			if len(targets) == 0 {
				refuse = append(refuse, fmt.Errorf("config: peer endpoint %s not found", peer))
				continue
			}
			if _, ok := localFamilies[targets[0].family]; !ok {
				refuse = append(refuse, fmt.Errorf("config: peer endpoint %s has no matching local address family", peer))
				continue
			}
			if !targets[0].dialable {
				skip = append(skip, fmt.Errorf("config: peer endpoint %s carries no address", peer))
			}
			continue
		}
		// an endpoint the dialer will not take is reported here once rather than on every attempt
		compatible, reachable := false, false
		for _, endpoint := range targets {
			if _, ok := localFamilies[endpoint.family]; !ok {
				continue
			}
			compatible = true
			if endpoint.dialable {
				reachable = true
				break
			}
		}
		switch {
		case !compatible:
			skip = append(skip, fmt.Errorf("config: peer %s has no endpoint matching a local address family", peer))
		case !reachable:
			skip = append(skip, fmt.Errorf("config: peer %s has no endpoint carrying an address", peer))
		}
	}
	return refuse, skip
}

// warnUnbordered says so when the host forwards where no antispoof filter
// runs. The tun read drops a packet from a source this node does not own
// there, so a host on any of this node's links reaches the mesh only under a
// source this node owns, and nothing keeps it from the host's own services
// under a mesh source. border is the antispoof filter's configuration, nil
// where overlay is not written.
//
// a warning rather than a refusal, since forwarding moves under a running node
// and darwin, which with no overlay written forwards with no filter to offer, would otherwise not start at all
func warnUnbordered(border *egress.Border, forwards func() (v4, v6 *bool)) {
	if kernelexit.Filters(border) {
		return
	}
	on := strings.Join(forwardedFamilies(forwards()), " and ")
	if on == "" {
		return
	}
	overlay := ""
	if border == nil {
		overlay = " and writes no overlay,"
	}
	slog.Warn(fmt.Sprintf("config: this node forwards %s%s and %s runs no antispoof filter, so a host on any of its links can reach this host's own services under a mesh source", on, overlay, runtime.GOOS))
}

// hostForwarding is forwardingEnabled, which a test replaces to stand in for a host's settings
var hostForwarding = forwardingEnabled

// On macOS, forwarded traffic follows the host's active exit routes into
// the tun, which drops packets from sources this node does not own.
// Forwarding can change at runtime and a VM can enable it with nothing shared.
func warnForwardedUnderExit(mode *kernel.ExitMode, forwards func() (v4, v6 *bool), bus *events.Bus) {
	if !forwardedFollowsTheMode || mode == nil {
		return
	}
	on := forwardedFamilies(forwards())
	if len(on) == 0 {
		return
	}
	slog.Warn(fmt.Sprintf("config: this node forwards %s under cap.exit, and on macOS a forwarded packet toward an exit in a family the mode covers follows the mode into the tun, which drops a source this node does not own",
		strings.Join(on, " and ")))
	for _, family := range on {
		bus.Emit("exit.forwarding", "", slog.String("family", strings.ToLower(family)))
	}
}

// forwardedFamilies names each family read as forwarding, and no family whose setting could not be read, since that shows nothing forwarding
func forwardedFamilies(v4, v6 *bool) []string {
	var on []string
	if v4 != nil && *v4 {
		on = append(on, "IPv4")
	}
	if v6 != nil && *v6 {
		on = append(on, "IPv6")
	}
	return on
}

// warnUnmatchedExclusions names, in one line for each start and each reload, the entries of link.direct.exclude that match no interface now
// a mistyped one leaves direct sessions on the interface it means, and one that comes later is matched as it comes
func warnUnmatchedExclusions(cfg *config.Config, interfaces func() ([]net.Interface, error)) {
	exclude := cfg.Link.Direct.Exclude
	if len(exclude) == 0 {
		return
	}
	links, err := interfaces()
	if err != nil {
		slog.Warn(fmt.Sprintf("config: cannot tell which interfaces %s matches", config.DirectExcludeKey), "err", err)
		return
	}
	var unmatched []string
	for _, name := range exclude {
		if !slices.ContainsFunc(links, func(link net.Interface) bool { return egress.NamesInterface(name, link.Name) }) {
			unmatched = append(unmatched, strconv.Quote(name))
		}
	}
	if len(unmatched) != 0 {
		slog.Warn(fmt.Sprintf("config: %s lists %s, which no interface of this host matches now", config.DirectExcludeKey, strings.Join(unmatched, " and ")))
	}
}

// warnCountedAdvertisements names each advertisement in cap.route or
// cap.egress that schema.CapturesTheMachine counts and that is not a default,
// which makes this node an exit for its family as a default does. The file
// loads all the same. Where no entry rule runs the start refuses the cap.route
// one by refuseExitUnentered, and the cap.egress one only on a build that
// carries no exit: darwin's userspace exit carries it (carriesEgress), and
// Android, iOS and the BSDs carry none.
func warnCountedAdvertisements(cfg *config.Config) {
	warn := func(key, verb string, prefix netip.Prefix) {
		if prefix.Bits() > 0 && schema.CapturesTheMachine(prefix, cfg.Overlay) {
			slog.Warn(fmt.Sprintf("config: %s %s %s, outside the overlay and shorter than /%d for IPv4 or /%d for IPv6 or holding the unspecified address, which counts as a default and makes this node an exit for its family, as routing.md says",
				key, verb, prefix, schema.MinSubnetBits4, schema.MinSubnetBits6))
		}
	}
	for _, entry := range cfg.Routes().Announce {
		warn("cap.route", "announces", entry.Prefix.Prefix)
	}
	if exit := cfg.Egress(); exit != nil {
		for _, prefix := range exit.Advertise {
			warn("cap.egress", "advertises", prefix.Prefix)
		}
	}
}
