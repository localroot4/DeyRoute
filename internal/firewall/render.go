package firewall

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/localroot4/deyroute/internal/cfnets"
)

// Chain headers of the table. The input chain runs before the usual
// filter priority (0) as in section 11.
const (
	hdrInput       = "type filter hook input priority -10; policy accept;"
	hdrForward     = "type filter hook forward priority -10; policy accept;"
	hdrPrerouting  = "type nat hook prerouting priority dstnat; policy accept;"
	hdrOutput      = "type nat hook output priority -100; policy accept;"
	hdrPostrouting = "type nat hook postrouting priority srcnat; policy accept;"
)

// renderHeader is the first line of every rendered table.
const renderHeader = "# Managed by deyroute. Do not edit: this table is replaced on every change.\n"

// normalized is a Spec with invalid entries dropped, duplicates removed and
// everything sorted, so Render is deterministic whatever the input order.
type normalized struct {
	controlPort int
	restrict    bool
	unknownRate string
	// perSource is the per-source rate with its burst ("" = the single
	// global rule at unknownRate).
	perSource       string
	v4, v6          []netip.Addr
	withV6          bool
	ctlLow, ctlHigh int
	tcp, udp        []int
	nat             []natRule
	masq            []string
	// frontPort is the CDN front port (0 = none); frontOpen accepts it from
	// everyone, otherwise cf4/cf6 (Cloudflare ranges, sorted) are its only
	// accepted sources.
	frontPort int
	frontOpen bool
	cf4, cf6  []netip.Prefix
	// clampMSS is the MSS of SYNs arriving from a tunnel interface.
	clampMSS int
}

func normalize(s Spec) normalized {
	n := normalized{restrict: s.RestrictControl, clampMSS: s.clampMSS()}
	if validRate(s.UnknownControlRate) {
		n.unknownRate = s.UnknownControlRate
		if s.RestrictControl && validRate(s.UnknownControlRatePerSource) {
			n.perSource = withBurst(s.UnknownControlRatePerSource)
		}
	}
	if validPort(s.ControlPort) {
		n.controlPort = s.ControlPort
	}
	if validPort(s.CtlLow) && validPort(s.CtlHigh) && s.CtlLow <= s.CtlHigh {
		n.ctlLow, n.ctlHigh = s.CtlLow, s.CtlHigh
	}
	seen := map[netip.Addr]bool{}
	for _, list := range [][]string{s.NodeIPs4, s.NodeIPs6} {
		for _, ip := range list {
			a, ok := parseNodeIP(ip)
			if !ok || seen[a] {
				continue
			}
			seen[a] = true
			if a.Is4() {
				n.v4 = append(n.v4, a)
			} else {
				n.v6 = append(n.v6, a)
			}
		}
	}
	slices.SortFunc(n.v4, netip.Addr.Compare)
	slices.SortFunc(n.v6, netip.Addr.Compare)
	n.withV6 = s.IPv6 || len(n.v6) > 0
	n.tcp = uniquePorts(s.ListenTCP)
	n.udp = uniquePorts(s.ListenUDP)

	// A front port that collides with the control port or the backend
	// control range is not rendered (Validate reports it): those rules own
	// the port. A tunnel listen port on the same port yields to the front
	// rules, which come first.
	if validPort(s.FrontPort) && s.FrontPort != n.controlPort && !inCtlRange(s.FrontPort, n.ctlLow, n.ctlHigh) {
		n.frontPort, n.frontOpen = s.FrontPort, s.FrontOpen
		n.tcp = slices.DeleteFunc(n.tcp, func(p int) bool { return p == n.frontPort })
		if !n.frontOpen {
			n.cf4 = sortedPrefixes(cfnets.V4())
			if n.withV6 {
				n.cf6 = sortedPrefixes(cfnets.V6())
			}
		}
	}

	natSeen := map[natRule]bool{}
	for _, r := range s.NAT {
		nr, bad := normalizeNAT(r)
		if bad != "" || natSeen[nr] {
			continue
		}
		natSeen[nr] = true
		n.nat = append(n.nat, nr)
	}
	slices.SortFunc(n.nat, compareNAT)

	for _, m := range s.Masquerade {
		if validIface(m) && !slices.Contains(n.masq, m) {
			n.masq = append(n.masq, m)
		}
	}
	slices.Sort(n.masq)
	return n
}

// sortedPrefixes returns the masked, deduplicated prefixes in address order.
func sortedPrefixes(in []netip.Prefix) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		if p.IsValid() {
			out = append(out, p.Masked())
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return slices.Compact(out)
}

func compareNAT(a, b natRule) int {
	switch {
	case a.proto != b.proto:
		return strings.Compare(a.proto, b.proto)
	case a.lo != b.lo:
		return a.lo - b.lo
	case a.hi != b.hi:
		return a.hi - b.hi
	case a.iface != b.iface:
		return strings.Compare(a.iface, b.iface)
	case a.to != b.to:
		return a.to.Compare(b.to)
	case a.toPort != b.toPort:
		return a.toPort - b.toPort
	case a.saddr != b.saddr:
		return strings.Compare(a.saddr, b.saddr)
	}
	return a.daddr.Compare(b.daddr)
}

func uniquePorts(in []int) []int {
	var out []int
	for _, p := range in {
		if validPort(p) && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out
}

// Render returns the complete `table inet deyroute { … }` for s as an nft
// script (section 11). The output is deterministic: invalid entries are
// dropped (see Spec.Validate), duplicates removed and lists sorted.
func Render(s Spec) string {
	n := normalize(s)
	var blocks []string

	blocks = append(blocks, renderSet(SetNodes, "ipv4_addr", n.v4))
	if n.withV6 {
		blocks = append(blocks, renderSet(SetNodes6, "ipv6_addr", n.v6))
	}
	if n.perSource != "" && n.controlPort != 0 {
		blocks = append(blocks, renderDynamicSet(SetCtlUnknown4, "ipv4_addr"), renderDynamicSet(SetCtlUnknown6, "ipv6_addr"))
	}
	if len(n.cf4) > 0 {
		blocks = append(blocks, renderIntervalSet(SetCF4, "ipv4_addr", n.cf4))
	}
	if len(n.cf6) > 0 {
		blocks = append(blocks, renderIntervalSet(SetCF6, "ipv6_addr", n.cf6))
	}
	if rules := inputRules(n); len(rules) > 0 {
		blocks = append(blocks, renderChain("input", hdrInput, rules))
	}
	if len(n.nat) > 0 {
		var pre, out []string
		for _, r := range n.nat {
			hubDNAT := r.to.IsValid() && r.iface == ""
			// A hub DNAT in the backend control range (the echo probe's
			// hidden map, a canary) serves the hub's own probes only. In
			// prerouting it would forward any source to the node, past the
			// input chain that drops the range for everyone else.
			if !hubDNAT || n.ctlLow == 0 || r.lo < n.ctlLow || r.hi > n.ctlHigh {
				pre = append(pre, natRuleTexts(r)...)
			}
			if hubDNAT {
				out = append(out, natRuleTexts(r)...)
			}
		}
		if len(pre) > 0 {
			blocks = append(blocks, renderChain("prerouting", hdrPrerouting, pre))
		}
		if len(out) > 0 {
			blocks = append(blocks, renderChain("output", hdrOutput, out))
		}
	}
	if len(n.masq) > 0 {
		var post []string
		for _, m := range n.masq {
			post = append(post, fmt.Sprintf("oifname %s masquerade", quote(m)))
		}
		blocks = append(blocks, renderChain("postrouting", hdrPostrouting, post))
	}
	// MSS clamps on every tunnel interface (masqueraded on the hub,
	// NAT-matched on the node), before the confinement: SYNs towards the
	// tunnel get the route MTU, SYNs from the tunnel get ClampMSS (the
	// route MTU of that direction is the outgoing interface's). The kernel
	// only ever lowers an MSS, and a clamp is not a verdict.
	var fwd []string
	for _, i := range n.clampIfaces() {
		fwd = append(fwd,
			fmt.Sprintf("oifname %s tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu", quote(i)),
			fmt.Sprintf("iifname %s tcp flags & (syn | rst) == syn tcp option maxseg size set %d", quote(i), n.clampMSS))
	}
	// An interface the NAT rules match on (the node side of a WireGuard
	// tunnel) is confined: what arrives there is only DNATed to the rules'
	// targets, and anything the host would route onward from it is dropped,
	// so the node never routes for the hub even when net.ipv4.ip_forward is
	// on (section 11, scenario S17). DNATed and established flows pass.
	for _, i := range n.natIfaces() {
		fwd = append(fwd,
			"iifname "+quote(i)+" ct state established,related accept",
			"iifname "+quote(i)+" ct status dnat accept",
			"iifname "+quote(i)+" drop")
	}
	if len(fwd) > 0 {
		blocks = append(blocks, renderChain("forward", hdrForward, fwd))
	}

	var b strings.Builder
	b.WriteString(renderHeader)
	b.WriteString("table " + TableRef + " {\n")
	b.WriteString(strings.Join(blocks, "\n"))
	b.WriteString("}\n")
	return b.String()
}

// inputRules returns the rules of the input chain (section 11).
func inputRules(n normalized) []string {
	var rules []string
	drops := false
	fromNodes := func(match string) {
		rules = append(rules, match+" ip saddr @"+SetNodes+" accept")
		if n.withV6 {
			rules = append(rules, match+" ip6 saddr @"+SetNodes6+" accept")
		}
	}
	if n.controlPort != 0 {
		m := "tcp dport " + strconv.Itoa(n.controlPort)
		if n.restrict {
			fromNodes(m)
			switch {
			case n.perSource != "":
				// Both families always: an unknown source may come over
				// IPv6 even when the hub announces no IPv6 address, as it
				// could through the single global rule.
				for _, f := range [...]struct{ set, saddr string }{{SetCtlUnknown4, "ip saddr"}, {SetCtlUnknown6, "ip6 saddr"}} {
					rules = append(rules, m+" ct state new add @"+f.set+" { "+f.saddr+" limit rate "+n.perSource+
						" } limit rate "+n.unknownRate+" accept")
				}
			case n.unknownRate != "":
				rules = append(rules, m+" ct state new limit rate "+n.unknownRate+" accept")
			}
			rules = append(rules, m+" drop")
			drops = true
		} else {
			rules = append(rules, m+" accept")
		}
	}
	if n.ctlLow != 0 {
		r := portRange(n.ctlLow, n.ctlHigh)
		rules = append(rules,
			"tcp dport "+r+" ip saddr @"+SetNodes+" accept",
			"udp dport "+r+" ip saddr @"+SetNodes+" accept")
		if n.withV6 {
			rules = append(rules,
				"tcp dport "+r+" ip6 saddr @"+SetNodes6+" accept",
				"udp dport "+r+" ip6 saddr @"+SetNodes6+" accept")
		}
		rules = append(rules, "tcp dport "+r+" drop", "udp dport "+r+" drop")
		drops = true
	}
	if n.frontPort != 0 {
		// The CDN edges reach the front port. Open: a plain accept. Cloudflare
		// only: accept from @cf4/@cf6, then drop the rest like a restricted
		// control port. Unlike the control port there is no ct-state-new rate
		// limit for the others: the legitimate sources are all edge addresses,
		// each carrying many clients' connections, so a limit would throttle
		// real traffic, while a source outside the ranges has no business here
		// and is dropped outright.
		m := "tcp dport " + strconv.Itoa(n.frontPort)
		if n.frontOpen {
			rules = append(rules, m+" accept")
		} else {
			rules = append(rules, m+" ip saddr @"+SetCF4+" accept")
			if len(n.cf6) > 0 {
				rules = append(rules, m+" ip6 saddr @"+SetCF6+" accept")
			}
			rules = append(rules, m+" drop")
			drops = true
		}
	}
	if len(n.tcp) > 0 {
		rules = append(rules, "tcp dport "+portSet(n.tcp)+" accept")
	}
	if len(n.udp) > 0 {
		rules = append(rules, "udp dport "+portSet(n.udp)+" accept")
	}
	if drops {
		rules = append([]string{ruleEstablished, ruleLoopback}, rules...)
	}
	return rules
}

// Rules that precede the drops of the input chain (see the package doc).
const (
	// ruleEstablished accepts replies to connections this host opened.
	ruleEstablished = "ct state established,related accept"
	// ruleLoopback accepts traffic between local processes: the canary's
	// 127.0.0.1:<port> and local probes of control ports must not hit the
	// drops meant for the Internet. Only locally generated packets arrive on
	// lo (the kernel drops 127.0.0.0/8 from real interfaces).
	ruleLoopback = `iif "lo" accept`
)

// natIfaces returns the sorted input interfaces of the NAT rules.
func (n normalized) natIfaces() []string {
	var out []string
	for _, r := range n.nat {
		if r.iface != "" && !slices.Contains(out, r.iface) {
			out = append(out, r.iface)
		}
	}
	slices.Sort(out)
	return out
}

// clampIfaces returns the sorted tunnel interfaces whose TCP MSS is
// clamped: the masqueraded ones and the NAT rules' input interfaces.
func (n normalized) clampIfaces() []string {
	out := slices.Clone(n.masq)
	for _, i := range n.natIfaces() {
		if !slices.Contains(out, i) {
			out = append(out, i)
		}
	}
	slices.Sort(out)
	return out
}

// natRuleTexts renders one prerouting/output NAT rule: one line, or with
// a source scope one line per source family that the destination and the
// target allow (normalizeScope guarantees at least one).
func natRuleTexts(r natRule) []string {
	if r.saddr == "" {
		return []string{natRuleText(r, "")}
	}
	var out []string
	for _, fam := range []struct {
		n    int
		addr netip.Addr
		kw   string
	}{{4, netip.IPv4Unspecified(), "ip"}, {6, netip.IPv6Unspecified(), "ip6"}} {
		src := r.sources(fam.n)
		if len(src) == 0 || (r.daddr.IsValid() && !sameFamily(r.daddr, fam.addr)) ||
			(r.to.IsValid() && !sameFamily(r.to, fam.addr)) {
			continue
		}
		out = append(out, natRuleText(r, fam.kw+" saddr { "+strings.Join(src, ", ")+" }"))
	}
	return out
}

// natRuleText renders one NAT rule line with the source match saddr ("" =
// any source).
func natRuleText(r natRule, saddr string) string {
	var parts []string
	if r.iface != "" {
		parts = append(parts, "iifname "+quote(r.iface))
	}
	parts = append(parts, "fib daddr type local")
	if saddr != "" {
		parts = append(parts, saddr)
	}
	switch {
	case r.daddr.Is4():
		parts = append(parts, "ip daddr "+r.daddr.String())
	case r.daddr.Is6():
		parts = append(parts, "ip6 daddr "+r.daddr.String())
	case r.to.Is4():
		parts = append(parts, "ip daddr != 127.0.0.0/8")
	case r.to.Is6():
		parts = append(parts, "ip6 daddr != ::1")
	}
	parts = append(parts, r.proto+" dport "+portRange(r.lo, r.hi))
	switch {
	case r.to.Is4() && r.toPort != 0:
		parts = append(parts, "dnat ip to "+r.to.String()+":"+strconv.Itoa(r.toPort))
	case r.to.Is4():
		parts = append(parts, "dnat ip to "+r.to.String())
	case r.to.Is6() && r.toPort != 0:
		parts = append(parts, "dnat ip6 to ["+r.to.String()+"]:"+strconv.Itoa(r.toPort))
	case r.to.Is6():
		parts = append(parts, "dnat ip6 to "+r.to.String())
	case r.toPort != 0:
		parts = append(parts, "redirect to :"+strconv.Itoa(r.toPort))
	default:
		parts = append(parts, "redirect")
	}
	return strings.Join(parts, " ")
}

func renderSet(name, typ string, addrs []netip.Addr) string {
	s := make([]string, len(addrs))
	for i, a := range addrs {
		s[i] = a.String()
	}
	return renderSetBody(name, typ, false, s)
}

// renderIntervalSet renders a set of CIDR prefixes: `flags interval` lets
// nft store ranges (a plain set holds single addresses only).
func renderIntervalSet(name, typ string, prefixes []netip.Prefix) string {
	s := make([]string, len(prefixes))
	for i, p := range prefixes {
		s[i] = p.String()
	}
	return renderSetBody(name, typ, true, s)
}

// renderDynamicSet renders a set the packet path fills (`add @set { … }`),
// whose elements expire after ctlUnknownTimeout.
func renderDynamicSet(name, typ string) string {
	return "\tset " + name + " {\n\t\ttype " + typ + "\n\t\tsize " + strconv.Itoa(ctlUnknownSize) +
		"\n\t\tflags dynamic,timeout\n\t\ttimeout " + ctlUnknownTimeout + "\n\t}\n"
}

func renderSetBody(name, typ string, interval bool, elems []string) string {
	var b strings.Builder
	b.WriteString("\tset " + name + " {\n")
	b.WriteString("\t\ttype " + typ + "\n")
	if interval {
		b.WriteString("\t\tflags interval\n")
	}
	if len(elems) > 0 {
		b.WriteString("\t\telements = { " + strings.Join(elems, ", ") + " }\n")
	}
	b.WriteString("\t}\n")
	return b.String()
}

func renderChain(name, header string, rules []string) string {
	var b strings.Builder
	b.WriteString("\tchain " + name + " {\n")
	b.WriteString("\t\t" + header + "\n")
	for _, r := range rules {
		b.WriteString("\t\t" + r + "\n")
	}
	b.WriteString("\t}\n")
	return b.String()
}

// portRange renders "443" or "30000-31999".
func portRange(lo, hi int) string {
	if lo == hi {
		return strconv.Itoa(lo)
	}
	return strconv.Itoa(lo) + "-" + strconv.Itoa(hi)
}

// portSet renders sorted unique ports as "443" or "{ 443, 2053, 2000-2010 }";
// runs of three or more consecutive ports become an interval.
func portSet(ports []int) string {
	if len(ports) == 1 {
		return strconv.Itoa(ports[0])
	}
	var items []string
	for i := 0; i < len(ports); {
		j := i
		for j+1 < len(ports) && ports[j+1] == ports[j]+1 {
			j++
		}
		if j-i >= 2 {
			items = append(items, portRange(ports[i], ports[j]))
			i = j + 1
			continue
		}
		items = append(items, strconv.Itoa(ports[i]))
		i++
	}
	if len(items) == 1 {
		return items[0]
	}
	return "{ " + strings.Join(items, ", ") + " }"
}

// quote renders an nft string literal (names are validated, so no escaping
// is needed).
func quote(s string) string { return `"` + s + `"` }
