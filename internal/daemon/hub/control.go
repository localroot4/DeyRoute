package hub

import (
	"context"
	stderrors "errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/localroot4/deyroute/internal/api"
	"github.com/localroot4/deyroute/internal/config"
	deyerr "github.com/localroot4/deyroute/internal/errors"
	"github.com/localroot4/deyroute/internal/i18n"
	dlog "github.com/localroot4/deyroute/internal/log"
	"github.com/localroot4/deyroute/internal/state"
	"github.com/localroot4/deyroute/internal/tlsutil"
	"github.com/localroot4/deyroute/internal/version"
)

// controlHandler adapts the Hub to api.ControlHandler.
type controlHandler struct{ h *Hub }

var _ api.ControlHandler = controlHandler{}

// Join implements api.ControlHandler.
func (c controlHandler) Join(ctx context.Context, req api.JoinRequest, remoteIP string) (api.JoinResponse, error) {
	return c.h.join(ctx, req, remoteIP)
}

// Authenticate implements api.ControlHandler.
func (c controlHandler) Authenticate(ctx context.Context, nodeID, certFingerprint, remoteIP string) error {
	return c.h.authenticate(ctx, nodeID, certFingerprint, remoteIP)
}

// Session implements api.ControlHandler.
func (c controlHandler) Session(s *api.Session) { c.h.serveSession(s) }

// Upload implements api.ControlHandler.
func (c controlHandler) Upload(ctx context.Context, id, nodeID string, body io.Reader) error {
	return c.h.upload(ctx, id, nodeID, body)
}

// Asset implements api.ControlHandler.
func (c controlHandler) Asset(ctx context.Context, nodeID, arch string) (api.AssetInfo, error) {
	if err := c.h.refuseOwnBinary(nodeID, arch); err != nil {
		c.h.logAssetError(arch, err)
		return api.AssetInfo{}, err
	}
	return c.h.asset(ctx, arch)
}

// Release implements api.ControlHandler.
func (c controlHandler) Release(ctx context.Context, _, arch string) (api.ReleaseBundle, error) {
	b, err := c.h.releaseBundle(ctx, arch)
	if err != nil {
		c.h.log.Warn("cannot serve the signed release", slog.String("arch", arch), dlog.Err(err), dlog.Code(deyerr.As(err).Code))
	}
	return b, err
}

// errNoChange aborts a config mutation that would not change anything.
var errNoChange = deyerr.Plain("hub: no change")

// defaultNodeBase is the id stem of a node whose hostname gives no usable
// slug.
const defaultNodeBase = "node"

// join handles POST /v1/join (section 3, Join 1-4; section 11): the
// one-time token is checked first (with the per-IP failure limiter: DEY-
// N001 / N007), then the node id is chosen (requested: C007 invalid, N010
// taken; otherwise derived from the hostname and made unique), the CSR is
// signed for 10 years with CN = node id, the node is added to config.yaml
// with its public IP and certificate fingerprint, and the firewall is
// re-applied (the node IP joins @nodes; the join window closes when no
// token remains). The token is consumed only once everything else
// succeeded, right before config.yaml is written: a join refused for
// another reason (taken id, bad CSR, a config.yaml edit that is not
// applied: DEY-C026) leaves it usable for another attempt.
func (h *Hub) join(ctx context.Context, req api.JoinRequest, remoteIP string) (api.JoinResponse, error) {
	// ip is the address the join limiter counts (Peer.IP). A node that joins
	// through the front gets route front, and its public_ip is recorded only
	// when the peer vouches for the client address (a trusted proxy header):
	// otherwise it is an edge address shared with every customer of the CDN,
	// and an empty public_ip keeps it out of @nodes.
	peer := api.PeerFrom(ctx)
	ip := normalizeIP(firstNonEmpty(peer.IP, remoteIP))
	viaFront := isFrontPeer(peer)
	nodeIP, route := ip, ""
	if viaFront {
		route = config.RouteFront
		if !peer.Trusted {
			nodeIP = ""
		}
	}
	if err := h.joins.Check(req.Token, ip); err != nil {
		return api.JoinResponse{}, err
	}
	requested := strings.TrimSpace(req.NodeID)
	if requested != "" && !config.ValidNodeID(requested) {
		return api.JoinResponse{}, deyerr.New(deyerr.C007, deyerr.Params{"kind": "node", "id": cleanName(requested)})
	}
	if _, err := h.autoBackup(); err != nil {
		h.log.Warn("joining without an automatic backup", dlog.Err(err))
	}
	var (
		nodeID  string
		certPEM []byte
	)
	cfg, err := h.mutateCommit(func(c *config.Config) error {
		nodeID = requested
		if nodeID != "" {
			if _, taken := c.NodeByID(nodeID); taken {
				return deyerr.New(deyerr.N010, deyerr.Params{"node": nodeID})
			}
		} else {
			nodeID = config.UniqueID(nodeBase(req.Hostname), func(id string) bool {
				_, taken := c.NodeByID(id)
				return taken || !config.ValidNodeID(id)
			})
			if nodeID == "" {
				return deyerr.New(deyerr.C007, deyerr.Params{"kind": "node", "id": cleanName(req.Hostname)})
			}
		}
		signed, err := h.currentCA().SignCSR([]byte(req.CSRPEM), nodeID, api.NodeCertValidity)
		if err != nil {
			return err
		}
		cert, err := tlsutil.ParseCert(signed)
		if err != nil {
			return err
		}
		certPEM = signed
		name := cleanName(req.Name)
		if name == "" {
			name = nodeID
		}
		return c.AddNode(config.Node{ID: nodeID, Name: name, PublicIP: nodeIP, Route: route, CertFingerprint: tlsutil.Fingerprint(cert.Raw)})
	}, func() error {
		// Spent only now; a concurrent join with the same token, or its
		// expiry meanwhile, fails here and nothing is written.
		return h.joins.Consume(req.Token, ip)
	})
	if err != nil {
		return api.JoinResponse{}, err
	}
	h.recordNodeCert(nodeID, certPEM)
	// A rotate-ca certificate pending for an earlier node of this id must
	// never replace the new node's certificate.
	if err := h.st.DeleteMeta(metaPendingCert + nodeID); err != nil {
		h.log.Warn("cannot delete a pending certificate record", dlog.Node(nodeID), dlog.Err(err))
	}
	h.nodesMu.Lock()
	nr := h.runtimeLocked(nodeID)
	nr.st.RemoteIP = nodeIP
	nr.st.AgentVersion, nr.st.Arch, nr.st.OS = req.Version, req.Arch, req.OS
	nr.st.Compatible = version.Compatible(version.Version, req.Version)
	h.nodesMu.Unlock()
	h.requestFirewall()
	h.log.Info("node joined", dlog.Node(nodeID), slog.String("remote_ip", nodeIP), slog.String("via", peer.Via),
		slog.String("version", req.Version), slog.String("arch", req.Arch))
	hubAddr := net.JoinHostPort(cfg.Hub.PublicIP, strconv.Itoa(cfg.Hub.ControlPort))
	if viaFront && cfg.Hub.Front.Enabled {
		hubAddr = frontHubAddr(cfg.Hub.Front)
	}
	return api.JoinResponse{
		NodeID:     nodeID,
		CertPEM:    string(certPEM),
		CAPEM:      string(h.trustPEM()),
		HubName:    cfg.Hub.Name,
		HubVersion: version.Version,
		HubAddr:    hubAddr,
		PublicIP:   nodeIP,
	}, nil
}

// authenticate checks every non-join Control API request: the certificate
// CN must name a node of config.yaml whose cert_fingerprint matches
// (otherwise DEY-N008: unknown, removed or re-joined node). A node that
// connects from a new public IP is updated in config.yaml, @nodes follows
// and node_ip_changed is emitted (section 11, S27).
//
// A request that arrived through the front (api.Peer.Via) with an address the
// peer cannot vouch for (Peer.Trusted false: an edge address) never touches
// public_ip and emits no node_ip_changed; with a trusted client address the
// real IP is recorded (informational: a route front node is never in @nodes).
func (h *Hub) authenticate(ctx context.Context, nodeID, certFingerprint, remoteIP string) error {
	n, ok := h.Config().NodeByID(nodeID)
	if !ok {
		return deyerr.New(deyerr.N008, deyerr.Params{"node": nodeID})
	}
	if !sameFingerprint(n.CertFingerprint, certFingerprint) {
		// rotate-ca: the node may come back with the certificate the hub
		// just signed for it before config.yaml records it.
		if !h.acceptPendingCert(nodeID, certFingerprint) {
			return deyerr.New(deyerr.N008, deyerr.Params{"node": nodeID})
		}
		if n, ok = h.Config().NodeByID(nodeID); !ok {
			return deyerr.New(deyerr.N008, deyerr.Params{"node": nodeID})
		}
	}
	peer := api.PeerFrom(ctx)
	if peer.Via != "" && !peer.Trusted {
		return nil
	}
	ip := normalizeIP(remoteIP)
	if ip != "" && !sameIP(n.PublicIP, ip) {
		h.nodeIPChanged(nodeID, ip, peer.Via != "")
	}
	return nil
}

// nodeIPChanged records the new public IP of a node (once, even when
// several requests from the new address arrive together). When a request
// that came in directly (not viaFront) moved the node's address to the
// other IP family (typically `node set-hub` to the hub's IPv6), the event
// and the log line say what it means (familyHint).
func (h *Hub) nodeIPChanged(id, ip string, viaFront bool) {
	var old string
	cfg, err := h.mutate(func(c *config.Config) error {
		n, ok := c.NodeByID(id)
		if !ok {
			return deyerr.New(deyerr.N008, deyerr.Params{"node": id})
		}
		if sameIP(n.PublicIP, ip) {
			return errNoChange
		}
		old, n.PublicIP = n.PublicIP, ip
		return nil
	})
	if stderrors.Is(err, errNoChange) {
		return
	}
	if err != nil {
		h.log.Error("cannot record the new IP of a node", dlog.Node(id), slog.String("remote_ip", ip),
			dlog.Err(err), dlog.Code(deyerr.As(err).Code))
		return
	}
	h.setNodeIP(id, ip)
	h.requestFirewall()
	if old == "" {
		// A front node whose address was not known until now.
		h.log.Info("node public IP recorded", dlog.Node(id), slog.String("new_ip", ip))
		return
	}
	msg := "node " + id + " public IP changed from " + old + " to " + ip
	reason := "control connection from " + ip
	attrs := []any{dlog.Node(id), slog.String("old_ip", old), slog.String("new_ip", ip)}
	// A request through the front comes from a node that is a front node,
	// or becomes one when its session attaches (routeFront runs after this):
	// its transports go through the shim, so its address family does not
	// matter. A direct request is how the node connects now, even while its
	// route is still front (routeDirect follows once it is stable).
	if hint := familyHint(cfg, old, ip); hint != "" && !viaFront {
		msg += "; " + hint
		attrs = append(attrs, slog.String("hint", hint))
		// A notification shows the message only when the event has no
		// reason (notify.Format); the new address is in the message.
		reason = ""
	}
	h.log.Warn("node public IP changed", attrs...)
	h.Emit(state.Event{
		Type: state.EvNodeIPChanged, Level: state.LevelWarn, Node: id,
		Reason:  reason,
		Message: msg,
	})
}

// familyHint explains a public IP change from one IP family to the other
// ("" when the family stayed the same). The nodes' backend clients dial
// hub.public_ip, so a node that left its family (control connection over
// IPv6 to a hub whose public_ip is IPv4) dials from an address that is no
// longer in @nodes, and the hub firewall drops those rungs on the backend
// range; the hint names the set-hub command that goes back before that
// explanation (only "IPv6 between hub and node is not supported yet" comes
// first, for a move to IPv6: an IPv6-only hub is the exception), so a
// notification that cuts a long text still shows it. A node that came back
// to the family of hub.public_ip is told those rungs are accepted. Without
// a managed firewall (security.firewall_managed false) deyroute drops
// nothing on the backend range, so there is nothing to explain.
func familyHint(cfg *config.Config, old, ip string) string {
	if cfg == nil || cfg.Hub == nil || !firewallManaged(cfg) {
		return ""
	}
	of, nf := ipFamily(old), ipFamily(ip)
	if of == "" || nf == "" || of == nf {
		return ""
	}
	hub := cfg.Hub
	hf := ipFamily(hub.PublicIP)
	if nf == hf {
		return i18n.T(i18n.HubNodeIPFamilyHub, nf)
	}
	back := net.JoinHostPort(hub.PublicIP, strconv.Itoa(hub.ControlPort))
	if nf == "IPv6" && hf == "IPv4" {
		return i18n.T(i18n.HubNodeIPToIPv6, back, hub.PublicIP)
	}
	return i18n.T(i18n.HubNodeIPFamilyOther, back, nf, hub.PublicIP)
}

// ipFamily returns "IPv4" or "IPv6" (an IPv4-mapped IPv6 address is
// IPv4), "" when s is not an address.
func ipFamily(s string) string {
	a, err := netip.ParseAddr(normalizeIP(s))
	switch {
	case err != nil:
		return ""
	case a.Is4():
		return "IPv4"
	default:
		return "IPv6"
	}
}

// normalizeIP returns the canonical text of an address (IPv4-mapped IPv6
// unmapped, port and zone dropped); "" when s is not an address.
func normalizeIP(s string) string {
	s = strings.TrimSpace(s)
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return ""
	}
	return a.Unmap().WithZone("").String()
}

// sameIP compares two addresses canonically.
func sameIP(a, b string) bool {
	na, nb := normalizeIP(a), normalizeIP(b)
	return na != "" && na == nb
}

// sameFingerprint compares two certificate fingerprints canonically.
func sameFingerprint(a, b string) bool {
	na, ok1 := tlsutil.NormalizeFingerprint(a)
	nb, ok2 := tlsutil.NormalizeFingerprint(b)
	return ok1 && ok2 && na == nb
}

// nodeBase derives the id stem of a node from its hostname.
func nodeBase(hostname string) string {
	hn := strings.TrimSpace(hostname)
	if i := strings.IndexByte(hn, '.'); i > 0 {
		hn = hn[:i]
	}
	slug := config.Slugify(hn)
	if slug == config.FallbackID && !strings.Contains(strings.ToLower(hn), config.FallbackID) {
		return defaultNodeBase
	}
	if !config.ValidNodeID(slug) {
		return defaultNodeBase
	}
	return slug
}

// cleanName makes a display name safe for config.yaml: printable
// characters only, at most config.MaxNameLen runes.
func cleanName(s string) string {
	s = strings.TrimSpace(s)
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "")
	}
	var b strings.Builder
	n := 0
	for _, r := range s {
		if !unicode.IsPrint(r) {
			continue
		}
		if n == config.MaxNameLen {
			break
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}
