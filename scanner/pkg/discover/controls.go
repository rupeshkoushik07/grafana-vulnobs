package discover

import (
	"context"
	"sort"
	"strings"
)

// What a Control limits around the pods that run an image.
const (
	IngressRestricted = "ingress-restricted"
	EgressRestricted  = "egress-restricted"
)

// Control is a protection that covers every pod running an image, and the
// objects that provide it. The app ranks a finding lower when a control stands
// in the way of what the vulnerability needs, and names these objects as the
// reason.
type Control struct {
	Type string `json:"type"`
	Kind string `json:"kind"`
	// Names are "namespace/name", sorted.
	Names []string `json:"names"`
}

// Policies are the cluster's NetworkPolicies, as far as the scan job reads
// them: which pods each selects, and whether it leaves a direction open.
type Policies []networkPolicy

type networkPolicyList struct {
	Metadata struct {
		Continue string `json:"continue"`
	} `json:"metadata"`
	Items []networkPolicy `json:"items"`
}

type networkPolicy struct {
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	Spec struct {
		PodSelector labelSelector `json:"podSelector"`
		PolicyTypes []string      `json:"policyTypes"`
		Ingress     []struct {
			From  []networkPeer `json:"from"`
			Ports []networkPort `json:"ports"`
		} `json:"ingress"`
		Egress []struct {
			To    []networkPeer `json:"to"`
			Ports []networkPort `json:"ports"`
		} `json:"egress"`
	} `json:"spec"`
}

type networkPeer struct {
	PodSelector       *labelSelector `json:"podSelector"`
	NamespaceSelector *labelSelector `json:"namespaceSelector"`
	IPBlock           *struct {
		CIDR string `json:"cidr"`
	} `json:"ipBlock"`
}

type networkPort struct {
	// Port is a number or the name of a container port.
	Port any `json:"port"`
}

type labelSelector struct {
	MatchLabels      map[string]string `json:"matchLabels"`
	MatchExpressions []struct {
		Key      string   `json:"key"`
		Operator string   `json:"operator"`
		Values   []string `json:"values"`
	} `json:"matchExpressions"`
}

func (s labelSelector) empty() bool {
	return len(s.MatchLabels) == 0 && len(s.MatchExpressions) == 0
}

// matches reports whether the selector selects an object with these labels. An
// empty selector selects everything; an operator this code doesn't know
// selects nothing.
func (s labelSelector) matches(labels map[string]string) bool {
	for k, v := range s.MatchLabels {
		if got, ok := labels[k]; !ok || got != v {
			return false
		}
	}
	for _, e := range s.MatchExpressions {
		got, has := labels[e.Key]
		in := false
		for _, v := range e.Values {
			if has && v == got {
				in = true
			}
		}
		switch e.Operator {
		case "In":
			if !in {
				return false
			}
		case "NotIn":
			if in {
				return false
			}
		case "Exists":
			if !has {
				return false
			}
		case "DoesNotExist":
			if has {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// anyone reports whether a rule's peers amount to "everyone": no peers at all,
// every address, or every pod in every namespace. A rule like that limits the
// ports, not who is on the other end.
func anyone(peers []networkPeer) bool {
	if len(peers) == 0 {
		return true
	}
	for _, p := range peers {
		if p.IPBlock != nil {
			if cidr := strings.TrimSpace(p.IPBlock.CIDR); cidr == "0.0.0.0/0" || cidr == "::/0" {
				return true
			}
			continue
		}
		if p.NamespaceSelector != nil && p.NamespaceSelector.empty() && (p.PodSelector == nil || p.PodSelector.empty()) {
			return true
		}
	}
	return false
}

// dnsOnly reports whether a rule allows nothing but DNS (port 53). Policies
// that deny all egress nearly always keep name resolution open to any address,
// and that alone doesn't give a workload a way out.
func dnsOnly(ports []networkPort) bool {
	if len(ports) == 0 {
		return false
	}
	for _, p := range ports {
		// A named port could be anything, so only the number counts.
		if n, ok := p.Port.(float64); !ok || n != 53 {
			return false
		}
	}
	return true
}

func (p networkPolicy) covers(direction string) bool {
	if len(p.Spec.PolicyTypes) == 0 {
		// The API server's default: Ingress always, Egress when there are
		// egress rules.
		return direction == "Ingress" || len(p.Spec.Egress) > 0
	}
	for _, t := range p.Spec.PolicyTypes {
		if t == direction {
			return true
		}
	}
	return false
}

// open reports whether the policy lets everyone through in a direction.
func (p networkPolicy) open(direction string) bool {
	if direction == "Ingress" {
		for _, rule := range p.Spec.Ingress {
			if anyone(rule.From) {
				return true
			}
		}
		return false
	}
	for _, rule := range p.Spec.Egress {
		if anyone(rule.To) && !dnsOnly(rule.Ports) {
			return true
		}
	}
	return false
}

// restricting returns the NetworkPolicies that limit a pod's traffic in one
// direction ("Ingress" or "Egress") to named peers, as "namespace/name". It is
// empty when no policy selects the pod for that direction, or when one of them
// lets everyone through: policies add up, so one open rule undoes the rest.
// NetworkPolicies don't apply to pods on the host network.
func (ps Policies) restricting(namespace string, labels map[string]string, hostNetwork bool, direction string) []string {
	if hostNetwork {
		return nil
	}
	var names []string
	for _, p := range ps {
		if p.Metadata.Namespace != namespace || !p.covers(direction) || !p.Spec.PodSelector.matches(labels) {
			continue
		}
		if p.open(direction) {
			return nil
		}
		names = append(names, p.Metadata.Namespace+"/"+p.Metadata.Name)
	}
	return names
}

// cover tracks whether every pod running an image is limited in one direction.
type cover struct {
	open  bool            // some pod is not
	names map[string]bool // the policies limiting the others
}

func (c *cover) add(names []string) {
	if len(names) == 0 {
		c.open = true
		return
	}
	if c.names == nil {
		c.names = map[string]bool{}
	}
	for _, n := range names {
		c.names[n] = true
	}
}

func (c *cover) merge(other cover) {
	if other.open {
		c.open = true
	}
	for n := range other.names {
		c.add([]string{n})
	}
}

func (c cover) control(kind string) (Control, bool) {
	if c.open || len(c.names) == 0 {
		return Control{}, false
	}
	names := make([]string, 0, len(c.names))
	for n := range c.names {
		names = append(names, n)
	}
	sort.Strings(names)
	return Control{Type: kind, Kind: "NetworkPolicy", Names: names}, true
}

// guard is what covers an image's pods in each direction.
type guard struct {
	ingress, egress cover
}

func (g *guard) controls() []Control {
	var out []Control
	if c, ok := g.ingress.control(IngressRestricted); ok {
		out = append(out, c)
	}
	if c, ok := g.egress.control(EgressRestricted); ok {
		out = append(out, c)
	}
	return out
}

// NetworkPolicies lists the NetworkPolicies of every namespace, for Images to
// work out which images run behind one.
func (c *Client) NetworkPolicies(ctx context.Context) (Policies, error) {
	var all Policies
	next := ""
	for {
		var page networkPolicyList
		if err := c.list(ctx, "network policies", "/apis/networking.k8s.io/v1/networkpolicies", next, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Items...)
		if next = page.Metadata.Continue; next == "" {
			return all, nil
		}
	}
}
