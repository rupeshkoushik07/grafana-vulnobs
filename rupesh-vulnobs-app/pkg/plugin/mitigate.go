package plugin

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// What a Control limits around the pods that run an image. The scan job's
// discover step uses the same names.
const (
	controlIngressRestricted = "ingress-restricted"
	controlEgressRestricted  = "egress-restricted"
)

// Limits on what /ingest accepts as controls.
const (
	maxControls     = 16
	maxControlNames = 64
)

// Control is a protection the scan job saw around every pod that runs an
// image, and the objects that provide it (NetworkPolicies, as
// "namespace/name"). It describes the cluster at the time of the scan: the
// next scan replaces it, so a control that has been removed stops counting.
type Control struct {
	Type  string   `json:"type"`
	Kind  string   `json:"kind"`
	Names []string `json:"names"`
}

// Mitigation is why a finding ranks lower for one asset: a control in the
// asset's environment stands in the way of what the vulnerability needs. The
// vulnerable package is still there; this says where to look first, not that
// the asset is unaffected.
type Mitigation struct {
	Control string   `json:"control"`
	Kind    string   `json:"kind"`
	Names   []string `json:"names"`
	Reason  string   `json:"reason"`
}

// parseControls reads the controls parameter of /ingest. Types this version
// doesn't know are dropped, so a newer scan job can push to an older app.
func parseControls(raw string) ([]Control, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var in []Control
	if err := json.Unmarshal([]byte(raw), &in); err != nil {
		return nil, errors.New("'controls' must be a JSON list of {type, kind, names}")
	}
	if len(in) > maxControls {
		return nil, fmt.Errorf("'controls' holds more than %d entries", maxControls)
	}
	var out []Control
	for _, c := range in {
		if c.Type != controlIngressRestricted && c.Type != controlEgressRestricted {
			continue
		}
		c.Kind = strings.TrimSpace(c.Kind)
		if c.Kind == "" || len(c.Names) == 0 || len(c.Names) > maxControlNames {
			return nil, fmt.Errorf("a %s control needs a kind and 1 to %d names", c.Type, maxControlNames)
		}
		out = append(out, c)
	}
	return out, nil
}

// attackVector returns the AV metric of a CVSS vector string ("N" for network,
// "A", "L" or "P"), or "" when there is none.
func attackVector(vector string) string {
	for _, metric := range strings.Split(vector, "/") {
		if v, ok := strings.CutPrefix(metric, "AV:"); ok {
			return v
		}
	}
	return ""
}

// networkRestricted reports whether traffic both to and from the asset is
// limited, and by what. One direction is not enough: a CVSS vector says a
// vulnerability is exploited over the network, not whether the attacker
// connects to the workload or the workload connects to the attacker.
func networkRestricted(controls []Control) (kind string, names []string, ok bool) {
	var ingress, egress bool
	seen := map[string]bool{}
	for _, c := range controls {
		switch c.Type {
		case controlIngressRestricted:
			ingress = true
		case controlEgressRestricted:
			egress = true
		default:
			continue
		}
		kind = c.Kind
		for _, n := range c.Names {
			if !seen[n] {
				seen[n] = true
				names = append(names, n)
			}
		}
	}
	if !ingress || !egress {
		return "", nil, false
	}
	sort.Strings(names)
	return kind, names, true
}

// mitigateRows marks the findings that a control of the asset stands in the
// way of. Today there is one rule: a vulnerability that is exploited over the
// network (CVSS attack vector N), on an asset whose pods can only be reached
// by, and can only reach, the peers their NetworkPolicies name. A finding
// without a CVSS vector is never marked: nothing says what it needs.
func mitigateRows(rows []ScanRow, controls []Control) {
	kind, names, ok := networkRestricted(controls)
	if !ok {
		return
	}
	for i := range rows {
		if attackVector(rows[i].vector) != "N" {
			continue
		}
		rows[i].Mitigation = &Mitigation{
			Control: "network-restricted",
			Kind:    kind,
			Names:   names,
			Reason: fmt.Sprintf("Exploited over the network (CVSS AV:N), and %s %s limits traffic to and from every pod that runs this image.",
				kind, strings.Join(names, ", ")),
		}
	}
}
