package plugin

import (
	"reflect"
	"strings"
	"testing"
)

const (
	vectorNetwork = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
	vectorLocal   = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
)

var bothDirections = []Control{
	{Type: controlIngressRestricted, Kind: "NetworkPolicy", Names: []string{"payments/default-deny", "payments/ledger-from-api"}},
	{Type: controlEgressRestricted, Kind: "NetworkPolicy", Names: []string{"payments/default-deny"}},
}

func TestMitigateRows(t *testing.T) {
	rows := []ScanRow{
		{CVE: "CVE-2021-44228", vector: vectorNetwork},
		{CVE: "CVE-2019-0001", vector: vectorLocal},
		{CVE: "CVE-2019-0002"}, // no CVSS vector: nothing says what it needs
	}
	mitigateRows(rows, bothDirections)

	m := rows[0].Mitigation
	if m == nil {
		t.Fatal("a network vulnerability behind policies in both directions should be mitigated")
	}
	if m.Control != "network-restricted" || m.Kind != "NetworkPolicy" ||
		!reflect.DeepEqual(m.Names, []string{"payments/default-deny", "payments/ledger-from-api"}) {
		t.Errorf("mitigation = %+v", m)
	}
	// The reason has to name the control, so the ranking can be explained.
	if !strings.Contains(m.Reason, "payments/default-deny") || !strings.Contains(m.Reason, "AV:N") {
		t.Errorf("reason = %q", m.Reason)
	}
	if rows[1].Mitigation != nil || rows[2].Mitigation != nil {
		t.Errorf("only network vulnerabilities are mitigated: %+v, %+v", rows[1].Mitigation, rows[2].Mitigation)
	}
}

func TestMitigateRowsNeedsBothDirections(t *testing.T) {
	for name, controls := range map[string][]Control{
		"no controls":  nil,
		"ingress only": bothDirections[:1],
		"egress only":  bothDirections[1:],
	} {
		rows := []ScanRow{{CVE: "CVE-2021-44228", vector: vectorNetwork}}
		mitigateRows(rows, controls)
		if rows[0].Mitigation != nil {
			t.Errorf("%s: unexpectedly mitigated: %+v", name, rows[0].Mitigation)
		}
	}
}

func TestParseControls(t *testing.T) {
	got, err := parseControls(`[
		{"type":"ingress-restricted","kind":"NetworkPolicy","names":["shop/default-deny"]},
		{"type":"something-newer","kind":"WorkloadPolicy","names":["shop/api"]}
	]`)
	want := []Control{{Type: controlIngressRestricted, Kind: "NetworkPolicy", Names: []string{"shop/default-deny"}}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("parseControls = %+v, %v; want %+v (unknown types dropped)", got, err, want)
	}
	if got, err := parseControls("  "); err != nil || got != nil {
		t.Errorf("empty parameter = %+v, %v", got, err)
	}
	for _, bad := range []string{
		`not json`,
		`{"type":"ingress-restricted"}`,
		`[{"type":"ingress-restricted","kind":"NetworkPolicy","names":[]}]`,
		`[{"type":"egress-restricted","kind":" ","names":["a/b"]}]`,
		"[" + strings.Repeat(`{"type":"x"},`, maxControls) + `{"type":"x"}]`,
	} {
		if _, err := parseControls(bad); err == nil {
			t.Errorf("parseControls(%.40q) unexpectedly succeeded", bad)
		}
	}
}

func TestAttackVector(t *testing.T) {
	for vector, want := range map[string]string{
		vectorNetwork: "N",
		vectorLocal:   "L",
		"CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": "A",
		"":              "",
		"CVSS:3.1/AC:L": "",
	} {
		if got := attackVector(vector); got != want {
			t.Errorf("attackVector(%q) = %q, want %q", vector, got, want)
		}
	}
}
