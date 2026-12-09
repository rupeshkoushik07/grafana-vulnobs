package discover

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

// Pods in three namespaces, and the NetworkPolicies around them.
const guardedPods = `{
  "kind": "PodList", "apiVersion": "v1", "metadata": {},
  "items": [
    {"metadata": {"name": "ledger-1", "namespace": "payments", "labels": {"app": "ledger"}},
     "spec": {"containers": [{"name": "ledger", "image": "redis:5-alpine"}]},
     "status": {"phase": "Running"}},
    {"metadata": {"name": "ledger-2", "namespace": "payments", "labels": {"app": "ledger"}},
     "spec": {"containers": [{"name": "ledger", "image": "redis:5-alpine"}]},
     "status": {"phase": "Running"}},

    {"metadata": {"name": "api-1", "namespace": "payments", "labels": {"app": "api", "tier": "web"}},
     "spec": {"containers": [{"name": "api", "image": "payments-api:1.4"}]},
     "status": {"phase": "Running"}},

    {"metadata": {"name": "catalog-1", "namespace": "shop", "labels": {"app": "catalog"}},
     "spec": {"containers": [{"name": "catalog", "image": "python:3.8-alpine"}]},
     "status": {"phase": "Running"}},
    {"metadata": {"name": "catalog-2", "namespace": "batch", "labels": {"app": "catalog"}},
     "spec": {"containers": [{"name": "catalog", "image": "python:3.8-alpine"}]},
     "status": {"phase": "Running"}},

    {"metadata": {"name": "agent-1", "namespace": "payments", "labels": {"app": "ledger"}},
     "spec": {"hostNetwork": true, "containers": [{"name": "agent", "image": "node-agent:2"}]},
     "status": {"phase": "Running"}}
  ]
}`

const guardedPolicies = `{
  "kind": "NetworkPolicyList", "apiVersion": "networking.k8s.io/v1", "metadata": {},
  "items": [
    {"metadata": {"name": "default-deny", "namespace": "payments"},
     "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"],
              "egress": [{"ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]}]}},
    {"metadata": {"name": "ledger-from-api", "namespace": "payments"},
     "spec": {"podSelector": {"matchLabels": {"app": "ledger"}},
              "ingress": [{"from": [{"podSelector": {"matchLabels": {"app": "api"}}}]}]}},
    {"metadata": {"name": "api-from-anywhere", "namespace": "payments"},
     "spec": {"podSelector": {"matchExpressions": [{"key": "tier", "operator": "In", "values": ["web"]}]},
              "policyTypes": ["Ingress"],
              "ingress": [{"ports": [{"port": 8080}]}]}},
    {"metadata": {"name": "default-deny", "namespace": "shop"},
     "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}}
  ]
}`

func guardedCluster(t *testing.T) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/pods":
			_, _ = w.Write([]byte(guardedPods))
		case "/apis/networking.k8s.io/v1/networkpolicies":
			_, _ = w.Write([]byte(guardedPolicies))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return &Client{APIServer: srv.URL, Token: "t", HTTP: srv.Client()}
}

func TestImagesControls(t *testing.T) {
	c := guardedCluster(t)
	policies, err := c.NetworkPolicies(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	images, err := c.Images(context.Background(), nil, policies)
	if err != nil {
		t.Fatal(err)
	}

	got := map[string][]Control{}
	for _, img := range images {
		got[img.Asset()] = img.Controls
	}
	want := map[string][]Control{
		// Every pod is behind the namespace's deny-all and its own allow rule;
		// the DNS-only egress rule doesn't open a way out.
		"redis:5-alpine": {
			{Type: IngressRestricted, Kind: "NetworkPolicy", Names: []string{"payments/default-deny", "payments/ledger-from-api"}},
			{Type: EgressRestricted, Kind: "NetworkPolicy", Names: []string{"payments/default-deny"}},
		},
		// A rule without peers lets anyone in on its port, which undoes the
		// deny-all for ingress. Egress is still limited.
		"payments-api:1.4": {
			{Type: EgressRestricted, Kind: "NetworkPolicy", Names: []string{"payments/default-deny"}},
		},
		// One of the two pods runs in a namespace without any policy.
		"python:3.8-alpine": nil,
		// NetworkPolicies don't apply on the host network.
		"node-agent:2": nil,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("controls:\n got %+v\nwant %+v", got, want)
	}
}

func TestImagesWithoutPolicies(t *testing.T) {
	c := guardedCluster(t)
	images, err := c.Images(context.Background(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, img := range images {
		if len(img.Controls) != 0 {
			t.Errorf("%s: want no controls without policies, got %+v", img.Asset(), img.Controls)
		}
	}
}

func TestNetworkPoliciesAPIError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `networkpolicies.networking.k8s.io is forbidden`, http.StatusForbidden)
	}))
	defer srv.Close()

	c := &Client{APIServer: srv.URL, Token: "t", HTTP: srv.Client()}
	_, err := c.NetworkPolicies(context.Background())
	if err == nil || !strings.Contains(err.Error(), "403") || !strings.Contains(err.Error(), "network policies") {
		t.Errorf("want a 403 error naming network policies, got %v", err)
	}
}

func TestIngestQueryControls(t *testing.T) {
	img := Image{Ref: "redis:5-alpine", Namespaces: []string{"payments"}, Controls: []Control{
		{Type: IngressRestricted, Kind: "NetworkPolicy", Names: []string{"payments/default-deny"}},
	}}
	q, err := url.ParseQuery(IngestQuery(img))
	if err != nil {
		t.Fatal(err)
	}
	want := `[{"type":"ingress-restricted","kind":"NetworkPolicy","names":["payments/default-deny"]}]`
	if q.Get("controls") != want {
		t.Errorf("controls = %s, want %s", q.Get("controls"), want)
	}
	if strings.ContainsAny(IngestQuery(img), "\t\n") {
		t.Error("the query must stay on one line of targets.tsv")
	}
	if strings.Contains(IngestQuery(Image{Ref: "a"}), "controls") {
		t.Error("an image without controls must not send the parameter")
	}
}

func TestSelectorMatches(t *testing.T) {
	labels := map[string]string{"app": "api", "tier": "web"}
	expr := func(key, op string, values ...string) labelSelector {
		var s labelSelector
		s.MatchExpressions = append(s.MatchExpressions, struct {
			Key      string   `json:"key"`
			Operator string   `json:"operator"`
			Values   []string `json:"values"`
		}{key, op, values})
		return s
	}
	cases := []struct {
		name string
		sel  labelSelector
		want bool
	}{
		{"empty selects everything", labelSelector{}, true},
		{"matching label", labelSelector{MatchLabels: map[string]string{"app": "api"}}, true},
		{"other value", labelSelector{MatchLabels: map[string]string{"app": "db"}}, false},
		{"missing label", labelSelector{MatchLabels: map[string]string{"team": "x"}}, false},
		{"In", expr("tier", "In", "web", "edge"), true},
		{"NotIn", expr("tier", "NotIn", "web"), false},
		{"NotIn on a missing label", expr("team", "NotIn", "x"), true},
		{"Exists", expr("tier", "Exists"), true},
		{"DoesNotExist", expr("tier", "DoesNotExist"), false},
		{"unknown operator selects nothing", expr("tier", "Like", "w*"), false},
	}
	for _, tc := range cases {
		if got := tc.sel.matches(labels); got != tc.want {
			t.Errorf("%s: matches = %v, want %v", tc.name, got, tc.want)
		}
	}
}
