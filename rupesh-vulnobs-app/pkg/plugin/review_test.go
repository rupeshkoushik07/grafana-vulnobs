package plugin

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
)

// feeds is a fake OSV, EPSS, CISA KEV and storage API in one server. Each
// feed can be made to fail.
type feeds struct {
	mu                         sync.Mutex
	failOSV, failEPSS, failKEV bool
	// vulnerable packages get one finding, CVE-2021-44228, which is on the
	// fake KEV list.
	vulnerable map[string]bool
	puts       []AssetPosture
	prunes     int
}

func (f *feeds) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.URL.Path {
	case "/v1/query":
		if f.failOSV {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		var body struct {
			Package struct{ Name string } `json:"package"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		// Maven names arrive as group:artifact.
		if f.vulnerable[body.Package.Name[strings.LastIndexByte(body.Package.Name, ':')+1:]] {
			_, _ = fmt.Fprint(w, `{"vulns":[{"id":"GHSA-jfh8-c2jp-5v3q","aliases":["CVE-2021-44228"],"summary":"test"}]}`)
			return
		}
		_, _ = w.Write([]byte(`{}`))
	case "/epss":
		if f.failEPSS {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"data":[{"cve":"CVE-2021-44228","epss":"0.97"}]}`))
	case "/kev":
		if f.failKEV {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2021-44228"}]}`))
	case "/v1/assets":
		var p AssetPosture
		_ = json.NewDecoder(r.Body).Decode(&p)
		f.puts = append(f.puts, p)
		w.WriteHeader(http.StatusNoContent)
	case "/v1/assets/prune":
		f.prunes++
		_, _ = w.Write([]byte(`{"removed":[]}`))
	default:
		http.NotFound(w, r)
	}
}

func (f *feeds) stored() (puts, prunes int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.puts), f.prunes
}

// feedApp is an app whose feeds and storage API are the fake server.
func feedApp(t *testing.T, f *feeds, secure map[string]string) *App {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	inst, err := NewApp(context.Background(), backend.AppInstanceSettings{DecryptedSecureJSONData: secure})
	if err != nil {
		t.Fatal(err)
	}
	app := inst.(*App)
	app.baseURL, app.epssURL, app.kevURL = srv.URL, srv.URL+"/epss", srv.URL+"/kev"
	app.store, app.storeErr = newAssetStore(srv.URL, "01234567890123456789012345678901", app.httpClient)
	if app.storeErr != nil {
		t.Fatal(app.storeErr)
	}
	return app
}

// A CycloneDX SBOM with one package.
func sbom(name string) string {
	return `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"` + name + `","version":"2.14.1","purl":"pkg:maven/org.apache.logging.log4j/` + name + `@2.14.1"}]}`
}

// call sends a resource request as a user with the given role ("" for no
// user) and scanner token ("" for none).
func call(t *testing.T, app *App, path, role, token, body string) *backend.CallResourceResponse {
	t.Helper()
	var sender mockCallResourceResponseSender
	req := &backend.CallResourceRequest{Method: http.MethodPost, Path: path, Body: []byte(body), Headers: map[string][]string{}}
	if i := strings.IndexByte(path, '?'); i >= 0 {
		req.Path, req.URL = path[:i], path
	}
	if token != "" {
		req.Headers[scannerTokenHeader] = []string{token}
	}
	if role != "" {
		req.PluginContext.User = &backend.User{Login: "someone", Role: role}
	}
	if err := app.CallResource(context.Background(), req, &sender); err != nil {
		t.Fatal(err)
	}
	return sender.response
}

// Only editors, admins and the scanner token may change stored results.
func TestIngestAndPruneNeedEditorOrScannerToken(t *testing.T) {
	f := &feeds{}
	app := feedApp(t, f, map[string]string{"scannerToken": testScannerToken})
	prune := `{"source":"cluster","keep":[]}`

	for _, tc := range []struct {
		name, role, token string
		want              int
	}{
		{"viewer", "Viewer", "", http.StatusForbidden},
		{"no user", "", "", http.StatusForbidden},
		{"viewer with a wrong token", "Viewer", strings.Repeat("x", 32), http.StatusForbidden},
		{"editor", "Editor", "", http.StatusOK},
		{"admin", "Admin", "", http.StatusOK},
		{"scanner token, no user", "", testScannerToken, http.StatusOK},
		{"scanner token, viewer", "Viewer", testScannerToken, http.StatusOK},
	} {
		putsBefore, prunesBefore := f.stored()
		ingest := call(t, app, "ingest?asset=api", tc.role, tc.token, sbom("lodash"))
		pruned := call(t, app, "prune", tc.role, tc.token, prune)
		if ingest.Status != tc.want || pruned.Status != tc.want {
			t.Errorf("%s: ingest = %d %s, prune = %d %s, want %d", tc.name, ingest.Status, ingest.Body, pruned.Status, pruned.Body, tc.want)
		}
		puts, prunes := f.stored()
		changed := puts != putsBefore || prunes != prunesBefore
		if refused := tc.want == http.StatusForbidden; refused && changed {
			t.Errorf("%s: a refused request reached the storage API", tc.name)
		}
	}

	// Without a configured scanner token, an empty header matches nothing.
	app = feedApp(t, f, nil)
	if resp := call(t, app, "ingest?asset=api", "Viewer", "", sbom("lodash")); resp.Status != http.StatusForbidden {
		t.Errorf("viewer, no token configured = %d, want 403", resp.Status)
	}
}

// When OSV, EPSS or the KEV list can't be read, /ingest stores nothing, so
// the asset keeps its previous result instead of looking clean.
func TestIngestKeepsPreviousResultWhenALookupFails(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail func(*feeds)
	}{
		{"OSV", func(f *feeds) { f.failOSV = true }},
		{"EPSS", func(f *feeds) { f.failEPSS = true }},
		{"CISA KEV", func(f *feeds) { f.failKEV = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &feeds{vulnerable: map[string]bool{"log4j-core": true}}
			app := feedApp(t, f, nil)

			resp := call(t, app, "ingest?asset=api", "Editor", "", sbom("log4j-core"))
			var first struct{ Total, KEV int }
			if err := json.Unmarshal(resp.Body, &first); err != nil || resp.Status != http.StatusOK || first.Total != 1 || first.KEV != 1 {
				t.Fatalf("first ingest = %d %s", resp.Status, resp.Body)
			}

			tc.fail(f)
			app.kev = newKevCache() // as after a restart: no copy to fall back on
			resp = call(t, app, "ingest?asset=api", "Editor", "", sbom("log4j-core"))
			if resp.Status != http.StatusBadGateway {
				t.Errorf("ingest with %s down = %d %s, want 502", tc.name, resp.Status, resp.Body)
			}
			if strings.Contains(string(resp.Body), "127.0.0.1") {
				t.Errorf("the error names the upstream address: %s", resp.Body)
			}
			if puts, _ := f.stored(); puts != 1 {
				t.Errorf("stored %d results, want only the first", puts)
			}
			if resp := call(t, app, "scan", "Viewer", "", sbom("log4j-core")); resp.Status != http.StatusBadGateway {
				t.Errorf("scan with %s down = %d, want 502", tc.name, resp.Status)
			}
		})
	}
}

// A refresh that fails falls back on a recent KEV copy, not on an old one.
func TestKEVRefreshFailure(t *testing.T) {
	f := &feeds{failKEV: true}
	app := feedApp(t, f, nil)
	cves := []string{"CVE-2021-44228"}

	app.kev.set, app.kev.fetched = map[string]bool{"CVE-2021-44228": true}, time.Now().Add(-kevTTL-time.Hour)
	intel, err := app.enrichCVEs(context.Background(), cves)
	if err != nil || !intel["CVE-2021-44228"].KEV {
		t.Errorf("recent copy: intel = %v, err = %v", intel, err)
	}

	app.kev.fetched = time.Now().Add(-kevMaxStale - time.Hour)
	if _, err := app.enrichCVEs(context.Background(), cves); err == nil {
		t.Error("an old KEV copy was used after a failed refresh")
	}
}

// A report without vulnerabilities returns an empty list, not null: the Scan
// page reads rows.length.
func TestScanWithoutFindingsReturnsEmptyRows(t *testing.T) {
	app := feedApp(t, &feeds{}, nil)
	resp := call(t, app, "scan", "Viewer", "", sbom("lodash"))
	var out map[string]json.RawMessage
	if err := json.Unmarshal(resp.Body, &out); err != nil || resp.Status != http.StatusOK {
		t.Fatalf("scan = %d %s", resp.Status, resp.Body)
	}
	if string(out["rows"]) != "[]" {
		t.Errorf("rows = %s, want []", out["rows"])
	}
}

// A null entry in the storage API's list is skipped.
func TestListSkipsNullAssets(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"assets":[null,{"asset":"api","total":1},null]}`))
	}))
	defer srv.Close()
	s, err := newAssetStore(srv.URL, "01234567890123456789012345678901", srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	list, err := s.list(t.Context())
	if err != nil || len(list) != 1 || list[0].Asset != "api" {
		t.Errorf("list = %v, err = %v", names(list), err)
	}
}

// The address can hold credentials, and the error is logged.
func TestInvalidAPIServerErrorOmitsTheURL(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	_, err := newClusterScanner(appSettings{
		KubernetesAPIServer: "http://admin:s3cret@kube.example",
		KubernetesCACert:    ca,
		KubernetesNamespace: "vulnobs",
	}, "sa-token")
	if err == nil {
		t.Fatal("an http address was accepted")
	}
	for _, leak := range []string{"s3cret", "admin", "kube.example"} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("error %q contains %q", err, leak)
		}
	}
}
