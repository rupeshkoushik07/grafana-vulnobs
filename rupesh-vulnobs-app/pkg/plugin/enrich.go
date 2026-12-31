package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
)

const (
	epssAPI    = "https://api.first.org/data/v1/epss"
	kevFeedURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	kevTTL     = 6 * time.Hour
	// kevMaxStale is how old a KEV copy may be and still be used when a
	// refresh fails.
	kevMaxStale = 24 * time.Hour
	epssChunk   = 100
)

// CVEIntel is the exploit-context enrichment for a single CVE.
type CVEIntel struct {
	CVE      string  `json:"cve"`
	EPSS     float64 `json:"epss"`     // probability of exploitation in the next 30 days (0..1)
	KEV      bool    `json:"kev"`      // listed in CISA Known Exploited Vulnerabilities
	Priority int     `json:"priority"` // higher = fix sooner
	Action   string  `json:"action"`   // now | urgent | soon | backlog
}

// kevCache holds the CISA KEV id set with a TTL.
type kevCache struct {
	mu      sync.RWMutex
	set     map[string]bool
	fetched time.Time
}

func newKevCache() *kevCache { return &kevCache{set: map[string]bool{}} }

// ensure refreshes the KEV list when it is older than kevTTL. If the refresh
// fails, a copy fetched within kevMaxStale is still used, since the list
// changes slowly; without one it returns an error, so no caller takes
// "could not ask" for "not actively exploited".
func (k *kevCache) ensure(ctx context.Context, client *http.Client, feedURL string) error {
	k.mu.RLock()
	age, have := time.Since(k.fetched), len(k.set) > 0
	k.mu.RUnlock()
	if have && age < kevTTL {
		return nil
	}

	set, err := fetchKEV(ctx, client, feedURL)
	if err != nil {
		if have && age < kevMaxStale {
			backend.Logger.Warn("Could not refresh the CISA KEV list, using the last copy", "age", age.Round(time.Minute).String(), "error", err)
			return nil
		}
		return fmt.Errorf("CISA KEV list: %w", err)
	}
	k.mu.Lock()
	k.set = set
	k.fetched = time.Now()
	k.mu.Unlock()
	return nil
}

func fetchKEV(ctx context.Context, client *http.Client, feedURL string) (map[string]bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feedURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the feed returned %s", resp.Status)
	}
	var feed struct {
		Vulnerabilities []struct {
			CveID string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&feed); err != nil {
		return nil, fmt.Errorf("decode the feed: %w", err)
	}
	if len(feed.Vulnerabilities) == 0 {
		return nil, errors.New("the feed lists no vulnerabilities")
	}
	set := make(map[string]bool, len(feed.Vulnerabilities))
	for _, v := range feed.Vulnerabilities {
		set[v.CveID] = true
	}
	return set, nil
}

func (k *kevCache) has(cve string) bool {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.set[cve]
}

// enrichCVEs returns exploit intel (EPSS + KEV + priority) for a set of CVE
// ids. It fails if either feed can't be read: a CVE that could not be looked
// up must not come back looking like one nobody exploits.
func (a *App) enrichCVEs(ctx context.Context, cves []string) (map[string]CVEIntel, error) {
	out := map[string]CVEIntel{}

	// Dedupe, keeping only real CVE ids.
	uniq := make([]string, 0, len(cves))
	seen := map[string]bool{}
	for _, c := range cves {
		c = strings.TrimSpace(c)
		if !strings.HasPrefix(c, "CVE-") || seen[c] {
			continue
		}
		seen[c] = true
		uniq = append(uniq, c)
	}
	if len(uniq) == 0 {
		return out, nil
	}

	if err := a.kev.ensure(ctx, a.httpClient, a.kevURL); err != nil {
		return nil, err
	}

	// EPSS scores, fetched in chunks to keep URLs sane.
	epss := map[string]float64{}
	for i := 0; i < len(uniq); i += epssChunk {
		end := i + epssChunk
		if end > len(uniq) {
			end = len(uniq)
		}
		scores, err := a.fetchEPSS(ctx, uniq[i:end])
		if err != nil {
			return nil, fmt.Errorf("EPSS scores: %w", err)
		}
		for k, v := range scores {
			epss[k] = v
		}
	}

	for _, c := range uniq {
		e := epss[c]
		k := a.kev.has(c)
		out[c] = CVEIntel{
			CVE:      c,
			EPSS:     e,
			KEV:      k,
			Priority: priorityScore(0, e, k, false),
			Action:   actionLabel(e, k),
		}
	}
	return out, nil
}

// fetchEPSS returns the EPSS score of each CVE that has one. A CVE without a
// score is simply absent; a request that fails is an error.
func (a *App) fetchEPSS(ctx context.Context, cves []string) (map[string]float64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.epssURL+"?cve="+strings.Join(cves, ","), nil)
	if err != nil {
		return nil, err
	}
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the API returned %s", resp.Status)
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	var body struct {
		Data []struct {
			CVE  string `json:"cve"`
			EPSS string `json:"epss"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, fmt.Errorf("decode the response: %w", err)
	}
	out := make(map[string]float64, len(body.Data))
	for _, d := range body.Data {
		out[d.CVE] = parseFloat(d.EPSS)
	}
	return out, nil
}

// priorityScore ranks a finding in a strict order: on the CISA KEV list first,
// then by EPSS, and only then by severity. The three are packed into one integer
// so that sorting by it gives exactly that order: severity (0..4) can never
// outweigh any visible EPSS difference (EPSS is kept to 0.01%), and EPSS can
// never outweigh KEV.
//
// A finding that a control around the asset mitigates ranks below every
// finding of its kind that nothing mitigates, whatever their EPSS, but never
// crosses the KEV line: a mitigated actively exploited vulnerability still
// outranks everything that isn't actively exploited. The score of a mitigated
// finding that is not on the KEV list is below zero.
func priorityScore(severityScore int, epss float64, kev, mitigated bool) int {
	if epss < 0 {
		epss = 0
	}
	if epss > 1 {
		epss = 1
	}
	if severityScore < 0 {
		severityScore = 0
	}
	if severityScore > 9 {
		severityScore = 9
	}
	s := int(math.Round(epss*10000))*10 + severityScore // 0..100009
	if kev {
		s += 1000000 // actively exploited outranks everything
	}
	if mitigated {
		s -= 500000 // more than EPSS and severity can add, less than KEV does
	}
	return s
}

func actionLabel(epss float64, kev bool) string {
	switch {
	case kev:
		return "now"
	case epss > 0.5:
		return "urgent"
	case epss > 0.1:
		return "soon"
	default:
		return "backlog"
	}
}

func parseFloat(s string) float64 {
	f, _ := strconv.ParseFloat(strings.TrimSpace(s), 64)
	return f
}
