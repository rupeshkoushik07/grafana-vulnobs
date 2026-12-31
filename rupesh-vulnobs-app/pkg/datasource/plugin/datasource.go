package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/backend/httpclient"
	"github.com/grafana/grafana-plugin-sdk-go/backend/instancemgmt"
	"github.com/rupesh/vulnobs/pkg/datasource/models"
)

// Make sure Datasource implements required interfaces. This is important to do
// since otherwise we will only get a not implemented error response from plugin in
// runtime. In this example datasource instance implements backend.QueryDataHandler,
// backend.CheckHealthHandler interfaces. Plugin should not implement all these
// interfaces - only those which are required for a particular task.
var (
	_ backend.QueryDataHandler      = (*Datasource)(nil)
	_ backend.CheckHealthHandler    = (*Datasource)(nil)
	_ instancemgmt.InstanceDisposer = (*Datasource)(nil)
)

// NewDatasource creates a new datasource instance.
func NewDatasource(ctx context.Context, s backend.DataSourceInstanceSettings) (instancemgmt.Instance, error) {
	settings, err := models.LoadPluginSettings(s)
	if err != nil {
		return nil, err
	}
	// The SDK's httpclient gives the client Grafana's standard transport and
	// middleware, and the data source's own HTTP settings.
	opts, err := s.HTTPClientOptions(ctx)
	if err != nil {
		return nil, fmt.Errorf("http client options: %w", err)
	}
	timeouts := httpclient.DefaultTimeoutOptions
	timeouts.Timeout = 15 * time.Second
	opts.Timeouts = &timeouts
	client, err := httpclient.New(opts)
	if err != nil {
		return nil, fmt.Errorf("http client: %w", err)
	}
	// Redirects are not followed: OSV and the storage API answer directly.
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &Datasource{
		baseURL:      models.DefaultOsvBaseURL,
		storageURL:   strings.TrimRight(settings.StorageURL, "/"),
		storageToken: settings.Secrets.StorageToken,
		httpClient:   client,
	}, nil
}

// Datasource queries public vulnerability feeds (OSV), and the scans ingested
// by the Vulnobs app, and returns the results as Grafana data frames.
type Datasource struct {
	baseURL      string
	storageURL   string
	storageToken string
	httpClient   *http.Client
}

// Dispose here tells plugin SDK that plugin wants to clean up resources when a new instance
// created. As soon as datasource settings change detected by SDK old datasource instance will
// be disposed and a new one will be created using NewSampleDatasource factory function.
func (d *Datasource) Dispose() {
	// Clean up datasource instance resources.
}

// QueryData handles multiple queries and returns multiple responses.
// req contains the queries []DataQuery (where each query contains RefID as a unique identifier).
// The QueryDataResponse contains a map of RefID to the response for each query, and each response
// contains Frames ([]*Frame).
func (d *Datasource) QueryData(ctx context.Context, req *backend.QueryDataRequest) (*backend.QueryDataResponse, error) {
	// create response struct
	response := backend.NewQueryDataResponse()

	// loop over queries and execute them individually.
	for _, q := range req.Queries {
		res := d.query(ctx, req.PluginContext, q)

		// save the response in a hashmap
		// based on with RefID as identifier
		response.Responses[q.RefID] = res
	}

	return response, nil
}

type queryModel struct {
	Ecosystem string `json:"ecosystem"`
	Package   string `json:"package"`
	Version   string `json:"version"`
	VulnID    string `json:"vulnId"`
	// Metric picks the number an "assets" query returns per asset: kev (the
	// default), critical, high, moderate, low, unknown, total, or all.
	Metric string `json:"metric"`
}

func (d *Datasource) query(ctx context.Context, _ backend.PluginContext, query backend.DataQuery) backend.DataResponse {
	var response backend.DataResponse

	var qm queryModel
	if len(query.JSON) > 0 {
		if err := json.Unmarshal(query.JSON, &qm); err != nil {
			return backend.ErrDataResponse(backend.StatusBadRequest, fmt.Sprintf("json unmarshal: %v", err.Error()))
		}
	}

	qm.Ecosystem = strings.TrimSpace(qm.Ecosystem)
	qm.Package = strings.TrimSpace(qm.Package)
	qm.Version = strings.TrimSpace(qm.Version)
	qm.VulnID = strings.TrimSpace(qm.VulnID)

	// Ingested assets: the scans saved by the Vulnobs app, one row per asset.
	if query.QueryType == QueryTypeAssets {
		assets, err := loadIngestedAssets(ctx, d.storageURL, d.storageToken, d.httpClient)
		if err != nil {
			return backend.ErrDataResponse(backend.StatusBadRequest, err.Error())
		}
		frame, err := assetsFrame(assets, strings.TrimSpace(qm.Metric))
		if err != nil {
			return backend.ErrDataResponse(backend.StatusBadRequest, err.Error())
		}
		response.Frames = append(response.Frames, frame)
		return response
	}

	// Mode 1: direct lookup of a single vulnerability by id (CVE / GHSA / OSV id).
	if qm.VulnID != "" {
		v, err := d.osvGetVuln(ctx, qm.VulnID)
		if err != nil {
			return backend.ErrDataResponse(backend.StatusInternal, fmt.Sprintf("OSV lookup failed: %v", err))
		}
		response.Frames = append(response.Frames, vulnsToFrame("vulnerabilities", []osvVuln{*v}, "", ""))
		return response
	}

	// Mode 2: all vulnerabilities affecting a package (optionally a version).
	if qm.Package == "" {
		return backend.ErrDataResponse(backend.StatusBadRequest, "provide a package name (with ecosystem) or a vulnerability id")
	}

	vulns, err := d.osvQueryPackage(ctx, qm.Ecosystem, qm.Package, qm.Version)
	if err != nil {
		return backend.ErrDataResponse(backend.StatusInternal, fmt.Sprintf("OSV query failed: %v", err))
	}

	response.Frames = append(response.Frames, vulnsToFrame("vulnerabilities", vulns, qm.Package, qm.Version))
	return response
}

// CheckHealth handles health checks sent from Grafana to the plugin.
// The main use case for these health checks is the test button on the
// datasource configuration page which allows users to verify that
// a datasource is working as expected.
func (d *Datasource) CheckHealth(ctx context.Context, _ *backend.CheckHealthRequest) (*backend.CheckHealthResult, error) {
	// A lightweight live query confirms we can reach and parse the OSV API.
	// The reason for a failure is logged, not shown: a network error can name
	// internal hosts and proxies.
	if _, err := d.osvQueryPackage(ctx, "npm", "lodash", ""); err != nil {
		backend.Logger.Error("Health check: OSV query failed", "error", err)
		return &backend.CheckHealthResult{
			Status:  backend.HealthStatusError,
			Message: "Could not reach OSV. See the Grafana server log for details.",
		}, nil
	}

	message := "Connected to OSV"
	if d.storageURL != "" || d.storageToken != "" {
		if _, err := loadIngestedAssets(ctx, d.storageURL, d.storageToken, d.httpClient); err != nil {
			backend.Logger.Error("Health check: reading ingested assets failed", "error", err)
			reason := "See the Grafana server log for details."
			if errors.Is(err, errAssetsNotConfigured) || errors.Is(err, errStorageURL) {
				reason = "Check the storage API URL and token."
			}
			return &backend.CheckHealthResult{
				Status:  backend.HealthStatusError,
				Message: message + ", but ingested assets can't be read. " + reason,
			}, nil
		}
		message += "; connected to the authenticated storage API"
	}
	return &backend.CheckHealthResult{Status: backend.HealthStatusOk, Message: message}, nil
}
