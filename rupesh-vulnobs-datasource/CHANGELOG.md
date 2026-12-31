# Changelog

## 0.6.3

- Build the backend with Go 1.27.5.

## 0.6.2

- The Go backend moved to `rupesh-vulnobs-app/pkg/datasource`, in the app's Go module.
- The health check reports a fixed message when OSV or the storage API can't be reached;
  the network error goes to the Grafana server log.
- The HTTP client is created with the plugin SDK's `backend/httpclient` package.

## 0.6.1

### Fixes

- Update `github.com/klauspost/compress` to 1.20.2 and OpenTelemetry to 1.47.0, and build
  with Go 1.26.11.

## 0.6.0

### Features

- The **Ingested assets** query has a new `kev_unmitigated` metric: the actively exploited
  findings that no control around the asset mitigated at the last scan. Use it in alert
  rules that should leave mitigated findings out.

## 0.5.2

### Security and reliability

- Use the authenticated VulnObs Storage API for scan findings and tenant-scoped queries.
- Update Jest tooling and remove the webpack-only ESLint hook to drop the vulnerable `braces` dependency.
- Keep linting enforced through `npm run lint` and CI.

## 0.1.0

First release.

### Features

- Backend data source that queries [OSV](https://osv.dev) live for vulnerabilities affecting
  a package (ecosystem + name + optional version) or a single CVE / GHSA / OSV id.
- Returns a vulnerabilities table (id, cve, severity, severity_score, cvss, summary,
  fixed_version, published, modified, url) usable in dashboards, Explore, and — because it has
  a backend — Grafana alert rules.
- Config editor for the OSV base URL (optional API key reserved for future NVD / GitHub
  Advisory enrichment) and a health check that pings OSV live.
