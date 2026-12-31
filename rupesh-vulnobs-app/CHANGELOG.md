# Changelog

## 0.6.3

### Fixes

- Update `js-yaml`, `parse5`, `ws` and `papaparse` (build and test tools, and a dependency
  of `@grafana/data`) to releases without known high severity vulnerabilities.
- Build both backends with Go 1.27.5; 0.6.2 was built with Go 1.27.3.

## 0.6.2

### Security

- **`/ingest` and `/prune` check who is calling.** They change stored scan results, so
  they now need a Grafana Editor or Admin, or the scanner token in the
  `X-Vulnobs-Scanner-Token` header. A Viewer gets a 403. The scanner token is read in
  both cluster modes.
- The error for an invalid Kubernetes API address no longer includes the address, which
  can hold credentials and was logged.
- A failed save on the configuration page shows a message instead of logging the error,
  which carried the request and so the tokens typed into the form.

### Fixes

- **A failed lookup no longer looks like a clean result.** If OSV, EPSS or the CISA KEV
  list can't be read, `/ingest`, `/scan` and `/enrich` return an error. `/ingest` stores
  nothing, so the asset keeps its previous result and its actively exploited count. A KEV
  copy up to 24 hours old is still used when a refresh fails.
- The Scan page no longer fails to load on a report without vulnerabilities: the backend
  returns an empty list of rows instead of `null`, and the page accepts both.
- A `null` entry in the storage API's asset list is skipped instead of crashing the list.

### Changes

- The data source's Go backend moved into the app's folder and Go module
  (`pkg/datasource`), so the app's source tree covers everything in the package. Build it
  with `mage datasource`.
- HTTP clients are created with the plugin SDK's `backend/httpclient` package.
- The configuration page has fields for the Kubernetes namespace, CA certificate and
  service account token, which could only be set through provisioning before.
- Update the Grafana plugin SDK for Go to 0.303.3 and `golang.org/x/net` to 0.64.0, and
  build with Go 1.27.5.

## 0.6.1

### Fixes

- **Scan now and the workloads view take their Kubernetes credentials from the app's
  settings.** Grafana plugins may not read files or environment variables, so the app no
  longer reads a token mounted into the Grafana pod. It takes the service account token
  from the new `kubernetesToken` secure setting, and the cluster's CA certificate and the
  namespace from `kubernetesCaCert` and `kubernetesNamespace`. The Tanka environment
  provisions all three from a `kubernetes.io/service-account-token` Secret. That token
  doesn't expire; delete the Secret to revoke it.
- Update `cross-spawn`, `websocket-driver` and `ws` (build and test tools) to fixed releases.
- Update `github.com/klauspost/compress` to 1.20.2 and OpenTelemetry to 1.47.0, and build
  with Go 1.26.11.

## 0.6.0

### Features

- **Findings ranked by what the environment allows** — the cluster scan now notes which
  images run only in pods whose traffic NetworkPolicies limit, inbound and outbound. Their
  findings that are exploited over the network (CVSS `AV:N`) are marked *mitigated*, with
  the policies named as the reason, and rank below the rest: KEV first, then whether
  anything mitigates the finding, then EPSS, then severity. Nothing is hidden, and it holds
  only as of the last scan. The scan job's ClusterRole gains `list` on `networkpolicies`;
  `/ingest` takes the same information as a `controls` parameter. The data source's
  **Ingested assets** query has a new `kev_unmitigated` metric, for alert rules that should
  leave mitigated findings out; the provisioned rule still uses `kev`.
- **The scan job's pod on the Assets page** — while a cluster scan runs, the workloads view
  shows the scan job's own pod in a *Scanning now* box: its name, its namespace, the step
  it is on (finding the images, building the SBOMs, sending them) and the images it runs.
  It comes from the pod list the view already reads, so it needs no new permission; in
  remote mode the box is not shown.
- **Remote mode: Grafana outside the cluster** — with `clusterMode: remote` the app needs
  no access to the Kubernetes API. The workloads view is built from kube-state-metrics
  series, queried through a Prometheus data source chosen in the app's configuration, and
  **Scan now** records a request that the new in-cluster scan agent (`vulnobs-agent`) picks
  up, authenticated with a scanner token. The default mode is unchanged.
- **Workloads view** — with the deployment's opt-in `showWorkloads` setting, the Assets page
  lists what is running in the cluster (workload, namespace, pods, image) next to its
  findings, and marks what has not been scanned yet. `GET /resources/workloads` is the API
  behind it; it needs to list pods and nothing else.
- **Scan now** — a button on the Assets page starts the cluster scan CronJob on demand,
  shows the run, and refreshes the list when it finishes. Needs the deployment's opt-in
  `scanNow` setting; `GET`/`POST /resources/cluster-scan` is the API behind it.
- **CycloneDX from the cluster scan** — the scan job now pushes a CycloneDX SBOM of each
  image instead of a Trivy vulnerability report, so every finding comes from the app's own
  matching against OSV.
- **Pinned to what runs** — the scan job reads each image by the digest its containers are
  running, not by a tag that may have moved.

### Fixes

- Update `golang.org/x/net` to 0.62.0 (CVE-2026-78661, CVE-2026-78669).
- Scans are no longer cut off at 200 packages. Up to 5,000 are checked, using OSV's batch
  endpoint to find the affected ones first, so large images cost a few requests instead of
  one per package.

## 0.5.2

### Security and reliability

- Replace plugin-local JSON persistence with the authenticated VulnObs Storage API.
- Enforce tenant-scoped asset access and configurable finding retention.
- Update Jest tooling and remove the webpack-only ESLint hook to drop the vulnerable `braces` dependency.
- Keep linting enforced through `npm run lint` and CI.
- Upgrade the Storage API's `golang.org/x/text` dependency to a patched release.

## 0.2.0

### Features

- **Risk-based prioritization** — every CVE is enriched with **EPSS** (exploit probability)
  and **CISA KEV** (actively exploited) and given a priority score (`KEV > EPSS > severity`),
  so findings are ranked by real risk rather than severity alone.
- Scan results now show a Priority column (🔥 actively exploited, now/urgent/soon/backlog),
  EPSS %, and an "actively exploited" callout.
- **SBOM support** — Scan accepts CycloneDX and SPDX in addition to Trivy and Grype.
- **Continuous ingest** — `POST /resources/ingest?asset=<name>` stores the latest prioritized
  posture per asset (for scanners pushing on a schedule).
- `/resources/enrich` exposes the EPSS + KEV engine on its own.

## 0.1.0

First release.

### Features

- **Search page** — query [OSV](https://osv.dev) live by ecosystem + package (npm, Go,
  PyPI, Maven, and more) or by CVE / GHSA id, with a severity summary and click-to-filter.
- **Scan page** — upload a Trivy or Grype JSON report; the backend extracts the package
  inventory and matches every package against live OSV, so results reflect the
  vulnerabilities known now rather than the scan's snapshot.
- Go backend resource endpoints (`/search`, `/scan`) that call OSV directly with bounded
  concurrency and OS-package filtering.
