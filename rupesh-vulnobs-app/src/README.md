# Vulnobs

Vulnerability observability for Grafana. Vulnobs finds the known vulnerabilities in what you run, ranks them by how likely they are to be exploited, and puts them next to your metrics, logs and traces, with Grafana alerting on top.

![Findings of an image running in a cluster, ranked by exploit risk, with the ones a NetworkPolicy mitigates marked](https://raw.githubusercontent.com/rupeshkoushik07/grafana-vulnobs/main/docs/screenshots/workload-findings-mitigated.png)

## What it does

- **Search** a package, a CVE or a GHSA id across [OSV](https://osv.dev).
- **Scan** a Trivy, Grype, CycloneDX or SPDX report. Every package in it is matched against live OSV, so the result reflects what is known now, not when the report was made.
- **Assets** shows the latest findings of every image a scanner has sent, most urgent first. With the optional cluster scan job, that is every image running in a Kubernetes cluster.
- **Ranked by exploit risk.** Findings in the [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog come first, then the rest by [EPSS](https://www.first.org/epss/) exploit probability, then by severity. A moderate CVE that is being exploited ranks above a critical one that is not.
- **Ranked by what the environment allows.** When NetworkPolicies limit traffic to and from every pod that runs an image, its findings that are exploited over the network are marked *mitigated* and ranked lower, with the policy named. Nothing is hidden.
- **Dashboards and alerts.** The bundled **Vulnobs** data source answers package and CVE queries, and returns one row per scanned asset with a count (actively exploited, critical, high and so on) that alert rules can use.

![Assets page listing two deployments with their severity counts and actively exploited findings](https://raw.githubusercontent.com/rupeshkoushik07/grafana-vulnobs/main/docs/screenshots/workloads-mitigated.png)

## Requirements

- Grafana 12.3.0 or later.
- Outbound HTTPS from Grafana to `api.osv.dev`, `api.first.org` and `www.cisa.gov`. These are public feeds and need no credentials.
- For the **Assets** page and the data source's **Ingested assets** query: a Vulnobs Storage API backed by PostgreSQL, which keeps the findings. **Search** and **Scan** work without it.
- Optional: a Kubernetes cluster, if you want the scan job to send the images running in it.

## Getting started

1. Enable the app, then open **More apps → Vulnobs → Search** and look up a package or a CVE such as `CVE-2021-44228`.
2. Open **Scan** and upload a report from your scanner to see its findings ranked.
3. To keep findings and list them under **Assets**, open **Configuration** and fill in **Storage API URL** and **Storage API token**.
4. Add a **Vulnobs** data source with the same URL and token. Use it in Explore, in dashboard panels and in alert rules; an alert on the **Actively exploited (CISA KEV)** count fires for every asset that has an exploited vulnerability.
5. Send reports from a scanner or a CI job to the app's `/ingest` endpoint, or let the cluster scan job do it for every running image. The caller must be a Grafana Editor or Admin, or send the scanner token set under **Configuration**.

## Documentation

- [Project README](https://github.com/rupeshkoushik07/grafana-vulnobs#readme): architecture, data flow and screenshots.
- [Kubernetes deployment](https://github.com/rupeshkoushik07/grafana-vulnobs/blob/main/deploy/tanka/README.md): the storage API, the cluster scan job, the workloads view and **Scan now**.
- [Changelog](https://github.com/rupeshkoushik07/grafana-vulnobs/blob/main/rupesh-vulnobs-app/CHANGELOG.md).

## Contributing

Bug reports and feature requests are welcome in the [issue tracker](https://github.com/rupeshkoushik07/grafana-vulnobs/issues). To report a security problem, follow the [security policy](https://github.com/rupeshkoushik07/grafana-vulnobs/blob/main/SECURITY.md).
