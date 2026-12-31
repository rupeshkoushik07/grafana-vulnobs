# Deploy Vulnobs with Tanka

A [Grafana Tanka](https://tanka.dev) environment that deploys the Vulnobs stack to
Kubernetes:

- **Grafana**, running the Vulnobs image (the bundled app and nested OSV data source, a demo
  dashboard and an alert rule baked in) on a persistent volume.
- **Vulnobs storage API**, which authenticates requests and stores tenant-isolated asset postures
  in PostgreSQL. It verifies signed, expiring tenant credentials and purges records older than
  the configured retention period. PostgreSQL can be self-managed or managed externally.
- A **scan CronJob** that finds every image running in the cluster, writes a CycloneDX SBOM
  of each one with Trivy (pinned to the digest the pods actually run), and pushes the SBOMs
  to the app's `/ingest` endpoint, which matches the packages against OSV. The results show
  up on the app's **Assets** page, ranked by exploit risk, and feed an alert rule that fires
  for any image with an actively exploited (CISA KEV) vulnerability.
- Optionally, a **Scan now** button on the Assets page that starts that job on demand
  instead of waiting for the schedule.
- Optionally, a **workloads view**: the Assets page lists what is running in the cluster,
  scanned or not, so a new deployment shows up as "not scanned yet" within seconds.

To try all of it on your own machine in one command, see
[`tools/kind-demo.sh`](../../tools/kind-demo.sh).
- Optionally, a **Kyverno policy** that refuses to run the Vulnobs image unless its signature
  and SBOM attestation verify.

It's written in plain [Jsonnet](https://jsonnet.org) with no external libraries, so
it renders with nothing but `tk` installed.

## Tested on every change

The [`kubernetes.yml`](../../.github/workflows/kubernetes.yml) workflow deploys this
environment to a throwaway [kind](https://kind.sigs.k8s.io) cluster on every pull request
and push to `main`, using an image built from that commit. It checks that:

- Grafana becomes ready with the bundled app and datasource loaded, the app enabled with its
  Assets page, and the authenticated storage API reachable;
- the provisioned data source reaches OSV and the demo dashboard exists;
- a scan finds a demo workload's image in its namespace, skips excluded namespaces, and
  ingests the report;
- the ingested scan survives a Grafana restart;
- an "Ingested assets" data source query returns it, and the provisioned alert rule
  evaluates without errors; and
- once the workload is deleted, the next scan prunes its image.

## Layout

```
deploy/tanka/
├── environments/default/
│   ├── main.jsonnet     # the environment — imports the lib and sets parameters
│   └── spec.json        # Tanka env spec (target apiServer + namespace)
└── lib/vulnobs/
    └── main.libsonnet   # the stack: Grafana, scan CronJob and its RBAC, scan agent, image policy
```

## What it renders

| Kind | Name | Purpose |
| --- | --- | --- |
| Namespace | `vulnobs` | isolates the stack |
| PersistentVolumeClaim | `grafana-data` | Grafana's database and plugin state |
| Deployment | `grafana` | runs `ghcr.io/rupeshkoushik07/grafana-vulnobs`, built by [`image.yml`](../../.github/workflows/image.yml) |
| Service | `grafana` | exposes Grafana on `:3000` |
| Deployment, Service | `vulnobs-storage` | authenticated API in front of the PostgreSQL asset store |
| ServiceAccount | `vulnobs-scanner` | identity of the scan job |
| ClusterRole, ClusterRoleBinding | `vulnobs-scanner` | lets the scan job **list pods and NetworkPolicies**, nothing else |
| CronJob | `vulnobs-scan` | discover images → CycloneDX SBOM (Trivy) → push to `/ingest` → prune (see below) |
| ServiceAccount | `vulnobs-grafana` | only with `scanNow=true` or `showWorkloads=true` — the app's identity in Kubernetes |
| Role, RoleBinding | `vulnobs-scan-now` | only with `scanNow=true` — lets the app start the scan job (see below) |
| ClusterRoleBinding | `vulnobs-grafana-workloads` | only with `showWorkloads=true` — lets the app **list pods** (see below) |
| ServiceAccount, Role, RoleBinding, Deployment | `vulnobs-scan-agent` | only with `scanAgent=true` — serves the app's Scan now requests when Grafana has no Kubernetes access (see [below](#run-grafana-outside-the-cluster)) |
| ClusterPolicy | `vulnobs-verify-image` | only with `verifyImageSignatures: true` — see below |

## How the cluster scan works

Each run of `vulnobs-scan` is one pod with three steps sharing a scratch volume:

1. **discover** runs `vulnobs-discover` from the Vulnobs image. It lists the pods in every
   namespace except `excludeNamespaces`, collects the images of pods that haven't finished,
   and notes which namespaces run each one. It is the only step that gets the service
   account token, and that token can only list pods and NetworkPolicies.

   It also reads the cluster's NetworkPolicies and notes, for each image, whether **every**
   pod that runs it has its traffic limited to named peers, inbound and outbound. The app
   uses that to [rank findings by what the environment allows](#findings-ranked-by-what-the-environment-allows).

   Each image is **pinned to the digest its containers run**, as reported by the kubelet
   (`status.containerStatuses[].imageID`), so the SBOM describes what is deployed even if
   the tag has moved since the pod started. The asset keeps the name from the pod spec
   (`python:3.12`). If pods run one tag at two different digests, each digest becomes its own
   asset (`python:3.12@sha256:…`). An image with no registry digest, such as one loaded
   straight into a kind node, is read by its tag.
2. **trivy** writes a CycloneDX SBOM of each image: the list of packages and versions, with
   no findings. It doesn't match vulnerabilities, so it downloads no vulnerability database.
   An image it can't pull (for example from a private registry it has no credentials for) is
   logged and skipped.
3. **push** sends each SBOM to the app's `/ingest`, labelled with the image's namespaces
   and `source=cluster`, then calls `/prune` to remove cluster assets that are no longer
   running. Images that were found but failed to scan are kept, so a transient failure
   doesn't delete earlier results. Assets pushed by anything else are never pruned.

## Findings ranked by what the environment allows

Two images with the same vulnerability are not equally exposed. When every pod that runs an
image sits behind NetworkPolicies that limit its traffic **in both directions** to named
peers, the app marks that image's findings that are exploited over the network (CVSS attack
vector `AV:N`) as *mitigated* and ranks them below the rest: actively exploited (KEV)
findings still come first, then whether anything mitigates the finding, then EPSS, then
severity. A mitigated actively exploited finding stays above everything that is not actively
exploited.

Each mitigated finding carries the reason and the policies behind it, by namespace and
name, on the Assets page and in `GET /resources/asset`. Nothing is hidden or suppressed: the
package is still vulnerable, and the finding is still counted.

To see it on the local demo cluster, run `tools/kind-demo.sh add-vulnerable`, then
`tools/kind-demo.sh protect` (it applies
[`examples/kind-demo/payments-network-policy.yaml`](../../examples/kind-demo/payments-network-policy.yaml)),
and click **Scan now**.

What counts as limited, for one pod and one direction:

- at least one NetworkPolicy selects the pod for that direction, and
- none of the policies selecting it lets everyone through: a rule without peers, a rule for
  `0.0.0.0/0` or `::/0`, or a rule for every pod in every namespace. An egress rule to any
  address that only opens port 53 (DNS) doesn't count as a way out.

An image is not marked when any pod running it is outside such policies, runs on the host
network (NetworkPolicies don't apply there), or is limited in one direction only: a CVSS
vector says a vulnerability is exploited over the network, not which side opens the
connection. A finding without a CVSS vector is never marked. Pods in `excludeNamespaces`
are not looked at, here as everywhere else in the scan: an image that also runs
unprotected in one of those namespaces can still be marked.

Things to know:

- **It holds as of the last scan.** Every scan reads the policies again and replaces what
  was stored, so a policy that was removed or opened stops counting at the next scheduled
  scan, or right away with **Scan now**.
- **It reads what is declared.** A NetworkPolicy only has an effect if the cluster's network
  plugin (CNI) enforces it; the scan job can't check that.
- **The provisioned alert rule doesn't change.** It still fires for every asset with an
  actively exploited vulnerability, mitigated or not. To be alerted only about the ones
  nothing mitigates, point the rule (or your own) at the data source's `kev_unmitigated`
  metric instead of `kev`: it is `kev` minus the mitigated findings.
- Scans pushed to `/ingest` from elsewhere can say the same with the `controls` query
  parameter, a JSON list such as
  `[{"type":"ingress-restricted","kind":"NetworkPolicy","names":["shop/default-deny"]},{"type":"egress-restricted","kind":"NetworkPolicy","names":["shop/default-deny"]}]`.
  Without it, findings are ranked as before.
- A scan job that is not allowed to list NetworkPolicies (a ClusterRole from an earlier
  version) says so in its log and scans as before.

## Render it (no cluster needed)

```bash
cd deploy/tanka
tk eval environments/default      # Jsonnet -> JSON
tk show environments/default      # applyable Kubernetes YAML
```

## Apply to a cluster

```bash
# point the environment at your cluster
tk env set environments/default --server=https://your-api-server:6443

# Create/provision PostgreSQL and issue a signed tenant token.
kubectl create namespace vulnobs
export VULNOBS_TOKEN_SIGNING_KEY="$(openssl rand -hex 32)"
export VULNOBS_STORAGE_TOKEN="$(VULNOBS_TOKEN_SIGNING_KEY="$VULNOBS_TOKEN_SIGNING_KEY" python3 ../../tools/create-storage-token.py --tenant-id production-grafana)"
kubectl -n vulnobs create secret generic vulnobs-storage \
  --from-literal=database-url='postgres://USER:PASSWORD@DB_HOST:5432/vulnobs?sslmode=require' \
  --from-literal=token-signing-key="$VULNOBS_TOKEN_SIGNING_KEY" \
  --from-literal=storage-token="$VULNOBS_STORAGE_TOKEN"

tk apply environments/default     # shows a diff, then applies

kubectl -n vulnobs port-forward svc/grafana 3000:3000
# open http://localhost:3000, log in as admin / admin -> More apps -> Vulnobs -> Assets
```

Grafana provisions the signed token independently into the App and datasource.
The API verifies its HMAC signature and expiry, then takes the tenant ID from the
verified claims—not from a request parameter. Keep the signing key private,
rotate it to revoke credentials, keep PostgreSQL private, and require TLS for
connections outside the cluster. Retention defaults to 90 days; set
`storageRetentionDays` in `environments/default/main.jsonnet` to a value from 1
to 3650.

To migrate an existing installation's JSON store, first back up the old file,
then copy it out of the Grafana pod and import it with the signed token configured
in the Kubernetes Secret:

```bash
kubectl -n vulnobs cp grafana-DEPLOYMENT_POD:/var/lib/grafana/vulnobs/assets.json ./assets.json
kubectl -n vulnobs port-forward svc/vulnobs-storage 8080:8080
VULNOBS_STORAGE_TOKEN='your-existing-storage-token' \
  python3 ../../tools/migrate-assets.py ./assets.json http://127.0.0.1:8080
```

Keep the backup until the Assets page and dashboards show the imported records.

The first scan runs at the top of the next hour. To run one now:

```bash
kubectl -n vulnobs create job scan-now --from=cronjob/vulnobs-scan
kubectl -n vulnobs logs -f job/scan-now --all-containers --prefix
```

### Scan now, from the Assets page

Deploy with `scanNow=true` and the Assets page gets a **Scan now** button that does the
same thing: it starts one run of `vulnobs-scan`, shows it running, and refreshes the list
when it finishes. Editors and admins can use it. A second click while a run is going is
refused, and the CronJob's own `concurrencyPolicy: Forbid` skips a scheduled run that would
overlap.

```bash
tk apply environments/default --tla-code scanNow=true
```

This is off by default because of what it takes. Grafana otherwise has no Kubernetes
credentials at all. With `scanNow=true` the app gets a token for the `vulnobs-grafana`
service account, which may, in the `vulnobs` namespace only:

- read the `vulnobs-scan` CronJob,
- list jobs, and
- create jobs.

Kubernetes has no "run this CronJob" permission, only "create jobs", and whoever can create
a job in a namespace can run any pod there, including one that mounts that namespace's
secrets (the storage credentials) or uses the scanner's service account. So with this on,
someone who takes over Grafana can reach those; with it off, they get nothing from
Kubernetes. Turn it on where that trade is acceptable, and not while Grafana is reachable
by people you wouldn't hand that to (see the note on anonymous access below).

Without `scanNow` the button is simply not shown. If the app has a token but the Role is
missing, the page says so instead of failing silently.

Grafana plugins may not read files or environment variables, so the app can't use a token
mounted into the pod. The token comes from the `vulnobs-grafana-token` Secret, of type
`kubernetes.io/service-account-token`, which Kubernetes fills in with a token, the cluster's
CA certificate and the namespace. Grafana's provisioning reads them from environment
variables when it starts and saves them in the app's settings: `kubernetesToken` (a secure
setting), `kubernetesCaCert` and `kubernetesNamespace`. This token doesn't expire. To revoke
it, delete the Secret, apply again so Kubernetes makes a new one, and restart Grafana.

To set the app up the same way without Tanka, provision those three settings yourself. Two
more are optional: `scanCronJob` (default `vulnobs-scan`) and `kubernetesApiServer` (default:
the in-cluster address, `https://kubernetes.default.svc`).

### See your workloads before they are scanned

By default the Assets page only knows what a scan has pushed: a workload deployed five
minutes ago is invisible until the next run. Deploy with `showWorkloads=true` and the page
lists what is running now, one row per workload and image, with its pods, and either its
findings or **not scanned yet**. It refreshes every 15 seconds. Scanned assets that nothing
in the cluster runs (pushed by CI, say) are listed separately below.

```bash
tk apply environments/default --tla-code showWorkloads=true --tla-code scanNow=true
```

This is opt-in too. It gives the `vulnobs-grafana` service account the scan job's
ClusterRole: **list pods**, in every namespace, and nothing else. The app works out which
Deployment, StatefulSet, DaemonSet or Job a pod belongs to from the pod itself, so it needs
no access to those objects. It is read-only, but a pod listing includes every pod's name,
image and any environment variables written inline in its spec, so whoever controls Grafana
can read those.

The page leaves out the namespaces the scan job skips. With `scanNow=true` it reads that
list from the CronJob, so the two can't drift; without it, it uses the default list, or
`excludeNamespaces` in the app's settings (`jsonData`) if you set one.

### Run Grafana outside the cluster

`scanNow` and `showWorkloads` hand Grafana a Kubernetes service account, so Grafana has to
run in the cluster. The app's remote mode does the same two things without it: the
workloads list comes from kube-state-metrics in a Prometheus data source, and **Scan now**
is a request that a small agent in the cluster picks up. Grafana can then run anywhere, and
only the scan job and the agent run here. What it needs and its limits are in the
[main README](../../README.md#run-grafana-outside-the-cluster).

**1. In Grafana** (any Grafana with the Vulnobs app installed and its storage configured):
open **Administration → Plugins → Vulnobs → Configuration**, and under **Cluster access**
choose *Prometheus and scan agent*, pick the Prometheus data source that holds this
cluster's kube-state-metrics series, and set a scanner token:

```bash
openssl rand -hex 32   # the scanner token
```

Provisioned instead, that is `clusterMode: remote` and `prometheusDatasourceUid` in the
app's `jsonData` and `scannerToken` in its `secureJsonData`. `metricsSelector` (for example
`cluster="prod"`) narrows the queries when the Prometheus holds several clusters.

**2. In the cluster**, give the scan job and the agent the same token, then deploy them:

```bash
kubectl create namespace vulnobs
kubectl -n vulnobs create secret generic vulnobs-scanner \
  --from-literal=scanner-token=<the scanner token> \
  --from-literal=grafana-token=<a Grafana service account token>   # only if Grafana requires login

tk apply environments/default \
  --tla-str grafanaURL=https://grafana.example.com --tla-code scanAgent=true
```

With `grafanaURL` set, Grafana, its volume and the storage API are not deployed: the
environment renders the namespace, the scan CronJob with its pod-listing account, and the
agent. The scan job pushes its SBOMs to `<grafanaURL>/api/plugins/rupeshkoushik07-vulnobs-app/resources/ingest`,
and the agent polls `.../scan-agent/poll` every 10 seconds, both with the token in the
`X-Vulnobs-Scanner-Token` header (and `Authorization: Bearer <grafana-token>` when that key
is in the Secret). The cluster needs to reach that URL; nothing needs to reach the cluster.

The agent (`vulnobs-scan-agent`) may, in the `vulnobs` namespace only, read the
`vulnobs-scan` CronJob and list and create jobs: the same permission `scanNow` gives
Grafana, with the same caveat that whoever holds it can run any pod in the namespace. The
difference is where it lives. It stays in the cluster, with a process that makes only outbound
calls, and Grafana gets no Kubernetes credentials at all.

`scanAgent=true` also works without `grafanaURL`, with Grafana still deployed here: the
app is then put in remote mode through its provisioning (set `prometheusDatasourceUid` to a
Prometheus data source you add), and the token comes from the same `vulnobs-scanner`
Secret. That is the quickest way to try the mode on one cluster. `grafanaURL` or
`scanAgent` cannot be combined with `scanNow` or `showWorkloads`; rendering fails if you
try.

If the page says *No scan agent has connected yet*, look at the agent's log
(`kubectl -n vulnobs logs deploy/vulnobs-scan-agent`): a wrong token is a `401`, a Grafana
that wants a login is a `401` or a redirect, and an unreachable URL is a connection error.

The alert rule is in **Alerting → Alert rules → Vulnobs**. It sends notifications to
Grafana's default contact point; point that at Slack, email, PagerDuty or wherever you want
them.

## Configure

These are top-level arguments, so you can override them on the command line without
editing any file, for example `tk apply environments/default --tla-str imageTag=0.3.0`:

| Argument | Default | Meaning |
| --- | --- | --- |
| `imageRepository` | `ghcr.io/rupeshkoushik07/grafana-vulnobs` | Vulnobs image |
| `imageTag` | `main` | image tag (`main`, a release version like `0.3.0`, or `sha-<commit>`) |
| `scanNow` | `false` | give the app what its **Scan now** button needs (`--tla-code scanNow=true`); read [Scan now](#scan-now-from-the-assets-page) first |
| `showWorkloads` | `false` | let the app list pods, for the [workloads view](#see-your-workloads-before-they-are-scanned) (`--tla-code showWorkloads=true`) |
| `grafanaURL` | `null` | Grafana runs elsewhere, at this address: deploy only the scan job (and agent) here. See [Run Grafana outside the cluster](#run-grafana-outside-the-cluster) |
| `scanAgent` | `false` | deploy the scan agent, which starts the scan for the app's **Scan now** requests (`--tla-code scanAgent=true`) |
| `prometheusDatasourceUid` | `''` | with `scanAgent=true` and Grafana deployed here: UID of the Prometheus data source the app reads kube-state-metrics from |
| `excludeNamespaces` | `kube-system`, `kube-public`, `kube-node-lease`, `local-path-storage` | namespaces whose pods are not scanned or listed (`--tla-code 'excludeNamespaces=["kube-system","…"]'`) |

Set these in `environments/default/main.jsonnet`:

| Parameter | Default | Meaning |
| --- | --- | --- |
| `scanSchedule` | `0 * * * *` | scan cadence (cron) |
| `trivyImage` | `ghcr.io/aquasecurity/trivy:0.74.0` | image of the step that writes the SBOMs |
| `storageSize` | `1Gi` | size of Grafana's data volume |
| `storageClassName` | `null` | StorageClass for the volume; `null` uses the cluster default |
| `storageRetentionDays` | `90` | age in days before stored scan postures are deleted (1–3650) |
| `repo` | `rupeshkoushik07/grafana-vulnobs` | GitHub repo whose `image.yml` must have signed the image |
| `verifyImageSignatures` | `false` | render the Kyverno policy |

## Enforce signed images (Kyverno)

With `verifyImageSignatures: true`, the environment also renders a Kyverno
`ClusterPolicy`. Every Pod that uses `imageRepository` is admitted only if the image has:

- a keyless cosign signature whose certificate was issued to
  `https://github.com/<repo>/.github/workflows/image.yml` on `main` or a `v*` tag, logged in
  Rekor, and
- a signed CycloneDX SBOM attestation from that same identity.

Kyverno also rewrites the tag to the digest it verified (`mutateDigest`), so the Pod runs
exactly what was checked, even if the tag moves later. The pipeline produces the
signature; the cluster refuses anything without it. This covers the scan job's discover
step too, since it runs the Vulnobs image.

Requirements:

- [Kyverno](https://kyverno.io/docs/installation/) installed in the cluster. The policy uses
  `type: SigstoreBundle`, because cosign v3 stores signatures as Sigstore bundles; it was
  written against the Kyverno v1.19 API.
- Kyverno must be able to pull the image's signatures: make the GHCR package public, or
  configure registry credentials for Kyverno.

The policy only covers the Vulnobs image; other images in the cluster (such as the Trivy and
curl images the CronJob uses) are not affected. The CI deployment above uses an unsigned
image built from the pull request, so it runs with the policy off.

## Notes

- Grafana loads the Vulnobs plugins as **unsigned Grafana plugins**
  (`GF_PLUGINS_ALLOW_LOADING_UNSIGNED_PLUGINS`, set in the image). The cosign signature
  covers the whole image, plugins included; Grafana's own plugin signing is separate.
- The app takes pushes to `/ingest` and `/prune` only from an Editor, an Admin or a caller
  with the scanner token. The deployment enables anonymous access with the Editor role,
  which is what lets the scan
  job push without credentials. Anyone who can reach Grafana can therefore push or prune
  assets, and with `scanNow=true` start a cluster scan. Keep the Service internal, or put
  authentication in front of it, in a shared cluster.
- A scan checks up to 5,000 packages per image. The app first asks OSV in batches which of
  them have any known vulnerability, then fetches details only for those.
- The app matches each image's language packages (npm, PyPI, Go, Maven, …) against OSV. OS
  packages such as Debian or Alpine ones are counted but not matched.
- Scan postures contain normalized metadata and findings, not the original uploaded report.
  Records older than the configured retention window are deleted automatically, independently
  of Grafana's data volume.
