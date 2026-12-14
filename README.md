# Krnali PQC Monitor

![Krnali labs overview of the PQC Monitor, its six-hour Kubernetes schedule and the two key exchanges measured in the demo](assets/pqc-monitor-terminal.png)

Which key exchange did a service actually use? Run a scheduled TLS handshake from Kubernetes and collect one JSON snapshot per job. The monitor needs no account, database, or Kubernetes API access. Use your own log and alerting system to track changes over time.

The probe checks **only the DNS names and ports you list**. It verifies the certificate and reads the negotiated group. It sends no application data to the test targets and never changes their settings.

[Laptop and browser](#laptop-and-browser) · [See the demo](#example-output) · [Run locally](#try-it-locally) · [Install on Kubernetes](#run-on-kubernetes) · [Helm chart](charts/krnali-pqc-monitor)

| Outcome | What the probe saw | What to do |
| --- | --- | --- |
| `hybrid` | TLS 1.3 agreed on a classical group paired with ML-KEM | Keep checking this path for regressions. |
| `classical` | A verified handshake chose X25519 or a supported NIST elliptic curve alone | Check the load balancer, gateway or server that terminates TLS. Retest after updating its policy or software. |
| `unknown` | The probe could not verify the connection or identify the group | Check DNS, reachability, certificate names, trust roots and the service protocol. |

A successful probe describes one connection from one client and network location. Different clients, replicas and gateways can choose different groups. A green check cannot establish what an app, a VPN or a backup uses. It says nothing about certificate signatures, encryption at rest or later hops. This tool performs no traffic interception, endpoint discovery, QUIC, STARTTLS or mutual TLS tests.

## Laptop and browser

The optional desktop companion runs in your terminal on macOS or Linux. Run the commands from the repository root with Go 1.26 or later and Make installed. No Docker, Kubernetes or administrator access is required. The chart and container image exclude this companion.

| Command | What it shows |
| --- | --- |
| `make processes` | One snapshot of all processes visible to your account, including processes without sockets |
| `make laptop` | A new table of processes with visible TCP or UDP sockets every five seconds |
| `make browser` | Live network responses and connection IDs in a separate temporary Chrome or Chromium window |

### Watch laptop activity

Run `make laptop` and press **Ctrl+C** to stop. The companion uses `ps` and `lsof`. Install `lsof` if missing on Linux. TCP and UDP are socket counts. PEERS counts sockets with a remote endpoint and LISTEN counts TCP listeners. The OS may hide other users' sockets. Processes or connections can come and go between snapshots.

**A socket does not tell you which encryption an app used.** The inventory marks key exchange as `unknown`, including for connections to port 443. It never makes a new connection to the addresses it sees. The JSON view includes all visible processes, per-socket ports, state and peer scope. It omits command arguments and raw addresses.

```sh
make local
./bin/krnali-pqc-local laptop -json -interval 5s
```

Omit `-interval` for one snapshot. For a live table including idle processes, run `./bin/krnali-pqc-local laptop -all -interval 5s`.

### Watch individual browser connections

1. Run `make browser`. Wait for **Browse now** in the terminal.
2. Open a test site in the new browser window. Use a second terminal if you also want the laptop monitor running.
3. Look at CONNECTION, GROUP and RESULT. A repeated connection ID with `reused` means several responses shared one connection. It does not represent a new handshake for each request.
4. Press **Ctrl+C** in the terminal to close the temporary browser and remove its profile.

The companion reads [Chrome DevTools Network events](https://github.com/ChromeDevTools/devtools-protocol/blob/master/pdl/domains/Network.pdl) over a private pipe. There is no listening debugging port. It never attaches to an existing profile. The regular browser, Safari, Firefox and other apps remain outside this view. Only observed page responses and redirects appear. Cached responses and service worker responses are skipped. Failed requests, some frames, workers, background activity and traffic before attachment may be missing.

Chrome must report a secure response, connection ID, recognised protocol and negotiated group for a hybrid or classical result. Missing evidence stays `unknown`. Browser observations are separate from active endpoint probes.

The default output uses a fresh set of site aliases each run. After `make local`, choose either command below to opt into hostnames or stream JSON with aliases.

```sh
./bin/krnali-pqc-local browser -show-hosts
./bin/krnali-pqc-local browser -json
```

Use test sites only. Avoid account logins and downloads. See [desktop privacy](SECURITY.md#desktop-privacy) before sharing results. Output goes to the terminal. Neither command installs a background service or keeps a history across runs.

## Example output

Both services in our Kubernetes demo negotiated **TLS 1.3**. Only `modern` negotiated a hybrid key exchange. The `group` field tells you the difference.

![Terminal summary showing demo with classical X25519 and modern with hybrid X25519MLKEM768. One hybrid, one classical and zero unknown.](docs/screenshots/summary.png)

The monitor writes JSON. To reproduce this colour summary without a cluster, run the included [jq filter](examples/summary.jq) on the [saved demo snapshot](examples/demo.json). Run this command from the repository root.

```sh
jq -r -f examples/summary.jq examples/demo.json
```

<details>
<summary>View the same results as a plain table and a JSON excerpt</summary>

### Plain table

![Table comparing the target, TLS version, negotiated group and outcome for both services](docs/screenshots/table.png)

```bash
jq -r '["TARGET","TLS","KEY EXCHANGE","RESULT"],
  (.observations[] | [.name,.tls,(.group // .reason),.outcome]) | @tsv' \
  examples/demo.json | column -t -s $'\t'
```

### JSON excerpt

![Two JSON observations with the name, TLS version, group and outcome fields](docs/screenshots/json.png)

```sh
jq -C '.observations | map({name, tls, group, outcome})' examples/demo.json
```

The complete snapshot also includes run and endpoint IDs, timestamps and the survey status.

</details>

## Try it locally

Use Go 1.26 or later on Linux or macOS. The monitor uses the standard library. Run these commands from the repository root.

```sh
make build
cp examples/targets.json targets.json
# Edit targets.json to list only services you are authorised to check.
./bin/krnali-pqc-monitor -config targets.json
```

Each snapshot includes a run ID, timestamps, status, observations and any operator inventory. Exit code 0 means the survey completed, including classical observations. Exit code 1 means incomplete observations or an output error. Exit code 2 means invalid configuration or unreadable inputs. **Alert on classical observations as well as failed and missing jobs.** Kubernetes job success alone cannot tell you if every endpoint negotiated a hybrid group.

Use 1–32 unique names and DNS host/port pairs per release. Each name is a lowercase DNS label. The host sets the TLS server name. Four workers run at most one handshake per target with an eight-second timeout by default. See `-help` for the CLI flags. For a private CA, `-target-ca-file roots.pem` replaces the system roots on this channel. Include all required public and private roots in the bundle.

## Run on Kubernetes

**To run a self-contained demonstration**, install Go, Docker, kind, kubectl, Helm, Bash and OpenSSL 3. Run `make smoke`. It builds the images, creates a disposable kind cluster with its own kubeconfig, and checks two local TLS endpoints. It verifies that the monitor distinguishes classical from hybrid key exchange, then removes the cluster. Set `KIND_NODE_IMAGE` to choose a kind node image.

**To install in your own cluster**, use Kubernetes 1.27 or newer with Linux nodes and Helm. Review the current kubectl context. Build for the node architecture and make the image available to the nodes. No prebuilt public image is assumed.

```sh
kubectl config current-context
make image
# For an existing local kind cluster, load the image on its nodes.
kind load docker-image krnali-pqc-monitor:dev --name YOUR_CLUSTER
cp examples/standalone.yaml values.yaml
```

Edit `values.yaml` before installing. The example uses a locally loaded image with pull policy `Never`. For a registry, use your own trusted image with an immutable digest, change the pull policy to `IfNotPresent`, and set `imagePullSecrets` if required. Set `targetCAConfigMap` to an existing ConfigMap with key `ca.crt` for a custom trust bundle.

```sh
helm upgrade --install pqc ./charts/krnali-pqc-monitor \
  --namespace pqc --create-namespace -f values.yaml
job="pqc-check-$(date +%s)"
kubectl -n pqc create job --from=cronjob/pqc "$job"
kubectl -n pqc logs -f "job/$job" --pod-running-timeout=90s
```

The default schedule is 00:17, 06:17, 12:17 and 18:17 UTC. Use a release name up to 52 characters. The CronJob forbids overlapping scheduled runs. Avoid creating manual jobs during a scheduled run. Jobs stop after 240 seconds and keep two successful and three failed job histories. Forward stdout to your log system for longer retention.

See the [chart defaults](charts/krnali-pqc-monitor/values.yaml) for configuration options. No role bindings or service account token are required. The container runs as UID/GID 65532 with a read-only root and all capabilities dropped. Review [network and credential security](SECURITY.md) before installation.

To pause the schedule, set `suspend: true` in your values and reapply. Use `helm uninstall pqc -n pqc` to remove chart resources. Operator-provided ConfigMaps remain in the namespace.

## Optional evidence for other layers

For an app, VPN, SSH exchange, signing scheme, backup or provider, an operator can supply dated evidence separately. The monitor checks its format and age. The operator is responsible for verifying the claim.

Edit a copy of [examples/evidence.json](examples/evidence.json). The example is deliberately dated. Use `-evidence-file evidence.json` locally or mount it through a ConfigMap with key `evidence.json` and set `evidenceConfigMap` to its name. Update the record when you obtain new evidence. Keep credentials and key material out of these records.

| Field | Accepted values |
| --- | --- |
| `kind` | `vpn`, `app`, `ssh`, `signing`, `backup`, `provider` |
| `name` | Stable lowercase DNS label up to 32 characters, unique within the kind |
| `version`, `owner`, `reference` | 1–24 characters each, starting with a letter or digit, using letters, digits, dot, dash or underscore |
| `observedAt`, `reviewBy` | RFC 3339 timestamps, with the review due within 31 days after observation |
| `status` | `verified`, `classical`, `unsupported`, `supported` or `unknown` |

Up to 16 records are accepted. A provider advertising support is `supported` until someone checks actual use. Supported-only, unknown, future-dated and stale records make the run degraded. The snapshot preserves classical and unsupported inventory statuses separately from the TLS measurements. Each job is stateless. Compare snapshots in your own log system to detect changes.

## Example alert filter

To list any observed TLS outcome other than hybrid, pipe the JSON snapshot through [jq](https://jqlang.org/).

```sh
kubectl -n pqc logs "job/$job" | jq -r '
  .observations[]
  | select(.outcome != "hybrid")
  | [.name, .outcome, (.group // .reason)] | @tsv'
```

Check for failed or missing jobs as a separate alert. An empty log alone cannot prove successful coverage.

## Development and scope

Run `make test` for formatting, vet, race tests and Helm validation. Run `make test-browser` for an optional headless Chrome test against two local HTTPS fixtures. Run `make chart` to package the chart under `dist/`. CI tests and builds without publishing or deploying. Use synthetic targets and credentials for contributions.

The probe explicitly offers X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 alongside classical groups. See the [Go TLS implementation](https://pkg.go.dev/crypto/tls#ConnectionState), [Go 1.26 release notes](https://go.dev/doc/go1.26#crypto/tls), [NIST ML-KEM standard](https://csrc.nist.gov/pubs/fips/203/final) and [NIST migration guidance](https://www.nist.gov/pqc). This is an inventory and monitoring tool. It does not certify compliance or predict whether an attack will succeed.

Licensed under [Apache 2.0](LICENSE).
