# Using Krnali PQC Monitor

[Install locally](../README.md#mac-or-linux) · [Install on Kubernetes](kubernetes.md)

## Choose your targets

Edit `targets.json`. Use 1–32 unique names and DNS host/port pairs. Each name is a lowercase DNS label. The host sets the TLS server name.

```json
{
  "targets": [
    {"name": "api", "host": "api.example.com", "port": 443}
  ]
}
```

Each target gets one certificate-verified TLS handshake and no application data. Four checks can run at once. The default timeout is eight seconds.

```sh
./bin/krnali-pqc-monitor -config targets.json -timeout 10s
```

For a private CA, add `-target-ca-file roots.pem`. This replaces system roots. Include all the public and private roots you need.

## Read the output

For a colour summary, use [jq](../examples/summary.jq).

```sh
./bin/krnali-pqc-monitor -config targets.json | jq -r -f examples/summary.jq
```

Omit the pipe for the full JSON report.

## Alerts and exit codes

| Exit | What happened |
| --- | --- |
| 0 | All checks completed. A classical connection can still appear. |
| 1 | Incomplete evidence or a failure to write the report |
| 2 | Invalid configuration or unreadable input |

For the [manual Kubernetes job](kubernetes.md#3-install-and-check-the-first-result), list the targets that didn’t return `hybrid`.

```sh
kubectl -n pqc logs "job/$job" | jq -r '
  .observations[]
  | select(.outcome != "hybrid")
  | [.name, .outcome, (.reason // .group)] | @tsv'
```

Alert separately on failed or missing jobs. An empty log tells you nothing about coverage.

## Laptop and browser

On macOS or Linux, run `make local` to build the companion. Process checks need `ps` and `lsof`. The browser check needs Chrome or Chromium and a graphical session.

| Command | Output |
| --- | --- |
| `./bin/krnali-pqc-local laptop -all` | All visible processes, once |
| `./bin/krnali-pqc-local laptop -json -interval 5s` | Process and socket details every five seconds |
| `./bin/krnali-pqc-local browser -show-hosts` | Live browser results with hostnames |
| `./bin/krnali-pqc-local browser -json` | Browser results with temporary site aliases, one JSON record per line |

**Laptop.** PEERS counts sockets with a remote endpoint. LISTEN counts TCP listeners. The monitor can miss protected processes and short connections. It never probes the addresses it sees.

**Browser.** Wait for **Browse now**, then visit a test site in the temporary window. Look at CONNECTION, GROUP and RESULT. A repeated ID with `reused` means several responses shared a connection. Missing protocol, group, secure status or connection ID gives `unknown`.

The companion reads [Chrome network events](https://github.com/ChromeDevTools/devtools-protocol/blob/master/pdl/domains/Network.pdl) over a private pipe. It skips cached and service worker responses. Failed requests, some frames and background traffic may be missing. It can’t see existing sessions, Firefox or Safari.

Press **Ctrl+C** to stop. The browser command closes its temporary session on exit. [Read the privacy notes](../SECURITY.md#desktop-privacy) before sharing output.

## Record other evidence

You can add up to 16 dated records for apps, VPNs, SSH, signing, backups or providers. You supply the evidence and verify the claim. The monitor checks its format and age.

Copy [the dated example](../examples/evidence.json) to `evidence.json`. Pass `-evidence-file evidence.json` locally or set `evidenceConfigMap` to a ConfigMap with key `evidence.json`.

| Field | Accepted values |
| --- | --- |
| `kind` | `vpn`, `app`, `ssh`, `signing`, `backup`, `provider` |
| `name` | Lowercase DNS label up to 32 characters, unique within the kind |
| `version`, `owner`, `reference` | 1–24 characters each. Start with a letter or digit. Dots, dashes and underscores are also allowed after that. |
| `observedAt`, `reviewBy` | RFC 3339 timestamps. Review within 31 days of observation. |
| `status` | `verified`, `classical`, `unsupported`, `supported` or `unknown` |

Use `supported` for untested provider claims. Supported-only, unknown, future-dated or stale evidence degrades the run. It never changes measured TLS results.

## Scope and testing

The probe offers X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 alongside classical groups. It doesn’t test QUIC, STARTTLS, mutual TLS, certificate signing, storage encryption or traffic behind a gateway.

- `make test` checks formatting, runs Go vet and race tests, and validates the chart.
- `make test-browser` runs a headless Chrome test against two local HTTPS services.
- `make smoke` tests the chart in a temporary kind cluster.
- `make chart` packages the chart under `dist/`.

[Go TLS](https://pkg.go.dev/crypto/tls#ConnectionState) · [ML-KEM standard](https://csrc.nist.gov/pubs/fips/203/final) · [NIST migration guidance](https://www.nist.gov/pqc)
