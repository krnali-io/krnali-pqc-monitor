# Krnali PQC Monitor

**Is your website or API actually using post-quantum cryptography (PQC)?**

Both services in [our demo](#example-output) used TLS 1.3. Only one used PQC. Krnali checks the TLS handshake and shows you which key exchange each service used.

![Krnali Labs overview of the monitor and the two key exchanges from the Kubernetes demo](assets/pqc-monitor-terminal.png)

## Where do I run it?

| What do you want to check? | Where to run it |
| --- | --- |
| A website, API or public Kubernetes ingress | [Your Mac or Linux server](#mac-or-linux), if it can reach the service. |
| A cluster-only service or a scheduled check | [Inside Kubernetes](#kubernetes). The default is every six hours. |
| A browser connection | [A temporary Chrome or Chromium window](#laptop-and-browser) |
| Which apps are connected | [Mac or Linux](#laptop-and-browser). A socket alone can’t tell you if an app uses PQC. |

## Install

Clone the repo. Run the commands from this folder.

```sh
git clone https://github.com/krnali-io/krnali-pqc-monitor.git
cd krnali-pqc-monitor
```

### Mac or Linux

You’ll need Go 1.26+ and Make. No Docker or Kubernetes required.

```sh
make build
cp examples/targets.json targets.json
```

Replace the [example](examples/targets.json) in `targets.json` with a DNS name and port you’re authorised to check.

```sh
./bin/krnali-pqc-monitor -config targets.json
```

Each run prints one JSON report. On Linux, use cron or a systemd timer to repeat it.

### Kubernetes

[Build the image and install the Helm chart](docs/kubernetes.md#install-on-your-cluster) on Kubernetes 1.27+. The cluster runs the checks and logs the results. You can close your laptop.

For a [local Kubernetes demo](docs/kubernetes.md#try-it-locally), run `make smoke`. It creates a temporary cluster, tests two services and cleans up.

## Example output

![The demo service used classical X25519. The modern service used hybrid X25519MLKEM768.](docs/screenshots/summary.png)

| Result | What it means |
| --- | --- |
| `hybrid` | This connection used ML-KEM alongside classical key exchange. |
| `classical` | Classical key exchange only. Check where TLS ends, often your ingress or load balancer. |
| `unknown` | Check `reason` in the report. The monitor couldn’t verify the key exchange. |

If your ingress terminates TLS, check the connection from there to your API separately.

Try the colour view with [jq](https://jqlang.org/) and the [saved demo](examples/demo.json).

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

</details>

## Laptop and browser

On macOS or Linux, use Go 1.26+ and Make. Process checks also need `ps` and `lsof`.

| Run | What you get |
| --- | --- |
| `make browser` | Live key exchanges in a separate Chrome or Chromium session |
| `make laptop` | Apps with TCP or UDP sockets, refreshed every five seconds |
| `make processes` | All processes your account can see, once |

In the new browser window, stick to test sites. Avoid logins and downloads. **Ctrl+C** stops the monitor.

[Local setup and privacy](docs/usage.md#laptop-and-browser) · [Configuration](docs/usage.md) · [Alerts and exit codes](docs/usage.md#alerts-and-exit-codes) · [Security](SECURITY.md) · [Apache 2.0](LICENSE)
