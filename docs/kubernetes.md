# Run inside Kubernetes

Checking a public ingress once? [Run the CLI](../README.md#mac-or-linux).

## Try it locally

Install Go 1.26+, Make, Bash, Docker, kind, kubectl, Helm and OpenSSL 3. Start Docker and run this from the repo root.

```sh
make smoke
```

Look for `classical`, `hybrid` and `Kubernetes checks passed`. The test uses its own kubeconfig and removes the cluster on exit.

## Install on your cluster

You’ll need Kubernetes 1.27+ with Linux nodes, kubectl, Helm and Docker. Run these commands from the [cloned repo](../README.md#install). Check you’re pointing at the right cluster.

```sh
kubectl config current-context
```

### 1. Make the image available

Build for your nodes’ architecture. On an Apple Silicon Mac targeting x86-64 Linux nodes, prefix the build command with `DOCKER_DEFAULT_PLATFORM=linux/amd64`. Replace the example registry with one you can push to and your cluster can pull from.

```sh
IMAGE="registry.example.com/your-team/krnali-pqc-monitor:$(git rev-parse --short HEAD)"
make image IMAGE="$IMAGE"
docker push "$IMAGE"
```

For production, pin the image by digest. Set `IMAGE` to the full reference, e.g. `registry.example.com/your-team/krnali-pqc-monitor@sha256:<digest>`. For a private registry, set `imagePullSecrets` in your values file.

<details>
<summary>Already running a local kind cluster?</summary>

Skip the registry. Load the image directly into the named cluster.

```sh
IMAGE=krnali-pqc-monitor:dev
make image IMAGE="$IMAGE"
kind load docker-image "$IMAGE" --name YOUR_CLUSTER
```

</details>

### 2. Choose the services

Copy the [example values](../examples/standalone.yaml) and edit `targets`. Use the DNS name on the certificate. The job must be able to resolve and reach it.

```sh
cp examples/standalone.yaml values.yaml
```

For private certificates, set `targetCAConfigMap` to a ConfigMap in the `pqc` namespace with a PEM bundle under `ca.crt`. It replaces system roots. Include every CA your targets need.

### 3. Install and check the first result

Run this in the same shell. The flags override the example image and pull policy.

```sh
helm upgrade --install pqc ./charts/krnali-pqc-monitor \
  --namespace pqc --create-namespace -f values.yaml \
  --set-string image="${IMAGE:?Set IMAGE first}" --set imagePullPolicy=IfNotPresent

job="pqc-check-$(date +%s)"
kubectl -n pqc create job --from=cronjob/pqc "$job"
kubectl -n pqc logs -f "job/$job" --pod-running-timeout=90s
```

Look for one `outcome` per target. A successful job can still report `classical`. [Filter the results](usage.md#alerts-and-exit-codes).

## Schedule and retention

- The CronJob runs at 00:17, 06:17, 12:17 and 18:17 UTC. To change it, edit `schedule` or set `suspend: true` and reapply the chart.
- Scheduled jobs can’t overlap. Avoid starting a manual job during a scheduled check. Jobs time out after 240 seconds.
- Kubernetes keeps two successful jobs and three failed jobs by default for this chart. Forward logs to your own system for history and alerts.
- The monitor needs no Kubernetes API token or role bindings. See [chart settings](../charts/krnali-pqc-monitor/values.yaml) and [network access](../SECURITY.md).

To remove the chart, run `helm uninstall pqc -n pqc`. ConfigMaps you supplied separately stay in place.
