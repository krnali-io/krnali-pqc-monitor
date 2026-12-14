#!/usr/bin/env bash
# Creates only a disposable cluster, never uses a configured kube context.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
export KUBECONFIG="$work/kubeconfig" KIND_EXPERIMENTAL_PROVIDER=docker
unset DOCKER_DEFAULT_PLATFORM
name="pqc-$(openssl rand -hex 5)"
cleanup() {
  kind delete cluster --name "$name"
  docker image rm "pqc-fixture:$name" "krnali-pqc-monitor:$name" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
node=(--name "$name" --wait 120s)
if [[ -n ${KIND_NODE_IMAGE:-} ]]; then node+=(--image "$KIND_NODE_IMAGE"); fi
kind create cluster "${node[@]}"
[[ $(kubectl config current-context) == "kind-$name" ]]
arch=$(kubectl get nodes -o jsonpath='{.items[0].status.nodeInfo.architecture}')
mkdir "$work/image"
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -buildvcs=false -o "$work/image/server" ./test/fixture
cat >"$work/image/Dockerfile" <<'DOCKER'
FROM scratch
COPY server /server
USER 65532:65532
ENTRYPOINT ["/server"]
DOCKER
docker build --platform "linux/$arch" --provenance=false -t "pqc-fixture:$name" "$work/image"
docker build --platform "linux/$arch" --provenance=false -t "krnali-pqc-monitor:$name" .
kind load docker-image --name "$name" "pqc-fixture:$name" "krnali-pqc-monitor:$name"

# Synthetic TLS key, outside the build contexts.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -addext subjectAltName=DNS:fixture \
  -subj /CN=fixture -keyout "$work/tls.key" -out "$work/tls.crt" 2>/dev/null
kubectl create secret generic fixture --from-file="$work/tls.crt" --from-file="$work/tls.key"
kubectl create configmap fixture-ca --from-file=ca.crt="$work/tls.crt"
kubectl create -f - <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: fixture
  labels: {app: fixture}
spec:
  automountServiceAccountToken: false
  containers:
    - name: fixture
      image: pqc-fixture:$name
      imagePullPolicy: Never
      readinessProbe:
        tcpSocket: {port: 8443}
        periodSeconds: 2
      volumeMounts:
        - {name: tls, mountPath: /fixture, readOnly: true}
  volumes:
    - name: tls
      secret: {secretName: fixture}
YAML
kubectl expose pod fixture --port=8443,9443
kubectl wait --for=condition=Ready pod/fixture --timeout=90s
kubectl wait --for=condition=Available deployment/coredns -n kube-system --timeout=90s
kubectl wait --for=jsonpath='{.endpoints[0].conditions.ready}'=true endpointslices -l kubernetes.io/service-name=fixture --timeout=90s
# Endpoint readiness precedes propagation to kube-proxy on a fresh node.
sleep 4
chart=charts/krnali-pqc-monitor
values=(-f examples/standalone.yaml --set "image=krnali-pqc-monitor:$name,suspend=true,targetCAConfigMap=fixture-ca"
        --set 'targets[0].name=demo,targets[0].host=fixture,targets[0].port=8443,targets[1].name=modern,targets[1].host=fixture,targets[1].port=9443')
run_job() {
  kubectl create job --from=cronjob/review "$1"
  if ! kubectl wait --for=condition=complete "job/$1" --timeout=90s; then
    kubectl get pods
    kubectl logs "job/$1"
    kubectl logs fixture
    return 1
  fi
  kubectl logs "job/$1" | grep -F "\"outcome\":\"$2\""
}
helm install review "$chart" "${values[@]}"
run_job standalone classical
kubectl logs job/standalone | grep -F '"outcome":"hybrid"'
echo "Kubernetes checks passed"
