#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
chart=charts/krnali-pqc-monitor
base=(-f examples/standalone.yaml)
helm lint --strict "$chart" "${base[@]}"
render() { helm template review "$chart" "${base[@]}" "$@"; }
reject() {
  if render "$@" >/dev/null 2>&1; then
    echo "Unexpectedly accepted $*" >&2
    exit 1
  fi
}
reject --set image=
reject --set 'targets[0].host=127.0.0.1'
reject --set 'targets[0].host=*.invalid'
reject --set 'targets[0].port=0'
reject --set 'targets[1].name=second,targets[1].host=orders.apps.svc.cluster.local,targets[1].port=443'
standalone=$(render)
for needle in 'automountServiceAccountToken: false' 'concurrencyPolicy: Forbid' 'readOnlyRootFilesystem: true' 'runAsNonRoot: true' 'allowPrivilegeEscalation: false' 'type: RuntimeDefault'; do
  grep -Fq "$needle" <<<"$standalone"
done
if grep -Eq 'secretName|persistentVolumeClaim|kind: (Role|ClusterRole|Secret|ServiceAccount)' <<<"$standalone"; then exit 1; fi
full=$(render --set targetCAConfigMap=trusted-roots,networkPolicy.enabled=true,evidenceConfigMap=inventory)
for needle in '-target-ca-file' '-evidence-file' 'kind: NetworkPolicy'; do
  grep -Fq -- "$needle" <<<"$full"
done
echo "Chart checks passed"
