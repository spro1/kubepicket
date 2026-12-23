#!/usr/bin/env bash
# End-to-end check on a throwaway kind cluster: the default install must be quiet, the demo must
# produce the expected paths, and pod and remote mode must work from inside the cluster.
# Uses its own kubeconfig; your ~/.kube/config is not touched.
set -euo pipefail
cd "$(dirname "$0")/.."
NAME=${KIND_CLUSTER:-kubepicket-e2e}
export KUBECONFIG=$(mktemp -d)/kubeconfig
K=./bin/kubepicket
ARCH=$(go env GOARCH)
fail() { echo "FAIL: $*" >&2; exit 1; }
cleanup() { [ -n "${KEEP:-}" ] || kind delete cluster --name "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

go build -o bin/kubepicket ./cmd/kubepicket
GOOS=linux GOARCH=$ARCH CGO_ENABLED=0 go build -ldflags "-s -w" -o bin/kubepicket-linux ./cmd/kubepicket
kind create cluster --name "$NAME" --config demo/kind.yaml ${KIND_IMAGE:+--image "$KIND_IMAGE"} --wait 240s >/dev/null 2>&1
echo "== $(kubectl version -o json | grep -m1 -A8 serverVersion | grep gitVersion | tr -d ' ",')"
kubectl apply -f deploy/clusterrole.yaml >/dev/null

echo "== default install: no unsuppressed high finding, no path"
# C07 and C13 are skipped: a CVE in the cluster's own version, or in the CoreDNS and etcd it ships, is a true finding, not a false positive.
$K scan --include-secrets --skip C07,C13 --fail-on high --format json -o /tmp/kp-default.json || fail "default install has high findings"
grep -q '"paths": \[\]' /tmp/kp-default.json || fail "default install has paths"

echo "== demo: expected paths"
kubectl apply -f demo/vulnerable.yaml >/dev/null
kubectl wait --for=condition=Ready pod --all -A --timeout=180s >/dev/null
set +e; $K scan --include-secrets --skip C07,C13 --fail-on high > /tmp/kp-demo.txt; code=$?; set -e
[ "$code" = 1 ] || fail "demo scan exit code $code, want 1"
for want in "ServiceAccount ci/ci-bot → cluster-admin" "User system:anonymous → cluster-admin" "Deployment shop/web → cluster-admin" \
            "Pod ops/backup-0 → cluster-admin" "TOKEN_OF (R12)" "Namespace monitoring"; do
  grep -qF "$want" /tmp/kp-demo.txt || { cat /tmp/kp-demo.txt; fail "demo output lacks: $want"; }
done

echo "== least privilege: the shipped ClusterRole is enough"
kubectl create sa kubepicket -n default >/dev/null
kubectl create clusterrolebinding kubepicket --clusterrole=kubepicket --serviceaccount=default:kubepicket >/dev/null
kubectl create rolebinding kubepicket-kubelet-config -n kube-system --role=kubepicket-kubelet-config --serviceaccount=default:kubepicket >/dev/null
LP=$(dirname "$KUBECONFIG")/least.kubeconfig
kubectl config view --minify --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > "$LP.ca"
SERVER=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
TOKEN=$(kubectl create token kubepicket -n default)
KUBECONFIG=$LP kubectl config set-cluster c --server="$SERVER" --certificate-authority="$LP.ca" --embed-certs >/dev/null
KUBECONFIG=$LP kubectl config set-credentials u --token="$TOKEN" >/dev/null
KUBECONFIG=$LP kubectl config set-context c --cluster=c --user=u >/dev/null
KUBECONFIG=$LP kubectl config use-context c >/dev/null
$K scan --kubeconfig "$LP" --skip C07,C13 --format json -o /tmp/kp-least.json || fail "scan with the minimal ClusterRole failed"
# Without --include-secrets R12 is the only check that cannot be answered; nothing else may be UNKNOWN.
unknown=$(grep -B3 '"status": "UNKNOWN"' /tmp/kp-least.json | grep '"check"' | tr -d ' ,\n')
[ "$unknown" = '"check":"R12"' ] || fail "minimal ClusterRole leaves checks UNKNOWN: $unknown"

echo "== --node-configz: live kubelet configuration of every node"
$K collect --node-configz -o /tmp/kp-configz.json 2>/dev/null
[ "$(grep -c '"name": "kubelet"' /tmp/kp-configz.json)" = 2 ] || fail "expected one kubelet component per node"
grep -A1 '"name": "kubelet"' /tmp/kp-configz.json | grep -q 'control-plane' || fail "kubelet component is not tied to its node"
set +e; $K scan --kubeconfig "$LP" --node-configz >/dev/null 2>&1; code=$?; set -e
[ "$code" = 2 ] || fail "--node-configz must refuse to run without nodes/proxy (exit $code)"

echo "== pod mode and remote mode from inside the cluster"
kubectl run foothold -n shop --image=busybox:1.36 --overrides='{"spec":{"serviceAccountName":"web"}}' --command -- sleep 3600 >/dev/null
kubectl wait --for=condition=Ready pod/foothold -n shop --timeout=180s >/dev/null
kubectl cp bin/kubepicket-linux shop/foothold:/tmp/kubepicket >/dev/null
kubectl exec -n shop foothold -- /tmp/kubepicket scan --pod --namespaces ops > /tmp/kp-pod.txt
grep -q "R05" /tmp/kp-pod.txt || { cat /tmp/kp-pod.txt; fail "pod mode did not report the exec permission"; }
CP=$(kubectl get node -l node-role.kubernetes.io/control-plane -o jsonpath='{.items[0].status.addresses[0].address}')
kubectl exec -n shop foothold -- /tmp/kubepicket scan --remote "$CP" --yes --active > /tmp/kp-remote.txt
grep -q "C01" /tmp/kp-remote.txt || { cat /tmp/kp-remote.txt; fail "remote --active did not confirm anonymous API access"; }
echo "PASS"
