#!/usr/bin/env bash
# Switches the deploy gate between enforce and audit. Audit is the
# break-glass for what no waiver can cover (a known exploited
# vulnerability, a leaked secret) and the mode for rolling the gate out.
#
# In audit mode:
#   - the Drawbridge webhook admits pods it would deny, with a warning to
#     the deployer and audit annotations on the pod's audit event;
#   - its failurePolicy is Ignore, so even a broken gate cannot block;
#   - policy-controller warns instead of denying unsigned images. It still
#     refuses images referenced by tag.
#
# Who can run this: anyone allowed to patch the webhook Deployment in
# drawbridge-system, the ValidatingWebhookConfiguration and the
# ClusterImagePolicy, which here means cluster-admin. What it leaves: the
# reason, who and when as annotations on the webhook configuration, and
# every one of these changes in the API server's audit log.
#
#   scripts/gate-mode.sh audit "INC-123: KEV in base image, fix due Friday"
#   scripts/gate-mode.sh enforce "INC-123 closed"
set -euo pipefail

mode=${1:-}
reason=${2:-}
case "$mode" in
  audit) failure=Ignore; cip=warn ;;
  enforce) failure=Fail; cip=enforce ;;
  *) echo "usage: $0 audit|enforce REASON" >&2; exit 2 ;;
esac
if [[ -z "$reason" ]]; then
  echo "gate-mode: give a reason; it is recorded on the webhook configuration" >&2
  exit 2
fi

cluster=${CLUSTER:-drawbridge}
k() { kubectl --context "kind-$cluster" "$@"; }
who=$(k auth whoami -o jsonpath='{.status.userInfo.username}' 2>/dev/null || echo unknown)

# Loosen the failure policy first when relaxing, and tighten it last when
# enforcing, so no moment is stricter than either mode.
patch_failure() {
  k patch validatingwebhookconfiguration drawbridge-gate --type=json \
    -p "[{\"op\":\"replace\",\"path\":\"/webhooks/0/failurePolicy\",\"value\":\"$failure\"}]" >/dev/null
}
[[ "$mode" = audit ]] && patch_failure

current=$(k -n drawbridge-system get deployment drawbridge-webhook \
  -o jsonpath='{.spec.template.spec.containers[0].env[?(@.name=="DRAWBRIDGE_WEBHOOK_MODE")].value}')
old_pods=$(k -n drawbridge-system get pods -l app=drawbridge-webhook -o name)

k annotate validatingwebhookconfiguration drawbridge-gate --overwrite \
  "drawbridge.dev/mode=$mode" "drawbridge.dev/mode-reason=$reason" \
  "drawbridge.dev/mode-changed-by=$who" "drawbridge.dev/mode-changed-at=$(date -u +%Y-%m-%dT%H:%M:%SZ)" >/dev/null
k patch clusterimagepolicy drawbridge-ci-main --type=merge -p "{\"spec\":{\"mode\":\"$cip\"}}" >/dev/null
if [[ "$current" != "$mode" ]]; then
  k -n drawbridge-system set env deployment/drawbridge-webhook "DRAWBRIDGE_WEBHOOK_MODE=$mode" >/dev/null
  k -n drawbridge-system rollout status deployment/drawbridge-webhook --timeout=120s >/dev/null
  # The rollout is "complete" while the old pods still answer during their
  # preStop pause. Return only once they are gone, so the mode printed
  # below is the mode every request gets.
  # shellcheck disable=SC2086 # one pod name per word
  k -n drawbridge-system wait --for=delete $old_pods --timeout=90s >/dev/null 2>&1 || true
fi

[[ "$mode" = enforce ]] && patch_failure
echo "gate: $mode (failurePolicy $failure, signatures $cip), by $who: $reason"
