# shellcheck shell=bash
# Point the CLI at the API that "make run" starts, as the development
# operator. Source it from the repository root:
#
#   . scripts/dev-env.sh
#
# "make run" makes the certificates (scripts/dev-pki.sh, into .dev-pki/).
# The operator's roles are in policy/identities.json.
if [ ! -f .dev-pki/operator.pem ]; then
  echo "dev-env: no .dev-pki/operator.pem here; run make run (or make dev-pki) from the repository root" >&2
  return 1
fi
export DRAWBRIDGE_API_URL=https://localhost:8443
export DRAWBRIDGE_API_ID=spiffe://dev.drawbridge.internal/api
export DRAWBRIDGE_SVID_CERT="$PWD/.dev-pki/operator.pem"
export DRAWBRIDGE_SVID_KEY="$PWD/.dev-pki/operator-key.pem"
export DRAWBRIDGE_SVID_BUNDLE="$PWD/.dev-pki/bundle.pem"
unset DRAWBRIDGE_API_SERVER_NAME
