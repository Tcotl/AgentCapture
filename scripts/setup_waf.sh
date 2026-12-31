#!/usr/bin/env bash
# One-click WAF onboarding wrapper around scripts/waf_onboard.py.
# Usage: ./scripts/setup_waf.sh --adapter <safeline|samwaf|btwaf|uuwaf|sangfor_ad|sangfor_af|modsecurity|coraza|bunkerweb|crowdsec|generic> [options]
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec python3 "$ROOT/scripts/waf_onboard.py" "$@"
