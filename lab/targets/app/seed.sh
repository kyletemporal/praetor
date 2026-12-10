#!/bin/sh
# Builds the lab app target for the TruffleHog secrets scan (repo:praetor/lab-app).
#
# The "leaked" credentials are generated HERE, at lab bring-up, from /dev/urandom. They have
# realistic formats so TruffleHog's detectors match, but they are random and belong to no
# account. Nothing secret-shaped is committed to the repo: that keeps GitHub push protection and
# secret scanners quiet, and nobody can mistake a committed fixture for a real leak.
#
# Usage (from the iac-seed service): sh seed.sh <seed-dir> <out-dir>
set -eu
SEED="$1"
OUT="$2"

rand() { tr -dc "$1" </dev/urandom | head -c "$2"; }
# Random parts use consonants + digits only: TruffleHog discards matches containing common
# words, and vowel-free strings can't spell one, so every planted secret is detected.
C='BCDFGHJKLMNPQRSTVWXZbcdfghjklmnpqrstvwxz0-9'

rm -rf "${OUT:?}"/* "${OUT:?}"/.[!.]* 2>/dev/null || true
cp -a "$SEED/src" "$OUT/src"
cp "$SEED/README.md" "$OUT/README.md"
mkdir -p "$OUT/config" "$OUT/deploy"

# 1. Cloud credentials in a committed .env (the classic leak)
cat >"$OUT/config/production.env" <<EOF
APP_ENV=production
AWS_REGION=us-east-1
AWS_ACCESS_KEY_ID=AKIA$(rand 'BCDFGHJKLMNPQRSTVWXZ2-7' 16)
AWS_SECRET_ACCESS_KEY=$(rand "$C/+" 40)
EOF

# 2. Tokens hard-coded in application source
cat >"$OUT/src/integrations.py" <<EOF
"""Third-party integrations. TODO: move these to the secrets manager before launch."""

GITHUB_TOKEN = "ghp_$(rand "$C" 36)"
SLACK_BOT_TOKEN = "xoxb-$(rand '0-9' 12)-$(rand '0-9' 13)-$(rand "$C" 24)"
EOF

# 3. A payment key pasted into a deploy script
cat >"$OUT/deploy/release.sh" <<EOF
#!/bin/sh
# Smoke-test the payments endpoint after deploy.
export STRIPE_API_KEY="sk_live_$(rand "$C" 99)"
curl -fsS https://payments.internal.example/health
EOF

chmod -R a+rX "$OUT"
echo "lab-app seeded with freshly generated FAKE secrets"
