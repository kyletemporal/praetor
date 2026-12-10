# lab-app: secrets-scan target (`repo:praetor/lab-app`)

A tiny app that leaks credentials the usual ways: a committed `.env`, tokens in source, a key in
a deploy script. The `trufflehog_secrets` tool scans it.

**Nothing secret-shaped is committed here.** `seed.sh` generates random, realistic-format FAKE
credentials (AWS, GitHub, Slack, Stripe) into the `praetor-lab-app` volume at lab start-up (the
`iac-seed` service). They belong to no account. PRAETOR runs TruffleHog with
`--no-verification` and no network, so they are never sent anywhere.
