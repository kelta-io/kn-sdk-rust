# kn-conformance

The module conformance kit (kn-dev spec p4/10 C27–C31). It plays the Kelta Next platform against
a module under test, in any language, and writes a JSON report (`conformance-report.v1`).

```bash
# Every check against a running module.
kn-conformance run \
  --manifest http://module:8080/kn-module.json \
  --target http://module:8080 \
  --issuer http://kit:9000/api/modules --listen 0.0.0.0:9000 \
  --fixtures kn-conformance.json --report report.json

# A native module: calls are signed for kn-native://<id> and carry no token; the module reads
# GET /internal/modules/module-call-jwks behind the token in the file.
kn-conformance run --native acme-native --internal-token-file ./internal-token …

# The static checks only, on a version directory or URL: no module runs.
kn-conformance version ./out
```

- The module trusts `--issuer`; the kit serves that issuer's JWKS and a recording platform API at
  `--listen`. Keys are generated at start and never written.
- An http module first gets the `installed` notice of a fresh install. Then each check runs in
  `checks::CALLS`' order; a check the version does not need is `skipped`.
- `--only <id>…` and `--skip <id>…` select checks (ids in `src/checks.rs`). `--wait-seconds`
  retries the manifest while the module starts.
- Fixtures (`conformance-fixtures.v1`, C29) give inputs: per action, job, subscription, port
  operation and route, plus `settings` and `credentials`. A fixture for a key the version does not
  declare is a usage error.
- A `public` route's fixture may say how to sign its request (`sign`): `hmac-sha256-hex` or
  `hmac-sha256-base64` over `body` or `timestamp.body`, sent as `sha256=…` or `t=…,sha256=…`; or
  `stripe-v1`, Stripe's own webhook signature, `t=<now>,v1=<hex HMAC-SHA256 of "<t>.<body>">`
  (payload `timestamp.body`). The module reads the same test secret through a fixture credential.
- Every route call's signed claim carries `route.ui` (the tenant's shell base) and, when the
  fixtures give `settings`, `route.settings`. `route.ui-claim` fails a module that refuses a route
  claim with members it does not know.
- An acting route's call (`actsFor: "caller"`, kn-dev spec p5/01 C1) carries `route.actsFor` and
  a `Kn-Access-Token` its `ath` binds, standing for the caller's delegated token.
  `route.acts-for` fails a module that serves a required `http` route's call whose claim's
  `actsFor` differs from the route's declaration, either way, or refuses its own route's call.
- A route that declares `principal: true` (kn-dev spec p5/01 C22) also carries the install's
  principal token in `Kn-Principal-Token`, bound by `pth`. `route.principal-token` fails a module
  that refuses such a call; `route.principal-token-binding` fails one that serves a call whose
  `Kn-Principal-Token` does not match `pth`, one with `pth` and no header, or one with the header
  and no `pth`; `route.principal-token-undeclared` fails one that serves `pth` on a required `http`
  route that does not declare `principal` (acting or not), or a `principal` route's call without
  `pth`. A version without a `principal` route skips the first two.
- One terminal line per check. Exit `0` every selected check passed, `1` one failed or erred, `2` a
  usage error. A report's `detail` never holds a body, a header value, a token, a key or a secret.

The image: `docker build -f crates/kn-conformance/Dockerfile .` from the repository root. kn-dev's
`module-conformance.yml` runs it beside a module's image.
