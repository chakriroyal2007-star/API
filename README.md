# API Sentinel

API Sentinel is an inline API security gateway and discovery console built for PS-03, API Discovery and Runtime Abuse Defence. It reconciles static and runtime evidence into an API inventory, learns traffic patterns, applies scoped policies, and exports evidence for review. Run it with the bundled estate or connect it to an authorized HTTP JSON service.

[User guide](USER_GUIDE.md) · [Evidence](evidence/README.md) · [Deployment](#deploy-the-https-gateway)

## Run the demo

Prerequisites are Node.js 22.13 or newer, Ruby with its YAML standard library for YAML discovery, and `unzip` for APK discovery. The project has no npm dependencies.

```sh
npm start
```

Open [the console](http://127.0.0.1:8080/console) and select **Run sample traffic**. Five normal requests pass through the proxy and establish reachability for the undocumented export endpoint and the retired v1 account endpoint. **API inventory** shows source evidence, request/response data categories, owner, authentication, exposure, and upstream relationships. **Enforcement** shows the decision log and active controls. **Evaluation** shows the separate synthetic scenario results. Use `PORT=8081 npm start` to change the console port or `ENFORCE=0 npm start` to run in observe-only mode.

```sh
npm test
npm run evaluate
```

The integration test needs permission to bind localhost ports. It verifies discovery from the sample estate and actual HTTP traffic, a gateway block, and restored access after rollback. The evaluation CLI reports counts and evidence as JSON. Its sample corpus includes two inventory targets, seven labeled scenario traces, and four benign events.

## Architecture

| Component | Implementation |
| --- | --- |
| Discovery | Imports literal JavaScript/TypeScript/Python/Go routes supported by the extractors, OpenAPI JSON/YAML, gateway manifests, Kubernetes Ingress, Serverless HTTP events, URL strings in APK archives, and successful reachability observations. |
| Inventory | Reconciles methods and normalized templates and preserves source provenance. Applies documented, shadow, zombie, deprecated, internal, partner, and outbound labels. Route metadata comes from imported sources or verified observations. Unknown metadata remains visible as unknown. |
| Behavior | Tracks recent volume, arrival cadence, object history, and preceding routes by pseudonymous identity, route, and release. An endpoint profile provides a cold-start volume reference once observations are available. |
| Evidence | Maps ownership, role, excessive exposure, sensitive-flow behavior, authentication failures, and upstream schema signals to OWASP categories. Sequence findings compare a request's preceding route with the identity's learned transitions. |
| Enforcement | Observes, alerts, challenges, rate-limits, or blocks. Automated policies scope by identity, route, and release and expire after one or two minutes. The operator can allow for five minutes, roll back one step, or issue a one-time clearance for an active challenge. Clients present clearance in `X-Sentinel-Clearance`. |
| Telemetry | SQLite stores pseudonyms, route templates, categorical data tags, policy state, and bounded logs. The dashboard reports p95 gateway processing time over up to 500 decisions, excluding time waiting for the upstream response and the final decision log append. |

Discovery scans the local `estate/` directory at startup, every minute, and on demand. Set `SENTINEL_ESTATE=/path/to/local/estate` to import another local directory. The expected gateway manifest shape is illustrated by [estate/gateway.json](estate/gateway.json). Inventory import never initiates traffic to discovered hosts. Unknown path components observed at runtime are pseudonymized.

## Scope and integration

The gateway binds to loopback. The sample challenge is operator-mediated. Anonymous requests are grouped by connection source where there is no verified identity. The dashboard session assumes the local machine is trusted.

Source and APK discovery use bounded static extraction. The included APK archive is a synthetic discovery fixture. Runtime inspection understands JSON field and format indicators. Data tags carry categories such as account-number and PAN-like without retaining the original values. Staged identity enforcement triggered by a response applies to subsequent requests. The optional response contract can also suppress the triggering response. The supplied scenarios exercise the detector through synthetic telemetry and do not reproduce attacks against a vulnerable application.

Organizer scoring requires the organizer's development and held-out estates, expected inventory, and labeled traces. Results from the bundled evaluation apply to the sample corpus.

## Connect another local service

Set `SENTINEL_UPSTREAM` to a separate service listening on an explicit `http://127.0.0.1:<port>` origin. Its instrumented endpoints must reside under `/api/`. Give that service its own inventory manifests and select them with `SENTINEL_ESTATE`. Set `SENTINEL_DB` to a separate SQLite file when switching estates.

```sh
SENTINEL_UPSTREAM=http://127.0.0.1:9000 \
SENTINEL_ESTATE=./estate \
SENTINEL_DB=./local-service.sqlite \
npm start
```

The proxy forwards the HTTP method, path, query, request body, content type, and authorization header. The upstream remains responsible for authorization. The gateway never follows upstream redirects.

For identity-specific policies, set `SENTINEL_IDENTITIES` to a JSON file containing an array of objects with `tokenDigest`, `subject`, and `role`. Each digest is the lowercase SHA-256 hex digest of the high-entropy bearer token without the `Bearer ` prefix. Gateway identities are pseudonymized before persistence. Unrecognized credentials are grouped by connection source at the gateway and still go to the upstream for verification.

An optional adapter can send trusted observations. Set `SENTINEL_ADAPTER_SECRET` to the same secret configured in the service. The gateway sends `X-Sentinel-Service` to the fixed upstream. The adapter checks it before returning `X-Sentinel-Signal` with one of `object-mismatch`, `auth-failed`, or `upstream-invalid` based on the service's own security checks. The gateway consumes the signal privately.

## Score supplied telemetry

Export a JSON corpus with a `cases` array. Each case has `expected`, an array of expected finding kinds, and `events`, an array ordered by epoch milliseconds. Cases run with fresh models. Include any prior baseline events in the same case. An empty expected array marks a benign case. Supply synthetic aliases for identities, sources, objects, releases, and accounts. Use sanitized method and route templates.

```json
{
  "cases": [
    {
      "expected": ["object"],
      "events": [
        {
          "at": 1767225600000,
          "identity": "s-example-client",
          "route": "GET /api/v2/accounts/{}",
          "object": "s-example-object",
          "objectMismatch": true
        }
      ]
    }
  ]
}
```

```sh
npm run evaluate -- ./corpus.json
```

The report gives recall, precision, benign case outcomes, and missing or unexpected finding categories per case. Supported categories are `object`, `object-breadth`, `role`, `exposure`, `upstream`, `credential`, `flow`, and `sequence`. Event flags are `success`, `flow`, `watchObjectBreadth`, `objectMismatch`, `roleMismatch`, `upstreamInvalid`, and `authFailed`. An `exposure` array can contain `aadhaar-like`, `pan-like`, `account-number`, or `card-like`.

## Deploy the HTTPS gateway

Use the [Linux systemd unit](deploy/api-sentinel.service) and [environment template](deploy/gateway.env.example) as the single-instance deployment. Install Node.js 22.13 or newer, Ruby, and unzip. Place the application under `/opt/api-sentinel` and create the dedicated `api-sentinel` service user and group. Ensure the executable path in the unit matches your Node installation. Install the unit under `/etc/systemd/system/` and put the configured environment at `/etc/api-sentinel/gateway.env`.

1. Set the exact public HTTPS origin and port. Install the certificate and key readable by the service user. Use a certificate trusted by the clients. The listener defaults to loopback. For an external bind, restrict access to the intended network at the host or infrastructure boundary.
2. Set a fixed upstream origin and import the service's manifests. Production accepts an HTTPS upstream or a port-specific HTTP loopback service. Node verifies HTTPS upstream certificates using its trust configuration.
3. Generate a random 256-bit operator key, keep it in your password manager, and place its SHA-256 hex digest in `SENTINEL_OPERATOR_DIGEST`. For example, `openssl rand -hex 32` generates a key. Hash the exact characters without a trailing newline. The console prompts for this key and issues an eight-hour secure session. Keep the environment file accessible only to the deployment administrator and service manager. Restart the service to clear operator sessions after a key rotation.
4. Start the unit with `systemctl daemon-reload` and `systemctl enable --now api-sentinel`. Check `/healthz` for liveness and `/readyz` for local storage and discovery readiness. Check the upstream separately. The gateway exits on startup configuration errors and drains active requests on shutdown.
5. Begin with `ENFORCE=0`. Send representative authorized traffic through staging, inspect the gateway decision log, and compare the normalized estate against known routes. Enable automated action once expected clients, identities, and flows have been validated.
6. Keep the database on a local persistent disk. Keep consistent backups using SQLite's backup tooling or a stopped service. Restore and verify the inventory and policy state before putting restored traffic through the gateway.

This deployment targets a single replica and bounded HTTP JSON APIs. The proxy buffers request bodies up to 256 KiB and upstream responses up to 4 MiB. Set `SENTINEL_API_PREFIXES` to comma-separated prefixes such as `/api,/services` for estates that use multiple path roots. The operator key is shared for the single operator role. Browser uploads, streaming APIs, websockets, per-operator SSO/RBAC, and synchronized enforcement across replicas require additional integration. An estate deployment also depends on a DNS name, TLS material, target upstreams, verified identity mappings, and representative staging traces.

### Use a real identity provider

Configure the five `SENTINEL_INTROSPECTION_*` and `SENTINEL_TOKEN_*` settings shown in the deployment template. The introspection endpoint accepts confidential OAuth client credentials with HTTP Basic authentication. Configure it to return `active`, `sub`, `aud`, `iss`, and `exp`, plus a `roles` array if the estate uses role evidence. The gateway validates those claims and uses a pseudonymous subject. It does not cache tokens or their claims. Use either introspection or the static identity file. Mark gateway manifest routes that require a verified identity with `"requireIdentity": true`. An unavailable identity provider yields HTTP 503 for requests whose identity lookup failed. Upstream application authorization still applies.

Protocol reference: [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662.html).

### Score discovery and behavior together

Add an `inventory` object beside `cases`. Its `observations` are method and route template strings from an authorized traffic export. Its `expected` array contains objects with `route` and `label` fields from the scoring key. Labels are `shadow` and `zombie`. Only imported artifacts and observations enter discovery. Expected labels are used to score the resulting inventory. The report includes inventory precision and recall, missing and unexpected classifications, and import errors.

```sh
npm run evaluate -- ./estate/evaluation.json ./estate
npm run evaluate -- /path/to/sanitized-corpus.json /path/to/authorized-estate
```

The evaluator does not generate network traffic. Convert the organizer's export to the documented schema once its format is available. Routes receive an API9 finding in the live dashboard when first observed as shadow or zombie, with the reason and inventory provenance available in the console.

### Suppress out-of-contract sensitive responses

For a route that should enforce a data contract, add `"protectResponse": true` and a `responseFields` array to its gateway manifest. Use dotted paths such as `"customer.accountNumber"` for nested fields. A listed parent permits its subtree. An empty array permits no detected sensitive categories. With enforcement enabled, the gateway suppresses the triggering response when it contains a detected sensitive category outside the contract, logs the decision and evidence, and returns HTTP 502. Observe-only mode records the finding and forwards the response. This control inspects supported JSON data indicators.

### Measure added gateway latency

Run `npm run benchmark -- 100` on a machine that can bind localhost ports. The command warms connections to the bundled catalog service, alternates direct and proxied requests, reads the full response, and reports p50, p95, and p99 for each path and their paired differences. These measurements represent sequential local HTTP traffic in observe-only mode. Use representative workloads and the same direct-versus-gateway comparison in staging for deployment numbers.

Production refuses to start with an invalid estate import. If a subsequent scan finds malformed files, the gateway keeps the last valid configuration and marks readiness degraded until the import succeeds.

## Reviewer website and final evidence

- **Operator console** at `/console`. Use **API inventory** to search routes and filter classifications. Use **Findings** to search evidence or filter by OWASP category. **Enforcement** provides the active policy controls and audit trail.
- **Evaluation** accepts a sanitized JSON corpus up to 2 MiB and scores it against the configured estate. Use the CLI for larger corpora. The website offers a template and a downloadable scorecard. Uploaded corpus contents are evaluated in memory. The evaluator does not generate network traffic.
- **Export evidence** downloads a runtime JSON snapshot with the estate scope, timestamp, inventory evidence, bounded decisions and findings, gateway overhead, policy state, and audit entries. Include the runtime evidence, the labeled scorecard, and representative benchmark results in the final review. Review disclosure permissions before distributing estate evidence.
- **Welcome and project details** at `/`. **Public evidence** at `/evidence`. It shows the architecture and verified local results without exposing the operator console's records. To enable recruiter contact, set `SENTINEL_PUBLIC_AUTHOR`, `SENTINEL_PUBLIC_EMAIL`, and optionally `SENTINEL_PUBLIC_REPOSITORY` to details you want to publish. Keep live estate evidence off the public website.

### Coverage and remaining evaluation

- **Discovery** reconciles supported sources, resolves OpenAPI server base paths, and distinguishes literal routes from object templates. Gateway observations supply first and last seen timestamps without retaining raw identifiers. Ownership, authentication, and exposure are shown when signaled by a supported source or verified at runtime.
- **Behavior** uses release-scoped baselines. For an identity-bound endpoint where legitimate users typically access few objects, enable `"watchObjectBreadth": true` on its manifest route. The gateway can then flag an unexpected burst of distinct objects for verified identities. This finding stays alert-only. Ownership and upstream validation signals come from the trusted service adapter.
- **Enforcement and evidence** include reversible scoped actions, response contracts, runtime decisions, review exports, and the direct-versus-gateway benchmark. A representatively configured staging service is required to measure the real impact of automatic enforcement.
- **Final scoring** requires the organizer's estate and trace format. The bundled fixtures can establish reproducibility, while organizer data establishes recall, false positives, and performance for scoring.
