# API Sentinel user guide

API Sentinel gives API owners and security teams a single place to inventory endpoints, understand how they are used, and respond to suspicious activity. The gateway runs in front of an HTTP JSON service. It combines the service's API definitions and deployment configuration with traffic observations, then records evidence for each finding.

## What it helps with

| Problem | How API Sentinel helps |
| --- | --- |
| An endpoint serves traffic but is missing from the OpenAPI spec | Labels the endpoint **shadow**, shows where it was observed, and creates an API9 finding. |
| A retired endpoint is still reachable | Labels the endpoint **zombie** when retirement metadata and traffic evidence agree. |
| A valid identity uses an endpoint in an unusual way | Compares request volume, timing, object breadth, and route transitions with recent identity and endpoint baselines. |
| An upstream response includes unexpected sensitive fields | Records data categories without keeping the field values. An enabled response contract can suppress the response before it reaches the client. |
| A security operator needs to act without blocking an entire API | Scopes actions to identity, endpoint, and release. The operator can inspect the evidence and roll back a policy or allow the identity temporarily. |
| A reviewer needs reproducible evidence | Exports runtime records and can score a labeled corpus for inventory recall, detection precision, and benign outcomes. |

## 1. Open the website

Install Node.js 22.13 or newer. Install Ruby for YAML imports and `unzip` for APK imports. The project has no npm dependencies.

```sh
npm start
```

Open [API Sentinel](http://127.0.0.1:8080/). The welcome page connects the public project overview, the evidence page, and the operator console. On the bundled estate, click **Operator console**, then **Run sample traffic**. The gateway sends five ordinary requests through the bundled service. The export route becomes a shadow API, and the v1 account route becomes a zombie API.

## 2. Review inventory and findings

1. Open **API inventory**. Search by route, owner, authentication, exposure, dependency, or evidence source. Filter by a classification such as shadow or zombie.
2. Inspect the route's source files, assigned owner, first and last observation timestamps in the evidence export, and detected request and response data categories.
3. Use the dependency graph to see which upstream services the routes depend on.
4. Open **Findings** to see severity, the applicable OWASP API Security Top 10 category, and the evidence behind each decision.

A route may carry several labels. For example, a deprecated API can still be documented and reachable. Metadata that cannot be established from the inputs appears as unknown or unassigned.

## 3. Apply and review a runtime action

The gateway can observe, alert, challenge, rate-limit, or block. **Enforcement** shows active policies, scope, expiry, the HTTP decision log, and operator activity. Use **Allow for 5 min** for a temporary identity override or **Rollback** to undo the latest action. A challenge can receive a one-time clearance from the operator. The client presents it in the `X-Sentinel-Clearance` header.

Start with observe-only mode when connecting a new service. Review representative benign traffic, identity attribution, and policy outcomes in staging before enabling automated enforcement.

## 4. Connect an authorized service

Prepare a local directory with the service's supported artifacts, such as OpenAPI JSON or YAML, route sources, gateway manifests, ingress definitions, serverless configuration, and APK files. The gateway only reads the supplied files. It does not probe the hosts extracted from those files.

For a local service listening on port 9000, run the following command after replacing the estate path.

```sh
SENTINEL_UPSTREAM=http://127.0.0.1:9000 \\
SENTINEL_ESTATE=/path/to/estate \\
SENTINEL_DB=./staging.sqlite \\
ENFORCE=0 \\
npm start
```

Set `SENTINEL_API_PREFIXES` if the service uses route roots other than `/api`. Use OAuth introspection or the static identity file to associate traffic with verified identities. Applications can supply trusted ownership, authentication, and upstream validation signals through the documented adapter. The upstream service remains responsible for its authorization checks.

For an HTTPS deployment, follow the [deployment runbook](README.md#deploy-the-https-gateway). It covers operator sign-in, environment settings, storage, readiness, and the systemd service.

## 5. Collect and share evidence

- Use **Export evidence** in the console for the current inventory, findings, decision log, gateway overhead, and policy audit. Share authorized records only.
- Open **Evaluation** and upload or paste a sanitized, labeled JSON corpus. Use **Get corpus template** for the expected structure, then **Export report** after scoring.
- Use `npm run evaluate -- /path/to/corpus.json /path/to/estate` for larger corpora. Use `npm run benchmark -- 100` to compare warmed direct and proxied requests on the built-in workload.
- Use the public **Evidence** page when sharing the project. It contains reproducible bundled results and does not expose the private console's live records.

The bundled results establish local behavior. Final challenge results depend on the organizer's estate and labeled traces. Real deployment results depend on the target API, identity provider, and staging traffic.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| The port is already in use | Run `PORT=8081 npm start` and open the new local address. |
| The console requires sign-in | In production mode, sign in with the configured operator key. The deployment stores its digest. |
| The inventory shows a parsing error | Check the file listed by **Rescan sources** and confirm Ruby and unzip are installed when required. |
| A route has no identity or owner | Configure verified identity, and provide an owner in the imported manifest or OpenAPI metadata. |
| An evaluation is rejected | Check the template for allowed signal names, pseudonymous aliases, ordered timestamps, and normalized route strings. |
