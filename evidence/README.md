# API Sentinel evidence

[Bundled evaluation](bundled-evaluation.json) records repeatable results from the included estate and synthetic telemetry. The inventory evaluation contains two classification targets. The behavior evaluation contains seven labeled scenarios and four benign events.

For final challenge scoring, attach the report generated from the organizer's estate and labeled telemetry. Use the evaluator CLI or the authenticated website evaluation screen. Export the runtime evidence from the same evaluation environment and record latency against a direct baseline. Keep these reports labeled by environment and workload.

The public project page reports the prior 100-pair loopback benchmark. Reproduce the methodology with `npm run benchmark -- 100` and record new measurements separately. The command starts an isolated sample service and gateway on temporary local ports.

The deployment guide and the browser controls are documented in the [main README](../README.md).
