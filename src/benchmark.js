import { once } from 'node:events';
import { performance } from 'node:perf_hooks';
import { createSampleService } from './service.js';
import { start } from './server.js';

const requests = Number(process.argv[2] ?? 100);
if (!Number.isInteger(requests) || requests < 1 || requests > 5000) {
  throw new Error('Provide a sample count between 1 and 5000');
}
const serviceCredential = 'benchmark-fixture';
const service = createSampleService(serviceCredential, new Map());
service.listen(0, '127.0.0.1');
await once(service, 'listening');
const upstream = 'http://127.0.0.1:' + service.address().port;
const path = '/api/v2/catalog';
let gateway;
try {
  gateway = await start({ port: 0, file: ':memory:', upstream, adapterSecret: serviceCredential, enforce: false });
  const direct = () => measure(upstream + path, { 'x-sentinel-service': serviceCredential });
  const proxy = () => measure(gateway.base + path);
  for (let i = 0; i < 12; i++) {
    await direct();
    await proxy();
  }
  const baseline = [];
  const throughGateway = [];
  for (let i = 0; i < requests; i++) {
    if (i % 2) {
      throughGateway.push(await proxy());
      baseline.push(await direct());
    } else {
      baseline.push(await direct());
      throughGateway.push(await proxy());
    }
  }
  const added = throughGateway.map((elapsed, index) => elapsed - baseline[index]);
  console.log(JSON.stringify({
    scope: 'Sequential warmed requests to the bundled catalog over loopback',
    samplesPerPath: requests, unit: 'milliseconds',
    direct: percentiles(baseline), gateway: percentiles(throughGateway), pairedAdded: percentiles(added)
  }, null, 2));
} finally {
  if (gateway) await gateway.close();
  await new Promise(resolve => service.close(resolve));
}

async function measure(url, headers) {
  const started = performance.now();
  const response = await fetch(url, { headers });
  await response.arrayBuffer();
  if (response.status !== 200) throw new Error('Catalog request failed with status ' + response.status);
  return performance.now() - started;
}

function percentiles(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const at = fraction => Number(sorted[Math.ceil(sorted.length * fraction) - 1].toFixed(3));
  return { p50: at(.5), p95: at(.95), p99: at(.99) };
}
