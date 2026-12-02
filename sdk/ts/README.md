# Fieldbench TypeScript SDK (`@fieldbench/sdk`)

Zero-dependency TypeScript/ESM SDK for Node.js 22+ and modern browsers.

## Features

- Complete TypeScript interfaces for `fb-core` JSON schemas (`BusDatabase`, `MessageDef`, `SignalDef`, `MessageBitLayout`, `LintFinding`, `SchedulabilityRow`, `BusFrame`, `DecodedFrame`, `AssertionSuiteReport`, `ViolationInterval`, `TraceDiffReport`, `DiagExchange`, `LicenseStatus`).
- `FieldbenchHubClient` using standard `fetch` (Node 22 and browser compatible).
- `StlSuiteBuilder` fluent builder generating valid `.fbt` and JSON STL assertion suites.

## Usage

```ts
import { FieldbenchHubClient, StlSuiteBuilder } from "@fieldbench/sdk";

const suite = new StlSuiteBuilder("EV-600 Safety")
  .always("BMS_PackStatus.PackTemp <= 60.0", {
    name: "Thermal Ceiling",
    unit: "°C",
    severity: "critical",
  })
  .latency("Chassis_Pedals.BrakePedal > 0.2", "Chassis_Lights.BrakeLight == 1", {
    withinMs: 50,
    name: "Brake Light Activation",
  })
  .toFbt();

const hub = new FieldbenchHubClient({ baseUrl: "http://127.0.0.1:8080" });
await hub.login("hil@example.com", "secret");
const report = await hub.runAssert("proj_ev600", "trace_01", suite);
console.log(`passed=${report.passed} failed=${report.failed}`);
```

## Running Tests

```bash
node --test sdk/ts/tests/sdk.test.mjs
```
