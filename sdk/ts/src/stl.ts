/**
 * Fluent TypeScript builder for Fieldbench `.fbt` Signal Temporal Logic (STL/MTL) suites.
 */

import type { AssertionSpec, AssertionSuite } from "./types.ts";

export type EdgeKind = "rise" | "fall" | "level";

export interface AssertionMeta {
  name: string;
  description?: string;
  unit?: string;
  severity?: string;
}

export interface TemporalAssertionOptions extends AssertionMeta {
  interval?: readonly [string, string];
}

export interface LatencyOptions {
  withinMs: number;
  minMs?: number;
  name?: string;
  edge?: EdgeKind;
  description?: string;
  unit?: string;
  severity?: string;
}

export interface BoundsOptions extends AssertionMeta {
  lo?: number;
  hi?: number;
}

function escapeFbtStr(input: string): string {
  return input
    .replaceAll("\\", "\\\\")
    .replaceAll('"', '\\"')
    .replaceAll("\n", "\\n")
    .replaceAll("\r", "\\r")
    .replaceAll("\t", "\\t");
}

function formatMs(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) {
    throw new RangeError(`duration must be a non-negative finite number, got ${ms}`);
  }
  return Number.isInteger(ms) ? `${ms}ms` : `${ms}ms`;
}

function formatInterval(interval?: readonly [string, string]): string {
  if (!interval) {
    return "";
  }
  const [start, end] = interval;
  if (!start.trim() || !end.trim()) {
    throw new RangeError("temporal interval bounds cannot be empty");
  }
  return `[${start.trim()}, ${end.trim()}]`;
}

function formatCanId(canId: number): string {
  if (!Number.isInteger(canId) || canId < 0 || canId > 0x1fff_ffff) {
    throw new RangeError(`CAN ID out of 29-bit range: ${canId}`);
  }
  return `0x${canId.toString(16).toUpperCase()}`;
}

export class StlSuiteBuilder {
  private readonly suiteName: string;
  private suiteDescription: string;
  private readonly specs: AssertionSpec[] = [];

  constructor(name: string, description = "") {
    if (!name.trim()) {
      throw new RangeError("suite name cannot be empty");
    }
    this.suiteName = name;
    this.suiteDescription = description;
  }

  describe(description: string): this {
    this.suiteDescription = description;
    return this;
  }

  raw(formula: string, meta: AssertionMeta): this {
    if (!meta.name.trim()) {
      throw new RangeError("assertion name cannot be empty");
    }
    const cleaned = formula.trim();
    if (!cleaned) {
      throw new RangeError(`assertion '${meta.name}' formula cannot be empty`);
    }
    const spec: AssertionSpec = {
      name: meta.name,
      formula: cleaned,
      description: meta.description ?? "",
    };
    if (meta.unit !== undefined) {
      spec.unit = meta.unit;
    }
    if (meta.severity !== undefined) {
      spec.severity = meta.severity;
    }
    this.specs.push(spec);
    return this;
  }

  always(expr: string, options: TemporalAssertionOptions): this {
    const iv = formatInterval(options.interval);
    return this.raw(`always${iv} (${expr.trim()})`, options);
  }

  eventually(expr: string, options: TemporalAssertionOptions): this {
    const iv = formatInterval(options.interval);
    return this.raw(`eventually${iv} (${expr.trim()})`, options);
  }

  historically(expr: string, options: TemporalAssertionOptions): this {
    const iv = formatInterval(options.interval);
    return this.raw(`historically${iv} (${expr.trim()})`, options);
  }

  once(expr: string, options: TemporalAssertionOptions): this {
    const iv = formatInterval(options.interval);
    return this.raw(`once${iv} (${expr.trim()})`, options);
  }

  until(lhs: string, rhs: string, options: TemporalAssertionOptions): this {
    const iv = formatInterval(options.interval);
    return this.raw(`until${iv} (${lhs.trim()}, ${rhs.trim()})`, options);
  }

  since(lhs: string, rhs: string, options: TemporalAssertionOptions): this {
    const iv = formatInterval(options.interval);
    return this.raw(`since${iv} (${lhs.trim()}, ${rhs.trim()})`, options);
  }

  latency(trigger: string, response: string, options: LatencyOptions): this {
    const minMs = options.minMs ?? 0;
    if (options.withinMs < minMs) {
      throw new RangeError(
        `withinMs (${options.withinMs}) must be >= minMs (${minMs})`,
      );
    }
    const trig = trigger.trim();
    const resp = response.trim();
    const edge = options.edge ?? "rise";
    const antecedent =
      edge === "rise"
        ? `rise(${trig})`
        : edge === "fall"
          ? `fall(${trig})`
          : trig;
    const lo = formatMs(minMs);
    const hi = formatMs(options.withinMs);
    const name = options.name ?? `Latency (${trig} -> ${resp} <= ${hi})`;
    return this.raw(
      `always (${antecedent} -> eventually[${lo}, ${hi}] (${resp}))`,
      {
        name,
        description: options.description,
        unit: options.unit,
        severity: options.severity,
      },
    );
  }

  bounds(signal: string, options: BoundsOptions): this {
    if (options.lo === undefined && options.hi === undefined) {
      throw new RangeError("bounds() requires at least one of lo or hi");
    }
    if (
      options.lo !== undefined &&
      options.hi !== undefined &&
      options.lo > options.hi
    ) {
      throw new RangeError(`bounds() lo (${options.lo}) cannot exceed hi (${options.hi})`);
    }
    const sig = signal.trim();
    const clauses: string[] = [];
    if (options.lo !== undefined) {
      clauses.push(`${sig} >= ${options.lo}`);
    }
    if (options.hi !== undefined) {
      clauses.push(`${sig} <= ${options.hi}`);
    }
    return this.always(clauses.join(" and "), options);
  }

  rateLimit(
    signal: string,
    maxRatePerSec: number,
    options: AssertionMeta & { absolute?: boolean },
  ): this {
    const expr = options.absolute
      ? `abs(deriv(${signal.trim()}))`
      : `deriv(${signal.trim()})`;
    return this.always(`${expr} <= ${maxRatePerSec}`, options);
  }

  busLoadBelow(
    channel: number,
    maxPct: number,
    options: Omit<AssertionMeta, "unit">,
  ): this {
    if (!Number.isInteger(channel) || channel < 0 || channel > 255) {
      throw new RangeError(`CAN channel must be in 0..255, got ${channel}`);
    }
    return this.always(`bus_load(${channel}) < ${maxPct}`, {
      ...options,
      unit: "%",
    });
  }

  cycleJitterBelow(
    canId: number,
    maxMs: number,
    options: Omit<AssertionMeta, "unit">,
  ): this {
    return this.always(
      `cycle_jitter(${formatCanId(canId)}) < ${formatMs(maxMs)}`,
      { ...options, unit: "ms" },
    );
  }

  cyclePeriodWithin(
    canId: number,
    maxMs: number,
    options: Omit<AssertionMeta, "unit">,
  ): this {
    return this.always(
      `cycle_period(${formatCanId(canId)}) <= ${formatMs(maxMs)}`,
      { ...options, unit: "ms" },
    );
  }

  aliveCounter(
    canId: number,
    signalName: string,
    options: Omit<AssertionMeta, "unit">,
  ): this {
    if (!signalName.trim()) {
      throw new RangeError("aliveCounter signalName cannot be empty");
    }
    return this.always(
      `alive_ok(${formatCanId(canId)}, "${escapeFbtStr(signalName)}")`,
      { ...options, unit: "cnt" },
    );
  }

  framePresent(
    canId: number,
    options: Omit<AssertionMeta, "unit"> & { minCount?: number },
  ): this {
    const cid = formatCanId(canId);
    let formula = `frame_present(${cid})`;
    if (options.minCount !== undefined) {
      if (!Number.isInteger(options.minCount) || options.minCount < 0) {
        throw new RangeError("minCount must be a non-negative integer");
      }
      formula = `${formula} and frame_count(${cid}) >= ${options.minCount}`;
    }
    return this.raw(formula, { ...options, unit: "frames" });
  }

  toSuite(): AssertionSuite {
    return {
      name: this.suiteName,
      description: this.suiteDescription,
      assertions: this.specs.map((s) => ({ ...s })),
    };
  }

  toJson(indent = 2): string {
    return JSON.stringify(this.toSuite(), null, indent);
  }

  toFbt(): string {
    const lines: string[] = [`suite "${escapeFbtStr(this.suiteName)}"`];
    if (this.suiteDescription) {
      lines.push(`description "${escapeFbtStr(this.suiteDescription)}"`);
    }
    for (const spec of this.specs) {
      lines.push("");
      let header = `assert "${escapeFbtStr(spec.name)}"`;
      const attrs: string[] = [];
      if (spec.unit !== undefined) {
        attrs.push(`unit="${escapeFbtStr(spec.unit)}"`);
      }
      if (spec.severity !== undefined) {
        attrs.push(`severity="${escapeFbtStr(spec.severity)}"`);
      }
      if (attrs.length > 0) {
        header += ` [${attrs.join(", ")}]`;
      }
      lines.push(`${header}:`);
      if (spec.description) {
        lines.push(`  description "${escapeFbtStr(spec.description)}"`);
      }
      lines.push(`  ${spec.formula}`);
    }
    return `${lines.join("\n")}\n`;
  }
}
