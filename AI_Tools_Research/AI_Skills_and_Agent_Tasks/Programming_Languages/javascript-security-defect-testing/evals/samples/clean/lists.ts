// Correct code. No check may say anything about this file.
interface Reading { readonly tag: string; readonly value: number }
type Color = 'red' | 'yellow' | 'green';

export function isReading(x: unknown): x is Reading {
  return typeof x === 'object' && x !== null
    && 'tag' in x && typeof x.tag === 'string'
    && 'value' in x && typeof x.value === 'number' && Number.isFinite(x.value);
}

export function parseReading(text: string): Reading | undefined {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    return undefined;                       // not JSON: the caller shows "no value"
  }
  return isReading(data) ? data : undefined;
}

export function average(readings: readonly Reading[]): number | undefined {
  if (readings.length === 0) {
    return undefined;
  }
  let sum = 0;
  for (const r of readings) {
    sum += r.value;
  }
  return sum / readings.length;
}

export function ranked(values: readonly number[]): number[] {
  return [...values].sort((a, b) => a - b);
}

export function lamp(color: Color): number {
  switch (color) {
    case 'red': return 1;
    case 'yellow': return 2;
    case 'green': return 3;
    default: {
      const never: never = color;
      throw new Error(`unknown color ${String(never)}`);
    }
  }
}

export function setAt(target: Map<string, Map<string, number>>, line: string, tag: string, value: number): void {
  let tags = target.get(line);
  if (tags === undefined) {
    tags = new Map();
    target.set(line, tags);
  }
  tags.set(tag, value);
}

export function merge(target: Record<string, unknown>, source: Record<string, unknown>): Record<string, unknown> {
  for (const [key, value] of Object.entries(source)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      continue;
    }
    const old = target[key];
    if (isPlain(old) && isPlain(value)) {
      merge(old, value);
    } else {
      target[key] = value;
    }
  }
  return target;
}

function isPlain(x: unknown): x is Record<string, unknown> {
  return typeof x === 'object' && x !== null && Object.getPrototypeOf(x) === Object.prototype;
}

export async function eachLimited<T>(items: readonly T[], limit: number, work: (item: T) => Promise<void>): Promise<void> {
  const queue = [...items];
  const workers = Array.from({ length: Math.min(limit, queue.length) }, async () => {
    for (let item = queue.shift(); item !== undefined; item = queue.shift()) {
      await work(item);
    }
  });
  await Promise.all(workers);
}
