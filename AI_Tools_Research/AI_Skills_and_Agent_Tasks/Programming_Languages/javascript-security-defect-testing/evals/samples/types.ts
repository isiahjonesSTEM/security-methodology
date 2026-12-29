// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
import type { Request } from 'express';

interface Reading { tag: string; value: number; unit: string }
enum Mode { Off = 0, Auto = 1, Manual = 2 }
type Color = 'red' | 'yellow' | 'green';

export function order(req: Request): Reading {
  return req.body as Reading; // EXPECT JS-TSC-01
}

export function store(input: any): string { // EXPECT JS-TSC-02
  return `${input.tag}`;
}

export function find(list: Reading[], tag: string): number {
  return list.find((r) => r.tag === tag)!.value; // EXPECT JS-TSC-03
}

export function convert(color: Color): Reading {
  return color as unknown as Reading; // EXPECT JS-TSC-04
}

export function isReading(x: any): x is Reading { // EXPECT JS-TSC-05
  return typeof x.value === 'number';
}

export function lamp(color: Color): number {
  let out = 0;
  switch (color) { // EXPECT JS-TSC-06
    case 'red': out = 1; break;
    case 'yellow': out = 2; break;
  }
  return out;
}

export function modeOf(req: Request): Mode {
  const n = Number(req.query.mode);
  if (!Number.isInteger(n)) {
    return Mode.Off;
  }
  return n as Mode; // EXPECT JS-TSC-07
}

export class Limits {
  private password = process.env.HMI_PASSWORD;

  matches(text: string): boolean {
    return text.length === (this.password ?? '').length;
  }
}

export function show(limits: Limits): number {
  return limits['password'].length; // EXPECT JS-TSC-10
}
