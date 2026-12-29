'use server';
// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
import { db } from './db';

export async function removeLine(id: string): Promise<void> { // EXPECT JS-FRM-06
  await db.line.delete({ where: { id: String(id) } });
}
