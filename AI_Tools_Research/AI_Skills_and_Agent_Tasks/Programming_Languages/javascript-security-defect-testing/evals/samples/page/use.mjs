// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
import { toBar, toPsi } from './units.mjs'; // EXPECT JS-CLS-11

export const show = (value) => `${toBar(value)} ${toPsi(value)}`;
