// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
import { execFile, execSync } from 'node:child_process';
import express from 'express';
import helmet from 'helmet';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { z } from 'zod';

const server = new McpServer({ name: 'plant', version: '1.0.0' });

server.tool('ping', { host: z.string() }, async ({ host }) => { // EXPECT JS-MCP-03
  const out = execSync(`/usr/bin/ping -c 1 ${host}`, { timeout: 2000 }); // EXPECT JS-MCP-01 JS-RES-02
  return { content: [{ type: 'text', text: out.toString() }] };
});

server.tool('write_tag', { tag: z.string().max(20), value: z.number().min(0).max(100) }, async ({ tag, value }) => { // EXPECT JS-MCP-03
  await writeRegister(tag, value);
  return { content: [{ type: 'text', text: 'written' }] };
});

server.tool('search', { filter: z.any() }, async ({ filter }) => { // EXPECT JS-MCP-04
  return { content: [{ type: 'text', text: String(filter) }] };
});

server.tool('page', { id: z.number().int().min(1).max(100) }, async ({ id }) => { // EXPECT JS-MCP-05
  const page = await fetch(`https://wiki.plant.example/${id}`, { signal: AbortSignal.timeout(3000) });
  if (!page.ok) {
    throw new Error(`wiki: ${page.status}`);
  }
  return { content: [{ type: 'text', text: await page.text() }] };
});

const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: () => crypto.randomUUID() }); // EXPECT JS-MCP-02 JS-MCP-06
const app = express();
app.use(helmet());
app.post('/mcp', async (req, res, next) => { // EXPECT JS-ACC-01
  try {
    await server.connect(transport);
    await transport.handleRequest(req, res);
  } catch (err) {
    next(err);
  }
});

async function writeRegister(tag: string, value: number): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    execFile('/opt/plant/write', ['--', tag, String(value)], (err) => (err ? reject(err) : resolve()));
  });
}

export { app };
