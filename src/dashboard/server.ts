import express from "express";
import { WebSocketServer } from "ws";
import { createServer, type IncomingMessage } from "node:http";
import type { AddressInfo } from "node:net";
import open from "open";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import type { ScanEventEmitter } from "./events.js";

const __dirname = dirname(fileURLToPath(import.meta.url));

/**
 * Loopback only by default: the dashboard streams scan findings (file paths,
 * snippets) over an unauthenticated WebSocket, so it must not be reachable
 * from the network unless the user explicitly opts in (e.g. "0.0.0.0").
 */
export const DEFAULT_DASHBOARD_HOST = "127.0.0.1";

export interface DashboardOptions {
  port?: number;        // default: 4400
  host?: string;        // default: 127.0.0.1 (loopback only)
  openBrowser?: boolean; // default: true
}

export interface DashboardHandle {
  port: number;
  host: string;
  url: string;
  /** The socket's actual bound address (for checks that it is loopback). */
  address: () => AddressInfo;
  close: () => Promise<void>;
}

export async function startDashboard(
  emitter: ScanEventEmitter,
  options?: DashboardOptions,
): Promise<DashboardHandle> {
  const port = options?.port ?? 4400;
  const host = options?.host ?? DEFAULT_DASHBOARD_HOST;
  const app = express();
  const server = createServer(app);
  const loopbackOnly = isLoopback(host);
  // A web page in the user's browser can open ws://127.0.0.1 too, so refuse
  // cross-origin pages, and (when loopback-only) DNS-rebinding Host names.
  const wss = new WebSocketServer({
    server,
    path: "/ws",
    verifyClient: ({ req }: { req: IncomingMessage }) => allowedClient(req.headers.host, req.headers.origin, loopbackOnly),
  });

  app.use(express.static(join(__dirname, "client")));

  // Buffer all events so late-connecting clients get full replay
  const eventBuffer: string[] = [];

  emitter.on("scan-event", (event) => {
    const payload = JSON.stringify(event);
    eventBuffer.push(payload);
    for (const client of wss.clients) {
      if (client.readyState === 1) {
        client.send(payload);
      }
    }
  });

  // Replay buffered events to newly connected clients
  wss.on("connection", (ws) => {
    for (const payload of eventBuffer) {
      ws.send(payload);
    }
  });

  const actualPort = await new Promise<number>((resolve, reject) => {
    server.on("error", reject);
    server.listen(port, host, () => {
      const addr = server.address();
      if (addr && typeof addr === "object") {
        resolve(addr.port);
      } else {
        resolve(port);
      }
    });
  });

  const url = `http://${browserHost(host)}:${actualPort}`;
  if (options?.openBrowser !== false) {
    await open(url);
  }

  return {
    port: actualPort,
    host,
    url,
    address: () => server.address() as AddressInfo,
    close: () =>
      new Promise<void>((resolve, reject) => {
        for (const client of wss.clients) {
          client.terminate();
        }
        wss.close(() => {
          server.close((err) => (err ? reject(err) : resolve()));
        });
      }),
  };
}

/** Address a browser can open for the bound host (wildcards mean "this machine"). */
function browserHost(host: string): string {
  if (host === "0.0.0.0" || host === "::") return "127.0.0.1";
  return host.includes(":") ? `[${host}]` : host;
}

const LOOPBACK_NAMES = new Set(["127.0.0.1", "localhost", "[::1]", "::1"]);

const IPV4_LOOPBACK = /^127(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

/** Literal loopback addresses only: a DNS name like "127.evil.example" is not loopback. */
function isLoopback(host: string): boolean {
  return LOOPBACK_NAMES.has(host) || IPV4_LOOPBACK.test(host);
}

function hostName(hostHeader: string): string {
  return hostHeader.startsWith("[") ? hostHeader.slice(0, hostHeader.indexOf("]") + 1) : hostHeader.split(":")[0];
}

/** Exported for tests. */
export function allowedClient(
  hostHeader: string | undefined,
  origin: string | undefined,
  loopbackOnly: boolean,
): boolean {
  if (!hostHeader) return false;
  if (loopbackOnly && !isLoopback(hostName(hostHeader))) return false;
  if (origin === undefined) return true; // non-browser client (CLI, tests)
  try {
    return new URL(origin).host === hostHeader;
  } catch {
    return false;
  }
}
