import { describe, it, expect, afterEach } from "vitest";
import { ScanEventEmitter } from "../../src/dashboard/events.js";
import { allowedClient, startDashboard, type DashboardHandle } from "../../src/dashboard/server.js";
import WebSocket from "ws";

describe("DashboardServer", () => {
  let handle: DashboardHandle | null = null;

  afterEach(async () => {
    if (handle) {
      await handle.close();
      handle = null;
    }
  });

  it("binds to loopback (127.0.0.1) only by default", async () => {
    const emitter = new ScanEventEmitter();
    handle = await startDashboard(emitter, { port: 0, openBrowser: false });
    expect(handle.host).toBe("127.0.0.1");
    expect(handle.url).toBe(`http://127.0.0.1:${handle.port}`);
    const addr = handle.address();
    expect(addr.address).toBe("127.0.0.1");
  });

  it("binds to all interfaces only when explicitly opted in", async () => {
    const emitter = new ScanEventEmitter();
    handle = await startDashboard(emitter, { port: 0, host: "0.0.0.0", openBrowser: false });
    expect(handle.address().address).toBe("0.0.0.0");
    expect(handle.url).toBe(`http://127.0.0.1:${handle.port}`);
  });

  it("refuses a WebSocket from another site's page (cross-origin)", async () => {
    const emitter = new ScanEventEmitter();
    handle = await startDashboard(emitter, { port: 0, openBrowser: false });
    const ws = new WebSocket(`ws://127.0.0.1:${handle.port}/ws`, { origin: "https://evil.example" });
    const outcome = await new Promise<string>((resolve) => {
      ws.on("open", () => resolve("open"));
      ws.on("error", () => resolve("refused"));
    });
    expect(outcome).toBe("refused");
  });

  it("accepts the dashboard's own page origin", async () => {
    const emitter = new ScanEventEmitter();
    handle = await startDashboard(emitter, { port: 0, openBrowser: false });
    const ws = new WebSocket(`ws://127.0.0.1:${handle.port}/ws`, { origin: handle.url });
    const outcome = await new Promise<string>((resolve) => {
      ws.on("open", () => resolve("open"));
      ws.on("error", () => resolve("refused"));
    });
    expect(outcome).toBe("open");
    ws.close();
  });

  it("allowedClient refuses DNS-rebinding Host names on a loopback-only dashboard", () => {
    expect(allowedClient("evil.example:4400", "http://evil.example:4400", true)).toBe(false);
    expect(allowedClient("127.evil.example:4400", "http://127.evil.example:4400", true)).toBe(false);
    expect(allowedClient("127.0.0.1.evil.example:4400", "http://127.0.0.1.evil.example:4400", true)).toBe(false);
    expect(allowedClient("127.1.2.3:4400", undefined, true)).toBe(true);
    expect(allowedClient("127.0.0.1:4400", "http://127.0.0.1:4400", true)).toBe(true);
    expect(allowedClient("localhost:4400", "http://localhost:4400", true)).toBe(true);
    expect(allowedClient("[::1]:4400", undefined, true)).toBe(true);
    expect(allowedClient("192.168.1.5:4400", "http://192.168.1.5:4400", false)).toBe(true);
    expect(allowedClient("192.168.1.5:4400", "http://evil.example", false)).toBe(false);
    expect(allowedClient(undefined, undefined, true)).toBe(false);
  });

  it("starts on the specified port and serves index.html", async () => {
    const emitter = new ScanEventEmitter();
    handle = await startDashboard(emitter, { port: 0, openBrowser: false });

    const res = await fetch(`http://127.0.0.1:${handle.port}/`);
    expect(res.status).toBe(200);
    const body = await res.text();
    expect(body).toContain("Sentinel Dashboard");
  });

  it("relays scan events to WebSocket clients", async () => {
    const emitter = new ScanEventEmitter();
    handle = await startDashboard(emitter, { port: 0, openBrowser: false });

    const ws = new WebSocket(`ws://127.0.0.1:${handle.port}/ws`);
    const messages: string[] = [];

    await new Promise<void>((resolve) => {
      ws.on("open", () => resolve());
    });

    ws.on("message", (data) => messages.push(data.toString()));

    emitter.emitEvent({ type: "scan:start", project: "test", timestamp: Date.now() });

    // Give the event loop a tick to deliver
    await new Promise((r) => setTimeout(r, 50));

    expect(messages).toHaveLength(1);
    const parsed = JSON.parse(messages[0]);
    expect(parsed.type).toBe("scan:start");
    expect(parsed.project).toBe("test");

    ws.close();
  });

  it("closes cleanly", async () => {
    const emitter = new ScanEventEmitter();
    handle = await startDashboard(emitter, { port: 0, openBrowser: false });
    const port = handle.port;

    await handle.close();
    handle = null;

    // Port should be released
    await expect(fetch(`http://127.0.0.1:${port}/`)).rejects.toThrow();
  });
});
