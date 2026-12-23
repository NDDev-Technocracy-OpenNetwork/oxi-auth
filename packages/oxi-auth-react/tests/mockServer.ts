import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";

export interface RecordedRequest {
  readonly method: string;
  readonly path: string;
  readonly query: Readonly<Record<string, string>>;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: unknown;
}

export interface MockResponseSpec {
  readonly status?: number;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: unknown;
}

export type MockRouteHandler = (
  req: RecordedRequest,
) => MockResponseSpec | Promise<MockResponseSpec>;

export interface MockAuthServer {
  readonly baseUrl: string;
  readonly requests: readonly RecordedRequest[];
  clearRequests(): void;
  close(): Promise<void>;
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : (chunk as Buffer));
  }
  return Buffer.concat(chunks).toString("utf8");
}

/**
 * Starts a local loopback HTTP server on an ephemeral port using `node:http`
 * (compatible with both Bun and Node 24) to exercise `AuthClient` and all
 * headless controllers over real HTTP.
 */
export async function startMockAuthServer(
  routes: Readonly<Record<string, MockRouteHandler>>,
): Promise<MockAuthServer> {
  const recorded: RecordedRequest[] = [];

  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    void (async () => {
      const method = req.method ?? "GET";
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      const query: Record<string, string> = {};
      for (const [k, v] of url.searchParams.entries()) {
        query[k] = v;
      }
      const headers: Record<string, string> = {};
      for (const [key, value] of Object.entries(req.headers)) {
        if (typeof value === "string") {
          headers[key.toLowerCase()] = value;
        } else if (Array.isArray(value)) {
          headers[key.toLowerCase()] = value.join(", ");
        }
      }

      let body: unknown = null;
      if (method !== "GET" && method !== "HEAD") {
        const text = await readBody(req);
        if (text.length > 0) {
          try {
            body = JSON.parse(text) as unknown;
          } catch {
            body = text;
          }
        }
      }

      const rec: RecordedRequest = {
        method,
        path: url.pathname,
        query,
        headers,
        body,
      };
      recorded.push(rec);

      const exactKey = `${method} ${url.pathname}`;
      const handler = routes[exactKey];
      if (handler === undefined) {
        res.writeHead(404, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "not_found", message: exactKey }));
        return;
      }

      const spec = await handler(rec);
      const status = spec.status ?? 200;
      const outHeaders: Record<string, string> = { ...spec.headers };
      if (status === 204 || spec.body === undefined) {
        res.writeHead(status, outHeaders);
        res.end();
        return;
      }
      if (outHeaders["content-type"] === undefined) {
        outHeaders["content-type"] = "application/json";
      }
      res.writeHead(status, outHeaders);
      res.end(JSON.stringify(spec.body));
    })();
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });

  const addr = server.address() as AddressInfo;
  return {
    baseUrl: `http://127.0.0.1:${String(addr.port)}`,
    get requests() {
      return recorded;
    },
    clearRequests() {
      recorded.length = 0;
    },
    close() {
      return new Promise<void>((resolve) => {
        server.close(() => resolve());
      });
    },
  };
}
