import { createConnection, createServer, type Server } from "node:net";
import { chmodSync, existsSync, mkdirSync, rmSync } from "node:fs";
import { dirname } from "node:path";

/**
 * Host-side 0600 Unix domain socket bridge forwarding sandbox proxy traffic
 * to the loopback Go capability egress proxy (OCW-013 / ADR-004).
 *
 * Inside `bwrap --unshare-all`, the sandbox has NO host network access—only
 * this single bind-mounted Unix socket is reachable.
 */
export interface ProxyBridgeHandle {
  readonly socketPath: string;
  close(): Promise<void>;
}

export async function startProxyBridge(
  socketPath: string,
  targetHost: string,
  targetPort: number,
): Promise<ProxyBridgeHandle> {
  mkdirSync(dirname(socketPath), { recursive: true, mode: 0o700 });
  if (existsSync(socketPath)) {
    rmSync(socketPath, { force: true });
  }

  const server: Server = createServer((clientSock) => {
    const upstreamSock = createConnection({ host: targetHost, port: targetPort });

    clientSock.on("error", () => upstreamSock.destroy());
    upstreamSock.on("error", () => clientSock.destroy());
    clientSock.on("close", () => upstreamSock.destroy());
    upstreamSock.on("close", () => clientSock.destroy());

    clientSock.pipe(upstreamSock);
    upstreamSock.pipe(clientSock);
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(socketPath, () => {
      chmodSync(socketPath, 0o600);
      resolve();
    });
  });

  return {
    socketPath,
    async close(): Promise<void> {
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
      });
      if (existsSync(socketPath)) {
        rmSync(socketPath, { force: true });
      }
    },
  };
}
