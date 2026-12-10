/**
 * RemoteApp Relay & Signaling Server
 *
 * 無料枠クラウド (Render / Koyeb / Fly.io / Railway 等) でそのまま動作する
 * 軽量 WebSocket 仲介サーバー。
 * 映像フレームや操作イベントはクライアント-ホスト間で E2E 暗号化 (X25519 + AES-256-GCM)
 * されるため、この仲介サーバーは暗号文を転送するだけで中身を復号できません。
 */

const http = require("http");
const { WebSocketServer, WebSocket } = require("ws");
const crypto = require("crypto");

const PORT = parseInt(process.env.PORT || "8765", 10);

// オンラインのホスト管理: hostId -> { ws, username, codec, resolution, connectedAt }
const hosts = new Map();
// オンラインのクライアント管理: clientId -> { ws, targetHostId }
const clients = new Map();

function sendJson(ws, obj) {
  if (ws && ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(obj));
  }
}

function getHostListPayload() {
  const list = [];
  for (const [hostId, info] of hosts.entries()) {
    list.push({
      host_id: hostId,
      username: info.username,
      codec: info.codec || "h264_qsv",
      resolution: info.resolution || "",
      connected_at: info.connectedAt,
    });
  }
  return { type: "host_list", hosts: list };
}

function broadcastHostList() {
  const payload = JSON.stringify(getHostListPayload());
  for (const client of clients.values()) {
    if (client.ws.readyState === WebSocket.OPEN) {
      client.ws.send(payload);
    }
  }
}

// Render等のヘルスチェック用HTTPサーバー
const server = http.createServer((req, res) => {
  if (req.url === "/health" || req.url === "/") {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(
      JSON.stringify({
        status: "ok",
        online_hosts: hosts.size,
        online_clients: clients.size,
      })
    );
    return;
  }
  res.writeHead(404);
  res.end("Not Found");
});

const wss = new WebSocketServer({
  server,
  maxPayload: 16 * 1024 * 1024, // 最大16MB (高解像度キーフレーム対応)
});

wss.on("connection", (ws) => {
  ws.isAlive = true;
  ws.role = null;
  ws.peerId = null;

  ws.on("pong", () => {
    ws.isAlive = true;
  });

  ws.on("message", (raw, isBinary) => {
    // バイナリフレーム: [16byte target_id_utf8_or_session? -> 今回はJSONメタまたはヘッダ付きバイナリ]
    // バイナリ形式: [36バイトの宛先ID (ASCII UUID)] + [暗号化済みペイロード]
    if (isBinary) {
      if (raw.length <= 36) return;
      const targetId = raw.subarray(0, 36).toString("utf8");
      const encryptedPayload = raw.subarray(36);

      // 送信元ID(36バイト)に差し替えて転送
      if (!ws.peerId) return;
      const forwardBuf = Buffer.allocUnsafe(36 + encryptedPayload.length);
      Buffer.from(ws.peerId, "utf8").copy(forwardBuf, 0, 0, 36);
      encryptedPayload.copy(forwardBuf, 36);

      if (ws.role === "host") {
        const client = clients.get(targetId);
        if (client && client.ws.readyState === WebSocket.OPEN) {
          client.ws.send(forwardBuf, { binary: true });
        }
      } else if (ws.role === "client") {
        const host = hosts.get(targetId);
        if (host && host.ws.readyState === WebSocket.OPEN) {
          host.ws.send(forwardBuf, { binary: true });
        }
      }
      return;
    }

    let msg;
    try {
      msg = JSON.parse(raw.toString("utf8"));
    } catch {
      return;
    }

    const type = msg.type;

    if (type === "register_host") {
      const hostId = crypto.randomUUID();
      ws.role = "host";
      ws.peerId = hostId;
      hosts.set(hostId, {
        ws,
        username: String(msg.username || "Unknown-PC").slice(0, 64),
        codec: String(msg.codec || "h264_qsv"),
        resolution: String(msg.resolution || ""),
        connectedAt: new Date().toISOString(),
      });
      sendJson(ws, { type: "registered", role: "host", id: hostId });
      broadcastHostList();
      console.log(`[HOST+] ${msg.username} (${hostId})`);
      return;
    }

    if (type === "register_client") {
      const clientId = crypto.randomUUID();
      ws.role = "client";
      ws.peerId = clientId;
      clients.set(clientId, { ws, targetHostId: null });
      sendJson(ws, { type: "registered", role: "client", id: clientId });
      sendJson(ws, getHostListPayload());
      console.log(`[CLIENT+] ${clientId}`);
      return;
    }

    if (type === "list_hosts") {
      sendJson(ws, getHostListPayload());
      return;
    }

    // E2E鍵交換用シグナリング転送 (X25519公開鍵の交換のみ)
    if (type === "connect_request" && ws.role === "client") {
      const targetHost = hosts.get(msg.target_host_id);
      if (!targetHost) {
        sendJson(ws, {
          type: "error",
          message: "指定されたホストはオフラインです。",
        });
        return;
      }
      const clientInfo = clients.get(ws.peerId);
      if (clientInfo) clientInfo.targetHostId = msg.target_host_id;

      sendJson(targetHost.ws, {
        type: "connect_request",
        client_id: ws.peerId,
        client_pubkey: msg.client_pubkey,
      });
      return;
    }

    if (type === "connect_accept" && ws.role === "host") {
      const targetClient = clients.get(msg.target_client_id);
      if (!targetClient) return;
      sendJson(targetClient.ws, {
        type: "connect_accept",
        host_id: ws.peerId,
        host_pubkey: msg.host_pubkey,
        width: msg.width,
        height: msg.height,
        codec: msg.codec,
      });
      return;
    }

    if (type === "disconnect_session") {
      if (ws.role === "client" && msg.target_host_id) {
        const host = hosts.get(msg.target_host_id);
        if (host) {
          sendJson(host.ws, {
            type: "session_closed",
            peer_id: ws.peerId,
          });
        }
      } else if (ws.role === "host" && msg.target_client_id) {
        const client = clients.get(msg.target_client_id);
        if (client) {
          sendJson(client.ws, {
            type: "session_closed",
            peer_id: ws.peerId,
          });
        }
      }
      return;
    }
  });

  ws.on("close", () => {
    if (ws.role === "host" && ws.peerId) {
      const info = hosts.get(ws.peerId);
      hosts.delete(ws.peerId);
      // 接続中だったクライアントに切断通知
      for (const client of clients.values()) {
        if (client.targetHostId === ws.peerId) {
          sendJson(client.ws, { type: "session_closed", peer_id: ws.peerId });
          client.targetHostId = null;
        }
      }
      broadcastHostList();
      console.log(`[HOST-] ${info ? info.username : ws.peerId}`);
    } else if (ws.role === "client" && ws.peerId) {
      const info = clients.get(ws.peerId);
      if (info && info.targetHostId) {
        const host = hosts.get(info.targetHostId);
        if (host) {
          sendJson(host.ws, { type: "session_closed", peer_id: ws.peerId });
        }
      }
      clients.delete(ws.peerId);
      console.log(`[CLIENT-] ${ws.peerId}`);
    }
  });
});

// 切断検知用ハートビート (30秒間隔)
const interval = setInterval(() => {
  for (const ws of wss.clients) {
    if (ws.isAlive === false) {
      ws.terminate();
      continue;
    }
    ws.isAlive = false;
    ws.ping();
  }
}, 30000);

wss.on("close", () => clearInterval(interval));

server.listen(PORT, () => {
  console.log(`RemoteApp Relay Server listening on port ${PORT}`);
});
