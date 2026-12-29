/**
 * WebSocket client with auto-reconnect.
 * Subscribes to AgentWall real-time alert stream.
 */
export function createWSClient(url, { onOpen, onClose, onMessage, token } = {}) {
  let ws = null;
  let reconnectTimer = null;
  let closed = false;

  function connect() {
    // Browser dashboard sessions authenticate via HttpOnly SameSite=Strict cookie on upgrade;
    // explicit token callers send { type: "auth", token } as the first frame (never in URLs).
    ws = new WebSocket(url);
    ws.onopen    = () => {
      if (token) {
        ws.send(JSON.stringify({ type: "auth", token }));
      }
      if (!closed) onOpen?.();
    };
    ws.onclose   = () => {
      if (!closed) onClose?.();
      if (!closed) {
        reconnectTimer = setTimeout(connect, 3000);
      }
    };
    ws.onmessage = (e) => {
      if (closed) return;
      try {
        const parsed = JSON.parse(e.data);
        onMessage?.(parsed);
      } catch (err) {
        console.warn("[AgentWall WS]", err);
      }
    };
  }

  connect();

  return {
    send: (data) => ws?.readyState === WebSocket.OPEN && ws.send(JSON.stringify(data)),
    close: () => { closed = true; clearTimeout(reconnectTimer); ws?.close(); },
  };
}
