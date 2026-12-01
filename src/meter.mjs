import net from 'node:net';

/**
 * 流量计量中转（metering relay）。
 *
 * 为什么要有这一层：ssh 自己不会报"这条隧道转发了多少字节"，Windows / Linux / macOS
 * 也都没有"按进程或按连接"的通用字节计数接口（只有各平台专有的那几套，Node 侧拿不到）。
 * 想在面板里给出准确的上行/下行，最省事又跨平台的办法就是让数据在本进程里过一次：
 *
 *   客户端 → 本进程监听 tunnel.localPort → 127.0.0.1:<upstreamPort>（ssh -L 的监听口）→ 远端
 *
 * 这样按方向就能精确计数：client→ssh 记"上行"，ssh→client 记"下行"。
 * 代价是本机多一次内存拷贝；数据是明文字节透传，HTTP / HTTPS / 其它 TCP 都不受影响。
 *
 * 注意：上行/下行都是**应用层字节**（不含 TCP/IP 头，也不含 ssh 的加密与压缩开销），
 * 所以它和运营商流量、网卡计数不会是同一个数，只适合看"这条隧道用了多少"。
 */

/** 找一个空闲端口：先 bind(0) 拿到系统分配的口，再立刻释放。
 *  ssh 的 -L 需要一个具体端口号，只能这样先问系统要一个（极小概率被别的进程抢走，
 *  抢走了 ssh 会因 ExitOnForwardFailure 退出，交给重连逻辑处理）。 */
export function pickFreePort(host = '127.0.0.1') {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, host, () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

export class TrafficRelay {
  /**
   * @param {object} options
   * @param {string} options.host          对外监听地址（就是用户配置的 bindAddress）
   * @param {number} options.port          对外监听端口（就是用户配置的 localPort）
   * @param {string} [options.upstreamHost] 上游地址，默认 127.0.0.1
   * @param {number} options.upstreamPort  上游端口（ssh -L 的监听口）
   * @param {(dir:'up'|'down', bytes:number) => void} [options.onBytes] 流量回调
   * @param {(err:Error) => void} [options.onError] 运行期错误回调（监听成功后才有）
   */
  constructor({ host = '127.0.0.1', port, upstreamHost = '127.0.0.1', upstreamPort, onBytes, onError } = {}) {
    this.host = host;
    this.port = port;
    this.upstreamHost = upstreamHost;
    this.upstreamPort = upstreamPort;
    this.onBytes = onBytes || (() => {});
    this.onError = onError || (() => {});
    this.server = null;
    this.listening = false;
    this.connections = 0;
    this.sockets = new Set();
  }

  /** 开始监听；成功 resolve，端口被占用等错误 reject */
  listen() {
    return new Promise((resolve, reject) => {
      const server = net.createServer((client) => this.#handle(client));
      this.server = server;
      let settled = false;
      server.on('error', (err) => {
        if (!settled) {
          settled = true;
          this.server = null;
          reject(err);
          return;
        }
        this.onError(err);
      });
      server.listen(this.port, this.host, () => {
        settled = true;
        this.listening = true;
        resolve(this.port);
      });
    });
  }

  #handle(client) {
    client.setNoDelay?.(true);
    const upstream = net.connect({ host: this.upstreamHost, port: this.upstreamPort });
    upstream.setNoDelay?.(true);
    this.connections += 1;
    this.sockets.add(client);
    this.sockets.add(upstream);

    const dropBoth = () => {
      client.destroy();
      upstream.destroy();
      this.sockets.delete(client);
      this.sockets.delete(upstream);
    };
    client.on('error', dropBoth);
    upstream.on('error', dropBoth);
    client.on('close', () => {
      this.sockets.delete(client);
      upstream.destroy();
    });
    upstream.on('close', () => {
      this.sockets.delete(upstream);
      client.destroy();
    });

    // 计数发生在数据流经本进程的那一刻：上行＝客户端发来的字节，下行＝ssh 回来的字节
    client.on('data', (chunk) => this.onBytes('up', chunk.length));
    upstream.on('data', (chunk) => this.onBytes('down', chunk.length));
    client.pipe(upstream);
    upstream.pipe(client);
  }

  /** 关掉监听与所有在途连接（停隧道 / 重建连接时调用） */
  close() {
    if (this.server) {
      this.server.close(() => {});
      this.server = null;
      this.listening = false;
    }
    for (const socket of this.sockets) {
      try {
        socket.destroy();
      } catch {
        /* 已经关了 */
      }
    }
    this.sockets.clear();
  }
}
