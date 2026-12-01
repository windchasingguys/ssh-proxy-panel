//! 流量计量中转 —— 对应 `src/meter.mjs`。
//!
//! 为什么要有这一层：ssh 不会报"这条隧道转发了多少字节"，各平台也没有通用的
//! "按进程 / 按连接"字节计数接口。让数据在本进程过一次，就能按方向精确计数：
//!
//!   客户端 → 本进程监听 tunnel.local_port → 127.0.0.1:<upstream>（ssh -L 的监听口）→ 远端
//!
//! 上行＝客户端发来的字节，下行＝ssh 回来的字节；都是**应用层字节**
//! （不含 TCP/IP 头，也不含 ssh 的加密与压缩开销），只适合看"这条隧道用了多少"。

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

const BUF_SIZE: usize = 16 * 1024;
/// accept 的超时：让循环有机会看见 shutdown 标志（close 时还会 abort，双保险）
const ACCEPT_TICK: Duration = Duration::from_millis(200);

/// 一条隧道的流量计数：总量（跨重连累计）与本次（连上之后）。
/// 中转与看板分别持有 `Arc`，读计数不用加锁。
#[derive(Default)]
pub struct TrafficStats {
    total_up: AtomicU64,
    total_down: AtomicU64,
    session_up: AtomicU64,
    session_down: AtomicU64,
}

impl TrafficStats {
    fn add_up(&self, n: u64) {
        self.total_up.fetch_add(n, Ordering::Relaxed);
        self.session_up.fetch_add(n, Ordering::Relaxed);
    }

    fn add_down(&self, n: u64) {
        self.total_down.fetch_add(n, Ordering::Relaxed);
        self.session_down.fetch_add(n, Ordering::Relaxed);
    }

    pub fn totals(&self) -> (u64, u64) {
        (
            self.total_up.load(Ordering::Relaxed),
            self.total_down.load(Ordering::Relaxed),
        )
    }

    pub fn session(&self) -> (u64, u64) {
        (
            self.session_up.load(Ordering::Relaxed),
            self.session_down.load(Ordering::Relaxed),
        )
    }

    /// 启动时把 `traffic.json` 里的历史累计灌进来
    pub fn set_totals(&self, up: u64, down: u64) {
        self.total_up.store(up, Ordering::Relaxed);
        self.total_down.store(down, Ordering::Relaxed);
    }

    /// 新连接开始：本次计数归零，累计保留
    pub fn reset_session(&self) {
        self.session_up.store(0, Ordering::Relaxed);
        self.session_down.store(0, Ordering::Relaxed);
    }
}

/// 先问系统要一个空闲端口（绑 0 再立刻释放）。
/// ssh 的 `-L` 需要具体端口号，只能这样先要一个；被别的进程抢走时 ssh 会因
/// `ExitOnForwardFailure` 退出，交给重连逻辑处理（与 Node 版一致）。
pub async fn pick_free_port() -> Option<u16> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.ok()?;
    let port = listener.local_addr().ok()?.port();
    drop(listener);
    Some(port)
}

/// `-L` 的转发规格：有中转时 ssh 只监听 `127.0.0.1:<listen_port>`（对应 JS 的 `forwardSpec`）
pub fn forward_spec(tunnel: &crate::config::Tunnel, listen_port: Option<u16>) -> String {
    match listen_port {
        Some(port) if port != tunnel.local_port => format!(
            "127.0.0.1:{}:{}:{}",
            port, tunnel.target.host, tunnel.target.port
        ),
        _ => tunnel.forward_spec.clone(),
    }
}

pub struct TrafficRelay {
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl TrafficRelay {
    /// 在 `host:port` 上监听，把连接转给 `127.0.0.1:<upstream_port>`；
    /// 端口被占用等错误原样返回，由调用方翻译成人话。
    pub async fn start(
        host: &str,
        port: u16,
        upstream_port: u16,
        stats: Arc<TrafficStats>,
    ) -> Result<Self, String> {
        let addr = if host.contains(':') && !host.starts_with('[') {
            format!("[{}]:{}", host, port) // IPv6 字面量
        } else {
            format!("{}:{}", host, port)
        };
        let listener = TcpListener::bind(&addr)
            .await
            .map_err(|err| err.to_string())?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let flag = shutdown.clone();
        let counters = stats.clone();
        let handle = tokio::spawn(async move {
            loop {
                if flag.load(Ordering::Relaxed) {
                    return;
                }
                match tokio::time::timeout(ACCEPT_TICK, listener.accept()).await {
                    Ok(Ok((client, _))) => {
                        let counters = counters.clone();
                        tokio::spawn(async move {
                            handle_client(client, upstream_port, counters).await;
                        });
                    }
                    Ok(Err(_)) => return, // 监听本身出错：交给看门狗的端口探测去发现
                    Err(_) => continue,
                }
            }
        });
        Ok(Self {
            shutdown,
            handle: Some(handle),
        })
    }

    /// 关掉监听（连接随 accept 任务一起断）
    pub fn close(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

impl Drop for TrafficRelay {
    fn drop(&mut self) {
        self.close();
    }
}

async fn handle_client(client: TcpStream, upstream_port: u16, stats: Arc<TrafficStats>) {
    let upstream = match TcpStream::connect(("127.0.0.1", upstream_port)).await {
        Ok(stream) => stream,
        // ssh 还没开始监听：直接关掉客户端连接（和"端口没人听"一个效果）
        Err(_) => return,
    };
    let _ = client.set_nodelay(true);
    let _ = upstream.set_nodelay(true);
    let (mut client_r, mut client_w) = client.into_split();
    let (mut upstream_r, mut upstream_w) = upstream.into_split();

    let up = stats.clone();
    let to_upstream = tokio::spawn(async move {
        let _ = copy_count(&mut client_r, &mut upstream_w, &up, true).await;
        let _ = upstream_w.shutdown().await;
    });
    let down = stats.clone();
    let to_client = tokio::spawn(async move {
        let _ = copy_count(&mut upstream_r, &mut client_w, &down, false).await;
        let _ = client_w.shutdown().await;
    });
    let _ = tokio::join!(to_upstream, to_client);
}

/// 边转发边计数：`up=true` 记上行，否则记下行
async fn copy_count<R, W>(
    reader: &mut R,
    writer: &mut W,
    stats: &TrafficStats,
    up: bool,
) -> std::io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; BUF_SIZE];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            return Ok(total);
        }
        writer.write_all(&buf[..n]).await?;
        if up {
            stats.add_up(n as u64);
        } else {
            stats.add_down(n as u64);
        }
        total += n as u64;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forward_spec_uses_internal_port() {
        let tunnel = crate::config::normalize_tunnel(
            &serde_json::json!({
                "id": "t", "localPort": 8080, "bindAddress": "127.0.0.1",
                "target": { "host": "10.0.0.1", "port": 80 }, "via": "d@e.test:22"
            }),
            0,
        )
        .expect("隧道配置应该合法");
        assert_eq!(
            forward_spec(&tunnel, None),
            "127.0.0.1:8080:10.0.0.1:80".to_string()
        );
        assert_eq!(
            forward_spec(&tunnel, Some(8080)),
            "127.0.0.1:8080:10.0.0.1:80".to_string()
        );
        assert_eq!(
            forward_spec(&tunnel, Some(51234)),
            "127.0.0.1:51234:10.0.0.1:80".to_string()
        );
    }

    #[test]
    fn stats_keep_totals_across_session_reset() {
        let stats = TrafficStats::default();
        stats.add_up(10);
        stats.add_down(5);
        assert_eq!(stats.totals(), (10, 5));
        assert_eq!(stats.session(), (10, 5));
        stats.reset_session();
        assert_eq!(stats.totals(), (10, 5));
        assert_eq!(stats.session(), (0, 0));
        stats.set_totals(100, 200);
        assert_eq!(stats.totals(), (100, 200));
    }
}
