//! ssh 命令层（对应 `src/ssh.mjs` 的纯函数部分）。
//!
//! 只有参数拼装与命令展示在这里；spawn / askpass / killTree 属于 supervisor 里程碑（M2）。

use serde_json::Value;

use crate::config::{expand_home, AuthMode, Config, Tunnel};

/// ssh 可执行文件：字符串或数组（数组便于测试 / 自定义包装脚本）
pub fn command_prefix(tunnel: &Tunnel, config: &Config) -> Vec<String> {
    let bin = tunnel
        .ssh_bin
        .clone()
        .unwrap_or_else(|| config.ssh.bin.clone());
    match bin {
        Value::Array(items) => items.iter().map(text).collect(),
        other => vec![text(&other)],
    }
}

fn text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn quote_arg(arg: &str) -> String {
    if arg.is_empty() {
        return "\"\"".into();
    }
    let safe = arg.chars().all(|c| {
        c.is_ascii_alphanumeric() || matches!(c, '_' | '@' | '%' | '+' | '=' | ':' | ',' | '.' | '/' | '\\' | '~' | '^' | '-')
    });
    if safe {
        arg.to_string()
    } else {
        format!("\"{}\"", arg.replace('"', "\\\""))
    }
}

/// 给 UI / CLI 看的“等价命令”
pub fn format_command(prefix: &[String], args: &[String]) -> String {
    prefix
        .iter()
        .chain(args.iter())
        .map(|a| quote_arg(a))
        .collect::<Vec<_>>()
        .join(" ")
}

fn num(value: f64) -> String {
    if value.fract() == 0.0 {
        format!("{}", value as i64)
    } else {
        format!("{}", value)
    }
}

/// 构建 `ssh -N -L …` 参数（逐条对应 `buildSshArgs`）
pub fn build_ssh_args(tunnel: &Tunnel, config: &Config, secret: Option<&str>) -> Vec<String> {
    build_ssh_args_with_port(tunnel, config, secret, None)
}

/// 同上，但可以把 `-L` 的监听端口换成计量中转的内部端口
/// （对应 JS `buildSshArgs` 的 `options.listenPort`）
pub fn build_ssh_args_with_port(
    tunnel: &Tunnel,
    config: &Config,
    secret: Option<&str>,
    listen_port: Option<u16>,
) -> Vec<String> {
    let cfg = &config.ssh;
    let auth = &tunnel.auth;
    let has_secret = secret.map(|s| !s.is_empty()).unwrap_or(false);

    let mut args: Vec<String> = vec!["-N".into(), "-T".into()];
    let opt = |args: &mut Vec<String>, v: String| {
        args.push("-o".into());
        args.push(v);
    };

    opt(&mut args, "ExitOnForwardFailure=yes".into());
    opt(&mut args, format!("ConnectTimeout={}", num(cfg.connect_timeout)));
    opt(
        &mut args,
        format!("ServerAliveInterval={}", num(cfg.server_alive_interval)),
    );
    opt(
        &mut args,
        format!("ServerAliveCountMax={}", num(cfg.server_alive_count_max)),
    );
    opt(
        &mut args,
        format!("StrictHostKeyChecking={}", cfg.strict_host_key_checking),
    );
    opt(&mut args, "TCPKeepAlive=yes".into());

    if auth.mode == AuthMode::Password {
        // 密码登录：只走密码 / keyboard-interactive，不做公钥探测
        opt(&mut args, "PubkeyAuthentication=no".into());
        opt(
            &mut args,
            "PreferredAuthentications=password,keyboard-interactive".into(),
        );
        opt(&mut args, "NumberOfPasswordPrompts=1".into());
    }

    let needs_prompt = auth.mode == AuthMode::Password || has_secret;
    opt(
        &mut args,
        if cfg.batch_mode && !needs_prompt {
            "BatchMode=yes".into()
        } else {
            "BatchMode=no".into()
        },
    );

    if tunnel.via.port != 0 {
        args.push("-p".into());
        args.push(tunnel.via.port.to_string());
    }
    if let Some(jump) = &tunnel.via.proxy_jump {
        args.push("-J".into());
        args.push(jump.clone());
    }
    if let Some(cmd) = &tunnel.via.proxy_command {
        opt(&mut args, format!("ProxyCommand={}", cmd));
    }

    let identity = if !auth.identity_file.is_empty() {
        Some(auth.identity_file.clone())
    } else {
        tunnel.via.identity_file.clone()
    };
    if let Some(path) = identity.filter(|_| auth.mode != AuthMode::Password) {
        args.push("-i".into());
        args.push(expand_home(&path));
    }
    if let Some(known) = &tunnel.via.known_hosts_file {
        opt(&mut args, format!("UserKnownHostsFile={}", expand_home(known)));
    }

    args.extend(cfg.extra_args.iter().cloned());
    args.extend(tunnel.extra_args.iter().cloned());
    args.push("-L".into());
    args.push(crate::meter::forward_spec(tunnel, listen_port));
    args.push(match &tunnel.via.user {
        Some(user) if !user.is_empty() => format!("{}@{}", user, tunnel.via.host),
        _ => tunnel.via.host.clone(),
    });
    args
}

/// `openOnUp` 打开的地址：路径拼到 `scheme://host:localPort`，完整 URL 原样用
pub fn open_url(tunnel: &Tunnel) -> String {
    let host = match tunnel.bind_address.as_str() {
        "0.0.0.0" | "::" => "127.0.0.1".to_string(),
        other => other.to_string(),
    };
    let scheme = if tunnel.scheme == "https" { "https" } else { "http" };
    let host_part = if host.contains(':') {
        format!("[{}]", host)
    } else {
        host
    };
    let base = format!("{}://{}:{}", scheme, host_part, tunnel.local_port);
    let raw = tunnel.url.trim();
    if raw.is_empty() {
        return format!("{}/", base);
    }
    if raw.contains("://") && raw.split("://").next().is_some_and(|s| {
        let mut chars = s.chars();
        chars.next().is_some_and(|c| c.is_ascii_alphabetic())
            && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))
    }) {
        return raw.to_string();
    }
    if raw.starts_with('/') {
        format!("{}{}", base, raw)
    } else {
        format!("{}/{}", base, raw)
    }
}

// ---------------------------------------------------------------- 进程与 askpass

/// 生成/更新 askpass 小帮手（对应 `ensureAskpassHelper`）。
///
/// Windows 上 `SSH_ASKPASS` 必须是可直接 `CreateProcess` 的目标，实测 `.cmd` 可行；
/// POSIX 给 shebang 脚本加可执行位。
pub fn ensure_askpass_helper(data_dir: &std::path::Path) -> Result<std::path::PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("取当前可执行文件路径失败: {}", e))?;
    let is_win = cfg!(windows);
    let helper = data_dir.join(if is_win { "askpass.cmd" } else { "askpass.sh" });
    let quoted = format!("\"{}\"", exe.display().to_string().replace('"', "\\\""));
    let content = if is_win {
        format!("@echo off\r\n{} --askpass %*\r\n", quoted)
    } else {
        format!("#!/bin/sh\nexec {} --askpass \"$@\"\n", quoted)
    };

    std::fs::create_dir_all(data_dir).map_err(|e| format!("创建数据目录失败: {}", e))?;
    let current = std::fs::read_to_string(&helper).unwrap_or_default();
    if current != content {
        std::fs::write(&helper, content).map_err(|e| format!("写入 askpass 失败: {}", e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700));
        }
    }
    Ok(helper)
}

/// ssh 子进程的额外环境：凭据只走环境变量，不落盘（对应 `askpassEnv`）
pub fn askpass_env(helper: &std::path::Path, secret: &str) -> Vec<(String, String)> {
    if secret.is_empty() {
        return Vec::new();
    }
    vec![
        ("SSH_ASKPASS".to_string(), helper.display().to_string()),
        ("SSH_ASKPASS_REQUIRE".to_string(), "force".to_string()),
        ("SSHPROXY_SSH_SECRET".to_string(), secret.to_string()),
        // 个别平台在没有 DISPLAY 时会跳过 askpass
        (
            "DISPLAY".to_string(),
            std::env::var("DISPLAY").unwrap_or_else(|_| ":0".to_string()),
        ),
    ]
}

/// 杀掉 ssh 进程树：Windows 用 `taskkill /T /F` 连子进程一起杀，POSIX 打进程组
pub fn kill_tree(pid: u32) {
    if pid == 0 {
        return;
    }
    // 注意：这里必须用 `#[cfg]` 而不是 `if cfg!(..)`——后者两边都会编译，
    // 而 `libc` 只在 unix 目标上声明，Windows 下会 "cannot find crate libc"。
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    #[cfg(unix)]
    {
        // 我们 spawn 的 ssh 是进程组组长（`process_group(0)`），所以要打 -pid；
        // 但**别人的孤儿**（比如测试里手工起的 ssh）不是组长，`kill(-pid)` 会 ESRCH。
        // 两条都发一遍：对组长有效的是前者，对普通进程有效的是后者，互相不冲突。
        let pid_i = pid as i32;
        unsafe {
            libc::kill(-pid_i, libc::SIGTERM);
            libc::kill(pid_i, libc::SIGTERM);
        }
        // 给 ssh 一点体面退出的时间；放到独立线程里，别阻塞 tokio 的工作线程
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            let pid_i = pid as i32;
            unsafe {
                libc::kill(-pid_i, libc::SIGKILL);
                libc::kill(pid_i, libc::SIGKILL);
            }
        });
    }
}

pub fn process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if cfg!(windows) {
        let Ok(output) = std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {}", pid), "/NH", "/FO", "CSV"])
            .output()
        else {
            return false;
        };
        let text = String::from_utf8_lossy(&output.stdout);
        text.contains(&format!("\"{}\"", pid))
    } else {
        std::path::Path::new(&format!("/proc/{}", pid)).exists()
    }
}

/// 读进程命令行（孤儿回收要按 `-N` 与本隧道的 `-L` 规格匹配，避免误杀别人的 ssh）
pub fn read_cmdline(pid: u32) -> String {
    if pid == 0 {
        return String::new();
    }
    if cfg!(windows) {
        let script = format!(
            "$p = Get-CimInstance Win32_Process -Filter \"ProcessId={}\"; if ($p) {{ $p.CommandLine }}",
            pid
        );
        let Ok(output) = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
        else {
            return String::new();
        };
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    } else {
        let Ok(output) = std::process::Command::new("ps")
            .args(["-o", "args=", "-p", &pid.to_string()])
            .output()
        else {
            return String::new();
        };
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::normalize_config;
    use serde_json::json;
    use std::path::Path;

    fn config_with(tunnels: serde_json::Value, ssh: serde_json::Value) -> Config {
        normalize_config(
            &json!({ "ssh": ssh, "tunnels": tunnels }),
            Path::new("unit-tunnels.json"),
        )
        .unwrap()
    }

    fn simple_config() -> Config {
        config_with(
            json!([{
                "id": "app",
                "localPort": 8080,
                "target": { "host": "10.0.0.12", "port": 8080 },
                "via": { "user": "deploy", "host": "edge.test", "port": 22, "identityFile": "/keys/id_ed25519" }
            }]),
            json!({ "bin": "ssh" }),
        )
    }

    #[test]
    fn ssh_args_are_byte_stable() {
        let config = simple_config();
        let args = build_ssh_args(&config.tunnels[0], &config, None);
        assert_eq!(
            args.join(" "),
            "-N -T -o ExitOnForwardFailure=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 \
             -o ServerAliveCountMax=3 -o StrictHostKeyChecking=accept-new -o TCPKeepAlive=yes \
             -o BatchMode=yes -p 22 -i /keys/id_ed25519 \
             -L 127.0.0.1:8080:10.0.0.12:8080 deploy@edge.test"
        );
    }

    #[test]
    fn password_mode_disables_publickey_and_batchmode() {
        let config = config_with(
            json!([{
                "id": "app",
                "localPort": 8080,
                "via": "deploy@edge.test:22",
                "auth": { "mode": "password", "password": "enc:v1:AAAA:BBBB:CCCC" }
            }]),
            json!({ "bin": "ssh" }),
        );
        let args = build_ssh_args(&config.tunnels[0], &config, None).join(" ");
        assert!(args.contains("-o PubkeyAuthentication=no"));
        assert!(args.contains("-o PreferredAuthentications=password,keyboard-interactive"));
        assert!(args.contains("-o BatchMode=no"));
        assert!(!args.contains(" -i "));
    }

    #[test]
    fn secret_flips_batchmode_off() {
        let config = simple_config();
        let with_secret = build_ssh_args(&config.tunnels[0], &config, Some("pw")).join(" ");
        assert!(with_secret.contains("-o BatchMode=no"));
        let without = build_ssh_args(&config.tunnels[0], &config, None).join(" ");
        assert!(without.contains("-o BatchMode=yes"));
    }

    #[test]
    fn proxy_jump_and_known_hosts_are_passed() {
        let config = config_with(
            json!([{
                "id": "app",
                "localPort": 8080,
                "via": { "host": "edge.test", "proxyJump": "jump@bastion.test:22", "knownHostsFile": "/keys/known_hosts" }
            }]),
            json!({ "bin": "ssh" }),
        );
        let args = build_ssh_args(&config.tunnels[0], &config, None).join(" ");
        assert!(args.contains("-J jump@bastion.test:22"));
        assert!(args.contains("-o UserKnownHostsFile=/keys/known_hosts"));
    }

    #[test]
    fn command_prefix_supports_array_bin() {
        let config = config_with(json!([]), json!({ "bin": ["/usr/bin/node", "fake-ssh.mjs"] }));
        let tunnel = crate::config::normalize_tunnel(
            &json!({ "id": "a", "localPort": 8080, "via": "d@e.test:22" }),
            0,
        )
        .unwrap();
        assert_eq!(
            command_prefix(&tunnel, &config),
            vec!["/usr/bin/node".to_string(), "fake-ssh.mjs".to_string()]
        );
    }

    #[test]
    fn format_command_quotes_only_when_needed() {
        let text = format_command(
            &["ssh".to_string()],
            &["-L".to_string(), "a b".to_string(), "-p".to_string(), "22".to_string()],
        );
        assert_eq!(text, "ssh -L \"a b\" -p 22");
    }

    #[test]
    fn open_url_handles_path_and_full_url() {
        let mut tunnel = crate::config::normalize_tunnel(
            &json!({ "id": "a", "localPort": 8080, "via": "d@e.test:22" }),
            0,
        )
        .unwrap();
        assert_eq!(open_url(&tunnel), "http://127.0.0.1:8080/");
        tunnel.url = "/admin/login".to_string();
        assert_eq!(open_url(&tunnel), "http://127.0.0.1:8080/admin/login");
        tunnel.url = "https://example.com/x".to_string();
        assert_eq!(open_url(&tunnel), "https://example.com/x");
        tunnel.url = String::new();
        tunnel.bind_address = "0.0.0.0".to_string();
        tunnel.scheme = "https".to_string();
        assert_eq!(open_url(&tunnel), "https://127.0.0.1:8080/");
    }
}