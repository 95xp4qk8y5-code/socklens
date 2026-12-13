use socklens::attrib::{
    extract_docker_id_from_cgroup, extract_ssh_tunnels, find_git_info, redact_cmdline,
};
use socklens::model::{BindScope, Proto, ServiceKind, SocketEntry};
use socklens::probe::probe_socket;
use socklens::render::render_table;
use socklens::scan::{parse_proc_ipv4_hex, parse_proc_ipv6_hex, parse_proc_net_table};
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener};
use std::thread;

#[test]
fn parses_linux_proc_net_ipv4_and_ipv6_entries() {
    let table_v4 = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0EBD 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 123456
   1: 00000000:0050 00000000:0000 01 00000000:00000000 00:00000000 00000000     0        0 999999
";
    let parsed = parse_proc_net_table(table_v4, Proto::Tcp);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(parsed[0].port, 3773);
    assert_eq!(parsed[0].inode, 123456);

    let (ip6, port6) = parse_proc_ipv6_hex("00000000000000000000000001000000:1F90").unwrap();
    assert_eq!(ip6, IpAddr::V6(Ipv6Addr::LOCALHOST));
    assert_eq!(port6, 8080);

    let (ip4_any, port80) = parse_proc_ipv4_hex("00000000:0050").unwrap();
    assert_eq!(ip4_any, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    assert_eq!(port80, 80);
}

#[test]
fn extracts_ssh_tunnels_docker_ids_and_redacts_secrets() {
    let args: Vec<String> = [
        "ssh",
        "-N",
        "-L",
        "127.0.0.1:8080:127.0.0.1:80",
        "-D1080",
        "user@host",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let tunnels = extract_ssh_tunnels(&args);
    assert_eq!(tunnels, vec!["-L 127.0.0.1:8080:127.0.0.1:80", "-D 1080"]);

    let cgroup = "0::/system.slice/docker-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.scope\n";
    assert_eq!(
        extract_docker_id_from_cgroup(cgroup).as_deref(),
        Some("0123456789ab")
    );

    let secret_args: Vec<String> = [
        "node",
        "server.js",
        "--token",
        "supersecret123",
        "API_KEY=xyz999",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let redacted = redact_cmdline(&secret_args);
    assert!(!redacted.contains("supersecret123"));
    assert!(!redacted.contains("xyz999"));
    assert!(redacted.contains("[REDACTED]"));
}

#[test]
fn finds_git_repo_and_branch_from_nested_directory() {
    let base = std::env::temp_dir().join(format!("socklens-git-test-{}", std::process::id()));
    let nested = base.join("apps/api");
    let dot_git = base.join(".git");
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&nested).unwrap();
    fs::create_dir_all(&dot_git).unwrap();
    fs::write(dot_git.join("HEAD"), "ref: refs/heads/feat/dashboard\n").unwrap();

    let info = find_git_info(&nested).unwrap();
    assert_eq!(info.branch, "feat/dashboard");
    assert!(info.repo.starts_with("socklens-git-test-"));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn probes_live_local_http_listener_and_renders_accessible_table() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 256];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        }
    });

    let mut entry = SocketEntry {
        proto: Proto::Tcp,
        local_ip: "127.0.0.1".to_string(),
        port,
        scope: BindScope::Loopback,
        pid: Some(std::process::id()),
        process_name: Some("socklens-test".to_string()),
        cmdline: Some("socklens-test --port 0".to_string()),
        cwd: None,
        rss_kb: Some(24576),
        kind: ServiceKind::GitProject,
        git: None,
        docker_id: None,
        ssh_tunnels: vec![],
        context_label: "demo-app (main)".to_string(),
        probe: None,
    };

    let status = probe_socket(&entry, 800);
    handle.join().unwrap();

    assert!(status.ok);
    assert_eq!(status.summary, "HTTP 200");
    entry.probe = Some(status);

    let table = render_table(&[entry], true);
    assert!(table.contains("[LOCAL]"));
    assert!(table.contains("[GIT]"));
    assert!(table.contains("[UP] HTTP 200"));
    assert!(table.contains("24.0M"));
}
