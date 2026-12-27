use crate::Process;
use hickory_resolver::proto::{
    op::{Message, Query},
    rr::{Name, RData, RecordType},
};
use serde_json::json;
use shoes_test_support::free_address;
use shoes_test_support::{HANG_LIMIT, socks5::Socks5UdpAssociation};
use std::{net::Ipv4Addr, os::unix::fs::PermissionsExt, process::Command, time::Duration};

async fn query(port: u16, name: &str) -> Ipv4Addr {
    let association = Socks5UdpAssociation::connect("127.0.0.1", port)
        .await
        .unwrap();
    let mut request = Message::query();
    request.metadata.id = 92;
    request.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    let reply = association
        .send_to("198.18.0.1:53".parse().unwrap(), &request.to_vec().unwrap())
        .await
        .unwrap();
    let response = Message::from_vec(&reply).unwrap();
    assert_eq!(response.metadata.id, 92);
    let RData::A(ip) = response.answers[0].data else {
        panic!("missing synthetic address")
    };
    ip.0
}

#[tokio::test]
async fn fake_dns_reload_shutdown_and_crash_preserve_safe_mapping_state() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.yaml");
        let state = directory.path().join("fake.json");
        let port = shoes_test_support::free_port();
        let mut config = json!([
            {"dns_group":"shared", "dns_servers":"udp://127.0.0.1:9",
             "fake_ip":{"state_file":state,"max_entries":16,"ipv4_range":"198.18.0.0/24"}},
            {"address":format!("0.0.0.0:{port}"),"protocol":{"type":"socks","udp_enabled":true},
             "dns":{"servers":"shared"}}
        ]);
        std::fs::write(&path, config.to_string()).unwrap();
        let checked = Command::new(env!("CARGO_BIN_EXE_shoes"))
            .args(["check", "-t", "1"])
            .arg(&path)
            .output()
            .unwrap();
        assert!(checked.status.success(), "{:?}", checked);
        assert!(!state.exists(), "check must not acquire persistent state");

        let mut process = Process::start(&path, &["--no-reload"]);
        process.wait_for("Servers ready").await;
        let stable = query(port, "stable.example.").await;
        let mut failed = config.clone();
        failed.as_array_mut().unwrap().extend([
            json!({"dns_group":"candidate", "dns_servers":"system", "fake_ip":{
                "state_file":directory.path().join("candidate.json"),
                "ipv4_range":"198.19.0.0/24", "ipv6_range":"2001:2:1::/64", "max_entries":16
            }}),
            json!({"path":directory.path().join("missing/listener.sock"), "protocol":{"type":"socks"}}),
        ]);
        std::fs::write(&path, failed.to_string()).unwrap();
        process.signal(libc::SIGHUP);
        process.wait_for("Reload rejected; previous servers restored").await;
        assert_eq!(query(port, "stable.example.").await, stable);
        query(port, "after-rejection.example.").await;
        failed.as_array_mut().unwrap().pop();
        config = failed;
        config[0]["fake_ip"]["https_records"] = "suppress".into();
        std::fs::write(&path, config.to_string()).unwrap();
        process.signal(libc::SIGHUP);
        process.wait_for("Servers ready").await;
        assert_eq!(query(port, "stable.example.").await, stable);
        process.signal(libc::SIGTERM);
        assert!(process.exit().await.success());
        assert_eq!(
            std::fs::metadata(&state).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let mut process = Process::start(&path, &["--no-reload"]);
        process.wait_for("Servers ready").await;
        assert_eq!(query(port, "stable.example.").await, stable);
        let uncheckpointed = query(port, "crash.example.").await;
        process.signal(libc::SIGKILL);
        assert!(!process.exit().await.success());

        let mut process = Process::start(&path, &["--no-reload"]);
        process.wait_for("Servers ready").await;
        assert_eq!(query(port, "stable.example.").await, stable);
        assert_ne!(query(port, "crash.example.").await, uncheckpointed);
        process.signal(libc::SIGTERM);
        assert!(process.exit().await.success());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn fake_dns_reload_checkpoint_failure_keeps_the_service_available() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.yaml");
        let state = directory.path().join("fake.json");
        let port = shoes_test_support::free_port();
        let config = json!([
            {"dns_group":"shared", "dns_servers":"udp://127.0.0.1:9",
             "fake_ip":{"state_file":state,"max_entries":16}},
            {"address":format!("0.0.0.0:{port}"),"protocol":{"type":"socks","udp_enabled":true},
             "dns":{"servers":"shared"}}
        ]);
        std::fs::write(&path, config.to_string()).unwrap();
        let mut process = Process::start(&path, &["--no-reload"]);
        process.wait_for("Servers ready").await;
        let stable = query(port, "stable.example.").await;
        std::fs::remove_file(&state).unwrap();
        std::fs::create_dir(&state).unwrap();
        process.signal(libc::SIGHUP);
        process.wait_for("Servers ready").await;
        assert_eq!(query(port, "stable.example.").await, stable);
        std::fs::remove_dir(&state).unwrap();
        process.signal(libc::SIGTERM);
        assert!(process.exit().await.success());
        assert!(state.is_file());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn shutdown_during_reload_checkpoints_both_fake_ip_states() {
    for fail_candidate in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.yaml");
        let current = directory.path().join("current.json");
        let candidate = directory.path().join("candidate.json");
        let ntp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut config = json!([
            {"global_settings": {"ntp": null}},
            {"dns_group":"current", "dns_servers":"system", "fake_ip":{
                "state_file":current, "ipv4_range":"198.18.0.0/24", "max_entries":16
            }},
            {"address":free_address().to_string(), "protocol":{"type":"socks"},
             "dns":{"servers":"current"}}
        ]);
        std::fs::write(&path, config.to_string()).unwrap();
        let mut process = Process::start(&path, &["--no-reload"]);
        process.wait_for("Servers ready").await;

        config[0]["global_settings"]["ntp"] = json!({
            "server":ntp.local_addr().unwrap().to_string(), "timeout_secs":30
        });
        config.as_array_mut().unwrap().push(json!({
            "dns_group":"candidate", "dns_servers":"system", "fake_ip":{
                "state_file":candidate, "ipv4_range":"198.19.0.0/24",
                "ipv6_range":"2001:2:1::/64", "max_entries":16
            }
        }));
        std::fs::write(&path, config.to_string()).unwrap();
        process.signal(libc::SIGHUP);
        let mut request = [0; 48];
        let size = tokio::time::timeout(HANG_LIMIT, ntp.recv(&mut request))
            .await
            .expect("candidate did not start NTP synchronization")
            .unwrap();
        assert_eq!(size, request.len());

        // Removes earlier checkpoints so only shutdown can satisfy the assertions.
        for state in [&current, &candidate] {
            if state.try_exists().unwrap() {
                std::fs::remove_file(state).unwrap();
            }
        }
        if fail_candidate {
            std::fs::create_dir(&candidate).unwrap();
        }
        process.signal(libc::SIGTERM);
        let status = tokio::time::timeout(Duration::from_secs(5), process.exit())
            .await
            .expect("shutdown waited for the NTP timeout");
        assert_eq!(status.code(), Some(i32::from(fail_candidate)));
        assert!(current.is_file());
        if !fail_candidate {
            assert!(candidate.is_file());
        }
    }
}
