//! The harness's own boundary: the linker, the limits, the host's network checks. typehost's
//! tests are lid-credentials'; these keep the harness honest.

use std::{net::IpAddr, time::Instant};

use lid_mcp_oauth_harness::{HttpReq, Needs, Policy, Raw, check_request, non_public, shown_url_ok};

const NEEDS: Needs = Needs {
    instances: 1,
    tables: 0,
    memories: 1,
};

#[test]
fn a_component_importing_wasi_is_refused() {
    let wat = r#"(component (import "wasi:filesystem/types@0.2.0" (instance (export "stat" (func)))))"#;
    assert!(Raw::from_bytes(wat.as_bytes()).is_err());
    let err = lid_mcp_oauth_harness::Harness::from_bytes(wat.as_bytes())
        .err()
        .expect("refused");
    assert!(format!("{err:#}").contains("imports"), "{err:#}");
}

const LIMITS: &str = r#"
(component
  (core module $m
    (memory 1)
    (func $spin (export "spin") (loop $l (br $l)))
    (func (export "grow") (drop (memory.grow (i32.const 1100))))
    (func $r (export "recurse") (call $r))
    (func (export "ok"))
  )
  (core instance $i (instantiate $m))
  (func (export "spin") (canon lift (core func $i "spin")))
  (func (export "grow") (canon lift (core func $i "grow")))
  (func (export "recurse") (canon lift (core func $i "recurse")))
  (func (export "ok") (canon lift (core func $i "ok")))
)
"#;

#[test]
fn an_infinite_loop_traps_at_the_deadline_and_the_next_call_works() {
    let raw = Raw::from_bytes(LIMITS.as_bytes()).unwrap();
    let t = Instant::now();
    let err = raw.call("spin", 50, NEEDS).unwrap_err();
    let took = t.elapsed();
    assert!(format!("{err:?}").contains("interrupt"), "{err:?}");
    assert!(took.as_millis() >= 45 && took.as_millis() < 1000, "{took:?}");
    raw.call("ok", 50, NEEDS).unwrap();
}

#[test]
fn memory_over_64_mib_traps() {
    let raw = Raw::from_bytes(LIMITS.as_bytes()).unwrap();
    // 1100 pages of 64 KiB on top of one: just over 64 MiB.
    assert!(raw.call("grow", 50, NEEDS).is_err());
}

#[test]
fn deep_recursion_traps() {
    let raw = Raw::from_bytes(LIMITS.as_bytes()).unwrap();
    let err = raw.call("recurse", 1000, NEEDS).unwrap_err();
    assert!(format!("{err:?}").contains("stack"), "{err:?}");
}

#[test]
fn instance_limits_bind() {
    // The limits are one above `needs`: (0, 0, 0) allows one instance and one memory, too few
    // for a component with two.
    let tight = Needs {
        instances: 0,
        tables: 0,
        memories: 0,
    };
    let two = r#"(component
      (core module $a (memory 1)) (core module $b (memory 1) (func (export "ok")))
      (core instance (instantiate $a)) (core instance $i (instantiate $b))
      (func (export "ok") (canon lift (core func $i "ok"))))"#;
    let raw2 = Raw::from_bytes(two.as_bytes()).unwrap();
    assert!(raw2.call("ok", 50, tight).is_err());
    assert!(
        raw2.call(
            "ok",
            50,
            Needs {
                instances: 2,
                tables: 0,
                memories: 2
            }
        )
        .is_ok()
    );
}

fn req(url: &str) -> HttpReq {
    HttpReq {
        method: "GET".into(),
        url: url.into(),
        headers: vec![],
        body: vec![],
    }
}

#[test]
fn the_network_checks_for_a_bound_hosts_type() {
    let public = |_: &str| IpAddr::from([52, 94, 236, 248]);
    let any = Policy::AnyHost;
    for good in [
        "https://auth.example.com/token",
        "https://auth.example.com:443/token?x=1",
        "https://AUTH.example.com/",
    ] {
        assert!(check_request(&req(good), &any, &public).is_ok(), "{good}");
    }
    for bad in [
        "http://auth.example.com/",
        "https://169.254.169.254/",
        "https://[::1]/",
        "https://2130706433/",
        "https://localhost/",
        "https://db/",
        "https://metadata.google.internal/",
        "https://x.svc.cluster.local/",
        "https://auth.example.com:8443/",
        "https://user:pw@auth.example.com/",
        "https://auth.example.com/#f",
        "https://auth.example.com./",
    ] {
        assert!(check_request(&req(bad), &any, &public).is_err(), "{bad}");
    }
    let private = |_: &str| IpAddr::from([10, 0, 0, 1]);
    assert!(check_request(&req("https://auth.example.com/"), &any, &private).is_err());
    // An existing credential: only the apply host and the fetch hosts.
    let only = Policy::Hosts(vec!["mcp.example.com".into(), "auth.example.com".into()]);
    assert!(check_request(&req("https://mcp.example.com/mcp"), &only, &public).is_ok());
    assert!(check_request(&req("https://auth.example.com/token"), &only, &public).is_ok());
    assert!(check_request(&req("https://other.example.com/"), &only, &public).is_err());
    let mut big = req("https://auth.example.com/");
    big.body = vec![0; 64 * 1024 + 1];
    assert!(check_request(&big, &any, &public).is_err());
    for h in [
        "Host",
        "Cookie",
        "Forwarded",
        "X-Forwarded-For",
        "X-Real-IP",
        "Proxy-Authorization",
        "X-Lid-Sandbox",
    ] {
        let mut r = req("https://auth.example.com/");
        r.headers.push((h.into(), "x".into()));
        assert!(check_request(&r, &any, &public).is_err(), "{h}");
    }
    // Authorization is allowed (the token endpoint's Basic client authentication).
    let mut r = req("https://auth.example.com/");
    r.headers.push(("Authorization".into(), "Basic x".into()));
    assert!(check_request(&r, &any, &public).is_ok());
}

#[test]
fn shown_urls() {
    assert!(shown_url_ok("https://auth.example.com/authorize?x=1"));
    for bad in [
        "http://auth.example.com/",
        "https://auth.example.com:8443/",
        "https://10.0.0.1/",
        "https://user@auth.example.com/",
        "javascript:alert(1)",
    ] {
        assert!(!shown_url_ok(bad), "{bad}");
    }
}

#[test]
fn addresses() {
    for ip in [
        "10.1.2.3",
        "127.0.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "192.168.1.1",
        "172.16.0.1",
        "0.0.0.0",
        "::1",
        "fd00::1",
        "fe80::1",
        "::ffff:10.0.0.1",
    ] {
        assert!(non_public(ip.parse().unwrap()), "{ip}");
    }
    for ip in ["52.94.236.248", "2600:1f18::1"] {
        assert!(!non_public(ip.parse().unwrap()), "{ip}");
    }
}
