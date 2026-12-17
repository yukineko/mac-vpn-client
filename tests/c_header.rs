//! R3: the hand-written C header include/ryke_vpn.h matches the Rust FFI layer.
//! Builds the staticlib with a nested cargo, compiles tests/c/smoke.c against it with `cc`,
//! runs it, and cross-checks its key=value output with Rust-side size_of / offset_of! / constants.

use std::collections::HashMap;
use std::ffi::{c_char, c_void};
use std::mem::{offset_of, size_of};
use std::path::{Path, PathBuf};
use std::process::Command;

use ryke_eval::ffi::{
    RykeConnectParams, RykeRoute, RykeSession, RykeTunnelInfo, RYKE_ERR_ARG, RYKE_ERR_BUFFER,
    RYKE_ERR_IKE, RYKE_ERR_PANIC, RYKE_ERR_SIGNER, RYKE_ERR_TIMEOUT, RYKE_MAX_DNS,
    RYKE_MAX_ROUTES, RYKE_OK,
};

/// Every FFI function assigned to a variable typed as the header declares it
/// (ryke_sign_fn is `int32_t (*)(void*, const uint8_t[32], uint8_t*, size_t, size_t*)`).
#[test]
fn ffi_functions_match_header_signatures() {
    type SignFn =
        Option<unsafe extern "C-unwind" fn(*mut c_void, *const u8, *mut u8, usize, *mut usize) -> i32>;

    let _: unsafe extern "C" fn(*const RykeConnectParams, *mut *mut RykeSession, *mut RykeTunnelInfo) -> i32 =
        ryke_eval::ffi::ryke_vpn_connect;
    let _: unsafe extern "C" fn(*mut RykeSession, *const u8, usize) -> i32 =
        ryke_eval::ffi::ryke_vpn_send;
    let _: unsafe extern "C" fn(*mut RykeSession, *mut u8, usize, *mut usize, u32) -> i32 =
        ryke_eval::ffi::ryke_vpn_recv;
    let _: unsafe extern "C" fn(*mut RykeSession) = ryke_eval::ffi::ryke_vpn_free;
    let _: extern "C" fn(u64, u64) -> i32 = ryke_eval::ffi::ryke_vpn_needs_rotation;
    let _: unsafe extern "C" fn(
        *const ryke_eval::ffi::RykeEapTlsParams,
        *mut *mut RykeSession,
        *mut RykeTunnelInfo,
    ) -> i32 = ryke_eval::ffi::ryke_vpn_connect_eap_tls;
    let _: unsafe extern "C" fn(*mut RykeSession) -> i32 = ryke_eval::ffi::ryke_vpn_disconnect;
    let _: unsafe extern "C" fn(*mut RykeSession) -> i32 = ryke_eval::ffi::ryke_vpn_update_address;
    let _: unsafe extern "C" fn(*mut c_char, usize) -> usize = ryke_eval::ffi::ryke_vpn_last_error;
    let _: unsafe extern "C" fn(
        SignFn,
        *mut c_void,
        *const u8,
        usize,
        *const c_char,
        *const c_char,
        *mut u8,
        usize,
        *mut usize,
    ) -> i32 = ryke_eval::ffi::ryke_vpn_build_csr;
}

#[test]
fn status_codes_values() {
    assert_eq!(RYKE_OK, 0);
    assert_eq!(RYKE_ERR_ARG, -1);
    assert_eq!(RYKE_ERR_IKE, -2);
    assert_eq!(RYKE_ERR_SIGNER, -3);
    assert_eq!(RYKE_ERR_BUFFER, -4);
    assert_eq!(RYKE_ERR_TIMEOUT, -5);
    assert_eq!(RYKE_ERR_PANIC, -6);
    assert_eq!(RYKE_MAX_DNS, 4);
    assert_eq!(RYKE_MAX_ROUTES, 16);
}

/// SDK for `cc`: an explicit SDKROOT wins; otherwise the macOS SDK of the developer
/// directory chosen by `xcode-select`. Without this, `cc` can pick a Command Line Tools
/// SDK newer than its linker (`ld: tapi error: malformed file ... unknown architecture`).
fn selected_sdk_root() -> Option<String> {
    if std::env::var_os("SDKROOT").is_some() {
        return None;
    }
    let dev = Command::new("xcode-select").arg("-p").output().ok()?;
    let dev = String::from_utf8(dev.stdout).ok()?.trim().to_string();
    let sdk = Command::new("xcrun")
        .env("DEVELOPER_DIR", &dev)
        .args(["--sdk", "macosx", "--show-sdk-path"])
        .output()
        .ok()?;
    let sdk = String::from_utf8(sdk.stdout).ok()?.trim().to_string();
    (!sdk.is_empty()).then_some(sdk)
}

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

struct StaticLib {
    archive: PathBuf,
    native_libs: Vec<String>,
}

/// Run `cargo rustc --lib --crate-type staticlib --message-format=json -- --print native-static-libs`.
/// The native-static-libs note is a compiler diagnostic; cargo replays cached diagnostics for a
/// fresh unit, but to be safe we scan both stdout (JSON compiler-message) and stderr, and fall back
/// to a dedicated target dir (always a cold build the first time) if no note is seen.
fn run_nested(target_dir: Option<&Path>) -> (Option<PathBuf>, Option<Vec<String>>) {
    let mut cmd = Command::new(env!("CARGO"));
    cmd.current_dir(manifest_dir())
        .args(["rustc", "--lib", "--crate-type", "staticlib", "--message-format=json"]);
    if let Some(d) = target_dir {
        cmd.arg("--target-dir").arg(d);
    }
    cmd.args(["--", "--print", "native-static-libs"]);
    let out = cmd.output().expect("spawn nested cargo");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "nested cargo failed:\n{stderr}");

    let mut archive = None;
    let mut libs: Option<Vec<String>> = None;
    for line in stdout.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else { continue };
        match v["reason"].as_str() {
            Some("compiler-artifact") => {
                let is_static = v["target"]["crate_types"]
                    .as_array()
                    .map_or(false, |a| a.iter().any(|t| t == "staticlib"));
                if is_static {
                    if let Some(f) = v["filenames"].as_array() {
                        for f in f.iter().filter_map(|f| f.as_str()) {
                            if f.ends_with(".a") {
                                archive = Some(PathBuf::from(f));
                            }
                        }
                    }
                }
            }
            Some("compiler-message") => {
                if let Some(m) = v["message"]["message"].as_str() {
                    if let Some(rest) = m.split("native-static-libs:").nth(1) {
                        libs = Some(rest.split_whitespace().map(str::to_owned).collect());
                    }
                }
            }
            _ => {}
        }
    }
    for line in stderr.lines() {
        if let Some(rest) = line.split("native-static-libs:").nth(1) {
            libs = Some(rest.split_whitespace().map(str::to_owned).collect());
        }
    }
    (archive, libs)
}

fn build_staticlib() -> StaticLib {
    let (archive, libs) = run_nested(None);
    if let (Some(archive), Some(native_libs)) = (archive.clone(), libs) {
        return StaticLib { archive, native_libs };
    }
    // Fresh dedicated target dir under target/ so the note is guaranteed to be emitted.
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("c_header_staticlib");
    let (archive, libs) = run_nested(Some(&dir));
    StaticLib {
        archive: archive.expect("staticlib .a path in cargo JSON output"),
        native_libs: libs.expect("native-static-libs note from rustc"),
    }
}

fn build_and_run_smoke() -> String {
    let lib = build_staticlib();
    assert!(lib.archive.exists(), "missing {}", lib.archive.display());

    let root = manifest_dir();
    let out_dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("c_header");
    std::fs::create_dir_all(&out_dir).unwrap();
    let exe = out_dir.join("smoke");
    let _ = std::fs::remove_file(&exe);

    let mut cc = Command::new("cc");
    if let Some(sdk) = selected_sdk_root() {
        cc.env("SDKROOT", sdk);
    }
    let cc = cc
        .current_dir(&root)
        .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-I", "include"])
        .arg("tests/c/smoke.c")
        .arg(&lib.archive)
        .args(&lib.native_libs)
        .arg("-o")
        .arg(&exe)
        .output()
        .expect("spawn cc");
    assert!(
        cc.status.success(),
        "cc failed (native libs: {:?}):\n{}",
        lib.native_libs,
        String::from_utf8_lossy(&cc.stderr)
    );

    let run = Command::new(&exe).output().expect("run smoke");
    let stdout = String::from_utf8_lossy(&run.stdout).into_owned();
    assert!(
        run.status.success(),
        "smoke exited with {:?}\nstdout:\n{stdout}\nstderr:\n{}",
        run.status.code(),
        String::from_utf8_lossy(&run.stderr)
    );
    stdout
}

fn parse(out: &str) -> HashMap<String, String> {
    out.lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

fn num(m: &HashMap<String, String>, key: &str) -> i64 {
    m.get(key)
        .unwrap_or_else(|| panic!("smoke did not print {key}"))
        .parse()
        .unwrap_or_else(|_| panic!("non-numeric {key}"))
}

#[test]
fn c_smoke_matches_rust_layout_and_codes() {
    let out = build_and_run_smoke();
    let m = parse(&out);

    // Sizes.
    let sizes: [(&str, usize); 3] = [
        ("RykeConnectParams", size_of::<RykeConnectParams>()),
        ("RykeRoute", size_of::<RykeRoute>()),
        ("RykeTunnelInfo", size_of::<RykeTunnelInfo>()),
    ];
    for (name, rust) in sizes {
        assert_eq!(num(&m, &format!("sizeof.{name}")), rust as i64, "sizeof {name}");
    }

    // Offsets of every field.
    let mut offsets: Vec<(&str, &str, usize)> = vec![
        ("RykeConnectParams", "server", offset_of!(RykeConnectParams, server)),
        ("RykeConnectParams", "client_id_dns", offset_of!(RykeConnectParams, client_id_dns)),
        ("RykeConnectParams", "client_chain_der", offset_of!(RykeConnectParams, client_chain_der)),
        ("RykeConnectParams", "client_chain_len", offset_of!(RykeConnectParams, client_chain_len)),
        ("RykeConnectParams", "ca_der", offset_of!(RykeConnectParams, ca_der)),
        ("RykeConnectParams", "ca_len", offset_of!(RykeConnectParams, ca_len)),
        ("RykeConnectParams", "server_id_dns", offset_of!(RykeConnectParams, server_id_dns)),
        ("RykeConnectParams", "sign", offset_of!(RykeConnectParams, sign)),
        ("RykeConnectParams", "sign_ctx", offset_of!(RykeConnectParams, sign_ctx)),
        ("RykeConnectParams", "now_unix", offset_of!(RykeConnectParams, now_unix)),
        ("RykeConnectParams", "timeout_ms", offset_of!(RykeConnectParams, timeout_ms)),
    ];
    offsets.extend([
        ("RykeRoute", "start", offset_of!(RykeRoute, start)),
        ("RykeRoute", "end", offset_of!(RykeRoute, end)),
    ]);
    offsets.extend([
        ("RykeTunnelInfo", "has_ipv4", offset_of!(RykeTunnelInfo, has_ipv4)),
        ("RykeTunnelInfo", "ipv4", offset_of!(RykeTunnelInfo, ipv4)),
        ("RykeTunnelInfo", "dns_truncated", offset_of!(RykeTunnelInfo, dns_truncated)),
        ("RykeTunnelInfo", "routes_truncated", offset_of!(RykeTunnelInfo, routes_truncated)),
        ("RykeTunnelInfo", "dns_count", offset_of!(RykeTunnelInfo, dns_count)),
        ("RykeTunnelInfo", "dns", offset_of!(RykeTunnelInfo, dns)),
        ("RykeTunnelInfo", "route_count", offset_of!(RykeTunnelInfo, route_count)),
        ("RykeTunnelInfo", "routes", offset_of!(RykeTunnelInfo, routes)),
    ]);
    assert_eq!(offsets.len(), 11 + 2 + 8);
    for (ty, field, rust) in offsets {
        assert_eq!(num(&m, &format!("offsetof.{ty}.{field}")), rust as i64, "offsetof {ty}.{field}");
    }

    // Constants.
    let consts: [(&str, i64); 9] = [
        ("RYKE_OK", RYKE_OK as i64),
        ("RYKE_ERR_ARG", RYKE_ERR_ARG as i64),
        ("RYKE_ERR_IKE", RYKE_ERR_IKE as i64),
        ("RYKE_ERR_SIGNER", RYKE_ERR_SIGNER as i64),
        ("RYKE_ERR_BUFFER", RYKE_ERR_BUFFER as i64),
        ("RYKE_ERR_TIMEOUT", RYKE_ERR_TIMEOUT as i64),
        ("RYKE_ERR_PANIC", RYKE_ERR_PANIC as i64),
        ("RYKE_MAX_DNS", RYKE_MAX_DNS as i64),
        ("RYKE_MAX_ROUTES", RYKE_MAX_ROUTES as i64),
    ];
    for (name, rust) in consts {
        assert_eq!(num(&m, &format!("const.{name}")), rust, "const {name}");
    }
    // Literal values required by the spec, independent of the Rust constants.
    for (name, v) in [
        ("RYKE_OK", 0),
        ("RYKE_ERR_ARG", -1),
        ("RYKE_ERR_IKE", -2),
        ("RYKE_ERR_SIGNER", -3),
        ("RYKE_ERR_BUFFER", -4),
        ("RYKE_ERR_TIMEOUT", -5),
        ("RYKE_ERR_PANIC", -6),
    ] {
        assert_eq!(num(&m, &format!("const.{name}")), v, "C value of {name}");
    }

    // Behaviour checked inside smoke (rotation boundary, NULL handling).
    assert_eq!(num(&m, "rot.t_3h29m"), 0);
    assert_eq!(num(&m, "rot.t_3h30m"), 1);
    assert_eq!(num(&m, "connect.null_all"), RYKE_ERR_ARG as i64);
    assert_eq!(num(&m, "connect.null_params"), RYKE_ERR_ARG as i64);
    assert_eq!(num(&m, "failures"), 0);

    // EAP-TLS additions.
    use ryke_eval::ffi::{RykeEapTlsParams, RYKE_EAP_MOBIKE, RYKE_EAP_NO_FORCE_NATT, RYKE_EAP_TLS13, RYKE_ERR_CLOSED};
    assert_eq!(num(&m, "sizeof.RykeEapTlsParams"), size_of::<RykeEapTlsParams>() as i64);
    for (f, off) in [
        ("server", offset_of!(RykeEapTlsParams, server)),
        ("server_name", offset_of!(RykeEapTlsParams, server_name)),
        ("eap_identity", offset_of!(RykeEapTlsParams, eap_identity)),
        ("ca_der", offset_of!(RykeEapTlsParams, ca_der)),
        ("ca_len", offset_of!(RykeEapTlsParams, ca_len)),
        ("client_chain_der", offset_of!(RykeEapTlsParams, client_chain_der)),
        ("client_chain_len", offset_of!(RykeEapTlsParams, client_chain_len)),
        ("client_key_der", offset_of!(RykeEapTlsParams, client_key_der)),
        ("client_key_len", offset_of!(RykeEapTlsParams, client_key_len)),
        ("sign", offset_of!(RykeEapTlsParams, sign)),
        ("sign_ctx", offset_of!(RykeEapTlsParams, sign_ctx)),
        ("now_unix", offset_of!(RykeEapTlsParams, now_unix)),
        ("timeout_ms", offset_of!(RykeEapTlsParams, timeout_ms)),
        ("attempts", offset_of!(RykeEapTlsParams, attempts)),
        ("flags", offset_of!(RykeEapTlsParams, flags)),
        ("rekey_child_after_s", offset_of!(RykeEapTlsParams, rekey_child_after_s)),
        ("rekey_ike_after_s", offset_of!(RykeEapTlsParams, rekey_ike_after_s)),
    ] {
        assert_eq!(num(&m, &format!("offsetof.RykeEapTlsParams.{f}")), off as i64, "offsetof {f}");
    }
    assert_eq!(num(&m, "const.RYKE_ERR_CLOSED"), RYKE_ERR_CLOSED as i64);
    assert_eq!(num(&m, "const.RYKE_ERR_CLOSED"), -7);
    assert_eq!(num(&m, "const.RYKE_EAP_TLS13"), RYKE_EAP_TLS13 as i64);
    assert_eq!(num(&m, "const.RYKE_EAP_NO_FORCE_NATT"), RYKE_EAP_NO_FORCE_NATT as i64);
    assert_eq!(num(&m, "const.RYKE_EAP_MOBIKE"), RYKE_EAP_MOBIKE as i64);
    assert_eq!(num(&m, "eap.null_params"), RYKE_ERR_ARG as i64);
    for (k, v) in &m {
        if k.starts_with("check.") {
            assert_eq!(v, "1", "smoke {k} failed");
        }
    }
    // free(NULL) survival is evidenced by reaching the final line.
    assert_eq!(m.get("check.free_null_survives").map(String::as_str), Some("1"));
}
