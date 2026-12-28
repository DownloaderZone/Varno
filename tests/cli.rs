use std::process::Command;

#[test]
fn rpc_secret_precedence_and_redaction() {
    let result = Command::new(env!("CARGO_BIN_EXE_varno"))
        .args(["--no-conf", "--enable-rpc", "--rpc-secret=legacy-value"])
        .env("VARNO_RPC_SECRET", "")
        .env("ARIA2_RPC_SECRET", "fallback-value")
        .output()
        .unwrap();
    assert!(!result.status.success());
    let message = String::from_utf8(result.stderr).unwrap();
    assert!(message.contains("deprecated") && message.contains("set VARNO_RPC_SECRET"));
    assert!(!message.contains("legacy-value") && !message.contains("fallback-value"));
}

#[test]
fn varno_version() {
    let result = Command::new(env!("CARGO_BIN_EXE_varno"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(result.status.success());
    assert_eq!(
        String::from_utf8(result.stdout).unwrap().trim(),
        concat!("varno ", env!("CARGO_PKG_VERSION"))
    );
}

#[cfg(feature = "aria2c-compat")]
#[test]
fn legacy_command_still_runs() {
    let result = Command::new(env!("CARGO_BIN_EXE_aria2c"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(result.status.success());
    assert!(String::from_utf8(result.stdout)
        .unwrap()
        .contains(env!("CARGO_PKG_VERSION")));
}
