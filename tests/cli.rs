//! The CLI must answer bad input with an error message, never a panic.

use std::process::Command;

fn rejects(args: &[&str]) {
    let out = Command::new(env!("CARGO_BIN_EXE_rsa_demo"))
        .args(args)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{args:?}: {err}");
    assert!(err.starts_with("error: "), "{args:?}: {err}");
}

#[test]
fn bad_input_is_an_error() {
    rejects(&["decrypt", "3233", "2753", "0", "1", "2"]);
    rejects(&["decrypt", "3233", "2753", "18446744073709551615", "1"]);
    rejects(&["decrypt", "0", "1", "1", "1"]);
    rejects(&["encrypt", "3", "1", "x"]);
    rejects(&["oaep-decrypt", "3233", "2753", "a€"]);
    rejects(&["oaep-decrypt", "3233", "2753", "+f"]);
    rejects(&["keygen", "20x48"]);
}
