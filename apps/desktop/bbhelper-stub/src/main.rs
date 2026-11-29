//! Placeholder sidecar for CI/bundling until the real Go `bbhelper` is
//! available. It always denies with DEPENDENCY_UNAVAILABLE and never reads
//! the file. It must be replaced by the signed helper for any release.
fn main() {
    println!(
        r#"{{"decision":"deny","reason_code":"DEPENDENCY_UNAVAILABLE","message":"BLACKBOX helper is not installed."}}"#
    );
}
