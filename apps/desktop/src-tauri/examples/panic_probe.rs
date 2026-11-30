//! TEST TOOL (never bundled): installs the viewer's panic hook (no dialog) and panics
//! with a payload holding BB_PANIC_MARKER, as a formatting bug over document bytes would.
fn main() {
    blackbox_viewer_lib::install_panic_hook(false);
    let secret = std::env::var("BB_PANIC_MARKER").unwrap_or_default();
    let doc = format!("%PDF-1.4 {secret}");
    let v: Vec<&str> = Vec::new();
    // Index out of bounds with the "document" in the message.
    panic!(
        "render failed for {doc} at {}",
        v.len() + usize::from(doc.is_empty())
    );
}
