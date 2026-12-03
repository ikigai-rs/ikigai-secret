// Fixture generator for the releases with the `age-file` store, which seal each item to X25519
// (ikigai-secret v0.5.3, v0.5.4 and v0.6.0). `generate.sh` copies it into a checkout of the tag
// as `examples/gen_fixture.rs` and runs it there, so the files are written by that tag's own
// code: its `X25519Keys` and `AgeFileBackend` over its own ikigai-encrypt.
//
// `identity.txt` is the store's identity as the host held it; `owner.enc` is the X25519 pair
// that release's `urn:secret:generate type=age` minted (`age::x25519::Identity::generate()`).
use std::sync::Arc;

use age::secrecy::ExposeSecret;
use ikigai_secret::{AgeFileBackend, Backend, X25519Keys};

fn main() {
    let out = std::path::PathBuf::from(std::env::args().nth(1).expect("the fixture directory"));
    std::fs::create_dir_all(&out).unwrap();
    let host = age::x25519::Identity::generate();
    let text = format!(
        "# the store's identity, X25519, as an older release's host held it\n{}\n",
        host.to_string().expose_secret()
    );
    std::fs::write(out.join("identity.txt"), &text).unwrap();
    let keys = Arc::new(X25519Keys::new(&text, &[]).unwrap());
    let store = AgeFileBackend::new(out.join("store"), keys);
    store.set("api.token", b"tok-1234").unwrap();
    store.set("team:db", b"postgres://u:p@db/x").unwrap();
    store.set("bin", b"\x00\x01\xff\xfe binary").unwrap();
    let identity = age::x25519::Identity::generate();
    store
        .set("owner.enc", identity.to_string().expose_secret().as_bytes())
        .unwrap();
    store
        .set("owner.enc.pub", identity.to_public().to_string().as_bytes())
        .unwrap();
}
