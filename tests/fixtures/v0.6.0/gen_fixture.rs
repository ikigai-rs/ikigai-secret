// Generator for tests/fixtures/v0.6.0: run inside a checkout of tag ikigai-secret-v0.6.0.
use ikigai_encrypt::age::{ExposeSecret, Identity};
use ikigai_secret::{AgeFileBackend, Backend, X25519Keys};
use std::sync::Arc;

fn main() {
    let out = std::path::PathBuf::from(std::env::args().nth(1).unwrap());
    let id = Identity::generate();
    let text = format!(
        "# ikigai-secret 0.6.0 identity\n{}\n",
        id.to_string().expose_secret()
    );
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(out.join("identity.txt"), &text).unwrap();
    let keys = Arc::new(X25519Keys::new(&text, &[]).unwrap());
    let be = AgeFileBackend::new(out.join("store"), keys);
    be.set("api.token", b"tok-1234").unwrap();
    be.set("team:db", b"postgres://u:p@db/x").unwrap();
    be.set("bin", b"\x00\x01\xff\xfe binary").unwrap();
}
