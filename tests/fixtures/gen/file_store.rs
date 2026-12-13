// Fixture generator for the releases whose file store keeps each secret as plaintext
// (ikigai-secret v0.2.0 to v0.5.2). `generate.sh` copies it into a checkout of the tag as
// `examples/gen_fixture.rs` and runs it there, so the files are written by that tag's own code.
//
// The `owner.enc` pair is what that release's `urn:secret:generate type=age` stored: an X25519
// identity under the name and its recipient under `<name>.pub`, minted by the same `age` crate
// and call (`age::x25519::Identity::generate()`) the tag's private `generate_age` makes.
use age::secrecy::ExposeSecret;
use ikigai_secret::{Backend, FileBackend};

fn main() {
    let out = std::path::PathBuf::from(std::env::args().nth(1).expect("the fixture directory"));
    let store = FileBackend::new(out.join("store"));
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
