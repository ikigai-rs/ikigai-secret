# Fixture: an age-file store as ikigai-secret 0.6.0 wrote it (X25519)

`identity.txt` is an X25519 identity (`AGE-SECRET-KEY-1…`); `store/` holds three items
(`api.token` = `tok-1234`, `team:db` = `postgres://u:p@db/x`, `bin` = `\x00\x01\xff\xfe binary`)
sealed to it by the 0.6.0 code itself. Throwaway keys: they protect nothing.

Made with, from a checkout of the tag:

    git archive --format=tar -o /path/tag.tar ikigai-secret-v0.6.0   # then extract it
    # add examples/gen_fixture.rs (the file beside this one), set `members = []` in Cargo.toml
    cargo run --example gen_fixture -- <this directory>

The generator is `gen_fixture.rs` in this directory.
