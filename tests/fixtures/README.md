# Fixtures: the store every older release wrote

Each `<version>/` directory is what that ikigai-secret release wrote, made by the tag's OWN code
(ledger #4703: the upgrade is tested from any older release, not only the last). Throwaway
keys: they protect nothing.

| Directory | Tag | Store shape |
|---|---|---|
| `v0.1.6` | none: the crates.io `ikigai-secret-0.1.6.crate` (0.1.0 to 0.1.8 were published untagged) | `file`: each secret a plaintext file, names outside `[A-Za-z0-9._-]` written lossily as `_` (so `team:db` is the file `team_db`) |
| `v0.2.0` … `v0.5.2` | `v0.2.0`, `v0.3.0`, `v0.4.0`, `v0.5.0`, `v0.5.1`, `v0.5.2` | `file`: each secret a plaintext file |
| `v0.5.3`, `v0.5.4`, `v0.6.0` | `v0.5.3`, `ikigai-secret-v0.5.4`, `ikigai-secret-v0.6.0` | `age-file`: each secret an age file sealed to X25519; `identity.txt` is the store's identity |

Every store holds `api.token` = `tok-1234`, `team:db` = `postgres://u:p@db/x`, `bin` =
`\x00\x01\xff\xfe binary`, and `owner.enc` / `owner.enc.pub`, an X25519 age pair as that
release's `urn:secret:generate type=age` stored it.

Made with:

    tests/fixtures/generate.sh            # every tag
    tests/fixtures/generate.sh v0.4.0     # one tag
    tests/fixtures/generate.sh 0.1.6      # the untagged 0.1.6, from its crates.io source

The script `git archive`s each tag into `target/fixture-gen/<tag>`, makes it a workspace of its
own without its dev-dependencies, copies in the generator for its shape (`gen/file_store.rs` or
`gen/age_file_store.rs`) as `examples/gen_fixture.rs`, and runs it with the fixture directory as
its argument. For `0.1.6` it unpacks the published `.crate` instead of a tag, builds it with the
`Cargo.lock` it was published with, and declares the example (a published manifest sets
`autoexamples = false`). `.gitattributes` marks every `v*/` fixture binary. Git keeps no file
modes, so the tests copy each fixture and set `0700`/`0600`.
