#!/usr/bin/env bash
# Regenerate tests/fixtures/<version>/ from every older release, each by that release's own code
# (ledger #4703: the upgrade is tested from ANY older release, not only the last). Run from
# anywhere in the repository; it needs the release tags (`git fetch --tags`) and network for the
# tags' dependencies. Each fixture's keys are throwaway: they protect nothing.
#
#   tests/fixtures/generate.sh            # every tag
#   tests/fixtures/generate.sh v0.4.0     # one tag
#   tests/fixtures/generate.sh 0.1.6      # one crates.io release that has no tag
#
# For each tag: `git archive` it into target/fixture-gen/<tag>, make that package its own
# workspace (no members) without its dev-dependencies (an example does not need them), copy the
# generator for the tag's store shape in as `examples/gen_fixture.rs`, and run it with the
# fixture directory as its argument. ikigai-secret 0.1.0 to 0.1.8 were published untagged, so
# `0.1.6` (the last release of the lossy `_` name encoding, standing for 0.1.0 to 0.1.6) comes
# from its crates.io `.crate` source instead, built with the Cargo.lock it was published with.
set -euo pipefail
root="$(git rev-parse --show-toplevel)"
work="$root/target/fixture-gen"
export CARGO_TARGET_DIR="$work/target"
tags=("$@")
if [ ${#tags[@]} -eq 0 ]; then
  tags=(0.1.6 v0.2.0 v0.3.0 v0.4.0 v0.5.0 v0.5.1 v0.5.2 v0.5.3 ikigai-secret-v0.5.4 ikigai-secret-v0.6.0)
fi
for tag in "${tags[@]}"; do
  case "$tag" in
    v0.5.3 | ikigai-secret-v0.5.4 | ikigai-secret-v0.6.0) gen=age_file_store ;;
    *) gen=file_store ;;
  esac
  version="v${tag##*v}"
  src="$work/$tag"
  out="$root/tests/fixtures/$version"
  rm -rf "$src" "$out"
  mkdir -p "$src/examples"
  case "$tag" in
    v* | ikigai-secret-v*) git -C "$root" archive "$tag" | tar -x -C "$src" ;;
    *)
      curl -sSfL "https://static.crates.io/crates/ikigai-secret/ikigai-secret-$tag.crate" |
        tar -xz -C "$src" --strip-components=1
      # A published manifest sets `autoexamples = false`: declare the generator.
      printf '\n[[example]]\nname = "gen_fixture"\npath = "examples/gen_fixture.rs"\n' >>"$src/Cargo.toml"
      ;;
  esac
  python3 - "$src/Cargo.toml" <<'PY'
import re, sys
path = sys.argv[1]
text = open(path).read()
# Drop [dev-dependencies] and a published manifest's [dev-dependencies.<name>] tables.
text = re.sub(r"(?ms)^\[dev-dependencies(\.[^\]]+)?\]\n.*?(?=^\[|\Z)", "", text)
if re.search(r"(?m)^\[workspace\]", text):
    text = re.sub(r"(?m)^members = .*$", "members = []", text)
else:
    text += "\n[workspace]\n"
open(path, "w").write(text)
PY
  cp "$root/tests/fixtures/gen/$gen.rs" "$src/examples/gen_fixture.rs"
  (cd "$src" && cargo run --quiet --example gen_fixture -- "$out")
  rm -f "$out/store/.tmp-"*
  echo "$tag -> tests/fixtures/$version ($gen)"
done
