#!/usr/bin/env bash
# 30-second pq-embed demo on the committed fixtures. Run from the repository root.
set -euo pipefail
BIN=${PQ_EMBED:-target/release/pq-embed}
[ -x "$BIN" ] || [ -x "$BIN.exe" ] || cargo build --release -q -p pq-embed
say() { printf '\n\033[1m$ %s\033[0m\n' "$*"; }

say pq-embed detect --image tests/fixtures/esp/esp32c6_sbv2_rsa3072.bin
"$BIN" detect --image tests/fixtures/esp/esp32c6_sbv2_rsa3072.bin

say pq-embed detect --image tests/fixtures/wolfboot/hybrid_mldsa65_ecc256_v1_signed.bin
"$BIN" detect --image tests/fixtures/wolfboot/hybrid_mldsa65_ecc256_v1_signed.bin

say pq-embed fit --profile stm32l4r5
"$BIN" fit --profile stm32l4r5

say pq-embed fit --profile esp32-s3 --schemes ml-dsa-65
"$BIN" fit --profile esp32-s3 --schemes ml-dsa-65

say "pq-embed report --project tests/fixtures/esp/project_rsa --image tests/fixtures/esp/esp32c6_sbv2_rsa3072.bin --profile esp32-c6 --lifetime 15 | head -30"
"$BIN" report --project tests/fixtures/esp/project_rsa --image tests/fixtures/esp/esp32c6_sbv2_rsa3072.bin \
  --profile esp32-c6 --lifetime 15 | head -30

say "pq-embed report ... --fail-on critical; echo exit=\$?"
set +e
"$BIN" report --project tests/fixtures/esp/project_rsa --profile esp32-c6 --lifetime 15 --fail-on critical >/dev/null
echo "exit=$?"
