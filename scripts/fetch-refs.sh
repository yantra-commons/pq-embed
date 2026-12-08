#!/usr/bin/env bash
# Clone the upstream projects pq-embed's data and fixtures are derived from, at the exact
# commits the dataset cites. Only needed to regenerate fixtures or re-verify seed data.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p refs
fetch() { # name url commit
  if [ ! -d "refs/$1/.git" ]; then git init -q "refs/$1" && git -C "refs/$1" remote add origin "$2"; fi
  git -C "refs/$1" fetch -q --depth 1 origin "$3"
  git -C "refs/$1" checkout -q FETCH_HEAD
  echo "refs/$1 @ $3"
}
fetch esp-pqc https://github.com/espressif/esp-pqc.git      37953195672cbc7502b06fc845fc9219627f31fd
fetch mcuboot https://github.com/mcu-tools/mcuboot.git      68bde4361558a8fb24b99b976efc80ae62499768
fetch wolfBoot https://github.com/wolfSSL/wolfBoot.git      957ebf44182c5ab9e11df15e6dd4754f5237a880
fetch pqm4    https://github.com/mupq/pqm4.git              1e8dc49a41a51682a944db28d47ff71e6cc48696
fetch esp-idf https://github.com/espressif/esp-idf.git      69535ea1d4c87a04e97fe6a3976f86b3cad2eade
git -C refs/wolfBoot submodule update --init --depth 1 lib/wolfssl
