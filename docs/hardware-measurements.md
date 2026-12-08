# Hardware measurement runs

This page describes what to run on real hardware to replace `unknown` and `scaled_estimate` numbers with `measured` ones. Each run ends with one `pq-embed ingest` command.

Status: the output format of the ESP-IDF harness and the pqm4 converter is tested on the host (`crates/core/tests/ingest.rs`, `crates/cli/tests/cli.rs`). The ESP-IDF app itself has not yet been built against a released esp-pqc in CI; please report build issues.

## What gets measured

| Target | Tool | Schemes | Metrics |
|---|---|---|---|
| ESP32-S3, ESP32-C6 (any esp-pqc target) | `harness/esp-idf-mldsa` | ML-DSA-44, ML-DSA-65, ML-DSA-87 (those enabled in liboqs) | verify cycles mean/min/max over 100 runs, verify task stack high-water mark |
| STM32 Cortex-M4 (NUCLEO-L4R5ZI) | pqm4 `benchmarks.py` + `harness/pqm4/pqm4_csv_to_jsonl.py` | ML-DSA-44/65/87 (and SLH-DSA-128s if present in your pqm4 build) | verify cycles mean/min/max, verify stack |

Code size is reported as `null` by both: the ESP harness cannot see its own size, and pqm4 sizes exclude shared hash code, so neither is a complete verify-path size. Read `idf.py size-components` yourself if you need it.

## Expected JSON line format

One line per scheme, anywhere in the serial log (other log lines are ignored by `ingest`):

```json
{"pq_embed_harness":1,"scheme":"ml-dsa-65","implementation":"esp-pqc/liboqs","chip":"ESP32-C6","board":null,"clock_hz":160000000,"iterations":100,"verify_cycles_mean":0,"verify_cycles_min":0,"verify_cycles_max":0,"verify_stack_bytes":0,"verify_code_bytes":null,"toolchain":"ESP-IDF v6.0","portable":true}
```

(Zeros are placeholders, not results.) Field rules are enforced by `crates/core/src/ingest.rs`: `pq_embed_harness` must be 1, `scheme` one of `ml-dsa-44|ml-dsa-65|ml-dsa-87|slh-dsa-sha2-128s|lms-sha256-h10-w8|ecdsa-p256|rsa-3072`, `clock_hz` and `iterations` positive, unknown fields rejected. `chip` must match a profile chip (`ESP32-S3`, `ESP32-C6`, `ESP32-H2`, `STM32L4R5ZI`, `RP2040`) unless you pass `--profile`.

## Prerequisites

- ESP-IDF >= 6.0 installed and exported (`. $IDF_PATH/export.sh`), as required by esp-pqc (refs/esp-pqc/README.md line 39).
- A recursive clone of esp-pqc: `git clone --recursive https://github.com/espressif/esp-pqc.git` and `export ESP_PQC_PATH=$PWD/esp-pqc`.
- pq-embed built: `cargo build --release` (binaries in `target/release/`).
- A URL where your measurement can be checked later (CI log, gist, commit, issue). `ingest` refuses to write numbers without one.

## ESP32-S3

```sh
cd harness/esp-idf-mldsa
idf.py set-target esp32s3
idf.py menuconfig          # optional: Component config > ESP System Settings > CPU frequency (default for S3 is 160 MHz)
idf.py build
idf.py -p /dev/ttyUSB0 flash monitor | tee esp32s3.log    # Windows: -p COM5; exit monitor with Ctrl-]
```

Wait for `pq-embed-harness: done`, then:

```sh
target/release/pq-embed --data-dir mydata ingest harness/esp-idf-mldsa/esp32s3.log \
  --source-url <URL-of-your-log> --check     # validate first
target/release/pq-embed --data-dir mydata ingest harness/esp-idf-mldsa/esp32s3.log \
  --source-url <URL-of-your-log>
```

## ESP32-C6

```sh
cd harness/esp-idf-mldsa
idf.py fullclean
idf.py set-target esp32c6
idf.py build
idf.py -p /dev/ttyUSB0 flash monitor | tee esp32c6.log
target/release/pq-embed --data-dir mydata ingest harness/esp-idf-mldsa/esp32c6.log --source-url <URL-of-your-log>
```

Note: the harness measures in the application at `CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ`. The second stage bootloader may run at a different clock (the esp-pqc boot example logs 80 MHz). Cycle counts transfer; pass the bootloader clock to `fit` with `--clock-hz` to get bootloader times. If the verify task overflows its 48 KB stack, raise `VERIFY_TASK_STACK_BYTES` in `main/harness.c`; liboqs ML-DSA without heap temporaries can need 80 to 100 KB of stack (refs/esp-pqc/components/liboqs/README.md line 54).

## STM32 Cortex-M4 (NUCLEO-L4R5ZI, the pqm4 board)

Uses pqm4's own benchmark flow (refs/pqm4/README.md lines 146-233), then converts its CSV.

```sh
git clone --recursive https://github.com/mupq/pqm4.git && cd pqm4
make -j4 PLATFORM=nucleo-l4r5zi
python3 benchmarks.py -p nucleo-l4r5zi -u /dev/ttyACM0 ml-dsa-44 ml-dsa-65 ml-dsa-87   # same -p/-u options as test.py
python3 convert_benchmarks.py csv > my-benchmarks.csv
python3 /path/to/pq-embed/harness/pqm4/pqm4_csv_to_jsonl.py my-benchmarks.csv \
  --chip STM32L4R5ZI --clock-hz 20000000 --board NUCLEO-L4R5ZI \
  --toolchain "$(arm-none-eabi-gcc --version | head -1)" > stm32.jsonl
/path/to/pq-embed/target/release/pq-embed --data-dir mydata ingest stm32.jsonl \
  --source-url <URL-of-your-log> --profile stm32l4r5
```

pqm4 benchmarks this board at 20 MHz with zero flash wait states (refs/pqm4/common/hal-opencm3.c lines 244-263), hence `--clock-hz 20000000`. OpenOCD is used for flashing this board (refs/pqm4/README.md line 107). For another Cortex-M4 board, add a profile JSON under `mydata/profiles/` (schema: schemas/data/profile.json, with cited facts) and pass `--profile <its id>`.

## After ingesting

```sh
target/release/pq-embed --data-dir mydata benchmarks --kind measured
target/release/pq-embed --data-dir mydata fit --profile esp32-c6 --clock-hz 160000000 --json
target/release/pq-embed --data-dir mydata report --project <your project> --profile esp32-c6 --lifetime 15
```

For the MCP server set `PQ_EMBED_DATA_DIR=mydata` (or `--data-dir mydata`). Measured entries are stored in `mydata/benchmarks/measured.json`; re-ingesting the same chip, scheme, implementation and clock replaces the old values. To contribute numbers upstream, open a pull request adding that file's entries under `data/benchmarks/`.
