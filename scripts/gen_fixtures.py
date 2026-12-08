#!/usr/bin/env python3
"""Regenerate tests/fixtures/** with the real vendor sign tools.

Run from the repository root with the tools venv:
    .venv-tools/Scripts/python scripts/gen_fixtures.py [esp] [mcuboot] [wolfboot]

Requirements (see docs/development.md): refs/ clones from scripts/fetch-refs.sh, and in the venv: esptool (espsecure),
mcuboot scripts/requirements.txt (imgtool), pqcrypto (used by esp-pqc's pqc_sign.py).

Private keys are generated fresh into tests/fixtures/<family>/keys/ (gitignored) and are
never committed; only signed images and public material are committed.

This script builds *container* images only. It never implements cryptography: every
signature is produced by the vendor tool named next to each fixture.
"""
import hashlib
import os
import pathlib
import shutil
import struct
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
FIX = ROOT / "tests" / "fixtures"
PY = sys.executable


def run(*args, cwd=None):
    print("+", " ".join(str(a) for a in args))
    subprocess.run([str(a) for a in args], check=True, cwd=cwd)


# ---------------------------------------------------------------- ESP-IDF
ESP_CHIP_ID = {"esp32c6": 0x000D, "esp32s3": 0x0009}


def esp_unsigned_image(chip: str, payload_len: int = 4096) -> bytes:
    """Minimal ESP app image per esp_app_format.h (24-byte header, one segment, checksum,
    appended SHA-256 as the IDF build does when hash_appended = 1)."""
    data = bytes((i * 7 + 3) & 0xFF for i in range(payload_len))
    header = struct.pack(
        "<BBBBIB3sHBHH4sB",
        0xE9,  # magic
        1,  # segment_count
        2,  # spi_mode DIO
        0x20,  # spi_speed / spi_size nibbles
        0x40800000,  # entry_addr
        0xEE,  # wp_pin disabled
        b"\x00\x00\x00",  # spi_pin_drv
        ESP_CHIP_ID[chip],
        0,  # min_chip_rev
        0,  # min_chip_rev_full
        0xFFFF,  # max_chip_rev_full
        b"\x00" * 4,  # reserved
        1,  # hash_appended
    )
    assert len(header) == 24
    seg = struct.pack("<II", 0x40800000, len(data)) + data
    body = header + seg
    checksum = 0xEF
    for b in data:
        checksum ^= b
    pad_len = (16 - (len(body) + 1) % 16) % 16
    body += b"\x00" * pad_len + bytes([checksum])
    body += hashlib.sha256(body).digest()  # the IDF "simple hash", not a signature
    return body


def gen_esp():
    out = FIX / "esp"
    keys = out / "keys"
    keys.mkdir(parents=True, exist_ok=True)
    espsecure = [PY, "-m", "espsecure"]
    rsa = keys / "sbv2_rsa3072.pem"
    ec = keys / "sbv2_ecdsa256.pem"
    if not rsa.exists():
        run(*espsecure, "generate-signing-key", "--version", "2", "--scheme", "rsa3072", rsa)
    if not ec.exists():
        run(*espsecure, "generate-signing-key", "--version", "2", "--scheme", "ecdsa256", ec)

    for chip in ("esp32c6", "esp32s3"):
        (out / f"{chip}_unsigned.bin").write_bytes(esp_unsigned_image(chip))
    # espsecure sign-data --version 2 appends the 4 KB SBV2 sector.
    run(*espsecure, "sign-data", "--version", "2", "--keyfile", rsa,
        "--output", out / "esp32s3_sbv2_rsa3072.bin", out / "esp32s3_unsigned.bin")
    run(*espsecure, "sign-data", "--version", "2", "--keyfile", ec,
        "--output", out / "esp32c6_sbv2_ecdsa256.bin", out / "esp32c6_unsigned.bin")
    run(*espsecure, "sign-data", "--version", "2", "--keyfile", rsa,
        "--output", out / "esp32c6_sbv2_rsa3072.bin", out / "esp32c6_unsigned.bin")

    # esp-pqc: RSA-3072 SBV2 sector + 8 KB ML-DSA-65 block (refs/esp-pqc pqc_sign.py).
    pqc = ROOT / "refs/esp-pqc/examples/pqc_boot_verify/scripts/pqc_sign.py"
    if pqc.exists():
        pqc_keys = keys / "pqc"
        if not (pqc_keys / "pqc_public_key.bin").exists() and not any(pqc_keys.glob("*.bin")):
            run(PY, pqc, "keygen", "--keys-dir", pqc_keys, "--force")
        sk = next(p for p in pqc_keys.glob("*.bin") if "secret" in p.name or "sk" in p.name or "private" in p.name)
        pk = next(p for p in pqc_keys.glob("*.bin") if p != sk)
        run(PY, pqc, "sign", out / "esp32c6_unsigned.bin", "--signing-key", rsa,
            "--pqc-key", sk, "--pqc-pk", pk, "--output", out / "esp32c6_sbv2_rsa3072_pqc_mldsa65.bin")
    else:
        print("refs/esp-pqc missing: esp-pqc fixture skipped")

    # sdkconfig samples (text fixtures, written by hand from names in docs/research/esp.md).
    (out / "sdkconfig.rsa").write_text(
        "# Espressif IoT Development Framework (ESP-IDF) Project Configuration\n"
        'CONFIG_IDF_TARGET="esp32s3"\n'
        "CONFIG_SECURE_BOOT=y\n"
        "CONFIG_SECURE_BOOT_V2_ENABLED=y\n"
        "CONFIG_SECURE_SIGNED_APPS_RSA_SCHEME=y\n"
        "# CONFIG_SECURE_SIGNED_APPS_ECDSA_V2_SCHEME is not set\n"
        'CONFIG_SECURE_BOOT_SIGNING_KEY="secure_boot_signing_key.pem"\n'
        "CONFIG_SECURE_BOOT_ENABLE_AGGRESSIVE_KEY_REVOKE=y\n",
        newline="\n",
    )
    (out / "sdkconfig.ecdsa_crlf").write_bytes(
        b'CONFIG_IDF_TARGET="esp32c6"\r\n'
        b"CONFIG_SECURE_BOOT=y\r\n"
        b"CONFIG_SECURE_BOOT_V2_ENABLED=y\r\n"
        b"# CONFIG_SECURE_SIGNED_APPS_RSA_SCHEME is not set\r\n"
        b"CONFIG_SECURE_SIGNED_APPS_ECDSA_V2_SCHEME=y\r\n"
        b"CONFIG_SECURE_BOOT_ECDSA_KEY_LEN_256_BITS=y\r\n"
    )
    proj = out / "project_rsa"
    proj.mkdir(exist_ok=True)
    shutil.copy(out / "sdkconfig.rsa", proj / "sdkconfig")
    (out / "sdkconfig.nosb").write_text('CONFIG_IDF_TARGET="esp32h2"\n# CONFIG_SECURE_BOOT is not set\n', newline="\n")


# ---------------------------------------------------------------- mcuboot
def gen_mcuboot():
    out = FIX / "mcuboot"
    keys = out / "keys"
    keys.mkdir(parents=True, exist_ok=True)
    imgtool = [PY, ROOT / "refs/mcuboot/scripts/imgtool.py"]
    payload = out / "payload.bin"
    payload.write_bytes(bytes((i * 13 + 1) & 0xFF for i in range(2048)))
    for kt in ("ecdsa-p256", "ecdsa-p384", "rsa-2048", "rsa-3072", "ed25519"):
        key = keys / f"{kt}.pem"
        if not key.exists():
            run(*imgtool, "keygen", "-k", key, "-t", kt)
        run(*imgtool, "sign", "-k", key, "--align", "4", "-v", "1.2.3", "-H", "32",
            "--pad-header", "-S", "0x10000", payload, out / f"signed_{kt}.bin")
    # Full public key in the image (PUBKEY TLV) instead of KEYHASH.
    run(*imgtool, "sign", "-k", keys / "ecdsa-p256.pem", "--public-key-format", "full",
        "--align", "4", "-v", "1.2.3", "-H", "32", "--pad-header", "-S", "0x10000",
        payload, out / "signed_ecdsa-p256_fullkey.bin")
    # Unsigned image with only a hash TLV.
    run(*imgtool, "sign", "--align", "4", "-v", "1.2.3", "-H", "32", "--pad-header",
        "-S", "0x10000", payload, out / "unsigned_hash_only.bin")
    proj = out / "zephyr_project"
    proj.mkdir(exist_ok=True)
    (proj / "prj.conf").write_text(
        "CONFIG_MCUBOOT=y\n"
        "# CONFIG_BOOT_SIGNATURE_TYPE_NONE is not set\n"
        "CONFIG_BOOT_SIGNATURE_TYPE_ECDSA_P256=y\n"
        'CONFIG_BOOT_SIGNATURE_KEY_FILE="root-ec-p256.pem"\n',
        newline="\n",
    )


# ---------------------------------------------------------------- wolfBoot
def gen_wolfboot():
    """Uses wolfBoot's C keytools. Build them first:
        git -C refs/wolfBoot submodule update --init --depth 1 lib/wolfssl
        make -C refs/wolfBoot/tools/keytools CC=gcc
    """
    out = FIX / "wolfboot"
    keys = out / "keys"
    (keys / "src").mkdir(parents=True, exist_ok=True)
    kt = ROOT / "refs/wolfBoot/tools/keytools"
    exe = ".exe" if os.name == "nt" else ""
    keygen, sign = kt / f"keygen{exe}", kt / f"sign{exe}"
    if not sign.exists():
        print("wolfBoot keytools not built: wolfBoot fixtures skipped (see docstring)")
        return
    payload = bytes((i * 31 + 5) & 0xFF for i in range(4096))
    base_env = dict(os.environ)

    def signed(name, sign_args, key_args, env_extra):
        env = dict(base_env, **env_extra)
        img = keys / f"{name}.bin"
        img.write_bytes(payload)
        for f in (keys / "src").glob("*"):
            f.unlink()
        print("+ keygen", name)
        subprocess.run([str(keygen), *key_args], check=True, cwd=keys, env=env)
        print("+ sign", name)
        key_files = [a for a in key_args if a.endswith(".der")]
        subprocess.run([str(sign), *sign_args, str(img), *key_files, "1"], check=True, cwd=keys, env=env)
        shutil.copy(keys / f"{name}_v1_signed.bin", out / f"{name}_v1_signed.bin")

    signed("ecc256", ["--ecc256", "--sha256"], ["--ecc256", "-g", "ecc256.der"], {})
    signed("ed25519", ["--ed25519", "--sha256"], ["--ed25519", "-g", "ed25519.der"], {})
    signed("mldsa65", ["--ml_dsa", "--sha256"], ["--ml_dsa", "-g", "mldsa65.der"],
           {"ML_DSA_LEVEL": "3", "IMAGE_HEADER_SIZE": "8192"})
    signed("mldsa44", ["--ml_dsa", "--sha256"], ["--ml_dsa", "-g", "mldsa44.der"],
           {"ML_DSA_LEVEL": "2", "IMAGE_HEADER_SIZE": "8192"})
    signed("hybrid_mldsa65_ecc256", ["--ml_dsa", "--ecc256", "--sha256"],
           ["--ml_dsa", "-g", "hy_mldsa.der", "--ecc256", "-g", "hy_ecc.der"],
           {"ML_DSA_LEVEL": "3", "IMAGE_HEADER_SIZE": "8192"})
    signed("lms_h10_w8", ["--lms", "--sha256"], ["--lms", "-g", "lms.der"],
           {"LMS_LEVELS": "1", "LMS_HEIGHT": "10", "LMS_WINTERNITZ": "8",
            "IMAGE_SIGNATURE_SIZE": "1456", "IMAGE_HEADER_SIZE": "4096"})
    proj = out / "project"
    proj.mkdir(exist_ok=True)
    (proj / ".config").write_text(
        "ARCH?=ARM\nTARGET?=stm32l4\nSIGN?=ML_DSA\nHASH?=SHA256\nML_DSA_LEVEL?=3\n"
        "IMAGE_HEADER_SIZE?=8192\nIMAGE_SIGNATURE_SIZE?=3309\n",
        newline="\n",
    )


# ---------------------------------------------------------------- main
def main():
    which = set(sys.argv[1:]) or {"esp", "mcuboot", "wolfboot"}
    if "esp" in which:
        gen_esp()
    if "mcuboot" in which and "gen_mcuboot" in globals():
        globals()["gen_mcuboot"]()
    if "wolfboot" in which and "gen_wolfboot" in globals():
        globals()["gen_wolfboot"]()


if __name__ == "__main__":
    main()
