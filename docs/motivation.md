# Why pq-embed exists

## The problem

Almost every connected device checks a digital signature before it runs new firmware. That check, called secure boot (and its sibling, signed over-the-air updates), is what stops an attacker from loading their own code onto a thermostat, a car module, an insulin pump or an industrial controller.

Today those signatures are RSA, ECDSA or Ed25519. A sufficiently large quantum computer breaks all three. NIST has published the replacements (ML-DSA in FIPS 204, SLH-DSA in FIPS 205, plus the stateful LMS and XMSS schemes) and its transition draft, NIST IR 8547, proposes deprecating classical signatures after 2030 and disallowing them after 2035.

Embedded devices make this harder than it is for servers or phones:

- **They live for a long time.** Industrial, automotive, medical and infrastructure devices commonly stay in service for 10 to 20 years. A device shipped in 2026 with a 15-year life is still verifying firmware in 2041.
- **Part of the chain of trust can never change.** The first verification step usually runs from mask ROM, and the public key (or its hash) is burned into one-time-programmable eFuses or OTP. Those decisions are made at the factory, once.
- **The hardware is small.** Post-quantum signatures are tens of times larger than ECDSA, and verification needs more RAM, flash and time than many bootloaders were designed for.

So the real question for an embedded team is not "is ML-DSA standardised?" but:

> Can *this* device move its secure boot and OTA signing to post-quantum signatures, which scheme fits *this* chip, and what has to happen, in what order, before we ship?

## Why existing material does not answer it

The facts exist, but they are scattered across chip ROM headers, eFuse documentation, bootloader source code (ESP-IDF, mcuboot, wolfBoot, esp-pqc), Cortex-M benchmark tables (pqm4) and NIST publications. Nobody joins them to a specific project and a specific signed image. Teams end up with either a generic "migrate to PQC" slide or weeks of manual investigation.

## What we learned while building it

Researching the three most common open bootloader stacks changed the question pq-embed focuses on:

1. **Verification usually fits.** On a Cortex-M4, pqm4 measures ML-DSA-65 verification at 2,415,782 cycles with 9,888 bytes of stack, about 20 ms at 120 MHz. Espressif's esp-pqc example verifies ML-DSA-65 in an ESP32 second-stage bootloader in 44 ms at 80 MHz.
2. **The blocker is mutability.** On ESP32 chips the ROM verifies the bootloader with RSA or ECDSA only and "cannot be changed", and the second-stage bootloader is "non-OTA upgradeable". eFuse slots hold 32-byte digests of classical keys. mcuboot and wolfBoot compile keys into the bootloader, so a new key means a new bootloader.

That leads to pq-embed's core idea: **find the link in the device's chain of trust that will stay classical forever, show the evidence, and say what it costs to fix before the product ships.** Which scheme fits is the second question; which link can never move is the first.

## What pq-embed is (and is not)

pq-embed is an analysis tool. It reads firmware projects and signed images, combines them with a cited dataset of benchmark numbers and chip facts, and produces:

- the current signing scheme, key anchor and chain of trust, with byte-offset or line-number evidence;
- a resource fit check for ML-DSA-44/65/87, LMS, a hybrid and SLH-DSA, where every number carries its source and whether it was measured, published or estimated;
- a migration report with risk level, recommended scheme and backend, blockers, ordered steps and the tests still needed on real hardware.

It is deliberately **not**:

- a cryptographic library. It never signs, verifies or implements any algorithm;
- a compliance certificate. "pass" means only that cited numbers fit stated budgets;
- a guesser. When the data does not exist for a chip, the answer is `unknown`, and the hardware harness exists to turn that into a measured number.

## Who it is for

- **Firmware engineers** deciding whether a PQ verifier fits their bootloader's RAM, flash and boot-time budget.
- **Product security engineers** who need a defensible migration plan and risk statement for a product line.
- **CI pipelines** that should fail a release when a new product ships a chain of trust with no PQ path.
- **AI coding agents**, through the MCP server, while reviewing firmware changes.

## Sources

Every claim above is cited in [docs/research/](research/): [CONSTRAINTS.md](research/CONSTRAINTS.md) lists the ten facts that most shape the design, and [external.md](research/external.md) holds the standards and datasheet quotes.
