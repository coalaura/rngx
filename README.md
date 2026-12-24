<picture>
	<source media="(prefers-color-scheme: dark)" srcset=".github/banner.svg">
	<source media="(prefers-color-scheme: light)" srcset=".github/banner-light.svg">
	<img alt="rngx, a local random byte generator, spelled out in static" src=".github/banner-light.svg">
</picture>

`rngx` is a local random byte generator built to draw real, physical randomness directly from your own hardware, applying strict provenance, staging and health checks rather than blindly trusting any single source.

It discovers local hardware RNGs, CPU seed instructions, devices and system observations, rejects unqualified or unhealthy inputs and writes random bytes to stdout (32 raw bytes by default; diagnostics always go to stderr). In its default secure mode it seeds `HMAC_DRBG-SHA-256` from the OS CSPRNG mixed with SHA3-256-conditioned local inputs; with `--physical` it writes SHA3-256 digests directly from qualified physical hardware seed paths with no PRNG expansion.

## Installation

Download a prebuilt binary from [GitHub Releases](https://github.com/coalaura/rngx/releases) or build from source (requires Go 1.27 or later):

```sh
go build .
```

Go embeds the version from Git when building from a tagged checkout. To set it explicitly when building from a source archive, use `go build -ldflags="-X main.version=v1.2.3" .`.

## Usage

```sh
# 32 raw random bytes (default)
rngx

# 32 random bytes encoded as hex
rngx -n 32 -e hex

# Probe local entropy sources and print health and assurance details
rngx --sources
rngx --sources --verbose

# Generate directly from qualified physical hardware with verbose diagnostics
rngx --physical --verbose -n 32 -e base64
```

### Flags

| Flag | Short | Default | Description |
| --- | --- | --- | --- |
| `--bytes` | `-n` | `32` | Number of random bytes to generate before encoding. |
| `--encoding` | `-e` | `raw` | Output encoding: `raw`, `hex`, `base32`, `base64` or `base64url` (unpadded). |
| `--physical` | | `false` | Require qualified physical hardware and complete 2 KiB windows; output SHA3-256 digests without expansion. |
| `--sources` | | `false` | Probe local sources, report health and assurance on stderr and exit. |
| `--verbose` | `-v` | `false` | Print generation summaries or extended source details on stderr. |
| `--version` | | `false` | Print the embedded version to stdout and exit. |

## Architecture

<picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/architecture.svg">
    <source media="(prefers-color-scheme: light)" srcset=".github/architecture-light.svg">
    <img alt="rngx architecture and random byte generation pipeline" src=".github/architecture-light.svg">
</picture>

## Generation modes

### Secure mode (default)

**Use secure mode for cryptographic secrets.** `rngx` instantiates an `HMAC_DRBG-SHA-256` generator (per NIST SP 800-90A Rev. 1) using 48 bytes from the OS CSPRNG (`crypto/rand`) at startup and reseeds with 48 fresh OS bytes after every 1 MiB of output. Available local sources are conditioned with SHA3-256 and supplied as personalization or additional input.

OS randomness is always mandatory, even when local hardware passes health checks. A failed or unavailable local source simply contributes nothing.

### Physical mode (`--physical`)

Physical mode writes SHA3-256 digests directly over fresh slices from qualified physical hardware sources, with no PRNG expansion and no fallback to the OS CSPRNG. Output quality depends entirely on the underlying hardware, firmware and drivers.

- **Dependency groups:** Within each dependency group, `rngx` selects at most one eligible contributor (preferring `Validated` over `Qualified`, then the larger documented entropy bound, then discovery order). Only selected contributors continue for the request.
- **Windowing:** Each surviving source stages a fresh 2,048-byte window before any byte is used. Each 32-byte SHA3-256 output block consumes a separate 128-byte slice per contributor with domain separation and length-prefixed source metadata, yielding up to 16 blocks (512 output bytes) per window. Windows are never reused across requests.
- **Assurance floor:** The strongest assurance level in the first accepted window sets the minimum for the rest of the request. If a contributor fails on a later window, it drops out; if no contributor remains at or above the floor, generation fails before writing any bytes from that window.

> **Check the exit status:** For requests that span multiple windows or writes, earlier output may already have reached stdout before a later collection or write fails. Discard partial output if your caller requires the full request.

## Sources and assurance

Every discovered source is classified by provenance and runtime health:

| Classification | Meaning |
| --- | --- |
| `Validated` | `Qualified`, plus reviewed evidence for a conservative conditional min-entropy bound of at least 320 bits in each fresh 128-byte slice (accounting for prior output and other inputs). No current source has this designation. |
| `Qualified` | Recognized physical seed path with no detected disqualifying conditions, a fresh complete 2,048-byte window and all health checks passed. Entropy is unverified. |
| `Supplemental` | Usable as local input in secure mode only. Includes system observations, device-generated output and hardware with uncertain provenance. |
| `Rejected` | Failed, incomplete, unavailable or excluded by selection policy. Contributes no data. |

### Physical candidates

`rngx` only considers paths that expose hardware seed material or an SoC RNG register directly:

- **x86-64 (`RDSEEDQ`):** 64-bit Intel/AMD `RDSEED` with vendor, stepping, feature and host checks satisfied. Linux also requires a recognized system or board vendor and consistent firmware and kernel evidence. Known affected steppings and 16/32-bit `RDSEED` forms are excluded.
- **Linux ARM/ARM64 (`stm32-rng`):** `/dev/hwrng` backed exclusively by `stm32-rng` with a matching platform binding and STM32 device tree.

Detected virtualization or inconclusive host checks keep these sources supplemental. Local checks can exclude genuine hardware and cannot rule out a hypervisor that conceals itself.

Paths such as `RDRAND`, TPM `GetRandom`, emulatable instructions and generic `/dev/hwrng` drivers are classified as `Supplemental` because they expose generated output or lack verifiable provenance.

### Health checks and staging

Hardware acquisitions stage 2,048 bytes per source before use. Health checks evaluate 64-byte batches, four 512-byte subwindows and the full 2,048-byte window for repetition count, adaptive proportion, repeated words, stuck lanes, bias, periodicity and process-local replay. Any failure rejects the entire window and quarantines the source for the process.

Owned staging buffers are zeroed on consumption, rejection, cancellation and early exit (including unused suffixes). Clearing Go buffers cannot guarantee erasure of compiler, OS or device copies.

## Diagnostics

`rngx --sources` probes all discovered sources, discards the samples and prints a summary to stderr without writing to stdout:

```text
  Source                   Health         Assurance     Physical mode
Hardware and device generators
  RDSEED                   Passed         Qualified     Eligible
  RDRAND                   Passed         Supplemental  No - DRBG output
```

Adding `--verbose` to `--sources` also prints each source's dependency group, acquisition duration, provenance and offline hardware evidence label where available. It summarizes discovery failures without exposing device paths or system identifiers.

During generation, `--verbose` prints a summary of local contributors, byte counts and checks to stderr:

```text
Physical generation: 513 B, raw (SHA3-256)
Minimum output assurance: Qualified. Input bound: unverified (target: 320 bits).

  Local contributor         Inputs Consumed (B)  Assurance     Last check
  RDSEED                        17         2176  Qualified     Passed

Local contributors: 1, consumed: 2176 B, contributor losses: 0
Source checks: 2 accepted, 0 rejected. Hardware acquired: 4096 B, local collected: 4096 B.
Success: 513 B before encoding, 513 B written to stdout.
```

## Security notes

- [NIST SP 800-90A Rev. 1](https://doi.org/10.6028/NIST.SP.800-90Ar1), [SP 800-90B](https://doi.org/10.6028/NIST.SP.800-90B) and [SP 800-90C](https://doi.org/10.6028/NIST.SP.800-90C) are design references only. `rngx` claims neither full entropy nor NIST validation.
- The full-entropy SHA3-256 conditioning target is 320 bits (256 + 64) of input min-entropy per 128-byte slice. Reading 1,024 bits, passing runtime checks or mixing multiple sources does not establish that bound and `rngx` never sums entropy estimates across sources.
- Runtime health checks catch gross faults such as stuck or repeating outputs, not adversarial or well-mixed deterministic streams.
- Host-side checks cannot rule out hidden virtualization, malicious drivers, stale device buffers or defective firmware.
