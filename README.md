<picture>
	<source media="(prefers-color-scheme: dark)" srcset=".github/banner.svg">
	<source media="(prefers-color-scheme: light)" srcset=".github/banner-light.svg">
	<img alt="rngx, a local random byte generator, spelled out in static" src=".github/banner-light.svg">
</picture>

`rngx` generates random bytes and asymmetric key pairs using local sources.

It discovers local hardware RNGs, CPU seed instructions, devices and system observations, rejects unqualified or unhealthy inputs and writes random bytes to stdout (32 raw bytes by default; diagnostics always go to stderr). In its default secure mode it seeds `HMAC_DRBG-SHA-256` from the OS CSPRNG mixed with SHA3-256-conditioned local inputs; with `--physical` it writes SHA3-256 digests directly from qualified physical hardware seed paths with no PRNG expansion.

## Installation

Download a prebuilt binary from [GitHub Releases](https://github.com/coalaura/rngx/releases) or build from source (requires Go 1.27 or later):

```sh
go build .
```

On Linux amd64 and arm64, use `GOEXPERIMENT=runtimesecret go build .` to enable the additional memory clearing used by Linux releases.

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

# Write bytes to a new file or generate a key pair
rngx -n 64 -o secret.bin
rngx key ml-dsa-44 -o signing
rngx key ml-dsa-65 -o protected --encrypt --iterations 800000
rngx --physical key ml-kem-768 -o exchange
rngx key slh-dsa-sha2-128s -o signing128 -e der
rngx key ml-dsa-87 -o signing87 --physical -v

# Generate a hybrid SSH identity or a composite signing key in PEM
rngx key ml-dsa-44-ed25519 -e openssh -o id_hybrid
rngx key ml-dsa-44-ed25519 -e openssh -o id_protected --encrypt
rngx key ml-dsa-65-ecdsa-p384 -o signing_hybrid
```

`rngx key --help` lists the ML-DSA and SLH-DSA signature keys, ML-KEM encapsulation keys and hybrid signatures. Standalone Ed25519, X25519 and ECDSA keys are deprecated. The algorithm determines the key size. Shared flags can appear before or after `key`. Both modes supply key seeds or ECDSA scalar candidates directly, with the same assurance floor across retries.

For [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073) composite signatures, use `ml-dsa-44-ed25519`, `ml-dsa-44-ecdsa-p256`, `ml-dsa-65-ed25519`, `ml-dsa-65-ecdsa-p256`, `ml-dsa-65-ecdsa-p384`, `ml-dsa-87-ecdsa-p384` or `ml-dsa-87-ecdsa-p521`. The consuming tool must support the specific combination.

`-o signing` writes an **unencrypted** PKCS#8 private key to `signing.pem` and a SubjectPublicKeyInfo public key to `signing.pub.pem`. Use `-e der` for `.der` and `.pub.der`. Verbose key diagnostics include the SHA-256 fingerprint of the DER public key.

Use `-e openssh` with `ed25519`, `ecdsa-p256`, `ecdsa-p384`, `ecdsa-p521`, `ml-dsa-44-ed25519` or `ml-dsa-87-ecdsa-p384`. Both client and server need support for the chosen key type. The Ed25519 hybrid requires OpenSSH 10.6 or later, and the P-384 hybrid is [experimental](https://www.ietf.org/archive/id/draft-ietf-sshm-composite-sigs-03.html). The SSH example writes an **unencrypted** OpenSSH private key to `id_hybrid` and an `authorized_keys` line to `id_hybrid.pub`. Use `-v` for the SSH fingerprint.

Use `--encrypt` to protect the private key. Enter the same nonempty password twice on a terminal (up to 1023 bytes). The public key stays readable. `--iterations` requires `--encrypt` and overrides the password derivation cost. Lower counts reduce protection against guessing.

- PEM and DER: encrypted PKCS#8 (PBES2, PBKDF2-HMAC-SHA256, AES-256-CBC), default 600000 iterations, range 1-2147483647.
- OpenSSH: bcrypt_pbkdf and AES-256-CTR, default 24 rounds, range 1-2048 for compatibility with Go SSH readers. Each round is much more expensive than a PBKDF2 iteration.

`rngx` disables echo, reads into locked memory, and clears both input buffers before releasing them. Encryption fails if the terminal or memory lock is unavailable. Linux also excludes these buffers from core dumps. `runtime/secret`, when enabled on supported platforms, helps clear temporary storage during prompting and key derivation. These measures cannot guarantee erasure of every copy made by the OS, terminal, or cryptographic libraries.

All key files are created exclusively with owner-only access (a protected ACL on Windows). Use a trusted directory.

### Flags

| Flag | Short | Default | Description |
| --- | --- | --- | --- |
| `--bytes` | `-n` | `32` | Number of random bytes to generate before encoding. |
| `--encoding` | `-e` | `raw` / `pem` | Bytes: `raw`, `hex`, `base32`, `base64` or `base64url` (unpadded). Keys: `pem`, `der` or `openssh` for compatible keys. |
| `--output` | `-o` | stdout for bytes | New file for bytes or required filename prefix for keys. |
| `--encrypt` | | `false` | Prompt for a password and confirmation to encrypt the private key. |
| `--iterations` | | `600000` / `24` | Password derivation rounds for encrypted PKCS#8 / OpenSSH keys. Requires `--encrypt`. |
| `--physical` | | `false` | Require qualified physical hardware and complete 2 KiB windows; output SHA3-256 digests without expansion. |
| `--sources` | | `false` | Probe local sources, report health and assurance on stderr and exit. |
| `--verbose` | `-v` | `false` | Print generation summaries or extended source details on stderr. |
| `--version` | | `false` | Print the embedded version to stdout and exit. |

## Architecture

<picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/architecture.svg">
    <source media="(prefers-color-scheme: light)" srcset=".github/architecture-light.svg">
    <img alt="rngx byte and key generation pipeline" src=".github/architecture-light.svg">
</picture>

## Generation modes

### Secure mode (default)

**Use secure mode for cryptographic secrets.** `rngx` instantiates an `HMAC_DRBG-SHA-256` generator (per NIST SP 800-90A Rev. 1) using 48 bytes from the OS CSPRNG (`crypto/rand`) at startup and reseeds with 48 fresh OS bytes after every 1 MiB of output. Available local sources are conditioned with SHA3-256 and supplied as personalization or additional input.

OS randomness is always mandatory, even when local hardware passes health checks. A failed or unavailable local source simply contributes nothing.

### Physical mode (`--physical`)

Physical mode writes SHA3-256 digests directly over fresh slices from qualified physical hardware sources, with no PRNG expansion and no fallback to the OS CSPRNG. Output quality depends entirely on the underlying hardware, firmware and drivers.

- **Dependency groups:** Within each dependency group, `rngx` selects at most one eligible contributor (preferring `Validated` over `Qualified`, then the larger documented entropy bound, then discovery order). Only selected contributors continue for the request.
- **Windowing:** Each 32-byte SHA3-256 block consumes a separate slice of at least 128 fresh bytes per contributor. Larger inputs span as many complete, health-checked 2 KiB windows as required. The hash includes a domain tag and length-prefixed source metadata. Unused data is discarded.
- **Assurance floor:** The strongest assurance level in the first accepted window sets the minimum for the rest of the request. If a contributor fails on a later window, it drops out; if no contributor remains at or above the floor, generation fails before writing any bytes from that window.

> **Check the exit status:** For requests that span multiple windows or writes, earlier output may already have reached stdout before a later collection or write fails. Discard partial output if your caller requires the full request.

## Sources and assurance

Every discovered source is classified by provenance and runtime health:

| Classification | Meaning |
| --- | --- |
| `Validated` | `Qualified`, plus reviewed evidence for at least 320 bits of conditional min-entropy per fresh input slice, accounting for prior output and other inputs. No current source has this designation. |
| `Qualified` | Recognized physical seed path with no detected disqualifying conditions, a fresh complete 2,048-byte window and all health checks passed. Entropy is unverified. |
| `Supplemental` | Usable as local input in secure mode only. Includes system observations, device-generated output and hardware with uncertain provenance. |
| `Rejected` | Failed, incomplete, unavailable or excluded by selection policy. Contributes no data. |

### Physical candidates

`rngx` only considers paths that expose hardware seed material or an SoC RNG register directly:

- **x86-64 (`RDSEEDQ`):** 64-bit Intel/AMD `RDSEED` with vendor, stepping, feature and host checks satisfied. Linux also requires a recognized system or board vendor and consistent firmware and kernel evidence. Known affected steppings and 16/32-bit `RDSEED` forms are excluded.
- **Linux ARM/ARM64 (`stm32-rng`):** `/dev/hwrng` backed exclusively by `stm32-rng` with a matching platform binding and STM32 device tree.

Detected virtualization or inconclusive host checks keep these sources supplemental. Local checks can exclude genuine hardware and cannot rule out a hypervisor that conceals itself.

The [offline evidence table](internal/provider/evidence_amd64.go) separates sizing from entropy credit. For exact tested CPU identities in [E27](https://csrc.nist.gov/projects/cryptographic-module-validation-program/entropy-validations/certificate/27), `rngx` rounds the 320-bit target up to whole 16-byte units at the published rate (3,152 to 7,808 bytes per block). RDSEEDQ cannot establish intact conditioner outputs or operating conditions, so entropy remains unverified. [E183](https://csrc.nist.gov/projects/cryptographic-module-validation-program/entropy-validations/certificate/183) covers 32-bit reads, [E232](https://csrc.nist.gov/projects/cryptographic-module-validation-program/entropy-validations/certificate/232) requires a specific die and package, and [E293](https://csrc.nist.gov/projects/cryptographic-module-validation-program/entropy-validations/certificate/293) restricts reuse to Intel. These records grant no credit for the current acquisition paths.

Paths such as `RDRAND`, TPM `GetRandom`, emulatable instructions and generic `/dev/hwrng` drivers are classified as `Supplemental` because they expose generated output or lack verifiable provenance.

### Health checks and staging

Hardware acquisitions stage one or more complete windows per source before use. Health checks evaluate 64-byte batches, four 512-byte subwindows and the full 2,048-byte window for repetition count, adaptive proportion, repeated words, stuck lanes, bias, periodicity and process-local replay. A health failure rejects all staged input from that source and quarantines it for the process.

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
    Hardware evidence (v3): unknown.
    Physical input: 128 B per 32 B block; entropy unverified.

Local contributors: 1, consumed: 2176 B, contributor losses: 0
Source checks: 2 accepted, 0 rejected. Hardware acquired: 4096 B, local collected: 4096 B.
Success: 513 B before encoding, 513 B written to stdout.
```

## Security notes

- [NIST SP 800-90A Rev. 1](https://doi.org/10.6028/NIST.SP.800-90Ar1), [SP 800-90B](https://doi.org/10.6028/NIST.SP.800-90B) and [SP 800-90C](https://doi.org/10.6028/NIST.SP.800-90C) are design references only. `rngx` claims neither full entropy nor NIST validation.
- The SHA3-256 conditioning target is 320 bits (256 + 64) of input min-entropy per block. Passing runtime checks or mixing multiple sources does not establish that bound. `rngx` never sums entropy estimates across sources.
- Runtime health checks catch gross faults such as stuck or repeating outputs, not adversarial or well-mixed deterministic streams.
- Host-side checks cannot rule out hidden virtualization, malicious drivers, stale device buffers or defective firmware.
