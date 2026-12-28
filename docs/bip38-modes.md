---
title: Bitcoin wallet modes (40900 - 40903)
---

# Bitcoin wallet modes (40900 - 40903)

Four hash modes for recovering passphrases of Bitcoin wallets derived from low-entropy secrets.
Each mode takes a password candidate, derives a private key the way the wallet software does,
and checks the resulting address against the target.

| Mode   | Name                          | Hash format                    |
|--------|-------------------------------|--------------------------------|
| 40900  | BIP-38 non-EC (0x0142)        | `$bip38$<base58check 6P...>`   |
| 40901  | BIP-39 mnemonic (empty passphrase) | `$bip39$<P2PKH address>`  |
| 40902  | Brainwallet                   | `$brainwallet$<P2PKH address>` |
| 40903  | BIP-38 EC-multiplied (0x0143) | `$bip38$<base58check 6P...>`   |

## Mode 40900 - BIP-38 non-EC-multiplied

Target: the passphrase of a BIP-38 intermediate-less encrypted private key with prefix `0x0142`.
The hash is the base58check blob (starts `6P`) as printed by the wallet: flag byte, four byte
address hash, two AES-256-ECB encrypted halves, checksum. The passphrase is fed to scrypt
(N=16384, r=8, p=8) with the address hash as salt; the derived key decrypts the blob and the
digest must match the address hash.

Example hash: `$bip38$6PRVWUbkzzsbcVac2qwfssoUJAN1Xhrg6bNk8J7Nzm5H7kxEbn2Nh2ZoGg`

## Mode 40901 - BIP-39 mnemonic

Target: a BIP-39 mnemonic with an *empty* passphrase. The candidate is the full mnemonic word
list. The seed is PBKDF2-HMAC-SHA512 (salt `mnemonic`, 2048 iterations), the master private key
is the first half of HMAC-SHA512 (`Bitcoin seed`, seed), and the hash is the base58check P2PKH
address of the compressed public key.

Example hash: `$bip39$1BZ9j3F7m4H1RPyeDp5iFwpR31SB6zrs19`

## Mode 40902 - Brainwallet

Target: the passphrase whose SHA-256 digest is used directly as a private key. The hash is the
base58check P2PKH address of the compressed public key.

Example hash: `$brainwallet$1xm4vFerV3pSgvBFkyzLgT1Ew3HQYrS1V`

## Mode 40903 - BIP-38 EC-multiplied

Target: the intermediate passphrase of a BIP-38 EC-multiplied encrypted key with prefix `0x0143`.
The hash is the base58check blob: flag byte, address hash,
owner entropy, encrypted part 1 and 2. The passfactor is scrypt (N=16384, r=8, p=8) of the
passphrase with the owner salt, the passpoint is the compressed public key of
G x passfactor, and a second scrypt (N=1024, r=1, p=1) over the passpoint with the address hash
and owner entropy derives the AES decryption key.

Example hash: `$bip38$6PfQu77ygVyJLZjfvMLyhLMQbYnu5uguoJJ4kMCLqWwPEdfpwANVS76gTX`

### Ballet confirmation codes

Ballet physical wallet cards carry a "confirmation code" in their mint record that encrypts the
same key as the `6PnQ` blob but is not a spec BIP-38 confirmation code (`0x64` `0x80`/`0x82`
prefix). Base58-decoded it is a 51 byte payload:

| Offset  | Length | Content                              |
|---------|--------|--------------------------------------|
| 0       | 5      | custom magic `0x643bf6a89a`          |
| 5       | 1      | flag byte `0x20` (compressed, no lot/sequence) |
| 6       | 4      | address hash                         |
| 10      | 8      | owner entropy                        |
| 18      | 33     | AES-encrypted pointb                 |

The recovery chain is the same scrypt chain as mode 40903: the passfactor is scrypt
(N=16384, r=8, p=8) of the passphrase over the owner salt, the passpoint is the compressed
public key of G x passfactor, and m is scrypt (N=1024, r=1, p=1, 64 bytes) of the passpoint
with address hash and owner entropy. The pointb parity byte is the first encrypted byte XOR
(m[63] & 1), the remaining 32 bytes are AES-256-ECB-decrypted with the key m[32:64] and XORed
with m[0:32]. The final key is pointb x passfactor, valid when the double-SHA256 address hash
of its public key equals the stored address hash.

Because the passphrase enters only through the same passfactor chain as the `6PnQ` blob,
verifying candidates offline against a confirmation code is equivalent to running mode 40903
against the card's encrypted key, so no separate mode is provided for it.

## Usage

Copy the `6P...` / address blob from the wallet and prefix it with the format tag:

```
./hashcat -m 40903 -a 3 '$bip38$6PfQu77ygVyJLZjfvMLyhLMQbYnu5uguoJJ4kMCLqWwPEdfpwANVS76gTX' ?l?l?l?l?l?l?l?l
./hashcat -m 40903 -a 3 -D 2 hash.txt mask.hcmask
```

Modes 40900 and 40903 are scrypt-based and memory bound; 40901 and 40902 are EC-bound and
benefit from higher `-w` values when VRAM allows. Use `-D 1` for CPU and `-D 2` for GPU devices.

## Operational notes

- **One hash per run.** Each hash embeds its own address-derived salt. Multiple hashes in one
  file are not supported; run one target per invocation.
- **Keyspaces over 2^64.** Mask counters are 64-bit. A mask longer than that (e.g. 36^17)
  overflows; split the run across the keyspace with `--skip` / `--limit` or split the mask
  file into tiers instead of trusting the counter or `--increment`.
- **Self-test vectors.** Each module ships a self-test vector; the test modules
  `tools/test_modules/m40900.py` - `m40903.py` generate and crack additional vectors, including
  both compressed and uncompressed public key forms and both owner-entropy variants of 40903:

      ./tools/test.py -S -m 40900
      ./tools/test.py -S -m 40903 --edge

- **Kernel cache.** After editing a file under `OpenCL/`, remove `cache/kernels/` before running
  hashcat directly, or you will benchmark the stale binary. `test.py` builds in an isolated cache
  and is not affected.
