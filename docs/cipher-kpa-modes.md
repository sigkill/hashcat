---
title: Cipher known-plaintext modes (41000 - 41008)
---

# Cipher known-plaintext modes (41000 - 41008)

Seven hash modes that recover a cipher key from a single known-plaintext pair. The hash line
carries the captured ciphertext and the matching plaintext; the password candidate is the raw
key. The kernel encrypts the plaintext under the candidate and compares the result against the
ciphertext.

All modes share one format:

```
$ciph$<algorithm>$<ciphertext hex>$<plaintext hex>
```

| Mode  | Name                                    | Algorithm tag  | Block   | Key cap |
|-------|-----------------------------------------|----------------|---------|---------|
| 41000 | SM4-128 KPA                             | `sm4`          | 16 byte | 16 byte |
| 41001 | GOST Magma (TC26 S-boxes) KPA           | `magma`        | 8 byte  | 32 byte |
| 41002 | RC5-32/12/16 KPA                        | `rc5`          | 8 byte  | 16 byte |
| 41003 | Speck128/128 ECB KPA                    | `speck`        | 16 byte | 16 byte |
| 41006 | Playfair KPA                            | `playfair`     | -       | 16 byte |
| 41007 | Vigenere KPA                            | `vigenere`     | -       | 16 byte |
| 41008 | Columnar transposition KPA              | `columnar`     | -       | 16 byte |

## Block cipher modes

### Mode 41000 - SM4-128

SM4 (GB/T 32907-2016) over one 16 byte block in ECB mode. Both hex fields are 32 characters.

Example hash: `$ciph$sm4$51be28fa4f705de4d53c91c327c78e87$0123456789abcdeffedcba9876543210`

### Mode 41001 - GOST Magma

GOST R 34.12-2015 "Magma" (GOST 28147-89 structure, TC26 S-boxes), 64 bit block, 256 bit key.
Both hex fields are 16 characters.

Example hash: `$ciph$magma$9de885813a02926b$fedcba9876543210`

### Mode 41002 - RC5-32/12/16

RC5 (Rivest, 1994) with 32 bit words, 12 rounds, up to 16 byte key, little-endian words and
data-dependent rotations. Both hex fields are 16 characters.

Example hash: `$ciph$rc5$f1a0844d3f56b6c5$21a5dbee154b8f6d`

### Mode 41003 - Speck128/128

Speck128/128 (Beaulieu et al., ePrint 2013/404), 128 bit block, 32 rounds, ARX construction
with 64 bit words, one block in ECB mode. Both hex fields are 32 characters.

Example hash: `$ciph$speck$0aee77bf44c3f97cf81c37f7789f7ef3$00112233445566778899aabbccddeeff`

## Classical cipher modes

The classical modes work on exactly 16 letters. Both hex fields are 32 characters and must
decode to 16 uppercase letters (A-Z). The password candidate is the keyword.

### Mode 41006 - Playfair

Playfair (Wheatstone, 1854): digraph substitution on a 5x5 key-dependent Polybius square with
I/J merged. The keyword fills the square; letters other than A-Z are skipped and J is treated
as I.

Example hash: `$ciph$playfair$424d4f445a4258444e4142454b55444d$48494445544845474f4c44494e544845`

### Mode 41007 - Vigenere

Vigenere: polyalphabetic shift cipher, shift_i = key[i mod keylen].

Example hash: `$ciph$vigenere$454c51454854475750455a415a544249$544845515549434b42524f574e464f58`

### Mode 41008 - Columnar transposition

Columnar transposition: the 16 letter plaintext is written row-wise into a grid of key_len
columns and the columns are read in key-letter rank order (rank by byte value, ties by
position). The key length must divide 16 (1, 2, 4, 8 or 16).

Example hash: `$ciph$columnar$525345464149564445444f4557454352$5745415245444953434f564552454446`

## Usage

Put the `$ciph$` line in a file and attack the key with any attack mode; the modes ship
kernels for `-a 0`, `-a 1`, `-a 3` and `-a 4`:

```
./hashcat -m 41000 -a 0 hash.txt dict.txt -r rules/best64.rule
./hashcat -m 41000 -a 3 hash.txt ?a?a?a?a?a?a?a?a
./hashcat -m 41006 -a 3 --increment hash.txt ?u?u?u?u?u?u?u?u?u?u?u?u?u?u?u?u
```

## Operational notes

- **Key length.** A candidate longer than the mode's key cap is skipped, a shorter one is
  zero-padded to the key width (the classical modes use the actual key length instead).
- **One block.** The target is one block (or 16 letters) per hash line. With a 64 bit block a
  wrong key collides with probability 2^-64, which no practical keyspace reaches.
- **Self-test vectors.** Each module ships a self-test vector and the test modules
  `tools/test_modules/m41000.py` - `m41008.py` generate and crack additional vectors:

      ./tools/test.py -S -m 41000
      ./tools/test.py -S -m 41006 --edge

- **Kernel cache.** After editing a file under `OpenCL/`, remove `cache/kernels/` before
  running hashcat directly, or you will benchmark the stale binary. `test.py` builds in an
  isolated cache and is not affected.
