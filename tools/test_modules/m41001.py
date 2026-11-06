#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

# GOST R 34.12-2015 "Magma" (GOST 28147-89 structure, TC26 S-boxes) in ECB
# mode with the password as key (zero padded to 32 bytes), encrypting the 8
# byte known plaintext block. Hash format: $ciph$magma$<ct hex>$<pt hex>

SIGNATURE = "$ciph$magma$"

PI = [
    [12,  4,  6,  2, 10,  5, 11,  9, 14,  8, 13,  7,  0,  3, 15,  1],
    [ 6,  8,  2,  3,  9, 10,  5, 12,  1, 14,  4,  7, 11, 13,  0, 15],
    [11,  3,  5,  8,  2, 15, 10, 13, 14,  1,  7,  4, 12,  9,  6,  0],
    [12,  8,  2,  1, 13,  4, 15,  6,  7,  0, 10,  5,  3, 14,  9, 11],
    [ 7, 15,  5, 10,  8,  1,  6, 13,  0,  9,  3, 14, 11,  4,  2, 12],
    [ 5, 13, 15,  6,  9,  2, 12, 10, 11,  7,  8,  1,  4,  3, 14,  0],
    [ 8, 14,  2,  5,  6,  9,  1, 12, 15,  4, 11,  0, 13, 10,  3,  7],
    [ 1,  7, 14, 13,  0,  5,  8,  3,  4, 15, 10,  6,  9, 12, 11,  2],
]


def _g(a, k):
    t = (a + k) & 0xffffffff

    o = 0

    for i in range(8):
        o |= PI[i][(t >> (4 * i)) & 0xf] << (4 * i)

    return ((o << 11) | (o >> 21)) & 0xffffffff


def magma_encrypt(key, pt):
    if len(key) != 32 or len(pt) != 8:
        raise ValueError("magma needs a 32 byte key and an 8 byte block")

    k = [int.from_bytes(key[i * 4:i * 4 + 4], "big") for i in range(8)]

    rk = k * 3 + k[::-1]

    a = int.from_bytes(pt[0:4], "big")
    b = int.from_bytes(pt[4:8], "big")

    for i in range(31):
        a, b = b, a ^ _g(b, rk[i])

    a = a ^ _g(b, rk[31])

    return a.to_bytes(4, "big") + b.to_bytes(4, "big")


def module_test_properties():
  return {
    'constraints': {
      'pure': None,
      'optimized': {
        'password_length': [0, 32],
        'salt_length': [16, 16],
      },
      'combined_length': None,
    },
  }


def module_generate_hash(word, salt, iterations=None):
  key = (word + b"\x00" * 32)[:32]

  ct = magma_encrypt(key, bytes.fromhex(salt))

  return "%s%s$%s" % (SIGNATURE, ct.hex(), salt)


def module_verify_hash(line):
  parts = line.split(b":", 1)

  if len(parts) != 2:
    return None

  hash_in, word = parts

  fields = hash_in.decode(errors="replace").split("$")

  if len(fields) != 5 or fields[1] != "ciph" or fields[2] != "magma":
    return None

  ct_hex, salt = fields[3], fields[4]

  if len(ct_hex) != 16 or len(salt) != 16:
    return None

  try:
    return (module_generate_hash(word, salt), word)
  except ValueError:
    return None
