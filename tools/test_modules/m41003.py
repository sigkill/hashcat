#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

# Speck128/128 (Beaulieu et al., ePrint 2013/404) in ECB mode with the
# password as key (zero padded to 16 bytes), encrypting the 16 byte known
# plaintext block. Hash format: $ciph$speck$<32 hex CT>$<32 hex PT>
#
# Key words are little-endian 64-bit halves: k0 = LE64 (key[0:8]),
# l0 = LE64 (key[8:16]). Plaintext block: x = LE64 (pt[0:8]),
# y = LE64 (pt[8:16]).

SIGNATURE = "$ciph$speck$"

M = (1 << 64) - 1


def _ror(x, r):
  return ((x >> r) | (x << (64 - r))) & M


def _rol(x, r):
  return ((x << r) | (x >> (64 - r))) & M


def _key_schedule(l0, k0):
  ks = [k0]
  l = [l0]

  for i in range(31):
    l.append(((ks[i] + _ror(l[i], 8)) & M) ^ i)
    ks.append(_rol(ks[i], 3) ^ l[-1])

  return ks


def speck_encrypt(key, pt):
  if len(key) != 16 or len(pt) != 16:
    raise ValueError("speck128/128 needs a 16 byte key and a 16 byte block")

  k0 = int.from_bytes(key[0:8], "little")
  l0 = int.from_bytes(key[8:16], "little")

  x = int.from_bytes(pt[0:8], "little")
  y = int.from_bytes(pt[8:16], "little")

  for k in _key_schedule(l0, k0):
    x = ((_ror(x, 8) + y) & M) ^ k
    y = _rol(y, 3) ^ x

  return x.to_bytes(8, "little") + y.to_bytes(8, "little")


def module_test_properties():
  return {
    'constraints': {
      'pure': None,
      'optimized': {
        'password_length': [0, 16],
        'salt_length': [32, 32],
      },
      'combined_length': None,
    },
  }


def module_generate_hash(word, salt, iterations=None):
  key = (word + b"\x00" * 16)[:16]

  ct = speck_encrypt(key, bytes.fromhex(salt))

  return "%s%s$%s" % (SIGNATURE, ct.hex(), salt)


def module_verify_hash(line):
  parts = line.split(b":", 1)

  if len(parts) != 2:
    return None

  hash_in, word = parts

  fields = hash_in.decode(errors="replace").split("$")

  if len(fields) != 5 or fields[1] != "ciph" or fields[2] != "speck":
    return None

  ct_hex, salt = fields[3], fields[4]

  if len(ct_hex) != 32 or len(salt) != 32:
    return None

  try:
    return (module_generate_hash(word, salt), word)
  except ValueError:
    return None
