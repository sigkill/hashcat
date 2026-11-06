#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

# Columnar transposition known-plaintext attack. Hash format:
# $ciph$columnar$<32 hex CT>$<32 hex PT>, 16 uppercase letters each,
# permutation key = password. rows = 16 / keylen; each key column is
# ranked by its key byte with ties broken by column position, and the
# column's letters are written in rank order, mirroring
# inc_cipher_columnar.cl. keylen must divide 16 (1, 2, 4, 8, 16);
# other keyword lengths have no defined permutation.

SIGNATURE = "$ciph$columnar$"


def columnar_encrypt_16(key, pt):
  if len(pt) != 16:
    raise ValueError("columnar needs a 16 letter plaintext")

  klen = len(key)

  if klen == 0 or (16 % klen) != 0:
    return None

  rows = 16 // klen

  ct = bytearray(16)

  for col in range(klen):
    kc = key[col]

    rank = 0

    for j in range(klen):
      kj = key[j]

      if kj < kc:
        rank += 1
      elif kj == kc and j < col:
        rank += 1

    for r in range(rows):
      ct[rank * rows + r] = pt[r * klen + col]

  return bytes(ct)


def _derive_pt(salt):
  # The runner hands the module a 32 character salt string (digits). It
  # seeds the 16 letter known plaintext deterministically, so the same
  # salt string always produces the same hash line.

  try:
    seed = bytes.fromhex(salt)
  except ValueError:
    return None

  if len(seed) != 16:
    return None

  return bytes(0x41 + (seed[i] * 7 + i * 3) % 26 for i in range(16))


def module_test_properties():
  return {
    'constraints': {
      'pure': None,
      'optimized': {
        'password_length': [1, 16],
        'salt_length': [32, 32],
      },
      'combined_length': None,
    },
  }


def module_get_random_password(word):
  # pin the generated keyword to in-domain uppercase letters, same
  # length; only lengths dividing 16 have a defined permutation, the
  # others are refused by module_generate_hash

  return bytes(0x41 + (b * 7 + i) % 26 for i, b in enumerate(word))


def module_generate_hash(word, salt, iterations=None):
  if not (1 <= len(word) <= 16):
    return None

  pt = _derive_pt(salt)

  if pt is None:
    return None

  ct = columnar_encrypt_16(word, pt)

  if ct is None:
    return None

  return "%s%s$%s" % (SIGNATURE, ct.hex(), pt.hex())


def module_verify_hash(line):
  parts = line.split(b":", 1)

  if len(parts) != 2:
    return None

  hash_in, word = parts

  fields = hash_in.decode(errors="replace").split("$")

  if len(fields) != 5 or fields[1] != "ciph" or fields[2] != "columnar":
    return None

  ct_hex, pt_hex = fields[3], fields[4]

  if len(ct_hex) != 32 or len(pt_hex) != 32:
    return None

  try:
    pt = bytes.fromhex(pt_hex)
    ct = bytes.fromhex(ct_hex)
  except ValueError:
    return None

  if not all(0x41 <= b <= 0x5a for b in pt + ct):
    return None

  if columnar_encrypt_16(word, pt) != ct:
    return None

  return ("%s%s$%s" % (SIGNATURE, ct.hex(), pt.hex()), word)
