#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

# Playfair (Wheatstone, 1854) known-plaintext attack. Hash format:
# $ciph$playfair$<32 hex CT>$<32 hex PT>, 16 uppercase letters each,
# keyword = password. The 5x5 square is built from the keyword
# (uppercase A-Z only, duplicates skipped, J merged into I), remainder
# of the alphabet (J skipped) in order. Digraph rules: same row -> one
# right (wrap), same column -> one below (wrap), else rectangle swap.
# This mirrors inc_cipher_playfair.cl exactly, including the
# degenerate equal-letter digraph (both letters shift right).

SIGNATURE = "$ciph$playfair$"


def _square(key):
  seen = set()
  sq = []
  for b in key:
    if not (0x41 <= b <= 0x5a):
      continue
    if b == 0x4a: # J -> I
      b = 0x49
    if b in seen:
      continue
    seen.add(b)
    sq.append(b)
  for l in range(0x41, 0x5b):
    if l == 0x4a or l in seen: # J skipped
      continue
    sq.append(l)
  pos = {sq[i]: (i // 5, i % 5) for i in range(25)}
  return sq, pos


def playfair_encrypt_16(key, pt):
  if len(pt) != 16:
    raise ValueError("playfair needs a 16 letter plaintext")

  sq, pos = _square(key)

  ct = bytearray(16)

  for i in range(0, 16, 2):
    a = pt[i]
    b = pt[i + 1]

    if a == 0x4a: a = 0x49
    if b == 0x4a: b = 0x49

    if a not in pos or b not in pos:
      raise ValueError("plaintext must be uppercase A-Z")

    ra, ca = pos[a]
    rb, cb = pos[b]

    if ra == rb:
      c0 = sq[ra * 5 + ((ca + 1) % 5)]
      c1 = sq[rb * 5 + ((cb + 1) % 5)]
    elif ca == cb:
      c0 = sq[((ra + 1) % 5) * 5 + ca]
      c1 = sq[((rb + 1) % 5) * 5 + cb]
    else:
      c0 = sq[ra * 5 + cb]
      c1 = sq[rb * 5 + ca]

    ct[i]     = c0
    ct[i + 1] = c1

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
        'password_length': [0, 16],
        'salt_length': [32, 32],
      },
      'combined_length': None,
    },
  }


def module_get_random_password(word):
  # pin the generated keyword to in-domain uppercase letters, same length

  return bytes(0x41 + (b * 7 + i) % 26 for i, b in enumerate(word))


def module_generate_hash(word, salt, iterations=None):
  if not (0 <= len(word) <= 16):
    return None

  pt = _derive_pt(salt)

  if pt is None:
    return None

  try:
    ct = playfair_encrypt_16(word, pt)
  except ValueError:
    return None

  return "%s%s$%s" % (SIGNATURE, ct.hex(), pt.hex())


def module_verify_hash(line):
  parts = line.split(b":", 1)

  if len(parts) != 2:
    return None

  hash_in, word = parts

  fields = hash_in.decode(errors="replace").split("$")

  if len(fields) != 5 or fields[1] != "ciph" or fields[2] != "playfair":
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

  if playfair_encrypt_16(word, pt) != ct:
    return None

  return ("%s%s$%s" % (SIGNATURE, ct.hex(), pt.hex()), word)
