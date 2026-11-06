#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

# Vigenere known-plaintext attack. Hash format:
# $ciph$vigenere$<32 hex CT>$<32 hex PT>, 16 uppercase letters each,
# keyword = password. ct[i] = 'A' + (pt[i] + key[i mod keylen]) mod 26
# with letter offsets relative to 'A', mirroring inc_cipher_vigenere.cl
# (a zero length keyword copies the plaintext through).

SIGNATURE = "$ciph$vigenere$"


def vigenere_encrypt_16(key, pt):
  if len(pt) != 16:
    raise ValueError("vigenere needs a 16 letter plaintext")

  if len(key) == 0: # degenerate, mirrors the kernel
    return bytes(pt)

  ct = bytearray(16)

  for i in range(16):
    p = pt[i] - 0x41
    k = key[i % len(key)] - 0x41

    ct[i] = 0x41 + (p + k) % 26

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

  ct = vigenere_encrypt_16(word, pt)

  return "%s%s$%s" % (SIGNATURE, ct.hex(), pt.hex())


def module_verify_hash(line):
  parts = line.split(b":", 1)

  if len(parts) != 2:
    return None

  hash_in, word = parts

  fields = hash_in.decode(errors="replace").split("$")

  if len(fields) != 5 or fields[1] != "ciph" or fields[2] != "vigenere":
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

  if vigenere_encrypt_16(word, pt) != ct:
    return None

  return ("%s%s$%s" % (SIGNATURE, ct.hex(), pt.hex()), word)
