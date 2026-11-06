#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# SM4-128-ECB with the password as key (zero padded), encrypting the 16 byte
# known plaintext block. Hash format: $ciph$sm4$<ct hex>$<pt hex>

SIGNATURE = "$ciph$sm4$"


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

  e = Cipher(algorithms.SM4(key), modes.ECB()).encryptor()

  ct = e.update(bytes.fromhex(salt)) + e.finalize()

  return "%s%s$%s" % (SIGNATURE, ct.hex(), salt)


def module_verify_hash(line):
  parts = line.split(b":", 1)

  if len(parts) != 2:
    return None

  hash_in, word = parts

  fields = hash_in.decode(errors="replace").split("$")

  if len(fields) != 5 or fields[1] != "ciph" or fields[2] != "sm4":
    return None

  ct_hex, salt = fields[3], fields[4]

  if len(ct_hex) != 32 or len(salt) != 32:
    return None

  try:
    return (module_generate_hash(word, salt), word)
  except ValueError:
    return None
