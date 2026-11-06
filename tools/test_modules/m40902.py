#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib

from coincurve import PrivateKey

# Bitcoin brainwallets: the private key is sha256 of the passphrase, the hash is the base58check
# P2PKH address of the compressed public key.

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58check(payload):
  full = payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
  n = int.from_bytes(full, "big")
  s = ""
  while n:
    n, r = divmod(n, 58)
    s = B58[r] + s
  s = "1" * (len(full) - len(full.lstrip(b"\x00"))) + s
  return s


def module_test_properties():
  return {
    'constraints': {
      'pure': {
        'password_length': [1, 64],
        'salt_length': None,
      },
      'optimized': None,
      'combined_length': None,
    },
  }


def module_generate_hash(word, salt=None):
  if isinstance(word, bytes):
    word = word.decode()

  priv = hashlib.sha256(word.encode()).digest()
  pub = PrivateKey(priv).public_key.format(compressed=True)
  h160 = hashlib.new("ripemd160", hashlib.sha256(pub).digest()).digest()
  return "$brainwallet$" + _b58check(b"\x00" + h160)


def module_verify_hash(line):
  idx = line.find(b":")

  if idx < 0:
    return None

  hash_in, word = line[:idx].decode(errors="replace"), line[idx + 1:]

  if hash_in[:13] != "$brainwallet$":
    return None

  return (module_generate_hash(word), word)
