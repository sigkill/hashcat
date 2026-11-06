#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib
import hmac

from coincurve import PrivateKey

# Bitcoin BIP-39 mnemonics with an empty passphrase. The seed is PBKDF2-HMAC-SHA512 of the
# mnemonic with the fixed salt "mnemonic" and 2048 iterations, the master private key is the
# first half of HMAC-SHA512 ("Bitcoin seed", seed) and the hash is the base58check P2PKH
# address of the compressed public key.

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


def _mnemonic_to_address(mnemonic):
  seed = hashlib.pbkdf2_hmac("sha512", mnemonic.encode(), b"mnemonic", 2048)
  master = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
  priv = master[:32]
  pub = PrivateKey(priv).public_key.format(compressed=True)
  h160 = hashlib.new("ripemd160", hashlib.sha256(pub).digest()).digest()
  return _b58check(b"\x00" + h160)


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

  return "$bip39$" + _mnemonic_to_address(word)


def module_verify_hash(line):
  idx = line.find(b":")

  if idx < 0:
    return None

  hash_in, word = line[:idx].decode(errors="replace"), line[idx + 1:]

  if hash_in[:7] != "$bip39$":
    return None

  return (module_generate_hash(word), word)
