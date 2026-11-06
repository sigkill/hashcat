#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib

from Crypto.Cipher import AES

# Bitcoin BIP-38 non-EC-multiplied private keys (6P...). A hash is a base58check blob holding
# the flag byte, the four byte address hash (the scrypt salt and the digest), the two AES
# encrypted halves and the checksum. Half of the generated hashes use the compressed flag, so
# both pubkey forms of the kernel are exercised.

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


def _point_add(p, q):
  if p is None:
    return q
  if q is None:
    return p
  if p[0] == q[0] and (p[1] + q[1]) % P == 0:
    return None
  if p == q:
    m = (3 * p[0] * p[0]) * pow(2 * p[1], P - 2, P) % P
  else:
    m = (q[1] - p[1]) * pow(q[0] - p[0], P - 2, P) % P
  x = (m * m - p[0] - q[0]) % P
  y = (m * (p[0] - x) - p[1]) % P
  return (x, y)


def _pubkey(priv, compressed):
  q = None
  g = (GX, GY)
  while priv:
    if priv & 1:
      q = _point_add(q, g)
    g = _point_add(g, g)
    priv >>= 1
  x, y = q
  if compressed:
    return bytes([0x02 | (y & 1)]) + x.to_bytes(32, "big")
  return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def _b58check(payload):
  full = payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
  n = int.from_bytes(full, "big")
  s = ""
  while n:
    n, r = divmod(n, 58)
    s = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"[r] + s
  s = "1" * (len(full) - len(full.lstrip(b"\x00"))) + s
  return s


def _bip38_encrypt(word, privkey, compressed):
  h160 = hashlib.new("ripemd160", hashlib.sha256(_pubkey(privkey, compressed)).digest()).digest()
  addr = _b58check(b"\x00" + h160).encode("ascii")
  addrhash = hashlib.sha256(hashlib.sha256(addr).digest()).digest()[:4]

  flagbyte = 0xE0 if compressed else 0xC0

  dk = hashlib.scrypt(word, salt=addrhash, n=16384, r=8, p=8, dklen=64,
                      maxmem=(128 * 16384 * 8 * 8 * 8))

  dh1 = dk[0:16]
  dh2 = dk[16:32]

  aes = AES.new(dh2, AES.MODE_ECB)

  e1 = aes.encrypt(bytes(a ^ b for a, b in zip(privkey[0:16], dh1[0:16])))
  e2 = aes.encrypt(bytes(a ^ b for a, b in zip(privkey[16:32], dh1[16:32])))

  return _b58check(bytes([0x01, 0x42, flagbyte]) + addrhash + e1 + e2)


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


def module_generate_hash(word, salt=None, privkey=None, compressed=None):
  if privkey is None:
    privkey = int.from_bytes(hashlib.sha256(word.encode() + b"bip38 seed").digest(), "big") % N
    privkey = privkey.to_bytes(32, "big")

  if compressed is None:
    compressed = bool(int.from_bytes(privkey[0:1], "big") & 1)

  return "$bip38$" + _bip38_encrypt(word, privkey, compressed)


def module_verify_hash(line):
  idx = line.find(b":")

  if idx < 0:
    return None

  hash_in, word = line[:idx].decode(errors="replace"), line[idx + 1:]

  if hash_in[:7] != "$bip38$":
    return None

  blob = hash_in[7:]

  raw = _b58check_decode(blob)

  if raw is None:
    return None

  flagbyte = raw[2]
  compressed = (flagbyte & 0x20) == 0x20

  addrhash = raw[3:7]
  e1 = raw[7:23]
  e2 = raw[23:39]

  dk = hashlib.scrypt(word, salt=addrhash, n=16384, r=8, p=8, dklen=64,
                      maxmem=(128 * 16384 * 8 * 8 * 8))

  aes = AES.new(dk[16:32], AES.MODE_ECB)

  d1 = aes.decrypt(e1)
  d2 = aes.decrypt(e2)

  dh1 = dk[0:16]

  privkey = bytes(a ^ b for a, b in zip(d1, dh1[0:16])) + bytes(a ^ b for a, b in zip(d2, dh1[16:32]))

  return (module_generate_hash(word, privkey=privkey, compressed=compressed), word)


def _b58check_decode(s):
  n = 0
  for c in s:
    n = n * 58 + "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".index(c)
  raw = n.to_bytes(43, "big")
  if hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()[:4] != raw[-4:]:
    return None
  return raw
