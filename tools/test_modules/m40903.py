#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib

from Crypto.Cipher import AES

# Bitcoin BIP-38 EC-multiplied private keys (6P..., prefix 0x0143). The cracking target is the
# intermediate passphrase that produced the passpoint. A hash is a base58check blob holding the
# flag byte, the four byte address hash, the owner entropy and the two AES encrypted parts. Half
# of the generated hashes use the compressed flag and half a lot/sequence owner entropy, so both
# pubkey forms and both first-scrypt salt lengths of the kernel are exercised.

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


def _b58check_decode(s, length=None):
  n = 0
  for c in s:
    n = n * 58 + "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".index(c)
  if length is None:
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
  else:
    body = n.to_bytes(length, "big")
  if hashlib.sha256(hashlib.sha256(body[:-4]).digest()).digest()[:4] != body[-4:]:
    return None
  return body


def _passfactor(word, ownerentropy, lot):
  salt = ownerentropy[0:4] if lot else ownerentropy

  word_b = word.encode() if isinstance(word, str) else word

  prefactor = hashlib.scrypt(word_b, salt=salt, n=16384, r=8, p=8, dklen=32,
                             maxmem=(128 * 16384 * 8 * 8 * 8))

  if not lot:
    return prefactor

  return hashlib.sha256(hashlib.sha256(prefactor + ownerentropy).digest()).digest()


def _address_hash(pubkey):
  h160 = hashlib.new("ripemd160", hashlib.sha256(pubkey).digest()).digest()
  addr = _b58check(b"\x00" + h160).encode("ascii")
  return hashlib.sha256(hashlib.sha256(addr).digest()).digest()[:4]


def _bip38_ec_encrypt(word, seedb, ownerentropy, lot, compressed):
  passfactor = _passfactor(word, ownerentropy, lot)
  passpoint = _pubkey(int.from_bytes(passfactor, "big"), True)

  flagbyte = 0x00
  if lot:
    flagbyte |= 0x04
  if compressed:
    flagbyte |= 0x20

  factorb = hashlib.sha256(hashlib.sha256(seedb).digest()).digest()

  # the final key is passpoint times factorb; the address hash comes from its pubkey

  k = (int.from_bytes(passfactor, "big") * int.from_bytes(factorb, "big")) % N

  addrhash = _address_hash(_pubkey(k, compressed))

  dk = hashlib.scrypt(passpoint, salt=addrhash + ownerentropy, n=1024, r=1, p=1, dklen=64,
                      maxmem=(128 * 1024 * 1 * 1 * 8))

  part1 = dk[0:16]
  part2 = dk[16:32]

  aes = AES.new(dk[32:64], AES.MODE_ECB)

  encrypted1 = aes.encrypt(bytes(a ^ b for a, b in zip(seedb[0:16], part1)))
  encrypted2 = aes.encrypt(bytes(a ^ b for a, b in zip(encrypted1[8:16] + seedb[16:24], part2)))

  return _b58check(bytes([0x01, 0x43, flagbyte]) + addrhash + ownerentropy + encrypted1[0:8] + encrypted2)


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


def module_generate_hash(word, salt=None, seedb=None, ownerentropy=None, lot=None, compressed=None):
  if seedb is None:
    seedb = hashlib.sha256(word.encode() + b"bip38 ec seed").digest()[0:24]

  if ownerentropy is None:
    ownerentropy = hashlib.sha256(word.encode() + b"bip38 owner").digest()[0:8]

  if lot is None:
    lot = bool(int.from_bytes(seedb[0:1], "big") & 1)

  if compressed is None:
    compressed = bool(int.from_bytes(seedb[1:2], "big") & 1)

  return "$bip38$" + _bip38_ec_encrypt(word, seedb, ownerentropy, lot, compressed)


def module_verify_hash(line):
  idx = line.find(b":")

  if idx < 0:
    return None

  hash_in, word = line[:idx].decode(errors="replace"), line[idx + 1:]

  if hash_in[:7] != "$bip38$":
    return None

  raw = _b58check_decode(hash_in[7:], 43)

  if raw is None:
    return None

  flagbyte = raw[2]
  lot = (flagbyte & 0x04) == 0x04
  compressed = (flagbyte & 0x20) == 0x20

  addrhash = raw[3:7]
  ownerentropy = raw[7:15]
  encrypted1 = raw[15:23]
  encrypted2 = raw[23:39]

  passfactor = _passfactor(word, ownerentropy, lot)
  passpoint = _pubkey(int.from_bytes(passfactor, "big"), True)

  dk = hashlib.scrypt(passpoint, salt=addrhash + ownerentropy, n=1024, r=1, p=1, dklen=64,
                      maxmem=(128 * 1024 * 1 * 1 * 8))

  part1 = dk[0:16]
  part2 = dk[16:32]

  aes = AES.new(dk[32:64], AES.MODE_ECB)

  dec2 = aes.decrypt(encrypted2)
  plain2 = bytes(a ^ b for a, b in zip(dec2, part2))
  encrypted1_full = encrypted1 + plain2[0:8]
  dec1 = aes.decrypt(encrypted1_full)

  seedb = bytes(a ^ b for a, b in zip(dec1, part1)) + plain2[8:16]

  return (module_generate_hash(word, seedb=seedb, ownerentropy=ownerentropy, lot=lot,
                               compressed=compressed), word)
