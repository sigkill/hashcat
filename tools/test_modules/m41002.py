#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

# RC5-32/12/16 (Rivest, 1994) in ECB mode with the password as key (zero
# padded to 16 bytes), encrypting the 8 byte known plaintext block. Hash
# format: $ciph$rc5$<ct hex>$<pt hex>

SIGNATURE = "$ciph$rc5$"

W = 0xFFFFFFFF
P32 = 0xB7E15163
Q32 = 0x9E3779B9


def _rol(x, n):
  return ((x << (n & 31)) | (x >> (32 - (n & 31)))) & W


def _schedule(key):
  c = max(1, (len(key) + 3) // 4)

  L = [0] * c

  for i in range(len(key) - 1, -1, -1):
    L[i // 4] = ((L[i // 4] << 8) | key[i]) & W

  t = 26  # 2 * (rounds + 1) with rounds = 12

  S = [P32]

  for i in range(1, t):
    S.append((S[-1] + Q32) & W)

  i = j = A = B = 0

  for _ in range(3 * max(t, c)):
    A = S[i] = _rol((S[i] + A + B) & W, 3)
    B = L[j] = _rol((L[j] + A + B) & W, A + B)
    i, j = (i + 1) % t, (j + 1) % c

  return S


def rc5_encrypt(key, pt):
  if len(key) != 16 or len(pt) != 8:
    raise ValueError("rc5 needs a 16 byte key and an 8 byte block")

  S = _schedule(key)

  A = (int.from_bytes(pt[:4], "little") + S[0]) & W
  B = (int.from_bytes(pt[4:], "little") + S[1]) & W

  for i in range(1, 13):
    A = (_rol(A ^ B, B) + S[2 * i]) & W
    B = (_rol(B ^ A, A) + S[2 * i + 1]) & W

  return A.to_bytes(4, "little") + B.to_bytes(4, "little")


def module_test_properties():
  return {
    'constraints': {
      'pure': None,
      'optimized': {
        'password_length': [0, 16],
        'salt_length': [16, 16],
      },
      'combined_length': None,
    },
  }


def module_generate_hash(word, salt, iterations=None):
  key = (word + b"\x00" * 16)[:16]

  ct = rc5_encrypt(key, bytes.fromhex(salt))

  return "%s%s$%s" % (SIGNATURE, ct.hex(), salt)


def module_verify_hash(line):
  parts = line.split(b":", 1)

  if len(parts) != 2:
    return None

  hash_in, word = parts

  fields = hash_in.decode(errors="replace").split("$")

  if len(fields) != 5 or fields[1] != "ciph" or fields[2] != "rc5":
    return None

  ct_hex, salt = fields[3], fields[4]

  if len(ct_hex) != 16 or len(salt) != 16:
    return None

  try:
    return (module_generate_hash(word, salt), word)
  except ValueError:
    return None
