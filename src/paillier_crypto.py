from dataclasses import dataclass
import math
import secrets


def _is_probable_prime(n: int, rounds: int = 24) -> bool:
  """Test de primalidad probabilístico de Miller-Rabin."""
  if n < 2:
    return False
  small_primes = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
  if n in small_primes:
    return True
  for p in small_primes:
    if n % p == 0:
      return False

  d = n - 1
  s = 0
  while d % 2 == 0:
    d //= 2
    s += 1

  for _ in range(rounds):
    a = secrets.randbelow(n - 3) + 2
    x = pow(a, d, n)
    if x == 1 or x == n - 1:
      continue
    for _ in range(s - 1):
      x = pow(x, 2, n)
      if x == n - 1:
        break
    else:
      return False
  return True


def _generate_prime(bit_length: int) -> int:
  while True:
    candidate = secrets.randbits(bit_length) | (1 << (bit_length - 1)) | 1
    if _is_probable_prime(candidate):
      return candidate


@dataclass(frozen=True)
class PaillierPublicKey:
  n: int
  g: int
  n_sq: int
  bit_length: int

  def encrypt(self, plaintext: int) -> int:
    """Cifrado probabilístico: c = g^m * r^n mod n^2."""
    m = plaintext % self.n
    while True:
      r = secrets.randbelow(self.n - 1) + 1
      if math.gcd(r, self.n) == 1:
        break
    return (pow(self.g, m, self.n_sq) * pow(r, self.n, self.n_sq)) % self.n_sq

  def add_encrypted(self, c1: int, c2: int) -> int:
    """Suma homomórfica: E(m1) * E(m2) mod n^2 = E(m1 + m2)."""
    return (c1 * c2) % self.n_sq

  def multiply_scalar(self, c: int, scalar: int) -> int:
    """Multiplicación por escalar en claro: E(m)^k mod n^2 = E(k * m)."""
    if scalar < 0:
      inv_c = pow(c, -1, self.n_sq)
      return pow(inv_c, -scalar, self.n_sq)
    return pow(c, scalar, self.n_sq)

  def add_plain_constant(self, c: int, constant: int) -> int:
    """Suma de una constante en claro: E(m) * g^k mod n^2 = E(m + k)."""
    k = constant % self.n
    return (c * pow(self.g, k, self.n_sq)) % self.n_sq


@dataclass(frozen=True)
class PaillierPrivateKey:
  lam: int
  mu: int
  public_key: PaillierPublicKey

  def decrypt(self, ciphertext: int, signed: bool = True) -> int:
    """Descifrado: m = L(c^lam mod n^2) * mu mod n."""
    n = self.public_key.n
    n_sq = self.public_key.n_sq
    u = pow(ciphertext, self.lam, n_sq)
    l_u = (u - 1) // n
    m = (l_u * self.mu) % n
    if signed and m > (n // 2):
      m -= n
    return m


def generate_paillier_keypair(key_bits: int = 1024) -> tuple[PaillierPublicKey, PaillierPrivateKey]:
  """Genera un par de llaves Paillier (pública, privada) con g = n + 1."""
  half_bits = key_bits // 2
  while True:
    p = _generate_prime(half_bits)
    q = _generate_prime(half_bits)
    if p == q:
      continue
    n = p * q
    if math.gcd(n, (p - 1) * (q - 1)) == 1:
      break

  n_sq = n * n
  g = n + 1
  lam = math.lcm(p - 1, q - 1)
  u = pow(g, lam, n_sq)
  l_u = (u - 1) // n
  mu = pow(l_u, -1, n)

  pub = PaillierPublicKey(n=n, g=g, n_sq=n_sq, bit_length=key_bits)
  priv = PaillierPrivateKey(lam=lam, mu=mu, public_key=pub)
  return pub, priv
