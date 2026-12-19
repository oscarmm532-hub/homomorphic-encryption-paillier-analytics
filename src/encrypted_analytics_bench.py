import time
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from paillier_crypto import generate_paillier_keypair


def run_encrypted_credit_scoring_demo(key_bits: int = 1024, n_clients: int = 25, seed: int = 42) -> pd.DataFrame:
  """Simula auditoría interbancaria y credit scoring lineal sobre registros cifrados."""
  rng = np.random.default_rng(seed)
  pub, priv = generate_paillier_keypair(key_bits=key_bits)

  # Datos financieros en claro (escalados a enteros para aritmética modular exacta)
  monthly_income = rng.integers(1800, 9500, size=n_clients)
  debt_balance = rng.integers(500, 14000, size=n_clients)
  credit_history_pts = rng.integers(10, 120, size=n_clients)

  # Pesos enteros del modelo lineal de scoring (el servidor conoce el modelo, NO los datos crudos)
  w_income, w_debt, w_hist, bias = 3, -2, 15, 250

  # 1. Cifrado local en cada entidad cliente
  enc_income = [pub.encrypt(int(x)) for x in monthly_income]
  enc_debt = [pub.encrypt(int(x)) for x in debt_balance]
  enc_hist = [pub.encrypt(int(x)) for x in credit_history_pts]

  # 2. Cómputo ciego en el servidor (suma total + score lineal por cliente)
  enc_total_income = enc_income[0]
  for c in enc_income[1:]:
    enc_total_income = pub.add_encrypted(enc_total_income, c)

  decrypted_total_income = priv.decrypt(enc_total_income)
  plain_total_income = int(np.sum(monthly_income))

  rows = []
  for i in range(n_clients):
    # E(score) = E(w1*inc + w2*debt + w3*hist + bias)
    term_1 = pub.multiply_scalar(enc_income[i], w_income)
    term_2 = pub.multiply_scalar(enc_debt[i], w_debt)
    term_3 = pub.multiply_scalar(enc_hist[i], w_hist)
    enc_score = pub.add_encrypted(pub.add_encrypted(term_1, term_2), term_3)
    enc_score = pub.add_plain_constant(enc_score, bias)

    dec_score = priv.decrypt(enc_score, signed=True)
    plain_score = int(w_income * monthly_income[i] + w_debt * debt_balance[i] + w_hist * credit_history_pts[i] + bias)
    rows.append({
        "client_id": f"INST-{i+1:02d}",
        "plain_score": plain_score,
        "decrypted_he_score": dec_score,
        "exact_match": plain_score == dec_score,
    })

  print(f"=== Paillier Encrypted Interbank Analytics ({key_bits}-bit Key) ===")
  print(f"Aggregate Encrypted Income Match : {decrypted_total_income == plain_total_income} "
        f"(Plain={plain_total_income:,} | HE={decrypted_total_income:,})")
  df_scores = pd.DataFrame(rows)
  print(f"Individual Linear Scores Exact   : {df_scores['exact_match'].sum()}/{len(df_scores)}")
  return df_scores


def run_keysize_benchmark(key_sizes: list[int] | None = None, n_ops: int = 30) -> pd.DataFrame:
  """Mide latencia (ms) y factor de expansión de ciphertext para 512, 1024 y 2048 bits."""
  sizes = key_sizes or [512, 1024, 2048]
  rng = np.random.default_rng(7)
  values = [int(v) for v in rng.integers(100, 50000, size=n_ops)]
  scalars = [int(s) for s in rng.integers(2, 25, size=n_ops)]

  bench_rows = []
  for bits in sizes:
    t0 = time.perf_counter()
    pub, priv = generate_paillier_keypair(key_bits=bits)
    keygen_ms = (time.perf_counter() - t0) * 1000.0

    t0 = time.perf_counter()
    cts = [pub.encrypt(v) for v in values]
    enc_ms = ((time.perf_counter() - t0) / n_ops) * 1000.0

    t0 = time.perf_counter()
    adds = [pub.add_encrypted(cts[i], cts[(i + 1) % n_ops]) for i in range(n_ops)]
    add_ms = ((time.perf_counter() - t0) / n_ops) * 1000.0

    t0 = time.perf_counter()
    _ = [pub.multiply_scalar(cts[i], scalars[i]) for i in range(n_ops)]
    mul_ms = ((time.perf_counter() - t0) / n_ops) * 1000.0

    t0 = time.perf_counter()
    _ = [priv.decrypt(c) for c in adds]
    dec_ms = ((time.perf_counter() - t0) / n_ops) * 1000.0

    plain_bytes = 8  # int64 estándar
    cipher_bytes = (cts[0].bit_length() + 7) // 8
    expansion_x = cipher_bytes / plain_bytes

    bench_rows.append({
        "key_bits": bits,
        "keygen_ms": keygen_ms,
        "encrypt_ms": enc_ms,
        "he_add_ms": add_ms,
        "he_scalar_mul_ms": mul_ms,
        "decrypt_ms": dec_ms,
        "cipher_bytes": cipher_bytes,
        "expansion_factor": expansion_x,
    })

  return pd.DataFrame(bench_rows)


def main():
  _ = run_encrypted_credit_scoring_demo(key_bits=1024, n_clients=25, seed=42)
  df_bench = run_keysize_benchmark(key_sizes=[512, 1024, 2048], n_ops=30)

  print("\nKey-Size Performance & Ciphertext Expansion Benchmark:")
  print(df_bench.round(3).to_string(index=False))

  fig, axes = plt.subplots(1, 2, figsize=(14.2, 5.5), dpi=150)

  # Panel 1: Latencia por operación en escala logarítmica
  x_pos = np.arange(len(df_bench))
  w = 0.2
  axes[0].bar(x_pos - 1.5 * w, df_bench["encrypt_ms"], width=w, color="#2563eb", label="Encrypt E(m)")
  axes[0].bar(x_pos - 0.5 * w, df_bench["decrypt_ms"], width=w, color="#7c3aed", label="Decrypt D(c)")
  axes[0].bar(x_pos + 0.5 * w, df_bench["he_scalar_mul_ms"], width=w, color="#f59e0b", label="HE Scalar Mul E(m)^k")
  axes[0].bar(x_pos + 1.5 * w, df_bench["he_add_ms"], width=w, color="#10b981", label="HE Add E(m1)·E(m2)")
  axes[0].set_yscale("log")
  axes[0].set_xticks(x_pos)
  axes[0].set_xticklabels([f"{b}-bit" for b in df_bench["key_bits"]])
  axes[0].set_ylabel("Average Latency per Operation (ms, log scale)")
  axes[0].set_title("1. Paillier Operation Latency Across Key Sizes", fontsize=10.5, fontweight="bold")
  axes[0].grid(axis="y", linestyle="--", alpha=0.35)
  axes[0].legend(fontsize=8.2)

  # Panel 2: Expansión del Ciphertext vs int64 (8 bytes)
  bars = axes[1].bar(
      [f"{b}-bit" for b in df_bench["key_bits"]],
      df_bench["cipher_bytes"],
      color=["#10b981", "#f59e0b", "#dc2626"],
      width=0.5,
      edgecolor="#111827",
      linewidth=0.9,
  )
  axes[1].set_ylabel("Ciphertext Size (bytes, ~2× Key Bits)")
  axes[1].set_title("2. Ciphertext Expansion Overhead vs. 64-bit Plaintext", fontsize=10.5, fontweight="bold")
  axes[1].grid(axis="y", linestyle="--", alpha=0.35)
  for bar, c_bytes, exp_x in zip(bars, df_bench["cipher_bytes"], df_bench["expansion_factor"]):
    axes[1].text(
        bar.get_x() + bar.get_width() / 2.0,
        c_bytes + 12,
        f"{c_bytes} B\n({exp_x:.0f}×)",
        ha="center",
        va="bottom",
        fontsize=8.6,
        fontweight="bold",
    )

  plt.tight_layout()
  plt.savefig("paillier_analytics_report.png")
  print("\nReport saved as: paillier_analytics_report.png")


if __name__ == "__main__":
  main()
