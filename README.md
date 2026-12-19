# Paillier Additive Homomorphic Encryption Analytics Engine

A modular applied cryptography and privacy-preserving analytics engine built from scratch in **Python** with **NumPy**, **Pandas**, and **Matplotlib** that implements the **Paillier probabilistic cryptosystem** to compute aggregate statistics and linear credit-scoring models directly over **encrypted financial records** without exposing individual plaintexts to the compute server.

## Modular Homomorphic Encryption & Blind Scoring Architecture
```mermaid
flowchart LR
    A["Client Financial Records<br/>Income, Debt & Credit History"] --> B["Paillier Keygen & Encryption<br/>c = gᵐ · rⁿ mod n²"]
    B --> C["Blind Compute Server<br/>Homomorphic Addition E(m₁)·E(m₂)"]
    C --> D["Scalar Model Evaluation<br/>E(m)ᵏ mod n² = E(k·m)"]
    D --> E["Authorized Decryption<br/>Exact Aggregate & Score Verification"]
```

## Key-Size Latency & Ciphertext Expansion Report
<img width="530" height="200" alt="image" src="https://github.com/user-attachments/assets/53f6fc8b-9067-4c02-b65f-3b1d1e2e4cb7" />


## Project Structure
* `src/paillier_crypto.py` — Implements Miller-Rabin prime generation, Paillier keypair creation (`n = pq`, `g = n + 1`, `λ = lcm(p-1, q-1)`), semantically secure probabilistic encryption, signed modular decryption, homomorphic ciphertext addition, scalar multiplication, and plaintext constant addition.
* `src/encrypted_analytics_bench.py` — Simulates an interbank blind credit-scoring and income aggregation workflow over encrypted data, verifies exactness against plaintext computations, benchmarks operation latencies and ciphertext expansion across `512`, `1024`, and `2048`-bit keys, and exports `paillier_analytics_report.png`.
* `requirements.txt` — Project dependencies.

## Key Technical Highlights
* **Zero-Exposure Linear Scoring:** Evaluates weighted linear risk models directly in ciphertext space (`E(w₁·x₁ + w₂·x₂ + w₃·x₃ + b)`) so the server never accesses raw client balances or income.
* **Exact Arithmetic Verification:** Validates 100% numeric equivalence between homomorphically decrypted scores and plaintext reference values using signed modular decoding.
* **Empirical Key-Size Trade-Offs:** Quantifies logarithmic operation latency growth and ciphertext byte expansion (~`2× key bits`) relative to standard 64-bit integers.

## How to Run Locally
```bash
git clone [https://github.com/oscarmm532-hub/homomorphic-encryption-paillier-analytics.git](https://github.com/oscarmm532-hub/homomorphic-encryption-paillier-analytics.git)
cd homomorphic-encryption-paillier-analytics
pip install -r requirements.txt
python src/encrypted_analytics_bench.py
```
