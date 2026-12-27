# GraphShield v7.2 Protocol & Pre-Registered Gates (Week 1 Lock)

**Status:** Locked 2026-12-27 before collecting Week 2–3 training expansion or fresh blind data.
**Live Production Guardrails (`src/web/`, `config/webapp_config.json`):**
- Native `.exe` runs `v6.0.0` (`angr` 3-seed Fold-0 GNN) with **`enable_native_capstone: false`**, **`native_benign_to_review: true`**, and **`direct` mode closed** (`calibrated` only).
- `.NET` (`v7.1`) and `x86`-only `.DLL` (`v7.1`) specialists remain unchanged.

---

## 1. Week 3 Go/No-Go Decision Rule (Fixed `dev_test_3rd_source`, `n = 152`)

After adding **~150 recent family-deduped malware** (`x64`-heavy + diverse toolchains) and **~150 diverse benign EXEs** (incl. non-MS Embarcadero Delphi apps + non-Scoop OSS) to `train_pool` and retraining trees:
- Evaluate strictly at **<= 4 / 82 (`4.88%`) benign false positives** on the fixed `n = 152` `dev_test_3rd_source` set (`82` benign + `70` malware).
- **`v7.1` Baselines (`<= 4/82` FPs):**
  - `score_trees`: **`39/70 (55.7%)`** (`thr = -1.0640`)
  - `dz_rf`: **`43/70 (61.4%)`** (`thr = -1.2196`)
  - `score_hybrid`: **`30/70 (42.9%)`** (`thr = -0.9310`)
- **Gate to continue scaling data (Weeks 4–5):** Detection at `<= 4/82` FPs must improve by **at least `+10` percentage points (`>= +7` more malware files detected)** over `v7.1`:
  - `score_trees >= 46/70 (65.7%)`, or best tree model >= `+10 pp` vs its `v7.1` counterpart (`dz_rf >= 50/70 = 71.4%`).
- **If gate fails:** Stop expanding training collection and complete thesis write-up analyzing source dependence and cross-source generalization limits.

---

## 2. Final Single-Shot Blind Promotion Gates (All Files, Per Architecture)

Thresholds and model weights are frozen on source-held-out data **before** touching the final sealed blind set (`~200` benign + `~100` malware **per architecture**, from unseen benign sources, unseen malware families + a second malware source beyond MalwareBazaar where feasible, first-seen after training cutoff).

Gates are evaluated on **ALL files** per architecture (`x86` and `x64` independently — **not** accepted-only `AccFPR`/`AccTPR`):
1. **False `MALWARE` rate (Benign -> `MALWARE`):** `<= 1.0%` (`<= 2 / 200` benign per architecture).
2. **False `BENIGN` rate (Malware -> `BENIGN`):** `<= 2.0%` (`<= 2 / 100` malware per architecture).
3. **Direct `MALWARE` detection rate (Malware -> `MALWARE` out of ALL malware):** `>= 50.0%` (`>= 50 / 100` per architecture).
4. **3-Zone Acceptance Coverage (`BENIGN` + `MALWARE` out of ALL files):** `>= 40.0%` on both `x86` and `x64`.

---

## 3. VM Isolation & Thesis Comparison Notes
- Untouched malware downloads & extraction for `v6.0.0` `angr` comparisons run only inside the isolated `debian-lab` KVM VM (zero shared folders/mounted Windows drives; enable `sudo usermod -aG kvm sungod` + restart WSL2, disconnect VM network after download before extraction, verify `angr` timing parity against host benign runs).
- Optional supervisor-approved thesis baseline: header/import PE feature comparison model (never deployed; strictly measures the cost of Ground Rule 4's pure-graph restriction).


---

## 4. Week 3 Outcome Decision Note (2026-12-27)
- **Result (`outputs_v7/week3_eval_v7_2.json`):** `week3_gate_pass = false`. Best model at `<= 4 / 82` benign false positives detected **`47 / 70` (`67.14%`)** malware (`rf_unreg` unweighted; `44 / 70` weighted in `outputs_v7/week3_eval_v7_2_weighted_check.json`; `41 / 70` combined `score_trees`), missing the pre-registered **`>= 50 / 70`** RF target (and `>= 46 / 70` `score_trees` target).
- **Decision:** Training data collection **stops permanently** at this checkpoint (`+142` benign, `+138` malware; `n_train = 3,498`). No further collection, retraining, threshold retuning, or `v7.2` deployment will occur.
- **Gate Integrity:** The pre-registered Week 3 gate (`>= +10 pp` / `>= +7` malware over `v7.1` at `<= 4/82` FPs) was **not** modified after seeing results.
