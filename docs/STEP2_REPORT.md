# Step 2 Report (Corrected Wording) & Pre-LOSO Candidate Freeze

*Recorded prior to running `week2` Leave-Source-Out (LOSO) evaluation (`Step 2b` intentionally not started).*

## 1. Corrections to Step 2a / 2c / 2d Reporting

1. **Multi-factor attribution of the `v7.1 -> Step 2a` GNN gain:** Standalone GNN detection on `dev152` moved from `~15/70` (`v7.1`) to `37/70` at `<=4/82` FPs (`52.86%`, `AUC = 0.8382`; `ens5_gnn_cal`: `35/70`, `AUC = 0.8345`). This reflects the combined effect of data expansion (`+280` `week2` samples to `n = 3,498`), training epochs/LR schedule (`15` epochs, `patience = 4`), fixing per-sample linker-balanced weights (`WeightedGraphDiskDataset`), group-disjoint early stopping, and 5-fold ensembling (`individual folds 0.7068–0.8467 -> ensemble 0.8382`) — not any single factor in isolation.
2. **In-source status of OOF:** Five-fold OOF (`n = 3,498`) is an **in-source** validation metric (folds share sources across train and validation), so `hybrid_dz` (`0.9696` OOF AUC) is **not** claimed as "best" from OOF alone.
3. **Matched-FPR comparisons (replacing threshold `0.0`):**

| Metric Scope | `dz_gnn` (raw) | `dz_gnn_cal` | `dz_rf_u` | `dz_gbdt` | `trees_dz` | `C2` (`0.10` GNN + `0.90` trees) | `C3` (`stack_50_50` on `92D`) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **OOF (`n=3,498`, in-source) AUC** | 0.9555 | 0.9570 | 0.9669 | 0.9602 | 0.9655 | — | 0.9532 (`logit_92d_unweighted`) |
| **OOF `TPR @ <=2% FPR` (`46/2,348`)** | 74.3% (`854`) | 74.2% (`853`) | 75.6% (`870`) | 75.8% (`872`) | 76.7% (`882`) | — | — |
| **OOF `TPR @ <=5% FPR` (`<=117/2,348`)** | 80.6% (`927`) | 81.1% (`933`) | 81.5% (`937`) | 81.4% (`936`) | 82.7% (`951`) | — | — |
| **`dev152` (`82` ben, `70` mal) AUC** | 0.8382 | 0.8345 | 0.9336 | 0.8751 | 0.9045 | 0.9047 | 0.8828 |
| **`dev152` `TP @ <=4/82 FPs` (`4.88%` FPR)** | `37/70` (`52.9%`) | `35/70` (`50.0%`) | `47/70` (`67.1%`) | `43/70` (`61.4%`) | `45/70` (`64.3%`) | `44/70` (`62.9%`) | `46/70` (`65.7%`) |

4. **`variants_tried_on_dev152`:** **`37` scored curves** (>= `12` distinct variants across Steps `2a`, `2c`, and `2d`: `7` in `2a` + `5` individual GNN folds + `6` stacking variants × `4` heads in `2c` + `6` hybrid weights in `2d`). All `dev152` numbers are post-peek confirmation metrics, not blind estimates.
5. **Cross-fold spread signal (`Step 2d`):** **Ineffective** as an OOD/error filter — `ens5_gnn_cal` benign median spread (`2.4569`, `p90 = 4.0240`) and malware median spread (`2.6897`, `p90 = 4.2791`) overlap almost completely; aggressive cutoffs (`< 2.0`) cut coverage to `18.42%` (`2/11` malware kept).

---

## 2. Pre-LOSO Candidate Freeze (`week2` Holdout)

Frozen before viewing any `week2` LOSO held-out predictions:
- **`C1`:** `trees_dz = 0.5 * dz_rf_u + 0.5 * dz_gbdt`
- **`C2`:** `0.10 * dz_gnn_ensemble_cal + 0.90 * trees_dz`
- **`C3`:** `stack_50_50` (`0.5 * RF + 0.5 * GBDT` on `91D + dz_gnn_cal`)

**Selection & Calibration Rule:**
- Pick the candidate with the **highest malware detection at `<= 2%` false alarms (`<= 2/142` benign FPs)** on the `week2` LOSO held-out predictions (`n = 280`: `142` benign, `138` malware).
- **Ties** go to the candidate with the **larger GNN weight** (`C3` > `C2` > `C1`, or higher `w_gnn`).
- Use `dev152` **strictly to confirm**, not to choose.
- Calibrate deployment thresholds strictly on **source-held-out** predictions (`week2` LOSO), keeping `native_benign_to_review = true` until Step 6 sealed gates pass.

---

## 3. `week2` LOSO Cell Audit (`n = 3,218` Train vs `n = 280` Held Out)

Holding out all `280` `week2` binaries leaves `3,218` training files (`1,202` `x64` ben, `1,004` `x86` ben, `195` `x64` mal, `817` `x86` mal).
- **Populated in both labels in training (covering `13/14` two-class `(arch, toolchain)` cells present in `week2`):**
  `x64`: `delphi_fpc` (`7/3`), `gcc_mingw` (`211/16`), `go_buildinfo` (`46/71`), `msvc_rich` (`773/62`), `non_rich_other` (`30/18`), `qt_cpp` (`5/1`), `rust_gnu` (`18/3`), `rust_msvc` (`76/8`).
  `x86`: `delphi_fpc` (`23/2`), `gcc_mingw` (`96/1`), `go_buildinfo` (`31/23`), `msvc_rich` (`814/316`), `non_rich_other` (`9/396`), `rust_msvc` (`17/2`).
- **Starved cell present in `week2`:** **`x86 rust_gnu`** has `2 ben / 0 mal` in training (`1 ben / 1 mal` in `week2`). (Other single-sided cells in training — `x64 msys2_dll` `36/0`, `x86 nsis_inno` `11/0`, `x86 qt_cpp` `1/0`, `unknown` `0/13` `x64`, `0/77` `x86` — have `0` samples in `week2`, though `x86 gcc_mingw`, `x86 delphi_fpc`, and `x86 rust_msvc` have only `1–2` malware training samples.)

## 4. Runtime Re-Estimate (Guard Check)

- Measured `Step 2a` runtime (`5` folds, `n = 3,498`, `2,798` train/fold): **`54,467.8s` (`15.13 h`)**, or **`3.03 h/fold`**.
- **Full 5-fold inner CV inside `3,218` (needed for `C2`'s 5-fold GNN ensemble and non-leaking `3,218` OOF GNN inputs for `C3`):** `15.13 h × (3,218 / 3,498) =` **`13.92 h` (> `12 h` limit — stopped to ask)**.
- **Alternative single-split GNN on `3,218` (`1` fold = `~3.48 h`):** cannot produce a 5-fold ensemble for `C2` or non-leaking OOF GNN logits for `C3` without an inner CV loop.
