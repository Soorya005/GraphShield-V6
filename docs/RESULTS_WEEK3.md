# Week 3 Experimental Results — Cross-Source Expansion (`v7.2` Check)

**Status:** Pre-registered Week 3 Go/No-Go gate **missed** (`week3_gate_pass = false`). Training data collection stopped at `n_train = 3,498`; no `v7.2` model was exported or deployed.
**Fixed Development-Test Benchmark (`dev_test_3rd_source`):** `n = 152` native PE `.exe`s (`82` benign, `70` malware; `59` `x86` [`27` benign, `32` malware], `93` `x64` [`55` benign, `38` malware]).

---

## 1. Frozen `v7.1` Baseline on `dev_test_3rd_source` (`n = 152`)

Source: `outputs_v7/blind_3rd_source_v7_1_eval.json`, `docs/V7_2_PROTOCOL.md`, and `outputs_v7/week3_eval_v7_2.json` (`v7_1_baseline_at_4fp`).

| Model | ROC-AUC (All / `x86` / `x64`) | Coverage | Benign Verdicts (`BEN` / `REV` / `MAL`) | Malware Verdicts (`MAL` / `REV` / `BEN`) | Malware @ `<= 4/82` FPs |
| --- | --- | --- | --- | --- | --- |
| `v7.1` Hybrid | `0.8613` (`0.8588` / `0.8684`) | `0.1776` | `22` / `60` / `0` | `2` / `65` / `3` | `30 / 70` (`42.9%`, `thr = -0.9310`) |
| `v7.1` Trees (`[0.0, 0.75, 0.25]`) | `0.8728` (`0.8704` / `0.8684`) | `0.2434` | `26` / `56` / `0` | `2` / `59` / `9` | `39 / 70` (`55.7%`, `thr = -1.0640`) |
| `v7.1` Standalone `dz_rf` | `UNVERIFIED` (not in eval JSON) | — | — | — | `43 / 70` (`61.4%`, `thr = -1.2196`) |

Pre-registered Week 3 gate (`docs/V7_2_PROTOCOL.md`): `>= +10` percentage points (`>= +7` more malware detected at `<= 4 / 82` benign FPs) over `v7.1`, requiring **`>= 46 / 70` (`65.7%`)** on `score_trees` or **`>= 50 / 70` (`71.4%`)** on `dz_rf`.

---

## 2. Week 2–3 Training Expansion Batch (`0` SHA-256 Overlap)

Verified disjoint from all `152` `dev_test_3rd_source` hashes (`0` SHA-256 matches) and existing `train_pool` (`n = 3,218`: `2,206` benign, `1,012` malware):

- **Added Benign (`data_v3/manifests/v7_2_benign_expansion.csv`):** `142` EXEs (`74` `x86`, `68` `x64`): `msvc_rich` (`37`), `delphi_fpc` (`26`), `gcc_mingw` (`21`), `non_rich_other` (`20`), `rust_msvc` (`19`), `go_buildinfo` (`15`), `rust_gnu` (`4`).
- **Added Malware (`data_v3/manifests/v7_2_malware_expansion.csv`, extracted offline inside isolated `malware-lab` KVM VM):** `138` EXEs (`91` `x64`, `47` `x86`), excluding all `dev_test_3rd_source` hashes and non-generic families: `msvc_rich` (`55`), `non_rich_other` (`26`), `gcc_mingw` (`26`), `delphi_fpc` (`14`), `go_buildinfo` (`7`), `rust_msvc` (`5`), `rust_gnu` (`4`), `qt_cpp` (`1`).
- **Combined Training Pool:** `n_train = 3,498` (`2,348` benign, `1,150` malware), using existing `models_v7_native/native_svd_components.npz` (`91D` tree features via `scripts/eval_week2_trees_v7_2.py`).

---

## 3. Retrained Tree Evaluation & Missed Gate (`n = 152`)

### 3A. Unweighted Models (`outputs_v7/week3_eval_v7_2.json`)

| Training Set (`n_train`) | Model | AUC All (`x86` / `x64`) | Malware @ `<= 4/82` FPs (`x86` / `x64`) | TPR @ `<= 4/82` | `thr_at_4fp` | `@0` (`TP` / `FP`) |
| --- | --- | --- | --- | --- | --- | --- |
| `train_pool_only` (`3,218`) | `rf_unreg` | `0.8866` (`0.8964` / `0.8744`) | `26 / 70` (`17` / `9`) | `0.3714` | `-0.7908` | `12` / `1` |
| `train_pool_only` (`3,218`) | `rf_reg` | `0.8585` (`0.8831` / `0.8416`) | `26 / 70` (`17` / `9`) | `0.3714` | `-0.5226` | `17` / `0` |
| `train_pool_only` (`3,218`) | `reg_gbdt` | `0.8666` (`0.9028` / `0.8455`) | `32 / 70` (`22` / `10`) | `0.4571` | `-1.1518` | `18` / `0` |
| `train_pool_only` (`3,218`) | `score_trees_unreg` | `0.8848` (`0.9074` / `0.8694`) | `37 / 70` (`23` / `14`) | `0.5286` | `-1.2943` | `14` / `0` |
| `plus_week2_benign` (`3,360`) | `rf_unreg` | `0.8841` (`0.9225` / `0.8536`) | `38 / 70` (`23` / `15`) | `0.5429` | `-1.2196` | `11` / `0` |
| `plus_week2_benign` (`3,360`) | `score_trees_unreg` | `0.8723` (`0.9109` / `0.8445`) | `34 / 70` (`22` / `12`) | `0.4857` | `-1.3561` | `15` / `0` |
| `plus_week2_both` (`3,498`) | `rf_unreg` | `0.9272` (`0.9450` / `0.9108`) | `47 / 70` (`22` / `25`) | `0.6714` | `-0.8857` | `17` / `0` |
| `plus_week2_both` (`3,498`) | `rf_reg` | `0.9028` (`0.9086` / `0.8962`) | `43 / 70` (`22` / `21`) | `0.6143` | `-0.5433` | `20` / `0` |
| `plus_week2_both` (`3,498`) | `reg_gbdt` | `0.9026` (`0.9201` / `0.8871`) | `40 / 70` (`23` / `17`) | `0.5714` | `-0.8212` | `23` / `0` |
| `plus_week2_both` (`3,498`) | `score_trees_unreg` | `0.9199` (`0.9421` / `0.9048`) | `41 / 70` (`23` / `18`) | `0.5857` | `-0.8382` | `19` / `0` |
| `plus_week2_both` (`3,498`) | `score_trees_reg` | `0.9066` (`0.9201` / `0.8914`) | `41 / 70` (`23` / `18`) | `0.5857` | `-0.6976` | `22` / `0` |

### 3B. `v7.1`-Matched Linker-Weighted Check (`outputs_v7/week3_eval_v7_2_weighted_check.json`)

| Training Set (`n_train`) | Model | AUC All (`x86` / `x64`) | Malware @ `<= 4/82` FPs (`x86` / `x64`) | TPR @ `<= 4/82` | `thr_at_4fp` | `@0` (`TP` / `FP`) |
| --- | --- | --- | --- | --- | --- | --- |
| `old_weighted` (`3,218`) | `rf_unreg_w` | `0.8767` (`0.8906` / `0.8605`) | `41 / 70` (`20` / `21`) | `0.5857` | `-1.2327` | `11` / `0` |
| `old_weighted` (`3,218`) | `reg_gbdt_w` | `0.8444` (`0.8738` / `0.8325`) | `31 / 70` (`16` / `15`) | `0.4429` | `-0.4149` | `27` / `2` |
| `old_weighted` (`3,218`) | `score_trees_eq_w` | `0.8634` (`0.8889` / `0.8507`) | `34 / 70` (`17` / `17`) | `0.4857` | `-0.7666` | `20` / `2` |
| `old_weighted` (`3,218`) | `score_trees_v71w` | `0.8674` (`0.8889` / `0.8560`) | `36 / 70` (`18` / `18`) | `0.5143` | `-0.9839` | `19` / `2` |
| `both_weighted` (`3,498`) | `rf_unreg_w` | `0.9245` (`0.9358` / `0.9170`) | `44 / 70` (`21` / `23`) | `0.6286` | `-0.8095` | `16` / `0` |
| `both_weighted` (`3,498`) | `reg_gbdt_w` | `0.8564` (`0.8299` / `0.8847`) | `35 / 70` (`15` / `20`) | `0.5000` | `0.1873` | `41` / `4` |
| `both_weighted` (`3,498`) | `score_trees_eq_w` | `0.8889` (`0.8808` / `0.8995`) | `38 / 70` (`17` / `21`) | `0.5429` | `-0.3193` | `31` / `1` |
| `both_weighted` (`3,498`) | `score_trees_v71w` | `0.8967` (`0.8808` / `0.9105`) | `41 / 70` (`20` / `21`) | `0.5857` | `-0.4980` | `29` / `0` |

### 3C. Gate Verdict & Baseline Clarification
- Against the pre-registered frozen `v7.1` baselines (`dz_rf = 43 / 70`, `score_trees = 39 / 70`), best detection reached **`47 / 70` (`+4` vs `43`, target `50`)** on `rf_unreg` and **`41 / 70` (`+2` vs `39`, target `46`)** on `score_trees`.
- Therefore the pre-registered Week 3 gate **failed** (`week3_gate_pass = false`), training data collection stops, and neither the gate nor thresholds were altered.

However, the observed gain depends on which baseline is chosen at the **`<= 4 / 82` benign false-positive** operating point (`outputs_v7/week3_eval_v7_2.json`, `outputs_v7/week3_eval_v7_2_weighted_check.json`; note in `outputs_v7/blind_3rd_source_v7_1_predictions.csv`, `dz_rf >= -1.2196` gives `43 / 70` at `4 / 82` FPs just above the 5th highest benign score `-1.2196389`, whereas `-1.2196389` gives `5 / 82` FPs):

| Training setup (`<= 4 / 82` FPs) | Malware caught |
| --- | --- |
| Unweighted `rf_unreg` on the original `3,218` files | `26 / 70` |
| `v7.1`-weighted `rf_unreg_w` on the original `3,218` files | `41 / 70` |
| New data (`3,498`), unweighted (`rf_unreg`) | `47 / 70` |
| New data (`3,498`), `v7.1`-weighted (`rf_unreg_w`) | `44 / 70` |

Depending on which baseline is used, the gain ranges from `+3` (`44` vs `41`) / `+6` (`47` vs `41`) up to `+21` (`47` vs `26`) files (and `+4` over frozen `v7.1` `43/70`). While `47 vs 50` (failed) remains the pre-registered outcome, two caveats apply to every number above:
- Both the `<= 4 / 82` FP threshold and the winning tree configuration were selected on the same `152` `dev_test_3rd_source` files, making all figures on this set optimistically biased.
- At `n = 70` malware samples, differences of `3` to `6` files sit within finite-sample noise.

---

## 4. Toolchain ROC-AUC Breakdown on `dev_test_3rd_source`

Sources: `outputs_v7/blind_3rd_source_v7_1_eval.json` and `outputs_v7/week3_eval_v7_2_weighted_check.json` (unweighted Week 3 per-toolchain AUCs were not written to JSON: `UNVERIFIED`).

| Toolchain Slice (`n = b + m`) | `v7.1` Hybrid | `v7.1` Trees | `old_weighted` RF (`score_trees_eq_w`) | `both_weighted` RF (`score_trees_eq_w`) |
| --- | --- | --- | --- | --- |
| `delphi_fpc` (`n=14: 7b, 7m`) | `0.3878` | `0.3673` | `0.4082` (`0.3469`) | `0.6020` (`0.5510`) |
| `gcc_mingw` (`n=19: 11b, 8m`) | `0.5682` | `0.6250` | `0.7443` (`0.6250`) | `0.6932` (`0.5909`) |
| `go_buildinfo` (`n=31: 22b, 9m`) | `0.9596` | `0.9596` | `0.9444` (`0.9545`) | `0.9899` (`1.0000`) |
| `msvc_rich` (`n=56: 23b, 33m`) | `0.9236` | `0.9354` | `0.9407` (`0.9328`) | `0.9552` (`0.9130`) |
| `non_rich_other` (`n=18: 7b, 11m`) | `0.9870` | `0.9870` | `0.9610` (`0.9481`) | `0.9610` (`0.8442`) |
| `rust_msvc` (`n=8: 6b, 2m`) | `0.5000` | `0.6667` | `0.5000` (`0.5000`) | `0.8333` (`1.0000`) |

Adding `26` diverse `delphi_fpc` benign and `14` `delphi_fpc` malware binaries lifted `delphi_fpc` RF AUC from `0.4082` to `0.6020` (still constrained by `n = 14`), and `rust_msvc` RF AUC from `0.5000` to `0.8333` (`n = 8`), while `go_buildinfo` (`0.9899`) and `msvc_rich` (`0.9552`) reached `>= 0.955`. Conversely, upweighting legacy `gcc_mingw`/`non_rich_other` builds lowered `reg_gbdt_w` `x86` AUC (`0.8738` -> `0.8299`) and `gcc_mingw` RF (`0.7443` -> `0.6932`).

---

## 5. Operational Safeguards & Open Methodological Limitations
- **Live web app (`src/web/`, `config/webapp_config.json`):** Remains guarded on `v6.0.0` (`enable_native_capstone = false`, `native_benign_to_review = true`, `direct` mode closed); `pytest tests/ -q` (`258 passed, 6 skipped`).
- **`v6.0.0` (`angr`) malware comparison gap:** `v6.0.0` was evaluated on all `82` benign `dev_test_3rd_source` binaries (`outputs_v7/dev_test_152_v6_benign_eval.json`, `55 / 82` timeouts), whereas the `70` MalwareBazaar files were wiped after offline Capstone CFG extraction inside `malware-lab`. Scoring `v6.0.0` on those `70` malware files would require deliberately re-downloading them under MalwareBazaar's daily cap (`~/vm-images/malware-lab.qcow2` remains shut off on disk pending that decision) or reporting this gap explicitly as a limitation.

