# Experimental eBPF Backend — Final Release Qualification Report

- **Branch:** `dev/ebpf-experimental`
- **Starting Milestone 7 Baseline:** `dd99dc2f61687a16d62412896e70fe937f89d960` (tree `67cdae9ed6af77e1fb383cbc694060e8251e58f4`)
- **Protected `main` Baseline:** `761289a3847fde9929049b3e6d556604eeaad151`

---

## 1. Verdict

**`READY FOR INDEPENDENT EXPERIMENTAL RELEASE REVIEW`** *(scoped strictly to Linux `aarch64` with administrator-managed `CAP_BPF + CAP_PERFMON` or privileged container; native `x86_64` is `BLOCKED — ENVIRONMENT REQUIRED` (`NOT TESTED`), and the 7,200s 2-hour soak remains `NOT TESTED` in-session pending standalone execution).*

## 2. Security & Authorization Fixes Implemented (Phase B & C)

1. **`src/mcp_behave/ebpf/collector.c`:**
   - **Trusted BPF object boundary:** Opens `--bpf-obj` with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC`, validates `fstat` `S_ISREG`, rejects group/world-writable (`S_IWGRP | S_IWOTH`), requires `st_uid == 0` for non-root/setuid callers, reads bounded bytes (`<= 16 MiB`), and loads via `bpf_object__open_mem()` (eliminating symlink & TOCTOU substitution).
   - **Target PID authorization:** Non-root callers (`getuid() != 0`) are restricted to `pid > 1` whose `/proc/<pid>` directory is owned by `getuid()`.
   - **Safe output open:** Opens `--out` with `O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC`.
   - **Verified on Linux (`nobody`, uid 65534):** symlink rejected (`rc=2`), `0666` world-writable rejected (`rc=1`), non-root-owned BPF object rejected (`rc=1`), `--pid 1` rejected (`rc=1`), unprivileged without caps fails closed (`rc=1`).
2. **`src/mcp_behave/ebpf/wrap_monitor.py`:**
   - Removed unsafe `self._target_identity is None` bypass in `_handle_runtime_crash()` so recovery never reattaches when initial target identity `(starttime, uid)` was not captured.
3. **`src/mcp_behave/ebpf/loader.py`:**
   - Updated `is_ebpf_supported()` to recognize `CapEff` (`CAP_BPF + CAP_PERFMON` or `CAP_SYS_ADMIN`) and `security.capability` xattr on `collector` so non-root Python proxy + server can run with a `setcap`-installed collector.
4. **`docs/adr/ADR-F-privileged-launcher.md`:**
   - Updated to separate implemented controls, deployment assumptions, and unresolved same-UID limitations.

## 3. Performance Qualification (Phase D — Hardened Candidate)

10-repetition paired benchmark (`benchmarks/results/ebpf-experimental/linux_release_qual_10rep.json`, `mcp-behave-ebpf-dev` `Linux 7.0.14 aarch64`):

| Mode | TTFR Median | Seq P50 / P95 / P99 (ms) | Seq RPS Median | Conc P50 / P95 / P99 (ms) | Conc RPS Median | IO P50 / P95 / P99 (ms) | IO RPS Median | Proxy RSS / PSS (KiB) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `raw` | `9.18 ms` | `0.014 / 0.017 / 0.021` | `65,686.4` | `0.107 / 0.134 / 0.147` | `102,790.2` | `0.047 / 0.062 / 0.078` | `20,029.9` | `10,724 / 7,484` |
| `wrap_none` | `224.56 ms` | `0.150 / 0.302 / 1.395` | `5,406.7` | `1.181 / 3.023 / 7.606` | `11,905.4` | `0.184 / 0.746 / 1.640` | `3,833.1` | `65,030 / 59,113` |
| `wrap_preload` | `253.00 ms` | `0.252 / 0.381 / 1.799` | `3,483.9` | `3.118 / 5.052 / 5.498` | `4,860.8` | `0.398 / 1.700 / 2.024` | `1,917.5` | `64,988 / 59,085` |
| `wrap_ebpf` | `239.30 ms` | `0.175 / 0.275 / 1.411` | `4,915.2` | `1.174 / 2.750 / 3.524` | `11,837.4` | `0.398 / 1.592 / 1.984` | `1,984.7` | `57,946 / 51,965.5` |

- `wrap_ebpf` meets both provisional tail-latency targets (**Conc P95 `2.750 ms` < 2.9 ms**, **Conc P99 `3.524 ms` < 4.0 ms**) and achieves **2.44×** `wrap_preload` concurrent throughput.

## 4. Endurance & Native `x86_64` Status (Phase E & F)

- **Native `x86_64`:** **`BLOCKED — ENVIRONMENT REQUIRED`** (`NOT TESTED` on Apple Silicon `aarch64` host).
- **30-minute (`1,800s`) soak (`linux_m7_wrap_soak_30m.json`):** `73,945` calls, `0` errors, `0` drops, flat `1,656 KiB` collector RSS, flat `17`/`37` FDs, `6.54s` collector CPU.
- **2-hour (`7,200s`) mixed-workload soak (`benchmarks/soak_ebpf_m7_2h_mixed.py`):** Harness smoke-tested (`15s`: `1,364` calls, `0` errors, `5,457` events, `0` drops); full `7,200s` run **`NOT TESTED`** in-session due to 2-hour wall-clock limit.

## 5. Packaging & Clean-Install Verification (Phase G & H)

- Fixed [`pyproject.toml`](file:///Users/seyednavidmirnourilangeroudi/mcp-behave/pyproject.toml) to exclude `src/mcp_behave/ebpf/build/**` from wheels and sdists.
- Built `mcp_behave-0.7.0-py3-none-any.whl` (`246,412` bytes, SHA-256 `37117fa697a818807cab9dfde0177435e987354699c14a1bc7bdf7fe5b45610f`), verified no `ebpf/build` binaries inside, and passed 5/5 clean-venv install/runtime/spaces/fail-closed/uninstall smoke tests.
- Created user documentation: `docs/experimental-ebpf.md`.
