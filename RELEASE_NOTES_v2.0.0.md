# Release Notes — `nep_workbench` v2.0.0

**Pure-Rust Android NEP / YiDun De-virtualization, Nested CFF Deflattening, Dual-Track DEX-VMP Restoration & `NEP-IR -> Native ARM64` Compiler Workbench**

---

## Release Highlights

`nep_workbench` **v2.0.0** 完成了从“静态结构恢复与基础 IR 编译（v1.0.0）”到**“双层嵌套混淆拍平 + 隐藏子 DEX 100% 零损复原 + DEX2C 全量调用链提取 + 双引擎 Lockstep 语义等价验证”**的全面架构升级。全工程保持 **100% 纯 Rust 标准库实现（0 外部依赖，57 个单职责 `.rs` 模块，14,761 行代码，`rustc --release` 0 warnings）**。

### 1. `NEP-IR` 内嵌 OLLVM CFF 彻底拍平，升级后原生 ARM64 机器码缩减 70.5%
- 针对 `libnep.so` 字节码内部嵌套的 OLLVM 控制流平坦化状态机（占总基本块 `64.9% ~ 66.3%`），新增 `src/ir/ir_cff_deflattener.rs` 与 `src/nep_vm/subtable_analyzer.rs`。
- 精确对齐硬件 `CondBranch (0xa7 @ 0x44f6c)` 与 `Cmp (0x44aa0)` 弹栈极性，全栈支持 `Select32/64 (0xa9..0xad) -> IrInst::Select -> CSEL` 以及 `FfiInvoke (0xa5)` 跨块前向状态传播。
- 将 `libnep.so` 3 个核心 VM 函数的总基本块从 **`3,477` 块直降至 `1,153` 块**（**100% 剪除全部 `2,324` 个二分查找分发树与桥接垃圾块**），编译注入 `libnep_devirt_arm64.so` 的原生 ARM64 机器码体积从 `102,268 B` 暴降至 **`30,120 B`**（`7,530` 条 Capstone 100% 合法指令），IDA F5 反编译直接呈现无状态机的干净源码控制流。

### 2. 易盾 `zlsioh.dat` 二级 RC4 密码链全破译与双轨 JADX 可直读 DEX 复原
- 新增 `src/dex_vmp/zlsioh_rc4_extractor.rs` 与 `src/dex_vmp/dex_code_patcher.rs`：自动从 `libsecsdk.so` 派生静态主密钥解开 `zlsioh.dat + 0x08` 23B 动态配置头（含多 ABI 头部 `d:` 自校验），提取动态节密钥解密 `Section[1]` 4,096B 前缀并经纯 Rust Zlib 解压出 **`66,956 B` 隐藏子 DEX（98 个隔离类、379 个编码方法）**。
- **轨道一（`zlsioh_full_restored.dex`）**：将 `Section[0]` 的 **138/138 个**抽空 `DexCode`（含 `try-catch` 异常表）1:1 零损耗原地回填至 `Section[1]` 隐藏子 DEX 的抹零坑位（同源常量池，剩余空槽 = `0`）。
- **轨道二（`classes*_devmp.dex`）**：跨常量池重编号 Dalvik 指令索引，原地消桩修复外层主 DEX 中的 `Utils.rL` 代理方法，并通过纯 Rust SHA-1 + Adler32 重算 DEX 校验头，输出可直接拖入 JADX 反编译的完整 DEX。
- `dalvik_lifter.rs` 现已绑定 `Section[1]` 真实常量池符号（如将 `jni_iget_field_0x0096` 精确升级为 `bl jni_iget_BaseProvider_AAID`）。

### 3. NEP `DEX2C` (`libandroidmainruns.so`) 尾字节 XOR 字符串池解码与 7,816 处 Java 调用链还原
- 新增 `src/dex_vmp/dex2c_call_lifter.rs`：破解 `.data` 段含结尾 NUL 的尾字节自携带单字节 XOR 字符串池（按 4 字节对齐 NUL 边界精准切分，防止跨串吞并），静态追踪集中式反射桥接器（`0x1b6e20` 静态调用、`0x1b5ac8` 实例调用）与 `JNINativeInterface` 虚表，在 139 个 DEX2C 原生方法中一次性解码 **`5,663` 条明文字符串**、还原 **`7,816` 处明文 Java 调用**。

### 4. 双引擎 Lockstep 语义等价验证、多 ABI 无冲突归档与 IDAPython 9.x 一键脚本
- 新增 `src/verify/` 子系统（`vm_mini_interp.rs` + `arm64_mini_exec.rs` + `lockstep_verifier.rs`）：同步微执行原版 VM 字节码与 `libnep_devirt_arm64.so` 注入后的原生 ARM64 机器码，验证 `0x8cf8` / `0x91fc` / `0x9a08` 跳板、首轮全局访存、外部 `BL` 目标绑定及栈指针平衡 `3/3` 通过。
- 新增 `arm64-v8a` / `x86_64` 多 ABI 分离暂存机制，彻底避免双架构打包 APK 同名 `.so` 覆盖。
- 新增 `src/export/ida_script_exporter.rs`：为每个目标自动生成 `ida_apply_nep_annotations.py` 一键重命名与行尾注释脚本。

---

## v1.0.0 vs v2.0.0 核心量化指标对比

| 核心维度 | `v1.0.0` | `v2.0.0` | 提升幅度 / 突破 |
| :--- | :---: | :---: | :--- |
| 模块规模（纯 Rust `std` 零外部依赖） | 10 子系统 / 45 文件 | **12 子系统 / 57 文件 (`14,761` LOC)** | 单职责解耦扩展，编译 **0 warnings** |
| `libnep.so` 探索后 IR 基本块数 | `3,477` 块（含 65% CFF 树） | **`1,153` 块** | **100% 剪除 `2,324` 个内嵌 CFF 分发块 (`-66.8%`)** |
| 注入 `libnep_devirt_arm64.so` 原生代码体积 | `102,268 B` (`25,567` 条指令) | **`30,120 B` (`7,530` 条指令)** | **原生机器码体积精简 `70.5%`**，Capstone 100% 合法 |
| `zlsioh.dat` `Section[1]` 隐藏子 DEX 解密 | 未解密 (`0 B`) | **`66,956 B` (`dex\n035\x00`)** | 破译二级 RC4 链，**138/138 抹零方法零损复原** |
| 外层主 DEX `Utils.rL` 原地消桩重打包 | 不支持 | **`classes8/9/10_devmp.dex`** | 跨常量池重编号 + SHA-1/Adler32 重签，JADX 直读 |
| `DEX2C` (`libandroidmainruns.so`) 深度还原 | 仅入口 VA 映射 (`139` 个) | **`5,663` 串解码 + `7,816` 调用点** | 完整还原函数体内明文 Java 反射调用链 |
| 双引擎语义等价验证 & IDAPython 脚本 | 无 | **Lockstep `3/3` PASS + `.py` 导出** | 静态机器码微执行自检闭环 + IDA 9.x 一键联动 |

---

## Multi-Sample Verification Matrix

已在三款不同时期与架构组合的大型商业客户端（累计扫描 **262 个 ELF、30 个主/隐藏业务 DEX + 3 个 `zlsioh` 隐藏子 DEX**）上通过全项红线校验：

- **《荒野行动》 (`com.netease.hyxd` `v1.475.750902` | `25_netease_122_g83_305_1_20261218_182242`, `arm64-v8a`)**：全流程 `2.90s` | `libnep_devirt_arm64.so` (`30,120 B`, Lockstep `3/3` PASS) | `zlsioh_full_restored.dex` (`138/138` restored, `0` hollow slots) + `classes9/10_devmp.dex` | OLLVM CFF 原地重写 `163` 处。
- **《燕云十六声》 (`com.netease.yyslscn` `v4.25` | `h72_netease_netease.bing_cpc_dev_4.25_com.netease.yyslscn_26q0g1D`, `arm64-v8a`, 全满配保护)**：全流程 `3.27s` | `libGame.so` (`191 MB`) & `libunisec.so` 6 阶段脱壳 + `PT_LOAD` 净化 + `32` 串仿真解密 | `libybuaxz.so` 原地重写 `3,673` 处 CFF 分支 | `DEX2C` `139/139` 绑定 + `5,663` XOR 串解码 + `7,816` Java 调用还原 | `zlsioh_full_restored.dex` (`138/138`) + `classes8/9_devmp.dex`。
- **《明日之后》 (`com.netease.mrzh` `v5.0.766` | `mrzh_release_netease_766`, `arm64-v8a` + `x86_64` 双 ABI)**：全流程 `5.18s` | 双 ABI 无冲突分离归档 | `libnep_devirt_arm64.so` (`30,120 B`, Lockstep `3/3` PASS) | `libsecsdk.so` 原地重写 `156` 处 CFF 分支 | `zlsioh_full_restored.dex` (`138/138`) + `classes9/10_devmp.dex`。

---

## Release Binary & Checksum

- **Executable**: `nep_workbench.exe` (Windows x86_64 Release, LTO optimized, zero runtime DLL dependencies)
- **File Size**: `1,199,104` bytes (`1.14 MB`)
- **SHA-256**: `1aac98ec503bec427baf2a8c10a994427635b01bef3d06afe34f3814fa3f78f1`

### Quick Start

```powershell
# Verify SHA-256 checksum on Windows PowerShell
Get-FileHash .\nep_workbench.exe -Algorithm SHA256

# Place unpacked APK directories under <WORKSPACE>\apk\ and run the full pipeline
.\nep_workbench.exe all --root <WORKSPACE>
```
