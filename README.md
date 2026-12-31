# nep_workbench

**Pure-Rust Android NetEase Protect (NEP / YiDun) De-virtualization, Structural Recovery & `NEP-IR -> Native ARM64` Compiler Workbench**

`nep_workbench` 是一套基于纯 Rust 标准库（**Zero External Dependencies**，`Cargo.toml` 零第三方依赖，总计 **12 大子系统、57 个单职责 `.rs` 模块、14,761 行代码**）从零构建的 Android 商业级加固与虚拟化保护静态还原与重编译工作台。

本项目覆盖 **NEP Native Stack-VM（含字节码内嵌 OLLVM CFF 双层虚拟化）**、**易盾 `secsdk` (`zlsioh.dat` 双层 RC4 + 方法体抽空 DEX-VMP)**、**NEP `DEX2C` (`libandroidmainruns.so` AOT 转译与自携带 XOR 反射池)**、**NEP Native SO Shell（6 阶段静态脱壳与 `PT_DYNAMIC` 修复）** 以及 **OLLVM（`.datadiv_decode*` 微仿真字符串解密与 CFF/BCF 二进制原地重写）** 全栈保护体系，并将虚拟化字节码通过自定义寄存器中间表示 `NEP-IR` 直接升级编译为 **AAPCS64 原生 AArch64 机器码** 原地回写至 ELF 二进制中。

深度逆向实证与编译器设计白皮书请参阅：[docs/TECHNICAL_REPORT.md](docs/TECHNICAL_REPORT.md)  
当前版本 GitHub Release 发布说明请参阅：[RELEASE_NOTES_v2.0.0.md](RELEASE_NOTES_v2.0.0.md)

---

## 核心特性矩阵

| 保护子系统 | 目标组件特征 | `nep_workbench` v2.0.0 核心还原能力 | 输出产物形态 |
| :--- | :--- | :--- | :--- |
| **NEP Native Stack-VM** | `libnep.so`（节表抹零、8 层加密决策树、256-Opcode LLVM 同构栈机 + 内嵌 OLLVM CFF） | 17 节 ELF64 重建 + `.symtab` 符号注入；256 指令零兜底语义分类与复合子表解析；`meta_id` 流密码外部符号表解混淆；Worklist 全图 CFG 探索；**`NEP-IR` 内嵌 CFF 二分查找树拍平（剪除 >65% 垃圾分发块）**；线性扫描寄存器分配与 PC-relative `BL`/`ADRP` 原生 ARM64 机器码原地注入 | `libnep_devirt_arm64.so`、`libnep_upgraded_arm64.s`、`libnep_vm_decompiled.c` |
| **YiDun DEX-VMP** | `libsecsdk.so` + `assets/zlsioh.dat` (`0x30601`) + `Utils.rL(Object[])` | 自动从 `libsecsdk.so` 派生主密钥解开 23B 动态配置头，提取节密钥解密 `Section[1]` **66.9 KB 隐藏子 DEX**；**轨道一**：将 `Section[0]` 138 个真实 `DexCode` 1:1 零损原地回填至隐藏 DEX 全零坑位；**轨道二**：跨常量池重编号原地消桩修复外层 `classes*.dex`；重算 SHA-1 与 Adler32；绑定真实字段/方法符号编译至原生 ARM64 | `zlsioh_full_restored.dex`、`classes*_devmp.dex`、`dex_vmp_upgraded_arm64.s` |
| **NEP DEX2C & Java Shell** | `assets/_ntcfgss.dat` + `@O0O0O0oO` + `libandroidmainruns.so` | 自动提取 `_ntcfgss.dat` 隐藏主 DEX；通过 JNI 修饰与动态表将 `native` 方法 100% 绑定至 AArch64 函数 VA；解码 `.data` 段含 NUL 尾字节自携带单字节 XOR 字符串池；追踪集中式反射桥接器（`0x1b6e20` / `0x1b5ac8`）还原完整明文 Java 调用链 | `_ntcfgss_recovered.dex`、`dex2c_call_graph.json`、`dex2c_decompiled_bodies.c` |
| **NEP Native SO Shell** | `libGame.so` / `libunisec.so`（附加壳 `PT_LOAD`、`.rodata` 加密、`.dynstr` 抹除、`.shstrtab ^ 0xBB`） | 6 阶段纯静态脱壳：流解密 `.rodata`、复活 `.dynstr`、解码 `.shstrtab`、恢复真实 `e_entry`、修正 `PT_DYNAMIC` 中被壳劫持的 `DT_SYMTAB`/`DT_HASH`/`DT_GNU_HASH`、将尾部附加壳 `PT_LOAD` 中和为 `PT_NULL` | `*_unpacked.so`、`*_unpack_report.json` |
| **OLLVM Deobfuscator** | `.datadiv_decode*` / `.cd*` 加密串 + CFF 状态机 (`CSEL`) + BCF 不透明谓词 | 内置带 Bump Heap 与 PLT Hook 的 AArch64 微仿真器执行解码函数并原地回写 RW 段明文；静态求解 CFF 状态转移并原地改写 AArch64 `B` / `B.cond` 机器码分支 | `*_deobf.so`、`ollvm_decrypted_strings.json`、`*_cff_recovered.c` |
| **Lockstep & Tooling** | 双引擎语义等价自检 + IDA Pro 9.x 联动 + 多 ABI 归档 | 内置原版 VM 字节码解释器与升级后 AArch64 机器码微执行器进行双引擎 Lockstep 等价校验；支持 `arm64-v8a` / `x86_64` 多 ABI 分离归档；一键导出 IDAPython 9.x 自动命名与调用链批注脚本 | `lockstep_verification_report.json`、`ida_apply_nep_annotations.py` |

---

## 编译流水线架构

```mermaid
flowchart LR
    A["Unpacked APK Directory"] --> B["Scanner Subsystem<br/>(AXML / Assets / Multi-ABI ELF / DEX)"]
    B --> C1["NEP SO Unpacker &<br/>ELF64 Section/Symtab Rebuilder"]
    B --> C2["zlsioh.dat Two-Tier RC4 &<br/>Pure-Rust Zlib Unpacker"]
    B --> C3["DEX2C Native Mapper &<br/>Self-Keyed XOR Pool Lifter"]

    C1 --> D1["OLLVM Sandbox Emulator &<br/>In-Place CFF/BCF Binary Patcher"]
    C1 --> D2["NEP-VM 8-Level Tree &<br/>256-Opcode Worklist CFG Explorer"]
    C2 --> D3["Dual-Track DEX Patcher<br/>(zlsioh_full_restored + classes_devmp)"]
    C2 --> D4["Authentic Dalvik Lifter<br/>(Section[1] Pool Symbolized)"]

    D2 --> E["NEP-IR Pipeline<br/>1. GlobalAddr -> DirectCall Optimizer<br/>2. Nested OLLVM CFF Deflattener<br/>3. Dead Frame-Slot Peephole & DCE"]
    D4 --> E

    E --> F1["Linear-Scan RegAlloc &<br/>AAPCS64 Assembly / C Emitter"]
    E --> F2["PC-Relative Machine Encoder &<br/>In-Place ELF64 Devirt Patcher"]
    F2 --> G["Dual-Engine Lockstep Verifier &<br/>IDAPython 9.x Script Exporter"]
```

---

## 模块化代码拓扑（12 子系统 / 57 单职责文件）

本项目严格遵循**单一功能单文件隔离原则**，禁止单文件堆砌多阶段逻辑，且不引入任何第三方 crate（包括压缩、哈希、ELF/DEX 解析、AArch64 反汇编/编码与微仿真均由标准库原生实现）：

```text
nep_workbench/
├── Cargo.toml                              # Zero dependencies, LTO release profile
└── src/
    ├── main.rs                             # CLI 入口路由 (scan / recover / all)
    ├── util/                               # 基础二进制 I/O、密码哈希与无依赖解压
    │   ├── binary_io.rs                    # 安全边界端序读写原语
    │   ├── crypto_hash.rs                  # 纯 Rust RFC 3174 SHA-1、SHA-256、Adler32、信息熵
    │   ├── json_fmt.rs                     # 零依赖确定性 JSON 序列化器
    │   └── zlib_inflate.rs                 # 纯 Rust RFC 1950/1951 Zlib/DEFLATE 解压引擎
    ├── scanner/                            # 多维度特征分诊与多 ABI 归档
    │   ├── axml.rs                         # 二进制 AndroidManifest.xml 解析器
    │   ├── assets_scan.rs                  # 加密资产容器 (_ntcfgss.dat / zlsioh.dat) 识别
    │   ├── elf_scan.rs                     # ELF32/64 节抹零、壳入口、加密跳表 VM、OLLVM 扫描
    │   ├── dex_scan.rs                     # Dalvik 全表解析、Utils.rL VMP 与 @O0O0O0oO DEX2C 提取
    │   └── scan_report.rs                  # 多 ABI 分离暂存与 JSON/Markdown 扫描报告生成
    ├── recovery/                           # 原生 ELF 结构修复、静态脱壳与 OLLVM 反混淆
    │   ├── elf_section_rebuilder.rs        # 从 PT_LOAD / PT_DYNAMIC 重建 17 个标准 ELF64 节表
    │   ├── elf_symtab_builder.rs           # 标准 ELF64 .symtab / .strtab 符号表构建注入器
    │   ├── nep_so_unpacker.rs              # NEP SO Shell 6 阶段静态脱壳与 PT_DYNAMIC/PT_LOAD 净化
    │   ├── ollvm_string_decryptor.rs       # 带沙箱堆与 PLT Hook 的 AArch64 字符串解密微仿真器
    │   ├── ollvm_cff_recover.rs            # AArch64 OLLVM CFF 状态转移图静态提取器
    │   └── ollvm_binary_patcher.rs         # AArch64 OLLVM CFF/BCF 分支机器码原地重写器
    ├── nep_vm/                             # NEP Native Stack-VM 逆向前端
    │   ├── decision_tree.rs                # 8 层二分比较决策树与 .bss 密钥跳表求解器
    │   ├── handler_analyzer.rs             # 256-Opcode 零兜底硬件语义与栈增量自动提取器
    │   ├── subtable_analyzer.rs            # 复合子表 (0xfd CAS / 0xfe 浮点扩展 / 0xa8 返回类型) 解析
    │   ├── helper_resolver.rs              # meta_id 流密码外部/内部符号表解混淆器
    │   ├── ffi_proto_decoder.rs            # 0xa4 FfiCall / 0xa5 FfiInvoke 内联变长 TypeDesc 解析
    │   └── cfg_explorer.rs                 # 基于精确栈模型的 Worklist 全图字节码控制流探索器
    ├── dex_vmp/                            # 易盾 DEX-VMP 与 NEP DEX2C 还原前端
    │   ├── zlsioh_rc4_extractor.rs         # libsecsdk 种子派生与 zlsioh.dat 动态配置头 RC4 提取器
    │   ├── zlsioh_unpacker.rs              # 0x30601 三段式容器解包器 (Section 0/1/2 全解密解压)
    │   ├── dex_code_patcher.rs             # Section[1] 隐藏 DEX 1:1 零损复原与外层主 DEX 跨池回填器
    │   ├── dalvik_decoder.rs               # 16 位标准 Dalvik 字节码反汇编器
    │   ├── dalvik_lifter.rs                # 绑定 Section[1] 真实常量池符号的 Dalvik -> NEP-IR 提升器
    │   ├── dex2c_mapper.rs                 # Java native 方法至 AArch64 函数 VA 与 CSEL 密度映射器
    │   └── dex2c_call_lifter.rs            # 尾字节自携带 XOR 字符串池解码与集中式反射调用链还原器
    ├── ir/                                 # NEP-IR 中间表示与中端优化 Pass
    │   ├── types.rs                        # 支持整型/浮点/指针/Select/外部符号的寄存器 IR 类型系统
    │   ├── vm_lifter.rs                    # 栈式 VM CFG 至 SSA 风格虚拟寄存器 NEP-IR 提升器
    │   ├── optimizer.rs                    # 常量传播、Alloca 折叠、GlobalAddr->DirectCall 与迭代 DCE
    │   ├── ir_cff_deflattener.rs           # NEP-IR 内嵌 OLLVM CFF 二分查找树抽象求值与跨块状态消解
    │   └── peephole.rs                     # 同块栈槽写读转发与全函数未逃逸死栈槽写消除
    ├── arm64_codegen/                      # 原生 AArch64 编译后端与 ELF 二进制回写
    │   ├── liveness.rs                     # 跨基本块活跃区间与跨调用点 (crosses_call) 分析器
    │   ├── reg_alloc.rs                    # Poletto & Sarkar 线性扫描物理寄存器分配器
    │   ├── asm_emitter.rs                  # 标准 GNU/Clang AAPCS64 原生汇编 (.s) 发射器
    │   ├── insn_encoder.rs                 # AArch64 32 位机器码编码与 PC-relative ADRP/BL 重定位器
    │   └── elf_patcher.rs                  # 共享字节码体去重注入与原入口 B #native_va 跳板回写器
    ├── pseudocode/                         # 结构化高级语言还原
    │   ├── cfg_structurer.rs               # 顺序直落块与单边条件跳转结构化折叠器
    │   └── c_emitter.rs                    # 可读 C 伪代码生成器
    ├── verify/                             # 双引擎语义等价验证子系统
    │   ├── vm_mini_interp.rs               # 原版 NEP-VM 字节码确定性参考沙箱解释器
    │   ├── arm64_mini_exec.rs              # 注入后原生 AArch64 机器码确定性微执行器
    │   └── lockstep_verifier.rs            # 双引擎跳板、全局访存、外部调用绑定与栈平衡对比器
    ├── export/                             # 逆向工程工具链导出
    │   └── ida_script_exporter.rs          # IDA Pro 7.x/8.x/9.x 一键重命名与批注脚本生成器
    └── pipeline/
        └── runner.rs                       # 端到端批处理流水线调度器
```

---

## 快速构建与使用指南

### 1. 编译环境与构建

仅需安装标准 Rust 工具链（`rustc >= 1.75`，无需 C 编译器、无需 OpenSSL/Zlib 系统库、无需网络下载任何第三方 crate）：

```bash
cd nep_workbench
cargo build --release
```

编译产物为单文件静态可执行程序（Windows 下约 `1.14 MB`，**0 warnings**）。

### 2. 工作区目录约定

给定任意工作区根目录 `<WORKSPACE>`，只需将已解压的一个或多个目标 APK 文件夹放入 `<WORKSPACE>/apk/` 下：

```text
<WORKSPACE>/
├── apk/                        # [输入：只读] 放入已解压的 APK 目录（工具绝不修改此目录）
│   ├── 25_netease_122_g83_305_1_20261218_182242/                           # 《荒野行动》 (com.netease.hyxd v1.475.750902)
│   ├── h72_netease_netease.bing_cpc_dev_4.25_com.netease.yyslscn_26q0g1D/  # 《燕云十六声》 (com.netease.yyslscn v4.25)
│   └── mrzh_release_netease_766/                                           # 《明日之后》 (com.netease.mrzh v5.0.766)
├── 源so/<apk_name>/            # [自动归档] 按多 ABI 分离暂存命中的加壳/虚拟化/混淆原生库
├── 处理过的so/<apk_name>/      # [核心产物] 节表修复、脱壳、去混淆、原地重编译为原生 ARM64 的 .so
├── 处理过的dex/<apk_name>/     # [核心产物] 138/138 满血复原的隐藏 DEX 与消桩后的 classes*_devmp.dex
├── 伪代码/<apk_name>/          # [核心产物] 升级后的原生 ARM64 .s 汇编、结构化 C 伪代码、IDAPython 脚本
└── 中间产物/<apk_name>/        # [审计台账] 扫描报告、256-ISA 表、NEP-IR、DEX2C 调用图、Lockstep 报告
```

### 3. CLI 命令行参数

```bash
# 全量模式（默认）：对 <WORKSPACE>/apk/ 下所有目标依次执行【全景扫描 + 结构还原 + IR->ARM64 编译 + 等价验证】
nep_workbench all --root <WORKSPACE>

# 指定单一目标子串运行全流程
nep_workbench all --root <WORKSPACE> --target mrzh_release

# 仅执行无侵入全景特征扫描与受保护 SO 归档
nep_workbench scan --root <WORKSPACE>

# 仅对已归档样本执行结构还原、CFF 拍平、DEX 回填与原生 ARM64 升级
nep_workbench recover --root <WORKSPACE>
```

---

## 三大商业样本实测基准（Benchmark）

在单台工作站上对三款不同架构组合的大型商业客户端样本（合计 **262 个 ELF `.so`、30 个主/隐藏业务 DEX + 3 个 `zlsioh` 隐藏子 DEX**）实测数据如下：

| 实测样本（游戏 / 包名版本 / 样本目录名） | 打包架构与保护组合 | 全流程耗时 | `libnep.so` CFF 拍平与 ARM64 升级 | `zlsioh.dat` 与双轨 DEX 复原 | Native 壳 / DEX2C / OLLVM 还原 |
| :--- | :--- | :---: | :--- | :--- | :--- |
| **《荒野行动》**<br/>`com.netease.hyxd` (`v1.475.750902`)<br/>`25_netease_122_g83_305_1_20261218_182242` | `arm64-v8a` (`60` SO / `10` DEX) \| NEP-VM + YiDun DEX-VMP + OLLVM | **`2.90s`** | `3,477 -> 1,153` 块 (`-66.8%`) \| 机器码 `30,120 B` \| Lockstep `3/3` PASS | 动态密钥 `708533991E212B89` \| `66,956 B` 隐藏 DEX `138/138` 复原 + `classes9/10_devmp.dex` 消桩 | `libsecsdk` / `libturingmfa` / `libnesdk` 原地重写 `163` 条 CFF 分支 |
| **《燕云十六声》**<br/>`com.netease.yyslscn` (`v4.25`)<br/>`h72_netease_netease.bing_cpc_dev_4.25_com.netease.yyslscn_26q0g1D` | `arm64-v8a` (`66` SO / `10` DEX) \| **全套 6 大保护满配**（含 191MB `libGame.so` 壳 + `_ntcfgss.dat` + 139 `DEX2C`） | **`3.27s`** | `3,477 -> 1,153` 块 (`-66.8%`) \| 机器码 `30,120 B` \| Lockstep `3/3` PASS | 动态密钥 `708533991E212B89` \| `66,956 B` 隐藏 DEX `138/138` 复原 + `classes8/9_devmp.dex` 消桩 | `libGame` (`7.16 MB` `.rodata`) & `libunisec` 脱壳 + `32` 串仿真解密；`libybuaxz` 重写 `3,673` 条 CFF；`DEX2C` 解码 `5,663` 串、还原 `7,816` 处 Java 调用 |
| **《明日之后》**<br/>`com.netease.mrzh` (`v5.0.766`)<br/>`mrzh_release_netease_766` | `arm64-v8a` + `x86_64` 双 ABI (`136` SO / `10` DEX) \| NEP-VM + YiDun DEX-VMP + OLLVM | **`5.18s`** | `3,477 -> 1,153` 块 (`-66.8%`) \| 机器码 `30,120 B` \| Lockstep `3/3` PASS | 多 ABI 无冲突分离 \| `66,956 B` 隐藏 DEX `138/138` 复原 + `classes9/10_devmp.dex` 消桩 | `libsecsdk` 原地重写 `156` 条 CFF 分支；识别 `libsec-lib.so` `ptrace` 模块 |

---

## 免责声明与研究用途

本仓库及配套技术文档仅用于编译原理、二进制兼容性分析、虚拟机指令集架构（ISA）设计、中间表示（IR）优化与恶意代码防护机制的学术与工程研究。请勿将本工具用于任何未经授权的商业软件修改或违法用途。
