# Android NEP / YiDun 商业保护体系深度逆向剖析与 `NEP-IR -> Native ARM64` 反虚拟化编译技术报告

**版本**：`nep_workbench v2.0.0`  
**研究范畴**：原生栈式虚拟机（Stack-VM）、嵌套控制流平坦化（Nested OLLVM CFF）、双层 RC4 方法抽空型 DEX-VMP、AOT `DEX2C` 反射桥接、ELF64 静态脱壳与原生 AArch64 二进制重编译。

---

## 目录

1. [概述与多维防护体系全景](#1-概述与多维防护体系全景)
2. [引擎一：`libnep.so` 原生栈式虚拟机与内嵌 CFF 双层架构剖析](#2-引擎一libnepso-原生栈式虚拟机与内嵌-cff-双层架构剖析)
   - 2.1 被抹零 ELF64 节表重建算法
   - 2.2 外层硬件分发：集中式主循环与 8 层二分加密决策树
   - 2.3 虚拟机运行时上下文 `VmCtx (x19)` 精确内存布局
   - 2.4 256-Opcode LLVM-IR 同构指令集、复合子表与硬件弹栈极性
   - 2.5 `meta_id` 外部符号表流加密与变长 `TypeDesc` FFI 跨界协议
   - 2.6 内层虚拟分发：字节码内嵌 OLLVM CFF 二分查找树的静态消解
   - 2.7 `NEP-IR -> Native ARM64` 线性扫描寄存器分配、机器码重定位与 Lockstep 验证
3. [引擎二：`libsecsdk.so` + `zlsioh.dat` 易盾双层 RC4 方法抽空型 DEX-VMP 剖析](#3-引擎二libsecsdkso--zlsiohdat-易盾双层-rc4-方法抽空型-dex-vmp-剖析)
   - 3.1 虚拟机类型界定：类隔离容器 + `DexCode` 原地抹零抽空架构
   - 3.2 `ZlsiohContainer` 虚表与二级级联 RC4 密钥派生链
   - 3.3 `Section[0]` / `Section[1]` / `Section[2]` 二进制协议规范
   - 3.4 双轨无损回填（同源 1:1 复原 vs 外层主 DEX 跨常量池重编号）
4. [引擎三：`libandroidmainruns.so` NEP `DEX2C` 转译引擎与自携带 XOR 字符串池剖析](#4-引擎三libandroidmainrunsso-nep-dex2c-转译引擎与自携带-xor-字符串池剖析)
   - 4.1 `_ntcfgss.dat` 隐藏 DEX 与 `@O0O0O0oO` 原生绑定
   - 4.2 含终止符 NUL 的尾字节自携带单字节 XOR 字符串池
   - 4.3 集中式运行时 JNI 反射代理桥接器与调用链静态提升
5. [引擎四：NEP Native SO Shell 六阶段静态脱壳与 OLLVM 反混淆](#5-引擎四nep-native-so-shell-六阶段静态脱壳与-ollvm-反混淆)
   - 5.1 尾部壳段劫持、`PT_DYNAMIC` 篡改与六阶段无损脱壳
   - 5.2 带沙箱堆的 `.datadiv_decode*` 微仿真与 CFF 原地机器码重写
6. [实证验证指标汇总](#6-实证验证指标汇总)

---

## 1. 概述与多维防护体系全景

在现代大型 Android 客户端中，单一加壳已演进为横跨 **Native ELF 加载期、Native 核心校验函数、DEX 类加载期、Java 热方法转译期** 的纵深协同防护体系。通过对多款代表性商业样本（单架构 `arm64-v8a` 与双架构 `arm64-v8a + x86_64`）的全文件级审计，可将整套防护拆解为以下正交协同的四套核心机制：

```mermaid
flowchart TB
    subgraph L1["Java & Asset Container Layer"]
        J1["assets/_ntcfgss.dat<br/>隐藏主业务 DEX 载荷"]
        J2["assets/zlsioh.dat (magic=0x30601)<br/>三段式双层 RC4 + Zlib 容器"]
        J3["classes*.dex<br/>104 个 Utils.rL() 抽空代理桩 + 139 个 @O0O0O0oO native 声明"]
    end

    subgraph L2["Native Translation & VM Layer"]
        N1["libnep.so<br/>节表清零 + 256-Opcode LLVM 同构栈机 + 内嵌 OLLVM CFF"]
        N2["libsecsdk.so<br/>ZlsiohContainer 加载器 + Dalvik 反射桥接 + OLLVM CFF"]
        N3["libandroidmainruns.so<br/>DEX2C AArch64 转译体 + 尾字节 XOR 字符串池 + 集中式 JNI 桥"]
    end

    subgraph L3["Native Packer & Obfuscation Layer"]
        P1["libGame.so (191MB) / libunisec.so (1.3MB)<br/>尾部附加壳 PT_LOAD + .rodata 加密 + .dynstr 抹零 + PT_DYNAMIC 劫持"]
        P2["libybuaxz.so / libturingmfa.so<br/>高密度 OLLVM CFF (3600+ 分支) + .datadiv_decode* 字符串加密"]
    end

    J3 --> N2
    J2 --> N2
    J1 --> J3
    J3 --> N3
    P1 --> P2
```

---

## 2. 引擎一：`libnep.so` 原生栈式虚拟机与内嵌 CFF 双层架构剖析

### 2.1 被抹零 ELF64 节表重建算法

`libnep.so`（`arm64-v8a` 约 `1.57 MB`，`x86_64` 约 `1.28 MB`）在发布时将 ELF64 Section Header Table 中除极少数占位项外的 **23/26（或 25/28）个节头全部清零**，导致常规依赖节表的静态反编译工具无法正常识别 `.plt`、`.rela.plt`、`.dynsym` 与 `.bss` 边界。

由于 Android Bionic Linker 仅依赖 `Program Headers (PT_LOAD / PT_DYNAMIC)` 完成装载，`src/recovery/elf_section_rebuilder.rs` 直接从 `PT_DYNAMIC` 的动态标签组精确反推并重建 **17 个标准 ELF64 节**：
- 由 `DT_SYMTAB (6)`、`DT_STRTAB (5)`、`DT_STRSZ (10)`、`DT_HASH (4)` 重建 `.dynsym`（符号数由 `DT_HASH` 的 `nchain` 精确给出）、`.dynstr` 与 `.hash`；
- 由 `DT_RELA (7)`/`DT_RELASZ (8)` 与 `DT_JMPREL (23)`/`DT_PLTRELSZ (2)` 重建 `.rela.dyn` 与 `.rela.plt`；
- 由 `DT_JMPREL + DT_PLTRELSZ` 紧随的 `16` 字节对齐特征头 `STP X16, X30, [SP, #-16]!` (`0xA9BF7BF0`) 定位 `.plt`（大小为 `0x20 + plt_entries * 0x10`），并将 `.plt` 末尾至 `PT_LOAD[0]` 可执行末尾划定为 `.text`；
- 由 `DT_INIT_ARRAY (25)` / `DT_FINI_ARRAY (26)` / `PT_LOAD[1]` 的 `p_memsz - p_filesz` 重建 `.init_array`、`.fini_array`、`.got`、`.data` 与 `.bss`（`0x134d08 B`），最后通过 `elf_symtab_builder.rs` 追加完整 `.symtab`（含 244+ 个还原后的引擎、Handler 与去虚拟化函数符号）。

### 2.2 外层硬件分发：集中式主循环与 8 层二分加密决策树

`libnep.so` 的外层硬件分发并非 Direct-Threaded（Handler 末尾直接 `BR` 下一指令），而是采用**集中式主循环 + 8 层二分加密跳表分发**：

1. **主循环 `nep_vm_run_loop` (`0x4a898`)**：
   ```armasm
   0x4a8a4: mov  x19, x0              ; x19 = VmCtx*
   0x4a8a8: ldr  x8, [x19, #0x20]     ; 读取 VIP (Virtual Instruction Pointer)
   0x4a8ac: cbz  x8, #0x4a8c0         ; VIP == 0 时终止虚拟机退出!
   0x4a8b0: mov  x0, x19
   0x4a8b4: bl   #0x419d8             ; 单步执行 nep_vm_step_dispatch
   0x4a8b8: ldr  x8, [x19, #0x20]
   0x4a8bc: cbnz x8, #0x4a8b0
   ```
2. **8 层加密决策树分发器 `nep_vm_step_dispatch` (`0x419d8`)**：
   - 从 `[x19, #0x20]` 读取 1 字节 `opcode` 至 `w10`，并将 `VIP + 1` 写回 `[x19, #0x20]`；
   - 树根及后续共 **270 个内部节点**构成一棵深度为 8 的二叉比较决策树（混合有符号 `SXTB + CMP + CINC LT` 与无符号阈值 `CMP W10, #imm + CINC HS/HI`）；
   - 每个决策步骤计算出索引 `idx` (`0..511`)，从 `.data` 段加密地址表 **`0x95100`** 读取 `enc_ptr = *(u64*)(0x95100 + idx * 8)`，减去 `.bss` 段在 `.init_array` 中初始化的全局密钥 **`*(u64*)0x962e8 = 0x545e3a`**，执行 `SUB X12, X12, X8; BR X12` 跳入下一层节点或最终的 **234 个唯一叶节点 Handler**。

### 2.3 虚拟机运行时上下文 `VmCtx (x19)` 精确内存布局

经反汇编 `nep_vm_invoke` (`0x41554`) 与 `VmCtx_init` (`0x41764`) 确认，`VmCtx` 为在宿主栈上分配的 `0x100` 字节结构体，其核心字段定义如下：

| 偏移 | 大小 | 字段名 | 运行时物理语义 |
| :--- | :--- | :--- | :--- |
| `+0x00` | `8B` | `scratch_vsp` | 复合原子算子（如 `op 0xfd`）临时栈游标 |
| `+0x08..+0x10` | `16B` | `frame_chain_cur / end` | 嵌套调用帧链管理指针（单帧步长 `0x98`） |
| `+0x18` | `8B` | `blob_base` (`VBASE`) | 指向 `NepVmFunctionHeader` 起始地址（**注意**：字节码中压栈的所有跳转目标偏移均相对于 `blob_base`，即 `12 + arg_count * 4 + bc_pc`） |
| `+0x20` | `8B` | `vip` (`VIP`) | 当前虚拟指令指针；由 `op 0xa8` 置 `0` 触发停机 |
| `+0x28` | `4B` | `meta_id` | 函数头 `+0x04` 处的 32 位函数唯一流密钥（如 `0x95cb8cde`、`0x00f8d6b3`） |
| `+0x30` | `8B` | `vfp` (`VFP`) | 当前函数虚拟局部栈帧基址 |
| `+0x38` | `8B` | `vsp` (`VSP`) | 虚拟求值操作数栈顶（所有压栈按 4 字节对齐递增） |
| `+0x40` | `8B` | `ret_buf_ptr` | `op 0xa8` 分配的 `16B` 返回值缓冲区，停机后由 `0x415e8` 拷回宿主 `X0` |
| `+0x48` | `8B` | `helper_table_va` | 当前 VM 函数绑定的外部/内部符号表基址（`0x937e0` / `0x93890`） |
| `+0x50` | `4B` | `helper_count` | 符号表条目总数（`22` / `31`） |
| `+0x58..+0x60` | `16B` | `eh_stack_base / top` | `FfiInvoke (0xa5)` 与 `VmResume (0xfc)` 异常展开帧栈 |
| `+0xb0` | `8B` | `vm_arena_base` | `malloc(0x190000)` 分配的 `1.6 MB` 独立虚拟栈内存池 |

每个字节码团块起始处带有变长头部 `NepVmFunctionHeader`：
```c
struct NepVmFunctionHeader {
    uint32_t total_frame_slots;      // +0x00: 如 0x4f660 为 4549 槽，0x65d90 为 3577 槽
    uint32_t meta_id;                // +0x04: 用于外部符号表解混淆的 32 位流密钥
    uint32_t arg_count;              // +0x08: 入参个数 N
    uint32_t arg_byte_sizes[N];      // +0x0C: 每个入参的字节宽度，字节码紧随其后起始于 12 + 4*N
};
```

### 2.4 256-Opcode LLVM-IR 同构指令集、复合子表与硬件弹栈极性

NEP-VM 的字节码并非从 AArch64 机器码反汇编重编码而来，而是**在 Clang/LLVM 编译期直接由 LLVM Bitcode 降级生成**，因此其 256 条指令与 LLVM IR 算子完全同构：
- **基础算子**：立即数压栈（`PushImm8/16/32/64`）、动态栈分配（`AllocaStack 0x21`）、局部槽读写（`LoadLocal32/64`、`StoreLocal32/64`、`FrameSlotAddr`）、指针解引用读写（`LoadPtr8..64`、`StorePtr8..64`、`MemcpyStruct`）、全套有符号/无符号/IEEE-754 单双精度浮点算术运算（其中 `FRem32/64` 直接在 Handler 内调用 `fmodf`/`fmod`）与位宽转换（`ZExt`/`SExt`/`Trunc`/`SCVTF`/`FCVTZS`）。
- **三元选择指令族（`op 0xa9..0xad` -> `Select`）**：
  - `0xa9..0xac` (`SelectI1/I8/I16/I32`，如 `0xac @ 0x430f0`) 与 `0xad` (`SelectI64 @ 0x44990`) 直接对应 LLVM `select i1 %c, T %t, T %f`；
  - 硬件弹栈顺序（`0x430f0`）：`[VSP-4] = cond (w9)`、`[VSP-8] = false_val (w10)`、`[VSP-12] = true_val (w11)`，执行 `TST W9, #1; CSEL W9, W11, W10, NE`。
- **条件分支与比较的硬件极性反转特征（关键实证陷阱）**：
  - 与 `Select (0xac)` 相反，`CondBranchStackTargets` (`op 0xa7 @ 0x44f6c`) 的弹栈顺序为：`[VSP-4] = cond (w9)`、**`[VSP-12] = true_target (x10)`**、**`[VSP-20] = false_target (x8)`**，执行 `TST W9, #1; CSEL X8, X10, X8, NE`！
  - 整数比较指令（如 `CmpSlt 0x81 @ 0x44384 -> 0x44aa0`、`CmpEq 0x70 @ 0x4229c -> 0x44108`）弹出栈顶首项 `w9 = [VSP-4]` 与次项 `w10 = [VSP-8]`，执行 **`CMP W9, W10`**（即比较的是 **`top_of_stack < second_on_stack`**）！若逆向工具按常规栈机直觉假设 `second < top` 或将 `0xa7` 的真假目标按 `0xac` 顺序弹出，所有条件分支极性将发生反转并导致内嵌 CFF 求值落入死默认分支。
- **三大复合子表指令**：
  - `op 0xfd` (`0x44aac`, 5B)：读取 4B 立即数做 `SUB W8, W8, #8; ROR W8, W8, #3`，查 8 路相对跳转表 `0x78eac` 执行 `LDAXR* / STLXR*` 原子比较交换（`AtomicCmpXchg`）；
  - `op 0xfe` (`0x442f8`, 2B)：读取 1B 子索引 `0..=12`，查 13 路相对跳转表 `0x78d98` 执行布尔转浮点（`FCSEL 1.0 : 0.0`）及单双精度浮点互转；
  - `op 0xa8` (`0x4255c`, 5B)：尾随 4B `ret_type_tag (1..=16)`，查 16 路跳转表 `0x78ecc` 按返回位宽弹出栈顶返回值写入 `[x19, #0x40]` 并清零 `VIP` 停机。

### 2.5 `meta_id` 外部符号表流加密与变长 `TypeDesc` FFI 跨界协议

1. **`PushHelperAddr` (`op 0xf7 @ 0x45074 -> 0x452b8`) 符号表解混淆公式**：
   在静态文件中，`.rela.dyn` 写入 `helper_table`（如 `0x937e0` [22 项] 与 `0x93890` [31 项]）的 `r_addend` 全部叠加了伪随机偏移，静态查看全指向无效指令中间。运行时 `0x452b8` 利用函数头中的 `meta_id` 动态还原真实目标 VA：
   $$\text{mask} = \left(\left(\text{meta\_id} \times (\text{idx} + 2)\right) \oplus \text{meta\_id}\right) \ \& \ \text{0x00FFFFFE}$$
   $$\text{real\_va} = \text{relocated\_entry} - \text{mask}$$
   应用该公式后，`0x4f660` (`meta_id = 0x95cb8cde`) 的 22 个符号 100% 还原为 `strcpy`、`fopen`、`fclose`、`fgets`、`sscanf`、`/proc/self/maps` (`0x4f610`)、`memset` 及内部校验函数；`0x65d90` (`meta_id = 0x00f8d6b3`) 的 31 个符号还原出 `memcpy`、密钥串 `"f2c85e0140a47415"` / `"vqgGP7m5TdF9lnp6"` 等。
2. **`FfiCall` (`0xa4 @ 0x48284`) / `FfiInvoke` (`0xa5 @ 0x48898`) 变长内联原型**：
   指令字节后内联紧跟：`u32 fixed_argc`、`u32 total_argc`、`TypeDesc[total_argc]`（由 `0x4a954` 跳转表 `0x79080` 递归解析：Tag `0..=6, 8` 为 4B 标量描述；Tag `7, 9` 为 `8B + field_cnt * TypeDesc` 复合结构体描述）、`TypeDesc ret_type` 及 `4B` 尾标志。Worklist CFG 探索器必须精确度量每一处变长 FFI 描述符长度，才能避免后续字节码失步。

### 2.6 内层虚拟分发：字节码内嵌 OLLVM CFF 二分查找树的静态消解

全图探索揭示：在将 C++ 源码编译进 NEP-VM 字节码之前，保护器已先对 LLVM IR 施加了高强度 **OLLVM 控制流平坦化（CFF）**：
- `nep_vm_sub_8cf8` (`0x4f660`, `91,948 B`)：共探索出 `1,513` 个基本块，其中 **`983` 个基本块（`64.9%`）** 是二分查找 32 位状态变量的纯分发器节点；
- `nep_vm_sub_91fc / 0x9a08` (`0x65d90`, `65,298 B`)：共探索出 `982` 个基本块，其中 **`651` 个基本块（`66.3%`）** 是纯分发器节点。

`src/ir/ir_cff_deflattener.rs` 在 `NEP-IR` 层执行四步精确消解：
1. **主轴识别**：自动检测 `loop_head`（如 `L_bc_1426`：`*([&frame[0x38]]) = *([&frame[0x60]]); br L_bc_1446`），锁定 `next_state_slot` (`0x60`)、`switch_val_slot` (`0x38`) 与分发树根 `tree_root` (`L_bc_1446`)；
2. **二分查找树抽象求值**：将所有无副作用的 `CmpSlt`/`CmpEq` 分发块构建为内存决策图，提供 `resolve_state_in_tree(state_i32) -> target_case_label`；
3. **跨块状态传播与 `Select` 条件折叠**：
   - 单状态转移：`store I32 Imm(S), [%state_ptr]; br L_latch` 直接重写为 `Jump(resolve_state_in_tree(S))`；
   - 双状态条件转移（由 `op 0xac` 产生）：`%sel = select.I32 %cond, Imm(S_T), Imm(S_F); store I32 %sel, [%state_ptr]; br L_latch` 直接重写为 **`CondJump(%cond, resolve_state_in_tree(S_T), resolve_state_in_tree(S_F))`**；
   - `FfiInvoke` 上下半块跨块继承：上半块在调用前预写 `next_state_slot` 并落入下半块 `L_lower -> br L_latch`，通过前向数据流自动继承上半块状态值；
4. **空跳板穿透与 BFS 剪枝**：总基本块从 **`3,477` 块直降至 `1,153` 块**（**`2,324` 个**分发树与桥接块 **100% 剪除**），紧随其后的 `peephole` 死栈槽写消除与迭代 DCE 将状态槽读写彻底清空。

### 2.7 `NEP-IR -> Native ARM64` 线性扫描寄存器分配、机器码重定位与 Lockstep 验证

- **寄存器分配 (`liveness.rs` + `reg_alloc.rs`)**：计算跨块活跃区间并标记 `crosses_call`；不跨越 `CallNative` 的短生命周期虚拟寄存器优先分配至 `x9..x15` Caller-Saved 物理寄存器（零栈保存开销），跨调用存活变量分配至 `x19..x28` Callee-Saved 寄存器，局部帧槽折叠为单指令 **`LDR/STR Rd, [SP, #imm]`** 直接寻址。
- **位置感知机器码重定位 (`insn_encoder.rs` + `elf_patcher.rs`)**：对共享同一字节码团块的多个入口（如 `0x91fc` 与 `0x9a08`）自动去重，将拍平后的 **`30,120 B`（`7,530` 条原生 AArch64 指令，较拍平前 `102,268 B` 缩减 `70.5%`）** 注入已废弃的原字节码池（`0x4f660..0x75ca2`，容量 `157 KB`），按实际注入 VA 物化 PC-relative `ADRP + ADD`（232 处）与 `BL #plt_or_internal_va`（84 处），并在原函数入口 `0x8cf8`、`0x91fc`、`0x9a08` 写入 `B #native_va` 跳板。
- **双引擎 Lockstep 验证 (`src/verify/`)**：在确定性虚拟沙箱中分别从原字节码 `pc=0` 与 `libnep_devirt_arm64.so` 原入口 `0x8cf8` 同步微执行，验证跳板命中、首轮全局状态读取、外部 `BL` 符号集合及退出时 `SP_end == SP_init` 100% 一致。

---

## 3. 引擎二：`libsecsdk.so` + `zlsioh.dat` 易盾双层 RC4 方法抽空型 DEX-VMP 剖析

### 3.1 虚拟机类型界定：类隔离容器 + `DexCode` 原地抹零抽空架构

经对 `libsecsdk.so` 中 `ZlsiohContainer` C++ 类虚函数表（`0x60c20..0x60c58`）与解密载荷的交叉核验，易盾 DEX-VMP 属于**“类隔离双层 RC4 容器 + 原地抹零方法体抽空型托管桥接 VM”**：
- 外层 APK 的 `classes8.dex` / `classes9.dex` / `classes10.dex` 中，对外暴露的 **104 个入口方法**被改写为统一的 `com.netease.nis.sdkwrapper.Utils.rL(new Object[]{Integer.valueOf(rl_id), ...})` 代理桩（注：`new-array` 前的首个 `const/4` 为数组长度，紧随 `new-array` 之后传入 `Integer.valueOf(I)` 的常量才是真实 `method_rl_id`）；
- 真正的 **98 个受保护业务类（379 个方法）**被整体隔离进 `assets/zlsioh.dat` 的加密 `Section[1]` 子 DEX 中；
- 在该 `Section[1]` 隐藏子 DEX 内部，核心的 **138 个方法**的 `DexCode.insns[]` 被原地抹零为 `00 00 ...`，其原始字节码被抽离至 `Section[0]`。

### 3.2 `ZlsiohContainer` 虚表与二级级联 RC4 密钥派生链

反汇编 `ZlsiohContainer` 虚表方法 `0x885c`（头解析）、`0x8bb8`（头解密）、`0x84b0`（节解密解压）与 `0x132cc`（种子派生）还原出完整密码链：
1. **静态主密钥派生 (`0x132cc`)**：读取 `libsecsdk.so` `.data` 段 `0x6264d` 处的 16 字节高比特种子 `S[0..16]`，与 `.rodata` `0x46dd4` 处的 `u32[8]` 递增表 `[1, 2, 3, 4, 5, 6, 7, 8]` 计算：
   $$\text{MasterKey}[i] = \left(S[i] \oplus ((i \bmod 8) + 1)\right) \ \& \ \text{0x7F}$$
   派生出 16 字节 ASCII 静态主密钥：**`"93dahdkha123asdh"`**。
2. **23 字节内嵌动态配置头解密 (`0x885c -> 0x8bb8`)**：
   - `zlsioh.dat + 0x00`：`u32 magic = 0x00030601`；
   - `zlsioh.dat + 0x04`：`u32 enc_hdr_len = 0x17`（23 字节）；
   - `zlsioh.dat + 0x08..0x1f`：使用 `"93dahdkha123asdh"` 执行标准 RC4 解密，得到明文键值配置 **`"d:708533991E212B89\no:1\n"`**，提取 `d:` 字段动态节密钥 **`"708533991E212B89"`**。
3. **`Section[1]` 前缀 RC4 + Zlib 解压 (`0x84b0 -> 0x8748`)**：
   当节标志 `flag == 1` 时，仅对压缩流的前 **`min(comp_size, 0x1000)`（即前 4,096 字节）** 使用动态节密钥 `"708533991E212B89"` 执行单层标准 RC4 解密，随后送入 Zlib `uncompress`，直接产出 **`66,956 B` 的合法 `dex\n035\x00` 隐藏子 DEX**。

### 3.3 `Section[0]` / `Section[1]` / `Section[2]` 二进制协议规范

| 节序号 | `type` | `flag` | 压缩后 / 解压后大小 | 精确二进制内部结构 |
| :---: | :---: | :---: | :--- | :--- |
| `Section[0]` | `7` | `0` (纯 Zlib) | `4,728 B` -> `12,160 B` | 起始 `u32 count = 138`，后接 138 条 4 字节对齐记录：`u32 shorty_len` + `char shorty[spad]` (`spad = (len+3)&~3`) + `u32 access_flags` + `u32 method_rl_id` + `u32 code_blob_sz` + 标准 `DexCode`（含 `insns` 与 `try_items`/异常表） |
| `Section[1]` | `5` | `1` (4KB RC4 + Zlib) | `25,587 B` -> `66,956 B` | 标准 `dex\n035\x00`（767 字符串、198 类型、255 字段、545 方法、98 类、379 编码方法），其中 138 个方法的 `DexCode.insns[]` 被抹零，且 `Section[0]` 指令引用的 `field@`/`method@` 100% 索引自本 DEX 常量池 |
| `Section[2]` | `9` | `0` (纯 Zlib) | `26,111 B` -> `194,298 B` | 1,936 行 `<support_desc>#<androidx_desc>` 类描述符运行时兼容映射表 |

### 3.4 双轨无损回填（同源 1:1 复原 vs 外层主 DEX 跨常量池重编号）

- **轨道一（`zlsioh_full_restored.dex`）**：由于 `Section[0]` 的 138 条 `DexCode` 原本即抽离自 `Section[1]` 隐藏子 DEX，二者常量池 **100% 同源**（如 `field@0x0096` 精确对应 `BaseProvider->AAID:Ljava/lang/String;`，而在外层 `classes8.dex` 中 `0x0096` 则是毫不相干的 `DisplayMetrics->scaledDensity`），且预留的 138 个全零槽位字节长度完全相等。`dex_code_patcher.rs` 按槽位顺序与 `(registers, ins, outs, tries, insns_cnt)` 签名双重校验，将 138 条完整 `raw_dex_code_blob`（含 `try-catch` 表）原地写回，并重算 SHA-1 `signature` 与 Adler32 `checksum`，实现 **138/138 零损复原**。
- **轨道二（`classes*_devmp.dex`）**：针对外层 `classes8/9/10.dex` 中的 `Utils.rL` 桩方法，将 `Section[0]` 指令引用的 `string@`、`type@`、`field@`、`method@` 通过全限定签名重映射为外层 DEX 的常量池索引，在原 `Utils.rL` 桩槽位容量允许时原地替换并重算校验头。

---

## 4. 引擎三：`libandroidmainruns.so` NEP `DEX2C` 转译引擎与自携带 XOR 字符串池剖析

### 4.1 `_ntcfgss.dat` 隐藏 DEX 与 `@O0O0O0oO` 原生绑定

在开启 NEP Java 壳与 `DEX2C` 的样本（如 `h72`）中，`assets/_ntcfgss.dat` 承载了隐藏业务 DEX，其中 **139 个敏感方法**带有 `@com.netease.ntunisdk.berberis.O0O0O0oO` 注解并被声明为 `native`，其真实代码被转译为 `libandroidmainruns.so` 中的 AArch64 原生函数（按标准 JNI 长短名修饰规则导出）。

### 4.2 含终止符 NUL 的尾字节自携带单字节 XOR 字符串池

反汇编 `libandroidmainruns.so` `.data` 段（`0x24d000..0x25a000`）证实，所有反射所需的类名、方法名与 JNI 方法签名均未以明文存放，而是采用**连同末尾 C 终止符 `'\0'` 共 `N + 1` 字节整体单字节异或**的编码方式：
$$C[i] = P[i] \oplus K \quad (0 \le i \le N, \ P[N] = 0x00) \implies C[N] = K$$
即每条密文串的**最后一个非填充字节本身就是该串的 XOR 密钥 `K`**，其后紧跟填充至 4 字节对齐边界的 `0x00`（注：若串内某明文字符恰等于 `K`，如签名 `"([B)[B"` 异或 `K = 0x29 ')'` 时中间 `')'` 会变为 `0x00`，因此解码器须以 4 字节对齐零填充边界作为终止判据，不可在首个 `0x00` 处盲目截断）。

### 4.3 集中式运行时 JNI 反射代理桥接器与调用链静态提升

`DEX2C` 转译生成的 AArch64 函数并不直接散落调用 `JNIEnv::Call*Method` 虚表，而是通过 `ADRP + ADD` 将上述加密字符串池地址装入 `X1..X4`，统一汇聚至三个运行时桥接函数：
- **`0x1b6e20(env, cls_desc, mth_name, sig, args..., &ret)`**：静态方法调用分发器（内部执行 `FindClass #0x30` -> `0x1b4ca8 GetStaticMethodID` -> `0x1b5620 CallStatic*MethodV`）；
- **`0x1b5ac8(env, obj, cls_desc, mth_name, sig, args..., &ret)`**：实例方法调用分发器；
- **`0x1b3d64(env, flag)`**：JNI 异常检查栅栏（调用 `JNIEnv::ExceptionCheck #0x720`）。

`dex2c_call_lifter.rs` 静态追踪全部 139 个函数内的 `ADRP + ADD` 指针传播与 `BL` / `BLR` 调用点，一次性解码 **`5,663` 条** XOR 字符串并还原 **`7,816` 处** Java 调用链（例如将 `WvDeviceIdUtils.digestHex @ 0x171260` 精确还原为 `MessageDigest.getInstance` -> `MessageDigest.digest` -> `WvDeviceIdUtils.bytesToHex`）。

---

## 5. 引擎四：NEP Native SO Shell 六阶段静态脱壳与 OLLVM 反混淆

### 5.1 尾部壳段劫持、`PT_DYNAMIC` 篡改与六阶段无损脱壳

在 `libGame.so` (`191 MB`) 与 `libunisec.so` (`1.3 MB`) 中，NEP Native SO Shell 在 ELF 尾部追加了一段高熵 `PT_LOAD` 壳段（如 `0xaf6c000` / `0x132000`），劫持 `e_entry` 指向壳入口，加密原 `.rodata`（达 `7.16 MB`），抹除原 `.dynstr`，将 `.shstrtab` 整体异或 `0xBB`，并**篡改 `PT_DYNAMIC` 中的 `DT_SYMTAB (6)`、`DT_HASH (4)`、`DT_GNU_HASH (0x6ffffef5)` 指向尾部壳段内部伪造表**。

`nep_so_unpacker.rs` 执行六阶段纯静态结构复原：
1. 从壳初始化参数表提取密钥与区间，完整流解密原 `.rodata`（及受保护代码段）；
2. 重建并复活全部原始动态符号字符串表 `.dynstr`（恢复 3,579+ 符号名）；
3. 原地异或 `0xBB` 解码 `.shstrtab` 恢复真实节名；
4. 恢复原始 `e_entry`；
5. **同步修正 `PT_DYNAMIC` 中被劫持的 `DT_SYMTAB` / `DT_HASH` / `DT_GNU_HASH` 回真实节 VA**；
6. 将尾部附加壳 `PT_LOAD` 段头类型改写为 `PT_NULL (0)` 彻底摘除壳映射。

### 5.2 带沙箱堆的 `.datadiv_decode*` 微仿真与 CFF 原地机器码重写

- **AArch64 微仿真字符串解密 (`ollvm_string_decryptor.rs`)**：构建带 `64 KB` 虚拟栈、`0x6000_0000` Bump Allocator 沙箱堆、伪造 `TPIDR_EL0` Stack Canary 及 `malloc/calloc/memcpy/memset` PLT Hook 的微仿真器，对脱壳修复 `PT_DYNAMIC` 后的 `.init_array` / `.datadiv_decode*` 函数逐一仿真，将解密写入 RW 段的明文字节流原地固化回 ELF（如在 `libunisec.so` 中原地回写 `1,219 B` RW 密文，提取 `32` 条环境检测与配置明文）。
- **OLLVM CFF 原地二进制重写 (`ollvm_binary_patcher.rs`)**：识别 `CMP + CSEL` 状态更新块并求解目标状态在主分发器中的真实后继 VA，直接将跳往分发器的 `B #disp` 原地改写为 `B #target`（单状态）或 `B.cond #true_va`（双状态 CSEL，安全覆盖死状态加载槽），在 `libybuaxz.so` 中原地消解重写 **3,673 条**平坦化分支，在 `libsecsdk.so` 中原地重写 **156 条**分支。

---

## 6. 实证验证指标汇总

所有产出文件均通过独立验证脚本进行自动化断言检验：
1. **ELF64 结构与符号完整性**：所有重建/脱壳/去虚拟化 `.so` 的 Program Headers、Section Headers、`.symtab` 边界 100% 合法，尾部壳 `PT_LOAD` 确认清零为 `PT_NULL`；
2. **机器码 100% 反汇编合法性**：Capstone AArch64 引擎对注入的 `30,120 B`（`7,530` 条指令）逐字节线性反汇编 **100% 零未定义指令**；
3. **双引擎运行时语义等价性**：`3/3` 去虚拟化入口函数通过原版 VM 解释器与原生 ARM64 机器码微执行器 Lockstep 验证；
4. **DEX 密码学校验与零空槽验证**：全部 `zlsioh_full_restored.dex`（`66,956 B`，98 类 340 带代码方法，剩余抹零槽位 = `0`）及外层 `classes*_devmp.dex` 100% 通过 RFC 3174 SHA-1 `signature` 与 Adler32 `checksum` 独立校验。
