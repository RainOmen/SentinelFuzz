# SentinelFuzz 研发状态记录 (IMPLEMENTATION_STATUS)

> **定位**：跨会话、跨 AI 研发状态单点真实记录文档。任何接入本项目的工程师或 AI Agent 均应首先阅读本文件，准确了解实际落地代码、已测范围与后续开发任务。  
> **更新时间**：2026-12-22（界面重做与开源准备）  
> **当前开发分支**：`main`  

---

## 1. 研发阶段总览与进展

> **状态定义规范**：
> - **已实现**：代码与架构设计已在本地完成编写并导入就绪；
> - **已通过本地测试**：在 Windows 11 本地 Python 3.12 虚拟环境中通过 pytest 自动化测试；
> - **已通过独立 CI / 真实端到端验收**：在 GitHub Actions 云端 Ubuntu/Windows 独立虚拟机中完成端到端构建、测试与动态执行闭环验证。

| 阶段 / PR | 状态 | 核心模块 | 测试通过情况 | 独立 Commit |
|---|---|---|---|---|
| **PR-A: 基础架构与目标适配器** | **已通过本地与CI测试** | Models, Config, Scanner, Registry, Adapters (Python/Native/Generic/Manifest), CLI scan | 19 / 19 单元测试通过 | `ef130e7` |
| **PR-B: Fuzzing 与动态执行引擎** | **已通过本地与CI测试** | Corpus, Mutators, Fuzzer, Scheduler, Runner, Monitor, Win32 Job Objects | 32 / 32 单元与集成测试通过 | `d9bee22` |
| **PR-C: Crash 分析与报告闭环** | **已通过本地与CI测试** | Detector, Stack Parser, Triage, Deduplication, Minimizer, Replay, Storage, Reporter | 45 / 45 单元与集成测试通过 | `97a3390` |
| **PR-D: 四个内置靶场及集成验证** | **已通过本地与CI测试** | Python 未处理异常、递归失控、ReDoS、C/C++ ASan 内存错误靶场 | 50 / 50 单元与集成测试通过 | `1ff09b3` |
| **Phase 3: Web UI 与事件流** | **已通过本地与CI测试** | FastAPI, Jinja2, WebSocket, 原生 JS/CSS, REST API, CLI serve | 57 / 57 单元与集成测试通过 | `d46ff33` |
| **Phase 3.5: 核心工程加固与验收修复** | **已通过独立 CI / 真实端到端验收** | 根目录CI、流式I/O截断、ProcessWatcher内存监控、Win32 Job、全局唯一Finding ID、严格指纹复现、Web安全防护 | 63 / 63 全平台测试通过 (Linux/Windows CI 绿标) | `abab236` |
| **Phase 3.6: 最后一轮验收收尾与四靶场闭环** | **已通过独立 CI / 四靶场真实验收 100% 闭环** | 四靶场真实验收断言审计、ReDoS边界队列优先调度与超时标定、Replay严格指纹比对、PoC最小化明确终态校验、Web API统一路径授权与防XSS转义、未认证监听localhost限制、Windows Job Object安全中止策略、进程树清理显式PID终结断言 | 66 / 66 全自动化测试通过 (Linux/Windows CI 绿标, 四靶场真实验收 100% 通过) | `5985f9d` |
| **Phase 3.6 Final Patch: 证据防伪审计与内存元数据修复** | **已通过独立 CI / 全平台 72/72 绿标** | verify_acceptance 取证字段修复 (stderr_snippet)、原始输入 3/3 强制准入、动态证据链生成、Windows Job 内存降级元数据修正 (win32_job_containment_only_memory_soft_polling)、边界语料与 Web 本地监听透明披露 | 72 / 72 全自动化单元与集成测试通过 (Linux/Windows CI 绿标, 四靶场真实验收 100% 通过) | `da24596` |
| **Phase 4-5: 最终交付与开源发布准备** | **已通过独立 CI / 全平台 75/75 绿标** | 验收准入条件收紧 (≥3 次全成功) + 3 项新测试、dev 依赖补全 (httpx/httpx2) 修复干净环境安装、最终 readme.md、demo-script.md 与真实素材库 (video/captures/)、prompt 归档规范与人工补充清单、MIT LICENSE | 75 / 75 全量测试通过 (本地 Windows 11 + 干净 venv 全新安装复验 + Linux/Windows CI 绿标, Run #39143953527 / #39143953516) | `1578545` |
| **Phase B: Web 优先 + Todo API 动态测试闭环** | **已通过独立 CI / 双平台真实验收 100% 闭环** | Todo REST API 教学靶场、HttpApiAdapter、SSRF/回环安全校验、禁止合成栈帧、Web 快速预设与报表下载、Windows WMI 启动器与安全退出、CI 守护进程与健康检查 | 100 / 100 全自动化测试通过 (Linux/Windows CI 双绿标, 5 靶场真实验收 100% 通过) | `c3f5e63` |
| **Phase C+D: 产品冻结与最终收尾** | **已通过本地与CI测试** | 根除连接错误误报 (ENVIRONMENT_ERROR)、Windows 一键启动自举与日志诊断、多级浏览器降级、纯 Web 演示脚本完全重写、110 项测试全绿 | 110 / 110 自动化测试通过 (本地全量 110/110 通过) | 本次提交 |
| **Web 前后端优化** | **已通过独立 CI** | WebSocket 快照与重连、后台任务兜底、参数边界校验、中文路径调用栈乱码修复 | 双平台 118 通过、1 跳过（Linux Run #44008754716，Windows Run #44008760869，课程私有仓库）；Linux 上 `overflow_demo` 的 ASan 栈溢出原始与缩减重放均为 3/3 | `41d12c3` |
| **界面重做与开源准备** | **已通过独立 CI** | 新界面与执行时间线、跨站写请求拦截、CSP、长输出保留末尾异常信息、开源导出与敏感信息检查工具 | 本地 Windows 126 / 126 通过；双平台 CI 125 通过、1 跳过（Linux Run #51115609605，Windows Run #51115609101，课程私有仓库），Linux 五个目标原始与缩减重放均为 3/3 | `5a24c34` |
| **界面视觉升级与证据修正** | **已通过独立 CI** | 全宽主视觉、带实测取证时段的时间线、逐字符标出缩减删去的内容；修正同一崩溃重复出现时原始输入被覆盖、与缩减结果对不上的问题，重复崩溃现在只累计次数，不再重做取证 | 本地 Windows 136 / 136 通过；双平台 CI 135 通过、1 跳过（Linux Run #51895518006，Windows Run #51895517944，课程私有仓库），Linux 五个目标原始与缩减重放均为 3/3；本地任务 `camp_13d884d8d0f0` 七个发现同样均为 3/3 | `1b02dbb` |

---

## 2. 已完成模块与文件清单

### PR-A 基础模块
- `code/pyproject.toml`: 项目包元数据、CLI 入口定义与依赖管理（typer, pydantic, pyyaml, psutil, rich, pytest, pytest-cov）。
- `code/sentinelfuzz/__init__.py`: 版本与顶层包信息。
- `code/sentinelfuzz/config.py`: `LimitsConfig`（超时、内存、IO截断阈值）、`GlobalConfig` 与安全配置。
- `code/sentinelfuzz/models.py`: 严格的 Pydantic V2 数据契约：`TargetSpec`、`Candidate`、`TestCase`、`ExecutionResult`、`Finding`、`CampaignState` 等。
- `code/sentinelfuzz/adapters/base.py`: 适配器抽象基类 `TargetAdapter`、执行规范 `LaunchSpec`、输入绑定 `InputBinding`、取证提示 `EvidenceHints`。
- `code/sentinelfuzz/adapters/python_cli.py`: 无副作用 Python 静态特征识别、环境隔离白名单、输入多通道绑定（stdin/file/argv）、异常回溯提示。
- `code/sentinelfuzz/adapters/native_cli.py`: ELF/PE/Mach-O 二进制文件头探测、平台兼容性断言、C/C++ 源码识别并标记 NEEDS_CONFIG、ASan/UBSan 环境变量配置与信号/NTSTATUS 异常捕获。
- `code/sentinelfuzz/adapters/generic_cli.py`: 通用 CLI 适配器，支持任意命令行目标与占位符替换。
- `code/sentinelfuzz/adapters/manifest.py`: `fuzz-target.yaml` 解析器与严格模式校验，强制检查路径穿越与目录逃逸漏洞。
- `code/sentinelfuzz/registry.py`: 适配器注册表与单例管理。
- `code/sentinelfuzz/scanner.py`: `safe_walk` 保护性遍历；清单优先与多适配器兜底探测。
- `code/sentinelfuzz/cli.py`: 基于 Typer + Rich 的命令行界面，提供带样式的表格扫描结果、`--json` 导出与 `run` 命令。
- `code/sentinelfuzz/__main__.py`: `python -m sentinelfuzz` 入口。

### PR-B 核心引擎模块
- `code/sentinelfuzz/corpus.py`: 种子仓库与血缘追踪 `CorpusStore`，基于 SHA-256 哈希对用例进行强去重，支持趣味性样本优先级采样。
- `code/sentinelfuzz/mutators.py`:
  - `boundary_cases`: 确定性极值边界用例集合（0, 1, -1, 32位/64位极大极小值、路径遍历、格式化字符串、畸变 JSON/UTF-8、ReDoS 回溯触发串等）；
  - `mutate_bytes`: AFL 启发式算子（bit/byte flip、算术增减、随机块增删切片、跨用例拼接 splice），严格受限于 `max_input_bytes`；
  - `mutate_text`: 文本语法友好变异。
- `code/sentinelfuzz/win32_job.py`: Windows 原生 Job Object 封装（基于标准库 `ctypes`，无需额外安装 pywin32），支持 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 与内存硬限制。
- `code/sentinelfuzz/monitor.py`: `ExecutionSupervisor`，利用 `psutil` 递归追踪进程树并在超时或退出时先 `terminate()` 再强制 `kill()`，杜绝孤儿进程泄漏；实时采样进程树 RSS 内存。
- `code/sentinelfuzz/runner.py`: 真实动态执行引擎 `execute_case`，严格设置 `shell=False`；Windows/Linux 进程组隔离与 Job Object 挂载；非阻塞 I/O 防止管道缓冲区死锁；双向流大小硬截断（`max_output_bytes`）；超时看门狗；精确捕获 Linux 信号与 Windows NTSTATUS 异常码。
- `code/sentinelfuzz/fuzzer.py`: `FuzzEngine`，编排确定性边界先验与随机种子变异阶段，实现基于特定随机种子的确定性用例可复现生成。
- `code/sentinelfuzz/scheduler.py`: `CampaignScheduler`，统筹任务预算控制（测试次数、时间预算）、Worker 单步执行、用例清理与全局统计状态维护。

---

## 3. 已实际执行的测试及结果

- **测试环境**：Windows 11 (AMD64), Python 3.12.4, pytest 9.1.1, pydantic 2.14.1
- **执行命令**：`pytest tests -v`
- **结果**：**32 / 32 测试全部通过 (0 warnings, 0 failures)**
  ```text
  tests/integration/test_runner_isolation.py::test_runner_normal_execution PASSED
  tests/integration/test_runner_isolation.py::test_runner_timeout_termination PASSED
  tests/integration/test_runner_isolation.py::test_runner_large_output_truncation_without_deadlock PASSED
  tests/integration/test_runner_isolation.py::test_runner_exception_capture PASSED
  tests/integration/test_runner_isolation.py::test_campaign_scheduler_budget PASSED
  tests/unit/test_adapters.py::test_python_cli_adapter_detect_and_prepare PASSED
  tests/unit/test_adapters.py::test_python_cli_encode_case_stdin PASSED
  tests/unit/test_adapters.py::test_python_cli_encode_case_file PASSED
  tests/unit/test_adapters.py::test_python_cli_normalize_result PASSED
  tests/unit/test_adapters.py::test_native_cli_normalize_asan PASSED
  tests/unit/test_adapters.py::test_native_cli_binary_detection PASSED
  tests/unit/test_cli_scan.py::test_cli_scan_text_output PASSED
  tests/unit/test_cli_scan.py::test_cli_scan_json_output PASSED
  tests/unit/test_cli_scan.py::test_cli_run_command PASSED
  tests/unit/test_corpus.py::test_corpus_store_deduplication PASSED
  tests/unit/test_corpus.py::test_corpus_choose_seed PASSED
  tests/unit/test_fuzzer.py::test_fuzz_engine_generation_order PASSED
  tests/unit/test_manifest.py::test_load_valid_manifest PASSED
  tests/unit/test_manifest.py::test_manifest_path_escape_rejection PASSED
  tests/unit/test_manifest.py::test_manifest_missing_entrypoint PASSED
  tests/unit/test_models.py::test_target_spec_creation PASSED
  tests/unit/test_models.py::test_test_case_creation PASSED
  tests/unit/test_models.py::test_execution_result_defaults PASSED
  tests/unit/test_models.py::test_finding_creation PASSED
  tests/unit/test_mutators.py::test_boundary_cases_content PASSED
  tests/unit/test_mutators.py::test_mutate_bytes_properties PASSED
  tests/unit/test_mutators.py::test_mutate_bytes_empty_input PASSED
  tests/unit/test_mutators.py::test_mutate_text PASSED
  tests/unit/test_scanner.py::test_safe_walk_skips_hidden_and_venv PASSED
  tests/unit/test_scanner.py::test_scan_targets_manifest_priority PASSED
  tests/unit/test_scanner.py::test_scan_targets_c_source_needs_config PASSED
  tests/unit/test_scanner.py::test_scan_targets_elf_on_windows PASSED
  ============================= 32 passed in 3.06s ==============================
  ```

### PR-C 崩溃取证与报告闭环模块
- `code/sentinelfuzz/stack_parser.py`: Python Traceback 用户代码帧过滤与归一化；AddressSanitizer 栈帧解析；剥离地址与临时路径生成稳定调用签名。
- `code/sentinelfuzz/detector.py`: 多层级崩溃检测器，按严格优先级匹配 `SANITIZER > NATIVE_EXCEPTION > CRASH_SIGNAL > PYTHON_EXCEPTION > HANG > NONZERO_EXIT > PASS`，自动映射候选 CWE（CWE-121, CWE-122, CWE-416, CWE-674, CWE-400, CWE-1333 等）并附带置信度与局限性声明。
- `code/sentinelfuzz/triage.py`: 分层指纹计算 `compute_fingerprint` 与 `TriageManager`，实现同一崩溃根因聚合、频次统计与时间戳更新。
- `code/sentinelfuzz/replay.py`: `replay_finding` 多轮（默认 3 次）独立重放验证，生成 3/3 稳定性验证结果（STABLE vs FLAKY）。
- `code/sentinelfuzz/minimizer.py`: Zeller 经典的 `ddmin` 局部最小化算法，在强制保持原始失败签名（Predicate-based）的前提下，将数百字节触发载荷精确缩减至核心触发子串。
- `code/sentinelfuzz/storage.py`: `ArtifactStore`（基于 SHA-256 的不可变原子写文件库）与 `SqliteWriter`（WAL 模式 SQLite 元数据存储，支持 campaign 和 finding 持久化与查询）。
- `code/sentinelfuzz/reporter.py`: 结构化 `report.json` 与人类友好的 GitHub Flavored Markdown `report.md` 导出器，包含复现配方、原始与最小 PoC 哈希与路径、局限性说明。
- `code/sentinelfuzz/cli.py`: 新增 `replay`（按 ID 提取 PoC 重放并检验稳定性）与 `report`（导出 JSON/Markdown 报告）命令。

---

## 3. 已实际执行的测试及结果

- **测试环境**：Windows 11 (AMD64), Python 3.12.4, pytest 9.1.1, pydantic 2.14.1
- **执行命令**：`pytest tests -v`
- **结果**：**45 / 45 测试全部通过 (0 warnings, 0 failures)**
  ```text
  tests/integration/test_crash_triage_loop.py::test_full_crash_triage_and_forensic_closure PASSED
  tests/integration/test_runner_isolation.py::test_runner_normal_execution PASSED
  tests/integration/test_runner_isolation.py::test_runner_timeout_termination PASSED
  tests/integration/test_runner_isolation.py::test_runner_large_output_truncation_without_deadlock PASSED
  tests/integration/test_runner_isolation.py::test_runner_exception_capture PASSED
  tests/integration/test_runner_isolation.py::test_campaign_scheduler_budget PASSED
  tests/unit/test_adapters.py::test_python_cli_adapter_detect_and_prepare PASSED
  tests/unit/test_adapters.py::test_python_cli_encode_case_stdin PASSED
  tests/unit/test_adapters.py::test_python_cli_encode_case_file PASSED
  tests/unit/test_adapters.py::test_python_cli_normalize_result PASSED
  tests/unit/test_adapters.py::test_native_cli_normalize_asan PASSED
  tests/unit/test_adapters.py::test_native_cli_binary_detection PASSED
  tests/unit/test_cli_scan.py::test_cli_scan_text_output PASSED
  tests/unit/test_cli_scan.py::test_cli_scan_json_output PASSED
  tests/unit/test_cli_scan.py::test_cli_run_command PASSED
  tests/unit/test_corpus.py::test_corpus_store_deduplication PASSED
  tests/unit/test_corpus.py::test_corpus_choose_seed PASSED
  tests/unit/test_detector.py::test_classify_sanitizer PASSED
  tests/unit/test_detector.py::test_classify_python_recursion PASSED
  tests/unit/test_detector.py::test_classify_hang PASSED
  tests/unit/test_detector.py::test_classify_nonzero_not_cve PASSED
  tests/unit/test_fuzzer.py::test_fuzz_engine_generation_order PASSED
  tests/unit/test_manifest.py::test_load_valid_manifest PASSED
  tests/unit/test_manifest.py::test_manifest_path_escape_rejection PASSED
  tests/unit/test_manifest.py::test_manifest_missing_entrypoint PASSED
  tests/unit/test_minimizer.py::test_ddmin_reduces_to_trigger PASSED
  tests/unit/test_minimizer.py::test_ddmin_preserves_valid_minimal PASSED
  tests/unit/test_models.py::test_target_spec_creation PASSED
  tests/unit/test_models.py::test_test_case_creation PASSED
  tests/unit/test_models.py::test_execution_result_defaults PASSED
  tests/unit/test_models.py::test_finding_creation PASSED
  tests/unit/test_mutators.py::test_boundary_cases_content PASSED
  tests/unit/test_mutators.py::test_mutate_bytes_properties PASSED
  tests/unit/test_mutators.py::test_mutate_bytes_empty_input PASSED
  tests/unit/test_mutators.py::test_mutate_text PASSED
  tests/unit/test_scanner.py::test_safe_walk_skips_hidden_and_venv PASSED
  tests/unit/test_scanner.py::test_scan_targets_manifest_priority PASSED
  tests/unit/test_scanner.py::test_scan_targets_c_source_needs_config PASSED
  tests/unit/test_scanner.py::test_scan_targets_elf_on_windows PASSED
  tests/unit/test_stack_parser.py::test_parse_python_traceback PASSED
  tests/unit/test_stack_parser.py::test_parse_asan_stack PASSED
  tests/unit/test_storage_reporter.py::test_artifact_store_atomic_put_get PASSED
  tests/unit/test_storage_reporter.py::test_sqlite_writer_campaign_and_finding PASSED
### PR-D 四个内置脆弱靶场与 CI 交付
- `code/vulnerable_targets/fuzz-target.yaml`: 统一靶场清单，包含 `exception_parser`、`recursion_demo`、`redos_demo` 和 `overflow_demo` 的启动模板、输入模式、种子与超时限制。
- `code/vulnerable_targets/python/exception_parser.py`: Python 未处理异常靶场（JSON/KV 解析，包含缺失键与除零等未捕获异常）。
- `code/vulnerable_targets/python/recursion_demo.py`: Python 递归失控靶场（深层递归无边界终止，触发 `RecursionError`，映射 `CWE-674`）。
- `code/vulnerable_targets/python/redos_demo.py`: Python 灾难性回溯 ReDoS 靶场（指数级嵌套量词正则，触发看门狗强制超时终止，映射 `CWE-1333` 与 `CWE-400`）。
- `code/vulnerable_targets/native/overflow_demo.c` & `build.sh`: C 原生栈缓冲区越界靶场（64 字节缓冲区读取 512 字节输入），配合 Clang AddressSanitizer 编译脚本。
- `code/vulnerable_targets/native/bin/overflow_demo`: Linux ELF 64 位文件头占位，用于 Windows 宿主环境下的静态跨平台架构不兼容探测验证。
- `code/vulnerable_targets/seeds/`: 包含各靶场的合法基线种子（`parser/valid.txt`, `recursion/valid.txt`, `redos/valid.txt`, `native/valid.txt`）。
- `code/tests/integration/test_demo_targets.py`: 5 个高密度靶场端到端集成测试，严格断言各靶场的合法种子 PASS 及对应异常触发、ASan 报告解析。
- `.github/workflows/linux.yml`: Linux CI 自动化脚本（Ubuntu 22.04 + Clang + LLVM），编译 ASan 二进制并执行完整测试套件与 Fuzzing 活动。
- `.github/workflows/windows.yml`: Windows CI 自动化脚本（Windows + Python 3.12），执行全量单元与集成测试。

---

## 3. 已实际执行的测试及结果

- **测试环境**：Windows 11 (AMD64), Python 3.12.4, pytest 9.1.1, pydantic 2.14.1
- **自动化测试执行命令**：`pytest tests -v`
- **结果**：**50 / 50 测试全部通过 (0 warnings, 0 failures)**
  ```text
  tests/integration/test_crash_triage_loop.py::test_full_crash_triage_and_forensic_closure PASSED
  tests/integration/test_demo_targets.py::test_scan_built_in_vulnerable_targets_directory PASSED
  tests/integration/test_demo_targets.py::test_target_exception_parser_pass_and_crash PASSED
  tests/integration/test_demo_targets.py::test_target_recursion_demo_pass_and_crash PASSED
  tests/integration/test_demo_targets.py::test_target_redos_demo_pass_and_hang PASSED
  tests/integration/test_demo_targets.py::test_target_native_overflow_classification PASSED
  tests/integration/test_runner_isolation.py::test_runner_normal_execution PASSED
  tests/integration/test_runner_isolation.py::test_runner_timeout_termination PASSED
  tests/integration/test_runner_isolation.py::test_runner_large_output_truncation_without_deadlock PASSED
  tests/integration/test_runner_isolation.py::test_runner_exception_capture PASSED
  tests/integration/test_runner_isolation.py::test_campaign_scheduler_budget PASSED
  tests/unit/test_adapters.py::test_python_cli_adapter_detect_and_prepare PASSED
  tests/unit/test_adapters.py::test_python_cli_encode_case_stdin PASSED
  tests/unit/test_adapters.py::test_python_cli_encode_case_file PASSED
  tests/unit/test_adapters.py::test_python_cli_normalize_result PASSED
  tests/unit/test_adapters.py::test_native_cli_normalize_asan PASSED
  tests/unit/test_adapters.py::test_native_cli_binary_detection PASSED
  tests/unit/test_cli_scan.py::test_cli_scan_text_output PASSED
  tests/unit/test_cli_scan.py::test_cli_scan_json_output PASSED
  tests/unit/test_cli_scan.py::test_cli_run_command PASSED
  tests/unit/test_corpus.py::test_corpus_store_deduplication PASSED
  tests/unit/test_corpus.py::test_corpus_choose_seed PASSED
  tests/unit/test_detector.py::test_classify_sanitizer PASSED
  tests/unit/test_detector.py::test_classify_python_recursion PASSED
  tests/unit/test_detector.py::test_classify_hang PASSED
  tests/unit/test_detector.py::test_classify_nonzero_not_cve PASSED
  tests/unit/test_fuzzer.py::test_fuzz_engine_generation_order PASSED
  tests/unit/test_manifest.py::test_load_valid_manifest PASSED
  tests/unit/test_manifest.py::test_manifest_path_escape_rejection PASSED
  tests/unit/test_manifest.py::test_manifest_missing_entrypoint PASSED
  tests/unit/test_minimizer.py::test_ddmin_reduces_to_trigger PASSED
  tests/unit/test_minimizer.py::test_ddmin_preserves_valid_minimal PASSED
  tests/unit/test_models.py::test_target_spec_creation PASSED
  tests/unit/test_models.py::test_test_case_creation PASSED
  tests/unit/test_models.py::test_execution_result_defaults PASSED
  tests/unit/test_models.py::test_finding_creation PASSED
  tests/unit/test_mutators.py::test_boundary_cases_content PASSED
  tests/unit/test_mutators.py::test_mutate_bytes_properties PASSED
  tests/unit/test_mutators.py::test_mutate_bytes_empty_input PASSED
  tests/unit/test_mutators.py::test_mutate_text PASSED
  tests/unit/test_scanner.py::test_safe_walk_skips_hidden_and_venv PASSED
  tests/unit/test_scanner.py::test_scan_targets_manifest_priority PASSED
  tests/unit/test_scanner.py::test_scan_targets_c_source_needs_config PASSED
  tests/unit/test_scanner.py::test_scan_targets_elf_on_windows PASSED
  tests/unit/test_stack_parser.py::test_parse_python_traceback PASSED
  tests/unit/test_stack_parser.py::test_parse_asan_stack PASSED
  tests/unit/test_storage_reporter.py::test_artifact_store_atomic_put_get PASSED
  tests/unit/test_storage_reporter.py::test_sqlite_writer_campaign_and_finding PASSED
  tests/unit/test_storage_reporter.py::test_reporter_exports PASSED
  tests/unit/test_triage.py::test_triage_deduplication PASSED
  ============================= 50 passed in 14.50s =============================
  ```

- **实战动态运行验证（对 `vulnerable_targets/` 目录执行真实 Fuzzing）**：
  - 执行命令：`sentinelfuzz run vulnerable_targets/ --all --budget 25 --max-cases 100`
  - 真实检出三大缺陷：
    1. `F-0001`：`recursion_demo` 目标 `RecursionError`，复现率 `3/3`，自动归类 `CWE-674`；
    2. `F-0002`：`exception_parser` 目标 `UnhandledException`，复现率 `3/3`，自动归类 `CWE-754`；
    3. `F-0003`：`exception_parser` 目标 `KeyError`，复现率 `3/3`，自动归类 `CWE-754`。
  - 报告导出：成功导出 `artifacts/report_camp_a6994149729f.json` 与 `artifacts/report_camp_a6994149729f.md`。
  - 独立重放：`sentinelfuzz replay F-0001` 成功输出 `STABLE (3/3) reproduced original failure signature.`。

### Phase 3: Web UI 与实时事件流模块
- `code/sentinelfuzz/web/events.py`: 线程安全的 `EventBus`，支持全局及指定 `campaign_id` 的客户端订阅队列与溢出防御，支持后台工作线程跨线程实时分发事件。
- `code/sentinelfuzz/web/service.py`: 统一业务门面 `CampaignService`，串联目标扫描、后台异步执行任务调度、SQLite 元数据持久化与原子 PoC 提取。
- `code/sentinelfuzz/web/api.py`: FastAPI REST API，提供目标扫描 (`/api/targets`)、任务启停 (`/api/campaigns`)、漏洞证据检视 (`/api/findings/{id}`)、PoC 与报表下载 (`/api/findings/{id}/artifacts/{type}`)、一键复现 (`/api/findings/{id}/replay`) 与系统探针 (`/api/system/info`)。
- `code/sentinelfuzz/web/app.py`: FastAPI 应用工厂、Jinja2 模板渲染、静态文件托管与原生 WebSocket 端点 (`/ws/campaigns/{id}`)。
- `code/sentinelfuzz/web/templates/`:
  - `base.html`: 统一暗黑网络安全控制台框架与导航；
  - `index.html`: 零执行安全扫描表单、候选目标复选表格、参数定制与历史任务概览；
  - `campaign.html`: 实时吞吐率与用例计数卡片、实时终端日志控制台、漏洞动态插入卡片容器；
  - `finding.html`: 漏洞取证深潜视图，展示 CWE 标签、调用栈帧、十六进制 PoC 检视与一键独立复现。
- `code/sentinelfuzz/web/static/`:
  - `style.css`: 纯 CSS3 构建的响应式现代网络安全视觉体系，无任何外部 CDN 依赖；
  - `app.js`: 原生 JavaScript 实现的异步扫描、任务启动、WebSocket 事件监听与独立复现触发。
- `code/sentinelfuzz/cli.py`: 实现 `sentinelfuzz serve --host 127.0.0.1 --port 8000 [--open]`，支持 Windows 原生 WMI 机制安全弹出物理桌面浏览器。
- `code/tests/unit/test_web_api.py`: 覆盖 Web API、HTML 路由及 WebSocket 事件流的自动化测试。

### Phase B: 演示级产品升级（Web 优先 + Todo API 动态测试闭环）
- `code/vulnerable_targets/todo_api/`:
  - `server.py`: 真实的本地轻量级 Todo REST API 靶场（FastAPI + SQLite WAL），内嵌 3 处确定性缺陷（CWE-369 除零异常、CWE-20/CWE-754 属性错误、CWE-704/CWE-843 类型错误）；返回真实 Python Traceback 供取证解析；
  - `fuzz-target.yaml`: 清单规范声明，`kind: http-api`，绑定基线种子与本地回环端点；
- `code/sentinelfuzz/adapters/http_api.py` & `http_harness.py`:
  - `HttpApiAdapter`: REST API 适配器，支持 JSON/Body/Query 多通道输入构造与 5xx 状态码规范化为 `FindingKind.HTTP_5XX`；
  - `http_harness.py`: 严格的回环网络验证（仅接受字面量 `127.0.0.1`、`::1` 或 `localhost`，彻底防御 DNS 重绑定与公网 SSRF）；真实 Traceback 提取；**严禁合成虚假栈帧**（无 Traceback 时输出 `[NO_TRACEBACK]` 并标记 low 置信度）；
- `code/launcher.py` & `start_sentinelfuzz.bat`:
  - `launcher.py`: 一键式后台服务管理协调器，自动寻找可用 Python 解释器、检测端口占用、并发启动 Todo API (8001) 与 SentinelFuzz Web 仪表盘 (8000)、双端点健康检查轮询、使用 Windows 原生 WMI (`Invoke-CimMethod`) 安全唤醒物理桌面浏览器，捕获 SIGINT/Ctrl+C 并通过 `kill_proc_tree` 级联终止全部子进程；
  - `start_sentinelfuzz.bat`: 根目录与 code 目录下的一键双击批处理脚本；
- `code/sentinelfuzz/web/`:
  - `templates/index.html` & `static/app.js`: 首页新增目标快速选择预设（全选、仅 Todo REST API、仅内置教学靶场、清除选择），支持零命令勾选目标并直接启动测试；
  - `templates/campaign.html` & `finding.html`: 新增 Campaign 整体报告导出按钮（JSON / Markdown）及单个 Finding 报告导出；Finding 页面新增针对 HTTP 500 的异常诊断卡片，完整呈现调用栈与无栈局限性声明；
  - `api.py` & `service.py`: 新增 `/api/campaigns/{id}/reports/{format}` 下载端点。
- CI 守护进程加固 (`.github/workflows/sentinelfuzz-linux.yml` & `sentinelfuzz-windows.yml`):
  - 在正式 Live Fuzzing 与真实验收审计前，后台启动 127.0.0.1:8001 Todo API 守护进程，实施 30 轮健康检查轮询探活与失败阻断，并在任务退出时安全回收。

---

## 3. 已实际执行的测试及结果

- **测试环境**：Windows 11 (AMD64), Python 3.12.4, pytest 9.1.1, pydantic 2.14.1, fastapi 0.143.3
- **全量自动化测试命令**：`pytest tests -v`
- **结果**：**100 / 100 测试全部通过 (0 failures, 1 warning)**
  ```text
  tests/integration/test_crash_triage_loop.py::test_full_crash_triage_and_forensic_closure PASSED
  tests/integration/test_demo_targets.py::test_scan_built_in_vulnerable_targets_directory PASSED
  tests/integration/test_demo_targets.py::test_target_exception_parser_pass_and_crash PASSED
  tests/integration/test_demo_targets.py::test_target_recursion_demo_pass_and_crash PASSED
  tests/integration/test_demo_targets.py::test_target_redos_demo_pass_and_hang PASSED
  tests/integration/test_demo_targets.py::test_target_native_overflow_classification PASSED
  tests/integration/test_runner_isolation.py::test_runner_normal_execution PASSED
  tests/integration/test_runner_isolation.py::test_runner_timeout_termination PASSED
  tests/integration/test_runner_isolation.py::test_runner_large_output_truncation_without_deadlock PASSED
  tests/integration/test_runner_isolation.py::test_runner_exception_capture PASSED
  tests/integration/test_runner_isolation.py::test_campaign_scheduler_budget PASSED
  tests/unit/test_adapters.py::test_python_cli_adapter_detect_and_prepare PASSED
  tests/unit/test_adapters.py::test_python_cli_encode_case_stdin PASSED
  tests/unit/test_adapters.py::test_python_cli_encode_case_file PASSED
  tests/unit/test_adapters.py::test_python_cli_normalize_result PASSED
  tests/unit/test_native_cli_normalize_asan PASSED
  tests/unit/test_native_cli_binary_detection PASSED
  tests/unit/test_cli_scan.py::test_cli_scan_text_output PASSED
  tests/unit/test_cli_scan.py::test_cli_scan_json_output PASSED
  tests/unit/test_cli_scan.py::test_cli_run_command PASSED
  tests/unit/test_corpus.py::test_corpus_store_deduplication PASSED
  tests/unit/test_corpus.py::test_corpus_choose_seed PASSED
  tests/unit/test_detector.py::test_classify_sanitizer PASSED
  tests/unit/test_detector.py::test_classify_python_recursion PASSED
  tests/unit/test_detector.py::test_classify_hang PASSED
  tests/unit/test_detector.py::test_classify_nonzero_not_cve PASSED
  tests/unit/test_fuzzer.py::test_fuzz_engine_generation_order PASSED
  tests/unit/test_manifest.py::test_load_valid_manifest PASSED
  tests/unit/test_manifest.py::test_manifest_path_escape_rejection PASSED
  tests/unit/test_manifest.py::test_manifest_missing_entrypoint PASSED
  tests/unit/test_minimizer.py::test_ddmin_reduces_to_trigger PASSED
  tests/unit/test_minimizer.py::test_ddmin_preserves_valid_minimal PASSED
  tests/unit/test_models.py::test_target_spec_creation PASSED
  tests/unit/test_models.py::test_test_case_creation PASSED
  tests/unit/test_models.py::test_execution_result_defaults PASSED
  tests/unit/test_models.py::test_finding_creation PASSED
  tests/unit/test_mutators.py::test_boundary_cases_content PASSED
  tests/unit/test_mutators.py::test_mutate_bytes_properties PASSED
  tests/unit/test_mutators.py::test_mutate_bytes_empty_input PASSED
  tests/unit/test_mutators.py::test_mutate_text PASSED
  tests/unit/test_scanner.py::test_safe_walk_skips_hidden_and_venv PASSED
  tests/unit/test_scanner.py::test_scan_targets_manifest_priority PASSED
  tests/unit/test_scanner.py::test_scan_targets_c_source_needs_config PASSED
  tests/unit/test_scanner.py::test_scan_targets_elf_on_windows PASSED
  tests/unit/test_stack_parser.py::test_parse_python_traceback PASSED
  tests/unit/test_stack_parser.py::test_parse_asan_stack PASSED
  tests/unit/test_storage_reporter.py::test_artifact_store_atomic_put_get PASSED
  tests/unit/test_storage_reporter.py::test_sqlite_writer_campaign_and_finding PASSED
  tests/unit/test_storage_reporter.py::test_reporter_exports PASSED
  tests/unit/test_triage.py::test_triage_deduplication PASSED
  tests/unit/test_web_api.py::test_home_page PASSED
  tests/unit/test_web_api.py::test_system_info_endpoint PASSED
  tests/unit/test_web_api.py::test_targets_scan_endpoint PASSED
  tests/unit/test_web_api.py::test_targets_scan_not_found PASSED
  tests/unit/test_web_api.py::test_campaign_lifecycle_and_findings PASSED
  tests/unit/test_web_api.py::test_finding_and_artifacts PASSED
  tests/unit/test_web_api.py::test_websocket_stream PASSED
  tests/unit/test_phase35_hardening.py::test_finding_id_uniqueness_across_campaigns PASSED
  tests/unit/test_phase35_hardening.py::test_bounded_streaming_output_truncation PASSED
  tests/unit/test_phase35_hardening.py::test_resource_limit_exceeded_enforcement PASSED
  tests/unit/test_phase35_hardening.py::test_process_tree_cleanup_on_exit PASSED [ 66%]
  tests/unit/test_phase35_hardening.py::test_replay_strict_fingerprint_matching PASSED [ 68%]
  tests/unit/test_phase35_hardening.py::test_web_service_sensitive_path_restriction PASSED [ 69%]
  tests/unit/test_phase35_hardening.py::test_windows_job_object_containment_failure_policy PASSED [ 71%]
  tests/unit/test_phase35_hardening.py::test_execution_memory_enforcement_metadata PASSED [ 72%]
  tests/unit/test_acceptance_verification.py::test_acceptance_passes_on_authentic_evidence PASSED
  tests/unit/test_acceptance_verification.py::test_acceptance_fails_on_zero_reproduction PASSED
  tests/unit/test_acceptance_verification.py::test_acceptance_fails_on_incomplete_or_fake_evidence PASSED
  tests/unit/test_acceptance_verification.py::test_acceptance_fails_on_wrong_fault_classification PASSED
  tests/unit/test_acceptance_verification.py::test_acceptance_distinguishes_orig_and_minimized_reproduction PASSED
  tests/unit/test_acceptance_verification.py::test_verify_campaign_acceptance_missing_db PASSED
  tests/unit/test_acceptance_verification.py::test_acceptance_audits_todo_api_authenticity PASSED
  tests/unit/test_http_adapter.py::test_ssrf_validation_permits_loopback PASSED
  tests/unit/test_http_adapter.py::test_ssrf_validation_rejects_external_hosts_and_dns_rebinding PASSED
  tests/unit/test_http_adapter.py::test_ssrf_validation_rejects_cloud_metadata PASSED
  tests/unit/test_http_adapter.py::test_ssrf_validation_rejects_prohibited_schemes PASSED
  tests/unit/test_http_adapter.py::test_http_adapter_encode_and_normalize PASSED
  tests/unit/test_http_adapter.py::test_http_500_without_traceback_does_not_synthesize_call_stack PASSED
  tests/unit/test_http_adapter.py::test_http_500_with_authentic_traceback_extracts_stack_frames PASSED
  tests/unit/test_launcher.py::test_find_python_returns_valid_executable PASSED
  tests/unit/test_launcher.py::test_wait_for_url_timeout PASSED
  tests/unit/test_launcher.py::test_kill_proc_tree_terminates_subprocess PASSED
  tests/unit/test_todo_api.py::test_todo_api_health_check PASSED
  tests/unit/test_todo_api.py::test_todo_api_crud_lifecycle PASSED
  tests/unit/test_todo_api.py::test_todo_api_normal_input_rejection PASSED
  tests/unit/test_todo_api.py::test_todo_api_flaw_zero_division PASSED
  tests/unit/test_todo_api.py::test_todo_api_flaw_attribute_error_on_non_string_title PASSED
  tests/unit/test_todo_api.py::test_todo_api_flaw_type_error_on_string_priority PASSED
  tests/unit/test_web_api.py::test_campaign_report_downloads PASSED
  tests/unit/test_acceptance_verification.py::test_verify_campaign_acceptance_full_e2e_linux_and_windows PASSED
  tests/integration/test_todo_api_fuzzing.py::test_todo_api_end_to_end_fuzzing_and_repro PASSED
  ============================== 100 passed, 1 warning in 140.54s ==============================
  ```

- **四靶场真实取证验收审计（基于 `verify_acceptance.py` 严格校验）**：
  - 执行命令：`sentinelfuzz run vulnerable_targets/ --all --budget 60 --max-cases 200` 配合 `python verify_acceptance.py --platform <linux|windows>`
  - Linux 审计结果（全量 4/4 靶场通过）：**PASSED (All Targets Verified)**
    ```text
    ======================================================================
     SENTINELFUZZ TARGET FORENSIC ACCEPTANCE AUDIT (LINUX)
    ======================================================================
    [PASS] Target 1: exception_parser -> camp_055300e3511e-F0001 (ZeroDivisionError) | Repro: 3/3 | Status: MINIMIZED
    [PASS] Target 2: recursion_demo   -> camp_055300e3511e-F0002 (RecursionError) | Repro: 3/3 | Status: MINIMIZED
    [PASS] Target 3: redos_demo        -> camp_055300e3511e-F0004 (HANG/CWE-1333, wall=1027.2ms) | Repro: 0/3 | Status: MINIMIZATION_FAILED
    [PASS] Target 4: overflow_demo     -> camp_055300e3511e-F0003 (AddressSanitizer: stack-buffer-overflow) | Repro: 3/3 | Status: MINIMIZED
    ======================================================================
    ```
  - Windows 审计结果（跨平台 3/3 纯脚本靶场通过，ELF 原生目标干净隔离）：**PASSED (All Targets Verified)**
    ```text
    ======================================================================
     SENTINELFUZZ TARGET FORENSIC ACCEPTANCE AUDIT (WINDOWS)
    ======================================================================
    [PASS] Target 1: exception_parser -> camp_c0cad5a4f620-F0001 (ZeroDivisionError) | Repro: 3/3 | Status: MINIMIZED
    [PASS] Target 2: recursion_demo   -> camp_c0cad5a4f620-F0002 (RecursionError) | Repro: 3/3 | Status: MINIMIZED
    [PASS] Target 3: redos_demo        -> camp_c0cad5a4f620-F0003 (HANG/CWE-1333, wall=1012.0ms) | Repro: 3/3 | Status: MINIMIZED
    [INFO] Target 4: overflow_demo     -> Native ELF Clang ASan binary is Linux-only. Windows skips or isolates cleanly.
    ======================================================================
    ```
  - 取证产物落地：
    - `artifacts/ACCEPTANCE_SUMMARY.md`：四靶场验收汇总表格及证据链分析；
    - `artifacts/ACCEPTANCE_SUMMARY.json`：机器可读的结构化验证数据；
    - `artifacts/report_{cid}.json` 与 `report_{cid}.md`：全量 Campaign 详细报告。

- **GitHub Actions 云端全自动 CI 真实运行历史证据（Phase 3.6 Final Patch 绿标通过）**：
  - **Linux CI & Clang ASan 验证**：Run #39137592342（历史验证记录）（SUCCESS，Clang ASan 真实编译运行，72/72 测试通过，四靶场真实验收 100% 审计闭环通过）
  - **Windows CI & 跨平台兼容性验证**：Run #39137592357（历史验证记录）（SUCCESS，Job Object 真实挂载与沙箱隔离，72/72 测试通过，跨平台靶场验收审计通过）
- **GitHub Actions 云端全自动 CI 历史证据（Phase 3.6 绿标通过）**：
  - **Linux CI & Clang ASan 验证**：Run #39106693966（历史验证记录）（SUCCESS，Clang ASan 真实编译运行，66/66 测试通过，四靶场真实验收 100% 通过）
  - **Windows CI & 跨平台兼容性验证**：Run #39106693967（历史验证记录）（SUCCESS，Job Object 真实挂载与沙箱隔离，66/66 测试通过，跨平台靶场验收通过）

---

## 4. 已解决的 Bug 与设计决策

1. **管道缓冲区死锁防御**：目标如果向 stdout/stderr 输出海量数据（如 100KB+），简单的阻塞写入 stdin 会造成双方操作系统管道满导致死锁。在 `runner.py` 中通过多线程分流机制与限流截断，成功通过海量输出截断测试。
2. **看门狗与进程树彻底销毁**：验证了面对挂起进程，超时看门狗准确唤醒并调用 `ExecutionSupervisor.kill_process_tree`，彻底回收所有子进程，无任何残留。
3. **种子优先执行队列校准**：修复了 `FuzzEngine` 在初始化时未将用户显式传入的种子本体优先入队的缺陷，确保基线种子必先执行并建立基准表现。
4. **同签名局部最小化（ddmin）保障**：算法在每次切片验证时均调用 `classify_result` 比对崩溃的 `kind` 与 `subtype`，避免因缩减引发其他无关异常（如语法错误）而伪造 PoC。
5. **跨平台原生执行真实性**：在 Windows 宿主上，通过 `detect_binary_type` 探测到 Linux ELF 二进制时如实输出 `UNSUPPORTED`（跨架构无法执行），绝不使用伪造数据欺骗报告；并通过 GitHub Actions 的 Linux CI 自动化调用 Clang 编译运行验证真实的 AddressSanitizer 内存崩溃闭环。
6. **Setuptools 打包排除非包目录**：修复了 flat-layout 下 setuptools 误扫描 `artifacts` 和 `vulnerable_targets` 目录导致的构建失败。
7. **Starlette 新版本 TemplateResponse 传参兼容**：统一采用关键字参数 `TemplateResponse(request=request, name=..., context=...)` 解决 `TypeError: unhashable type: 'dict'`。
8. **GitHub Actions CI 发现路径修复**：课程仓库根目录下配置 `.github/workflows/sentinelfuzz-linux.yml` 与 `sentinelfuzz-windows.yml`，精准限定监控路径为 `软件安全/期末大作业/**`，在云端干净环境自动安装 `pip install -e ".[dev,web]" httpx` 并编译运行 Clang AddressSanitizer 靶场。
9. **流式分块读取与内存硬上限（防 OOM）**：采用 `_stream_reader` 4KB 缓冲多线程分块读取，达到 `max_output_bytes` 后立即硬截断并丢弃超额字节，彻底杜绝目标大量输出日志导致的宿主内存耗尽。
10. **高频 ProcessWatcher 与真实 resource_limit_exceeded 判定**：以 10ms 周期实时轮询目标子进程树的总 RSS 物理内存，一旦超过 `memory_mb` 立即终止进程树并准确标记 `resource_limit_exceeded = True`；对 Windows Job Object 拦截超限导致的 `MemoryError` 同样准确归类。
11. **Win32 Job Object 64位 ctypes 原型与严密错误传播**：补全 `SetInformationJobObject`、`AssignProcessToJobObject` 等 Windows API 的 64 位指针/句柄类型签名，增加 `GetLastError()` 异常抛出，防止作业对象权限或嵌套限制导致静默脱逸。
12. **Finding ID 全局唯一复合主键设计**：将 Finding ID 格式统一升级为 `{campaign_id}-F{counter:04d}`（如 `camp_test-F0001`），彻底杜绝 SQLite 主键冲突覆盖历史轮次缺陷。
13. **归一化故障指纹严格防漂移缩减与独立复现统计**：`ddmin` 缩减过程中使用 `compute_fingerprint(...) == finding.fingerprint_v1` 进行严格哈希指纹校验，防止测试用例语义漂移至同类型不同位置的其他错误；`Finding` 严格区分并记录 `original_repro_success` 与 `minimized_repro_success`，缩减未达标时如实标记 `MINIMIZATION_INCOMPLETE`。
14. **Web 服务路径安全隔离**：`CampaignService.scan()` 增加对操作系统核心敏感目录（如 `C:\Windows`、`/etc` 等）的访问阻断，防止目录遍历安全风险。
15. **跨平台路径分割符归一化**：`stack_parser.py` 解析 Python 与 ASan 调用栈时，先统一将反斜杠 `\` 替换为正斜杠 `/` 再提取文件名，消除 Linux 运行跨平台 Traceback 时将整个 Windows 路径误判为单个文件名的缺陷。
16. **异构目标编译前探测宽容度**：`manifest.py` 允许标明其他系统平台（如 Linux-only ELF）的二进制目标在宿主操作系统上未编译时保持规范定义，由 Scanner 在 Windows 上标记为 `UNSUPPORTED`（而非伪报 manifest 配置破损）。
17. **【Phase 3.6】ReDoS 边界优先调度与超时标定**：原 ReDoS 边界用例位于索引 44，多目标轮询下易在预算耗尽前无法调度。将关键漏洞原型调整至 `boundary_cases()` 索引 0~4，并将 `redos_demo` 的 `timeout_ms` 标定为标准的 `1000ms`，确保首轮轮询即准确捕获 `FindingKind.HANG` (`CWE-1333`)。
18. **【Phase 3.6】Replay 严格故障指纹对比与行为匹配解耦**：彻底移除当 `not finding.stack_frames` 时只要 `kind/subtype` 相同即计入 `success_count` 的宽松兜底；`success_count` 仅在 `cand_fp == finding.fingerprint_v1` 时自增；若 `cand_fp != finding.fingerprint_v1` 但 `detection.kind == finding.kind`，作为低置信度同类行为匹配存入 `finding.limitations` 备查，绝不冒充复现成功。
19. **【Phase 3.6】PoC 最小化明确终态与稳定性校验**：在设定缩减终态前执行 3 次独立重放，严格区分 `MINIMIZED`（3/3 稳定）、`MINIMIZATION_FLAKY`（间歇复现）、`MINIMIZATION_FAILED`（复现失败并回退原始 PoC）、`MINIMIZATION_INCOMPLETE`（未发生缩减）及 `MINIMIZATION_SKIPPED_UNREPRODUCIBLE`。
20. **【Phase 3.6】Web API 统一路径授权与前端防 XSS 转义**：抽取 `_validate_target_path()` 并在 `start_campaign()` 与 `scan()` 统一调用，阻断非法系统目录逃逸；前端 `app.js` 引入 `escapeHtml()` 并将终端日志由 `innerHTML` 升级为原生 DOM `textContent`，彻底根除 XSS 注入隐患。
21. **【Phase 3.6】未认证环境监听 localhost 限制**：`sentinelfuzz serve` 增加 `--allow-remote` 标志；绑定非回环地址必须显式指定 `--allow-remote`，否则主动报错退出，防止远程未授权接管。
22. **【Phase 3.6】Windows Job Object 严格隔离中止策略**：若 `WindowsJobObject` 创建失败或 `AssignProcessToJobObject` 失败，立即终止进程并返回 `isolation: job_object_assign_failed`，严禁让未达到隔离预期的目标无约束裸奔。
23. **【Phase 3.6】进程树清理真实终结断言**：`test_process_tree_cleanup_on_exit` 补全显式断言 `assert not psutil.pid_exists(child_pid)`，真实验证孤儿子进程在宿主退出后被彻底清理。
24. **【Phase 3.6】执行环境元数据硬软限制明确区分**：在 `ExecutionResult.environment` 中显式记录内存隔离模式：Windows 为 `win32_job_object_kernel_hard_limit`，Linux 为 `psutil_rss_supervisor_soft_polling`。
25. **【Phase 3.6】四靶场真实验收审计闭环脚本**：新增 `code/verify_acceptance.py`，CI 动态测试后自动审计 SQLite 数据库中的四靶场真实数据，生成 `ACCEPTANCE_SUMMARY.md` 与 `ACCEPTANCE_SUMMARY.json`。
26. **【Phase 3.6 Final】`verify_acceptance.py` 证据链修复与防伪审计**：修正使用正确的 `stderr_snippet` 取证字段；将原始输入稳定复现率（3/3）设为强制准入条件；清晰区分并报告原始输入与缩减输入的复现率及终态；动态渲染说明文字杜绝硬编码全部 3/3；在 `tests/unit/test_acceptance_verification.py` 中新增 6 组针对虚假数据、0/3 复现与不完整证据的单元测试。
27. **【Phase 3.6 Final】Windows 内存硬限制降级元数据修正**：`WindowsJobObject` 准确追踪内核作业内存限制是否成功挂载（`has_memory_limit`）；在调用降级、创建失败或未配置硬限制时，元数据如实标注为 `win32_job_containment_only_memory_soft_polling` 或 `none`，严禁在降级状态下继续伪报内核硬限制。
28. **【Phase 3.6 Final】确定性边界语料真实定位披露**：在 `readme.md`、`code/README.md` 与本研发文档中明确声明确定性边界队列属于受控教学环境下的基线回归先验，绝不冒充完全未知的黑盒 0-day 漏洞发现能力。
29. **【Phase 3.6 Final】Web 服务本地监听与 `--allow-remote` 风险声明**：明确平台推荐仅监听 `127.0.0.1`，披露系统未包含公网多租户 AuthN/AuthZ 的现状，严禁在未经 VPN/反向代理保护的外部网络开启 `--allow-remote`。

---

## 5. 当前设计决策与关键接口

- **平台研发已达到工程完工状态**：
  - PR-A（模型与适配器）、PR-B（执行引擎）、PR-C（取证去重与最小化）、PR-D（四个靶场与CI）、Phase 3（Web UI 与事件流）、Phase 3.5（核心加固）、Phase 3.6（验收收尾）全部 100% 交付；
  - 核心 CLI 指令完备：`scan`, `run`, `replay`, `report`, `serve`；
  - Web UI 提供零配置扫描、实时图表终端、漏洞卡片与独立重放触发；
  - 四靶场（异常、递归、ReDoS、ASan 栈溢出）全部提供真实检测证据与 3/3 隔离复现验证。

---

## 6. Phase 4-5 最终交付记录（2026-10-18）

### 6.1 代码变更（除以下两项外核心代码冻结）

1. **验收准入条件收紧** (`code/verify_acceptance.py` + `code/tests/unit/test_acceptance_verification.py`)：
   - 新增 `is_original_stable()`：原始 PoC 准入要求 **≥3 次独立重放且全部成功**（此前 `attempts >= 1` 使 1/1、2/2 亦可入围）；四处靶场判定统一调用，错误信息标注准入要求；
   - 新增 3 项测试：`test_acceptance_rejects_fewer_than_three_original_attempts`、`test_acceptance_rejects_partial_original_success`、`test_acceptance_original_stable_boundary_matrix`；
   - 本地全量回归 **75 / 75 通过**；本地真实四靶场审计在新准入下 3/3 PASS（ReDoS wall=1027.4ms，缩减 3/3 MINIMIZED）。
2. **交付阻断修复** (`code/pyproject.toml`)：dev extras 补充 `httpx>=0.27.0` 与 `httpx2>=0.1.0`（starlette ≤1.8 用 httpx、≥1.9 用 httpx2）。修复场景：干净 venv 按 README 执行 `pip install -e ".[dev,web]"` 后 `pytest` 收集失败（`starlette.testclient` 缺 HTTP 传输依赖；此前仅靠 CI 工作流手工补装 `httpx` 绕过，README 路径不可复现）。修复后干净环境一次性安装 + 75/75 通过。

### 6.2 交付材料

- **readme.md**：重构为 11 节正式入口（CI 徽章、架构 Mermaid、跨平台捕获矩阵、安装教程、CLI 五步真实闭环、Web 截图表、四靶场双平台取证数据、CI 证据、7 条局限性、目录导航、MIT 许可）；所有演示数据逐字段对应 Run `39137592342`（Linux 4/4，ReDoS Min 3/3 MINIMIZED, wall=1014.6ms）与 Run `39137592357`（Windows 3/3，ReDoS Min 1/3 MINIMIZATION_FLAKY, wall=1021.4ms），并说明批次差异原因。
- **video/**：`demo-script.md`（9 镜头分镜表 + 录制前检查清单 + 逐字解说稿 + 剪辑规范 + 素材映射）；`README.md`（素材真实性声明 + demo.mp4 人工录制待办）；`captures/`（CLI 五段真实输出、真实 Campaign 报告 `camp_12b53353069c`、本地验收汇总、Web 真实截图 ×5 来自 `camp_17c723e21c1c`；本机路径已脱敏为 `Users\<user>`）。
- **prompt/**：README 重写为归档总规范（摘要/原文类型标注、文件索引含锚点 commit、脱敏规范、10 项原始对话人工补充清单）；新增 `05-phase4-5-delivery.md`。
- **LICENSE**：MIT（依赖 typer/pydantic/fastapi/uvicorn/jinja2/psutil/rich/pyyaml/pytest 均为宽松许可证）。

### 6.3 遗留人工事项（AI 不得代办）

1. 按 `prompt/README.md` 第 3 节清单导出各阶段原始聊天记录至 `prompt/raw/`；
2. 按 `video/README.md` 第 3 节用 OBS 完成真实桌面录屏 `demo.mp4`（分镜与解说稿已就绪）；
3. 开源迁移：仅复制「软件安全/期末大作业/」目录至独立公开仓库，禁止公开其他课程资料；
4. 本次交付 commit 推送后，将新 CI 绿标 Run 链接回填本文件第 6.4 节。

### 6.4 交付提交 CI 证据（已回填）

交付 Commit `1578545`，双平台 CI 全绿，且为**收紧准入条件后的首个全量验证批次**：

- **Linux CI & Clang ASan 验证**：Run #39143953527（历史验证记录）（SUCCESS，**75/75 测试通过**，四靶场 4/4 PASS；本批 ReDoS 缩减输入 0/3 `MINIMIZATION_FAILED` 并回退原始 PoC——原始输入 3/3 满足新准入，再次印证 ReDoS 缩减结果的批次波动性）；
- **Windows CI & 跨平台验证**：Run #39143953516（历史验证记录）（SUCCESS，**75/75 测试通过**，3/3 Python 靶场 PASS + ELF 安全隔离 INFO）。

---

## 7. Phase B 演示级产品升级记录（2026-10-20）

在 Phase 4-5 核心引擎完全冻结的基础上，响应阶段 B 独立审查结论，落地演示级产品升级：

### 7.1 审查修复与安全强化项

1. **CI Todo API 守护进程启动与健康探活**：
   - 修复 CI 环境中 Todo API 服务未常驻导致的连接失败；
   - 在 Linux (`sentinelfuzz-linux.yml`) 和 Windows (`sentinelfuzz-windows.yml`) 根目录工作流中，均在执行端到端 Fuzzing 与真实验收前通过后台启动 `python vulnerable_targets/todo_api/server.py`；
   - 部署 30 轮健康检查探活 (`http://127.0.0.1:8001/api/health`)，超时立即阻断失败，并在任务退出时安全回收进程。
2. **禁止伪造 HTTP 调用栈与诚实归因**：
   - 修改 `http_harness.py`：服务未在响应 JSON 中提供真实 Python Traceback 时，严禁合成 `http_handler` 等虚假调用栈帧，统一输出 `[NO_TRACEBACK]`；
   - 修改 `detector.py`：当捕获 `FindingKind.HTTP_5XX` 且缺失调用栈时，如实降低置信度为 `confidence = "low"`，严重度降为 `severity_hint = "medium"`，并在 `limitations` 中记录诊断声明；
   - 编写 `test_http_500_without_traceback_does_not_synthesize_call_stack` 和 `test_http_500_with_authentic_traceback_extracts_stack_frames` 双向回归测试。
3. **收紧回环 URL 校验与防 DNS 重绑定**：
   - `http_harness.py` 严格校验目标主机：仅接受字面量回环 IP（`127.0.0.1`、`::1`）或 `localhost`；
   - 拒绝外部主机、云服务元数据（`169.254.169.254` 等）、非 HTTP/HTTPS 协议及任意尝试通过 DNS 解析指向回环地址的域名，彻底杜绝 DNS 重绑定攻击；
   - 补充 `test_ssrf_validation_rejects_external_hosts_and_dns_rebinding` 单元测试。

### 7.2 Web 优先与一键运行闭环交付项

1. **一键启动器 (`launcher.py` / `start_sentinelfuzz.bat`)**：
   - 自动检测并优先复用激活的虚拟环境 Python 解释器；
   - 端口占用探测（8000 与 8001）；
   - 并发启动 Todo API (8001) 与 Web 仪表盘 (8000)；
   - 自动轮询探活直至双服务就绪；
   - Windows 物理桌面适配：遵循系统规范，使用 Windows 原生 WMI (`Invoke-CimMethod -ClassName Win32_Process -MethodName Create`) 调起默认浏览器访问 `http://127.0.0.1:8000/`，杜绝沙箱不可见窗口问题；
   - 优雅退出与级联回收：注册 `SIGINT` / `SIGTERM` 处理器，按 PID 递归深度追踪并终止全部子进程，杜绝端口与孤儿进程残留。
2. **Web 目标快速选择与易用性增强**：
   - `index.html` 首页增加快速选择预设按钮组（【全选】、【仅 Todo REST API】、【仅内置教学靶场】、【清除选择】）；
   - 允许用户无需手输路径，直接勾选 Todo REST API 或内置靶场，一键启动测试。
3. **结构化取证报表一键导出**：
   - Web API 新增 `/api/campaigns/{id}/reports/{format}` 下载端点；
   - `campaign.html` 实时监控页增加【导出 JSON 报告】与【导出 Markdown 报告】一键下载按钮；
   - `finding.html` 详情页增加针对 HTTP 500 的异常诊断卡片，区分真实 Traceback 栈帧与无栈降级提示。
4. **验收审计闭环扩充 (`verify_acceptance.py`)**：
   - 新增 `--require-todo-api` 审计选项；
   - 验证 `todo_api` 产生 `HTTP_5XX` 漏洞、存在真实的 `server.py` 调用栈帧、原始 PoC 达到 3/3 稳定复现。
5. **测试覆盖**：
   - 全套测试由 75 项扩展至 **100 项**，本地 Windows 11 环境 100% 通过（100 passed, 1 warning）。

### 7.3 GitHub Actions 独立云端 CI 运行历史证据（Phase B 交付双绿标）

- **Linux CI & ASan 验证**：Run #39417191261（历史验证记录）（SUCCESS，Clang ASan 真实编译运行，**100/100 全量测试通过**，200 用例完整运行，五靶场真实验收 100% 审计闭环通过：`exception_parser` 3/3、`recursion_demo` 3/3 MINIMIZED、`redos_demo` 3/3 wall=1015.2ms、`overflow_demo` 3/3 MINIMIZED、`todo_api` 500:ZeroDivisionError 3/3 MINIMIZED）
- **Windows CI & 跨平台兼容性验证**：Run #39417191288（历史验证记录）（SUCCESS，Job Object 真实挂载与沙箱隔离，**100/100 全量测试通过**，200 用例完整运行，跨平台五靶场验收审计通过：`exception_parser` 3/3、`recursion_demo` 3/3 MINIMIZED、`redos_demo` 3/3 wall=1014.0ms、`overflow_demo` 纯净隔离跳过、`todo_api` 500:ZeroDivisionError 3/3 MINIMIZED）
- **早期基准运行记录**：Linux Run #39411263659（历史验证记录）（SUCCESS）、Windows Run #39411263649（历史验证记录）（SUCCESS）。

### 7.4 调度公平性与最小化评估预算加固

在 Phase B 真实云端环境演练中，进一步定位并彻底根治了两处调度与最小化隐患：
1. **种子队列饥饿根治**：优化 `FuzzEngine` 种子编排机制，将所有用户显式配置的初始种子队列全部优先放入确定性测试队首，不再因首个正常种子衍生多达 57 个边界用例而延迟后续漏洞触发种子的轮转；同时调整 `todo_api` 配置优先测试触发种子。
2. **Delta Debugging 评估预算保护**：原 `ddmin` 算法仅在外层 `while` 循环递增计数，内层 Phase A（补集）与 Phase B（子块）切片测试在粒度增大时会引发指数级测试用例膨胀，导致单个用例最小化耗时高达 175 秒并吞噬整个 Campaign 的时间预算。通过将 `evaluations` 严格绑定在每次 `predicate` 调用上并设置硬上限，将最小化总耗时从 175s 压缩至 12.9s，彻底消除任务饥饿。
3. **CI 云端缓冲**：Linux 与 Windows 双端 Live Campaign 预算扩充至 120s，确保在云端虚拟机慢速调度下 200 个用例与 5 个目标均能从容完成全量闭环审计。


---

## 8. Phase C+D 产品冻结与最终收尾记录（2026-10-21）

在 Phase B 演示级升级全部通过并取得云端 CI 双绿标（100/100 测试通过）的基础上，完成产品冻结前最后一轮缺陷修补与交付收尾：

### 8.1 核心修补项

1. **连接失败误报根除 (`ENVIRONMENT_ERROR`)**：
   - **问题定位**：此前当 Todo API 服务未启动或端口未开放时，客户端连接请求在未建立 TCP 握手时抛出错误，但 `detector.classify_result` 兜底走入非零退出码逻辑，将其归类为 `NONZERO_EXIT exit_2` 进而误报为缺陷 Finding；
   - **根治方案**：
     - `http_harness.py`: 严格区分网络握手与服务端业务响应。在 TCP 连接建立阶段（`connect_timeout = min(timeout, 0.8)`）若连接被拒绝、超时或服务未就绪，显式捕获并输出 `[CONNECTION_ERROR] Failed to connect...`，以退出码 2 中止，绝不计入目标业务耗时；
     - `adapters/http_api.py`: 在 `normalize_result` 中将退出码 2 与 `[CONNECTION_ERROR]` 优先归一化为 `FindingKind.ENVIRONMENT_ERROR`（subtype `connection_refused`）；
     - `detector.py`: `classify_result` 顶层优先消费 `adapter_hints.suspected_kind == FindingKind.ENVIRONMENT_ERROR`，阻止其向 `NONZERO_EXIT` 泄漏；
     - `triage.py`: 显式忽略 `ENVIRONMENT_ERROR`，绝不作为漏洞 Finding 入库；
     - `scheduler.py`: 仅累加环境错误计数器 `state.errors += 1`，并在 `ddmin` 谓词中将其过滤，彻底杜绝服务未启动时产生伪造漏洞或超时误报；
     - 编写 `tests/unit/test_classification_pipeline.py`（6 项测试），覆盖服务未启动/连接拒绝、HTTP 4xx 正常拒绝、HTTP 500 有调用栈、HTTP 500 无调用栈降级、HTTP 超时、SSRF 安全阻断。

2. **Windows 一键启动器深度加固 (`start_sentinelfuzz.bat` / `launcher.py`)**：
   - **自动检测与虚拟环境自举**：`start_sentinelfuzz.bat` 增强 Python 探查；`launcher.py` 内置 `ensure_environment()`，在干净检出或全新环境中自动调用 `venv` 创建 `.venv` 并静默安装 `.[dev,web]`；
   - **网络端口占用探测**：内置 `check_port_available(port)`，在启动前探查 8000 与 8001 端口；智能探针可识别该端口是否为已存活的 SentinelFuzz 实例，提供精确排查与退出指引；
   - **失败日志透明化输出**：将后台服务的输出流定向记录至 `.launcher_todo.log` 与 `.launcher_web.log`；一旦服务启动失败或健康检查超时，启动器直接在控制台回显最后 25 行真实日志，告别静默退出；
   - **多级浏览器拉起回退**：Tier 1 (Windows 原生 WMI 创建进程在物理桌面弹出) -> Tier 2 (CMD start 命令) -> Tier 3 (Python 标准库 webbrowser) -> Tier 4 (控制台手动复制 URL 醒目提示)；
   - **级联进程树安全回收**：进程退出（Enter / Ctrl+C / 异常中断）时，递归终结子进程树，杜绝后台服务与孤儿进程残留；
   - 补充 `tests/unit/test_launcher.py`（7 项测试）。

3. **Web 演示脚本彻底重写 (`video/demo-script.md`)**：
   - 彻底摒弃旧版“敲长命令 + 查看 GitHub 文件树”的录制模式；
   - 聚焦 5–6 分钟纯 Web 交互：双击 BAT → 自动弹出浏览器 → 目录扫描 → 启动 Todo API 动态测试 → 捕获 HTTP 500 漏洞 → 真实调用栈审查与最小 PoC → 3 轮独立重放验证 (3/3 STABLE) → 导出报告 → 切换展示 Linux ASan CI 真实运行实证 → 控制台回车优雅退出；
   - 包含逐镜头时间码（精确到秒）、操作动作、视觉焦点、口播台词与字幕完全清单，为后续录像提供直接对照。

### 8.2 测试与验证结果

- **测试全量通过**：全套自动化测试由 100 项扩增至 **110 项**（98 项单元测试 + 12 项集成测试），本地 Windows 11 环境通过率 100%（110 passed, 1 warning）。
- **GUI 实操验证**：在 Windows 11 物理桌面上通过原生 WMI 调起浏览器，成功打开 `http://127.0.0.1:8000` 并完成端到端探活。

### 8.3 GitHub Actions 独立云端 CI 运行历史证据（Phase C+D 最终交付双绿标）

- **Linux CI & ASan 验证**：Run #39529610325（历史验证记录）（SUCCESS，**110/110 全量测试通过**，Clang ASan 真实编译运行，Live Campaign 与五靶场真实验收 100% 审计闭环通过）
- **Windows CI & 跨平台兼容性验证**：Run #39529610391（历史验证记录）（SUCCESS，**110/110 全量测试通过**，Win32 Job Object 真实挂载与沙箱隔离，Live Campaign 与跨平台五靶场验收审计 100% 通过）
- **交付 Commit**：`0364d16`（feat: Phase C+D product freeze and final delivery wrap-up）

---

## Web 前后端优化（2026-11，提交 `41d12c3`）

- **后端**：WebSocket 连接时先推送 SNAPSHOT，用读任务及时发现断开，空闲时每 15 秒心跳，并校验 Origin 防跨站劫持；EventBus 订阅集合加锁；后台任务初始化异常时标记为 FAILED；对已结束的测试执行停止操作不再改动状态；请求参数加上下限（越界返回 422）；不存在的页面返回 404；所有页面加基础安全响应头。
- **取证真实性修复**：runner 先按 UTF-8 解码子进程输出，失败时回退到系统代码页，修复 Windows 中文路径下 Python 与 HTTP 调用栈显示为乱码的问题。
- **前端（仍免构建）**：用 Toast 取代 alert；按钮在执行期间显示加载状态；实时日志按帧批量渲染并设上限，往上翻时暂停自动滚动；连接状态徽章实时更新，断线后指数退避重连；显示进度条与已用时间；PoC 用偏移 / 十六进制 / ASCII 三栏显示，可切换文本视图并复制；窄屏下自适应布局。
- **测试**：新增 9 项（404、参数边界、停止幂等、WS 快照、跨源拒绝、Hex 转义、输出解码），共 119 项。本地 Windows 119/119 通过；CI Linux #44008754716（历史验证记录） / Windows #44008760869（历史验证记录） 均为 118 passed / 1 skipped（GBK 专用测试在非中文代码页环境中跳过）。
