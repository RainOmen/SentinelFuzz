# code/

安装和使用方法见 [项目说明](../readme.md)。

| 模块 | 职责 |
|---|---|
| `sentinelfuzz/scanner.py`、`adapters/` | 识别目标，解析 `fuzz-target.yaml` |
| `sentinelfuzz/corpus.py`、`mutators.py`、`fuzzer.py` | 种子管理和输入生成 |
| `sentinelfuzz/runner.py`、`monitor.py`、`win32_job.py` | 隔离执行、超时和资源限制 |
| `sentinelfuzz/detector.py`、`stack_parser.py`、`triage.py` | 判定崩溃、解析调用栈、指纹去重 |
| `sentinelfuzz/replay.py`、`minimizer.py` | 重放验证和 ddmin 缩减 |
| `sentinelfuzz/scheduler.py` | 预算控制，串起整个流程 |
| `sentinelfuzz/storage.py`、`reporter.py` | 证据存储和报告导出 |
| `sentinelfuzz/web/` | 网页、REST API 和实时推送，无前端构建步骤 |
| `launcher.py` | 一键启动示例接口和网页 |
| `verify_acceptance.py` | 核验数据库里的发现是否来自真实执行且稳定复现 |
| `vulnerable_targets/` | 故意带缺陷的教学目标 |
| `tests/` | 单元测试和集成测试 |

运行数据保存在 `artifacts/`，不会提交到 git。删除该目录即可清空历史任务。
