# SentinelFuzz

[![Linux CI](https://github.com/RainOmen/SentinelFuzz/actions/workflows/linux.yml/badge.svg)](https://github.com/RainOmen/SentinelFuzz/actions/workflows/linux.yml) [![Windows CI](https://github.com/RainOmen/SentinelFuzz/actions/workflows/windows.yml/badge.svg)](https://github.com/RainOmen/SentinelFuzz/actions/workflows/windows.yml)

给它一个装着待测软件的目录，它会真实运行这些程序，找出会让程序崩溃的输入，并把每个崩溃整理成可以重放的证据。

《软件安全》课程期末大作业。支持 Python 脚本、C/C++ 原生程序和本地 HTTP 接口。

![任务页面：时间线上的编号对应下方的每条发现](video/captures/web-03-campaign-findings.png)

## 课程提交材料

| 材料 | 入口 |
|---|---|
| 运行演示（4 分钟，1080p，有字幕和 AI 旁白） | [视频 MP4](video/demo.mp4) · [直接下载](https://github.com/RainOmen/SentinelFuzz/raw/refs/heads/main/video/demo.mp4) · [演示说明](video/README.md) |
| AI 对话记录（公开脱敏版） | [方案讨论 A（56 页）](prompt/AI-dialogue-A.pdf) · [实现协作 B（22 页）](prompt/AI-dialogue-B.pdf) · [记录说明](prompt/README.md) |
| 项目架构与研发 | [总体架构与研发规划书](docs/软件测试平台总体架构与研发规划书.md) · [研发状态与历史验证记录](docs/IMPLEMENTATION_STATUS.md) |
| 完整源代码、测试与示例 | [code/](code/) · [GitHub Actions](https://github.com/RainOmen/SentinelFuzz/actions) |

## 快速开始

需要 Python 3.10 到 3.12。

**Windows**：双击 `start_sentinelfuzz.bat`。第一次运行会自动创建虚拟环境并安装依赖，需要联网，大约几分钟，之后会直接启动并打开 <http://127.0.0.1:8000>。回到启动窗口按 Enter 即可关闭全部服务。

**Linux 或手动安装**：

```bash
cd code
python -m venv .venv
source .venv/bin/activate          # Windows PowerShell 用 .venv\Scripts\Activate.ps1
pip install -e ".[dev,web]"
python launcher.py
```

打开网页后：

1. 首页已经填好示例目录 `vulnerable_targets` 并完成扫描，勾选要测的目标。
2. 设好时间预算，点「开始测试」。
3. 在任务页面看实时进度。每发现一种新的崩溃，时间线上就多一个黄色编号；黄色时段表示正在重放和缩减它。
4. 点开任意一条发现，查看调用栈、触发输入和原始输出，点「重放 3 次」当场验证。
5. 用「导出 Markdown」或「导出 JSON」保存报告。

## 它怎么工作

```mermaid
flowchart LR
    A[扫描目录] --> B[生成输入] --> C[隔离执行] --> D[判定崩溃] --> E[指纹去重]
    E --> F[重放 3 次] --> G[缩减输入] --> H[再重放 3 次] --> I[证据与报告]
    E -->|已经见过| B
```

| 步骤 | 做法 |
|---|---|
| 扫描 | 只读取文件特征和 `fuzz-target.yaml`，不执行目标。当前系统跑不了的目标会标为不支持 |
| 生成输入 | 先跑固定的边界用例，再对种子做位翻转、算术增减、块增删和拼接。相同随机种子得到相同序列 |
| 隔离执行 | 不经过 shell。Windows 用 Job Object，Linux 用 psutil 监督进程树，并限制时间、内存和输出大小 |
| 判定崩溃 | 依次识别 Sanitizer 报告、原生异常或信号、Python 异常、HTTP 5xx、超时。单纯的非零退出不算漏洞 |
| 去重 | 对归一化后的调用栈取 SHA-256，同一指纹只保留一条，累计触发次数 |
| 重放与缩减 | 原始输入重放 3 次，稳定后用 ddmin 缩减，缩减结果必须仍触发同一指纹 |
| 存证 | 元数据存入 SQLite，触发输入按 SHA-256 命名保存 |

![发现页面：取证过程、出错的代码行，以及缩减时删掉的字符](video/captures/web-04-finding-detail.png)

发现页面默认只显示目标自己的代码，框架内部的栈帧可以展开。触发输入里划掉的字符，是缩减时删去后仍会触发同一崩溃的部分。

## 示例目标与实测结果

`code/vulnerable_targets/` 里有五个**故意写出缺陷**的教学程序，请勿部署到公网。

当前演示来自 Windows 11 上的一次真实运行（2026-12-29，任务 `camp_91a5c55b4010`，预算 30 秒，种子 42），统计如下：

| 指标 | 实测值 |
|---|---:|
| 执行用例 | 40 |
| 唯一发现 | 7 |
| 超时 | 1 |
| 重放与缩减开销 | 24.6 秒 |
| 首个发现（Todo API 除零错误）输入大小 | 68 → 59 字节 |
| 首个发现原始、缩减输入重放 | 各 3/3 |
| 页面现场重放 | 3/3（0.6 秒） |

发现包括 HTTP 500（除零错误、属性错误）、Python ZeroDivisionError、ValueError、KeyError、RecursionError 与正则表达式回溯导致的超时。见 [现场重放截图](video/captures/web-05-replay.png)。

第五个目标 `overflow_demo` 是 C 程序，只能在 Linux 上用 Clang AddressSanitizer 编译运行。它的栈缓冲区溢出由 Linux CI 验证，见 [Linux 验收日志摘录](video/captures/linux-acceptance.png) 和本仓库 [Actions](https://github.com/RainOmen/SentinelFuzz/actions)。在 Linux 本机测试时先编译：

```bash
cd code/vulnerable_targets/native && bash build.sh
```

每次运行的编号、速度和发现顺序都会不同。每秒只有几个用例是正常的，时间主要花在重放和缩减上。

## 测试自己的程序

在目标目录放一个 `fuzz-target.yaml`，写法参考 [示例清单](code/vulnerable_targets/fuzz-target.yaml)，然后在首页填入该目录并扫描。没有清单时，平台会尝试自动识别从标准输入读数据的 Python 脚本。

只测试你自己的或已获得授权的程序。HTTP 目标只允许本机回环地址。

## 命令行

以下命令在 `code/` 目录、激活虚拟环境后执行：

```bash
sentinelfuzz scan vulnerable_targets                 # 扫描
sentinelfuzz run vulnerable_targets --all --budget 60 --seed 42
sentinelfuzz replay <发现编号>                        # 例如 camp_xxxx-F0001
sentinelfuzz report <任务编号> --format json,md
sentinelfuzz serve --open                            # 只启动网页
```

用命令行测试 `todo_api` 前，要先启动它：`python -m vulnerable_targets.todo_api.server`。

## 自动化测试

```bash
cd code
pytest
```

共 136 项。`.github/workflows/` 中的两个工作流会在 Linux 和 Windows 上运行测试、真实模糊测试和取证核验。

## 已知局限

- 固定边界用例是针对常见缺陷和示例目标设计的。示例目标全部检出，不代表能发现未知软件里的任意漏洞。
- 没有覆盖率反馈，属于黑盒变异测试。
- CWE 只是根据崩溃特征给出的候选分类，不能证明可被利用。
- 缩减结果是局部最小，不保证全局最小。超时类崩溃能否复现还与机器速度有关。
- 进程隔离用来防止失控的教学程序，不能当作运行恶意样本的安全沙箱。
- 网页没有登录功能，默认只监听 `127.0.0.1`。不要暴露到公网。

## 目录

| 路径 | 内容 |
|---|---|
| `code/` | 平台源码、示例目标、测试和启动器 |
| `video/` | 运行录像、字幕、截图与演示说明 |
| `prompt/` | 与 AI 协作开发的两份公开脱敏 PDF |
| `docs/` | 架构规划与研发状态 |
| `.github/workflows/` | Linux / Windows 自动测试与验收 |

## 许可证与参考

[MIT License](LICENSE)

- [The Fuzzing Book: Mutation-Based Fuzzing](https://www.fuzzingbook.org/html/MutationFuzzer.html)
- [Clang AddressSanitizer](https://clang.llvm.org/docs/AddressSanitizer.html)
- [Microsoft Job Objects](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects)
- Zeller & Hildebrandt, *Simplifying and Isolating Failure-Inducing Input*, 2002
