# 持续集成

- `linux.yml`：安装依赖、编译 Clang ASan 教学目标、运行 pytest、执行真实模糊测试与取证验收。
- `windows.yml`：安装依赖、运行 pytest、执行跨平台真实模糊测试与取证验收。

两套工作流在 main 分支推送时自动运行。此独立仓库的实际结果见 [Actions](https://github.com/RainOmen/SentinelFuzz/actions)。
