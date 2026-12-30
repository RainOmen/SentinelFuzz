# 软件运行演示

- **[观看或下载 4 分钟演示视频](demo.mp4)** — MP4，1920×1080，中文 AI 萌系旁白与同步字幕。
- [下载字幕（SRT）](subtitles.srt)。
- [结束任务截图](captures/web-03-campaign-findings.png) · [现场重放截图](captures/web-05-replay.png) · [Linux 验收日志摘录](captures/linux-acceptance.png)。

录像展示：启动 → 扫描示例目标 → 真实 30 秒模糊测试 → 查看崩溃证据 → 现场重放 → 导出 → Linux 原生 C 目标验收。平台画面来自实际独立录制环境，Linux 部分为既有真实验收日志的排版摘录，而非 GitHub 页面录屏。旁白是在实际录像完成后合成的。

Windows 演示任务编号 `camp_91a5c55b4010`：40 个执行用例、7 种唯一发现、1 次超时，重放与缩减耗时 24.6 秒。Todo API 的首个发现从 68 字节缩减至 59 字节，原始和缩减输入均 3/3 重放成功，并在页面现场复现 3/3。Linux 日志记录了 ASan stack-buffer-overflow 的原始与缩减输入各 3/3 复现。
