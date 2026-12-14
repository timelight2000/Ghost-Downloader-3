<h4 align="right">
  简体中文 | <a href="README.md">English</a>
</h4>

> [!NOTE]
> **本项目是社区 fork**，基于 [XiaoYouChR/Ghost-Downloader-3](https://github.com/XiaoYouChR/Ghost-Downloader-3) v4.6.6（分叉于 2026-12-14），由 [timelight2000](https://github.com/timelight2000) 维护。本仓库是原项目的修改版，遵循 GPL v3 许可证，不再与上游仓库保持同步。

<!-- PROJECT LOGO -->
<div align="center">

![Banner](.github/assets/banner.webp)

## 下载器的集大成者

[![Forks][forks-shield]][forks-url]
[![Stargazers][stars-shield]][stars-url]
[![Issues][issues-shield]][issues-url]
[![Release][release-shield]][release-url]
[![Downloads][downloads-shield]][release-url]

##### [使用文档](https://gd.xychr.com/zh/docs/) · [观看视频](https://www.bilibili.com/video/BV14WHT6xEXg) · [Bug 报告](https://github.com/timelight2000/Ghost-Downloader-3/issues/new?template=bug_report.yml) · [功能需求](https://github.com/timelight2000/Ghost-Downloader-3/issues/new?template=feature_request.yml)

</div>

<!-- FEATURES -->
## 功能特性

* **快在刀刃。** 好网快是本分，烂网快才是本事。智能分块无需合并文件，自动适配带宽。真实浏览器 TLS 指纹，不触发风控。
* **合而不同。** 集大成，而不失其专。`HTTP`、`磁力/BT`、`FTP`、`M3U8`、`MPEG-DASH`、`eD2k` 全协议通吃。`YouTube` 与 `Bilibili` 框选片段、任意画质与字幕、播放列表与合集分 P。`GitHub` 与 `HuggingFace` 镜像加速。
* **一触即发。** 下载按钮跟随视频画面，任意画质随心选。扩展窗口列出页面上所有媒体，在扩展中点一下，或者仅是照常下载，桌面端无缝接管。链接不用复制，而且带着验证状态。
* **始终如一。** 细节见真章。同一个软件，三个系统，体验处处原生。
* **尽在掌控。** 游刃有余。兼容 `aria2` RPC API，第三方工具直接推送。下载途中改链接、改请求头、改代理，进度不丢失。

<!-- ABOUT THE PROJECT -->
## 关于本项目

始于兴趣，最初是为了帮一位 B 站 UP 主整合资源。如今已覆盖三大平台、支持几乎所有主流下载协议，功能包插件体系也在逐步开放中。

| 平台 | 版本要求 | 架构支持 |
|:--|:--|:--|
| <img src="https://api.iconify.design/mdi/microsoft-windows.svg?color=%238B949E" width="16" height="16"> **Windows** | `10+` | `x86_64` / `arm64` |
| <img src="https://api.iconify.design/mdi/apple.svg?color=%238B949E" width="16" height="16"> **macOS** | `13.0+` | `x86_64` / `arm64` |
| <img src="https://api.iconify.design/mdi/linux.svg?color=%238B949E" width="16" height="16"> **Linux** | `glibc 2.35+` | `x86_64` / `arm64` |

> [!WARNING]
> 由于 Qt `6.6+` 已经不再支持 `不支持 AVX 指令集的 CPU`

> [!TIP]  
> **Arch Linux AUR 支持**：现已可通过社区维护的软件包 `ghost-downloader-bin` 和 `ghost-downloader-git` 进行安装（维护者：[@zxp19821005](https://github.com/zxp19821005)）

<!-- SCREEN SHOTS -->
## 截图

https://github.com/user-attachments/assets/c1e21cdd-4454-4df3-b55a-6bc010709c74

![Demo](https://github.com/user-attachments/assets/6763c9e0-cd5d-450e-80f5-1e22adcff36e)

<!-- COMMAND LINE -->
## 翻译

翻译直接在本仓库中维护（桌面端为 `app/assets/i18n/`，浏览器扩展为 `browser_extension/app/public/_locales/`）。原文为简体中文，未翻译的内容以英文显示。欢迎提交新语言或改进现有翻译的 PR。

## 命令行

在 **设置 -> 命令行工具** 中安装 `ghd` 后即可使用。

| 命令 | 作用 |
|:--|:--|
| `ghd probe <url>` | 预览链接，不添加任务 |
| `ghd add <url>...` | 添加并开始任务 |
| `ghd tasks` | 列出任务 |
| `ghd task <taskId>` | 查看任务详情 |
| `ghd pause <taskId>...` | 暂停任务 |
| `ghd start <taskId>...` | 继续任务 |
| `ghd remove <taskId>...` | 移除任务，并删除未完成的文件 |
| `ghd wait <taskId>...` | 等待任务结束 |

```sh
# 查看种子包含哪些文件
ghd probe "https://example.com/a.torrent"
# 只下载其中第 0、3 个文件，保存到 ./downloads
ghd add "https://example.com/a.torrent" --select 0,3 -o ./downloads
# 等待下载完成
ghd wait tsk_0123
```

<!-- ROADMAP -->
## 计划

- [ ] 面向外部开发者公开插件 API（功能包体系已运作，API 稳定中）
- [ ] 更强大的任务编辑功能（一个任务绑定多个 Sessions 等）

到 [Open issues](https://github.com/timelight2000/Ghost-Downloader-3/issues) 页面查看所有被请求的功能 (以及已知的问题) 。

<!-- SPONSOR -->
## 赞助商

| 标志 | 描述 |
|------|---|
| <a href="https://signpath.org/"><img src="https://signpath.org/assets/favicon-50x50.png" width="50" height="50" alt="SignPath" /></a> | 由 [SignPath.io](https://about.signpath.io/) 提供免费代码签名，由 [SignPath Foundation](https://signpath.org/) 提供证书 |
| <a href="https://i0ntempest.com/"><img src="https://pbs.twimg.com/profile_images/1970235828552265728/tCvxOrZY_400x400.jpg" width="50" height="50" alt="i0ntempest" /></a> | 由 [i0ntempest.com](https://i0ntempest.com/) 提供免费代码签名 |

<!-- CONTRIBUTING -->
## 贡献

贡献让开源社区成为了一个非常适合学习、启发和创新的地方。你所做出的任何贡献都是**受人尊敬**的。

如果你有好的建议，请分支（Fork）本仓库并且创建一个拉取请求（Pull Request）。你也可以简单地创建一个议题（Issue），并且添加标签「Enhancement」。不要忘记给项目点一个 Star！再次感谢！

1. 复刻（Fork）本项目
2. 创建你的 Feature 分支 (git checkout -b feature/AmazingFeature)
3. 提交你的变更 (git commit -m 'Add some AmazingFeature')
4. 推送到该分支 (git push origin feature/AmazingFeature)
5. 创建一个拉取请求（Pull Request）

感谢所有为该项目做出贡献的人！

[![Contributors](http://contrib.nn.ci/api?repo=timelight2000/Ghost-Downloader-3)](https://github.com/timelight2000/Ghost-Downloader-3/graphs/contributors)

## 翻译贡献者

本仓库中的翻译继承自 [Ghost Downloader 社区](https://github.com/XiaoYouChR/Ghost-Downloader-3)，感谢所有翻译者！

<!-- LICENSE -->
## 许可证

根据 GPL v3.0 许可证分发。打开 `LICENSE` 查看更多内容。

Copyright © 2023-2026 XiaoYouChR.
Copyright © 2026 timelight2000（fork 修改部分）。

<!-- CONTACT -->
## 联系

* [GitHub Issues](https://github.com/timelight2000/Ghost-Downloader-3/issues) - 提 Bug 和功能需求的最佳渠道

<!-- ACKNOWLEDGMENTS -->
## 引用

* [aioftp](https://github.com/aio-libs/aioftp) Ftp client/server for asyncio
* [cat-catch](https://github.com/xifangczy/cat-catch) 猫抓 浏览器资源嗅探扩展
* [desktop-notifier](https://github.com/samschott/desktop-notifier) Python library for cross-platform desktop notifications
* [FFmpeg](https://ffmpeg.org/) A complete, cross-platform solution to record, convert and stream audio and video
* [Kelpie](https://github.com/XiaoYouChR/Kelpie) Ghost Downloader 的 eD2k 下载引擎
* [libtorrent](https://github.com/arvidn/libtorrent) An efficient feature complete C++ bittorrent implementation
* [loguru](https://github.com/Delgan/loguru) A library which aims to bring enjoyable logging in Python
* [N_m3u8DL-RE](https://github.com/nilaoda/N_m3u8DL-RE) Cross-platform DASH/HLS/MSS download tool powering Ghost Downloader's M3U8 support
* [Nuitka](https://github.com/Nuitka/Nuitka) The Python compiler
* [PyQt-Fluent-Widgets](https://github.com/zhiyiYo/PyQt-Fluent-Widgets) 强大、可扩展、美观优雅的 Fluent Design 风格组件库
* [PySide6](https://github.com/PySide/pyside-setup) The official Python module
* [QuickJS-NG](https://github.com/quickjs-ng/quickjs) A small and embeddable JavaScript engine
* [uvloop](https://github.com/MagicStack/uvloop) Ultra fast asyncio event loop
* [winloop](https://github.com/Vizonex/Winloop) An alternative to uvloop for Windows
* [wreq](https://github.com/0x676e67/wreq-python) An ergonomic Python HTTP client with TLS fingerprint emulation
* [yt-dlp](https://github.com/yt-dlp/yt-dlp) A feature-rich command-line audio/video downloader

## 致谢

* [@zhiyiYo](https://github.com/zhiyiYo/) 是大佬！为该项目的开发提供了很多帮助！
* [@空糖_SuGar](https://github.com/SuGar0218/) 设计了项目的 Banner！（现版本为基于原设计的 3D 重制）

<!-- MARKDOWN LINKS & IMAGES -->
<!-- https://www.markdownguide.org/basic-syntax/#reference-style-links -->
[forks-shield]: https://img.shields.io/github/forks/timelight2000/Ghost-Downloader-3.svg?style=for-the-badge
[forks-url]: https://github.com/timelight2000/Ghost-Downloader-3/network/members
[stars-shield]: https://img.shields.io/github/stars/timelight2000/Ghost-Downloader-3.svg?style=for-the-badge
[stars-url]: https://github.com/timelight2000/Ghost-Downloader-3/stargazers
[issues-shield]: https://img.shields.io/github/issues/timelight2000/Ghost-Downloader-3.svg?style=for-the-badge
[issues-url]: https://github.com/timelight2000/Ghost-Downloader-3/issues
[release-shield]: https://img.shields.io/github/v/release/timelight2000/Ghost-Downloader-3?style=for-the-badge
[release-url]: https://github.com/timelight2000/Ghost-Downloader-3/releases/latest
[downloads-shield]: https://img.shields.io/github/downloads/timelight2000/Ghost-Downloader-3/total?style=for-the-badge




