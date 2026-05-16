<div align="center">

# 🛡️ DepGuard-CLI

**Lightweight Dependency Package Security Interception Engine**

[简体中文](#简体中文) | [繁體中文](#繁體中文) | [English](#english)

[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-brightgreen.svg)]()
[![Cross Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey.svg)]()

</div>

---

## 简体中文

### 🎉 项目介绍

**DepGuard-CLI** 是一款轻量级的依赖包安全拦截引擎，专为保护开发者免受供应链攻击而设计。在 npm/PyPI 恶意包攻击日益频繁的今天，DepGuard-CLI 能在你安装任何依赖包之前，自动检测潜在的安全威胁。

**解决的核心痛点：**
- 🔴 恶意包投毒攻击频发，开发者难以防范
- 🔤 仿冒包（Typosquatting）层出不穷，肉眼难以识别
- ⏰ 新发布的可疑包缺乏历史数据参考
- 🔐 安装脚本中隐藏的危险命令难以察觉

**自研差异化亮点：**
- **零外部依赖**：纯 Python 实现，无需安装任何第三方库
- **多维安全检测**：威胁数据库 + 包年龄 + 权限分析 + 仿冒检测四重防护
- **OSV 集成**：直连 Google OSV 开源漏洞数据库，实时获取最新威胁情报
- **透明代理模式**：可配置为拦截代理，透明保护所有包安装操作
- **全包管理器支持**：npm、pip、yarn、pnpm、uv 一网打尽

### ✨ 核心特性

| 特性 | 描述 |
|------|------|
| 🚨 **威胁数据库检测** | 对接 OSV Advisory Database，检测已知恶意包和漏洞 |
| 🔤 **仿冒包检测** | 基于 Levenshtein + Jaro-Winkler 算法识别仿冒包名 |
| ⏰ **包年龄分析** | 检测可疑的新发布包（默认 72 小时阈值） |
| 🔐 **权限风险分析** | 扫描安装脚本中的危险命令（eval、exec、网络请求等） |
| 🌐 **透明代理** | HTTP 代理模式，透明拦截所有包管理器请求 |
| 📊 **安全统计** | 扫描历史记录与安全态势统计分析 |
| ⚙️ **灵活配置** | 可自定义阈值、拦截策略、代理端口等 |
| 🚀 **零依赖** | 纯 Python 3.8+，无需安装任何第三方库 |

### 🚀 快速开始

**环境要求：**
- Python 3.8 或更高版本
- 网络连接（用于查询威胁数据库和包注册表）

**安装：**

```bash
# 克隆仓库
git clone https://github.com/gitstq/DepGuard-CLI.git
cd DepGuard-CLI

# 安装（可选，也可直接运行）
pip install -e .
```

**直接运行（无需安装）：**

```bash
# 扫描一个 npm 包
python -m depguard scan lodash

# 扫描一个 PyPI 包
python -m depguard scan requests --registry pypi

# 查看版本
python -m depguard version
```

### 📖 详细使用指南

#### 扫描单个包

```bash
# 扫描 npm 包
python -m depguard scan <包名>
python -m depguard scan express
python -m depguard scan react

# 扫描 PyPI 包
python -m depguard scan <包名> --registry pypi
python -m depguard scan flask --registry pypi
python -m depguard scan numpy --registry pypi
```

#### 启动拦截代理

```bash
# 启动代理服务器（默认端口 8734）
python -m depguard monitor

# 自定义端口
python -m depguard monitor --port 9999

# 配置 npm 使用代理
npm config set proxy http://127.0.0.1:8734
npm config set https-proxy http://127.0.0.1:8734

# 配置 pip 使用代理
pip install --proxy http://127.0.0.1:8734 <包名>
```

#### 查看历史与统计

```bash
# 查看扫描历史（最近 50 条）
python -m depguard history

# 查看更多历史
python -m depguard history --limit 200

# 查看安全统计
python -m depguard stats
```

#### 管理配置

```bash
# 查看当前配置
python -m depguard config

# 编辑配置
python -m depguard config edit

# 重置为默认配置
python -m depguard config reset
```

#### 更新威胁数据库

```bash
# 从 OSV 获取最新的威胁情报
python -m depguard update-db
```

### 💡 设计思路与迭代规划

**设计理念：**
- **零依赖原则**：不引入任何第三方库，确保工具本身不会成为攻击面
- **多层防御**：每个维度独立检测，综合评分，降低漏报率
- **透明安全**：所有检测结果清晰展示，不做静默拦截
- **渐进式防护**：从手动扫描到自动代理，用户自主选择防护级别

**技术选型原因：**
- Python 3.8+：最广泛使用的开发语言，覆盖所有主流操作系统
- OSV API：Google 维护的开源漏洞数据库，数据权威、更新及时
- 内置 http.server：实现代理功能无需额外依赖

**后续迭代计划：**
- [ ] CI/CD 集成（GitHub Actions、GitLab CI）
- [ ] Webhook 通知（Slack、Discord、飞书）
- [ ] 包依赖链深度分析
- [ ] SBOM（软件物料清单）生成
- [ ] 团队共享配置与策略

### 📦 打包与部署指南

```bash
# 使用 pip 安装
pip install git+https://github.com/gitstq/DepGuard-CLI.git

# 或从源码安装
git clone https://github.com/gitstq/DepGuard-CLI.git
cd DepGuard-CLI
pip install -e .

# 运行测试
python -m unittest tests.test_depguard -v
```

### 🤝 贡献指南

欢迎贡献！请阅读 [CONTRIBUTING.md](CONTRIBUTING.md) 了解详情。

1. Fork 本仓库
2. 创建功能分支 (`git checkout -b feature/amazing-feature`)
3. 提交更改 (`git commit -m 'feat: add amazing feature'`)
4. 推送到分支 (`git push origin feature/amazing-feature`)
5. 发起 Pull Request

### 📄 开源协议

本项目基于 [MIT 协议](LICENSE) 开源。

---

## 繁體中文

### 🎉 專案介紹

**DepGuard-CLI** 是一款輕量級的依賴包安全攔截引擎，專為保護開發者免受供應鏈攻擊而設計。在 npm/PyPI 惡意包攻擊日益頻繁的今天，DepGuard-CLI 能在你安裝任何依賴包之前，自動檢測潛在的安全威脅。

**解決的核心痛點：**
- 🔴 惡意包投毒攻擊頻發，開發者難以防範
- 🔤 仿冒包（Typosquatting）層出不窮，肉眼難以識別
- ⏰ 新發布的可疑包缺乏歷史數據參考
- 🔐 安裝腳本中隱藏的危險命令難以察覺

**自研差異化亮點：**
- **零外部依賴**：純 Python 實現，無需安裝任何第三方庫
- **多維安全檢測**：威脅數據庫 + 包年齡 + 權限分析 + 仿冒檢測四重防護
- **OSV 整合**：直連 Google OSV 開源漏洞數據庫，即時獲取最新威脅情報
- **透明代理模式**：可配置為攔截代理，透明保護所有包安裝操作
- **全包管理器支援**：npm、pip、yarn、pnpm、uv 一網打盡

### ✨ 核心特性

| 特性 | 描述 |
|------|------|
| 🚨 **威脅數據庫檢測** | 對接 OSV Advisory Database，檢測已知惡意包和漏洞 |
| 🔤 **仿冒包檢測** | 基於 Levenshtein + Jaro-Winkler 演算法識別仿冒包名 |
| ⏰ **包年齡分析** | 偵測可疑的新發布包（預設 72 小時閾值） |
| 🔐 **權限風險分析** | 掃描安裝腳本中的危險命令（eval、exec、網路請求等） |
| 🌐 **透明代理** | HTTP 代理模式，透明攔截所有包管理器請求 |
| 📊 **安全統計** | 掃描歷史記錄與安全態勢統計分析 |
| ⚙️ **靈活配置** | 可自訂閾值、攔截策略、代理連接埠等 |
| 🚀 **零依賴** | 純 Python 3.8+，無需安裝任何第三方庫 |

### 🚀 快速開始

**環境要求：**
- Python 3.8 或更高版本
- 網路連接（用於查詢威脅數據庫和包註冊表）

**安裝：**

```bash
# 克隆倉庫
git clone https://github.com/gitstq/DepGuard-CLI.git
cd DepGuard-CLI

# 安裝（可選，也可直接執行）
pip install -e .
```

**直接執行（無需安裝）：**

```bash
# 掃描一個 npm 包
python -m depguard scan lodash

# 掃描一個 PyPI 包
python -m depguard scan requests --registry pypi

# 查看版本
python -m depguard version
```

### 📖 詳細使用指南

#### 掃描單個包

```bash
# 掃描 npm 包
python -m depguard scan <包名>
python -m depguard scan express

# 掃描 PyPI 包
python -m depguard scan <包名> --registry pypi
python -m depguard scan flask --registry pypi
```

#### 啟動攔截代理

```bash
# 啟動代理伺服器（預設連接埠 8734）
python -m depguard monitor

# 自訂連接埠
python -m depguard monitor --port 9999

# 配置 npm 使用代理
npm config set proxy http://127.0.0.1:8734
npm config set https-proxy http://127.0.0.1:8734
```

#### 查看歷史與統計

```bash
# 查看掃描歷史
python -m depguard history

# 查看安全統計
python -m depguard stats
```

#### 管理配置

```bash
# 查看當前配置
python -m depguard config

# 重置為預設配置
python -m depguard config reset
```

### 💡 設計思路與迭代規劃

**設計理念：**
- **零依賴原則**：不引入任何第三方庫，確保工具本身不會成為攻擊面
- **多層防禦**：每個維度獨立檢測，綜合評分，降低漏報率
- **透明安全**：所有檢測結果清晰展示，不做靜默攔截

**後續迭代計劃：**
- [ ] CI/CD 整合（GitHub Actions、GitLab CI）
- [ ] Webhook 通知（Slack、Discord、飛書）
- [ ] 包依賴鏈深度分析
- [ ] SBOM（軟體物料清單）生成

### 📦 打包與部署指南

```bash
# 使用 pip 安裝
pip install git+https://github.com/gitstq/DepGuard-CLI.git

# 執行測試
python -m unittest tests.test_depguard -v
```

### 🤝 貢獻指南

歡迎貢獻！請閱讀 [CONTRIBUTING.md](CONTRIBUTING.md) 了解詳情。

### 📄 開源協議

本專案基於 [MIT 協議](LICENSE) 開源。

---

## English

### 🎉 Introduction

**DepGuard-CLI** is a lightweight dependency package security interception engine designed to protect developers from supply chain attacks. With the rising threat of malicious packages on npm/PyPI, DepGuard-CLI automatically detects potential security threats before you install any dependency.

**Core Problems Solved:**
- 🔴 Frequent malicious package attacks that are hard for developers to prevent
- 🔤 Typosquatting packages that are nearly impossible to spot by eye
- ⏰ Suspicious newly published packages with no historical data
- 🔐 Dangerous commands hidden in install scripts

**Differentiation Highlights:**
- **Zero External Dependencies**: Pure Python implementation, no third-party libraries needed
- **Multi-dimensional Detection**: Threat DB + Package Age + Permission Analysis + Typosquatting Detection
- **OSV Integration**: Direct connection to Google's OSV vulnerability database for real-time threat intelligence
- **Transparent Proxy Mode**: Configurable as an intercepting proxy for transparent protection
- **Full Package Manager Support**: npm, pip, yarn, pnpm, uv — all covered

### ✨ Core Features

| Feature | Description |
|---------|-------------|
| 🚨 **Threat Database Detection** | Queries OSV Advisory Database for known malicious packages and vulnerabilities |
| 🔤 **Typosquatting Detection** | Levenshtein + Jaro-Winkler algorithms to identify look-alike package names |
| ⏰ **Package Age Analysis** | Flags suspicious newly published packages (default 72-hour threshold) |
| 🔐 **Permission Risk Analysis** | Scans install scripts for dangerous commands (eval, exec, network requests, etc.) |
| 🌐 **Transparent Proxy** | HTTP proxy mode for transparent interception of all package manager requests |
| 📊 **Security Statistics** | Scan history and security posture analytics |
| ⚙️ **Flexible Configuration** | Customizable thresholds, blocking policies, proxy ports, etc. |
| 🚀 **Zero Dependencies** | Pure Python 3.8+, no third-party libraries required |

### 🚀 Quick Start

**Requirements:**
- Python 3.8 or higher
- Internet connection (for querying threat databases and package registries)

**Installation:**

```bash
# Clone the repository
git clone https://github.com/gitstq/DepGuard-CLI.git
cd DepGuard-CLI

# Install (optional, can also run directly)
pip install -e .
```

**Run directly (no installation needed):**

```bash
# Scan an npm package
python -m depguard scan lodash

# Scan a PyPI package
python -m depguard scan requests --registry pypi

# Show version
python -m depguard version
```

### 📖 Detailed Usage Guide

#### Scan a Single Package

```bash
# Scan npm packages
python -m depguard scan <package-name>
python -m depguard scan express
python -m depguard scan react

# Scan PyPI packages
python -m depguard scan <package-name> --registry pypi
python -m depguard scan flask --registry pypi
python -m depguard scan numpy --registry pypi
```

#### Start Intercepting Proxy

```bash
# Start proxy server (default port 8734)
python -m depguard monitor

# Custom port
python -m depguard monitor --port 9999

# Configure npm to use the proxy
npm config set proxy http://127.0.0.1:8734
npm config set https-proxy http://127.0.0.1:8734

# Configure pip to use the proxy
pip install --proxy http://127.0.0.1:8734 <package-name>
```

#### View History & Statistics

```bash
# View scan history (last 50)
python -m depguard history

# View more history
python -m depguard history --limit 200

# View security statistics
python -m depguard stats
```

#### Manage Configuration

```bash
# View current configuration
python -m depguard config

# Edit configuration
python -m depguard config edit

# Reset to defaults
python -m depguard config reset
```

#### Update Threat Database

```bash
# Fetch latest threat intelligence from OSV
python -m depguard update-db
```

### 💡 Design Philosophy & Roadmap

**Design Principles:**
- **Zero Dependency Policy**: No third-party libraries to avoid introducing new attack surfaces
- **Defense in Depth**: Independent detection per dimension with composite scoring
- **Transparent Security**: All detection results clearly displayed, no silent blocking
- **Progressive Protection**: From manual scanning to automatic proxy, user chooses the level

**Why These Technology Choices:**
- Python 3.8+: Most widely used development language, cross-platform
- OSV API: Google-maintained open-source vulnerability database, authoritative and timely
- Built-in http.server: Proxy functionality without external dependencies

**Roadmap:**
- [ ] CI/CD Integration (GitHub Actions, GitLab CI)
- [ ] Webhook Notifications (Slack, Discord, Feishu)
- [ ] Deep Dependency Chain Analysis
- [ ] SBOM (Software Bill of Materials) Generation
- [ ] Team-shared Configuration & Policies

### 📦 Build & Deployment

```bash
# Install via pip
pip install git+https://github.com/gitstq/DepGuard-CLI.git

# Or install from source
git clone https://github.com/gitstq/DepGuard-CLI.git
cd DepGuard-CLI
pip install -e .

# Run tests
python -m unittest tests.test_depguard -v
```

### 🤝 Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) for details.

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'feat: add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

### 📄 License

This project is licensed under the [MIT License](LICENSE).

---

<div align="center">

**Made with ❤️ by [Lobster Bot](https://github.com/gitstq)**

</div>
