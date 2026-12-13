# Chat-history-reader

**微信 4.x & QQNT 9.9.x 本地聊天记录只读查看器**

![Windows 10/11](https://img.shields.io/badge/Windows-10%20%2F%2011%20x64-0078D6?style=flat-square)
![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square)
![Offline Local](https://img.shields.io/badge/Mode-100%25%20Local%20%26%20Read--Only-2EA44F?style=flat-square)

> 微信 4.x 底座由 [yeliqin666](https://github.com/yeliqin666) 分享；本项目在此基础上扩展了 **QQNT 9.9.x** 的数据读取与解析能力，并将微信与 QQ 统一整合至同一本机 Web 界面与只读 HTTP API。

用于本人账号的本地聊天记录只读备份、浏览、搜索与导出。全程仅在本机只读运行，**不注入客户端、不改写原文件、不联网上传**，启动后后台**每 5 秒自动捕捉最新消息并增量刷新**。

> **合规与安全提示**：仅用于本人账号的本地数据备份与个人分析。运行后生成的 `wx4_keys.json`、`qq_keys.json`、`.cache/` 与 `*.decrypted.db` 等同于聊天记录明文，请仅留在本机，切勿外传或提交至任何代码仓库。

![整体架构](docs/cover-pipeline.jpg)

---

## 界面预览

![本地查看器界面效果](docs/webui-preview.jpg)

---

## 目录结构

```text
Chat-history-reader/
├── docs/              # 架构图与界面展示图
├── src/               # 核心 Python 模块（提钥、解密、查询、本机 API）
├── web/               # 离线单页前端（内置 Vue 3 + Element Plus，零构建）
├── .gitignore         # 自动拦截密钥与明文缓存
├── README.md
├── requirements.txt   # 仅依赖 flask / pycryptodome / zstandard
├── start.bat          # Windows 一键双击启动入口
└── start.ps1          # PowerShell 启动与编排脚本
```

---

## 快速开始

### 环境要求
- Windows 10 / 11 x64
- Python 3.10+
- 首次提取密钥时，需确保 **微信 4.x 和/或 QQNT 9.9.x 已登录并保持运行**（提钥保存后，后续离线也可直接查看历史记录）

### 方式一：一键启动（推荐）
直接双击根目录的 `start.bat`，或在 PowerShell 中运行：

```powershell
.\start.ps1
```

脚本会自动安装缺失依赖、探测微信与 QQ 数据目录、只读提取密钥、解密副本，并启动仅限本机访问的统一 Web 服务：**http://127.0.0.1:5050/**（页面顶部可随时一键切换 **微信 / QQ**，支持按日期/关键词筛选、全库搜索以及导出带 UTF-8 BOM 的 CSV / TXT）。

常用可选参数：

```powershell
# 仅启动微信 或 仅启动 QQ
.\start.ps1 -Source wx
.\start.ps1 -Source qq

# 手动指定目录或端口
.\start.ps1 -DbStorage "<你的db_storage路径>" -QqDb "<你的nt_db路径>" -Port 5050

# 已提钥并解密过，跳过前两步直接秒启服务
.\start.ps1 -SkipExtract -SkipDecrypt
```

### 方式二：分步运行

```powershell
python -m pip install -r requirements.txt

# 微信 4.x
python -X utf8 src\extract_keys_v4.py
python -X utf8 src\decrypt_final_v4.py

# QQNT 9.9.x
python -X utf8 src\extract_keys_qq.py
python -X utf8 src\decrypt_qq.py

# 启动统一本机服务
python -X utf8 src\api_server.py --source all --host 127.0.0.1 --port 5050
```

---

## 本机只读 HTTP API

基址 `http://127.0.0.1:5050`，所有业务 `GET` 接口均支持 `source=wx|qq` 切换数据源（省略默认微信），方便本地脚本或 AI Agent 直接拉取纯文本 / JSON 格式的聊天记录：

- `/health`：健康检查
- `/api/v1/sources`：当前已就绪的数据源列表（`wx` / `qq`）
- `/api/v1/session?source=wx|qq&keyword=&limit=50&offset=0`：会话列表
- `/api/v1/contact?source=wx|qq&keyword=&limit=50&offset=0`：联系人 / 好友列表
- `/api/v1/chatroom?source=wx|qq&keyword=&limit=50&offset=0`：群聊列表
- `/api/v1/chatlog?source=wx|qq&talker=<id>&time=2026-01-01,2026-12-31&sender=&keyword=&limit=50&offset=0&format=json|csv|text`：查询或导出聊天记录（CSV 默认带 UTF-8 BOM，Excel 打开不乱码）
- `/api/v1/search?source=wx|qq&keyword=<text>&limit=50&offset=0`：全库搜索
- `/api/v1/refresh`：手动触发微信与 QQ 增量刷新（后台默认每 5 秒自动检查一次）

---

## 彻底清理明文产物

关闭终端进程后，删除以下文件 / 目录即可不留明文残留：
1. 本目录下的 `wx4_keys.json`、`qq_keys.json` 及 `.cache\` 目录（QQ 解密库全在 `.cache\` 中，未写入 QQ 原目录）
2. 微信 `db_storage` 各子目录里的 `*.decrypted.db`（原加密 `.db` 不受影响）
