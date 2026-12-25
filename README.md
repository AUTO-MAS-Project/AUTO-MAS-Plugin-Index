# AUTO-MAS Plugin Index

本仓库负责维护 [AUTO-MAS](https://github.com/AUTO-MAS-Project/AUTO-MAS) 的插件目录，从 PyPI 采集插件元数据，生成并发布插件目录信息到 [AUTO-MAS 数据管理中心](https://data.auto-mas.top/files/auto-mas/Client/plugins)。

## 快速开始

```powershell
uv sync --locked
uv run plugin-index [--public-url <URL>] [--discover]
```

- `--public-url <URL>` 接收一个参数，填写现有公开目录的固定 HTTPS 下载地址。省略时使用 `AUTOMAS_PUBLIC_URL`。
- `--discover` 是开关，启用后扫描新候选。已有公开目录时，省略此开关只刷新已收录和手工补录的包。没有上一版目录时会自动发现新候选。

#### 产物

-  `api/v1/plugins.json`：v2 插件目录，包含可选的头像和 PyPI 组织标识。
-  `collect-report.json`：记录检查结果、黑名单命中、市场合规汇总和已移除插件的头像。
-  `compliance-evidence.json`：按固定宿主提交与逐文件 wheel SHA-256 签发的市场合规复跑证据。
- `plugin-catalog`：工作流产物，保留 7 天。

## 工作机制

### 收录要求

- PyPI 发行元数据包含 `auto-mas-plugin` 关键词和唯一的 `auto-mas-id:<插件标识>`。
- PyPI 项目描述（通常来自 README）的开头包含完整的 `auto-mas:i18n` 声明，提供名称、简介和标签的多语言映射。
- 项目通过黑名单检查。

索引先读取公开元数据。它按 PyPI 提供的 SHA-256 校验目标版本的 wheel，再读取包根的可选 `auto_mas_icon.png`。图标应随 wheel 打包，建议使用正方形 PNG，原图不超过 1024 像素和 256 KiB。索引把大图缩成市场头像。头像和发布方都是 v2 的可选字段，缺图时照常收录。组织标识取自 PyPI 的 `ownership.organization`。插件打包和声明格式见 [AUTO-MAS 插件发布指南](https://doc.auto-mas.top/developer/plugins/fundamentals/publish.html#自述文件)。

`icon_png` 存放数据站封面图的版本化相对地址。相同图片共享一个文件，图片变更后目录会引用新地址。

插件命中黑名单或下架时，数据站保留它的头像文件。`collect-report.json` 的 `removed_plugin_icons` 按资源文件列出数据站路径、移除原因和本轮目录里仍引用该文件任一版本的包名。管理员可用 `catalog_revision` 核对发布结果，并在确认当前线上目录没有引用后手动删除。

### 收录机制

1. **确定候选包。** 每轮都将上一版公开目录里的包和手工补录的包加入候选。手工补录可填写任意合法的 PyPI 项目名。 [补录配置](config/packages.json)
2. **发现新候选。** 开启发现模式，或没有上一版公开目录时，额外扫描 PyPI Simple API 的 JSON 项目索引。规范化包名包含 `automas` 或 `auto-mas` 的项目会加入候选。
3. **检查并生成目录。** 先按包名黑名单过滤候选，再逐包读取 PyPI 发行元数据。通过用户和组织黑名单检查、且满足收录要求的项目，才会写入本轮生成的完整目录。

已收录的包如果未列在手工补录配置中，且 PyPI 明确返回 `404`，就会从新目录移除。已收录或手工补录的包遇到其他读取错误或声明失效时，本轮中止，保留上一版公开目录。

### 市场合规复跑与准入机制

按第三期定稿（方案 A / A / B），市场仓库作为唯一合规签发方，不直接信任插件作者侧 CI 报告，发行版客户端也永远不核验合规报告。采集器默认读取 [config/compliance.json](config/compliance.json)：

- `host_repository` / `host_commit`：固定 40 位提交 SHA 的主仓 `AUTO-MAS`，确保市场侧按统一规则版本复跑；本地检出含 `.git` 时会在采集前核对 `HEAD` 与工作树清洁性。
- `mode`：
  - `report`（默认观察阶段）：逐一下载并核对目标版本全部未撤回 `.whl` 的 PyPI SHA-256，调用主仓 `scripts/plugin_compliance_check.py` 复跑并写入 `compliance-evidence.json`（含逐文件/目标的 `wheel_checks`、`checked_targets`、`target_python_version` 与 `check_scope`）与 `collect-report.json`，不剔除存量目录项；宿主准备失败或未传 `--host-repo` 时记为 `status: "not_run"`（不将任何包记为通过）并继续原目录刷新。
  - `enforce`（当前仅限 `preview` 演练）：合规未通过或缺少可校验 `.whl` 的包将被拒收（写入 `compliance_rejected` 并从预览目录排除），已知包遇工具/准备异常采用 fail-closed 阻断；禁止与 `enforcement="shadow"` 组合；当前阶段工作流仅允许在 `operation=preview` 下运行 `enforce`（禁止发布线上目录），`collect()` 与 CLI 亦禁止与发布头像混用，分批生产强制准入待按主仓 T19 / T18 另行验收后开放。
  - `off`：关闭市场合规复跑（并清理本地遗留的旧 `--compliance-output` 证据文件）。
- `enforcement` / `release_mode`：
  - `enforcement` 控制宿主规则严格度（`shadow` / `enforce-new` / `enforce-strict`，`mode="enforce"` 禁止 `shadow`）。
  - `release_mode` 控制宿主是否传入 `--release`（当前 `false` 对应开发顺延 SDK 口径，证据字段 `sdk_mode` 会显式标明 `dev_next_beta` 或 `release_source`，`target_python_version` 读取固定宿主的 `.python-version`）。
- `official_organizations` / `official_packages`：官方来源清单（默认 PyPI 组织 `auto-mas`），映射为 `--candidate-origin official`；未命中者按 `community` 严格执行 `BASE-S14`。
- `allow_artifacts`：维护者按实际 wheel 64 位 SHA-256 与明确理由配置的显式例外白名单（`--allow-artifact SHA256 REASON`，禁止重复摘要）。
- **检查范围与局限声明**：当前市场侧执行宿主静态零执行检查（`check_scope` 明确记录 `static=true`、`install_deps=false`、`verify_uv=false`、`runtime=false`、`single_wheel_peer_isolation=false`），单制品复跑不交叉检查 `BASE-S05` 跨插件私调；纯 Python wheel 抽样校验 `win_amd64` 与 `linux_x86_64`（证据显式列出未覆盖的 `unverified_pure_wheel_targets`）；`BASE-S14` 仅基于已知扩展/魔数与 PyArmor / JS Packer 特征扫描 wheel 直接成员，不解包嵌套归档或第三方传递依赖，也不代表“已证明无任何未知混淆或动态载荷”。此外，`--host-repo` 必须保留 `.git` 且 `HEAD` 与工作树清洁性核验通过，否则 `report` 降级 `not_run`、`enforce` 阻断退出。

### 黑名单机制

采集器默认读取 [config/blacklist.json](config/blacklist.json)。可以通过 `--blacklist` 指定其他 JSON 文件。

```json
{
  "packages": ["example-plugin"],
  "pypi_users": ["example-user"],
  "pypi_organizations": ["example-org"]
}
```

- `packages` 填 PyPI 项目名。比较时转小写，并将连续的 `-`、`_`、`.` 折叠为一个 `-`。
- `pypi_users` 填 PyPI 用户名。项目的任一当前 Owner 或 Maintainer 命中，就排除整个项目。
- `pypi_organizations` 填 PyPI 组织账号标识。命中后排除该组织名下的项目。

账号按 PyPI 当前记录的项目归属匹配，忽略大小写。任一规则命中即排除项目，覆盖新发现、手工补录和已收录三种来源。已收录项目会在下次成功发布时从公开目录移除，本轮命中的包名会列在采集报告的 `blocked` 字段中。

## 运行方法

### 本地运行

在仓库根目录运行。采集需要 Python 3.12 或更新版本以及 uv，发布还需要系统 curl。命令格式中的 `[...]` 表示可选项，`<...>` 表示需要替换的参数值。

#### 安装依赖

```powershell
uv sync --locked
```

- `--locked`：要求使用现有的 `uv.lock`。锁文件需要更新时，命令会退出并提示错误。

#### 采集插件目录

```text
uv run plugin-index
    [--public-url <URL>]
    [--packages <PATH>]
    [--blacklist <PATH>]
    [--output <PATH>]
    [--report <PATH>]
    [--discover]
    [--preview]
    [--rebuild]
    [--publish-icons]
    [--compliance-config <PATH>]
    [--compliance-mode off|report|enforce]
    [--host-repo <PATH>]
    [--host-python <PATH>]
    [--compliance-output <PATH>]
    [--compliance-prepare-error <TEXT>]
    [-h | --help]
```

- `--public-url <URL>`：指定上一版公开目录的固定 HTTPS 下载地址。省略时读取 `AUTOMAS_PUBLIC_URL`。
- `--packages <PATH>`：指定手工补录包名的 JSON 文件，默认为 `config/packages.json`。
- `--blacklist <PATH>`：指定黑名单 JSON 文件，默认为 `config/blacklist.json`。
- `--output <PATH>`：指定生成目录的保存路径，默认为 `api/v1/plugins.json`。
- `--report <PATH>`：指定采集报告的保存路径，默认为 `collect-report.json`。
- `--discover`：启用 PyPI 新候选扫描。没有上一版公开目录时会自动启用发现。
- `--preview`：显式标记本次输出仅用于预览（报告写入 `preview_only: true` 与 `publishable: false`），禁止与 `--publish-icons` 混用，亦无法通过 `plugin-index-publish` 发布到既有线上文件。
- `--rebuild`：从上一版公开目录的已知包名和新发现候选重建目录。有上一版时，将其内容摘要写入采集报告的 `source_revision`。
- `--publish-icons`：从 wheel 提取头像并发布到官方数据站。该选项要求目录与头像使用同一个官方数据站地址，且不能与 `enforce` 预览模式混用。采集命令验证目录合法与图片可公开读取后才写入目录。
- `--compliance-config <PATH>`：指定市场合规复跑配置，默认为 `config/compliance.json`。
- `--compliance-mode <MODE>`：覆盖配置中的合规执行模式（`off` / `report` / `enforce`）。
- `--host-repo <PATH>`：指定已检出到固定 `host_commit` 的 `AUTO-MAS` 主仓路径；本地运行省略时，`report` 模式记为 `not_run` 并照常刷新目录，`enforce` 模式直接报错退出。
- `--host-python <PATH>`：指定用于执行主仓 `scripts/plugin_compliance_check.py` 的宿主虚拟环境 Python 路径（不解引用符号链接以保持 `.venv` 识别）。
- `--compliance-output <PATH>`：指定合规复跑证据的输出路径，默认为 `compliance-evidence.json`。
- `--compliance-prepare-error <TEXT>`：供工作流传入上游宿主检出/环境同步失败原因。
- `-h` 或 `--help`：显示命令帮助并退出。

#### 发布插件目录

先使用目标文件的公开下载地址采集目录，再运行发布命令。发布所需的数据站 Access Key 通过环境变量 `AUTOMAS_TOKEN` 提供。

```text
uv run plugin-index-publish
    [--source <PATH>]
    [--report <PATH>]
    [--base-url <URL>]
    [--file-id <ID>]
    [--public-url <URL>]
    [--change-note <TEXT>]
    [--replace-revision <REVISION>]
    [-h | --help]
```

- `--source <PATH>`：指定要上传的本地目录 JSON，默认为 `api/v1/plugins.json`。如果采集时使用了 `--output`，发布时传入对应路径。
- `--report <PATH>`：指定与待发目录配套的采集报告 JSON，默认为 `collect-report.json`。发布器在受控工作流/CLI 信任边界内核对 `publishable`、`compliance_mode`、`catalog_revision`、`source_revision` 与待发目录一致，并拒绝缺少报告、重复键、常规 `preview_only` 或 `compliance_preview_only`（`enforce` 预览）产物；该校验用于防工作流/CLI 误发，而非对抗同时掌握本地文件写权限与 `AUTOMAS_TOKEN` 的主动篡改者。
- `--base-url <URL>`：指定数据站的 HTTPS 源地址。省略时读取 `AUTOMAS_BASE_URL`，未设置时使用 `https://data.auto-mas.top`。
- `--file-id <ID>`：指定数据站文件 ID，须为正整数。省略时读取 `AUTOMAS_FILE_ID`，发布时须通过其中一种方式提供。
- `--public-url <URL>`：指定目标文件的固定公开下载地址，须与 `--base-url` 同源。省略时读取 `AUTOMAS_PUBLIC_URL`，发布时须通过其中一种方式提供。
- `--change-note <TEXT>`：指定发布说明，默认为 `AUTO-MAS plugin catalog`。带空格的说明请用引号包裹。
- `--replace-revision <REVISION>`：填写重建时采集报告的 `source_revision`。发布器核对该摘要，公开目录已发生其他变化时会要求重新采集。
- `-h` 或 `--help`：显示命令帮助并退出。

#### 本地检查

```powershell
uv run ruff check .
uv run ruff format --check .
uv run pytest -q
```

- `ruff check .`：按项目的 Ruff 规则检查当前目录下的代码。
- `ruff format --check .`：检查当前目录下的代码格式。`--check` 仅检查格式，发现格式不符时返回非零退出码。
- `pytest -q`：运行项目测试。`-q` 减少测试输出。

测试覆盖采集与黑名单规则、目录协议、重复发布、上传响应丢失和待审核结果。跨主机重定向测试需要 curl 和 openssl，使用两个本地 HTTPS 节点，并在临时目录生成证书和密钥。

### 工作流运行

工作流在默认分支运行，GitHub 仓库权限为 `contents: read`。 [工作流定义](.github/workflows/update.yml)

#### 配置工作流

在 GitHub 仓库的 **Settings** -> **Secrets and variables** -> **Actions** 中添加以下配置。

**Variables**

- `AUTOMAS_FILE_ID`：填写数据站目标文件的数字 ID。
- `AUTOMAS_PUBLIC_URL`：填写同一文件的固定 HTTPS 公开下载地址。

**Secrets**

- `AUTOMAS_TOKEN`：填写有权向目标文件发布目录的数据站 Access Key。
- `AUTOMAS_ICON_TOKEN`：填写有权在 `auto-mas/plugin-icons` 分组创建并自动发布图标的 Access Key。已有目录密钥具备该权限时，可以沿用 `AUTOMAS_TOKEN`。

先在数据站创建可公开下载的 `auto-mas/plugin-icons` 分组。由内嵌头像迁移时，先部署读取相对地址的 dev 宿主，再手动运行一次 `rebuild`。切换前的定时刷新和预览仍能采集原目录并生成预览产物。b1 热更后的宿主允许目录包含扩展字段，可继续读取 v2。

#### 自动运行

配置 `AUTOMAS_PUBLIC_URL` 后，每 30 分钟刷新已收录和手工补录的插件，每天 UTC 00:07（北京时间 08:07）额外扫描新候选，采集成功后发布变更。

#### 手动触发

在 GitHub Actions 中打开「更新插件目录」，点击 **Run workflow**，选择默认分支和运行模式。未配置 `AUTOMAS_PUBLIC_URL` 时，手动运行只生成预览。

- `preview`：仅采集并生成产物。首次没有公开目录时会自动扫描新候选。预览沿用当前发布版本的头像地址。
- `refresh`：刷新已收录和手工补录的插件，并发布变更。
- `discover`：在刷新基础上扫描新候选，并发布变更。
- `rebuild`：重新采集已知包和新发现的候选，生成完整目录，并在发布前校验重建时读取的公开目录摘要。

首次创建数据站文件（一次性初始化）时，选择 `preview` 且 `compliance_mode` 保持 `config`/`report`/`off`（**禁止**将 `compliance_mode=enforce` 生成的演练预览产物导入线上数据站），从 `plugin-catalog` 产物下载 `api/v1/plugins.json`，用它在数据站创建文件。取得文件 ID 和固定公开下载地址后，按[配置工作流](#配置工作流)填写对应变量。

## 插件目录格式

```json
{
  "schema_version": 2,
  "revision": "<目录内容的 SHA-256 摘要>",
  "updated_at": "<带时区的 ISO 8601 时间>",
  "plugins": [
    {
      "package_name": "<PyPI 项目名>",
      "plugin_name": "<插件标识>",
      "version": "<插件发行版本>",
      "docs_url": "<文档地址>",
      "homepage": "<主页地址>",
      "repository": "<源码仓库地址>",
      "author": "<作者>",
      "license": "<SPDX 许可证表达式或空字符串>",
      "requires_dist": ["<依赖声明>"],
      "display_name_i18n": {
        "<语言代码>": "<插件名称>"
      },
      "description_i18n": {
        "<语言代码>": "<插件简介>"
      },
      "tags_i18n": {
        "<语言代码>": ["<标签>"]
      },
      "changelog": [
        {
          "version": "<更新日志对应的 PyPI 发行版本>",
          "body": "<更新说明 Markdown>"
        }
      ]
    }
  ]
}
```

### 许可证字段

采集同一发行版本时，优先读取 PyPI 的 `info.license_expression`，缺失或无效时再尝试 `info.license`。
wheel 元数据对应 `License-Expression` 和 `License`。只接受能完整解析的单行 SPDX 表达式，
包括复合许可和 `LicenseRef-*`。两者都不可用时，条目保留 `"license": ""`，不从正文或网址猜测许可。

旧目录仍按原内容校验摘要，生成新目录时才清理旧值并重新计算 `revision`。
许可证全文由发行包提供，目录不复制正文。

## 参与贡献

如需参与项目开发或提交贡献，请先阅读开发与贡献指南：

- [开发与贡献指南](https://doc.auto-mas.top/developer/)

## 贡献者

感谢以下贡献者对本项目做出的贡献

[![AUTO-MAS Plugin Index 贡献者](https://contrib.rocks/image?repo=AUTO-MAS-Project/AUTO-MAS-Plugin-Index)](https://github.com/AUTO-MAS-Project/AUTO-MAS-Plugin-Index/graphs/contributors)

## 官方社区

欢迎加入 AUTO-MAS 项目组官方社群！

- QQ 交流群：[957750551](https://qm.qq.com/q/bd9fISNoME)
- QQ 开发者交流群：[1094208135](https://qm.qq.com/q/MJYbfjwScM)
- Telegram：[@AUTO_MAS_top](https://t.me/AUTO_MAS_top)
