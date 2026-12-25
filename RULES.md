# Loon 转 Surge 当前转换规则

本文档总结当前项目脚本 `scripts/convert_kelee_to_surge.py` 实际执行的转换规则。规则以脚本实现为准，目标是把 `Loon/*.lpx` 生成可直接导入 Surge 的 `Surge/*.sgmodule`，同时保留无法安全自动映射的项目到 `Surge/convert-report.json`。

参考方向：

- [Loon Rewrite V2 官方文档](https://nsloon.app/docs/Rewrite/rewrite_v2/)：作为新版 Rewrite 的语法、类型、Action 顺序和执行阶段依据。
- [Loon 插件](https://nsloon.app/docs/Plugin/)、[域名规则](https://nsloon.app/docs/Rule/domain_rule/)和[进程规则](https://nsloon.app/docs/Rule/process_rule/)：作为 Build 1007/1008 的 TUN 配置、IP Rewrite、通配符和进程匹配依据。逐项对照结论见 [审查依据](tests/fixtures/october-2026/README.md)。
- [QingRex/LoonKissSurge](https://github.com/QingRex/LoonKissSurge)：主要对照其 Kelee 成品模块的 Surge 输出形态，包括 section 组织、`Map Local`、`http-response-jq`、`extended-matching`、`pre-matching` 等规则标记。
- [Script-Hub-Org/Script-Hub](https://github.com/Script-Hub-Org/Script-Hub)：主要参考 `enable={...}` 转 Surge 行前缀开关、参数引号与顶层分隔处理，以及规则标记处理的边界。
- [Loon Script](https://nsloon.app/docs/Script/)、[Script V2](https://nsloon.app/docs/Script/script_v2/) 与 [Script API](https://nsloon.app/docs/Script/script_api/) 官方文档：作为触发器、参数类型和运行上下文依据，包括 `generic` 的 `$environment.params.node/nodeInfo`。
- [Surge 官方文档](https://manual.nssurge.com/)：作为最终语法边界，覆盖模块结构、`#!arguments`、`#!system`、`#!requirement`、`[Rule]`、`[Script]`、`[Map Local]`、`[MITM]` 和 `pre-matching` 的适用范围；Surge generic/Panel 只使用自身的普通脚本上下文及 `$input/$trigger`，不假设存在 Loon 的被选节点上下文。

当前规则不是对任一项目逐行照搬。参考项目与 Surge Manual 冲突时，以当前 Surge Manual 为准。

## 输出文件

- 输入：`Loon/*.lpx`
- 输出：`Surge/*.sgmodule`
- 索引：`Surge/modules.index.json`
- 报告：`Surge/convert-report.json`

网站优先使用 Loon 索引中的 `source_url` 生成安装链接。旧索引可以提供 `install_url`，缺少可用地址时使用本站文件。抓取器和网站都能读取可莉列表中直接拼接的下载地址，以及按官方规范编码的导入参数。生成安装链接时将完整上游地址编码一次，保留原始路径、查询参数和转义，供 Loon 在首次安装时核对 `#!source`。[Loon 导入协议](https://nsloon.app/docs/Scheme/) · [Loon 插件来源校验](https://nsloon.app/docs/Plugin/)

输出 section 顺序固定为：

```ini
[General]
[Host]
[IP Rewrite]
[Rule]
[URL Rewrite]
[Header Rewrite]
[Body Rewrite]
[Map Local]
[Panel]
[Script]
[MITM]
```

生成前检查输入输出路径，拒绝空插件目录、路径重叠和通过符号链接替换发布目录。下载文件名按大小写不敏感方式去重，非 `.lpx` 文件阻断抓取。JQ 和 Object 脚本的下载缓存只在单次转换内共享。候选通过独立校验后，在目标卷准备完整目录，默认将索引、报告和模块一起替换。外置报告也参与回滚，替换抛错时恢复旧版本。进程被强制终止不在回滚保证范围内。若生成内容没有变化，`convert-report.json` 里的 `generated_at` 会尽量保持不变。报告中的 `total`、`converted`、`excluded` 分别表示 Loon 输入数、Surge 输出数和主动排除数；Surge 清单与排除报告必须完整覆盖全部 Loon 输入。

受支持的空操作（例如空 JQ）或未使用参数处理后，若没有任何生成 section，模块会明确记录 `module-excluded`，不生成仅含元数据的模块。已有致命诊断优先，不能改记为排除来绕过发布阻断。固定禁用的 Script 定义仍按现有注释形式保留。

Script V2 按源文件中的出现顺序逐条准备；重复文本也保留独立序号。显式 HTTP 脚本 tag 保留原值，不因同名而改名或整项排除；同名情况记录非阻断的 `script-http-name-shared`，注明未做该边界的 Surge 真机验证：[Surge Profile Format](https://manual.nssurge.com/profile/format.html) 明确 `[Script]` 为逐行 section，[HTTP 脚本](https://manual.nssurge.com/scripting/overview.html) 按配置顺序首次匹配。Panel 按名称引用的歧义检查仍保留；不把引用型限制推广成所有 HTTP 脚本名称必须唯一。

转换先完成不依赖远程内容的语法与已知排除检查；`jq_file`/`jq-path` 的预检查只验证本地调用形状与潜在改写范围，不下载资源，也不把占位内容写入产物；远程 JQ 按可能生效的 Body Rewrite 做组合排除，不以资源可能为空来放宽重叠判定。确定候选资格后解析所需 JQ 资源、构造内存候选并检查组合语义，再核对 Object 脚本的当前 hash；未验签的 Object 候选不会落盘。最后仍须通过独立暂存产物校验与 JQ 编译，才替换发布目录。Rewrite 排除不会终止其余行的语法检查，已有致命诊断优先。

输入只接受非空的 `[Argument]`、`[General]`、`[Host]`、`[IP Rewrite]`、`[Rule]`、`[Rewrite]`、`[Script]` 和 `[MITM]`。出现其他非空 section，或仅大小写不同的重复 section 时，会记录 `unsupported-section` 并终止发布，避免静默丢掉上游新语法。重复的 `[IP Rewrite]` 即使大小写相同，也会阻断发布。

## 元数据

Loon 文件里的 `#!` 元数据按以下规则输出：

- 保留：`name`、`desc`、`author`、`icon`
- 固定添加：`#!category=iKeLee`
- 继续保留：`openUrl`、`open`、`tag`、`system_version`、`loon_version`、`homepage`、`date`
- `system` 只输出 Surge 官方支持的 `ios` 或 `mac`：Loon 的 `iOS/iPadOS` 映射为 `ios`，`macOS` 映射为 `mac`；同时覆盖 iOS 和 macOS 时省略限制，`watchOS` 没有 Surge 对应目标。
- 使用模块参数、域名 `extended-matching`、普通 `[Body Rewrite]` 或 `[Map Local]` 的模块添加 `#!requirement=CORE_VERSION>=20`，这是官方已列出的基础兼容门槛。
- 含 `http-request-jq`、`http-response-jq`、`pre-matching`、URL-REGEX `extended-matching`、带引号的代理组参数，或使用引号保护含逗号或以双引号开头的参数默认值的模块添加保守门槛 `#!requirement=CORE_VERSION>=6008000`。Surge Manual/Release Notes 只给出部分新特性的客户端最低版本（JQ 为 iOS 5.14 / Mac 5.9，引号值为 iOS 5.21 / Mac 6.8）；`6008000` 是官方版本表中已确认共同支持这些语法的 Core，会排除部分可能兼容的旧客户端，但不会向不支持这些特性的版本宣称可用。
- `[Script]` 属性的双引号值使用 `\"` 或 `\\` 转义时，同样要求 `CORE_VERSION>=6008000`，包括 V2 Object 序列化后的 JSON `argument`、String 参数和正则属性；转换器与独立产物校验器均检查实际输出。依据 [Surge Quoted Values](https://manual.nssurge.com/profile/format.html)，此转义语法对应 iOS 5.21 / Mac 6.8。普通 Cron 引号、未使用这两种转义的引号值和未加引号的正则不会因此提高门槛。
- `[Host]`、`[IP Rewrite]`、转换后的 `tun-included-routes` / `ipv6-vif`、`DOMAIN-WILDCARD` 和受支持的 `PROCESS-NAME` 使用 `CORE_VERSION>=6010000`。IP Rewrite 官方最低版本为 iOS 5.23 / Mac 6.10；其他新增能力保守使用同一已核对版本。数值依据 [Core Version 编码](https://manual.nssurge.com/profile/requirement.html)：`6 * 1000000 + 10 * 1000`。此门槛优先于较低门槛，转换器和校验器均检查嵌套逻辑规则。

模块文件名使用模块 `name`，并清理 Windows 不合法文件名字符。重名时自动追加 `-2`、`-3`。

## Argument

Loon `[Argument]` 会转换为 Surge `#!arguments=`。

规则：

- 每行取 `=` 左侧作为参数名。
- 每行逗号分隔后的第二项作为默认值。
- 按 Surge 当前表格语法输出 `参数名:默认值,参数名2:默认值2`，不做 URL 编码。
- 参数名只保留 ASCII 字母、数字和下划线；其他字符转换为 `_`，数字开头时加 `ARG_`。归一化后重名会阻止发布。
- 脚本参数、cron 或 Rewrite 里的 Loon 占位符 `{Name}` / `${Name}` 会转换成 Surge 模块占位符 `{{{Name}}}`。
- 默认值含逗号或去掉前导空白后以双引号开头时，使用双引号保护原始值，并按 Surge 引号值语法转义反斜杠和双引号；对应模块要求 `CORE_VERSION>=6008000`。实际换行仍会记录 `argument-default` 并终止发布。
- 未被任何生成行引用的 Loon 参数会删除，并记录 `argument-unused-dropped`。

示例：

```ini
[Argument]
Cron=select, "0 1 * * *", "0 2 * * *", tag=Cron
```

转换为：

```ini
#!arguments=Cron:0 1 * * *
```

## General

`real-ip`（兼容别名 `always-real-ip`）追加到 Surge 的真实 IP 列表：

```ini
real-ip = example.com
```

转换为：

```ini
always-real-ip = %APPEND% example.com
```

同一插件内重复声明的 `real-ip` / `always-real-ip` 合并到一条 `always-real-ip`；`include-tun` 同样合并到一条路由列表。条目按首次出现的顺序去重，避免在 Surge 的键值 section 中重复写同一个键。依据 [Loon 插件 General 的列表合并语义](https://nsloon.app/docs/Plugin/#general)。

Build 1007+ 的插件配置按以下方式转换：

| Loon | Surge | 语义 |
|---|---|---|
| `include-tun = 10.8.0.9/24,10.7.0.1/32` | `tun-included-routes = %APPEND% 10.8.0.0/24, 10.7.0.1/32` | 规范化 IPv4 网段并去重，追加而不覆盖主配置 |
| `ipv6-vif = off` | `ipv6-vif = disabled` | 关闭 VIF 的 IPv6 |
| `ipv6-vif = auto` 或 `always` | 不生成覆盖项，记录 `general-noop-skipped` | Loon 插件这两个值不改变主配置，不能照搬为 Surge 的覆盖值 |

`include-tun` 只接受带数字前缀长度的 IPv4 CIDR，不接受域名、裸 IP、IPv6、空项或参数绑定。重复的标量 `ipv6-vif` 键、无效值和其他未经核验的 General 项记录致命 `general-pass-through`，阻止发布；列表的后续声明也必须逐项校验，不能用去重掩盖非法值。`bypass-tun`、DNS 等其他 General 能力仍需单独核验，不能凭键名相似直接转换。

路由追加依据 [Surge General](https://manual.nssurge.com/profile/general.html) 和 [IP Rewrite 的模块示例](https://manual.nssurge.com/features/ip-rewrite.html)。路由必须先让流量进入 VIF；IP Rewrite 不会自动添加路由，转换器也不会凭 IP Rewrite 内容合成额外路由。

## Host

对照 [Loon DNS 映射](https://nsloon.app/docs/DNS/hostmap/) 与 [Surge 本地 DNS 映射](https://manual.nssurge.com/dns/local-dns-mapping.html)。支持域名或前置 `*.`，目标可以是固定 IPv4 / IPv6 地址、域名别名或指定 DNS。保留地址与服务器的顺序，Loon 的多项列表要求一对英文双引号，Surge 输出去掉外层引号。普通 DNS 使用 `server:`，别名后的 `server=` 改成 `server:`。

```ini
[Host]
app.example.com = 192.0.2.10, 2001:db8::10
*.cdn.example.net = server:1.1.1.1, https://dns.example.net/dns-query
assets.example.com = edge.example.org, server:quic://dns.example.net, h3://dns.example.net/dns-query
```

允许单独使用 `server:system`。在 Surge Mac 6.13 上，将 `system` 与其他服务器混用会导致导入失败。遇到这种组合、SSID、IP 左值、`ip-mode`、`use-in-proxy`、动态变量、重叠匹配或别名再次命中本模块的映射时，整模块排除。Surge 不会再对别名目标应用 Host 表。主配置中已有的 DNS 映射需另行检查。格式错误、非法地址或空列表项会记录致命 `unsupported-host`。独立校验器按顺序比对源与产物。

## IP Rewrite

Loon Build 1007+ 的 `IPv4 = reject|drop` 转为同名 Surge section。按 [Surge iOS 6 更新日志](https://nssurge.com/surge-ios-6/release-notes) 和 [IP Rewrite 文档](https://manual.nssurge.com/features/ip-rewrite.html)，新版会忽略 `reflect`。若生效条目使用该动作，整模块排除，避免导入后静默失效。保持源行顺序，同一地址保留第一条并记录 `ip-rewrite-duplicate-skipped`。即使后续重复地址已不会生效，其非法动作仍会导致发布失败。

`reject` 拒绝数据包，`drop` 静默丢弃。处理发生在常规规则、HTTP 改写和脚本之前，且只作用于进入 TUN/VIF 的包。Loon 不支持的 CIDR、IPv6、参数绑定、未知动作和重复 section 都记录致命 `unsupported-ip-rewrite`，不会借用 Surge 较宽的输入能力绕过源语法检查。

## Rule

### 基础处理

规则及嵌套逻辑匹配器中出现空字段会阻断发布，防止后续字段错位。转 Map Local 的 `URL-REGEX` 特例只接受匹配表达式与策略，不能忽略额外选项。

- 会去掉规则行尾的独立 `//` 注释。
- 逗号两侧空格会标准化。
- 空行和注释行不会进入输出。
- 只接受已核对 Loon 与 Surge 语义的类型：`DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`DOMAIN-WILDCARD`、`IP-CIDR`、`IP-CIDR6`、`GEOIP`、`IPASN`/`IP-ASN`、`AND`、`OR`、`NOT`、`DEST-PORT`、`PROTOCOL`、`SRC-PORT`、`URL-REGEX`、`USER-AGENT`，以及下述受限的 `PROCESS-NAME`。
- Loon 的 `IPASN` 会规范为 Surge 的 `IP-ASN`。规则 option 也按类型限制为 Surge 已确认支持的 `extended-matching`、`no-resolve`、`pre-matching` 组合，并递归检查逻辑规则子 matcher；未知类型或 option 会记录 `unsupported-rule` 并终止发布，不能原样透传。

### 裸域名

裸域名会按广告拦截规则处理，并避免重复写入：

```ini
example.com
```

转换为：

```ini
DOMAIN,example.com,REJECT,extended-matching
```

### 域名通配符与进程规则

`DOMAIN-WILDCARD` 保留 `*`、`?`、字符集合和范围的原表达式。两端都按不区分大小写的完整域名匹配，`*` 可以跨越点号。它和其他域名类型一样补 `extended-matching`。引号内的逗号、空格和标点按原值保留。[Surge Domain Rules](https://manual.nssurge.com/rules/domain.html)

`PROCESS-NAME` 只转换明确标注 macOS 的插件，支持绝对路径（精确或 `*` / `?` 通配）和以 `/` 结尾的字面目录前缀，保留大小写；允许在 `AND` / `OR` 中组合，不添加 `pre-matching`。以下合法 Loon 用法整模块排除：

- 按可执行文件名匹配：Loon 忽略大小写，Surge 所有模式均区分大小写。
- 非目录前缀的路径含字符集合或反斜杠：Surge 进程规则文档未确认这些匹配细节。
- `NOT` 的任意后代包含进程条件：Loon 不会反转未知进程信息，Surge 未说明同样的处理。
- 插件未明确限定 macOS：不能假设两端在移动平台忽略整条逻辑规则的方式相同。

这些限制依据 [Loon 进程规则](https://nsloon.app/docs/Rule/process_rule/) 与 [Surge Process Rules](https://manual.nssurge.com/rules/process.html)。排除前继续检查其他规则及逻辑子项，非法源语法仍优先阻断发布。

平台限制、`NOT` 检查和最低版本判断都按规则类型字段递归解析逻辑子项；正则或其他值中的 `PROCESS-NAME,`、`DOMAIN-WILDCARD,`、`URL-REGEX,` 文字不算对应规则。独立校验器也重新检查序列化后的规则结构。

### 模块策略限制

`DIRECT`、`REJECT`、`REJECT-TINYGIF`、`REJECT-DROP` 和 `REJECT-NO-DROP` 使用 Surge 的同名内置策略。按 [Loon 策略](https://nsloon.app/docs/Policy/) 和 [Surge 拒绝策略](https://manual.nssurge.com/policies/reject.html)，单独的 `REJECT-NO-DROP` 保留不自动切换为丢包的行为，两端 HTTP 拒绝响应体可能不同。其他带 `-NO-DROP` 的组合没有等价保证，整模块排除。Loon 的 `PROXY` 转为 Surge 模块参数，所有这类规则共用一个参数。用户在安装时填写主配置中已有的代理或策略组名称。Surge 会对未知策略报错。[Surge 模块](https://manual.nssurge.com/profile/module.html) · [Surge 内置拒绝策略](https://manual.nssurge.com/policies/reject.html)

```ini
#!arguments=ProxyPolicy:PROXY

[Rule]
DOMAIN,example.com,"{{{ProxyPolicy}}}",extended-matching
```

策略参数用双引号包住，防止组名中的逗号被当成规则分隔符。此类模块沿用引号值的保守门槛 `CORE_VERSION>=6008000`。已有同名参数或字面占位符时，依次选择 `ProxyPolicy2`、`ProxyPolicy3` 等空闲名称。参数面板会显示实际使用的名称。其余尚无映射的 Loon 策略仍使整份模块记录为 `module-excluded`。`URL-REGEX` 的 `REJECT-DICT`、`REJECT-IMG` 按下文转换成 `[Map Local]`。

### extended-matching

以下规则类型会补充 `extended-matching`：

- `DOMAIN`
- `DOMAIN-SUFFIX`
- `DOMAIN-KEYWORD`
- `DOMAIN-WILDCARD`
- `URL-REGEX`
- 逻辑规则里的域名类子规则

对于 `DIRECT` 等非拒绝策略规则，只加 `extended-matching`，不加 `pre-matching`。

### pre-matching

Surge 在 DNS 查询和 TCP 握手阶段优先执行 `pre-matching`。普通拒绝规则按源顺序输出，只有源行显式标记且顶层规则与拒绝策略均支持时才保留。转换单份插件时无法看见主配置及其他模块里的放行规则。例如「广告平台拦截器」先放行 `init.sms.mob.com`，再拒绝 `mob.com` 后缀，父域的拒绝规则需要留在普通匹配阶段。[Surge 规则顺序](https://manual.nssurge.com/rules/overview.html)

`IP-CIDR`、`IP-CIDR6`、`GEOIP`、`IP-ASN` 按源规则保留 `no-resolve`。未设置时，域名请求可以在匹配到该 IP 条件时触发 DNS 解析。[Loon IP 规则](https://nsloon.app/docs/Rule/ip_rule/) · [Surge IP 规则](https://manual.nssurge.com/rules/ip.html)

### 逻辑规则

`AND`、`OR`、`NOT` 会递归转换内部 matcher：

- 内部域名类 matcher 补 `extended-matching`。
- 每个内部 IP 匹配条件分别保留源文件的 `no-resolve` 设置。
- 顶层逻辑拒绝规则在源行显式声明且所有子条件都支持时保留 `pre-matching`。嵌套条件使用普通匹配。
- 不在逻辑规则本身补 `extended-matching`。

### URL-REGEX 特例

以下 Loon 规则会转成 Surge `Map Local`：

```ini
URL-REGEX,^https://example.com/config,REJECT-DICT
URL-REGEX,^https://example.com/ad.png,REJECT-IMG
```

分别转换为：

```ini
^https://example.com/config data-type=text data="{}" status-code=200 header="Content-Type:application/json"
^https://example.com/ad.png data-type=tiny-gif status-code=200
```

## Rewrite

Loon `[Rewrite]` 会按动作分流到 Surge 的 `[URL Rewrite]`、`[Header Rewrite]`、`[Body Rewrite]` 或 `[Map Local]`。

### Rewrite V2

Loon 3.5.1 (978) 起使用以下新版格式：

```ini
request if ${url} ~= /^https:\/\/example\.com/ then request.header.set("X-Test", "true")
response if ${url} ~= /^https:\/\/example\.com/ then response.json.delete("data.ads")
```

转换器会识别字符串、原始字符串、正则、变量、数组和嵌套括号的边界，不按空格、逗号或 `|` 直接拆分整行。

当前可安全转换的条件：

- 单个 `${url} ~= /regex/`，可使用 `as name` 捕获并在 URL 替换或重定向中引用 `${name.n}`。
- 单个 `${url} == "constant"`，转换为完整 URL 正则。
- URL 正则的 `i` 转为作用域内联修饰符 `(?i:regex)`，保持忽略大小写和原捕获组编号。基础匹配、否定样例、锚点、嵌套 flags、Unicode 与捕获范围通过 Foundation/ICU 对照测试。
- URL 的 `m/s` 以及 Header 正则的所有 flags 暂不接受；包含这类 Rewrite V2 正则的模块会整项排除并记录 `module-excluded`，不会生成删掉相关行的残缺模块。

当前可安全转换的 Action：

- `url.replace`、`redirect(302|307, ...)` 转为 `[URL Rewrite]`。
- `reject`、`reject_img`、`reject_dict`、`reject_array` 转为 `[Map Local]`，保留状态码、Body 和 Content-Type；`reject_video` 暂不转换。
- Loon V2 的 `reject*` 状态码范围是 `100–599`，Surge Map Local 是 `200–999`，因此只有两端交集 `200–599` 能转换；Loon 合法但 Surge 不接受的 `100–199` 会终止发布。
- `request.header.*`、`response.header.*` 的 `add`、`set`、`del`、`replace` 转为 `[Header Rewrite]`。`set` 使用 `header-del` 后接 `header-add`，避免重复 Header。
- `request.body.replace`、`response.body.replace` 转为 `[Body Rewrite]` 正则替换，保留 `i/m/s` 的全部组合。Surge Body Rewrite 默认按行处理 `^/$`，因此显式输出模式：无 flags 使用 `(?-ims)`，仅 `/m` 使用 `(?m-is)`，依此类推。捕获编号、替换引用及原有内联模式保持不变；旧版 Body 正则语法不套用 V2 默认值。
- `request.json.*`、`response.json.*` 的 `add`、`delete`、`replace`、`jq` 转为 Surge JQ Body Rewrite。
- HTTP(S) `json.jq_file` 会抓取并内联；相对资源文件因不包含在独立 `.lpx` 下载结果中而拒绝转换。
- `response.body.mock` 转为 base64 `[Map Local]`；HTTP(S) `response.body.mock_file` 转为 `data-type=file`。
- Mock 支持 `text/event-stream`（SSE）：保留正文、状态码和 `Content-Type:text/event-stream`。旧语法的内联、Base64 和远程文件 Mock 同样映射；这表示静态 Mock 响应，不承诺模拟逐条事件的发送时序。
- Header、Body 正则和 JSON 修改的批量数组参数按原顺序处理。同一次 JSON 删除操作内的相邻对象字段按下文规则分批。

多个 Action 只有在都能落入同一个 Surge section、且仍能保持从左到右执行语义时才会展开。方法、请求或响应 Header、响应状态码、逻辑组合条件，以及请求 Body Mock、响应 Mock 与 Header 的混合 Action 等，当前都不会被弱化为仅 URL 匹配。

带尚未支持的正则 flags 的 V2 模块会按上述规则整项排除，因此不会阻塞其他模块更新。其他无法安全转换的 V2 行仍会产生 `unsupported-rewrite`；该类型属于致命转换错误，全量任务会在替换 `Surge/` 前失败，上一版已验证产物保持不变。

### 模块执行语义检查

写入模块前会检查整个模块的组合行为，而不仅是同一条 Rewrite 中的 Action。以下情况整模块排除，记录 `module-excluded` 和触发检查的转换行：

- 同一阶段的 Body Rewrite 与 HTTP Script 可能命中同一 URL。[Loon](https://nsloon.app/docs/Script/script_v2/) 会跳过对应脚本，而 [Surge](https://manual.nssurge.com/http/body-rewrite.html) 会将改写后的 Body 交给脚本。只有可以证明 URL 匹配范围互斥时才放行；不以有限 URL 抽样作为安全依据。无法分析的 ICU 语法、动态参数及分析资源上限均按无法证明互斥处理。固定注释掉的脚本不参与检查，模块参数控制的可启用脚本会参与。
- 多条 URL `header` 改写。[Surge](https://manual.nssurge.com/http/url-rewrite.html) 只应用第一条匹配的透明 URL 改写，不能保证 Loon 的连续修改语义。
- URL `header` 改写与 Request Header/Body Rewrite 混用。[Surge 的处理顺序](https://manual.nssurge.com/http/overview.html) 固定为 Header、URL、Body、Script，当前对可能依赖跨行顺序的组合保守排除。
- Header Rewrite 修改 `Content-Length` 或 `Transfer-Encoding`，或字段名来自可变模块参数。[Surge 文档](https://manual.nssurge.com/http/header-rewrite.html) 明确这种消息边界修改会使请求失败。检查字段名，不扫描 Header 值中的普通文本。

输出校验也执行同样的语义检查。检查范围是单个模块；用户主配置及其他同时启用的模块仍可能产生交互，需要实际流量验证。

### URL Rewrite

```ini
pattern reject
```

转换为：

```ini
pattern _ reject
```

```ini
pattern header replacement
```

转换为：

```ini
pattern replacement header
```

```ini
pattern 302 replacement
```

转换为：

```ini
pattern replacement 302
```

### Map Local

`mock_file` 和旧语法 `data-path` 指向 HTTP(S) 远程文件时，输出 `update-interval={{{MapLocalInterval}}}`，要求 `CORE_VERSION>=6013000`（iOS 6.1 / Mac 6.13）。每个模块共用一个参数，名称冲突时从 `MapLocalInterval2` 起顺延。默认 `86400` 秒，`0` 使用客户端默认的 24 小时，`-1` 关闭自动刷新。内联内容不加刷新参数。独立校验核对原始 URL 列表、间隔绑定、默认值与最低版本。参见 [Surge Map Local](https://manual.nssurge.com/http/map-local.html)。

```ini
pattern reject-dict
```

转换为空 JSON：

```ini
pattern data-type=text data="{}" status-code=200 header="Content-Type:application/json"
```

```ini
pattern reject-img
```

转换为 tiny gif：

```ini
pattern data-type=tiny-gif status-code=200
```

```ini
pattern reject-200
```

转换为空 Body 响应：

```ini
pattern data-type=text data="" status-code=200
```

`mock-response-body` 会转换为 Surge `Map Local` 参数：

- `data-path=` 转为 `data-type=file data=...`
- `data-type=json` 转为 `data-type=text`，并补 `Content-Type:application/json`
- `mock-data-is-base64=true` 转为 `data-type=base64`
- 内联 `data="..."` 如果包含会影响 Surge 解析的引号或换行，会转为 base64，并补合适的 `Content-Type`
- 未指定 `status-code` 时默认补 `status-code=200`
- `status-code` 只接受 Surge Manual 规定的 `200` 至 `999`；超出范围会终止发布

### Body Rewrite

支持以下 JSON 和正则改写：

- `response-body-json-jq`
- `response-body-json-del`
- `response-body-json-replace`
- `response-body-replace-regex`
- `request-body-replace-regex`

其中：

- `response-body-json-jq` 转为 `http-response-jq`。
- `jq-path=<url>` 会尝试抓取远端 jq 内容并内联。抓取失败时报告 `jq-path-inline-failed`，并阻止本次生成结果替换上一版产物。
- 所有 JQ 入口（旧版内联、V2 `json.jq`、远程 `jq-path` / `json.jq_file`，以及 JSON 增删改生成的表达式）共用单行序列化。先按词法去除整行、行尾及文件末尾注释；字符串中的 `#`、空格、转义与嵌套 `\(...)` 插值保持语义。字符串内的实际换行、控制字符及 Unicode 行分隔符转为等价 JSON 转义，不能直接拼接含行尾注释的原始代码。下载缓存保留原文本，缓存命中和外部 loader 同样经过检查。依据 [JQ 注释规则](https://jqlang.org/manual/#comments)、[字符串插值](https://jqlang.org/manual/#string-interpolation) 和 [Surge JQ Body Rewrite](https://manual.nssurge.com/http/body-rewrite.html)。回归依据见 [JQ 注释案例](tests/fixtures/jq-comments/README.md) 和 [全入口审查](tests/fixtures/jq-serialization/README.md)。
- Surge 表达式统一使用外层单引号。JQ 字符串内的单引号写成等价的 `\u0027`，包括插值中的嵌套字符串；不能使用 JQ 不支持的 `\'`，也不能改变已有反斜杠的奇偶性或把字面 `\\u0027` 解码成单引号。空白或纯注释程序按空操作记录并跳过。
- 注释行末奇数个反斜杠的续行语义在 JQ 1.7 和 1.8 间不同；未确认两端运行时版本前，这类程序明确阻断，不能猜测后续代码是否属于注释。代码中的 [`$__loc__`](https://jqlang.org/manual/#__loc__) 依赖源文件名及行号，内联无法保持，因此阻断；字符串字面值或注释中的同名文本不受影响。未闭合字符串或括号也阻断，最终语法仍必须通过真实 `jq` 编译。
- `response-body-json-del` 转为 jq `delpaths(...)`。
- 旧语法和 V2 的 `request.json.delete`、`response.json.delete` 共用分批逻辑。只合并同一次操作中连续、同一父对象下、路径全为静态字符串的不同键。每批最多 32 个路径，合并后的 JQ 表达式最多 2048 个 UTF-8 字节。单个超长路径单独保留，路径非法仍报错。这两个上限是生成策略。
- 遇到重复键、父路径变化或批次上限时另起一批。数组索引单独按顺序执行，例如依次删除下标 0 和 1 时第二次看到的数组已经变化。不同操作、不同 URL 行和用户提供的完整 JQ 表达式互不合并。用真实 jq 对照正常、缺字段、空值和类型异常样本。条目减少量不能直接换算成设备内存收益。
- `response-body-json-replace` 转为带 `try (getpath(...) | has(...)) catch false` 检查的 `setpath`，避免父路径不存在时 jq 报错，也避免目标路径不存在时误建结构。

JSON 路径会在生成 JQ 前完整校验，旧版 JSON 删除/替换和 Rewrite V2 的 JSON 增删改共用此检查：

- 支持非空点分键名、整数下标（如 `data[0].ad`）和简单引号键名（如 `data["ad.config"]`）；保留已有单个前导点的兼容行为（`.data.ads`）。
- 空路径、尾部点、连续点、未闭合下标、缺少分隔符，以及未支持的通配符/切片下标或转义路径均拒绝转换，不自动补全或缩短路径。例如 `data.` 不会转换成删除整个 `data`。
- 旧版 JSON 删除至少需要一个路径；JSON 替换必须提供完整的路径/值参数对，不静默丢弃末尾参数。
- 这类错误记录为 `unsupported-rewrite`，附带源文件名和原始行，并终止本次全量转换；原有 Surge 模块、索引和报告均保持不变。

### Header Rewrite

```ini
pattern response-header-add ...
```

转换为：

```ini
http-response pattern header-add ...
```

```ini
pattern header-replace-regex HeaderName Regex Value
```

转换为：

```ini
http-request pattern header-replace-regex 'HeaderName' 'Regex' 'Value'
```

无法解析或不支持的 rewrite 会进入报告：

- `unsupported-rewrite`
- `unsupported-header-rewrite`

## Script

### http-request / http-response

Loon 脚本：

```ini
http-request pattern script-path=https://example.com/a.js, tag=Name
```

转换为 Surge：

```ini
Name = type=http-request, pattern=pattern, script-path=https://example.com/a.js
```

保留的属性：

- `script-path`
- `requires-body`
- `binary-body-mode`
- `timeout`
- `engine`
- `max-size`
- `ability`
- `script-update-interval`
- `debug`
- `argument`

其中 `requires-body=false` 和 `binary-body-mode=false` 会省略。

旧版 `http-request/http-response` 未指定 `timeout` 时，按 [Loon 旧版文档](https://nsloon.app/docs/Script/) 显式补 `timeout=10`，避免退回 Surge 的 5 秒默认值。用户明确设置的超时原样保留。这里按输入语法区分默认值；`#!loon_version` 是插件最低版本元数据，不用于猜测用户运行版本。新版 Script V2 使用 HTTP 20 秒、Cron/Generic 300 秒。

`argument` 会统一加双引号，内部 `{Name}` 会转换为 `{{{Name}}}`。

### cron

Loon cron：

```ini
cron {Cron} script-path=https://example.com/job.js, tag=Job
```

转换为：

```ini
Job = type=cron, cronexp="{{{Cron}}}", script-path=https://example.com/job.js
```

保留的属性：

- `script-path`
- `timeout`
- `engine`
- `wake-system`
- `script-update-interval`
- `debug`
- `argument`

### generic

Loon generic 与 Surge generic 名称相同，但运行上下文不完全等价。Loon 可以在节点页面手动触发 generic，并通过 `$environment.params.node/nodeInfo` 把被操作节点传给脚本；Surge 官方 generic/Panel 文档没有对应的被选节点参数。因此，本项目不会把任意 Loon generic 直接改名后发布。

只有经过人工核实、脚本本身包含可用 Surge 分支的精确 `script-path` 才会转为：

```ini
Name = type=generic, ...
```

保留的属性：

- `script-path`
- `timeout`
- `engine`
- `script-update-interval`
- `debug`
- `argument`

Loon 的 `img-url` 只用于其 generic 脚本界面，Surge `[Script]` 没有该参数，转换时会移除。

当前核实并允许转换的脚本：

- `NodeLinkCheck/NodeLinkCheck.js`，限下文列出的两个可莉脚本地址前缀，且下载内容须与已审查的 SHA-256 相同
- `https://raw.githubusercontent.com/VirgilClyne/Cloudflare/main/js/1.1.1.1.panel.js`

两种脚本需要不同的参数和面板处理。

- `NodeLinkCheck.js` 自带 Surge 分支并原生读取 `$argument.policy`。转换后增加模块参数 `Policy`（默认 `PROXY`），脚本参数为 `policy={{{Policy}}}`，避免脚本在没有参数时退回配置中的第一个策略组；同时移除只描述 Loon 长按节点流程的 `openUrl`，并注明依赖 Sub-Store 节点数据。
- `1.1.1.1.panel.js` 自带 Surge Panel 返回字段。转换后增加与 Script 同名并关联的 `[Panel]`，查询当前 Surge 路由，同时替换掉 Loon 的“长按节点”说明。

两项适配均记录 `generic-script-adapted`，便于复核实际行为。

含有其他 generic `script-path` 的 Loon 模块会整项排除，不生成 `.sgmodule`，也不写入 Surge 索引，并记录 `module-excluded`。这样避免发布可导入但运行时因缺少 Loon 上下文而报错或检测错误节点的模块。新脚本必须先核对其 Surge 分支和实际调用语义，再加入精确白名单。

### Script V2

按 [Loon Script V2 文档](https://nsloon.app/docs/Script/script_v2/) 识别 `request`、`response`、`cron`、`generic` 和 `network-changed` 五类触发器。模块开始转换前会解析所有 Script V2 行，未知运行上下文不会再误入旧版解析器而阻断整批更新。

目前支持：

- HTTP 单个 URL 正则或固定 URL 等值条件；URL 正则可无 flags 或仅有 `/i`。转换为原生 Surge `http-request` / `http-response`，保持原脚本顺序。
- 固定的 HTTP(S) 脚本地址；不下载或改写 JavaScript 内容。
- 静态五段/六段数字 Cron 表达式，输出带引号的 `cronexp`。
- 省略参数，或静态 String/Raw String 参数；显式空字符串仍输出 `argument=""`。JSON 文本保持 String，不转换为对象。
- 静态 `tag`、`timeout`、`debug`、`enable`，以及 HTTP 的 `requires_body`、`binary_body_mode`。`enable=false` 生成注释行；`binary_body_mode` 不隐式开启 `requires_body`。`img_url` 仅为显示元数据，删除并记录 `script-property-corrected`。
- 默认超时显式输出为 HTTP `20` 秒、Cron/Generic `300` 秒，避免使用 [Surge 的 5 秒默认值](https://manual.nssurge.com/scripting/overview.html)。

此外，Script V2 支持以下受限适配：

- Object 参数：仅精确 URL + SHA-256 白名单中的 Spotify、网易云、YouTube 去广告/字幕及哔哩哔哩的两个 ProtoBuf 脚本；核对其真实 String 解码分支，保留 Boolean/String 类型。仅接受已验证的 switch/select 值域；源码下载失败或 hash 变化记录 `script-verification` 并阻断，不能按临时排除继续发布。
- 动态 Cron：声明默认值和所有有限选项须通过五/六段数字表达式检查；无引号、控制字符、占位符注入。Surge 用户仍须输入合法 Cron。
- 动态 enable 只接受 Boolean switch。独立开关使用 `#` 或空前缀，已核对的哔哩哔哩请求使用下文的行条件。其余共享变量仍排除。
- NodeLinkCheck/WARP 新版 generic 复用专用 Policy/Panel 适配，其他 generic/network-changed 继续排除。V2 NodeLinkCheck 若已有归一化名为 `Policy` 的声明会排除，避免注入参数碰撞；新旧语法 WARP 均在联网验签前排除动态 enable 或静态禁用（旧语法 false/0/off/no 等别名同样处理）；标签含控制字符、占位符、注释标记、逗号、引号或反斜杠等 Panel 引用分隔符也会排除。旧语法不擅自去掉标签引号，未闭合或含尾随文本的带引号标签先记为致命语法错误；模块只适配一条 WARP generic；新旧语法省略 tag 时，Panel 和 Script 均使用同一条脚本实际生成的位置名称，Panel 目标须在展开 enable 前缀后仍唯一；独立校验会拒绝缺失 Panel、固定注释或动态前缀控制的 WARP Script。所有 V2 Script 名称拒绝空格后的注释分隔符，避免定义被截断。

V2 参数使用情况按解析后的变量节点判断；原始字符串、正则及转义字面值不算真实变量引用。输出中看似 `{Name}` 的文本只有在源 AST、section、整条生成行、具体范围及出现次数均证明为字面值时，才豁免残留检测；实际变量仍须转换。字面 `{{{Name}}}` 若会留在 Surge 文本并触发模块插值，则整模块排除；编码到 Base64 mock 后不会触发插值的情况可保留。`jq_file` 同行的本地 Action 可单独提供字面值证明，下载的 JQ 内容不享有豁免，其中的 Surge 三重括号目标宏（含缓存文本）在写入改写行或保留参数声明之前即作为致命错误阻断；远程 JQ 的 URL 条件若含占位符样的字面文本，当前明确排除并且不下载。

Surge 是自由文本参数 UI，无法强制原 Loon 选项范围；仅声明值域内的参数受支持。Script V2 复合条件、未核实 Object、其他动态属性、本地脚本路径、URL `/m` 或 `/s` 仍整模块排除。FollowRSS、IT之家没有 String 参数解码分支；贴吧的分支改变字符串真值；WPS query 分隔符无法无损携带任意输入，目前不强转这些模块。

Surge 原生 `$argument` 是 String，不能对未知脚本把 Loon 对象参数直接序列化后宣称等价。也不能通过脚本内部判断复杂条件后提前返回来模拟 Loon 的第一条完整命中规则，这会截断后续脚本匹配。

含控制字符或类似模块占位符的静态文本目前也会排除。重复/未知属性、错误类型、非正或非有限超时、缺失脚本地址等无效语法仍记录 `unsupported-script` 并阻止替换产物。这里的转换只覆盖配置语义：脚本自身若依赖 Loon API、缺省 `$argument=null` 或专属上下文，仍需检查脚本的 Surge 分支并运行验证。

在进入 Script 适配流程时先预校验旧语法，只有语法合法的未知/未验证能力才可作为普通排除；多 WARP 或未支持 V2 组合不能把旧 Script 的格式错误降级为排除。所有旧版 Script 类型都要求非空 `script-path`。未知属性、冲突的重复属性或无效布尔值会记录为 `unsupported-script` 并阻止发布；相同值的重复属性会安全去重并记录 `script-property-corrected`。

## Script enable 开关

`enable` 是 Loon 脚本行的开关。Surge 模块没有同名字段，常规处理采用 Script-Hub 风格的行前缀方案。

### 哔哩哔哩的布尔开关

对照 [Surge 模块参数](https://manual.nssurge.com/profile/module.html) 与[行条件](https://manual.nssurge.com/profile/requirement.html)。精确验签的哔哩哔哩请求脚本在对应行末使用 `#!REQUIREMENT ('{{{sponsorBlock}}}'=='true')` 或同形式的 `optimizeRequest`。空降助手默认关闭，请求优化默认开启。响应脚本仍收到 JSON Boolean 类型的 `sponsorBlock` 和 `purifyComment`。独立校验核对脚本 URL、行条件、参数模板和默认值。`displayUpList` 允许 `show/hide/auto`，`logLevel` 允许 `off/error/warn/info/debug`。脚本验签和保留排除项依据见[审查记录](tests/fixtures/script-v2-compat/README.md)。

Apple 天气增强的 [WeatherKit v3.1.0](https://github.com/NSRingo/WeatherKit/releases/tag/v3.1.0) 按 `&` 和 `=` 拆分字符串参数，并移除引号。任意输入的令牌可能被截断，无法保证还原，继续排除。

### enable={Arg}

如果 `Arg` 只作为脚本开关使用：

```ini
[Argument]
Capture=select, false, true, tag=Capture

[Script]
http-request ^https://example.com script-path=https://example.com/a.js, tag=Capture, enable={Capture}
```

转换为：

```ini
#!arguments=Capture:#

[Script]
{{{Capture}}}Capture = type=http-request, pattern=^https://example.com, script-path=https://example.com/a.js
```

默认值规则：

- `false`、`0`、`off`、`no`、空值、`#` 转为 `#`，表示默认注释掉脚本行。
- 其他默认值转为空字符串，表示默认启用脚本行。

### enable=true / enable=false

静态开关会直接折叠：

- `enable=false`：脚本行前加 `#`
- `enable=true`：脚本行正常输出

### enable 参数同时也是脚本入参

如果同一个参数既用于 `enable={Arg}`，又用于 `argument={Arg}` 或 cron 表达式，为避免把普通入参默认值改成 `#`，当前不会使用 `{{{Arg}}}` 行前缀开关。

处理方式：

- 保留 `#!arguments=Arg:false` 这类原始布尔默认值。
- 根据默认值静态注释或保留对应脚本行。
- 写入报告 `script-enable-shared-commented` 或 `script-enable-shared-kept`。

这个规则是为了保证脚本运行时拿到的参数类型不被开关前缀破坏。

## MITM

只支持：

```ini
hostname = example.com, *.example.org
```

转换为：

```ini
hostname = %APPEND% example.com, *.example.org
```

其他 MITM 行不会猜测转换，会写入报告 `mitm-unsupported`。

## 上游内容与候选校验

新旧 JQ 使用同一空表达式和已验证修正规则。含 JQ 插值的程序不应用历史表达式替换，避免嵌套字符串被误改；所有入口的去注释与单行序列化仍按上述词法规则执行。生成候选在替换 `Surge/` 前运行完整校验；生产更新强制安装并使用 jq。校验失败保留原产物（不承诺操作系统/磁盘故障下跨目录提交的原子性）。

`source_quality.py` 检查内联 JSON mock 的 UTF-8、Base64 和严格 JSON；生成端再次检查声明 JSON 的 Map Local 实际内容。车来了六个精确来源/URL允许已验证的协议外壳，内部仍须是合法 JSON；不全局放行这类外壳。远程/动态内容不能静态核验时明确记录验证范围。

2026-10-02 已核实的八模块十五处对象/数组变字符串，按文件名、URL、动作、路径和值的精确组合阻断，不自动改写任何普通 JSON String。上述原始缺陷默认继续报错；已单独核对的十月兼容补丁在 `source_repairs.py` 中以完整文件 SHA-256 固定。修复只在内存进行，原始下载文件保留。每条原始行、替换行和最终文件均校验 hash，任何断言失败均不应用部分修复；未知版本记录 `source-repair-blocked`，不得沿用旧补丁。补丁恢复十五处类型、驾校的 URL 和十二个删除字段、顺丰逐字节验证的完整旧 JSON。完整出处和语义回归见 `tests/fixtures/source-repairs/`。独立 validator 会重算修复并逐项核对报告出处，不能通过删掉或伪造报告放行。

### 可莉资源迁移

可莉脚本有两种已核验的地址前缀，分别为 `https://kelee.one/Resource/JavaScript/` 和 `https://hub.kelee.one/js/`。转换器仅在查找审核记录时关联两者，保留原始地址用于下载、验签和输出。路径、大小写、查询参数和片段均须与记录完全匹配。不能按文件名、任意镜像或相似域名套用适配。新旧 JQ 地址均从插件指定位置读取，沿用原有内联和编译检查。

2026-12-26 的[源文件复核](tests/fixtures/source-repairs/README.md)增加了独立的完整文件摘要和行号。十一份文件沿用已核验的修补语义，其中一行需按迁移后的脚本地址核对新旧行摘要。驾校一点通已经由上游恢复 URL 条件和十二个删除路径，仅接受核实过的修正版原文。头部、注释和换行仍参与版本判断。

### 转换前的资源检查

- 抓取列表、插件、远程 JQ、脚本和 Map Local 文件时，检查下载地址及每次重定向。拒绝明显的本地目标，包括私网、回环、链路本地 IP 和本地域名。此检查只看地址文本，不验证域名解析结果。
- 生成模块时，去除作者字段中的内网链接，保留署名和其他公开链接。带内网链接的打开地址、主页和图标不写入模块。实际脚本路径、Map Local 文件或内联响应引用内网资源时排除整个模块。检查范围限于资源位置和解码后的响应内容，匹配条件和 IP 分流规则不受影响。
- 完成本地语法检查后，转换器读取上述两个前缀下的脚本，每次转换按完整 URL 缓存，单个文件限 8 MiB。下载失败、空正文、未知 HTML 响应或已核验脚本摘要变化会阻止发布。已确认失效的地址按下文名单排除。检查不执行 JS，也不访问脚本里的链接。
- 脚本文本中的内网 HTTP(S) 资源会导致引用模块被排除。为保留设备本机工具的接口调用，脚本正文中的回环地址不单独触发排除。静态扫描可能命中注释，也无法覆盖动态拼接的地址。后续转换会复查内网资源，恢复公开链接即可重新参与转换。外部第三方脚本的正文检查由远程审计提示。

## 报告类型

`Surge/convert-report.json` 用于记录成功转换后仍需人工知情的项目。转换期间也使用相同类型收集错误，但致命错误会直接终止任务，不覆盖上一版报告和模块。当前常见类型：

- `argument-unused-dropped`：Loon 声明了参数，但任何生成行都未引用，参数已从 Surge 输出删除。
- `script-object-adapted`：按精确源码版本核对的 String 解码器映射 Object 参数，报告源码 SHA-256；发布后远程 URL 仍可变。
- `script-dynamic-cron-adapted`：通过声明检查的参数化 Cron。
- `source-quality-unverified`：远程/动态 JSON 内容不在本次离线内容验证范围。
- `metadata-link-removed` 记录从模块头部移除内网链接的字段名。
- `module-excluded` 下的 `reason=non-public-resource` 记录包含内网资源的模块。远程脚本命中时还记录脚本地址和下载内容的 SHA-256。
- `source-repair-applied`：按精确源版本应用已审查补丁，记录原始/修复/历史文件 hash 和行 hash；原始下载不变。
- `source-repair-blocked`：已审查文件遇到未知版本，或补丁断言失败，致命。
- `source-quality`：已确认的源 JSON 损坏或已验证类型漂移，致命。
- `script-verification`：必需脚本源码无法下载或版本与已审查版本不符，致命。
- `generic-script-adapted`：已核实的 generic 使用其原生 Surge 接口补充了 Policy 参数或 Panel 配置。
- `module-excluded`：模块含有尚无映射的 Loon Rule 策略、未经核实的 generic 脚本、未适配的 Rewrite V2 正则或 Script V2 等，已从 Surge 输出和索引中排除。
- `script-enable-requirement` 记录已核对的布尔开关与行条件绑定。
- `script-enable-toggle-emitted`：`enable={Arg}` 已转为 Surge 行前缀开关。
- `script-enable-shared-commented`：`enable` 参数同时是脚本入参，脚本行按默认值静态注释，参数默认值保留。
- `script-enable-direct-commented`：`enable=false` 已转为注释脚本行。
- `script-enable-direct-kept`：`enable=true` 已直接保留脚本行。
- `script-property-corrected`：相同值的重复 Script 属性已安全去重。
- `rewrite-empty-skipped`：上游存在空 JQ，Surge 不接受空程序，因此跳过该无有效操作的行。
- `rewrite-action-corrected`：上游把完整 `del(...)` JQ 写在 JSON delete Action 后，按完整 JQ 原样转换，避免按空格拆坏。
- `jq-expression-corrected`：上游 JQ 缺少变量绑定所需的分组，补齐括号后再输出。
- `general-pass-through`：`[General]` 项无已核验映射、值无效或重复，阻止发布。
- `jq-path-inline-failed`：远端 jq 抓取失败，保留原表达式。
- `unsupported-rewrite`：Rewrite 动作不支持、无法解析，或 JSON 路径/参数不完整、无法安全转换。
- `unsupported-header-rewrite`：Header rewrite 无法解析。
- `unsupported-script`：Script 行不支持或无法解析。
- `unsupported-rule`：Loon Rule 类型/option 未知、字段不完整或逻辑 matcher 无法安全转换。
- `unsupported-section`：Loon 出现未知的非空 section，或仅大小写不同的重复 section。
- `unsupported-ip-rewrite`：IP Rewrite 地址、动作或 section 重复不符合 Loon 语法。
- `argument-parse`：Argument 行无法解析。
- `argument-default`：Argument 行找不到默认值，或默认值含无法写入单行 Surge 参数表的实际换行。
- `argument-name-collision`：参数名归一化后重名。
- `mitm-unsupported`：MITM 行不支持。
- `unsupported-system`：Loon 平台限制无法映射为 Surge 的 `ios/mac`。

`argument-unused-dropped`、`general-noop-skipped`、`ip-rewrite-duplicate-skipped`、`generic-script-adapted`、`script-object-adapted`、`script-dynamic-cron-adapted`、`script-http-name-shared`、`source-quality-unverified`、`source-repair-applied`、`module-excluded`、`script-enable-*`、`script-property-corrected`、`rewrite-empty-skipped`、`rewrite-action-corrected` 和 `jq-expression-corrected` 是成功生成后的知情报告；其中 `module-excluded` 表示对应模块没有发布到 Surge。`source-repair-blocked`、`source-quality`、`script-verification`、`general-pass-through`、`jq-path-inline-failed`、`unsupported-*`、`argument-parse`、`argument-default`、`argument-name-collision`、`mitm-unsupported` 属于致命转换错误；出现时 GitHub Action 失败并保留上一版 Surge 产物。

因此，成功生成的 `convert-report.json` 中存在 warning 不等于模块不可用。当前上游的空 JQ 和错标 JQ 会被明确记录，不会生成空规则或拆坏的规则。

## 当前安全边界

- `PROXY` 使用可配置的模块参数，`REJECT-DROP` 和 `REJECT-NO-DROP` 使用同名内置策略。
- 源文件的规则顺序及每个 IP 条件的 DNS 解析选择均纳入独立产物校验。
- 不把共享脚本参数强行改成 `#` 开关。
- 不把未经核实的 Loon generic 当作 Surge generic 发布。
- 不把尚未核实条件、正则和属性映射的 Loon Script V2 强行改写为 Surge Script。
- 不把远程脚本中的平台检测标记当作已证明有效的分支保护，也不把未命中新 API 文本当作运行兼容性保证。
- 不原样透传未知 Rule 类型，也不静默忽略未知的非空 Loon section。
- 不把畸形 JSON 路径缩短为父路径，也不静默忽略不成对的 JSON 替换参数。
- 不静默吞掉未知语法，无法安全转换时终止整次生成并保留上一版产物。

## 十二月 URL 匹配修复

`Umetrip_remove_ads.lpx` 第 14、17 行和 `Remove_ads_by_keli.lpx` 第 119 行将错误的 `^http?:` 改为 `^https?:`。航旅纵横脚本把 IP 和域名放入同一个非捕获分组，协议、完整路径和结尾约束同时作用于两个分支。保留原 MITM 范围，HTTPS 路径匹配仍依赖实际解密条件。三处修复均校验完整源文件、行及输出摘要，历史版本存在同样的问题，未使用历史豁免。详见[原始样本和审查依据](tests/fixtures/source-repairs/README.md)。

## 通用兼容性审计

以下检查按规则结构和脚本引用类型运行。报告只给出复核线索，独立于阻止发布的语法、源内容和脚本版本校验。不会自动扩大解密范围、放宽 URL、改写远端脚本或改变请求的放行行为。

### 模块 URL 和解密覆盖

`scripts/audit_module_rules.py` 离线读取生成的模块，写入 `.tmp/module-rule-audit.json`。按模块、提示类型和检查目标合并行号，覆盖 [HTTP 路由规则](https://manual.nssurge.com/rules/http.html)及逻辑子规则、URL / Header / Body Rewrite、Map Local 和 HTTP Script 的 URL 匹配条件，包括可重新启用的脚本。重定向目标、响应正文和脚本下载地址不参与检查。

- `mitm-uncovered` 表示模块自身的 [MITM 名单](https://manual.nssurge.com/http/mitm.html)没有包含某个候选 HTTPS 主机。按显式域名、端口、通配符和排除项的先后顺序检查。主配置或其他模块可能补齐，实际解密还受 SNI 和证书校验等影响。直接添加域名可能导致应用连接失败。
- 识别常见的 URL 前缀，包括转义冒号、转义斜线和外层捕获组。主机支持分组、分支、可选项和单个数字。可见 HTTPS 字样但前缀无法解析、主机部分超过 512 个字符、超过 64 个候选或遇到动态表达式时标记 `mitm-unresolved`。不执行上游正则，不推断任意 ICU 表达式的完整匹配范围。
- `regex-first-query-key` 提示简单路径要求某个查询参数排在首位，`regex-path-end` 提示路径以 `$` 结束，`regex-http-typo` 提示 `http?` 中可选的是字母 p。严格匹配可能符合作者意图，需要对照真实请求。

### HTTP 脚本

`scripts/check_remote_scripts.py` 按 URL 去重下载，记录引用的脚本类型和模块行号。对同一 URL 的多个绑定分别考虑请求和响应阶段。命中以下情况会列入 `needs-review`，不会执行代码。

- `$done-empty-request` 检查请求脚本里直接出现的空参数调用。[Surge 请求脚本手册](https://manual.nssurge.com/scripting/http-request.html)规定它放行请求，只有明确需要中断的分支才应使用 `abort: true`。定时任务和普通响应脚本中的空调用不触发此项。
- `$done-string-status` 检查[响应状态码](https://manual.nssurge.com/scripting/http-response.html)及请求脚本构造的模拟响应，提示直接写成字符串的状态码或 HTTP 状态行。扫描这两类调用时跳过常见的注释、字符串和正则字面量。词法检查无法完整解析 JavaScript，也不判断分支可达性。

## 当前验证口径

每次调整转换规则后，应至少执行：

```powershell
python scripts\convert_kelee_to_surge.py --input-dir Loon --output-dir Surge --report-path Surge\convert-report.json
python scripts\validate_surge_modules.py --loon-dir Loon --surge-dir Surge --report-path Surge\convert-report.json
python -m unittest discover -s tests
python scripts\audit_module_rules.py
python scripts\check_remote_scripts.py
git diff --check
```

macOS 上额外运行 `swift tests/verify_url_ignore_case.swift` 和 `swift tests/verify_body_regex_flags.swift`，检查 URL 忽略大小写及 Body 全部 `i/m/s` 组合的匹配、捕获范围和替换结果。可使用 Surge CLI 的 `--check` 检查临时完整配置（展开模块参数、去掉模块追加标记，并补齐 `FINAL,DIRECT`）；这不等同于真实流量验证。

`map_local` 和 `map_local_summary` 单独统计远程 Map Local 文件的下载状态、大小、SHA-256 和引用位置。按 iOS 限制最多读取 15 MiB 加一个检测字节，空文件、超限和下载失败会进入报告，`--strict` 会返回非零。二进制文件不作为脚本解析。远程脚本报告独立写入 `.tmp/remote-script-audit.json`，CI 则保存为 Actions 附件。报告按 URL 去重，包含禁用脚本的引用，记录 SHA-256、最终下载地址、引用模块与行号，并扫描新 API 的点号/方括号写法。API 命中与 `$loon` / Surge 环境标记只提供人工复核线索，可能命中注释或字符串，也不能追踪别名、动态属性或外部加载代码。普通网络错误形成报告项；程序异常仍使检查失败。默认不因单个远程脚本问题阻断转换，可用 `--strict` 收紧。

`UNAVAILABLE_SCRIPT_URLS` 保存已核实失效的精确脚本地址。旧地址[返回 404](tests/fixtures/october-2026/unavailable-scripts.json)，新地址[返回 HTML 页面](tests/fixtures/script-v2-compat/README.md)。实际 Script 路径引用这些 URL（包括禁用脚本）的整个模块记录 `module-excluded`，附 `reason=unavailable-remote-script`，从 Surge 产物、索引和网站列表移除。原始 Loon 下载保持完整。参数字符串里出现同一 URL 不触发隐藏。语法检查先于隐藏，独立产物校验也拒绝这些引用。

这份名单不随单次联网失败自动增减。上游换用新路径后按正常流程重新转换；原路径恢复时，先复查资源内容与兼容性，再移除名单项。已隐藏模块不会进入发布产物的远程审计，因此需从转换报告查看隐藏原因，不能将零下载失败理解为这些 URL 已修复。

还应扫描生成的 `Surge/*.sgmodule`，确认：

- 没有 Loon `enable=` 或 `enabled?=` 残留。
- 没有 Loon Rewrite V2 的 `request if ... then` 或 `response if ... then` 残留。
- 所有 `http-request-jq`、`http-response-jq` 表达式均通过真实 `jq` 编译。批量检查将表达式直接放入 `empty` 下游，确保未定义函数或变量也被检查，同时不执行程序；不能只定义未引用的包装函数来代替编译。包装括号独占行，避免被表达式末尾注释吞掉；编译错误按实际行映射回模块文件及行号。
- 没有旧式 `%Arg%` 或裸 `{Arg}` 占位符残留，模块参数应使用 `{{{Arg}}}`。
- `#!arguments` 使用 `name:default,name2:default` 表格语法，参数名唯一，且每个参数都被生成内容引用。
- URL Rewrite 的拒绝行使用 `_ reject`。
- 模块 `[Rule]` 使用已核对的规则类型、四种内置策略或绑定源 `PROXY` 的参数。按源文件逐条核对规则顺序、逻辑子条件、策略、`pre-matching` 和 `no-resolve`。
- `#!system` 只可能是 `ios` 或 `mac`。
- 模块参数、域名 `extended-matching`、普通 `[Body Rewrite]` / `[Map Local]` 使用 `CORE_VERSION>=20`；JQ、`pre-matching`、URL-REGEX `extended-matching`、带引号的代理组参数、引号参数默认值及 Script 双引号值中的引号/反斜杠转义使用保守门槛 `CORE_VERSION>=6008000`。
- 新增的 TUN/IP Rewrite、域名通配符和 Mac 进程路径功能要求 `CORE_VERSION>=6010000`；General 的路由追加、IPv6 禁用和 IP Rewrite 的地址、动作、重复项均独立校验。
- 所有 Map Local `status-code` 都在 `200` 至 `999`。
- Surge 清单与 `module-excluded` 报告合起来完整覆盖全部 Loon 模块。
- 每个动态 `[Panel]` 引用的 `script-name` 都存在于同一模块的 `[Script]`。
- 非拒绝策略没有 `pre-matching`。
- 需要 `extended-matching` 的域名类、`URL-REGEX` 规则已经补齐。

## 真机验证

静态校验可以确认语法形状、占位符、section、规则策略和 JQ 编译，但不能证明 Surge 的参数 UI、MITM、第三方脚本及目标 App 的实际行为。以下项目必须在最新版 Surge 真机上验证。

测试前先备份当前配置，安装并信任 Surge MITM CA；只在测试期间启用对应模块，查看 Surge 日志和最近请求，完成后删除临时模块。

### 1. 模块参数与 enable 行前缀

使用 `WPS每日签到.sgmodule`：

1. 导入后打开模块参数，确认 `CaptureCookie` 默认值显示为 `#`，`CRONEXP` 显示为 `0 8 * * *`，且无未使用的 `DAY`。
2. 保持 `CaptureCookie=#`，重新应用模块；捕获 Cookie 的 http-request 脚本应保持禁用。
3. 将 `CaptureCookie` 清空并重新应用；该脚本应启用，cron 表达式仍应完整保留空格。
4. 若 Surge 不允许保存空参数、保留了 `{{{CaptureCookie}}}`，或脚本状态与预期相反，则 `enable={Arg}` 行前缀方案不能视为可用。

### 2. Rewrite V2 转换

使用 `Telegram重定向.sgmodule`：

1. 在参数中分别选择 `tg` 和 `sg`。
2. 打开带路径捕获的 `https://t.me/<name>` 链接。
3. 确认重定向协议随参数变化，`<name>` 被完整带入目标 URL，Surge 日志没有 URL Rewrite 解析错误。

### 3. HTTP Rewrite、Map Local 与 JQ

至少分别测试：`小蚕霸王餐去广告.sgmodule` 的 Header Rewrite、`36氪去广告.sgmodule` 的 Body Rewrite/Map Local，以及一个含 `http-response-jq` 的常用模块。

1. 启用 MITM 和模块，清除目标 App 缓存后重新发起请求。
2. 在最近请求中确认命中了对应 URL，响应被修改，日志中没有正则、JQ、Body Rewrite 或 Map Local 错误。
3. JQ Body Rewrite 官方最低版本是 Surge iOS 5.14 / Mac 5.9。项目为 JQ 模块使用已确认兼容的保守门槛 `CORE_VERSION>=6008000`（iOS 5.21 / Mac 6.8 对应的共同 Core）；仍应使用最新版 Surge 实测。

### 4. generic 与 Panel

- `WARP节点查询.sgmodule`：Panel 能显示并刷新当前 Surge 路由信息，日志无脚本异常。
- `代理链路检测.sgmodule`：准备有效的 Sub-Store 节点数据，分别选择两个真实策略，确认 `$argument.policy` 生效且检测的是所选策略。

### 5. 平台限制

在 iOS 导入 `555电影去广告.sgmodule`，确认 `#!system=ios` 被接受；再在 Surge Mac 尝试同一模块，确认客户端按平台限制拒绝或隐藏。`YouTube去广告.sgmodule` 不带平台限制，应能在两端导入。

### 6. 规则命中与代理组参数

启用「广告平台拦截器」后，可用 `surge-cli rule explain init.sms.mob.com` 核对命中的模块、直连规则和最终策略，再用同一父域下未获放行的名称检查拒绝规则。使用 BoxJs 或 Sub-Store 时，将 `ProxyPolicy` 填为主配置中实际使用的代理或策略组，检查对应模块域名的规则命中结果。规则推演与客户端真实请求分别记录。
