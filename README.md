# Surge 自用分流规则

[![Merge Surge Rules 运行状态](https://github.com/Moorigin/Surge/actions/workflows/merge-surge-rules.yml/badge.svg?branch=main)](https://github.com/Moorigin/Surge/actions/workflows/merge-surge-rules.yml)
[![规则最后更新时间（北京时间）](Rule/badges/updated.svg)](https://github.com/Moorigin/Surge/commits/main/Rule/)

[![中国大陆规则数](Rule/badges/Mainland_China.svg)](Rule/Mainland_China.list)
[![香港规则数](Rule/badges/Hong_Kong.svg)](Rule/Hong_Kong.list)
[![日本规则数](Rule/badges/Japan.svg)](Rule/Japan.list)
[![美国规则数](Rule/badges/United_States.svg)](Rule/United_States.list)

本仓库将上游规则和自定义规则按地区合并，生成可供 Surge 订阅的 `.list` 文件。每个地区可以单独订阅，使用哪个策略由你的 Surge 配置决定。

## 订阅链接

| 地区 | 规则示例 | 订阅地址 |
| --- | --- | --- |
| 中国大陆 | 国内服务、国内CDN、chnroutes2国内IP段 | [Mainland_China.list](https://raw.githubusercontent.com/Moorigin/Surge/main/Rule/Mainland_China.list) |
| 香港 | Supercell、Charles Schwab、Longbridge | [Hong_Kong.list](https://raw.githubusercontent.com/Moorigin/Surge/main/Rule/Hong_Kong.list) |
| 日本 | DLsite、DMM | [Japan.list](https://raw.githubusercontent.com/Moorigin/Surge/main/Rule/Japan.list) |
| 美国 | Anthropic、Google AI Studio、OpenAI | [United_States.list](https://raw.githubusercontent.com/Moorigin/Surge/main/Rule/United_States.list) |

复制所需的 `RULE-SET` 行到 Surge 配置的 `[Rule]` 段，放在 `FINAL` 之前。将 `🇭🇰HKG`、`🇯🇵JPN`、`🇺🇸LAX` 换成你已有的策略组名。示例中中国大陆使用直连。

```ini
[Rule]
RULE-SET,https://raw.githubusercontent.com/Moorigin/Surge/main/Rule/Hong_Kong.list,🇭🇰HKG,extended-matching
RULE-SET,https://raw.githubusercontent.com/Moorigin/Surge/main/Rule/Japan.list,🇯🇵JPN,extended-matching
RULE-SET,https://raw.githubusercontent.com/Moorigin/Surge/main/Rule/United_States.list,🇺🇸LAX,extended-matching
RULE-SET,https://raw.githubusercontent.com/Moorigin/Surge/main/Rule/Mainland_China.list,DIRECT
```

## 在 rule-sources.yaml 中维护规则

编辑 [Config/rule-sources.yaml](Config/rule-sources.yaml)。[Rule/](Rule/) 下的文件由 GitHub Actions 生成，手动改动可能在下次合并时被覆盖。

以下示例展示配置片段。请在已有的同名字段下增改条目，保留其他地区的配置。YAML 用空格缩进，地区名与订阅文件名去掉 `.list` 后一致，区分大小写。

### 1. 配置规则来源 `sources`

每个来源用 `label` 指定目标地区。同一地区可以配置多个来源。下面是仓库中已有的 TikTok 来源。

```yaml
sources:
  - label: "United_States"
    url: "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge/TikTok/TikTok.list"
    trim_inline_comments: true
```

| 字段 | 用法 |
| --- | --- |
| `label` | 目标地区，只能使用英文字母、数字、下划线和短横线。新增地区时先在 `sources` 中声明来源。 |
| `url` / `path` | 二选一。远程文件填 `url`，仓库内文件填相对于仓库根目录的 `path`。 |
| `format` | 默认 `auto`。优先将 `.txt` 识别为网段列表，再根据 `.conf` 后缀或配置段标题识别 Surge 配置，其余按 `list` 解析。可手动指定 `txt`、`conf` 或 `list`。 |
| `trim_inline_comments` | 设为 `true` 时，去掉 `list` 规则末尾由空白和 `#` 引出的注释。 |
| `no_resolve` | 按来源设置，适用于 `IP-CIDR`、`IP-CIDR6`、`GEOIP` 和 `IP-ASN`。设为 `true` 时补齐标记，设为 `false` 或省略时移除上游标记。 |
| `allow_types` | 可选的规则类型列表，例如 `["DOMAIN", "DOMAIN-SUFFIX"]`。留空时保留全部支持的类型。 |
| `policies` | 仅用于 `conf`。按原策略名筛选，例如 `["Proxy", "🇺🇸LAX"]`。 |

导入完整 Surge 配置时，脚本只读取 `[Rule]` 段，移除策略名，保留 `no-resolve` 等匹配参数，跳过 `FINAL`、`RULE-SET`、`DOMAIN-SET` 和 `SCRIPT`。建议明确填写 `policies`，否则原来指向 `DIRECT` 和 `REJECT` 的条件也会并入同一地区。

#### 按来源设置 `no_resolve`

在来源条目下，将 `no_resolve` 与 `url` 或 `path` 对齐。下面的示例会移除该来源中 CIDR 规则已有的 `no-resolve`。

```yaml
sources:
  - label: "Mainland_China"
    url: "https://raw.githubusercontent.com/SukkaLab/ruleset.skk.moe/master/List/ip/china_ip.conf"
    trim_inline_comments: true
    no_resolve: false
```

| 来源设置 | 上游有 `no-resolve` | 上游无 `no-resolve` |
| --- | --- | --- |
| `true` | 保留，不重复追加 | 追加 |
| `false` 或省略 | 移除 | 保持不带标记 |

例如，开启后，`GEOIP,HK` 会变为 `GEOIP,HK,no-resolve`。关闭或省略时，`IP-ASN,132203,no-resolve` 会变为 `IP-ASN,132203`。其他匹配参数保持不变。域名规则和手写的 `custom_rules` 不受该开关影响。

如果 `.txt` 文件包含 `GEOIP` 或 `IP-ASN` 等完整规则，请指定 `format: list`。默认的 `txt` 格式只读取裸 CIDR 网段。

脚本先按来源转换，再执行排除和地区内去重。使用精确匹配时，`false` 对应的排除项写成 `IP-CIDR,1.0.1.0/24`，`true` 对应的排除项写成 `IP-CIDR,1.0.1.0/24,no-resolve`。同一地区内，若其他来源或手写规则仍提供同一网段的带标记版本，去重时仍优先保留带标记的版本。

#### 导入 GeoIP 网段列表（`.txt`）

以下两个来源仅作示例，默认未启用。第一项按 URL 后缀自动识别，保留默认行为。第二项显式指定格式并开启 `no_resolve`。仓库内的 `path` 也支持相同写法。

```yaml
sources:
  - label: "Mainland_China"
    url: "https://raw.githubusercontent.com/Hackl0us/GeoIP2-CN/release/CN-ip-cidr.txt"
  - label: "Mainland_China"
    url: "https://raw.githubusercontent.com/misakaio/chnroutes2/refs/heads/master/chnroutes.txt"
    format: txt
    no_resolve: true
```

每行写一个带前缀长度的网段。脚本忽略空行、以 `#`、`;`、`//` 开头的注释和用空白隔开的行尾注释，按 IP 版本补全规则类型。

| 输入网段 | 省略或设置 `no_resolve: false` | 设置 `no_resolve: true` |
| --- | --- | --- |
| `1.0.1.0/24` | `IP-CIDR,1.0.1.0/24` | `IP-CIDR,1.0.1.0/24,no-resolve` |
| `2001:db8::/32` | `IP-CIDR6,2001:db8::/32` | `IP-CIDR6,2001:db8::/32,no-resolve` |

脚本不会把重叠网段合并为更大的网段。若文件已包含规则类型，指定 `format: list`。

网段必须使用网络地址。例如 `192.0.2.1/24` 会报错并停止本次发布，日志会标出来源和行号。该网段应写为 `192.0.2.0/24`。

### 2. 添加自定义规则 `custom_rules`

找到已有地区，在列表末尾追加规则。每行写一条完整规则，用引号包住，不写策略名。下面三条示例都会进入 `Rule/United_States.list`。

```yaml
custom_rules:
  United_States:
    - "DOMAIN-SUFFIX,example.com"
    - "PROCESS-NAME,/Applications/Example.app/"
    - "IP-CIDR,192.0.2.0/24,no-resolve"
```

自定义规则和来源规则一起排序、去重。某地区不需要自定义规则时，可将该地区设为 `[]`。如果只想撤销一条手动添加的规则，删除对应行即可。若上游也提供了这条规则，使用地区级排除可阻止它再次出现。

### 3. 排除规则 `exclude`

**地区级排除**适用于该地区的所有来源和自定义规则。在顶层 `exclude` 下填写地区名。以下示例会从美国列表中排除两条规则，即使它们也出现在 `custom_rules` 中。

```yaml
exclude:
  United_States:
    - "DOMAIN-SUFFIX,example.com"
    - "IP-CIDR,192.0.2.0/24,no-resolve"
```

**来源级排除**只影响指定来源，其他来源和自定义规则仍可提供同一条规则。以已有的 TikTok 条目为例，将 `exclude` 与 `url` 或 `path` 对齐。

```yaml
sources:
  - label: "United_States"
    url: "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge/TikTok/TikTok.list"
    trim_inline_comments: true
    exclude:
      - "DOMAIN-SUFFIX,tiktok.com"
```

排除在去重前执行，默认按规整空白后的**整条规则精确匹配**，区分大小写，`*` 不会展开。例如，排除 `DOMAIN-SUFFIX,example.com` 不会移除 `DOMAIN,api.example.com`。

**按地址范围排除**已在中国大陆、香港、日本和美国启用。各地区独立处理 `exclude` 中的网段，互不影响。地区级排除项中不带附加参数的 `IP-CIDR` 和 `IP-CIDR6` 按地址范围生效。若上游或自定义规则覆盖更大的网段，脚本会拆分该网段，保留排除范围之外的地址及原有参数。带参数的排除项和来源级排除仍按完整规则匹配。

中国移动香港的排除项取自 IPinfo 公开页面 [AS9231](https://ipinfo.io/AS9231) 和 [AS137872](https://ipinfo.io/AS137872) 的网段表。工作流使用 YAML 中的清单，页面变更时需同步更新清单。

### 4. 调整合并与发布选项 `options`

| 字段 | 当前值 | 作用 |
| --- | --- | --- |
| `sort` | `true` | 按规则文本排序。关闭后按来源顺序合并，再追加自定义规则。 |
| `deduplicate` | `true` | 仅在同一地区内去重，并剔除被覆盖的域名规则和 IPv4、IPv6 子网。设为 `false` 时关闭上述处理。 |
| `exclude_subnets` | `[Mainland_China, Hong_Kong, Japan, United_States]` | 指定启用地区级网段排除的地区。省略或设为 `[]` 时只做精确匹配。 |
| `normalize_whitespace` | `true` | 合并连续空白，去掉首尾空白。 |
| `max_drop_percent` | `50` | 单个地区规则数比已发布版本减少超过 50% 时，停止整批发布。恰好减少 50% 可以发布，清空始终被拦截。 |
| `delete_orphan_outputs` | `false` | 从配置移除某地区后，保留原来的订阅文件。 |

排除和网段拆分完成后，每个地区独立去重。同一类型内，`IP-CIDR` 和 `IP-CIDR6` 按网络地址及前缀长度去重，`GEOIP` 按国家或地区代码去重（忽略大小写），`IP-ASN` 按 ASN 编号去重（忽略前导零）。这四类规则的匹配值相同时，优先保留带 `no-resolve` 的版本。其他类型按完整规则去重。

同一地区内，脚本会剔除被以下规则覆盖的 `DOMAIN` 和 `DOMAIN-SUFFIX`，比较时忽略大小写。

- `DOMAIN-SUFFIX,example.com` 按完整域名层级匹配，忽略域名末尾的点。它覆盖 `DOMAIN,example.com`、`DOMAIN,api.example.com` 和 `DOMAIN-SUFFIX,shop.example.com`，不会覆盖 `DOMAIN,notexample.com`。
- `DOMAIN-KEYWORD,tiktok` 匹配域名中任意位置的连续文本。它覆盖 `DOMAIN,p16-tiktokcdn-com.example` 和 `DOMAIN-SUFFIX,tiktokcdn.com`。关键词中的点按字面匹配，包括末尾的点。

被排除的后缀和关键词不参与覆盖判断。若待剔除的规则带有覆盖它的规则所缺少的匹配参数（如 `extended-matching`），则保留该规则。此处理不会剔除 `DOMAIN-KEYWORD`、`DOMAIN-WILDCARD` 或其他地区的规则。

IPv4 和 IPv6 网段分别检查。例如，同一地区已有 `IP-CIDR,192.0.2.0/24` 时，会剔除 `IP-CIDR,192.0.2.128/25,no-resolve`。大网段保留原有参数，不继承小网段的标记。相邻网段不会自动合并，其他地区的相同子网也不受影响。

例如，同一地区同时出现 `GEOIP,HK` 和 `GEOIP,HK,no-resolve` 时，无论顺序如何，只保留后者。其他地区的 `GEOIP,HK` 不受影响。`IP-ASN,64500` 和 `IP-ASN,64500,no-resolve` 也遵循相同规则。优先级相同时保留最先出现的规则。

## GitHub Actions 自动更新

顶部的状态徽章显示 `main` 分支的工作流状态。地区徽章统计各订阅文件中的实际规则条数，点击可查看列表。最后更新时间取四个地区中最近一次规则变更的北京时间，检查后内容未变时保留原时间。

[Merge Surge Rules](https://github.com/Moorigin/Surge/actions/workflows/merge-surge-rules.yml) 支持三种触发方式。

| 触发方式 | 运行条件 |
| --- | --- |
| 定时 | 计划每天 18:00 UTC 运行，对应北京时间次日 02:00。 |
| 推送 | 推送的改动涉及 [配置文件](Config/rule-sources.yaml)、[合并脚本](Scripts/merge_rules.py)、[测试文件](Tests/test_merge_rules.py) 或 [工作流文件](.github/workflows/merge-surge-rules.yml) 中的任意一个。 |
| 手动 | 进入上方工作流页面，点击 **Run workflow**，选择 `main` 并确认运行。 |

如果只更新了 `path` 指向的本地规则文件，可以手动运行工作流立即合并，或等待下次定时任务。

1. 工作流使用 Python 3.11 和 PyYAML，先运行**单元测试**，再读取各来源。遇到网络错误时，首次请求失败后最多重试 3 次。
2. 脚本按地区**合并和校验**规则，应用排除、去重和排序。任一来源下载失败、没有可用规则，或任一地区触发防误删保护时，工作流会停止发布，保留上一版订阅。
3. 全部校验通过后，只有 `Rule/` 内容发生变化才会**自动提交并推送**。上述订阅链接指向 `main` 分支，更新后无需更换地址。

排查失败时，打开对应运行的 `build` 日志。查看 **Test rule merging** 判断测试是否通过，再到 **Merge Rules** 搜索 `[ERROR]`，定位失败的来源或触发保护的地区。主动删除或排除的规则也计入降幅。
