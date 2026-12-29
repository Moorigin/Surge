# Surge 自用分流规则

[![Merge Surge Rules 运行状态](https://github.com/Moorigin/Surge/actions/workflows/merge-surge-rules.yml/badge.svg?branch=main)](https://github.com/Moorigin/Surge/actions/workflows/merge-surge-rules.yml)
[![规则最后更新时间（北京时间）](Rule/badges/updated.svg)](https://github.com/Moorigin/Surge/commits/main/Rule/)

**规则统计**

[![中国大陆规则数](Rule/badges/Mainland_China.svg)](Rule/rule-statistics.json)
[![香港规则数](Rule/badges/Hong_Kong.svg)](Rule/rule-statistics.json)
[![日本规则数](Rule/badges/Japan.svg)](Rule/rule-statistics.json)
[![美国规则数](Rule/badges/United_States.svg)](Rule/rule-statistics.json)
[![广告规则数](Rule/badges/Ads.svg)](Rule/rule-statistics.json)
[![广告例外数](Rule/badges/Ads_Exclude.svg)](Rule/rule-statistics.json)
[![广告自动排除数](Rule/badges/Ads_Auto_Exclude.svg)](Rule/Ads_Auto_Exclude.json)
[![HTTPDNS 规则数](Rule/badges/HTTPDNS.svg)](Rule/rule-statistics.json)

本仓库按标签合并上游规则和自定义规则，生成可供 Surge 订阅的 `.list` 文件。各地区、Ads 和 HTTPDNS 均可独立订阅，使用哪个策略由你的 Surge 配置决定。

## 订阅链接

| 标签 | 规则示例 | 订阅地址 |
| --- | --- | --- |
| Ads | AWAvenue Ads Rule、Sukka's Reject Ruleset | [Ads.list](https://raw.githubusercontent.com/Moorigin/Surge/main/Rule/Domain_Set/Ads.list) |
| HTTPDNS | 常见HTTPDNS服务器的域名、IPv4和IPv6网段 | [HTTPDNS.list](https://raw.githubusercontent.com/Moorigin/Surge/main/Rule/HTTPDNS.list) |
| 中国大陆 | 国内服务、国内CDN、chnroutes2国内IP段 | [Mainland_China.list](https://raw.githubusercontent.com/Moorigin/Surge/main/Rule/Mainland_China.list) |
| 香港 | Supercell、Charles Schwab、Longbridge | [Hong_Kong.list](https://raw.githubusercontent.com/Moorigin/Surge/main/Rule/Hong_Kong.list) |
| 日本 | DLsite、DMM、Melonbooks | [Japan.list](https://raw.githubusercontent.com/Moorigin/Surge/main/Rule/Japan.list) |
| 美国 | Anthropic、Google AI Studio、OpenAI | [United_States.list](https://raw.githubusercontent.com/Moorigin/Surge/main/Rule/United_States.list) |

复制所需的 `RULE-SET` 行到 Surge 配置的 `[Rule]` 段，放在 `FINAL` 之前。如需拦截 Ads 或 HTTPDNS，请将其 `REJECT` 规则放在地区分流规则之前。将 `🇭🇰HKG`、`🇯🇵JPN`、`🇺🇸LAX` 换成你已有的策略组名。示例中中国大陆使用直连。

```ini
[Rule]
AND,((DOMAIN-SET,https://raw.githubusercontent.com/Moorigin/Surge/main/Rule/Domain_Set/Ads.list,extended-matching),(NOT,((DOMAIN-SET,https://raw.githubusercontent.com/Moorigin/Surge/main/Rule/Domain_Set/Ads_Exclude.list,extended-matching)))),REJECT,pre-matching
RULE-SET,https://raw.githubusercontent.com/Moorigin/Surge/main/Rule/HTTPDNS.list,REJECT,extended-matching,pre-matching
RULE-SET,https://raw.githubusercontent.com/Moorigin/Surge/main/Rule/Hong_Kong.list,🇭🇰HKG,extended-matching
RULE-SET,https://raw.githubusercontent.com/Moorigin/Surge/main/Rule/Japan.list,🇯🇵JPN,extended-matching
RULE-SET,https://raw.githubusercontent.com/Moorigin/Surge/main/Rule/United_States.list,🇺🇸LAX,extended-matching
RULE-SET,https://raw.githubusercontent.com/Moorigin/Surge/main/Rule/Mainland_China.list,DIRECT
```

各地区单独生成，不跨地区去重。按 [Surge 的匹配顺序](https://manual.nssurge.com/rules/overview.html)，先命中的规则决定策略。需要例外时，可在订阅前添加更具体的规则。

### Ads

**广告拦截和例外**使用 [Ads.list](https://raw.githubusercontent.com/Moorigin/Surge/main/Rule/Domain_Set/Ads.list) 和 [Ads_Exclude.list](https://raw.githubusercontent.com/Moorigin/Surge/main/Rule/Domain_Set/Ads_Exclude.list)。在 Surge 的 `[Rule]` 中，用下面这一行**替换原来的单独 Ads 拦截规则**，放在各地区分流规则之前。保留旧的 `DOMAIN-SET,…/Ads.list,REJECT` 会导致例外域名再次被拦截。

```ini
AND,((DOMAIN-SET,https://raw.githubusercontent.com/Moorigin/Surge/main/Rule/Domain_Set/Ads.list,extended-matching),(NOT,((DOMAIN-SET,https://raw.githubusercontent.com/Moorigin/Surge/main/Rule/Domain_Set/Ads_Exclude.list,extended-matching)))),REJECT,pre-matching
```

这条 [Surge 逻辑规则](https://manual.nssurge.com/rules/logical.html) 仅在域名命中 Ads 且未命中例外时执行 `REJECT`。命中例外时继续匹配后续规则，不强制直连。首次设置或修改例外后，请在 Surge 中刷新这两个域名集。

Ads 合并以下两个来源，统一去重、排序，并按来源分别检查规则数量降幅。

- [AWAvenue Ads Rule](https://github.com/TG-Twilight/AWAvenue-Ads-Rule) 的 [Surge 域名集](https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/Filters/AWAvenue-Ads-Rule-Surge.list)（[GPLv3](https://github.com/TG-Twilight/AWAvenue-Ads-Rule/blob/main/LICENSE)）
- [Sukka's Ruleset](https://ruleset.skk.moe/) 的 [Reject Base 域名集](https://ruleset.skk.moe/List/domainset/reject.conf)（上游标注 AGPL 3.0），涵盖广告、跟踪和挖矿域名。Action 从 [Sukka 官方 GitHub 镜像](https://raw.githubusercontent.com/SukkaLab/ruleset.skk.moe/master/List/domainset/reject.conf) 下载。

其他标签的域名集按 `Rule/Domain_Set/<label>.list` 单独订阅，不需要广告例外规则。

按 [Surge 域名集格式](https://manual.nssurge.com/rules/domain.html)，`example.com` 只匹配该域名，`.example.com` 匹配域名本身和所有子域名。同一订阅内忽略大小写、去掉末尾的点并去重。例如 `.example.com` 覆盖 `example.com`、`a.example.com` 和 `.a.example.com`，保留 `notexample.com`。两个订阅独立去重，跨地区也互不影响。

#### Ads 自动排除与子域名例外

在 [Config/rule-sources.yaml](Config/rule-sources.yaml) 现有的 `options` 下设置参与检查的地区。当前已启用中国大陆、香港、日本和美国。只检查日本和美国时改为 `[Japan, United_States]`。设为 `[]` 或省略该项即可关闭。

```yaml
options:
  ads_auto_exclude: [Mainland_China, Hong_Kong, Japan, United_States]
```

每次合并先应用手动排除，完成各地区的内部去重，再用保留下来的地区规则检查 Ads。只比较无附加参数的 `DOMAIN`、`DOMAIN-SUFFIX` 及对应的 DOMAIN-SET 条目，忽略大小写和域名末尾的点。上游与自定义规则都参与。关键词、通配符、带 `extended-matching` 的规则和非域名规则均跳过。

| 地区规则 | Ads 条目 | 处理结果 |
| --- | --- | --- |
| `DOMAIN,api.example.com` | `api.example.com` | 精确匹配范围相同，移除 Ads 条目 |
| `DOMAIN-SUFFIX,example.com` 或 `.example.com` | `.example.com` | 后缀范围相同，移除 Ads 条目 |
| `DOMAIN,api.example.com` | `.example.com` | 保留 Ads 后缀，将 `api.example.com` 写入例外，仅放过该主机 |
| `DOMAIN-SUFFIX,pay.example.com` | `.example.com` | 保留 Ads 后缀，将 `.pay.example.com` 写入例外，放过该域名及其子域名 |
| `DOMAIN-SUFFIX,example.com` | `.ads.example.com` | 保留子域名拦截 |
| `DOMAIN,example.com` | `.example.com` | 精确域名和后缀范围不同，保留 |
| `DOMAIN-SUFFIX,example.com` | `example.com` | 精确域名和后缀范围不同，保留 |

脚本按以下顺序处理，地区订阅保持不变。

1. **移除完全重叠项**。在 Ads 内部去重之前，删除与地区规则范围相同的条目。例如，移除 `.example.com` 后，独立列出的 `.ads.example.com` 仍可拦截广告。
2. **为地区子域名生成例外**。在 Ads 去重后，检查 [Ads.list](Rule/Domain_Set/Ads.list) 中仍生效的上级后缀。被覆盖的地区子域名按原匹配范围写入 [Ads_Exclude.list](Rule/Domain_Set/Ads_Exclude.list)，即使第一步已删除同名条目也会检查。只按完整域名层级判断，`.example.com` 不会为 `badexample.com` 或同名的 `DOMAIN,example.com` 生成例外。

自动例外通过上方的 `AND` / `NOT` 组合规则生效。每次成功合并都会重新计算，地区规则或 Ads 上级后缀消失后，对应的自动例外也会移除。脚本不会改写 `exclude.Ads`。

[自动排除明细](Rule/Ads_Auto_Exclude.json) 中的 `count` 和 `rules` 记录直接移除项，`exception_count` 和 `exceptions` 记录最终写入的自动例外及其上级后缀 `ads_suffix`。每类按域名和匹配范围去重，并列出所有命中地区。两类可能包含同一个域名，不能直接相加。Action 日志中搜索 `Ads auto` 可查看两类数量。

#### Ads 自定义规则和排除规则

在 [Config/rule-sources.yaml](Config/rule-sources.yaml) 中找到 `custom_rules` 和 `exclude` 下的 `Ads: []`，按需替换对应的空列表。保留其他标签，不要重复添加顶层键。下例使用示例域名，请换成实际域名。

```yaml
custom_rules:
  Ads:
    - "banner.example.com"
    - ".tracker.example.com"

exclude:
  Ads:
    - "api.tracker.example.com"
    - ".pay.tracker.example.com"
```

- **添加拦截**时，`banner.example.com` 只匹配该域名，`.tracker.example.com` 匹配 `tracker.example.com` 及其所有子域名。要加入 [Ads.list](Rule/Domain_Set/Ads.list)，直接写域名。带 `DOMAIN,` 或 `DOMAIN-SUFFIX,` 的规则会进入独立的 RULE-SET。
- **设置例外**时，使用顶层 `exclude.Ads`。不带前导点只排除该域名，带前导点同时排除其所有子域名。来源内的 `exclude` 仅删除本来源的对应条目，不生成全局例外。

| 示例请求 | Ads 处理结果 |
| --- | --- |
| `api.tracker.example.com` | 精确例外，继续分流 |
| `cdn.api.tracker.example.com` | 仍被 `.tracker.example.com` 拦截 |
| `pay.tracker.example.com`、`img.pay.tracker.example.com` | 后缀例外，继续分流 |
| `tracker.example.com`、`other.tracker.example.com` | 继续拦截 |

手动排除优先处理。脚本将仍与拦截范围重叠的手动例外和自动例外合并到 `Ads_Exclude.list`，去掉重复项和已被上级例外覆盖的子项。相同例外只计为手动例外。`Ads_Exclude` 由脚本生成，无需在 `sources` 中添加。

**清空手动例外**时，将 `exclude` 下的 Ads 恢复为 `Ads: []`，自动例外仍然生效。如需同时关闭两种自动处理，将 `options.ads_auto_exclude` 设为 `[]`。没有生效的例外时，Action 仍会发布 `Ads_Exclude.list`，用一个 [保留的 .invalid 域名](https://www.rfc-editor.org/rfc/rfc6761.html#section-6.4) 作精确占位，避免空文件并替换旧例外。占位项不匹配 Ads，文件头和徽章均计为 0。无需更改上面的逻辑规则。

### HTTPDNS

HTTPDNS 使用 [VirgilClyne/GetSomeFries 的 HTTPDNS.Block.list](https://raw.githubusercontent.com/VirgilClyne/GetSomeFries/main/ruleset/HTTPDNS.Block.list)。上游同时包含域名和 IP 规则，`format: auto` 将它们合并到 [Rule/HTTPDNS.list](Rule/HTTPDNS.list)。

在 [Config/rule-sources.yaml](Config/rule-sources.yaml) 的 `custom_rules` 和 `exclude` 下分别找到 `HTTPDNS: []`，按需替换对应的空列表。以下示例未启用。

```yaml
custom_rules:
  HTTPDNS:
    - "DOMAIN,dns.example.com"
    - "DOMAIN-SUFFIX,resolver.example.org"
    - "IP-CIDR,192.0.2.10/32,no-resolve"
    - "IP-CIDR6,2001:db8::10/128,no-resolve"

exclude:
  HTTPDNS:
    - "DOMAIN,httpdns.alicdn.com"
    - "IP-CIDR,203.107.1.0/24,no-resolve"
```

- **添加拦截**时，在 `custom_rules.HTTPDNS` 中写完整规则，省略策略名。裸域名会进入独立的 DOMAIN-SET。当前来源的 `no_resolve: true` 只处理上游 IP 规则，自定义 IP 规则需要自行写入 `no-resolve`。
- **移除规则**时，在 `exclude.HTTPDNS` 中复制订阅中的完整条目，包括 IP 规则的 `no-resolve`。排除同时作用于 HTTPDNS 上游和自定义规则。当前 HTTPDNS 未启用网段拆分，排除单个 IP 无法从更大的网段中扣除该地址。
- 排除仅影响 HTTPDNS 列表。域名仍可能命中其他后缀规则或 Ads 订阅。如需撤销配置，将相应列表恢复为 `HTTPDNS: []`。

## 在 rule-sources.yaml 中维护规则

编辑 [Config/rule-sources.yaml](Config/rule-sources.yaml)。[Rule/](Rule/) 下的文件由 GitHub Actions 生成，手动改动可能在下次合并时被覆盖。

以下示例展示配置片段。请在已有的同名字段下增改条目，保留其他地区的配置。YAML 用空格缩进，地区名与订阅文件名去掉 `.list` 后一致，区分大小写。

同一层级的键名必须唯一。多个来源可使用相同的 `label`，每个来源单独写成一个列表项。布尔开关使用不带引号的 `true` 或 `false`。重复键、未知字段、无效类型或引用未声明地区的配置会中止发布。

### 1. 配置规则来源 `sources`

每个来源用 `label` 指定目标地区。同一地区可以配置多个来源。下面是仓库中已有的 TikTok 来源。

```yaml
sources:
  - label: "United_States"
    url: "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge/TikTok/TikTok.list"
    no_resolve: true
    trim_inline_comments: true
```

| 字段 | 用法 |
| --- | --- |
| `label` | 目标地区，只能使用英文字母、数字、下划线和短横线。新增地区时先在 `sources` 中声明来源。 |
| `url` / `path` | 二选一。远程文件填 HTTP(S) 地址，仓库内文件填相对于仓库根目录的路径，不含 `..`。 |
| `format` | 可选 `auto`（默认）、`rule-set`、`domain-set`。按来源指定输出类型，所有后缀共用同一套解析逻辑。 |
| `trim_inline_comments` | 设为 `true` 时去掉完整规则中空白引出的 `#`、`;`、`//` 行尾注释。引号中的内容保留。转换裸域名、裸 CIDR 或输出域名集时始终移除注释。 |
| `no_resolve` | 按来源设置，适用于 `IP-CIDR`、`IP-CIDR6`、`GEOIP` 和 `IP-ASN`。设为 `true` 时补齐标记，设为 `false` 或省略时移除上游标记。 |
| `allow_types` | 可选的规则类型列表，例如 `["DOMAIN", "DOMAIN-SUFFIX"]`。留空时保留全部支持的类型。 |

#### 选择输出类型

`.list`、`.conf`、`.txt` 和无扩展名文件都只写分流规则，每行一条。忽略 BOM、空行和整行注释。旧的 `format: list/conf/txt` 需改用下面的值或省略。已移除 `policies` 和完整配置导入，含配置段、策略名或非法规则的来源会中止整批发布。

| format | 整个来源的处理方式 |
| --- | --- |
| `auto` | 所有有效行都是裸域名或前导点域名时生成 DOMAIN-SET。出现任何带类型的规则或裸 CIDR 时，整个来源归入 RULE-SET，即使全是 `DOMAIN` 和 `DOMAIN-SUFFIX`。 |
| `rule-set` | 强制生成 RULE-SET。将 `example.com` 和 `.example.com` 分别转换为 `DOMAIN,example.com` 和 `DOMAIN-SUFFIX,example.com`。 |
| `domain-set` | 强制生成 DOMAIN-SET。支持裸域名和不带匹配参数的 `DOMAIN`、`DOMAIN-SUFFIX`。无法无损转换的规则（如关键词、通配符、IP 或带 `extended-matching` 的域名）会中止发布。 |

每个来源先按完整内容判断类型，再执行 `allow_types` 筛选，最后转换输出。可按下例从混合文件中主动提取域名。过滤后仍有不兼容的规则会报错。DOMAIN-SET 忽略 `no_resolve` 和网段拆分设置，YAML 字段类型仍须正确。

```yaml
sources:
  - label: Japan
    url: "https://example.com/services.txt"
    format: rule-set
  - label: Japan
    url: "https://example.com/domains.conf"
    format: domain-set
    allow_types: ["DOMAIN", "DOMAIN-SUFFIX"]
```

以上两个示例地址需要替换。合并后分别生成 `Rule/Japan.list` 和 `Rule/Domain_Set/Japan.list`。每种类型只有存在来源或有效自定义规则时才生成文件。

#### 按来源设置 `no_resolve`

在来源条目下，将 `no_resolve` 与 `url` 或 `path` 对齐。当前中国大陆所有来源都设为 `false`，香港、日本、美国和 HTTPDNS 来源都设为 `true`。下例展示已有的中国大陆来源。

```yaml
sources:
  - label: "Mainland_China"
    url: "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge/WeChat/WeChat.list"
    trim_inline_comments: true
    no_resolve: false
```

| 来源设置 | 上游有 `no-resolve` | 上游无 `no-resolve` |
| --- | --- | --- |
| `true` | 保留第一个标记，移除多余标记 | 追加 |
| `false` 或省略 | 移除 | 保持不带标记 |

例如，开启后，`GEOIP,HK` 会变为 `GEOIP,HK,no-resolve`。关闭或省略时，`IP-ASN,132203,no-resolve` 会变为 `IP-ASN,132203`。其他匹配参数保持不变。域名规则和手写的 `custom_rules` 不受该开关影响。

脚本先按来源转换，再执行排除和地区内去重。使用精确匹配时，`false` 对应的排除项写成 `IP-CIDR,1.0.1.0/24`，`true` 对应的排除项写成 `IP-CIDR,1.0.1.0/24,no-resolve`。同一地区内，若其他来源或手写规则仍提供同一网段的带标记版本，去重时仍优先保留带标记的版本。

#### 导入 GeoIP 网段列表

中国大陆已启用 chnroutes2，按每行的 CIDR 内容自动识别。修改下面的已有条目即可。请勿重复添加同一来源，尤其要避免两个版本的 `no_resolve` 设置相反。

```yaml
sources:
  - label: "Mainland_China"
    url: "https://raw.githubusercontent.com/misakaio/chnroutes2/master/chnroutes.txt"
    no_resolve: false
    trim_inline_comments: true
```

[Hackl0us/GeoIP2-CN](https://raw.githubusercontent.com/Hackl0us/GeoIP2-CN/release/CN-ip-cidr.txt) 也使用这种格式，当前未启用。

每行写一个带前缀长度的网段。脚本忽略空行、以 `#`、`;`、`//` 开头的注释和用空白隔开的行尾注释，按 IP 版本补全规则类型。

| 输入网段 | 省略或设置 `no_resolve: false` | 设置 `no_resolve: true` |
| --- | --- | --- |
| `1.0.1.0/24` | `IP-CIDR,1.0.1.0/24` | `IP-CIDR,1.0.1.0/24,no-resolve` |
| `2001:db8::/32` | `IP-CIDR6,2001:db8::/32` | `IP-CIDR6,2001:db8::/32,no-resolve` |

脚本不会把重叠网段合并为更大的网段。同一文件可以混合裸网段和完整规则。

网段必须使用网络地址。例如 `192.0.2.1/24` 会报错并停止本次发布，日志会标出来源和行号。该网段应写为 `192.0.2.0/24`。

### 2. 添加自定义规则 `custom_rules`

专用订阅的写法见 [HTTPDNS 自定义规则和排除规则](#httpdns-自定义规则和排除规则) 和 [Ads 自定义规则和排除规则](#ads-自定义规则和排除规则)。

找到已有地区，在列表末尾追加规则。每行写一条完整规则，用引号包住，不写策略名。下面三条示例都会进入 `Rule/United_States.list`。

```yaml
custom_rules:
  United_States:
    - "DOMAIN-SUFFIX,example.com"
    - "PROCESS-NAME,/Applications/Example.app/"
    - "IP-CIDR,192.0.2.0/24,no-resolve"
```

在同一列表中还可添加 `"www.example.com"` 或 `".example.org"`，这两项只进入 `Rule/Domain_Set/United_States.list`。自定义规则无需指定 `format`。

自定义规则和来源规则一起排序、去重。某地区不需要自定义规则时，可将该地区设为 `[]`。如果只想撤销一条手动添加的规则，删除对应行即可。若上游也提供了这条规则，使用地区级排除可阻止它再次出现。

#### 发布前校验

- `.list`、`custom_rules` 和 `exclude` 只写匹配条件和适用参数。策略名和 `pre-matching` 不能直接写入订阅。
- `IP-CIDR` 对应 IPv4，`IP-CIDR6` 对应 IPv6。带前缀的网段必须对齐，单个地址可以省略掩码。裸网段仍要求前缀长度。
- `IP-ASN` 接受十进制编号及可选的 `AS` 前缀，编号范围为 1 至 4294967295。`GEOIP` 检查两位英文字母格式。两者也允许 `UNKNOWN`，客户端版本要求见 [Surge IP 规则](https://manual.nssurge.com/rules/ip.html)。
- 脚本还检查域名标签、端口范围、引号配对和匹配参数。它不验证某个 ASN 是否已分配，也不执行 Surge 的正则表达式引擎。错误日志会指出来源和行号，或 YAML 中的配置位置。

### 3. 排除规则 `exclude`

排除 HTTPDNS 条目时请保留匹配参数，详见 [HTTPDNS 自定义规则和排除规则](#httpdns-自定义规则和排除规则)。排除广告域名时请留意前导点，详见 [Ads 自定义规则和排除规则](#ads-自定义规则和排除规则)。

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
    no_resolve: true
    trim_inline_comments: true
    exclude:
      - "DOMAIN-SUFFIX,capcut.com"
```

排除在去重前执行，按**转换后的输出格式**填写。DOMAIN-SET 用 `example.com` 或 `.example.com`，忽略大小写。除上述 Ads 组合规则外，排除只删除对应条目。例如，单独排除 `api.example.com` 无法阻止更宽的 `.example.com` 匹配该域名。

RULE-SET 默认按规整空白后的**整条规则精确匹配**，区分大小写，`*` 不会展开。例如，排除 `DOMAIN-SUFFIX,example.com` 不会移除 `DOMAIN,api.example.com`。

美国订阅已排除 `DOMAIN-KEYWORD,tiktok`，因此 `DOMAIN-SUFFIX,tiktok.com` 和 `DOMAIN-WILDCARD,*tiktok*.akamaized.net` 等具体规则会保留。如果希望单个域名始终使用指定策略，可把例外规则写在 Surge 的 `RULE-SET` 之前。

**按地址范围排除**已在中国大陆、香港、日本和美国启用。各地区独立处理 `exclude` 中的网段，互不影响。地区级排除项中不带附加参数的 `IP-CIDR` 和 `IP-CIDR6` 按地址范围生效。若上游或自定义规则覆盖更大的网段，脚本会拆分该网段，保留排除范围之外的地址及原有参数。带参数的排除项和来源级排除仍按完整规则匹配。

中国移动香港的排除项按 [AS9231](https://ipinfo.io/AS9231) 和 [AS137872](https://ipinfo.io/AS137872) 分组。AS137872 另补入了 [HE](https://bgp.he.net/AS137872#_prefixes) 和 [bgp.tools](https://bgp.tools/as/137872#prefixes) 均列出的 `223.122.17.0/24` 和 `223.122.25.0/24`。工作流只使用 YAML 清单，路由变化时需重新核对。

### 4. 调整合并与发布选项 `options`

| 字段 | 当前值 | 作用 |
| --- | --- | --- |
| `sort` | `true` | 按规则文本排序。关闭后按来源顺序合并，再追加自定义规则。 |
| `deduplicate` | `true` | 仅在同一地区内去重，并剔除被覆盖的域名规则和 IPv4、IPv6 子网。设为 `false` 时关闭上述处理。 |
| `exclude_subnets` | `[Mainland_China, Hong_Kong, Japan, United_States]` | 指定启用地区级网段排除的地区。省略或设为 `[]` 时只做精确匹配。 |
| `ads_auto_exclude` | `[Mainland_China, Hong_Kong, Japan, United_States]` | 从 Ads 移除同范围条目，为仍被 Ads 上级后缀覆盖的地区子域名生成例外。填写已声明的地区标签，不可包含 Ads。省略或设为 `[]` 时关闭。 |
| `normalize_whitespace` | `true` | 合并连续空白，去掉首尾空白。 |
| `max_drop_percent` | `30` | 同一地区内，任一上游来源的有效规则数比上次成功发布减少超过 30% 时，停止整批发布。恰好减少 30% 可以发布。省略时默认 30%。 |
| `delete_orphan_outputs` | `false` | 某地区或类型不再配置时默认保留原文件，设为 `true` 可清理两个目录中的旧订阅。 |

排除和网段拆分完成后，每个地区独立去重。`IP-CIDR` 和 `IP-CIDR6` 按网络地址及前缀长度比较，`GEOIP` 忽略大小写，`IP-ASN` 忽略 `AS` 前缀的大小写和编号前导零。`AS006949` 与 `6949` 视为同一 ASN。`UNKNOWN` 在同类型内忽略大小写。匹配值和其他参数相同时优先保留带 `no-resolve` 的版本，其他参数不同的规则分别保留。其他类型先按完整规则去重。

同一地区内，脚本会剔除被后缀、关键词或通配符完整覆盖的域名规则，比较时忽略大小写。

- `DOMAIN-SUFFIX,example.com` 按完整域名层级匹配，忽略域名末尾的点。它覆盖 `DOMAIN,example.com`、`DOMAIN,api.example.com` 和 `DOMAIN-SUFFIX,shop.example.com`，不会覆盖 `DOMAIN,notexample.com`。
- `DOMAIN-KEYWORD,tiktok` 匹配域名中任意位置的连续文本。它覆盖 `DOMAIN,p16-tiktokcdn-com.example` 和 `DOMAIN-SUFFIX,tiktokcdn.com`。关键词中的点按字面匹配，包括末尾的点。
- 同地区的 `DOMAIN-KEYWORD` 之间也按字面子串判断覆盖。例如，`tiktok` 覆盖 `tiktokcdn` 和 `api.tiktok`，但不覆盖 `tik-tok`。关键词中的 `*` 和 `?` 按普通字符处理。关键词和匹配参数等价时保留最先出现的原始规则。
- 同地区的 `DOMAIN-WILDCARD` 能匹配包含某个关键词的所有域名时，会剔除对应的 `DOMAIN-KEYWORD`。例如，`*tik*tok*` 覆盖关键词 `tiktok`，而 `tik*tok` 无法匹配 `api.tiktok.com`，因此两条都保留。范围和参数等价时优先保留通配符规则，例如 `*tiktok*` 与关键词 `tiktok` 只保留前者。
- `DOMAIN-WILDCARD` 的所有匹配结果都落在同地区的某条后缀规则内时，会剔除该通配符规则。例如，`DOMAIN-SUFFIX,example.com` 覆盖 `*.example.com` 和 `cdn-?.eu.example.com`。`*example.com` 还可能匹配 `notexample.com`，因此保留。
- 通配符规则的固定片段完整包含同地区的关键词时也会剔除。例如，`DOMAIN-KEYWORD,tiktok` 覆盖 `DOMAIN-WILDCARD,*tiktok*.akamaized.net`。而 `tik*tok.example`、`tik?tok.example` 和 `tik[tx]ok.example` 都可能匹配不含 `tiktok` 的域名，因此保留。
- 同地区的 `DOMAIN-WILDCARD` 之间也会检查完整覆盖。例如，`cdn-*.example.com` 覆盖 `cdn-?.example.com` 和 `cdn-[a-c].example.com`。`api*.example.com` 与 `*cdn.example.com` 仅部分重叠，两条均保留。范围及参数等价时保留最先出现的原始规则。遇到有歧义或过于复杂、无法确认覆盖的模式时，保留原规则。
- 保留下来的 `DOMAIN-WILDCARD` 可以剔除匹配的 `DOMAIN`。例如，`*tiktok*.akamaized.net` 覆盖 `p16-tiktokcdn-com.akamaized.net`。
- 通配符必须同时匹配域名本身和所有子域名，才能剔除对应的 `DOMAIN-SUFFIX`。例如，`*.example.com` 覆盖 `DOMAIN-SUFFIX,shop.example.com`，但不匹配 `example.com` 本身。若与 `DOMAIN-SUFFIX,example.com` 同时出现且参数相同，则保留后缀规则。

被排除的规则不参与覆盖判断。若待剔除的规则带有覆盖它的规则所缺少的匹配参数（如 `extended-matching`），则保留该规则。去重只影响当前地区的合并结果，不改写 YAML 中的自定义规则。

IPv4 和 IPv6 网段分别检查。例如，同一地区已有 `IP-CIDR,192.0.2.0/24` 时，会剔除 `IP-CIDR,192.0.2.128/25,no-resolve`。反过来，若大网段带 `no-resolve` 而小网段不带，会保留小网段，使它仍能触发 DNS 查询。其他匹配参数不同时也分别保留。相邻网段不会自动合并。

例如，同一地区同时出现 `GEOIP,HK` 和 `GEOIP,HK,no-resolve` 时，无论顺序如何，只保留后者。其他地区的 `GEOIP,HK` 不受影响。`IP-ASN,64500` 和 `IP-ASN,64500,no-resolve` 也遵循相同规则。优先级相同时保留最先出现的规则。

### 5. 按上游来源防误删

脚本逐一检查 `sources` 中的 URL 和本地文件。每个地区单独计算，比较的是同一来源经过解析和 `allow_types` 筛选后的有效规则条数。计数发生在排除、网段拆分和去重之前。**增删 `custom_rules` 不计入降幅**，手动排除和 Ads 自动排除也不影响上游计数。

| 上次成功时 | 本次 | 结果 |
| ---: | ---: | --- |
| 100 | 70 | 降幅恰好 30%，允许发布 |
| 100 | 69 | 降幅为 31%，即使同地区其他来源增加，也停止全部地区的发布 |

[Rule/source-counts.json](Rule/source-counts.json) 保存上次成功发布的输出类型和来源计数。旧版纯数字计数按 RULE-SET 读取，升级后仍参与降幅检查。来源按地区、地址和 `allow_types` 区分。若 `auto` 识别的输出类型发生变化，整批停止发布。核对上游后，显式指定目标 `format` 可以确认转换，原有数量保护仍然生效。重新排列来源不影响比较。新增来源首次成功时建立基线，主动从配置中移除的来源不再比较。即使合并后的订阅没有变化，来源计数变化也会保存，订阅更新时间保持不变。

下载失败、来源没有有效规则或地区最终订阅为空时，仍会停止发布。任何来源触发保护时，所有地区的订阅、徽章和计数都保留上一版。先在日志中核对来源及前后条数，检查上游内容是否完整。若上游已恢复，重新运行工作流即可。

## 规则数量统计

顶部每个标签显示一个规则数徽章。点击徽章可查看 [统计明细](Rule/rule-statistics.json)，订阅地址见[订阅链接](#订阅链接)。Action 在发布后按标签读取两种订阅文件，忽略注释和空行，按下式计算。

```text
total = rule_set + domain_set - duplicates
```

`rule_set` 和 `domain_set` 分别是两个文件的实际规则数，缺少的文件计为 0。`duplicates` 是同一标签下两种格式中完全等价的规则对数。每行最多配对一次，忽略域名大小写和末尾的点，保留前导点代表的后缀语义。

| RULE-SET 条目 | DOMAIN-SET 条目 | 合计 | 原因 |
| --- | --- | ---: | --- |
| `DOMAIN,API.Example.com.` | `api.example.com` | 1 | 精确域名相同 |
| `DOMAIN-SUFFIX,example.com` | `.example.com` | 1 | 后缀相同 |
| `DOMAIN,example.com` | `.example.com` | 2 | 精确域名和后缀范围不同 |
| `DOMAIN-SUFFIX,example.com` | `api.example.com` | 2 | 上级后缀仅覆盖子域名 |
| `DOMAIN,example.com,extended-matching` | `example.com` | 2 | 匹配参数不同 |

只有无附加参数的 `DOMAIN` 和 `DOMAIN-SUFFIX` 参与跨格式配对。关键词、通配符、IP 等规则各自计数。不同标签独立统计。即使关闭 `deduplicate`，统计仍只扣除跨格式配对的条目，同一文件中的重复行按实际行数计算。

**跨格式去重仅影响统计**。两个文件都保留各自的规则，文件内去重、Ads 自动排除和上游数量降幅保护沿用现有逻辑。广告例外和广告自动排除分别显示，不计入广告规则总数。空例外文件中的占位域名计为 0。

## GitHub Actions 自动更新

顶部的状态徽章显示 `main` 分支的工作流状态。“广告例外”统计手动和自动例外合并去重后的总数，“广告自动排除”统计本次因范围完全相同而移除的条目数。最后更新时间取各订阅文件中最近一次规则变更的北京时间。仅刷新统计或徽章时，订阅更新时间保持不变。

[Merge Surge Rules](https://github.com/Moorigin/Surge/actions/workflows/merge-surge-rules.yml) 支持三种触发方式。

| 触发方式 | 运行条件 |
| --- | --- |
| 定时 | 计划每天 18:00 UTC 运行，对应北京时间次日 02:00。 |
| 推送 | 推送的改动涉及 [配置文件](Config/rule-sources.yaml)、[合并脚本](Scripts/merge_rules.py)、[测试文件](Tests/test_merge_rules.py) 或 [工作流文件](.github/workflows/merge-surge-rules.yml) 中的任意一个。 |
| 手动 | 进入上方工作流页面，点击 **Run workflow**，选择 `main` 并确认运行。 |

如果只更新了 `path` 指向的本地规则文件，可以手动运行工作流立即合并，或等待下次定时任务。

1. 工作流使用 Python 3.11 和 PyYAML，先运行**单元测试**，再读取各来源。遇到网络错误时，首次请求失败后最多重试 3 次。
2. 脚本逐个检查上游来源的有效规则数量。校验通过后，先合并各地区规则，再移除 Ads 完全重叠项，完成去重和排序后生成子域名例外。最后按发布文件更新[规则统计](Rule/rule-statistics.json)、排除明细与徽章。
3. 全部校验通过后，只有 `Rule/` 内容发生变化才会**自动提交并推送**。成功后上传两种类型的订阅文件，测试、合并或推送失败时跳过上传。订阅链接指向 `main` 分支，更新后无需更换地址。

同一分支的工作流串行执行，正在运行的任务会继续完成。队列只保留最新的待运行任务，轮到它时检出该分支的最新版本，包含上一轮发布结果。不同分支互不阻塞。

排查失败时，打开对应运行的 `build` 日志。查看 **Test rule merging** 判断测试是否通过，再到 **Merge Rules** 搜索 `[ERROR]`。触发降幅保护时，日志会列出地区、来源、前后条数、实际降幅和阈值。
