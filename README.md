# DNS 答复溯源服务（dns-answer-trace）

> 值班场景：客户端把 `www.example.test` 解析到了错误地址 `203.0.113.66`。
> 值班员需要从**同一递归解析器**的抓包摘要出发，追查这条答复究竟是哪台
> **权威实例**的哪个**历史版本**、在什么**取回时刻**发出的；别名（CNAME）
> 与目标 A 还可能来自两台不同的权威实例。

本项目用 **FastAPI** 实现该溯源能力，并提供 **Docker Compose** 一键启动与
可直接点击试用的 **Swagger UI（`/docs`）**。

---

## 1. 核心思路（TTL 反推 + 整批一致性）

每条抓包观测包含：时刻 `t`、域名 `qname`、记录值 `value`、剩余 TTL `r`。
权威历史版本包含：实例 `instance_id`、版本 `version_id`、记录值、**原始 TTL `T0`**、
**生效时段 `[valid_from, valid_to)`**。

对同一个缓存代（同一条缓存到期前不会刷新）：

```
E = t + r                      # 该缓存项的到期时刻（整秒），同一代内恒定
R = E - T0                     # 递归解析器从权威实例取回该版本的时刻
r(t) = T0 - (t - R)            # 按整秒扣减
```

因此一批观测只要属于同一缓存代，它们的 `t + r` 必然相等；聚类后用历史版本的
`T0` 反推 `R`，再校验：

1. 记录值规范化后相等（A 按 IP、CNAME 按域名，大小写/末尾根点归一）；
2. 所有观测的剩余 TTL 都不超过 `T0`，且逐点满足整秒扣减；
3. `R` 落在该版本生效时段内（默认半开 `[from, to)`，可选闭区间）；
4. 若存在上一缓存代，`R` 不得早于旧代到期时刻（到期前不刷新）。

全部条件满足的 `(实例, 版本, 取回时刻)` 都是“能解释整批抓包”的候选；
候选可能有多个（不同实例报送了相同值/TTL/重叠窗口），服务会**全部列出并标记
歧义**，由值班员结合权威侧日志定责。

CNAME 段与其目标 A 段分别匹配；若两段首选候选落在不同实例，输出
`CROSS_INSTANCE_RETRIEVAL` 跨实例链路结论。

### 找不到候选时的三类归因

| 诊断码 | 含义 |
| --- | --- |
| `CAPTURE_CONFLICT_SAME_INSTANT` / `CAPTURE_CONFLICT_OVERLAPPING_GENERATIONS` / `CAPTURE_CONFLICT_TTL_SLOPE` | **抓包之间互相冲突**：同一秒矛盾摘要、新代早于旧代到期、TTL 斜率不符 |
| `MISSING_INSTANCE_HISTORY` | **漏报实例**：清单中负责该区域的实例没有报送该域名的任何历史 |
| `INSTANCE_NOT_LISTED_OR_NO_HISTORY` | 清单无区域覆盖且无历史，疑似清单外实例 |
| `HISTORY_RECORD_MISMATCH` | **确实对不上历史**：抓包自洽，但没有版本同时满足值/原始 TTL/生效时段，并附最接近版本的不符项 |
| `CNAME_MULTI_HOP_UNSUPPORTED` / `CNAME_TARGET_A_NOT_CAPTURED` | 超出“单跳 CNAME + 单地址 A”范围或目标 A 未被抓到 |

---

## 2. 快速开始（Docker Compose，推荐）

```bash
# 在仓库根目录
docker compose up --build -d

# 查看日志 / 健康
docker compose logs -f dns-trace
curl http://localhost:8000/health

# 打开交互式 API 文档（演示入口）
#   http://localhost:8000/docs
#   ReDoc: http://localhost:8000/redoc
#   OpenAPI: http://localhost:8000/openapi.json

# 停止
docker compose down
# 连同持久化卷一起清除（演示数据与状态）
docker compose down -v
```

容器首次启动会自动载入内置确定性演示场景（环境变量
`DNS_TRACE_SEED_DEMO==1`，数据持久化在命名卷 `dns-trace-data` 的
`/data/state.json`）：

- **7 台权威实例**：`auth-cname-01/02`（`example.test`）、
  `auth-a-01/02`（`cdn.example.net`）、`auth-ghost`（`example.org`，未报送）、
  `auth-mm`、`auth-conflict`；
- **6 个历史版本**，含错误版本 `auth-a-02/a-bad-v1`
  （`cdn.example.net A 203.0.113.66`，TTL 300，窗口 01:00–05:00）；
- **15 条抓包观测**（解析器 `resolver-shanghai-01`），覆盖：
  - 跨实例取回主链路：CNAME 由 `auth-cname-01` 在 `02:00:00Z` 取回
    （TTL 600），错误 A 由 `auth-a-02` 在 `02:02:00Z` 取回（TTL 300）；
  - `02:07:00Z` 错误缓存到期后恰好刷新为 `auth-a-01` 的正确地址
    `203.0.113.10`（验证“到期前不刷新”）；
  - `conflict.example.test` 的抓包冲突；
  - `api.example.org` 的漏报实例；
  - `mismatch.example.net` 对不上历史的记录。

### 在 /docs 里的最短演示路径

1. 打开 `http://localhost:8000/docs`；
2. 找到 **`POST /api/v1/investigations`** → “Try it out”；
3. 请求体选择第一个示例（`resolver_id = resolver-shanghai-01` 且带错地址线索），
   或直接粘贴 `GET /api/v1/demo/scenario` 返回的完整内联载荷；
4. Execute，查看 `summary`、`segments[].generations[].explanations`、
   `chains`、`findings` 与中文 `conclusion`。

命令行等价演示：

```bash
# 需要 jq 与 curl
./scripts/demo_walkthrough.sh                 # 完整 curl+jq 流程
# 或 Python 版（需要 httpx：pip install -r requirements-dev.txt）
python3 scripts/demo_api.py                   # 会打印跨实例/冲突/更正全过程
```

---

## 3. 本地开发运行（无 Docker 时）

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt            # 运行时
pip install -r requirements-dev.txt        # 测试 / 演示脚本

# 方式 A：内存存储 + 启动自动种子
DNS_TRACE_SEED_DEMO=1 uvicorn app.main:app --host 127.0.0.1 --port 8000

# 方式 B：带 JSON 文件持久化（模拟 Compose 卷）
DNS_TRACE_STATE_FILE=./.data/state.json DNS_TRACE_SEED_DEMO=1 \
  uvicorn app.main:app --host 127.0.0.1 --port 8000

pytest -q                                   # 55 个测试
```

> 本仓库开发环境为 Debian 12 + Python 3.11；`requirements.txt` 钉死了与
> Dockerfile 一致的版本（fastapi 0.115.6 / uvicorn 0.34.0 / pydantic 2.10.4）。

---

## 4. HTTP API 总览

所有接口前缀 `/api/v1`，请求/响应均为 JSON；时间统一 ISO 8601（推荐带 `Z`），
内部按 UTC 整秒处理。错误体统一为
`{"error": {"code": "...", "message": "..."}}`，参数校验失败为 422。

| 方法 & 路径 | 作用 |
| --- | --- |
| `GET /health` | 健康检查与存储计数 |
| `GET /api/v1/meta` | 语义口径与全部诊断码说明 |
| `PUT /api/v1/instances` | **整体替换**权威实例清单 `{instances:[...]}` |
| `POST /api/v1/instances` | 合并/新增实例（`mode=merge` 默认；`replace` 可整体替换） |
| `GET /api/v1/instances` | 查询清单 |
| `POST /api/v1/history` | 批量补报历史版本（跨实例，**整批原子**） |
| `POST /api/v1/history/{instance_id}` | 补报单台实例的历史 |
| `PUT /api/v1/history/{instance_id}/{version_id}` | **更正**单个版本（旧版入审计链，失败保留原历史） |
| `GET /api/v1/history?instance_id=&qname=` | 查询当前报告集合 |
| `GET /api/v1/history/revisions?instance_id=` | 更正审计链（含被替换的原快照） |
| `GET /api/v1/history/audit` | 全部写入尝试（含被拒绝的错误更新） |
| `POST /api/v1/captures` | 批量上报某递归解析器抓包摘要（`append` 幂等 / `replace`） |
| `GET /api/v1/captures?resolver_id=` | **批查**抓包摘要（按时刻排序）；省略则列出解析器 |
| `GET /api/v1/resolvers` | 已上报抓包的解析器列表 |
| `POST /api/v1/investigations` | **核心：整批溯源**（有状态 `resolver_id` 或全内联） |
| `GET /api/v1/investigations` / `GET /api/v1/investigations/{id}` | 报告列表 / 按 ID 取回不可变报告 |
| `POST /api/v1/demo/load-seed` | 重置并载入内置演示场景 |
| `GET /api/v1/demo/scenario` | 主链路的完整内联请求体（可直接粘贴） |
| `GET /api/v1/demo/seed` | 演示场景完整定义 |
| `POST /api/v1/replay` | **离线回放**：请求合并开 / 关各从空缓存回放同一批查询，对比上游请求数 |
| `GET /api/v1/replay/demo` | 离线回放示例请求体（覆盖省单 / 缓存到期 / 等待者超时 / 无唯一版本） |

### 4.1 一次请求完成全部排查（无状态模式）

`POST /api/v1/investigations` 同时接收清单、历史与抓包批次：

```bash
curl -sS http://localhost:8000/api/v1/demo/scenario > /tmp/payload.json
curl -sS -X POST http://localhost:8000/api/v1/investigations \
  -H 'Content-Type: application/json' -d @/tmp/payload.json | jq .
```

请求体形状：

```json
{
  "title": "上海递归解析器错地址事件",
  "instances": [
    {"instance_id": "auth-cname-01", "name": "CNAME主", "zones": ["example.test"]},
    {"instance_id": "auth-a-02", "name": "A上海", "zones": ["cdn.example.net"]}
  ],
  "history": [
    {"instance_id": "auth-cname-01", "version_id": "c-v1",
     "qname": "www.example.test", "qtype": "CNAME", "value": "cdn.example.net",
     "ttl": 600, "valid_from": "2026-12-06T00:00:00Z", "valid_to": "2026-12-06T06:00:00Z"},
    {"instance_id": "auth-a-02", "version_id": "a-bad-v1",
     "qname": "cdn.example.net", "qtype": "A", "value": "203.0.113.66",
     "ttl": 300, "valid_from": "2026-12-06T01:00:00Z", "valid_to": "2026-12-06T05:00:00Z"}
  ],
  "captures": [
    {"ts": "2026-12-06T02:01:00Z", "qname": "www.example.test", "qtype": "CNAME",
     "value": "cdn.example.net", "ttl_remaining": 540},
    {"ts": "2026-12-06T02:03:00Z", "qname": "www.example.test", "qtype": "CNAME",
     "value": "cdn.example.net", "ttl_remaining": 420},
    {"ts": "2026-12-06T02:03:00Z", "qname": "cdn.example.net", "qtype": "A",
     "value": "203.0.113.66", "ttl_remaining": 240},
    {"ts": "2026-12-06T02:04:10Z", "qname": "cdn.example.net", "qtype": "A",
     "value": "203.0.113.66", "ttl_remaining": 170}
  ],
  "incident": {"root_qname": "www.example.test", "wrong_values": ["203.0.113.66"]},
  "options": {"window_boundary": "half_open", "include_near_misses": true}
}
```

有状态模式则先写入三类数据，再只发 `{"resolver_id": "resolver-shanghai-01",
"incident": {...}}`；也可用 `report_set_id` 固定某份历史快照。

### 4.2 响应结构（摘要）

```jsonc
{
  "investigation_id": "inv-...",
  "report_set_id": "rs-5b769b4bca8b",   // 整批共用的报告集合快照
  "summary": {"observation_count": 15, "segment_count": 5, "generation_count": 7,
              "explained_segments": 2, "ambiguous_segments": 0,
              "conflict_segments": 1, "unexplained_segments": 2,
              "cross_instance_chains": 1, "findings_by_code": {...}},
  "segments": [
    {
      "segment_id": "seg-5", "qname": "www.example.test", "qtype": "CNAME",
      "role": "alias", "status": "explained",
      "generations": [{
        "generation_id": "seg-5-gen-1", "value": "cdn.example.net",
        "expiry_time": "2026-12-06T02:10:00Z",
        "status": "explained", "candidate_count": 1,
        "explanations": [{
          "instance_id": "auth-cname-01", "version_id": "c-v1", "revision": 1,
          "ttl_original": 600, "retrieval_time": "2026-12-06T02:00:00Z",
          "expiry_time": "2026-12-06T02:10:00Z",
          "ttl_verification": [{"observation_id": "c-obs-1",
            "remaining_actual": 540, "remaining_expected": 540, "ok": true}]
        }],
        "rejected_candidates": [...], "near_misses": [...], "diagnostics": [...]
      }],
      "explanations": [ /* 单缓存代时 = 解释整批的候选全集 */ ],
      "diagnostics": []
    }
  ],
  "chains": [{"root_qname": "www.example.test", "target_qname": "cdn.example.net",
              "status": "cross_instance", "cross_instance": true,
              "retrieval_pairs": [{
                "alias_instance_id": "auth-cname-01", "alias_version_id": "c-v1",
                "alias_retrieval_time": "2026-12-06T02:00:00Z",
                "target_instance_id": "auth-a-02", "target_version_id": "a-bad-v1",
                "target_retrieval_time": "2026-12-06T02:02:00Z", "cross_instance": true}]}],
  "findings": [/* 结构化诊断，含 code/severity/message/details */],
  "conclusion": "中文值班结论（逐段 + 链路 + 错地址归因）"
}
```

段状态：`explained`（唯一候选）/ `ambiguous`（多个等价候选）/
`conflict`（存在抓包硬冲突）/ `unexplained`（无候选）。

### 4.3 补报与更正语义

- `POST /api/v1/history` / `POST /api/v1/history/{instance_id}`：补报**新**
  `version_id`；未知实例 → 422 `UNKNOWN_INSTANCE`；版本已存在 → 409
  `VERSION_EXISTS`（引导走 PUT 更正）；同批任一版本非法则**整批不写入**。
- `PUT /api/v1/history/{instance_id}/{version_id}`：更正时服务端把旧版本完整
  快照追加到 `GET /api/v1/history/revisions`，当前版本 `revision + 1`；
  时间窗倒置等校验失败返回 422，**当前历史原样保留**，拒绝事件进入
  `/api/v1/history/audit`；版本不存在返回 404。
- 每次排查对当前报告集合做内容哈希快照（`rs-<hash>`）；更正后新排查使用新
  集合，已生成报告（`GET /api/v1/investigations/{id}`）不可变，仍可复现
  当时结论——即“整批排查使用同一份报告集合”。

### 4.4 抓包上报

```bash
curl -X POST http://localhost:8000/api/v1/captures -H 'Content-Type: application/json' -d '{
  "resolver_id": "resolver-shanghai-01",
  "resolver_name": "上海递归解析器-01",
  "mode": "append",
  "observations": [
    {"observation_id": "o1", "ts": "2026-12-06T02:00:00Z",
     "qname": "host.example.test", "qtype": "A", "value": "192.0.2.1",
     "ttl_remaining": 200}
  ]}'
```

同一 `observation_id` 重复上报幂等；同 ID 不同内容 → 409。`mode=replace`
清空该解析器旧摘要后写入。

---

## 5. 配置与持久化

| 环境变量 | 默认 | 说明 |
| --- | --- | --- |
| `DNS_TRACE_STATE_FILE` | 空（纯内存） | JSON 状态文件路径；Compose 中为 `/data/state.json`（命名卷） |
| `DNS_TRACE_SEED_DEMO` | 关闭 | 启动时若存储为空则载入演示场景（Compose 置 `1`） |
| `DNS_TRACE_LOG_LEVEL` | `info` | uvicorn 日志级别 |

状态文件原子写入（临时文件 + `os.replace`），保存实例清单、当前历史、
更正审计、抓包摘要与已生成报告；重启自动恢复（已实测）。

---

## 6. 目录结构

```
/workspace
├── app/
│   ├── main.py            # FastAPI 路由、OpenAPI 中文文档、异常处理、生命周期
│   ├── models.py          # Pydantic 请求/响应模型与校验
│   ├── normalization.py   # 域名/IP 规范化、ISO 时间与整秒 TTL 算术
│   ├── engine.py          # 缓存代聚类、候选匹配、冲突/漏报/错配诊断、链路与结论
│   ├── replay.py          # 离线回放引擎：合并开/关离散事件模拟、缓存与超时语义
│   ├── store.py           # 线程安全存储、JSON 持久化、更正审计、报告集合快照
│   └── seed.py            # 确定性演示场景（含离线回放示例载荷）
├── tests/                 # 55 个 pytest（引擎 + 回放 + HTTP 工作流 + 持久化）
├── scripts/
│   ├── demo_api.py        # httpx 端到端演示（跨实例/冲突/更正）
│   └── demo_walkthrough.sh# curl+jq 演示
├── Dockerfile             # python:3.11-slim + 非 root 用户 + healthcheck
├── docker-compose.yml     # 单服务 + 命名卷 + 健康检查 + 自动种子
├── requirements.txt       # 运行时钉版依赖
├── requirements-dev.txt  # 测试/脚本依赖
├── pyproject.toml         # pytest 配置与包元数据
├── README.md
└── REPORT.md              # 实现说明、实测记录与余项
```

## 7. 离线回放：请求合并能省多少上游查询？

`POST /api/v1/replay` 在不接真实 DNS 的前提下，对一台**指定权威实例**做离散事件
回放：给定 A、CNAME 各自的固定回包耗时（正整数秒）与一批查询（每笔含到达秒、
域名、首查类型、等待上限），**合并开 / 关各跑一次，两次都从空缓存开始、共用同一份
权威历史**，直接给出两次回放的上游请求数对比与逐笔结果。

### 7.1 回放口径（与实现逐条对应）

- **同秒处理顺序**：先处理到期回包 → 再处理本秒到达的新查询 → 最后做截止秒超时扫描。
- **版本选择**：上游按**请求发出时刻**唯一生效的版本回包（半开 `[valid_from, valid_to)`）；
  该时刻无生效版本或有多个版本同时生效（无“唯一版本”）→ 回失败包 `NO_UNIQUE_VERSION`，
  失败不写缓存，但仍计入上游请求数。
- **缓存**：仅成功回包才按版本**原始 TTL** 写缓存，到期时刻 = 回包时刻 + TTL；
  **到期当秒算未命中**（`t >= expiry` 即 miss）。
- **请求合并**：开启时同名同类型的未命中查询共等一次在途请求；关闭时每个未命中各自发出。
- **等待上限**：直查 A 或一跳 CNAME 后查 A，**两段共用同一个等待上限**；
  **截止秒仍可收回包或读缓存**，但新的上游请求只在 `t < 截止秒` 发出。
- **超时不撤请求**：等待者超时（`TIMEOUT`）后，已发请求照常回包；成功结果照常缓存，
  后续查询仍可命中，超时者不被补答。
- CNAME 限定一跳；目标本身仍是 CNAME → `CNAME_MULTI_HOP_UNSUPPORTED`。
- 时间以相对 `epoch` 的整秒偏移给出（默认内联历史取最早版本生效时刻为基准，
  也可用 `epoch` 字段显式指定）；响应同时给出相对秒与 ISO 8601 时刻。

### 7.2 请求 / 响应示例

```bash
# 1) 取内置示例（9 笔查询，覆盖全部关键口径）
curl -sS http://localhost:8000/api/v1/replay/demo > /tmp/replay.json
# 2) 提交回放
curl -sS -X POST http://localhost:8000/api/v1/replay \
  -H 'Content-Type: application/json' -d @/tmp/replay.json | jq .
```

请求体形状：

```json
{
  "instance_id": "auth-demo",
  "latency_a_seconds": 3,
  "latency_cname_seconds": 2,
  "history": [
    {"instance_id": "auth-demo", "version_id": "c1",
     "qname": "www.example.test", "qtype": "CNAME", "value": "cdn.example.net",
     "ttl": 100, "valid_from": "2026-12-06T00:00:00Z"},
    {"instance_id": "auth-demo", "version_id": "a1",
     "qname": "cdn.example.net", "qtype": "A", "value": "203.0.113.30",
     "ttl": 60, "valid_from": "2026-12-06T00:00:00Z"}
  ],
  "queries": [
    {"query_id": "q1", "arrival_second": 0, "qname": "www.example.test",
     "qtype": "CNAME", "wait_limit_seconds": 20},
    {"query_id": "q2", "arrival_second": 0, "qname": "www.example.test",
     "qtype": "CNAME", "wait_limit_seconds": 20}
  ]
}
```

`history` 省略时改为读取服务端已存储的该实例历史（实例不存在 → 422
`UNKNOWN_INSTANCE`；实例无历史 → 422 `INSTANCE_HISTORY_EMPTY`）。

响应摘要：

```jsonc
{
  "instance_id": "auth-demo",
  "history_source": "inline",
  "epoch": "2026-12-06T00:00:00Z",
  "comparison": {
    "upstream_requests_coalescing_on": 7,
    "upstream_requests_coalescing_off": 9,
    "upstream_requests_saved": 2,          // 合并省下的上游查询数
    "saved_ratio": 0.2222
  },
  "runs": {
    "coalescing_on": {
      "upstream_requests": 7,
      "upstream_requests_by_qtype": {"A": 6, "CNAME": 1},
      "failed_upstream_replies": 1,
      "query_counters": {"ok": 7, "failed": 1, "timeout": 1},
      "queries": [{
        "query_id": "q5", "status": "timeout", "address": null,
        "completed_at": 8, "completed_at_iso": "2026-12-06T00:00:08Z",
        "fail_reason": "WAIT_DEADLINE_EXCEEDED",
        "requests": {"cname_request_id": null, "a_request_id": "req-0006", "a_qname": "slow.example.net"}
      }],
      "upstream_request_log": [ /* 每个上游请求：发出秒/回包秒/生效版本/等待者清单 */ ]
    },
    "coalescing_off": { /* 同构，独立从空缓存回放 */ }
  }
}
```

逐笔 `status` 取值：`ok`（含 `address` 与 `completed_at`）、`failed`
（`NO_UNIQUE_VERSION` / `CNAME_MULTI_HOP_UNSUPPORTED` / `DEADLINE_BEFORE_SEND`）、
`timeout`（`WAIT_DEADLINE_EXCEEDED`）。

### 7.3 在 /docs 的演示路径

1. `docker compose up --build -d` 后打开 `http://localhost:8000/docs`；
2. 找到标签 **“6. 离线回放（请求合并对比）”** → `GET /api/v1/replay/demo`
   复制示例请求体；
3. 在 `POST /api/v1/replay` 点 “Try it out” 粘贴并 Execute；
4. 对比 `comparison` 中两次回放的上游请求数，展开 `runs.*.queries` 看逐笔结果，
   展开 `upstream_request_log` 看每个上游请求的发出 / 回包时刻、生效版本与等待者。

---

## 8. 范围与边界

- 仅处理 `A`（单地址，按 IP 规范化比较）与 `CNAME`（单目标域名）；
  多地址 A 集合、CNAME→CNAME 多跳会被识别并给出 `UNSUPPORTED`/
  `CNAME_MULTI_HOP_UNSUPPORTED` 诊断，不做臆测归因。
- 时间按整秒 epoch 口径；输入带小数秒时向下取整到秒（与“按整秒扣减”一致）。
- 服务不主动抓取网络包或连接真实 DNS 服务器；抓包摘要由调用方（抓包管道/
  值班脚本）通过 API 批量送入，这与题目“接收清单和历史、批查抓包摘要”的
  输入边界一致。
- 溯源结果是**与证据一致的候选集合**；若多实例历史完全等价，服务保留歧义，
  不谎称唯一来源。
