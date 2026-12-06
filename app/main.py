"""FastAPI 应用：DNS 答复溯源服务。

启动（本地）::

    PYTHONPATH=/tmp/pylibs python -m uvicorn app.main:app --host 0.0.0.0 --port 8000

容器内由 Dockerfile 的 CMD 启动；Compose 暴露 8000 端口，
Swagger UI 位于 http://localhost:8000/docs 。
"""

from __future__ import annotations

import os
from contextlib import asynccontextmanager
from typing import Any, Optional

from fastapi import FastAPI, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.openapi.utils import get_openapi

from . import __version__
from .engine import analyze_batch
from .models import (
    CapturesBatchIn,
    CorrectionIn,
    HistoryBatchIn,
    InstanceUpsertIn,
    InvestigateRequest,
    InventoryReplaceIn,
    ReplayRequest,
)
from .replay import ReplayQuery, build_versions, run_replay
from .normalization import epoch_seconds, iso_z
from .seed import build_seed, headline_inline_payload, replay_demo_payload
from .store import Store, StoreError

STATE_FILE = os.environ.get("DNS_TRACE_STATE_FILE") or None
SEED_ON_START = os.environ.get("DNS_TRACE_SEED_DEMO", "").lower() in ("1", "true", "yes", "on")
DEFAULT_REPLAY_EPOCH = "2026-12-06T00:00:00Z"


def create_app(store: Optional[Store] = None, seed_on_start: Optional[bool] = None) -> FastAPI:
    """构造应用；测试可注入独立 Store。"""
    store = store or Store(state_file=STATE_FILE)
    do_seed = SEED_ON_START if seed_on_start is None else seed_on_start

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        # 容器首次启动（状态卷为空）且显式开启演示种子时载入确定性场景。
        if do_seed and not store.instances:
            store.reset_with_seed(build_seed())
        yield

    app = FastAPI(
        title="DNS 答复溯源 API",
        version=__version__,
        lifespan=lifespan,
        description=(
            "## 面向值班员的 DNS 答复来源追查服务\n\n"
            "接收**权威实例清单**与各版 DNS 答复的**生效时段、原始 TTL**，"
            "对**同一递归解析器**的抓包摘要做整批溯源：\n\n"
            "- 仅处理**单地址 A** 与**单跳 CNAME**；\n"
            "- 每条观测含时刻、域名、记录值、剩余 TTL；\n"
            "- 按整秒扣减 TTL：同一缓存代满足 `到期时刻 E = 观测时刻 + 剩余TTL` 恒定，"
            "结合历史原始 TTL 反推取回时刻 `R = E - TTL原始`；\n"
            "- 别名（CNAME）与目标 A 可归属到**不同权威实例**；\n"
            "- 输出能解释整批抓包的实例 / 版本 / 取回时刻候选，"
            "并标注抓包冲突、漏报实例、历史对不上等问题；\n"
            "- 支持单台实例历史的补报与更正；错误更新原子拒绝、原历史保留；\n"
            "- 一次整批排查使用同一份报告集合快照。\n\n"
            "**演示路径**：容器启动已自动载入演示场景 → 打开 `/docs` → "
            "先看 `GET /api/v1/demo/scenario` 的完整内联请求体，或直接调用 "
            "`POST /api/v1/investigations`（示例已含 `resolver-shanghai-01`）。"
        ),
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    tags = [
        {"name": "0. 系统", "description": "健康检查与元信息。"},
        {"name": "1. 权威实例清单", "description": "接收 / 查询权威实例清单。"},
        {"name": "2. 历史答复版本", "description": "各实例各版 DNS 答复的生效时段与原始 TTL；补报、更正与审计。"},
        {"name": "3. 递归解析器抓包", "description": "批量上报 / 批查同一递归解析器的抓包摘要。"},
        {"name": "4. 整批溯源", "description": "核心分析：输出每段答复的实例 / 版本 / 取回时刻候选与诊断。"},
        {"name": "5. 演示与重置", "description": "内置确定性演示场景。"},
        {"name": "6. 离线回放（请求合并对比）",
         "description": "给定权威历史与回包耗时，合并开 / 关各回放同一批查询，对比上游请求数。"},
    ]
    app.openapi_tags = tags  # type: ignore[attr-defined]

    # ----------------------------------------------------------------- error handlers
    @app.exception_handler(StoreError)
    async def _store_error_handler(_: Request, exc: StoreError) -> JSONResponse:
        return JSONResponse(status_code=exc.status_code,
                            content={"error": {"code": exc.code, "message": exc.message}})

    @app.exception_handler(RequestValidationError)
    async def _validation_handler(_: Request, exc: RequestValidationError) -> JSONResponse:
        details = []
        for err in exc.errors():
            loc = ".".join(str(p) for p in err.get("loc", []) if p not in ("body",))
            details.append({"field": loc or "body", "message": err.get("msg"), "type": err.get("type")})
        return JSONResponse(status_code=422, content={
            "error": {"code": "VALIDATION_ERROR",
                      "message": "请求参数校验失败，请检查字段与时间格式（ISO 8601）。",
                      "details": details}})

    # ----------------------------------------------------------------- 0. system
    @app.get("/", include_in_schema=False)
    def root() -> HTMLResponse:
        return HTMLResponse(
            """<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<title>DNS 答复溯源 API</title><style>body{font-family:system-ui,"PingFang SC","Microsoft YaHei",sans-serif;
max-width:860px;margin:48px auto;padding:0 24px;line-height:1.7;color:#1f2937}
a.btn{display:inline-block;background:#2563eb;color:#fff!important;padding:10px 20px;border-radius:8px;
text-decoration:none;margin:8px 8px 8px 0} code{background:#f3f4f6;padding:2px 6px;border-radius:4px}</style></head>
<body><h1>DNS 答复溯源服务</h1>
<p>从递归解析器抓包摘要反查：错误地址是哪台权威实例的哪个历史版本、在什么时刻被取回。</p>
<p><a class="btn" href="/docs">打开 Swagger UI（/docs）</a>
<a class="btn" href="/redoc">ReDoc 文档</a>
<a class="btn" href="/openapi.json">OpenAPI JSON</a>
<a class="btn" href="/health">健康检查</a></p>
<h2>快速演示</h2>
<ol>
<li>服务已自动载入演示场景（7 台权威实例、6 个历史版本、16 条抓包观测）。</li>
<li>在 <code>/docs</code> 调用 <code>POST /api/v1/investigations</code>，请求体使用第一个示例
（<code>resolver_id=resolver-shanghai-01</code>）。</li>
<li>查看返回的 <code>segments</code> / <code>chains</code> / <code>findings</code> / <code>conclusion</code>。</li>
<li>或运行仓库内 <code>scripts/demo_api.py</code> 与 <code>scripts/demo_walkthrough.sh</code>。</li>
</ol>
<h2>离线回放：请求合并能省多少上游查询？</h2>
<p>调用 <code>POST /api/v1/replay</code>（示例见 <code>GET /api/v1/replay/demo</code>）：
指定一台权威实例、A/CNAME 回包耗时与一批查询，服务会让<b>合并开 / 关各从空缓存回放一次</b>，
返回上游请求数对比与逐笔地址 / 完成时刻 / 失败 / 超时结果。</p>
<p>核心恒等式：<code>E = 观测时刻 + 剩余TTL</code>（同缓存代恒定），
<code>取回时刻 R = E - 原始TTL</code>，再校验 R 是否落在某版本生效时段内。</p>
</body></html>""")

    @app.get("/health", tags=["0. 系统"], summary="健康检查")
    def health() -> dict[str, Any]:
        return {
            "status": "ok", "service": "dns-answer-trace", "version": __version__,
            "state_file": str(store.state_file) if store.state_file else None,
            "seed_on_start": do_seed,
            "counts": {
                "instances": len(store.instances),
                "history_versions": len(store.records),
                "resolvers": len(store.captures),
                "reports": len(store.reports),
                "revisions": len(store.revisions),
            },
        }

    @app.get("/api/v1/meta", tags=["0. 系统"], summary="语义与诊断码说明")
    def meta() -> dict[str, Any]:
        return {
            "version": __version__,
            "supported_qtypes": ["A", "CNAME"],
            "scope": "仅单地址 A 与单跳 CNAME；不处理多 A 地址集合与 CNAME 链长度 >1。",
            "ttl_rule": "按整秒扣减：remaining(t)=T0-(t-R)（epoch 整秒）；同一缓存代 E=t+remaining 恒定。",
            "cache_rule": "同一条缓存到期前不会刷新；新缓存代取回时刻不得早于旧代到期时刻。",
            "window_semantics": "默认 [valid_from, valid_to) 半开区间；options.window_boundary=closed 时为闭区间。",
            "reason_codes": {
                "CAPTURE_CONFLICT_SAME_INSTANT": "同一整秒同一域名/类型出现互相矛盾的摘要",
                "CAPTURE_CONFLICT_OVERLAPPING_GENERATIONS": "新缓存代观测早于旧代到期，违反到期前不刷新",
                "CAPTURE_CONFLICT_TTL_SLOPE": "相邻观测 TTL 整秒斜率矛盾（防御性）",
                "MISSING_INSTANCE_HISTORY": "清单内负责该区域的实例未报送该段历史，疑似漏报",
                "INSTANCE_NOT_LISTED_OR_NO_HISTORY": "清单无区域覆盖且无任何历史，疑似清单外实例",
                "HISTORY_RECORD_MISMATCH": "抓包自洽但无历史版本同时满足值/原始TTL/生效时段",
                "NO_EXPLANATION_DUE_TO_CAPTURE_CONFLICT": "抓包冲突未排除，历史匹配无意义",
                "CNAME_MULTI_HOP_UNSUPPORTED": "CNAME 目标仍是 CNAME，超出单跳范围",
                "CNAME_TARGET_A_NOT_CAPTURED": "CNAME 目标 A 不在本批抓包中",
                "CROSS_INSTANCE_RETRIEVAL": "CNAME 段与目标 A 段由不同实例取回",
                "WRONG_ANSWER_ATTRIBUTED": "命中事件错地址清单，归因到具体实例/版本/取回时刻",
                "UNKNOWN_INSTANCE": "历史归属实例不在清单中",
                "VERSION_EXISTS": "版本已存在，更正请走 PUT",
                "VERSION_NOT_FOUND": "待更正版本不存在",
            },
        }

    # ----------------------------------------------------------------- 1. instances
    @app.put("/api/v1/instances", tags=["1. 权威实例清单"],
              summary="整体替换权威实例清单")
    def put_instances(body: InventoryReplaceIn) -> dict[str, Any]:
        return store.upsert_instances(body.instances, mode="replace")

    @app.post("/api/v1/instances", tags=["1. 权威实例清单"],
              summary="合并 / 新增权威实例（按 instance_id upsert）")
    def post_instances(body: InstanceUpsertIn) -> dict[str, Any]:
        return store.upsert_instances(body.instances, mode=body.mode)

    @app.get("/api/v1/instances", tags=["1. 权威实例清单"], summary="查询权威实例清单")
    def get_instances() -> dict[str, Any]:
        return {"count": len(store.instances), "instances": store.list_instances()}

    # ----------------------------------------------------------------- 2. history
    @app.post("/api/v1/history", tags=["2. 历史答复版本"],
               summary="批量补报各实例的 DNS 答复版本（原子写入）")
    def post_history(body: HistoryBatchIn) -> dict[str, Any]:
        return store.add_versions(body.versions)

    @app.post("/api/v1/history/{instance_id}", tags=["2. 历史答复版本"],
              summary="补报单台实例的历史版本")
    def post_instance_history(instance_id: str, body: HistoryBatchIn) -> dict[str, Any]:
        return store.add_versions(body.versions, scope_instance=instance_id)

    @app.put("/api/v1/history/{instance_id}/{version_id}", tags=["2. 历史答复版本"],
             summary="更正单台实例的单个历史版本（旧历史进审计链，失败则保留原历史）")
    def correct_history(instance_id: str, version_id: str, body: CorrectionIn) -> dict[str, Any]:
        return store.correct_version(instance_id, version_id, body)

    @app.get("/api/v1/history", tags=["2. 历史答复版本"], summary="查询当前报告集合中的历史版本")
    def get_history(instance_id: Optional[str] = Query(default=None),
                    qname: Optional[str] = Query(default=None)) -> dict[str, Any]:
        rows = store.list_history(instance_id=instance_id, qname=qname)
        return {"count": len(rows), "versions": rows}

    @app.get("/api/v1/history/revisions", tags=["2. 历史答复版本"],
             summary="查询更正审计链（含被替换的原历史快照）")
    def get_revisions(instance_id: Optional[str] = Query(default=None)) -> dict[str, Any]:
        rows = store.list_revisions(instance_id=instance_id)
        return {"count": len(rows), "revisions": rows}

    @app.get("/api/v1/history/audit", tags=["2. 历史答复版本"],
             summary="查询写入审计（含被拒绝的错误更新及其原因）")
    def get_audit(limit: int = Query(default=200, ge=1, le=1000)) -> dict[str, Any]:
        return {"count": len(store.list_audit(limit)), "audit": store.list_audit(limit)}

    # ----------------------------------------------------------------- 3. captures
    @app.post("/api/v1/captures", tags=["3. 递归解析器抓包"],
              summary="批量上报同一递归解析器的抓包摘要")
    def post_captures(body: CapturesBatchIn) -> dict[str, Any]:
        return store.ingest_captures(body.resolver_id, body.observations,
                                     resolver_name=body.resolver_name, mode=body.mode)

    @app.get("/api/v1/captures", tags=["3. 递归解析器抓包"],
              summary="批查某递归解析器的抓包摘要（按时刻排序）")
    def get_captures(resolver_id: Optional[str] = Query(default=None, description="递归解析器 ID；省略则列出全部解析器摘要")) -> dict[str, Any]:
        if resolver_id is None:
            return {"resolvers": store.list_resolvers()}
        bucket = store.query_captures(resolver_id)
        if bucket is None:
            raise StoreError("CAPTURES_NOT_FOUND",
                             f"未找到递归解析器 {resolver_id!r} 的抓包摘要，请先 POST /api/v1/captures", 404)
        return bucket

    @app.get("/api/v1/resolvers", tags=["3. 递归解析器抓包"], summary="列出已上报抓包的递归解析器")
    def get_resolvers() -> dict[str, Any]:
        return {"count": len(store.list_resolvers()), "resolvers": store.list_resolvers()}

    # ----------------------------------------------------------------- 4. investigate
    @app.post("/api/v1/investigations", tags=["4. 整批溯源"],
              summary="对一批抓包执行整批溯源（核心接口）")
    def create_investigation(req: InvestigateRequest) -> dict[str, Any]:
        inline_obs = req.captures or req.observations
        if inline_obs is not None:
            if req.instances is not None or req.history is not None:
                report_set = store.inline_report_set(req.instances or [], req.history or [])
            elif req.report_set_id:
                report_set = store.get_report_set(req.report_set_id)
                if report_set is None:
                    raise StoreError("REPORT_SET_NOT_FOUND", f"报告集合 {req.report_set_id!r} 不存在", 404)
            else:
                report_set = store.current_report_set()
            observations = [o.model_dump(mode="json") for o in inline_obs]
            resolver_id = req.resolver_id
            resolver_name = req.resolver_name
        else:
            assert req.resolver_id  # 模型校验已保证
            bucket = store.query_captures(req.resolver_id)
            if bucket is None:
                raise StoreError("CAPTURES_NOT_FOUND",
                                 f"未找到递归解析器 {req.resolver_id!r} 的抓包摘要，请先上报或改用内联 captures", 404)
            observations = bucket["observations"]
            resolver_id = req.resolver_id
            resolver_name = req.resolver_name or bucket["resolver_name"]
            if req.report_set_id:
                report_set = store.get_report_set(req.report_set_id)
                if report_set is None:
                    raise StoreError("REPORT_SET_NOT_FOUND", f"报告集合 {req.report_set_id!r} 不存在", 404)
            else:
                report_set = store.current_report_set()

        incident = req.incident.model_dump(mode="json") if req.incident else None
        report = analyze_batch(
            report_set=report_set,
            observations=observations,
            resolver_id=resolver_id,
            resolver_name=resolver_name,
            title=req.title,
            incident=incident,
            options=req.options.model_dump(),
        )
        store.save_report(report)
        return report

    @app.get("/api/v1/investigations", tags=["4. 整批溯源"], summary="列出最近的排查报告")
    def list_investigations(limit: int = Query(default=50, ge=1, le=200)) -> dict[str, Any]:
        return {"count": len(store.list_reports(limit)), "investigations": store.list_reports(limit)}

    @app.get("/api/v1/investigations/{investigation_id}", tags=["4. 整批溯源"],
             summary="按 ID 取回历史排查报告（含当时使用的报告集合 ID）")
    def get_investigation(investigation_id: str) -> dict[str, Any]:
        report = store.get_report(investigation_id)
        if report is None:
            raise StoreError("INVESTIGATION_NOT_FOUND", f"报告 {investigation_id!r} 不存在", 404)
        return report

    # ----------------------------------------------------------------- 5. demo
    @app.post("/api/v1/demo/load-seed", tags=["5. 演示与重置"],
              summary="（重新）载入内置演示场景到当前存储")
    def load_seed() -> dict[str, Any]:
        seed = build_seed()
        store.reset_with_seed(seed)
        return {
            "loaded": True,
            "resolver_id": seed.resolver_id,
            "instances": len(seed.instances),
            "versions": len(seed.versions),
            "observations": sum(len(v) for _, v in seed.captures.values()),
            "incident": seed.incident,
            "next": "POST /api/v1/investigations ，请求体 {\"resolver_id\": \"resolver-shanghai-01\"}",
        }

    @app.get("/api/v1/demo/scenario", tags=["5. 演示与重置"],
             summary="获取主链路的完整内联排查请求体（可直接粘贴到 POST /investigations）")
    def demo_scenario() -> dict[str, Any]:
        return headline_inline_payload()

    @app.get("/api/v1/demo/seed", tags=["5. 演示与重置"],
             summary="查看内置演示场景的完整定义")
    def demo_seed() -> dict[str, Any]:
        seed = build_seed()
        return {
            "instances": [i.model_dump() for i in seed.instances],
            "versions": [v.model_dump(mode="json") for v in seed.versions],
            "captures": {rid: {"resolver_name": name,
                               "observations": [o.model_dump(mode="json") for o in obs]}
                         for rid, (name, obs) in seed.captures.items()},
            "incident": seed.incident,
        }

    # ----------------------------------------------------------------- 6. replay
    def _run_replay_both_modes(req: ReplayRequest) -> dict[str, Any]:
        if req.history is not None:
            raw_versions = [v.model_dump(mode="json") for v in req.history]
            history_source = "inline"
        else:
            if store.get_instance(req.instance_id) is None:
                raise StoreError(
                    "UNKNOWN_INSTANCE",
                    f"实例 {req.instance_id!r} 不在权威实例清单中；请先 PUT /api/v1/instances "
                    f"或在请求体内联 history", 422)
            rows = store.list_history(instance_id=req.instance_id)
            if not rows:
                raise StoreError(
                    "INSTANCE_HISTORY_EMPTY",
                    f"实例 {req.instance_id!r} 没有任何历史版本；请先 POST /api/v1/history "
                    f"或在请求体内联 history", 422)
            raw_versions = rows
            history_source = "store"

        if req.epoch is not None:
            epoch = epoch_seconds(req.epoch)
        elif req.history is not None:
            # 内联历史：默认以最早版本的生效时刻为相对秒基准，
            # 使 arrival_second=0 即落在历史窗口起点附近。
            epoch = min(epoch_seconds(v.valid_from) for v in req.history)
        else:
            epoch = epoch_seconds(DEFAULT_REPLAY_EPOCH)
        versions = build_versions(raw_versions, epoch=epoch)
        queries = [
            ReplayQuery(
                query_id=q.query_id, arrival=q.arrival_second, qname=q.qname,
                qtype=q.qtype, deadline=q.arrival_second + q.wait_limit_seconds, index=i,
            )
            for i, q in enumerate(req.queries)
        ]

        runs: dict[str, Any] = {}
        for mode, flag in (("coalescing_on", True), ("coalescing_off", False)):
            runs[mode] = run_replay(
                versions=versions, queries=queries,
                latency_a=req.latency_a_seconds, latency_cname=req.latency_cname_seconds,
                coalescing=flag, epoch=epoch,
            )
        on_req = runs["coalescing_on"]["upstream_requests"]
        off_req = runs["coalescing_off"]["upstream_requests"]
        saved = off_req - on_req
        return {
            "instance_id": req.instance_id,
            "history_source": history_source,
            "history_version_count": len(versions),
            "epoch": iso_z(epoch),
            "latency_seconds": {"A": req.latency_a_seconds, "CNAME": req.latency_cname_seconds},
            "query_count": len(req.queries),
            "semantics": {
                "second_order": "同秒先处理回包，再处理新查询，最后做截止秒超时扫描",
                "version_pick": "按请求发出时刻选唯一生效版本（半开 [valid_from, valid_to)）；无唯一版本回失败包",
                "cache": "仅成功回包按原始 TTL 缓存，到期当秒算未命中",
                "coalescing": "开启时同名同类型未命中共等一次在途请求；关闭时各自发出",
                "deadline": "截止秒仍可收回包或读缓存；新上游请求只在截止前发出",
                "cname": "支持直查 A 或一跳 CNAME 后查 A，两段共用等待上限；等待者超时后在途请求照常回包并缓存",
            },
            "comparison": {
                "upstream_requests_coalescing_on": on_req,
                "upstream_requests_coalescing_off": off_req,
                "upstream_requests_saved": saved,
                "saved_ratio": round(saved / off_req, 4) if off_req else 0.0,
            },
            "runs": runs,
        }

    @app.post("/api/v1/replay", tags=["6. 离线回放（请求合并对比）"],
              summary="离线回放：请求合并开 / 关各跑一次，对比上游查询数并逐笔给出结果")
    def post_replay(req: ReplayRequest) -> dict[str, Any]:
        return _run_replay_both_modes(req)

    @app.get("/api/v1/replay/demo", tags=["6. 离线回放（请求合并对比）"],
             summary="离线回放示例请求体（含合并省单、缓存到期、首个等待者超时三类场景）")
    def replay_demo() -> dict[str, Any]:
        return replay_demo_payload()

    # 定制 OpenAPI：补充 tags 顺序与中文标题（FastAPI 默认已足够，这里仅确保 tags 元数据生效）
    def custom_openapi() -> dict[str, Any]:
        if app.openapi_schema:
            return app.openapi_schema
        schema = get_openapi(
            title=app.title, version=app.version, description=app.description,
            routes=app.routes, tags=tags,
        )
        app.openapi_schema = schema
        return schema

    app.openapi = custom_openapi  # type: ignore[method-assign]
    return app


# 模块级应用，供 `uvicorn app.main:app` 与 Dockerfile 使用。
app = create_app()
