#!/usr/bin/env bash
# 基于 curl + jq 的 /docs 配套命令行演示。
# 用法： BASE_URL=http://127.0.0.1:8000 ./scripts/demo_walkthrough.sh
set -euo pipefail

BASE_URL="${BASE_URL:-http://127.0.0.1:8000}"
RESOLVER="resolver-shanghai-01"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "==> 0. 等待服务健康：$BASE_URL/health"
for i in $(seq 1 30); do
  if curl -fsS "$BASE_URL/health" > "$TMP_DIR/health.json" 2>/dev/null; then break; fi
  sleep 1
done
jq -c . "$TMP_DIR/health.json"

echo; echo "==> 1. 载入内置演示场景"
curl -fsS -X POST "$BASE_URL/api/v1/demo/load-seed" | jq '{loaded, resolver_id, instances, versions, observations}'

echo; echo "==> 2. 权威实例清单"
curl -fsS "$BASE_URL/api/v1/instances" | jq -r '.instances[] | "  \(.instance_id)  \(.name)  zones=\(.zones|join(","))"'

echo; echo "==> 3. 历史版本（生效时段 + 原始 TTL）"
curl -fsS "$BASE_URL/api/v1/history" | jq -r '.versions[] | "  \(.instance_id)/\(.version_id) rev\(.revision) \(.qname) \(.qtype) \(.value) TTL=\(.ttl) [\(.valid_from), \(.valid_to // "∞"))"'

echo; echo "==> 4. 批查同一递归解析器抓包摘要"
curl -fsS "$BASE_URL/api/v1/captures?resolver_id=$RESOLVER" \
  | jq -r '.observations[] | "  \(.ts) \(.qname) \(.qtype) \(.value) rem=\(.ttl_remaining)"'

echo; echo "==> 5. 整批溯源（resolver_id + 错地址线索）"
curl -fsS -X POST "$BASE_URL/api/v1/investigations" \
  -H 'Content-Type: application/json' \
  -d "{
    \"title\": \"curl 演示排查\",
    \"resolver_id\": \"$RESOLVER\",
    \"incident\": {\"root_qname\": \"www.example.test\", \"wrong_values\": [\"203.0.113.66\"]}
  }" > "$TMP_DIR/report.json"
jq '.summary' "$TMP_DIR/report.json"
jq -r '.segments[] | "  段 \(.qname) [\(.qtype)] status=\(.status)"' "$TMP_DIR/report.json"
jq -r '.segments[] | .qname as $q | .qtype as $qt | .generations[] | .explanations[] | "    [\($q) \($qt)] 候选: \(.instance_id)/\(.version_id) R=\(.retrieval_time) T0=\(.ttl_original) wrong=\(.is_wrong_value // false)"' "$TMP_DIR/report.json"
jq -r '.chains[] | "  链路 \(.root_qname) -> \(.target_qname): \(.status) cross=\(.cross_instance)"' "$TMP_DIR/report.json"
jq -r '.findings[] | select(.severity=="error" or .severity=="critical") | "  [\(.code)] \(.message)"' "$TMP_DIR/report.json"
echo "  --- 结论 ---"
jq -r '.conclusion' "$TMP_DIR/report.json"

INV_ID="$(jq -r '.investigation_id' "$TMP_DIR/report.json")"
echo; echo "==> 6. 按 ID 取回报告：GET /api/v1/investigations/$INV_ID"
curl -fsS "$BASE_URL/api/v1/investigations/$INV_ID" | jq -r '.investigation_id + "  report_set=" + .report_set_id'

echo; echo "==> 7. 完整内联请求体可从 GET /api/v1/demo/scenario 复制到 /docs"
curl -fsS "$BASE_URL/api/v1/demo/scenario" | jq -r '"  内联载荷含 \(.captures|length) 条观测、\(.history|length) 个历史版本"'

echo; echo "==> 演示完成。打开 $BASE_URL/docs 继续手工试用。"
