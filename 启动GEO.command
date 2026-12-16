#!/bin/bash
set -e
cd "$(dirname "$0")"
if ! command -v python3 >/dev/null 2>&1; then
  echo "需要 Python 3.10 或更新版本。请从 https://www.python.org/downloads/ 安装后重试。"
  read -r -p "按回车关闭"
  exit 1
fi
python3 server.py --open
