#!/bin/bash

# 1. 安裝依賴
pip install -r requirements.txt

# 2. 確保 Tor 已安裝並在運行
if ! command -v tor &> /dev/null; then
    sudo apt-get update && sudo apt-get install -y tor
fi

# 啟動 Tor（如果還沒啟動）
sudo service tor start

# 3. 啟動 FastAPI 後端服務（監聽 8000 端口）
echo "正在啟動 Tor 中轉閘道器於端口 8000..."
uvicorn main:app --host 0.0.0.0 --port 8000
