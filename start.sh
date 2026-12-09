#!/bin/bash

if ! command -v tor &> /dev/null; then
    echo "Codespace 中找不到 Tor，正在安裝..."
    if ! sudo apt-get update || ! sudo apt-get install -y tor; then
        echo "錯誤：無法在 Codespace 安裝 Tor。"
        exit 1
    fi
fi

if ! python -c "import fastapi, httpx, uvicorn, socksio" &> /dev/null; then
    echo "Codespace 中缺少 Python 套件，正在安裝 requirements.txt..."
    if ! python -m pip install -r requirements.txt; then
        echo "錯誤：無法安裝 requirements.txt 中的 Python 套件。"
        exit 1
    fi
fi

if ! sudo service tor start; then
    echo "錯誤：無法啟動 Tor 服務。"
    exit 1
fi

if ! python -c "import socket; socket.create_connection(('127.0.0.1', 9050), 2).close()" &> /dev/null; then
    echo "錯誤：Tor 未在 127.0.0.1:9050 上運行。"
    exit 1
fi

echo "正在啟動 Tor 中轉閘道器於端口 8000..."
python -m uvicorn main:app --host 0.0.0.0 --port 8000
