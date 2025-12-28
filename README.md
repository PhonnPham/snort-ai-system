# Snort AI System - Hệ thống Phát hiện Xâm nhập Mạng

🛡️ **Hệ thống IDS kết hợp Snort DPI và AI XGBoost để phát hiện tấn công mạng real-time**

## Giới thiệu

Hệ thống phát hiện 7 loại tấn công: **WebAttack, Bruteforce, DDoS, DoS, PortScan, Botnet, Infiltration**

**Kiến trúc:**
- **Snort 3**: Deep Packet Inspection (DPI)
- **FastAPI**: AI inference API (XGBoost)
- **Log Collector**: Trích xuất 78 đặc trưng CIC-IDS2017 từ PCAP
- **Dashboard**: Giao diện giám sát real-time (Streamlit)
- **Victim Web**: Server giả để test tấn công

## Yêu cầu hệ thống

- **OS**: Linux (Ubuntu 20.04+)
- **RAM**: 4GB+ (khuyến nghị 8GB)
- **CPU**: 2+ cores
- **Docker**: 20.10+
- **Docker Compose**: v2.0+

## Cài đặt Docker

```bash
# Cài Docker
curl -fsSL https://get.docker.com -o get-docker.sh
sudo sh get-docker.sh

# Thêm user vào nhóm docker (không cần sudo)
sudo usermod -aG docker $USER
newgrp docker

# Kiểm tra
docker --version
docker compose version
```

## Cài đặt & Chạy hệ thống

### 1. Clone repository

```bash
cd ~
git clone <repository-url> snort-ai-system
cd snort-ai-system
```

### 2. Cấu hình network interface cho Snort

```bash
# Xem interface hiện có
ip addr show

# Sửa file snort-entrypoint.sh
nano scripts/snort-entrypoint.sh
# Đổi dòng: INTERFACE="eth0"  # thành interface của bạn
```

### 3. Khởi động hệ thống

```bash
# Build và chạy tất cả services
docker compose up -d --build

# Kiểm tra trạng thái
docker compose ps
```

### 4. Truy cập các services

| Service | URL | Mô tả |
|---------|-----|-------|
| **Dashboard** | http://localhost:8502 | Giao diện giám sát |
| **FastAPI** | http://localhost:8001/docs | API docs |
| **Victim Web** | http://localhost:8080 | Target test tấn công |

## Test hệ thống

### 1. Chạy tấn công thử nghiệm

```bash
cd tests/attack_tools

# Bruteforce attack
python3 bruteforce_attack.py --target 192.168.88.69 --port 8080 --duration 30

# DDoS attack
python3 dos_attack.py --target 192.168.88.69 --port 8080 --attack http --duration 30 --threads 50

# Combined attack
python3 combined_attack.py --target 192.168.88.69 --port 8080 --duration 60

# Full attack suite
python3 attack_generator.py --target 192.168.88.69 --port 8080 --duration 120
```

**Lưu ý:** Thay `192.168.88.69` bằng IP của máy chạy victim-web

### 2. Kiểm tra kết quả

- Mở Dashboard: http://localhost:8502
- Xem API alerts: http://localhost:8001/alerts?limit=20
- Xem logs real-time: `docker compose logs -f log-collector`

## Xem logs

```bash
# Tất cả services
docker compose logs -f

# Service cụ thể
docker compose logs -f snort          # Snort alerts
docker compose logs -f log-collector  # Flow processing
docker compose logs -f fastapi        # AI predictions
docker compose logs -f dashboard      # Dashboard

# 100 dòng cuối
docker compose logs --tail=100 fastapi

# Snort alerts (trong container)
docker exec snort-sensor cat /var/log/snort/alert_fast.txt

# Database
sqlite3 data/db/alerts.db "SELECT * FROM alerts ORDER BY id DESC LIMIT 10;"
```

## Quản lý hệ thống

```bash
# Dừng hệ thống
docker compose down

# Khởi động lại
docker compose restart

# Rebuild containers
docker compose up -d --build

# Xóa toàn bộ dữ liệu (⚠️ cẩn thận)
docker compose down
sudo rm -rf data/db/* data/pcaps/* data/logs/*
docker compose up -d --build
```

## Troubleshooting

### Port đã được sử dụng
```bash
sudo lsof -i :8001  # Tìm process
sudo kill -9 <PID>  # Kill process
```

### Dashboard không có data
```bash
# Kiểm tra database
ls -lh data/db/
docker exec fastapi python -c "import sqlite3; conn = sqlite3.connect('/data/db/alerts.db'); print(conn.execute('SELECT COUNT(*) FROM alerts').fetchone()[0])"

# Tạo traffic test
cd tests/attack_tools
python3 dos_attack.py --target 192.168.88.69 --port 8080 --duration 30
```

### Snort không capture traffic
```bash
docker exec snort-sensor ip addr  # Kiểm tra interface
docker compose restart snort      # Restart
```

### Permission denied
```bash
sudo chown -R $USER:$USER data/
chmod -R 755 data/
```

## Cấu trúc dự án

```
snort-ai-system/
├── docker-compose.yml       # Orchestration chính
├── snort/                   # Snort IDS
│   ├── rules/               # Custom detection rules
│   └── snort.lua            # Config
├── fastapi/                 # AI inference API
│   └── app/
│       ├── main.py          # API endpoints
│       └── attack_classifier.py
├── log-collector/           # PCAP processor
│   ├── collector.py
│   └── flow_extractor.py    # CIC feature extraction
├── dashboard/               # Streamlit UI
│   ├── app.py
│   └── backend/data_manager.py
├── victim-web/              # Test target
├── tests/attack_tools/      # Attack generators
└── data/                    # Runtime data (gitignored)
    ├── db/alerts.db
    ├── pcaps/
    └── logs/
```

## License

MIT License

---

**Được xây dựng với Snort 3, FastAPI, XGBoost, và Streamlit**
