#!/bin/bash
set -e

echo "[SNORT] Starting Snort IDS + Traffic Capture..."

# Create directories
mkdir -p /var/log/snort
mkdir -p /data/pcaps

# Function to handle shutdown
shutdown_handler() {
    echo "[SNORT] Shutting down gracefully..."
    if [ ! -z "$TCPDUMP_PID" ]; then
        kill -TERM "$TCPDUMP_PID" 2>/dev/null || true
    fi
    if [ ! -z "$SNORT_PID" ]; then
        kill -TERM "$SNORT_PID" 2>/dev/null || true
    fi
    wait
    exit 0
}

trap shutdown_handler SIGTERM SIGINT

# Start tcpdump in background
echo "[SNORT] Starting tcpdump on interface ens33..."
tcpdump -i any -w /data/pcaps/capture.pcap -C 10 -W 5 -U &
TCPDUMP_PID=$!
echo "[SNORT] tcpdump started (PID: $TCPDUMP_PID)"

# Give tcpdump time to initialize
sleep 2

# Start Snort in foreground (Docker will track this as main process)
echo "[SNORT] Starting Snort IDS..."
exec snort -c /usr/local/etc/snort/snort.lua \
    --daq-dir /usr/local/lib/daq \
    -i ens33 -s 65535 -k none \
    -l /var/log/snort -u root -g root \
    -A fast -d -e
