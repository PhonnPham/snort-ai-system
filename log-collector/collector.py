import time
import json
import os
import requests
import sys
import logging
import sqlite3
import subprocess
import random
from pathlib import Path
from datetime import datetime
from flow_extractor import extract_flows_to_db, CIC_FEATURES

# --- CONFIG ---
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger(__name__)

PCAP_DIR = os.getenv("PCAP_DIR", "/data/pcaps")
DB_PATH = os.getenv("DB_PATH", "/data/db/snort_ai.db")
API_URL = os.getenv("API_URL", "http://localhost:8000/predict")
API_BASE_URL = API_URL.replace("/predict", "")  # Base URL for health check
CHECK_INTERVAL = int(os.getenv("CHECK_INTERVAL", "5"))  # Check for new PCAP every 5 sec
BENIGN_SAMPLE_RATE = float(os.getenv("BENIGN_SAMPLE_RATE", "0.05"))  # Log 5% of benign traffic (reduce noise)

def wait_for_api_ready(timeout=60):
    """Wait for FastAPI to be healthy before starting"""
    start_time = time.time()
    retry_count = 0
    
    while time.time() - start_time < timeout:
        try:
            health_url = f"{API_BASE_URL}/health"
            resp = requests.get(health_url, timeout=5)
            if resp.status_code == 200:
                logger.info(f"✅ FastAPI ready at {API_BASE_URL}")
                return True
        except requests.exceptions.RequestException as e:
            elapsed = int(time.time() - start_time)
            retry_count += 1
            if retry_count % 5 == 0:  # Log every 5th retry
                logger.warning(f"⏳ Waiting for FastAPI... ({elapsed}s/{timeout}s) - {type(e).__name__}")
            time.sleep(5)
    
    logger.error(f"❌ FastAPI not ready after {timeout}s - API: {API_BASE_URL}/health")
    return False

def get_latest_pcap():
    """Get latest PCAP file (prioritize smallest active file for rotation)"""
    pcap_dir = Path(PCAP_DIR)
    pcap_dir.mkdir(parents=True, exist_ok=True)
    
    # Get all PCAP files sorted by modification time
    pcap_files = sorted(pcap_dir.glob("capture.pcap*"), key=os.path.getmtime, reverse=True)
    
    # Return most recently modified file (current active capture)
    return pcap_files[0] if pcap_files else None

def extract_and_send_flows(pcap_path):
    """Extract flows from PCAP and send to AI (network features only)"""
    try:
        logger.info(f"📦 Processing PCAP: {pcap_path.name}")
        
        # Extract network flows
        flows = extract_flows_from_pcap(pcap_path)
        
        if not flows:
            logger.warning("⚠️ No flows extracted")
            return
        
        logger.info(f"✅ Extracted {len(flows)} flows → Sending to AI...")
        
        # Send flows to API for inference
        attack_count = 0
        benign_count = 0
        benign_logged = 0
        
        for flow_key, features_dict in flows.items():
            try:
                # Prepare network feature vector (78 CIC features only)
                feature_vector = [features_dict.get(feat, 0.0) for feat in CIC_FEATURES]
                
                # Send to API
                resp = requests.post(
                    API_URL,
                    json={
                        "features": feature_vector,
                        "flow_key": str(flow_key)
                    },
                    timeout=5
                )
                
                if resp.status_code == 200:
                    result = resp.json()
                    pred = result.get("prediction", "Unknown")
                    conf = result.get("confidence", 0)
                    method = result.get("detection_method", "unknown")
                    
                    # Apply sampling to benign traffic
                    if pred == "Benign":
                        benign_count += 1
                        # Only log a sample of benign traffic to reduce noise
                        if random.random() < BENIGN_SAMPLE_RATE:
                            benign_logged += 1
                            logger.debug(f"[BENIGN] {flow_key[0]}:{flow_key[2]} → {flow_key[1]}:{flow_key[3]} | {conf:.1%}")
                    else:
                        # Always log attacks
                        attack_count += 1
                        logger.warning(
                            f"[{pred.upper()}] {flow_key[0]}:{flow_key[2]} → {flow_key[1]}:{flow_key[3]} | "
                            f"Confidence: {conf:.1%} | Method: {method}"
                        )
                else:
                    logger.error(f"❌ API Error {resp.status_code}: {resp.text[:100]}")
                    
            except requests.exceptions.ConnectionError as e:
                logger.error(
                    f"❌ Connection error to {API_URL} - "
                    f"Endpoint: {flow_key[0]}:{flow_key[2]}→{flow_key[1]}:{flow_key[3]} - {e}"
                )
                time.sleep(2)
            except requests.exceptions.Timeout:
                logger.error(f"⏱️ Timeout calling {API_URL} (>5s) - Flow: {flow_key}")
            except Exception as e:
                logger.error(f"❌ Error processing flow {flow_key}: {type(e).__name__}: {e}")
        
        # Summary
        logger.info(
            f"📊 Summary: {attack_count} attacks, {benign_count} benign "
            f"({benign_logged} logged @ {BENIGN_SAMPLE_RATE:.0%} rate)"
        )
        
        return len(flows)
        
    except Exception as e:
        logger.error(f"Error processing PCAP: {e}")
        return 0

def extract_flows_from_pcap(pcap_path, max_packets=50000):
    """
    Parse PCAP and extract flows with CICIDS-style aggregation
    - Activity Timeout: 120s (max flow duration)
    - Idle Timeout: 30s (max gap between packets)
    - Bidirectional tracking with proper flow termination
    """
    flows = {}
    
    # CICIDS-inspired timeouts
    ACTIVITY_TIMEOUT = 120.0  # Max flow duration (2 minutes)
    IDLE_TIMEOUT = 30.0       # Max idle time between packets
    
    try:
        # Limit packet count to prevent timeout on large files
        cmd = [
            'tshark', '-r', str(pcap_path),
            '-c', str(max_packets),  # Read only first N packets
            '-T', 'fields',
            '-e', 'frame.time_epoch',
            '-e', 'ip.src', '-e', 'ip.dst',
            '-e', 'ip.proto',
            '-e', 'tcp.srcport', '-e', 'tcp.dstport',
            '-e', 'udp.srcport', '-e', 'udp.dstport',
            '-e', 'frame.len', '-e', 'tcp.flags',
            '-E', 'separator=|'
        ]
        
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        
        if result.returncode != 0:
            logger.error(f"tshark error: {result.stderr}")
            return flows
        
        # Parse output with CICIDS-style flow tracking
        from collections import defaultdict
        active_flows = defaultdict(lambda: {
            'packets': [],          # All packets with metadata
            'fwd_packets': [],      # Forward direction packet lengths
            'bwd_packets': [],      # Backward direction packet lengths
            'fwd_bytes': 0, 
            'bwd_bytes': 0,
            'fwd_flags': [], 
            'bwd_flags': [],
            'start_ts': None,       # Flow start time
            'end_ts': None,         # Flow end time
            'last_pkt_ts': None,    # Last packet timestamp (for idle detection)
            'initiator': None,      # Flow initiator (src_ip, src_port)
            'state': 'active',      # Flow state: active, closing, closed
            'flow_id': 0            # Unique flow ID for same 5-tuple reuse
        })
        
        completed_flows = {}  # Store completed flows separately
        flow_counter = 0      # Global flow counter for unique IDs
        
        for line in result.stdout.strip().split('\n'):
            if not line or line.count('|') < 8:
                continue
            
            try:
                parts = line.split('|')
                ts = float(parts[0]) if parts[0] else 0
                src_ip = parts[1] if parts[1] else ''
                dst_ip = parts[2] if parts[2] else ''
                proto = int(parts[3]) if parts[3] else 0
                frame_len = int(parts[8]) if parts[8] else 0
                tcp_flags_str = parts[9] if len(parts) > 9 and parts[9] else ''
                
                # Skip invalid packets
                if not src_ip or not dst_ip or proto == 0:
                    continue
                
                # Get ports
                src_port = dst_port = 0
                if proto == 6:  # TCP
                    src_port = int(parts[4]) if parts[4] else 0
                    dst_port = int(parts[5]) if parts[5] else 0
                elif proto == 17:  # UDP
                    src_port = int(parts[6]) if parts[6] else 0
                    dst_port = int(parts[7]) if parts[7] else 0
                
                # Skip packets with missing ports
                if src_port == 0 or dst_port == 0:
                    continue
                
                # Parse TCP flags
                flags_set = set()
                has_syn = has_fin = has_rst = False
                if tcp_flags_str:
                    if 'SYN' in tcp_flags_str:
                        flags_set.add('SYN')
                        has_syn = True
                    if 'ACK' in tcp_flags_str: flags_set.add('ACK')
                    if 'FIN' in tcp_flags_str:
                        flags_set.add('FIN')
                        has_fin = True
                    if 'RST' in tcp_flags_str:
                        flags_set.add('RST')
                        has_rst = True
                    if 'PSH' in tcp_flags_str: flags_set.add('PSH')
                    if 'URG' in tcp_flags_str: flags_set.add('URG')
                
                # Create bidirectional flow key (normalize direction)
                flow_key = (src_ip, dst_ip, src_port, dst_port, proto)
                reverse_key = (dst_ip, src_ip, dst_port, src_port, proto)
                
                # Check if this packet belongs to existing flow or its reverse
                if flow_key in active_flows:
                    current_key = flow_key
                    flow = active_flows[flow_key]
                elif reverse_key in active_flows:
                    current_key = reverse_key
                    flow = active_flows[reverse_key]
                else:
                    # New flow - check for CICIDS timeout-based completion
                    current_key = flow_key
                    flow = active_flows[flow_key]
                    flow_counter += 1
                    flow['flow_id'] = flow_counter
                    flow['start_ts'] = ts
                    flow['initiator'] = (src_ip, src_port)
                
                # CICIDS-style flow termination checks
                should_terminate = False
                termination_reason = None
                
                if flow['last_pkt_ts'] is not None:
                    # Check IDLE TIMEOUT
                    idle_time = ts - flow['last_pkt_ts']
                    if idle_time > IDLE_TIMEOUT:
                        should_terminate = True
                        termination_reason = f"idle_timeout ({idle_time:.1f}s)"
                    
                    # Check ACTIVITY TIMEOUT
                    activity_time = ts - flow['start_ts']
                    if activity_time > ACTIVITY_TIMEOUT:
                        should_terminate = True
                        termination_reason = f"activity_timeout ({activity_time:.1f}s)"
                
                # TCP connection termination (FIN/RST)
                if proto == 6 and (has_fin or has_rst):
                    flow['state'] = 'closing'
                    # Mark for termination after processing this packet
                    should_terminate = True
                    termination_reason = "tcp_close (FIN/RST)"
                
                # If flow should terminate, save it and start new one
                if should_terminate and flow['packets']:
                    # Save completed flow
                    completed_key = (current_key, flow['flow_id'])
                    completed_flows[completed_key] = dict(flow)
                    logger.debug(f"Flow completed: {current_key} - {termination_reason}")
                    
                    # Start new flow on same 5-tuple (TCP SYN or new activity)
                    if proto == 6 and has_syn:
                        flow_counter += 1
                        active_flows[current_key] = {
                            'packets': [], 'fwd_packets': [], 'bwd_packets': [],
                            'fwd_bytes': 0, 'bwd_bytes': 0,
                            'fwd_flags': [], 'bwd_flags': [],
                            'start_ts': ts, 'end_ts': None, 'last_pkt_ts': None,
                            'initiator': (src_ip, src_port),
                            'state': 'active', 'flow_id': flow_counter
                        }
                        flow = active_flows[current_key]
                    else:
                        # Remove old flow, packet will be dropped
                        del active_flows[current_key]
                        continue
                
                # Update flow timestamps
                flow['end_ts'] = ts
                flow['last_pkt_ts'] = ts
                
                # Store packet info with bidirectional metadata
                is_forward = (src_ip, src_port) == flow['initiator']
                flow['packets'].append({
                    'ts': ts, 
                    'len': frame_len, 
                    'is_fwd': is_forward,
                    'flags': flags_set
                })
                
                # Classify packet direction and aggregate
                if is_forward:
                    flow['fwd_packets'].append(frame_len)
                    flow['fwd_bytes'] += frame_len
                    flow['fwd_flags'].extend(flags_set)
                else:
                    flow['bwd_packets'].append(frame_len)
                    flow['bwd_bytes'] += frame_len
                    flow['bwd_flags'].extend(flags_set)
                    
            except (ValueError, IndexError) as e:
                logger.debug(f"Parse error: {e}")
                continue
        
        # Terminate remaining active flows and add to completed
        for flow_key, flow_data in active_flows.items():
            if flow_data['packets']:
                completed_key = (flow_key, flow_data['flow_id'])
                completed_flows[completed_key] = flow_data
        
        logger.info(f"Flow aggregation: {len(completed_flows)} flows completed (Activity timeout: {ACTIVITY_TIMEOUT}s, Idle: {IDLE_TIMEOUT}s)")
        
        # Convert completed flows to features
        from flow_extractor import extract_features_from_flow
        
        for (flow_key, flow_id), flow_data in completed_flows.items():
            try:
                # Skip flows with no packets
                if not flow_data['packets']:
                    continue
                
                # Prepare flow object for feature extraction
                flow_obj = {
                    'packets': flow_data['packets'],
                    'fwd_packets': flow_data['fwd_packets'],
                    'bwd_packets': flow_data['bwd_packets'],
                    'fwd_bytes': flow_data['fwd_bytes'],
                    'bwd_bytes': flow_data['bwd_bytes'],
                    'fwd_flags': flow_data['fwd_flags'],
                    'bwd_flags': flow_data['bwd_flags'],
                    'start_time': flow_data['start_ts'],
                    'end_time': flow_data['end_ts']
                }
                
                features = extract_features_from_flow(flow_key, flow_obj)
                flows[flow_key] = features
                
            except Exception as e:
                logger.error(f"Error extracting features for {flow_key}: {e}")
        
        logger.info(f"Extracted {len(flows)} flows from PCAP")
        return flows
        
    except Exception as e:
        logger.error(f"Error parsing PCAP: {e}")
        return flows

def main():
    """Main loop - wait for API then process PCAPs"""
    logger.info("[*] Flow Collector Started")
    logger.info(f"    PCAP Dir: {PCAP_DIR}")
    logger.info(f"    Check Interval: {CHECK_INTERVAL}s")
    logger.info(f"    API: {API_URL}")
    logger.info(f"    API Base: {API_BASE_URL}")
    logger.info(f"    Packet Limit: 50000 per cycle (prevents timeout)")
    
    # Wait for FastAPI to be ready
    logger.info("⏳ Waiting for FastAPI to be ready...")
    if not wait_for_api_ready(timeout=60):
        logger.error("❌ FastAPI not available - exiting. Please check if FastAPI container is running.")
        sys.exit(1)
    
    processed = set()
    last_file_size = {}  # Track file sizes to detect new data

    try:
        while True:
            pcap_file = get_latest_pcap()
            
            if pcap_file:
                current_size = pcap_file.stat().st_size
                last_size = last_file_size.get(str(pcap_file), 0)
                
                # Process if new file OR if file has grown significantly
                if str(pcap_file) not in processed or current_size > last_size + 1024*1024:  # 1MB threshold
                    logger.info(f"Processing {pcap_file.name} (size: {current_size/1024/1024:.1f}MB)")
                    flow_count = extract_and_send_flows(pcap_file)
                    
                    if flow_count and flow_count > 0:
                        processed.add(str(pcap_file))
                        last_file_size[str(pcap_file)] = current_size
            
            time.sleep(CHECK_INTERVAL)

    except KeyboardInterrupt:
        logger.info("Stopping...")

if __name__ == "__main__":
    main()
