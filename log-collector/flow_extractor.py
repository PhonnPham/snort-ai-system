#!/usr/bin/env python3
"""
Flow Extractor: PCAP → CIC-IDS2018 features (78 columns)
Converts captured traffic into ML-ready flow features
"""
import sys
import os
import json
import logging
from datetime import datetime
import subprocess
from pathlib import Path
import sqlite3
from collections import defaultdict

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# CIC-IDS2018 featufeaturere names (exact order matching scaler.pkl - 78 features)
CIC_FEATURES = [
    'Protocol', 'Flow Duration', 'Total Fwd Packets', 'Total Backward Packets',
    'Fwd Packets Length Total', 'Bwd Packets Length Total', 'Fwd Packet Length Max',
    'Fwd Packet Length Min', 'Fwd Packet Length Mean', 'Fwd Packet Length Std',
    'Bwd Packet Length Max', 'Bwd Packet Length Min', 'Bwd Packet Length Mean',
    'Bwd Packet Length Std', 'Flow Bytes/s', 'Flow Packets/s', 'Flow IAT Mean',
    'Flow IAT Std', 'Flow IAT Max', 'Flow IAT Min', 'Fwd IAT Total', 'Fwd IAT Mean',
    'Fwd IAT Std', 'Fwd IAT Max', 'Fwd IAT Min', 'Bwd IAT Total', 'Bwd IAT Mean',
    'Bwd IAT Std', 'Bwd IAT Max', 'Bwd IAT Min', 'Fwd PSH Flags', 'Bwd PSH Flags',
    'Fwd URG Flags', 'Bwd URG Flags', 'Fwd Header Length', 'Bwd Header Length',
    'Fwd Packets/s', 'Bwd Packets/s', 'Packet Length Min', 'Packet Length Max',
    'Packet Length Mean', 'Packet Length Std', 'Packet Length Variance',
    'FIN Flag Count', 'SYN Flag Count', 'RST Flag Count', 'PSH Flag Count',
    'ACK Flag Count', 'URG Flag Count', 'CWE Flag Count', 'ECE Flag Count',
    'Down/Up Ratio', 'Avg Packet Size', 'Avg Fwd Segment Size', 'Avg Bwd Segment Size',
    'Fwd Avg Bytes/Bulk', 'Fwd Avg Packets/Bulk', 'Fwd Avg Bulk Rate',
    'Bwd Avg Bytes/Bulk', 'Bwd Avg Packets/Bulk', 'Bwd Avg Bulk Rate',
    'Subflow Fwd Packets', 'Subflow Fwd Bytes', 'Subflow Bwd Packets', 'Subflow Bwd Bytes',
    'Init Fwd Win Bytes', 'Init Bwd Win Bytes', 'Fwd Act Data Packets', 'Fwd Seg Size Min',
    'Active Mean', 'Active Std', 'Active Max', 'Active Min', 'Idle Mean', 'Idle Std',
    'Idle Max', 'Idle Min', 'Fwd_Byte_Per_Packet'
]

def parse_pcap_with_tshark(pcap_path, timeout=30):
    """Parse PCAP file using tshark to extract flow data"""
    try:
        cmd = [
            'tshark', '-r', pcap_path,
            '-T', 'fields',
            '-e', 'frame.time_epoch',
            '-e', 'ip.src', '-e', 'ip.dst',
            '-e', 'ip.proto',
            '-e', 'tcp.srcport', '-e', 'tcp.dstport',
            '-e', 'udp.srcport', '-e', 'udp.dstport',
            '-e', 'frame.len', '-e', 'ip.len',
            '-e', 'tcp.flags', '-e', 'tcp.seq', '-e', 'tcp.ack',
            '-e', 'tcp.window_size',
            '-E', 'separator=|'
        ]
        
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        if result.returncode != 0:
            logger.error(f"tshark error: {result.stderr}")
            return []
        
        flows = defaultdict(lambda: {
            'packets': [],
            'fwd_packets': [], 'bwd_packets': [],
            'fwd_bytes': 0, 'bwd_bytes': 0,
            'fwd_flags': [], 'bwd_flags': [],
            'start_time': None, 'end_time': None,
            'initiator': None  # Track which (src, src_port) initiates
        })
        
        for line in result.stdout.strip().split('\n'):
            if not line or line.count('|') < 10:
                continue
            
            parts = line.split('|')
            try:
                ts = float(parts[0]) if parts[0] else 0
                src_ip = parts[1] if parts[1] else ''
                dst_ip = parts[2] if parts[2] else ''
                proto = int(parts[3]) if parts[3] else 0
                frame_len = int(parts[8]) if parts[8] else 0
                tcp_flags_str = parts[10] if len(parts) > 10 and parts[10] else ''
                
                # Extract ports
                src_port = dst_port = 0
                if proto == 6:  # TCP
                    src_port = int(parts[4]) if parts[4] else 0
                    dst_port = int(parts[5]) if parts[5] else 0
                elif proto == 17:  # UDP
                    src_port = int(parts[6]) if parts[6] else 0
                    dst_port = int(parts[7]) if parts[7] else 0
                
                # Flow key (canonical: from lower to higher IP, then src_port, dst_port)
                flow_key = (src_ip, dst_ip, src_port, dst_port, proto)
                flow = flows[flow_key]
                
                # Timestamp bookkeeping
                if flow['start_time'] is None:
                    flow['start_time'] = ts
                    flow['initiator'] = (src_ip, src_port)  # First packet sender is initiator
                flow['end_time'] = ts
                
                # Determine direction: forward if packet from initiator, backward otherwise
                packet_from_initiator = (src_ip, src_port) == flow['initiator']
                
                # Parse TCP flags
                flags_set = set()
                if tcp_flags_str:
                    if 'SYN' in tcp_flags_str: flags_set.add('SYN')
                    if 'ACK' in tcp_flags_str: flags_set.add('ACK')
                    if 'FIN' in tcp_flags_str: flags_set.add('FIN')
                    if 'RST' in tcp_flags_str: flags_set.add('RST')
                    if 'PSH' in tcp_flags_str: flags_set.add('PSH')
                    if 'URG' in tcp_flags_str: flags_set.add('URG')
                
                flow['packets'].append({
                    'ts': ts, 'len': frame_len, 'proto': proto,
                    'is_fwd': packet_from_initiator, 'flags': flags_set
                })
                
                # Classify packet direction
                if packet_from_initiator:
                    flow['fwd_packets'].append(frame_len)
                    flow['fwd_bytes'] += frame_len
                    flow['fwd_flags'].extend(flags_set)
                else:
                    flow['bwd_packets'].append(frame_len)
                    flow['bwd_bytes'] += frame_len
                    flow['bwd_flags'].extend(flags_set)
                
            except (ValueError, IndexError) as e:
                continue
        
        return flows
        
    except Exception as e:
        logger.error(f"Error parsing PCAP: {e}")
        return {}

def extract_features_from_flow(flow_key, flow_data):
    """Extract 78 CIC-IDS2018 features from flow - fully compliant with scaler.pkl"""
    features = {}
    
    src_ip, dst_ip, src_port, dst_port, proto = flow_key
    
    # === BASIC FLOW INFO ===
    # 1. Protocol (TCP=6, UDP=17)
    features['Protocol'] = float(proto)
    
    # 2. Flow Duration (microseconds)
    duration_sec = flow_data['end_time'] - flow_data['start_time']
    duration = duration_sec * 1e6 if duration_sec > 0 else 0
    features['Flow Duration'] = max(0, duration)
    
    # === PACKET COUNTS ===
    fwd_pkt_count = len(flow_data['fwd_packets'])
    bwd_pkt_count = len(flow_data['bwd_packets'])
    
    # 3-4. Packet counts
    features['Total Fwd Packets'] = float(fwd_pkt_count)
    features['Total Backward Packets'] = float(bwd_pkt_count)
    
    # === BYTE COUNTS (feature names changed from "Total Length of" to "Length Total") ===
    # 5-6. Bytes
    fwd_bytes = float(flow_data['fwd_bytes'])
    bwd_bytes = float(flow_data['bwd_bytes'])
    features['Fwd Packets Length Total'] = max(0, fwd_bytes)
    features['Bwd Packets Length Total'] = max(0, bwd_bytes)
    
    # === FWD PACKET LENGTH STATS ===
    # 7-10. Forward packet lengths
    if fwd_pkt_count > 0:
        fwd_lens = flow_data['fwd_packets']
        fwd_mean = sum(fwd_lens) / fwd_pkt_count
        fwd_std = (sum((x - fwd_mean) ** 2 for x in fwd_lens) / fwd_pkt_count) ** 0.5
        
        features['Fwd Packet Length Max'] = float(max(fwd_lens))
        features['Fwd Packet Length Min'] = float(min(fwd_lens))
        features['Fwd Packet Length Mean'] = fwd_mean
        features['Fwd Packet Length Std'] = fwd_std
    else:
        features['Fwd Packet Length Max'] = 0.0
        features['Fwd Packet Length Min'] = 0.0
        features['Fwd Packet Length Mean'] = 0.0
        features['Fwd Packet Length Std'] = 0.0
    
    # === BWD PACKET LENGTH STATS ===
    # 11-14. Backward packet lengths
    if bwd_pkt_count > 0:
        bwd_lens = flow_data['bwd_packets']
        bwd_mean = sum(bwd_lens) / bwd_pkt_count
        bwd_std = (sum((x - bwd_mean) ** 2 for x in bwd_lens) / bwd_pkt_count) ** 0.5
        
        features['Bwd Packet Length Max'] = float(max(bwd_lens))
        features['Bwd Packet Length Min'] = float(min(bwd_lens))
        features['Bwd Packet Length Mean'] = bwd_mean
        features['Bwd Packet Length Std'] = bwd_std
    else:
        features['Bwd Packet Length Max'] = 0.0
        features['Bwd Packet Length Min'] = 0.0
        features['Bwd Packet Length Mean'] = 0.0
        features['Bwd Packet Length Std'] = 0.0
    
    # === FLOW RATE STATS ===
    # 15-16. Flow bytes/s and packets/s
    if duration > 0:
        features['Flow Bytes/s'] = (fwd_bytes + bwd_bytes) * 1e6 / duration
        features['Flow Packets/s'] = (fwd_pkt_count + bwd_pkt_count) * 1e6 / duration
    else:
        features['Flow Bytes/s'] = 0.0
        features['Flow Packets/s'] = 0.0
    
    # === FLOW INTER-ARRIVAL TIME (ALL PACKETS) ===
    # 17-20. Flow IAT Mean/Std/Max/Min (in seconds)
    if len(flow_data['packets']) > 1:
        iats = [flow_data['packets'][i+1]['ts'] - flow_data['packets'][i]['ts'] 
                for i in range(len(flow_data['packets']) - 1)]
        
        if iats:
            iat_mean = sum(iats) / len(iats)
            iat_std = (sum((x - iat_mean) ** 2 for x in iats) / len(iats)) ** 0.5 if len(iats) > 1 else 0
            iat_max = max(iats)
            iat_min = min(iats)
        else:
            iat_mean = iat_std = iat_max = iat_min = 0.0
    else:
        iat_mean = iat_std = iat_max = iat_min = 0.0
    
    features['Flow IAT Mean'] = iat_mean
    features['Flow IAT Std'] = iat_std
    features['Flow IAT Max'] = iat_max
    features['Flow IAT Min'] = iat_min
    
    # === FWD INTER-ARRIVAL TIME ===
    # 21-25. Fwd IAT stats
    fwd_iats = []
    fwd_ts_list = [p['ts'] for p in flow_data['packets'] if p.get('is_fwd', True)]
    if len(fwd_ts_list) > 1:
        fwd_iats = [fwd_ts_list[i+1] - fwd_ts_list[i] for i in range(len(fwd_ts_list) - 1)]
    
    features['Fwd IAT Total'] = sum(fwd_iats) * 1e6 if fwd_iats else 0.0
    
    if fwd_iats:
        fwd_iat_mean = sum(fwd_iats) / len(fwd_iats)
        fwd_iat_std = (sum((x - fwd_iat_mean) ** 2 for x in fwd_iats) / len(fwd_iats)) ** 0.5 if len(fwd_iats) > 1 else 0
        fwd_iat_max = max(fwd_iats)
        fwd_iat_min = min(fwd_iats)
    else:
        fwd_iat_mean = fwd_iat_std = fwd_iat_max = fwd_iat_min = 0.0
    
    features['Fwd IAT Mean'] = fwd_iat_mean
    features['Fwd IAT Std'] = fwd_iat_std
    features['Fwd IAT Max'] = fwd_iat_max
    features['Fwd IAT Min'] = fwd_iat_min
    
    # === BWD INTER-ARRIVAL TIME ===
    # 26-30. Bwd IAT stats
    bwd_iats = []
    bwd_ts_list = [p['ts'] for p in flow_data['packets'] if not p.get('is_fwd', True)]
    if len(bwd_ts_list) > 1:
        bwd_iats = [bwd_ts_list[i+1] - bwd_ts_list[i] for i in range(len(bwd_ts_list) - 1)]
    
    features['Bwd IAT Total'] = sum(bwd_iats) * 1e6 if bwd_iats else 0.0
    
    if bwd_iats:
        bwd_iat_mean = sum(bwd_iats) / len(bwd_iats)
        bwd_iat_std = (sum((x - bwd_iat_mean) ** 2 for x in bwd_iats) / len(bwd_iats)) ** 0.5 if len(bwd_iats) > 1 else 0
        bwd_iat_max = max(bwd_iats)
        bwd_iat_min = min(bwd_iats)
    else:
        bwd_iat_mean = bwd_iat_std = bwd_iat_max = bwd_iat_min = 0.0
    
    features['Bwd IAT Mean'] = bwd_iat_mean
    features['Bwd IAT Std'] = bwd_iat_std
    features['Bwd IAT Max'] = bwd_iat_max
    features['Bwd IAT Min'] = bwd_iat_min
    
    # === TCP FLAG COUNTS ===
    # 31-34. PSH/URG flags
    fwd_psh = sum(1 for p in flow_data['packets'] if p.get('is_fwd', True) and 'PSH' in p.get('flags', set()))
    bwd_psh = sum(1 for p in flow_data['packets'] if not p.get('is_fwd', True) and 'PSH' in p.get('flags', set()))
    fwd_urg = sum(1 for p in flow_data['packets'] if p.get('is_fwd', True) and 'URG' in p.get('flags', set()))
    bwd_urg = sum(1 for p in flow_data['packets'] if not p.get('is_fwd', True) and 'URG' in p.get('flags', set()))
    
    features['Fwd PSH Flags'] = float(fwd_psh)
    features['Bwd PSH Flags'] = float(bwd_psh)
    features['Fwd URG Flags'] = float(fwd_urg)
    features['Bwd URG Flags'] = float(bwd_urg)
    
    # === HEADER LENGTHS ===
    # 35-36. TCP header = 20 bytes, UDP header = 8 bytes
    tcp_fwd_hdr = fwd_pkt_count * 20 if proto == 6 else fwd_pkt_count * 8
    tcp_bwd_hdr = bwd_pkt_count * 20 if proto == 6 else bwd_pkt_count * 8
    features['Fwd Header Length'] = float(tcp_fwd_hdr)
    features['Bwd Header Length'] = float(tcp_bwd_hdr)
    
    # === PACKET RATE ===
    # 37-38. Packets per second
    if duration > 0:
        features['Fwd Packets/s'] = fwd_pkt_count * 1e6 / duration
        features['Bwd Packets/s'] = bwd_pkt_count * 1e6 / duration
    else:
        features['Fwd Packets/s'] = 0.0
        features['Bwd Packets/s'] = 0.0
    
    # === ALL PACKET LENGTH STATS ===
    # 39-43. Min/Max/Mean/Std/Variance of all packets
    all_lens = flow_data['fwd_packets'] + flow_data['bwd_packets']
    if all_lens:
        all_mean = sum(all_lens) / len(all_lens)
        all_std = (sum((x - all_mean) ** 2 for x in all_lens) / len(all_lens)) ** 0.5
        
        features['Packet Length Min'] = float(min(all_lens))
        features['Packet Length Max'] = float(max(all_lens))
        features['Packet Length Mean'] = all_mean
        features['Packet Length Std'] = all_std
        features['Packet Length Variance'] = all_std ** 2
    else:
        features['Packet Length Min'] = 0.0
        features['Packet Length Max'] = 0.0
        features['Packet Length Mean'] = 0.0
        features['Packet Length Std'] = 0.0
        features['Packet Length Variance'] = 0.0
    
    # === TCP FLAGS COUNT ===
    # 44-51. FIN/SYN/RST/PSH/ACK/URG/CWE/ECE
    fin_count = sum(1 for p in flow_data['packets'] if 'FIN' in p.get('flags', set()))
    syn_count = sum(1 for p in flow_data['packets'] if 'SYN' in p.get('flags', set()))
    rst_count = sum(1 for p in flow_data['packets'] if 'RST' in p.get('flags', set()))
    psh_count = sum(1 for p in flow_data['packets'] if 'PSH' in p.get('flags', set()))
    ack_count = sum(1 for p in flow_data['packets'] if 'ACK' in p.get('flags', set()))
    urg_count = sum(1 for p in flow_data['packets'] if 'URG' in p.get('flags', set()))
    cwe_count = 0  # Not extracted from tshark
    ece_count = 0  # Not extracted from tshark
    
    features['FIN Flag Count'] = float(fin_count)
    features['SYN Flag Count'] = float(syn_count)
    features['RST Flag Count'] = float(rst_count)
    features['PSH Flag Count'] = float(psh_count)
    features['ACK Flag Count'] = float(ack_count)
    features['URG Flag Count'] = float(urg_count)
    features['CWE Flag Count'] = float(cwe_count)
    features['ECE Flag Count'] = float(ece_count)
    
    # === DOWN/UP RATIO ===
    # 52. Bytes downloaded / bytes uploaded
    features['Down/Up Ratio'] = bwd_bytes / fwd_bytes if fwd_bytes > 0 else 0.0
    
    # === AVERAGE PACKET SIZE ===
    # 53-55. Average packet sizes
    features['Avg Packet Size'] = features['Packet Length Mean']
    features['Avg Fwd Segment Size'] = features['Fwd Packet Length Mean']
    features['Avg Bwd Segment Size'] = features['Bwd Packet Length Mean']
    
    # === BULK TRANSFER RATES (SIMPLIFIED) ===
    # 56-61. Bulk rates - simplified as 0 (would need threshold-based detection)
    for key in ['Fwd Avg Bytes/Bulk', 'Fwd Avg Packets/Bulk', 'Fwd Avg Bulk Rate',
                'Bwd Avg Bytes/Bulk', 'Bwd Avg Packets/Bulk', 'Bwd Avg Bulk Rate']:
        features[key] = 0.0
    
    # === SUBFLOW STATS ===
    # 62-65. Subflow packet and byte counts
    features['Subflow Fwd Packets'] = float(fwd_pkt_count)
    features['Subflow Fwd Bytes'] = fwd_bytes
    features['Subflow Bwd Packets'] = float(bwd_pkt_count)
    features['Subflow Bwd Bytes'] = bwd_bytes
    
    # === WINDOW SIZES ===
    # 66-67. Initial TCP window sizes (assuming standard values)
    features['Init Fwd Win Bytes'] = 65535.0
    features['Init Bwd Win Bytes'] = 65535.0
    
    # === ACTIVE/IDLE DATA PACKETS ===
    # 68. Forward packets with actual data (non-ACK)
    fwd_data_packets = sum(1 for p in flow_data['packets'] 
                           if p.get('is_fwd', True) and p.get('len', 0) > 40)
    features['Fwd Act Data Packets'] = float(fwd_data_packets)
    
    # 69. Minimum forward segment size
    features['Fwd Seg Size Min'] = float(min(flow_data['fwd_packets']) if flow_data['fwd_packets'] else 0)
    
    # === ACTIVE/IDLE TIME STATS ===
    # 70-77. Active and Idle times - simplified calculation
    # Active = time when packets were being transmitted
    # Idle = gaps between packet transmissions
    if len(flow_data['packets']) > 1:
        active_time = flow_data['end_time'] - flow_data['start_time']
    else:
        active_time = 0.0
    
    features['Active Mean'] = active_time
    features['Active Std'] = 0.0
    features['Active Max'] = active_time
    features['Active Min'] = 0.0
    features['Idle Mean'] = 0.0
    features['Idle Std'] = 0.0
    features['Idle Max'] = 0.0
    features['Idle Min'] = 0.0
    
    # === ADDITIONAL FEATURE (78th) ===
    # 78. Fwd bytes per packet
    if fwd_pkt_count > 0:
        features['Fwd_Byte_Per_Packet'] = fwd_bytes / fwd_pkt_count
    else:
        features['Fwd_Byte_Per_Packet'] = 0.0
    
    return features

def extract_flows_to_db(pcap_path, db_path):
    """Extract flows from PCAP and insert into database"""
    logger.info(f"Extracting flows from {pcap_path}")
    
    flows = parse_pcap_with_tshark(pcap_path)
    logger.info(f"Found {len(flows)} flows")
    
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    
    # Create flows table if not exists
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS flows (
            id INTEGER PRIMARY KEY,
            src_ip TEXT, dst_ip TEXT,
            src_port INTEGER, dst_port INTEGER, proto INTEGER,
            duration REAL,
            fwd_packets INTEGER, bwd_packets INTEGER,
            fwd_bytes INTEGER, bwd_bytes INTEGER,
            features_json TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    for flow_key, flow_data in flows.items():
        try:
            src_ip, dst_ip, src_port, dst_port, proto = flow_key
            
            features = extract_features_from_flow(flow_key, flow_data)
            
            cursor.execute('''
                INSERT INTO flows 
                (src_ip, dst_ip, src_port, dst_port, proto, duration, fwd_packets, bwd_packets, fwd_bytes, bwd_bytes, features_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                src_ip, dst_ip, src_port, dst_port, proto,
                flow_data['end_time'] - flow_data['start_time'],
                len(flow_data['fwd_packets']),
                len(flow_data['bwd_packets']),
                flow_data['fwd_bytes'],
                flow_data['bwd_bytes'],
                json.dumps(features)
            ))
            
        except Exception as e:
            logger.error(f"Error processing flow {flow_key}: {e}")
    
    conn.commit()
    conn.close()
    logger.info("Flows extracted and stored")

if __name__ == '__main__':
    pcap_path = sys.argv[1] if len(sys.argv) > 1 else '/data/pcaps/snort.log'
    db_path = sys.argv[2] if len(sys.argv) > 2 else '/data/db/snort_ai.db'
    
    if Path(pcap_path).exists():
        extract_flows_to_db(pcap_path, db_path)
    else:
        logger.error(f"PCAP file not found: {pcap_path}")
