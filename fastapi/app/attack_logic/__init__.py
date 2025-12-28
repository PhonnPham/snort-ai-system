"""
Attack Logic Module - Post-Classification Heuristics
Không dựa vào payload, chỉ dùng flow features
"""

from typing import Dict, Tuple, Optional
import logging

logger = logging.getLogger(__name__)

class AttackLogicEngine:
    """
    Engine phân loại chính xác dựa trên CICFlowMeter features
    Không overlap, explainable, 1-to-1 mapping
    """
    
    def __init__(self):
        self.attack_modules = {
            'bruteforce': BruteForceDetector(),
            'dos_ddos': DoSDDoSDetector(),
            'botnet': BotnetDetector(),
            'infiltration': InfiltrationDetector(),
            'webattack': WebAttackDetector()
        }
    
    def classify(self, features: Dict[str, float], ml_prediction: str, confidence: float) -> Tuple[str, str, float]:
        """
        Post-classification với priority order
        
        Args:
            features: CICFlowMeter features dict
            ml_prediction: XGBoost prediction
            confidence: XGBoost confidence
            
        Returns:
            (final_label, reasoning, final_confidence)
        """
        
        # Priority 1: WebAttack (Snort only, not ML)
        if ml_prediction == 'WebAttack':
            return 'WebAttack', 'Snort DPI detection', confidence
        
        # Priority 2: Check each attack type với thứ tự logic
        
        # Bruteforce - nhiều connection attempts, fail rate cao
        if self.attack_modules['bruteforce'].detect(features):
            reason = self.attack_modules['bruteforce'].get_reason()
            return 'Bruteforce', reason, max(confidence, 0.75)
        
        # DoS/DDoS - high volume flooding
        dos_result = self.attack_modules['dos_ddos'].detect(features)
        if dos_result:
            attack_type, reason = dos_result
            return attack_type, reason, max(confidence, 0.80)
        
        # Botnet - periodic beaconing
        if self.attack_modules['botnet'].detect(features):
            reason = self.attack_modules['botnet'].get_reason()
            return 'Botnet', reason, max(confidence, 0.70)
        
        # Infiltration - data exfiltration
        if self.attack_modules['infiltration'].detect(features):
            reason = self.attack_modules['infiltration'].get_reason()
            return 'Infiltration', reason, max(confidence, 0.65)
        
        # Default: trust ML model
        if ml_prediction != 'Benign':
            return ml_prediction, f'ML prediction (conf={confidence:.2f})', confidence
        
        # Benign
        return 'Benign', 'No attack patterns detected', confidence


class BruteForceDetector:
    """
    Phát hiện Brute-force attacks (SSH, FTP, HTTP Auth)
    Đặc điểm:
    - Nhiều connection attempts (Flow Packets/s cao)
    - Flow duration ngắn (kết nối nhanh, fail, retry)
    - Packet size nhỏ (chỉ auth requests)
    - TCP với dst port 22, 21, 80, 443
    """
    
    def __init__(self):
        self.reason = ""
        self.sensitive_ports = {22, 21, 23, 3389, 80, 443}  # SSH, FTP, Telnet, RDP, HTTP/S
    
    def detect(self, features: Dict[str, float]) -> bool:
        """
        Heuristics (CHẶT CHẼ để tránh false positive):
        1. SYN-heavy pattern (nhiều connection attempts, ít ACK)
        2. Hoặc: High pkt/s + Small non-zero packets + Short duration + Many failed connections
        """
        try:
            # Primary indicator: SYN-heavy pattern (connection attempts without completion)
            syn_flag_count = features.get('SYN Flag Count', 0)
            ack_flag_count = features.get('ACK Flag Count', 0)
            rst_flag_count = features.get('RST Flag Count', 0)
            
            # Strong bruteforce signal: Many SYNs, few ACKs, many RSTs (failed attempts)
            if syn_flag_count > 10 and ack_flag_count < syn_flag_count * 0.3:
                self.reason = f"Connection flood: SYN={syn_flag_count}, ACK={ack_flag_count}, RST={rst_flag_count}"
                return True
            
            # Secondary pattern: Very high packet rate with small MEANINGFUL packets
            flow_pkts_s = features.get('Flow Packets/s', 0)
            avg_pkt_size = features.get('Average Packet Size', 0)
            flow_duration = features.get('Flow Duration', 0)
            total_fwd_pkts = features.get('Total Fwd Packets', 0)
            total_bwd_pkts = features.get('Total Backward Packets', 0)
            
            # Exclude 0-byte flows (pure TCP handshake/ACKs = normal traffic)
            if avg_pkt_size > 0 and avg_pkt_size < 150:
                # High attempt rate (>20 packets/s for small payloads)
                if flow_pkts_s > 20:
                    # Short duration (quick attempts)
                    if flow_duration < 3000000:  # < 3s in microseconds
                        # Many packets but small payload = repeated attempts
                        if total_fwd_pkts > 5 or total_bwd_pkts > 5:
                            self.reason = f"Rapid small requests: pkt/s={flow_pkts_s:.1f}, size={avg_pkt_size:.0f}B, dur={flow_duration/1e6:.1f}s"
                            return True
            
            # Alternative: Very short connections with multiple retries
            if flow_duration > 0 and flow_duration < 1000000:  # < 1s
                if syn_flag_count > 3 and rst_flag_count > 2:
                    self.reason = f"Quick failed attempts: SYN={syn_flag_count}, RST={rst_flag_count}, dur={flow_duration/1e6:.3f}s"
                    return True
                
            return False
            
        except Exception as e:
            logger.error(f"BruteForce detection error: {e}")
            return False
    
    def get_reason(self) -> str:
        return self.reason


class DoSDDoSDetector:
    """
    Phân biệt DoS vs DDoS
    
    DoS (Single-source):
    - 1 src IP → 1 dst IP
    - Extremely high packet rate
    - Same protocol flooding
    
    DDoS (Multi-source):
    - Multiple src IPs → 1 dst IP (check trong time window)
    - Coordinated high volume
    - CICFlowMeter không có multi-src info → dùng flow count heuristic
    """
    
    def __init__(self):
        self.reason = ""
    
    def detect(self, features: Dict[str, float]) -> Optional[Tuple[str, str]]:
        """
        Returns: (attack_type, reason) hoặc None
        """
        try:
            flow_pkts_s = features.get('Flow Packets/s', 0)
            flow_bytes_s = features.get('Flow Bytes/s', 0)
            fwd_pkts_s = features.get('Fwd Packets/s', 0)
            
            # Threshold cho flooding
            HIGH_PKT_RATE = 50  # packets/sec
            VERY_HIGH_PKT_RATE = 200
            HIGH_BYTE_RATE = 50000  # bytes/sec
            
            # DoS: Extremely high rate, single direction dominant
            if flow_pkts_s > VERY_HIGH_PKT_RATE or flow_bytes_s > HIGH_BYTE_RATE * 2:
                # Check if forward-dominant (single attacker)
                bwd_pkts_s = features.get('Bwd Packets/s', 0)
                
                if fwd_pkts_s > bwd_pkts_s * 3:  # Forward >> Backward
                    self.reason = f"Single-source flood: fwd_pkt/s={fwd_pkts_s:.0f}, bytes/s={flow_bytes_s:.0f}"
                    return ('DoS', self.reason)
                else:
                    # Balanced traffic = possible DDoS reflection
                    self.reason = f"Coordinated flood: pkt/s={flow_pkts_s:.0f}, bytes/s={flow_bytes_s:.0f}"
                    return ('DDoS', self.reason)
            
            # DDoS heuristic: Very high total packets but moderate per-direction
            total_pkts = features.get('Total Fwd Packets', 0) + features.get('Total Backward Packets', 0)
            flow_duration_sec = features.get('Flow Duration', 1) / 1e6  # to seconds
            
            if flow_duration_sec > 0:
                effective_rate = total_pkts / flow_duration_sec
                
                if effective_rate > HIGH_PKT_RATE:
                    # Check packet size distribution
                    avg_pkt_size = features.get('Average Packet Size', 0)
                    
                    # DDoS often has uniform packet sizes (botnet commands)
                    if 40 < avg_pkt_size < 100:  # Small uniform packets
                        self.reason = f"DDoS pattern: rate={effective_rate:.0f}pkt/s, uniform_size={avg_pkt_size:.0f}B"
                        return ('DDoS', self.reason)
                    
                    # DoS typically has varied sizes or very large
                    elif avg_pkt_size > 500 or avg_pkt_size < 40:
                        self.reason = f"DoS pattern: rate={effective_rate:.0f}pkt/s, pkt_size={avg_pkt_size:.0f}B"
                        return ('DoS', self.reason)
            
            return None
            
        except Exception as e:
            logger.error(f"DoS/DDoS detection error: {e}")
            return None


class BotnetDetector:
    """
    Phát hiện Botnet C&C communication
    Đặc điểm:
    - Periodic beaconing (regular intervals)
    - Small payload (heartbeat messages)
    - Consistent packet sizes
    - Long-lived connections hoặc repeated short connections
    """
    
    def __init__(self):
        self.reason = ""
    
    def detect(self, features: Dict[str, float]) -> bool:
        """
        Heuristics:
        1. Small packets (< 100 bytes avg)
        2. Low variance in packet sizes (consistent payload)
        3. Low packet rate (không flooding, chỉ beacon)
        4. TCP or DNS traffic
        """
        try:
            avg_pkt_size = features.get('Average Packet Size', 0)
            flow_pkts_s = features.get('Flow Packets/s', 0)
            
            # Fwd/Bwd packet length variance
            fwd_pkt_len_std = features.get('Fwd Packet Length Std', 0)
            bwd_pkt_len_std = features.get('Bwd Packet Length Std', 0)
            
            # Total packets
            total_fwd_pkts = features.get('Total Fwd Packets', 0)
            total_bwd_pkts = features.get('Total Backward Packets', 0)
            
            # Rule 1: Small, consistent packets (beaconing)
            if 30 < avg_pkt_size < 150:
                # Rule 2: Low variance (uniform payloads)
                if fwd_pkt_len_std < 50 and bwd_pkt_len_std < 50:
                    # Rule 3: Low-moderate packet rate (not flooding)
                    if 0.1 < flow_pkts_s < 20:
                        # Rule 4: Bidirectional (C&C communication)
                        if total_fwd_pkts > 2 and total_bwd_pkts > 2:
                            self.reason = f"Beaconing: size={avg_pkt_size:.0f}B, low_variance, bidirectional"
                            return True
            
            # Alternative: DNS-based C&C
            protocol = features.get('Protocol', 6)
            if protocol == 17:  # UDP (DNS)
                avg_fwd_seg_size = features.get('Average Fwd Segment Size', 0)
                if 40 < avg_fwd_seg_size < 200:
                    if flow_pkts_s < 10:  # Low rate DNS queries
                        self.reason = f"DNS C&C pattern: UDP, low_rate, size={avg_fwd_seg_size:.0f}B"
                        return True
            
            return False
            
        except Exception as e:
            logger.error(f"Botnet detection error: {e}")
            return False
    
    def get_reason(self) -> str:
        return self.reason


class InfiltrationDetector:
    """
    Phát hiện Data Exfiltration / Infiltration
    Đặc điểm:
    - Large outbound data transfer
    - Long flow duration
    - High bytes/packet ratio
    - Unusual destination ports
    """
    
    def __init__(self):
        self.reason = ""
    
    def detect(self, features: Dict[str, float]) -> bool:
        """
        Heuristics:
        1. High forward bytes (outbound transfer)
        2. Long duration (sustained connection)
        3. Large packet sizes (data payload)
        4. Low packet rate (steady transfer, not flood)
        """
        try:
            total_fwd_pkts = features.get('Total Fwd Packets', 0)
            total_bwd_pkts = features.get('Total Backward Packets', 0)
            
            fwd_pkt_len_max = features.get('Fwd Packet Length Max', 0)
            fwd_pkt_len_mean = features.get('Fwd Packet Length Mean', 0)
            
            flow_duration = features.get('Flow Duration', 0) / 1e6  # to seconds
            flow_bytes_s = features.get('Flow Bytes/s', 0)
            
            # Rule 1: Large outbound transfer
            if fwd_pkt_len_mean > 500:  # Large payload packets
                # Rule 2: Long duration (sustained)
                if flow_duration > 10:  # > 10 seconds
                    # Rule 3: High bytes/s but low pkt/s (data, not flood)
                    flow_pkts_s = features.get('Flow Packets/s', 0)
                    if flow_bytes_s > 10000 and flow_pkts_s < 50:
                        # Rule 4: Forward-dominant (outbound)
                        if total_fwd_pkts > total_bwd_pkts * 1.5:
                            self.reason = f"Data exfil: duration={flow_duration:.1f}s, bytes/s={flow_bytes_s:.0f}, outbound-heavy"
                            return True
            
            # Alternative: Suspicious long-lived connection
            if flow_duration > 60:  # > 1 minute
                avg_pkt_size = features.get('Average Packet Size', 0)
                if avg_pkt_size > 300:  # Large packets
                    if total_fwd_pkts > 100:  # Sustained transfer
                        self.reason = f"Long data transfer: duration={flow_duration:.0f}s, avg_size={avg_pkt_size:.0f}B"
                        return True
            
            return False
            
        except Exception as e:
            logger.error(f"Infiltration detection error: {e}")
            return False
    
    def get_reason(self) -> str:
        return self.reason


class WebAttackDetector:
    """
    WebAttack detection - chủ yếu bởi Snort
    ML model KHÔNG phân loại WebAttack
    
    Chỉ có Snort DPI rules detect:
    - SQL Injection
    - XSS
    - LFI/RFI
    - Command Injection
    """
    
    def __init__(self):
        self.reason = "Snort DPI detection"
    
    def detect(self, features: Dict[str, float]) -> bool:
        """
        ML không detect WebAttack
        Chỉ return True nếu từ Snort
        """
        return False
    
    def get_reason(self) -> str:
        return self.reason
