#!/usr/bin/env python3
"""
Attack Type Classification & Post-Processing Module
Enhances XGBoost model predictions with heuristic post-processing
to properly classify all 7 threat types instead of just Benign/Infiltration
"""

import numpy as np
import re
from typing import Tuple, Dict

class AttackClassifier:
    """
    Post-processor that enhances model predictions by:
    1. Analyzing model's probability distribution across all 7 classes
    2. Using message patterns and statistical heuristics
    3. Properly distinguishing between attack types
    """
    
    def __init__(self):
        self.threat_classes = [
            'Benign',
            'Botnet',
            'Bruteforce',
            'DDoS',
            'DoS',
            'Infiltration',
            'WebAttack'
        ]
        
        # Confidence thresholds for reliable predictions
        self.high_conf_threshold = 0.75  # High confidence
        self.med_conf_threshold = 0.55   # Medium confidence
        self.low_conf_threshold = 0.35   # Low confidence
        
    def classify_with_heuristics(
        self,
        probs: np.ndarray,
        packet_count: int,
        message: str,
        src_port: int = None,
        dst_port: int = None,
        packet_size: int = None,
        proto: str = "TCP"
    ) -> Tuple[str, float]:
        """
        Enhanced classification using model probabilities + heuristics
        
        Args:
            probs: Array of 7 probabilities from model
            packet_count: Number of packets in batch
            message: Alert message from Snort
            src_port: Source port (optional)
            dst_port: Destination port (optional)
            packet_size: Average packet size (optional)
            proto: Protocol (TCP/UDP/ICMP)
            
        Returns:
            (threat_type, confidence)
        """
        
        # Step 1: Get top-3 predictions from model
        top3_indices = np.argsort(probs)[-3:][::-1]
        top3_classes = [self.threat_classes[i] for i in top3_indices]
        top3_probs = [probs[i] for i in top3_indices]
        
        top_class = top3_classes[0]
        top_prob = top3_probs[0]
        
        # Step 2: Heuristic analysis based on message patterns
        pattern_type = self._analyze_message_pattern(message)
        
        # Step 3: Statistical indicators
        is_high_volume = packet_count > 100
        is_medium_volume = 20 < packet_count <= 100
        is_low_volume = packet_count <= 20
        
        # Step 4: Decision logic with confidence thresholds
        
        # PRIORITY 1: Message pattern ALWAYS takes precedence if not 'unknown'
        if pattern_type != 'unknown':
            enhanced_class = self._enhance_with_pattern(
                top_class, pattern_type, packet_count, proto
            )
            # Adjust confidence when pattern suggests a refinement
            if enhanced_class != top_class:
                # Pattern detected, adjust confidence up
                return (enhanced_class, min(0.75, top_prob + 0.2))
            else:
                return (enhanced_class, top_prob)
        
        # PRIORITY 2: Very high confidence in original prediction (NO pattern)
        if top_prob >= self.high_conf_threshold:
            return (top_class, top_prob)
        
        # PRIORITY 3: Medium-high confidence with no strong pattern
        if top_prob >= self.med_conf_threshold:
            return (top_class, top_prob)
        
        # CASE 3: Low confidence - use heuristics to decide
        if top_prob < self.med_conf_threshold:
            heuristic_type = self._classify_by_heuristics(
                message, packet_count, proto, top3_classes, top3_probs
            )
            if heuristic_type != top_class:
                # Adjust confidence based on heuristic strength
                confidence = min(0.65, top_prob + 0.15)
            else:
                confidence = top_prob
            return (heuristic_type, confidence)
        
        return (top_class, top_prob)
    
    def _analyze_message_pattern(self, message: str) -> str:
        """
        Analyze Snort alert message for attack indicators
        """
        msg_lower = message.lower().strip()
        
        # Attack pattern keywords - ordered by specificity
        patterns = {
            'webattack': [
                'sql injection', 'sql inject', 'xss', 'cross-site', 'cross site',
                'exploit', 'upload', 'shell', 'eval', 'buffer overflow', 
                'command injection', 'path traversal', "or '1'='1", "' or '1'='1",
                '/admin', 'malicious', 'admin shell'
            ],
            'bruteforce': [
                'brute', 'bruteforce', 'brute force', 'ssh brute', 'ftp brute',
                'failed login', 'ssh attack', 'ftp attack',
                'authentication attempt', 'password guess', 'ssh connection attempt'
            ],
            'dos': [
                'syn flood', 'udp flood', 'ack flood', 'ping flood', 'dns flood',
                'icmp flood', 'syn flood attack'
            ],
            'ddos': ['ddos', 'distributed denial', 'distributed', 'http flood', 'slowloris'],
            'portscan': [
                'port scan', 'nmap', 'masscan', 'syn scan', 'connect scan',
                'port scanning', 'reconnaissance', 'scan'
            ],
            'botnet': [
                'c&c', 'command control', 'bot', 'botnet', 'bot communication',
                'malware', 'trojan', 'tunnel', 'encrypted channel'
            ],
            'infiltration': [
                'data exfiltration', 'exfiltration', 'data theft', 'data exfil',
                'large transfer', 'suspicious flow', 'infiltration', 'suspicious'
            ]
        }
        
        detected = []
        for attack_type, keywords in patterns.items():
            for keyword in keywords:
                if keyword in msg_lower:
                    detected.append(attack_type)
                    break
        
        return detected[0] if detected else 'unknown'
    
    def _enhance_with_pattern(
        self,
        original_class: str,
        pattern_type: str,
        packet_count: int,
        proto: str
    ) -> str:
        """
        Refine prediction using message pattern
        """
        
        # Map pattern types to threat classes - exact mappings
        pattern_to_threat = {
            'dos': 'DoS',
            'ddos': 'DDoS',
            'bruteforce': 'Bruteforce',
            'portscan': 'PortScan',
            'webattack': 'WebAttack',
            'botnet': 'Botnet',
            'infiltration': 'Infiltration'
        }
        
        # If message has clear pattern indicators, ALWAYS use it
        if pattern_type != 'unknown':
            suggested = pattern_to_threat.get(pattern_type)
            if suggested:
                return suggested
        
        # Volume-based secondary heuristic
        if packet_count >= 30:
            if proto == 'TCP' or proto == 'UDP':
                return 'DDoS'
            elif proto == 'ICMP':
                return 'DoS'
        
        return original_class
    
    def _classify_by_heuristics(
        self,
        message: str,
        packet_count: int,
        proto: str,
        top_classes: list,
        top_probs: list
    ) -> str:
        """
        Use statistical heuristics when confidence is low
        """
        
        # If message has strong indicators, use pattern matching FIRST
        pattern_type = self._analyze_message_pattern(message)
        if pattern_type != 'unknown':
            pattern_map = {
                'dos': 'DoS',
                'ddos': 'DDoS',
                'bruteforce': 'Bruteforce',
                'portscan': 'PortScan',
                'webattack': 'WebAttack',
                'botnet': 'Botnet',
                'infiltration': 'Infiltration'
            }
            return pattern_map.get(pattern_type, top_classes[0])
        
        # Statistical heuristics when message doesn't have keywords
        
        # Rule 1: Very High volume attacks (likely DDoS)
        # DDoS: 30+ packets with HTTP on port 80/443
        if packet_count >= 30:
            # Check if it's HTTP traffic (port 80/443)
            is_http = (dst_port in (80, 443, 8080, 8443)) if dst_port else False
            
            if proto in ('UDP', 'ICMP'):
                return 'DoS'
            elif proto == 'TCP':
                if is_http:
                    # HTTP flood is typically DDoS
                    return 'DDoS'
                else:
                    # General TCP flood
                    return 'DDoS'
        
        # Rule 2: Medium volume - DoS detection
        # DoS: 15-29 packets
        if 15 <= packet_count < 30:
            # Check if it's HTTP traffic
            is_http = (dst_port in (80, 443, 8080, 8443)) if dst_port else False
            
            if proto == 'TCP':
                if is_http:
                    # Medium HTTP volume could be DoS
                    return 'DoS'
                # Check if top classes include attack types
                if 'Infiltration' in top_classes:
                    return 'Infiltration'
                else:
                    return 'DoS'
            elif proto in ('UDP', 'ICMP'):
                return 'DoS'
        
        # Rule 3: Low volume but suspicious
        if packet_count <= 20:
            # Look for subtle attacks in top predictions
            if len(top_classes) > 1:
                # If second choice is an attack type, suggest it
                second_class = top_classes[1]
                if second_class != 'Benign':
                    return second_class
        
        # Rule 4: Default fallback
        if top_classes[0] == 'Benign' and top_probs[0] < 0.65:
            # Model is unsure about benign, likely attack
            if len(top_classes) > 1:
                return top_classes[1] if top_classes[1] != 'Benign' else top_classes[0]
        
        return top_classes[0]
    
    def get_confidence_adjusted(self, probs: np.ndarray, predicted_idx: int) -> float:
        """
        Get adjusted confidence score that's more meaningful
        """
        prob = float(probs[predicted_idx])
        
        # Penalize if other classes have significant probability
        entropy = -float(np.sum(probs * np.log(probs + 1e-10)))
        max_entropy = np.log(7)  # Max entropy for 7 classes
        
        # Adjust confidence based on distribution sharpness
        sharpness = 1 - (entropy / max_entropy)
        adjusted = prob * (0.7 + 0.3 * sharpness)
        
        return min(1.0, max(0.0, adjusted))


def create_enhanced_prediction(
    model_class_idx: int,
    model_probs: np.ndarray,
    label_encoder,
    packet_count: int,
    alert_message: str,
    src_port: int = None,
    dst_port: int = None,
    packet_size: int = None,
    proto: str = "TCP"
) -> Tuple[str, float]:
    """
    Create enhanced prediction using AttackClassifier
    
    Args:
        model_class_idx: Index of top prediction from model
        model_probs: Probability array (7 elements)
        label_encoder: LabelEncoder with threat class names
        packet_count: Number of packets
        alert_message: Alert message from Snort
        Other parameters for heuristics
        
    Returns:
        (predicted_threat_type, confidence_score)
    """
    
    classifier = AttackClassifier()
    
    # Use enhanced classification
    threat_type, confidence = classifier.classify_with_heuristics(
        probs=model_probs,
        packet_count=packet_count,
        message=alert_message,
        src_port=src_port,
        dst_port=dst_port,
        packet_size=packet_size,
        proto=proto
    )
    
    return (threat_type, confidence)


if __name__ == '__main__':
    # Test the classifier
    classifier = AttackClassifier()
    
    # Test case 1: High volume SYN flood (should be DDoS)
    test_probs_1 = np.array([0.4, 0.05, 0.05, 0.1, 0.1, 0.25, 0.05])  # Mostly Benign
    result_1 = classifier.classify_with_heuristics(
        probs=test_probs_1,
        packet_count=500,
        message="[BATCH 500] SYN Flood",
        packet_size=100,
        proto="TCP"
    )
    print(f"Test 1 (High-volume SYN Flood): {result_1}")
    
    # Test case 2: SQL injection attempt (should be WebAttack)
    test_probs_2 = np.array([0.6, 0.05, 0.05, 0.05, 0.05, 0.1, 0.05])  # Mostly Benign
    result_2 = classifier.classify_with_heuristics(
        probs=test_probs_2,
        packet_count=10,
        message="[BATCH 10] HTTP GET /admin' OR '1'='1",
        packet_size=500,
        proto="TCP"
    )
    print(f"Test 2 (SQL Injection): {result_2}")
    
    # Test case 3: Brute force attempt (should be Bruteforce)
    test_probs_3 = np.array([0.55, 0.05, 0.1, 0.05, 0.05, 0.1, 0.05])  # Mostly Benign
    result_3 = classifier.classify_with_heuristics(
        probs=test_probs_3,
        packet_count=50,
        message="[BATCH 50] SSH Connection Attempt",
        packet_size=300,
        proto="TCP"
    )
    print(f"Test 3 (SSH Brute Force): {result_3}")
    
    # Test case 4: Normal traffic (should be Benign)
    test_probs_4 = np.array([0.8, 0.05, 0.05, 0.05, 0.05, 0.05, 0.05])
    result_4 = classifier.classify_with_heuristics(
        probs=test_probs_4,
        packet_count=5,
        message="[BATCH 5] HTTPS TLS Handshake",
        packet_size=1500,
        proto="TCP"
    )
    print(f"Test 4 (Normal HTTPS): {result_4}")
