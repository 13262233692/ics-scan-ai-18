import torch
import numpy as np
from transformers import AutoTokenizer, AutoModel
from typing import List, Dict, Any
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class CodeBERTAnalyzer:
    def __init__(self, model_name: str = "microsoft/codebert-base", device: str = "cpu"):
        self.model_name = model_name
        self.device = device
        self.tokenizer = None
        self.model = None
        self._loaded = False
        self.vulnerability_patterns = self._initialize_patterns()

    def _initialize_patterns(self) -> Dict[str, List[str]]:
        return {
            "array_out_of_bounds": [
                "array index out of bounds",
                "index exceeds array",
                "buffer overflow",
                "数组越界",
                "超出数组边界"
            ],
            "infinite_loop": [
                "infinite loop",
                "while true",
                "endless loop",
                "无限循环",
                "死循环"
            ],
            "uninitialized_variable": [
                "uninitialized",
                "variable not initialized",
                "null value",
                "未初始化",
                "变量未初始化"
            ],
            "division_by_zero": [
                "division by zero",
                "divide by zero",
                "除零"
            ],
            "null_pointer_dereference": [
                "null pointer",
                "null reference",
                "空指针"
            ],
            "resource_leak": [
                "resource leak",
                "memory leak",
                "file not closed",
                "资源泄漏",
                "内存泄漏"
            ]
        }

    def load(self):
        if self._loaded:
            return
        try:
            logger.info(f"Loading CodeBERT model: {self.model_name}")
            self.tokenizer = AutoTokenizer.from_pretrained(self.model_name)
            self.model = AutoModel.from_pretrained(self.model_name)
            self.model.to(self.device)
            self.model.eval()
            self._loaded = True
            logger.info("CodeBERT model loaded successfully")
        except Exception as e:
            logger.error(f"Failed to load CodeBERT model: {e}")
            raise

    def _get_embeddings(self, code: str) -> torch.Tensor:
        if not self._loaded:
            self.load()

        inputs = self.tokenizer(
            code,
            return_tensors="pt",
            truncation=True,
            max_length=512,
            padding=True
        )
        inputs = {k: v.to(self.device) for k, v in inputs.items()}

        with torch.no_grad():
            outputs = self.model(**inputs)

        cls_embedding = outputs.last_hidden_state[:, 0, :]
        return cls_embedding

    def _pattern_based_detection(self, code: str, lines: List[str]) -> List[Dict[str, Any]]:
        issues = []
        code_lower = code.lower()

        for line_num, line in enumerate(lines, 1):
            line_lower = line.strip().lower()

            if 'while' in line_lower and 'true' in line_lower:
                issues.append({
                    'line': line_num,
                    'type': 'infinite_loop',
                    'severity': 'high',
                    'message': '检测到可能的无限循环模式',
                    'suggestion': '请确保循环有正确的退出条件',
                    'confidence': 0.75,
                    'source': 'ml'
                })

            if '[' in line and ']' in line:
                if any(term in line_lower for term in ['i+1', 'i-1', 'idx+', 'idx-']):
                    issues.append({
                        'line': line_num,
                        'type': 'array_out_of_bounds',
                        'severity': 'medium',
                        'message': '检测到可能的数组越界风险',
                        'suggestion': '请验证数组索引边界',
                        'confidence': 0.6,
                        'source': 'ml'
                    })

            if '/' in line:
                if any(var in line for var in ['/ 0', '/0']):
                    issues.append({
                        'line': line_num,
                        'type': 'division_by_zero',
                        'severity': 'critical',
                        'message': '检测到除零操作',
                        'suggestion': '请在除法前检查除数',
                        'confidence': 0.9,
                        'source': 'ml'
                    })

        return issues

    def _semantic_analysis(self, code: str, lines: List[str]) -> List[Dict[str, Any]]:
        issues = []
        return issues

    def analyze(self, code: str, parse_result: Dict[str, Any]) -> List[Dict[str, Any]]:
        issues = []
        lines = code.split('\n')

        try:
            if not self._loaded:
                self.load()

            pattern_issues = self._pattern_based_detection(code, lines)
            issues.extend(pattern_issues)

            semantic_issues = self._semantic_analysis(code, lines)
            issues.extend(semantic_issues)

        except Exception as e:
            logger.warning(f"ML analysis limited: {e}")

        return issues

    def analyze_line(self, line: str, line_num: int) -> List[Dict[str, Any]]:
        issues = []
        line_lower = line.lower()

        if 'while' in line_lower and ('true' in line_lower or '1=1' in line_lower):
            issues.append({
                'line': line_num,
                'type': 'infinite_loop',
                'severity': 'high',
                'message': '检测到潜在的无限循环',
                'suggestion': '请添加退出条件',
                'confidence': 0.85,
                'source': 'ml'
            })

        if '[' in line and ']' in line:
            issues.append({
                'line': line_num,
                'type': 'array_out_of_bounds',
                'severity': 'low',
                'message': '数组访问需要验证边界',
                'suggestion': '建议添加边界检查',
                'confidence': 0.4,
                'source': 'ml'
            })

        return issues

    def get_vulnerability_types(self) -> List[str]:
        return list(self.vulnerability_patterns.keys())
