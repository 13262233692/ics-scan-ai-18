from typing import List, Dict, Any
import time
from ..st_parser.parser import STParser
from ..rule_matcher.rules import RuleMatcher, VULN_DESCRIPTIONS
from .codebert_model import CodeBERTAnalyzer
from ..core.models import (
    Issue, AnalysisRequest, AnalysisResponse, Severity, VulnerabilityType,
    VulnerabilityDescription, ASTNodeRef, FixSuggestion
)

class CodeAnalyzer:
    def __init__(self):
        self.parser = STParser()
        self.rule_matcher = RuleMatcher()
        self.ml_analyzer = CodeBERTAnalyzer()
        self._ml_loaded = False

    def load_ml_model(self):
        if not self._ml_loaded:
            try:
                self.ml_analyzer.load()
                self._ml_loaded = True
            except Exception as e:
                print(f"Warning: Could not load ML model: {e}")
                self._ml_loaded = False

    def analyze(self, request: AnalysisRequest) -> AnalysisResponse:
        start_time = time.time()
        all_issues = []

        try:
            parse_result = self.parser.parse(request.code)

            if request.enable_rules:
                rule_issues = self.rule_matcher.match(request.code, parse_result)
                all_issues.extend(rule_issues)

            if request.enable_ml:
                try:
                    ml_issues = self.ml_analyzer.analyze(request.code, parse_result)
                    all_issues.extend(ml_issues)
                except Exception as e:
                    print(f"ML analysis error: {e}")

            unique_issues = self._deduplicate_issues(all_issues)

            issue_objects = []
            for issue in unique_issues:
                try:
                    desc_data = issue.get('description')
                    description = None
                    if desc_data:
                        description = VulnerabilityDescription(
                            summary=desc_data.get('summary', ''),
                            technical_detail=desc_data.get('technical_detail', ''),
                            impact=desc_data.get('impact', ''),
                            iec_reference=desc_data.get('iec_reference'),
                            cwe_id=desc_data.get('cwe_id')
                        )

                    ast_data = issue.get('ast_node')
                    ast_node = None
                    if ast_data:
                        ast_node = ASTNodeRef(
                            node_type=ast_data.get('node_type', ''),
                            node_id=ast_data.get('node_id', ''),
                            start_line=ast_data.get('start_line', 0),
                            end_line=ast_data.get('end_line', 0),
                            start_col=ast_data.get('start_col'),
                            end_col=ast_data.get('end_col'),
                            code_snippet=ast_data.get('code_snippet', ''),
                            parent_type=ast_data.get('parent_type'),
                            parent_id=ast_data.get('parent_id'),
                            children_types=ast_data.get('children_types', [])
                        )

                    fix_data = issue.get('fix_suggestion')
                    fix_suggestion = None
                    if fix_data:
                        fix_suggestion = FixSuggestion(
                            description=fix_data.get('description', ''),
                            code_before=fix_data.get('code_before', ''),
                            code_after=fix_data.get('code_after', ''),
                            automation_level=fix_data.get('automation_level', 'manual')
                        )

                    issue_obj = Issue(
                        line=issue.get('line', 1),
                        column=issue.get('column'),
                        end_line=issue.get('end_line'),
                        end_column=issue.get('end_column'),
                        type=VulnerabilityType(issue.get('type', 'uninitialized_variable')),
                        severity=Severity(issue.get('severity', 'medium')),
                        message=issue.get('message', ''),
                        description=description,
                        ast_node=ast_node,
                        suggestion=issue.get('suggestion'),
                        fix_suggestion=fix_suggestion,
                        confidence=float(issue.get('confidence', 0.5)),
                        source=issue.get('source', 'rule')
                    )
                    issue_objects.append(issue_obj)
                except Exception as e:
                    print(f"Error creating issue object: {e}")

            execution_time = (time.time() - start_time) * 1000

            summary = self._generate_summary(issue_objects)
            ast_summary = parse_result.get('ast_summary')

            return AnalysisResponse(
                success=True,
                issues=issue_objects,
                total_issues=len(issue_objects),
                execution_time_ms=execution_time,
                summary=summary,
                ast_summary=ast_summary
            )

        except Exception as e:
            print(f"Analysis error: {e}")
            return AnalysisResponse(
                success=False,
                issues=[],
                total_issues=0,
                execution_time_ms=(time.time() - start_time) * 1000,
                summary={'error': str(e)}
            )

    def _deduplicate_issues(self, issues: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        seen = set()
        unique = []

        for issue in issues:
            key = (
                issue.get('line', 0),
                issue.get('type', ''),
                issue.get('message', '')
            )
            if key not in seen:
                seen.add(key)
                unique.append(issue)

        return unique

    def _generate_summary(self, issues: List[Issue]) -> Dict[str, Any]:
        summary = {
            'by_severity': {
                'critical': 0,
                'high': 0,
                'medium': 0,
                'low': 0
            },
            'by_type': {},
            'by_source': {
                'rule': 0,
                'ml': 0
            }
        }

        for issue in issues:
            summary['by_severity'][issue.severity] = summary['by_severity'].get(issue.severity, 0) + 1
            summary['by_type'][issue.type] = summary['by_type'].get(issue.type, 0) + 1
            summary['by_source'][issue.source] = summary['by_source'].get(issue.source, 0) + 1

        return summary

    def get_supported_vulnerabilities(self) -> List[str]:
        return self.rule_matcher.get_rule_names() + self.ml_analyzer.get_vulnerability_types()
