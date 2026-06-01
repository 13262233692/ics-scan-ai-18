from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse
from ..core.models import AnalysisRequest, AnalysisResponse
from ..model_engine.analyzer import CodeAnalyzer
from typing import Dict, Any
import os

router = APIRouter()
analyzer = CodeAnalyzer()

@router.get("/")
async def root():
    return {
        "service": "IEC 61131-3 ST Code Static Analysis Service",
        "version": "1.0.0",
        "endpoints": {
            "/analyze": "POST - Analyze ST code",
            "/health": "GET - Health check",
            "/vulnerabilities": "GET - List supported vulnerability types",
            "/sample": "GET - Get sample ST code"
        }
    }

@router.get("/health")
async def health_check():
    return {"status": "healthy", "service": "ST Static Analyzer"}

@router.get("/vulnerabilities")
async def get_vulnerabilities():
    return {
        "vulnerabilities": [
            {
                "type": "array_out_of_bounds",
                "name": "数组越界",
                "description": "数组索引超出声明的边界",
                "severity": "high"
            },
            {
                "type": "infinite_loop",
                "name": "无限循环",
                "description": "循环没有正确的退出条件",
                "severity": "critical"
            },
            {
                "type": "uninitialized_variable",
                "name": "未初始化变量",
                "description": "变量未初始化或未被赋值就使用",
                "severity": "medium"
            },
            {
                "type": "division_by_zero",
                "name": "除零错误",
                "description": "除数为零导致的运行时错误",
                "severity": "high"
            },
            {
                "type": "null_pointer_dereference",
                "name": "空指针解引用",
                "description": "对空指针进行解引用操作",
                "severity": "high"
            },
            {
                "type": "resource_leak",
                "name": "资源泄漏",
                "description": "资源未正确释放",
                "severity": "medium"
            }
        ]
    }

@router.get("/sample")
async def get_sample_code():
    sample_code = """PROGRAM TestProgram
VAR
    arr: ARRAY[0..4] OF INT;
    i: INT;
    result: INT;
    uninit_var: INT;
END_VAR

i := 0;
WHILE TRUE DO
    arr[i] := i * 2;
    i := i + 1;
END_WHILE;

result := uninit_var / 0;

arr[10] := 100;
"""
    return {"code": sample_code, "filename": "sample.st"}

@router.post("/analyze", response_model=AnalysisResponse)
async def analyze_code(request: AnalysisRequest) -> AnalysisResponse:
    try:
        result = analyzer.analyze(request)
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)}")
