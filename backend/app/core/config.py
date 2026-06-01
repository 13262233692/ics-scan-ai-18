from pydantic_settings import BaseSettings
from typing import List

class Settings(BaseSettings):
    app_name: str = "IEC 61131-3 ST Code Static Analysis Service"
    debug: bool = True
    
    model_name: str = "microsoft/codebert-base"
    max_length: int = 512
    device: str = "cpu"
    
    vulnerability_types: List[str] = [
        "array_out_of_bounds",
        "infinite_loop",
        "uninitialized_variable",
        "division_by_zero",
        "null_pointer_dereference",
        "resource_leak"
    ]

    class Config:
        env_file = ".env"

settings = Settings()
