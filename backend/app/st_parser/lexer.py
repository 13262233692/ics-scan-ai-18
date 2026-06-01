import re
from dataclasses import dataclass
from typing import List, Optional

@dataclass
class Token:
    type: str
    value: str
    line: int
    column: int

class STLexer:
    keywords = {
        'PROGRAM', 'FUNCTION', 'FUNCTION_BLOCK', 'VAR', 'VAR_INPUT', 'VAR_OUTPUT',
        'VAR_IN_OUT', 'VAR_GLOBAL', 'END_VAR', 'IF', 'THEN', 'ELSE', 'ELSIF',
        'END_IF', 'CASE', 'OF', 'END_CASE', 'FOR', 'TO', 'BY', 'DO', 'END_FOR',
        'WHILE', 'END_WHILE', 'REPEAT', 'UNTIL', 'END_REPEAT', 'RETURN',
        'AND', 'OR', 'NOT', 'XOR', 'MOD', 'TRUE', 'FALSE', 'BOOL', 'INT',
        'DINT', 'REAL', 'LREAL', 'STRING', 'ARRAY', 'OF', 'STRUCT', 'END_STRUCT',
        'CONSTANT', 'T', 'T0', 'T1', 'TON', 'TOF', 'TP'
    }

    token_specification = [
        ('COMMENT',     r'\(\*[\s\S]*?\*\)'),
        ('LINE_COMMENT',r'//.*'),
        ('NUMBER',      r'\d+(\.\d+)?'),
        ('STRING',      r'\'[^\']*\''),
        ('ASSIGN',      r':='),
        ('LE',          r'<='),
        ('GE',          r'>='),
        ('NE',          r'<>'),
        ('EQ',          r'='),
        ('LT',          r'<'),
        ('GT',          r'>'),
        ('PLUS',        r'\+'),
        ('MINUS',       r'-'),
        ('MUL',         r'\*'),
        ('DIV',         r'/'),
        ('LPAREN',      r'\('),
        ('RPAREN',      r'\)'),
        ('LBRACKET',    r'\['),
        ('RBRACKET',    r'\]'),
        ('COMMA',       r','),
        ('SEMICOLON',   r';'),
        ('COLON',       r':'),
        ('DOT',         r'\.'),
        ('IDENTIFIER',  r'[A-Za-z_][A-Za-z0-9_]*'),
        ('WHITESPACE',  r'[ \t]+'),
        ('NEWLINE',     r'\n'),
        ('SKIP',        r'[ \t]+'),
        ('MISMATCH',    r'.'),
    ]

    def __init__(self):
        self.tokens: List[Token] = []
        self.token_regex = '|'.join(f'(?P<{name}>{regex})' for name, regex in self.token_specification)

    def tokenize(self, code: str) -> List[Token]:
        self.tokens = []
        line_num = 1
        line_start = 0

        for mo in re.finditer(self.token_regex, code):
            kind = mo.lastgroup
            value = mo.group()
            column = mo.start() - line_start

            if kind == 'NEWLINE':
                line_start = mo.end()
                line_num += 1
                continue
            elif kind in ('WHITESPACE', 'SKIP', 'COMMENT', 'LINE_COMMENT'):
                if '\n' in value:
                    line_num += value.count('\n')
                    line_start = mo.end()
                continue
            elif kind == 'IDENTIFIER':
                if value.upper() in self.keywords:
                    kind = 'KEYWORD'
            elif kind == 'MISMATCH':
                continue

            self.tokens.append(Token(kind, value, line_num, column))

        return self.tokens

    def get_identifiers(self) -> List[Token]:
        return [t for t in self.tokens if t.type == 'IDENTIFIER']

    def get_keywords(self) -> List[Token]:
        return [t for t in self.tokens if t.type == 'KEYWORD']
