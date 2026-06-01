from typing import List, Dict, Any, Set, Tuple, Optional
from dataclasses import dataclass, field
from .lexer import STLexer, Token
import re

@dataclass
class Variable:
    name: str
    var_type: str
    is_array: bool = False
    array_size: int = 0
    is_initialized: bool = False
    line_declared: int = 0
    column: int = 0
    end_line: int = 0

@dataclass
class LoopInfo:
    loop_type: str
    start_line: int
    end_line: int = 0
    has_exit: bool = False
    condition: str = ""
    loop_variable: str = ""
    for_start: int = 0
    for_end: int = 0
    for_step: int = 1

@dataclass
class ASTNode:
    node_type: str
    node_id: str = ""
    value: str = ""
    line: int = 0
    end_line: int = 0
    column: int = 0
    end_column: int = 0
    code_snippet: str = ""
    children: List['ASTNode'] = field(default_factory=list)
    parent: Optional['ASTNode'] = field(default=None, repr=False)

    def to_ref_dict(self) -> Dict[str, Any]:
        return {
            'node_type': self.node_type,
            'node_id': self.node_id,
            'start_line': self.line,
            'end_line': self.end_line or self.line,
            'start_col': self.column,
            'end_col': self.end_column,
            'code_snippet': self.code_snippet,
            'parent_type': self.parent.node_type if self.parent else None,
            'parent_id': self.parent.node_id if self.parent else None,
            'children_types': [c.node_type for c in self.children]
        }

    def find_by_line(self, line: int) -> Optional['ASTNode']:
        if self.line == line:
            return self
        for child in self.children:
            found = child.find_by_line(line)
            if found:
                return found
        return None

    def find_by_type_and_line(self, node_type: str, line: int) -> Optional['ASTNode']:
        if self.node_type == node_type and self.line <= line <= (self.end_line or self.line):
            return self
        for child in self.children:
            found = child.find_by_type_and_line(node_type, line)
            if found:
                return found
        return None

class STParser:
    _node_counter = 0

    def __init__(self):
        self.lexer = STLexer()
        self.tokens: List[Token] = []
        self.current_pos = 0
        self.variables: Dict[str, Variable] = {}
        self.loops: List[LoopInfo] = []
        self.array_accesses: List[Tuple[str, str, int]] = []
        self.assignments: Set[str] = set()
        self.ast_root: Optional[ASTNode] = None
        self.all_nodes: List[ASTNode] = []

    @classmethod
    def _next_id(cls) -> str:
        cls._node_counter += 1
        return f"node_{cls._node_counter}"

    def parse(self, code: str) -> Dict[str, Any]:
        self.tokens = self.lexer.tokenize(code)
        self.current_pos = 0
        self.variables = {}
        self.loops = []
        self.array_accesses = []
        self.assignments = set()
        self.all_nodes = []
        STParser._node_counter = 0

        lines = code.split('\n')
        self._build_ast(code, lines)
        self._parse_variable_declarations(lines)
        self._parse_loops(lines)
        self._parse_array_accesses(lines)
        self._parse_assignments(lines)

        ast_summary = self._build_ast_summary()

        return {
            'variables': self.variables,
            'loops': self.loops,
            'array_accesses': self.array_accesses,
            'assignments': self.assignments,
            'tokens': self.tokens,
            'ast_root': self.ast_root,
            'all_nodes': self.all_nodes,
            'ast_summary': ast_summary
        }

    def _build_ast(self, code: str, lines: List[str]):
        program_match = re.search(r'PROGRAM\s+(\w+)', code, re.IGNORECASE)
        program_name = program_match.group(1) if program_match else "Unknown"
        program_end_line = len(lines)

        for i in range(len(lines) - 1, -1, -1):
            if lines[i].strip().upper().startswith('END_PROGRAM'):
                program_end_line = i + 1
                break

        self.ast_root = ASTNode(
            node_type="Program",
            node_id=self._next_id(),
            value=program_name,
            line=1,
            end_line=program_end_line,
            code_snippet=f"PROGRAM {program_name}"
        )

        in_var_block = False
        var_block_start = 0
        var_block_type = ""

        for line_num, line in enumerate(lines, 1):
            line_upper = line.strip().upper()

            if line_upper.startswith(('VAR_INPUT', 'VAR_OUTPUT', 'VAR_IN_OUT', 'VAR_GLOBAL')):
                var_block_type = line_upper.split()[0]
                var_block_start = line_num
                in_var_block = True
                continue
            elif line_upper == 'VAR' and not in_var_block:
                var_block_type = 'VAR'
                var_block_start = line_num
                in_var_block = True
                continue

            if in_var_block and line_upper.startswith('END_VAR'):
                var_node = ASTNode(
                    node_type="VarDeclaration",
                    node_id=self._next_id(),
                    value=var_block_type,
                    line=var_block_start,
                    end_line=line_num,
                    code_snippet="\n".join(lines[var_block_start-1:line_num])
                )
                var_node.parent = self.ast_root
                self.ast_root.children.append(var_node)
                self.all_nodes.append(var_node)
                in_var_block = False
                continue

            if in_var_block:
                var_match = re.match(r'\s*([A-Za-z_]\w*)\s*:', line)
                if var_match:
                    var_name = var_match.group(1)
                    decl_node = ASTNode(
                        node_type="VariableDecl",
                        node_id=self._next_id(),
                        value=var_name,
                        line=line_num,
                        code_snippet=line.strip()
                    )
                    decl_node.parent = self.ast_root
                    self.all_nodes.append(decl_node)
                continue

            if line_upper.startswith('FOR'):
                for_match = re.search(
                    r'FOR\s+(\w+)\s*:=\s*(-?\d+)\s+TO\s+(-?\d+)(?:\s+BY\s+(-?\d+))?',
                    line_upper
                )
                loop_var = for_match.group(1) if for_match else ""
                end_line_num = self._find_block_end(lines, line_num, 'FOR')
                loop_node = ASTNode(
                    node_type="ForLoop",
                    node_id=self._next_id(),
                    value=loop_var,
                    line=line_num,
                    end_line=end_line_num,
                    code_snippet="\n".join(lines[line_num-1:end_line_num])
                )
                loop_node.parent = self.ast_root
                self.ast_root.children.append(loop_node)
                self.all_nodes.append(loop_node)

                if for_match:
                    init_node = ASTNode(
                        node_type="Assignment",
                        node_id=self._next_id(),
                        value=f"{loop_var} := {for_match.group(2)}",
                        line=line_num,
                        code_snippet=line.strip()
                    )
                    init_node.parent = loop_node
                    loop_node.children.append(init_node)
                    self.all_nodes.append(init_node)

                self._parse_loop_body_nodes(lines, line_num + 1, end_line_num, loop_node)

            elif line_upper.startswith('WHILE'):
                end_line_num = self._find_block_end(lines, line_num, 'WHILE')
                cond_text = line.strip()
                loop_node = ASTNode(
                    node_type="WhileLoop",
                    node_id=self._next_id(),
                    value="",
                    line=line_num,
                    end_line=end_line_num,
                    code_snippet="\n".join(lines[line_num-1:end_line_num])
                )
                loop_node.parent = self.ast_root
                self.ast_root.children.append(loop_node)
                self.all_nodes.append(loop_node)

                cond_node = ASTNode(
                    node_type="LoopCondition",
                    node_id=self._next_id(),
                    value=cond_text,
                    line=line_num,
                    code_snippet=line.strip()
                )
                cond_node.parent = loop_node
                loop_node.children.append(cond_node)
                self.all_nodes.append(cond_node)

                self._parse_loop_body_nodes(lines, line_num + 1, end_line_num, loop_node)

            elif line_upper.startswith('REPEAT'):
                end_line_num = self._find_block_end(lines, line_num, 'REPEAT')
                loop_node = ASTNode(
                    node_type="RepeatLoop",
                    node_id=self._next_id(),
                    value="",
                    line=line_num,
                    end_line=end_line_num,
                    code_snippet="\n".join(lines[line_num-1:end_line_num])
                )
                loop_node.parent = self.ast_root
                self.ast_root.children.append(loop_node)
                self.all_nodes.append(loop_node)
                self._parse_loop_body_nodes(lines, line_num + 1, end_line_num, loop_node)

            elif line_upper.startswith('IF'):
                end_line_num = self._find_if_end(lines, line_num)
                if_node = ASTNode(
                    node_type="IfStatement",
                    node_id=self._next_id(),
                    value=line.strip(),
                    line=line_num,
                    end_line=end_line_num,
                    code_snippet="\n".join(lines[line_num-1:end_line_num])
                )
                if_node.parent = self.ast_root
                self.ast_root.children.append(if_node)
                self.all_nodes.append(if_node)

            elif ':=' in line and not line_upper.startswith(('FOR', 'WHILE', 'IF', 'CASE')):
                assign_match = re.match(r'\s*([A-Za-z_]\w*)\s*:=', line)
                if assign_match:
                    var_name = assign_match.group(1)
                    assign_node = ASTNode(
                        node_type="Assignment",
                        node_id=self._next_id(),
                        value=var_name,
                        line=line_num,
                        code_snippet=line.strip()
                    )
                    assign_node.parent = self.ast_root
                    self.ast_root.children.append(assign_node)
                    self.all_nodes.append(assign_node)

            elif line_upper.startswith('CASE'):
                end_line_num = self._find_block_end(lines, line_num, 'CASE')
                case_node = ASTNode(
                    node_type="CaseStatement",
                    node_id=self._next_id(),
                    value=line.strip(),
                    line=line_num,
                    end_line=end_line_num,
                    code_snippet="\n".join(lines[line_num-1:end_line_num])
                )
                case_node.parent = self.ast_root
                self.ast_root.children.append(case_node)
                self.all_nodes.append(case_node)

    def _parse_loop_body_nodes(self, lines: List[str], start: int, end: int, parent: ASTNode):
        for body_line_num in range(start, end):
            if body_line_num <= len(lines):
                body_line = lines[body_line_num - 1]
                body_upper = body_line.strip().upper()

                assign_match = re.match(r'\s*([A-Za-z_]\w*)\s*:=', body_line)
                if assign_match and not body_upper.startswith(('IF', 'FOR', 'WHILE', 'CASE')):
                    node = ASTNode(
                        node_type="Assignment",
                        node_id=self._next_id(),
                        value=assign_match.group(1),
                        line=body_line_num,
                        code_snippet=body_line.strip()
                    )
                    node.parent = parent
                    parent.children.append(node)
                    self.all_nodes.append(node)

                if '[' in body_line and ']' in body_line:
                    arr_match = re.search(r'([A-Za-z_]\w*)\s*\[([^\]]+)\]', body_line)
                    if arr_match:
                        node = ASTNode(
                            node_type="ArrayAccess",
                            node_id=self._next_id(),
                            value=f"{arr_match.group(1)}[{arr_match.group(2)}]",
                            line=body_line_num,
                            code_snippet=body_line.strip()
                        )
                        node.parent = parent
                        parent.children.append(node)
                        self.all_nodes.append(node)

                if '/' in body_line:
                    div_match = re.search(r'/\s*(\w+)', body_line)
                    if div_match and div_match.group(1) in ('0', '0.0'):
                        node = ASTNode(
                            node_type="DivisionByZero",
                            node_id=self._next_id(),
                            value=f"/ {div_match.group(1)}",
                            line=body_line_num,
                            code_snippet=body_line.strip()
                        )
                        node.parent = parent
                        parent.children.append(node)
                        self.all_nodes.append(node)

                if 'EXIT' in body_upper:
                    node = ASTNode(
                        node_type="ExitStatement",
                        node_id=self._next_id(),
                        value="EXIT",
                        line=body_line_num,
                        code_snippet=body_line.strip()
                    )
                    node.parent = parent
                    parent.children.append(node)
                    self.all_nodes.append(node)

    def _find_block_end(self, lines: List[str], start_line: int, block_type: str) -> int:
        end_keyword = f'END_{block_type}'
        depth = 1
        for i in range(start_line, len(lines)):
            line_upper = lines[i].strip().upper()
            if line_upper.startswith(block_type) and i + 1 > start_line:
                depth += 1
            if line_upper.startswith(end_keyword):
                depth -= 1
                if depth == 0:
                    return i + 1
        return len(lines)

    def _find_if_end(self, lines: List[str], start_line: int) -> int:
        depth = 1
        for i in range(start_line, len(lines)):
            line_upper = lines[i].strip().upper()
            if line_upper.startswith('IF ') and i + 1 > start_line:
                depth += 1
            if line_upper.startswith('END_IF'):
                depth -= 1
                if depth == 0:
                    return i + 1
        return len(lines)

    def _build_ast_summary(self) -> Dict[str, Any]:
        type_counts: Dict[str, int] = {}
        for node in self.all_nodes:
            type_counts[node.node_type] = type_counts.get(node.node_type, 0) + 1
        return {
            'total_nodes': len(self.all_nodes),
            'node_type_counts': type_counts,
            'program_name': self.ast_root.value if self.ast_root else "Unknown",
            'total_lines': self.ast_root.end_line if self.ast_root else 0
        }

    def _parse_variable_declarations(self, lines: List[str]):
        in_var_block = False
        var_block_type = None

        for line_num, line in enumerate(lines, 1):
            line_upper = line.strip().upper()

            if line_upper.startswith(('VAR', 'VAR_INPUT', 'VAR_OUTPUT', 'VAR_IN_OUT', 'VAR_GLOBAL')):
                in_var_block = True
                var_block_type = line_upper.split()[0]
                continue

            if line_upper.startswith('END_VAR'):
                in_var_block = False
                var_block_type = None
                continue

            if in_var_block and ':' in line:
                self._parse_single_variable(line, line_num)

    def _parse_single_variable(self, line: str, line_num: int):
        line = line.strip()
        if not line or line.startswith('//') or line.startswith('(*'):
            return

        match = re.match(r'([A-Za-z_][A-Za-z0-9_]*)\s*:(.+?)(?:;|$)', line)
        if match:
            var_name = match.group(1)
            type_part = match.group(2).strip()

            is_array = False
            array_size = 0
            var_type = type_part

            array_match = re.search(r'ARRAY\s*\[\s*(\d+)\s*\.\.\s*(\d+)\s*\]\s*OF\s+(\w+)', type_part, re.IGNORECASE)
            if array_match:
                is_array = True
                start_idx = int(array_match.group(1))
                end_idx = int(array_match.group(2))
                array_size = end_idx - start_idx + 1
                var_type = array_match.group(3)

            is_initialized = ':=' in line

            self.variables[var_name] = Variable(
                name=var_name,
                var_type=var_type,
                is_array=is_array,
                array_size=array_size,
                is_initialized=is_initialized,
                line_declared=line_num
            )

    def _parse_loops(self, lines: List[str]):
        loop_stack = []

        for line_num, line in enumerate(lines, 1):
            line_upper = line.strip().upper()
            line_original = line.strip()

            if line_upper.startswith('FOR'):
                loop_info = LoopInfo('FOR', line_num, condition=line_original)
                for_match = re.search(
                    r'FOR\s+(\w+)\s*:=\s*(-?\d+)\s+TO\s+(-?\d+)(?:\s+BY\s+(-?\d+))?',
                    line_upper
                )
                if for_match:
                    loop_info.loop_variable = for_match.group(1)
                    loop_info.for_start = int(for_match.group(2))
                    loop_info.for_end = int(for_match.group(3))
                    if for_match.group(4):
                        loop_info.for_step = int(for_match.group(4))
                loop_stack.append(loop_info)
            elif line_upper.startswith('WHILE'):
                loop_stack.append(LoopInfo('WHILE', line_num, condition=line_original))
            elif line_upper.startswith('REPEAT'):
                loop_stack.append(LoopInfo('REPEAT', line_num, condition=''))
            elif 'EXIT' in line_upper and loop_stack:
                loop_stack[-1].has_exit = True
            elif line_upper.startswith(('END_FOR', 'END_WHILE', 'END_REPEAT')):
                if loop_stack:
                    loop = loop_stack.pop()
                    loop.end_line = line_num
                    self.loops.append(loop)

    def _parse_array_accesses(self, lines: List[str]):
        for line_num, line in enumerate(lines, 1):
            matches = re.finditer(r'([A-Za-z_][A-Za-z0-9_]*)\s*\[([^\]]+)\]', line)
            for match in matches:
                array_name = match.group(1)
                index_expr = match.group(2)
                self.array_accesses.append((array_name, index_expr, line_num))

    def _parse_assignments(self, lines: List[str]):
        for line_num, line in enumerate(lines, 1):
            matches = re.finditer(r'([A-Za-z_][A-Za-z0-9_]*)\s*:=', line)
            for match in matches:
                var_name = match.group(1)
                self.assignments.add(var_name)

    def get_uninitialized_variables(self) -> List[Variable]:
        return [
            var for var in self.variables.values()
            if not var.is_initialized and var.name not in self.assignments
        ]

    def find_ast_node(self, node_type: str, line: int) -> Optional[ASTNode]:
        if not self.ast_root:
            return None
        return self.ast_root.find_by_type_and_line(node_type, line)

    def find_ast_nodes_by_type(self, node_type: str) -> List[ASTNode]:
        return [n for n in self.all_nodes if n.node_type == node_type]
