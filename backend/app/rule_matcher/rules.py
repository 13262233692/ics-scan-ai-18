from typing import List, Dict, Any, Optional
import re
from abc import ABC, abstractmethod
from ..st_parser.parser import ASTNode

VULN_DESCRIPTIONS = {
    "array_out_of_bounds": {
        "summary": "数组索引超出声明的边界范围",
        "technical_detail": "当数组访问的索引值超出数组声明时指定的下界或上界时，会导致数组越界访问。在IEC 61131-3的ST语言中，数组边界在VAR声明中通过 ARRAY[lower..upper] OF TYPE 语法定义。使用超出此范围的索引将导致运行时异常或未定义行为。",
        "impact": "可能导致PLC控制器异常停机、读写非法内存区域、数据损坏或控制系统意外行为。在工业控制场景中，这可能造成生产事故或安全隐患。",
        "iec_reference": "IEC 61131-3 §2.4.2 数组数据类型",
        "cwe_id": "CWE-129"
    },
    "infinite_loop": {
        "summary": "循环结构缺少有效的退出条件，可能导致无限循环",
        "technical_detail": "在ST语言中，WHILE TRUE或FOR循环变量被篡改时，循环条件可能永远为真，导致程序无法正常退出循环。IEC 61131-3规定PLC程序应具有确定性的执行周期，无限循环会破坏PLC的扫描周期机制。",
        "impact": "会导致PLC扫描周期超时、看门狗定时器触发、控制器进入故障状态。在关键控制系统中，可能造成整个生产线的紧急停机，导致经济损失或安全风险。",
        "iec_reference": "IEC 61131-3 §4.3 循环语句",
        "cwe_id": "CWE-835"
    },
    "uninitialized_variable": {
        "summary": "变量在使用前未被初始化或赋值",
        "technical_detail": "在ST语言中，变量声明后如果不进行初始化（VAR块中未使用:=赋初值）且在代码中未被赋值就使用，其值将是不确定的。不同PLC运行时对未初始化变量的默认值处理不同（可能为0、随机值或保留上次值）。",
        "impact": "使用未初始化变量会导致不可预测的程序行为，包括错误的计算结果、错误的控制逻辑判断。在工业控制中可能导致设备误动作或工艺参数偏差。",
        "iec_reference": "IEC 61131-3 §2.4.3 变量初始化",
        "cwe_id": "CWE-457"
    },
    "division_by_zero": {
        "summary": "除法运算中除数为零或可能为零",
        "technical_detail": "在ST语言的除法运算（/ 运算符或MOD运算符）中，如果除数为零或可能为零，将导致运行时异常。部分PLC运行时会触发异常停机，另一些可能返回不可预期的结果值。",
        "impact": "导致PLC控制器异常停机或产生错误的计算结果。在工业过程控制中，除零错误可能造成PID控制器输出异常、工艺计算错误，进而引发安全事件。",
        "iec_reference": "IEC 61131-3 §2.5.1 算术运算",
        "cwe_id": "CWE-369"
    },
    "null_pointer_dereference": {
        "summary": "对可能为空的指针进行解引用操作",
        "technical_detail": "在ST语言中，使用^运算符对指针进行解引用时，如果指针值为NULL(0)，将导致非法内存访问。指针解引用前应检查指针有效性。",
        "impact": "导致PLC控制器访问非法内存地址，触发异常停机或数据损坏。在工业环境中可能导致控制系统失去对现场设备的控制能力。",
        "iec_reference": "IEC 61131-3 §2.4.1 指针数据类型",
        "cwe_id": "CWE-476"
    },
    "resource_leak": {
        "summary": "系统资源（如文件句柄）未被正确释放",
        "technical_detail": "在ST语言中使用FILE_OPEN等函数打开资源后，如果缺少对应的FILE_CLOSE调用，将导致资源泄漏。PLC运行时的资源通常是有限的，持续泄漏最终会耗尽系统资源。",
        "impact": "长期运行后导致PLC系统资源耗尽、新操作失败、性能下降。在需要长时间连续运行的工业控制系统中，资源泄漏问题尤为严重。",
        "iec_reference": "IEC 61131-3 §2.5.2.5 文件操作",
        "cwe_id": "CWE-775"
    }
}


class Rule(ABC):
    def __init__(self, name: str, description: str, severity: str):
        self.name = name
        self.description = description
        self.severity = severity

    @abstractmethod
    def check(self, code: str, parse_result: Dict[str, Any]) -> List[Dict[str, Any]]:
        pass

    def _get_vuln_description(self) -> Dict[str, Any]:
        return VULN_DESCRIPTIONS.get(self.name, {
            "summary": self.description,
            "technical_detail": "",
            "impact": "",
            "iec_reference": None,
            "cwe_id": None
        })

    def _find_ast_node(self, parse_result: Dict[str, Any], node_type: str, line: int) -> Optional[ASTNode]:
        all_nodes = parse_result.get('all_nodes', [])
        for node in all_nodes:
            if node.node_type == node_type and node.line <= line <= (node.end_line or node.line):
                return node
        for node in all_nodes:
            if node.line == line:
                return node
        return None

    def _make_ast_ref(self, node: Optional[ASTNode]) -> Optional[Dict[str, Any]]:
        if node is None:
            return None
        return node.to_ref_dict()


class ArrayOutOfBoundsRule(Rule):
    def __init__(self):
        super().__init__(
            "array_out_of_bounds",
            "检测数组索引是否超出声明的边界",
            "high"
        )

    def check(self, code: str, parse_result: Dict[str, Any]) -> List[Dict[str, Any]]:
        issues = []
        variables = parse_result.get('variables', {})
        array_accesses = parse_result.get('array_accesses', [])
        lines = code.split('\n')
        desc = self._get_vuln_description()

        for array_name, index_expr, line_num in array_accesses:
            if array_name in variables:
                var = variables[array_name]
                if var.is_array and var.array_size > 0:
                    index_match = re.match(r'^(\d+)$', index_expr.strip())
                    if index_match:
                        index = int(index_match.group(1))
                        if index >= var.array_size or index < 0:
                            ast_node = self._find_ast_node(parse_result, 'ArrayAccess', line_num)
                            issues.append({
                                'line': line_num,
                                'end_line': line_num,
                                'type': 'array_out_of_bounds',
                                'severity': 'high',
                                'message': f'数组 {array_name} 的索引 {index} 超出边界 (0-{var.array_size-1})',
                                'description': {
                                    **desc,
                                    'technical_detail': f'{desc["technical_detail"]}\n\n具体问题：数组 {array_name} 声明为 ARRAY[0..{var.array_size-1}]，但第 {line_num} 行访问了索引 {index}，超出有效范围。'
                                },
                                'ast_node': self._make_ast_ref(ast_node),
                                'suggestion': f'请使用 0 到 {var.array_size-1} 之间的有效索引',
                                'fix_suggestion': {
                                    'description': f'将数组 {array_name} 的索引从 {index} 修改为有效范围内的值',
                                    'code_before': f'{array_name}[{index}]',
                                    'code_after': f'{array_name}[{min(index, var.array_size-1)}]',
                                    'automation_level': 'semi_auto'
                                },
                                'confidence': 1.0,
                                'source': 'rule'
                            })

        for line_num, line in enumerate(lines, 1):
            matches = re.finditer(r'([A-Za-z_][A-Za-z0-9_]*)\s*\[\s*(\w+)\s*(\+|\-)\s*(\d+)\s*\]', line)
            for match in matches:
                array_name = match.group(1)
                idx_var = match.group(2)
                op = match.group(3)
                offset = int(match.group(4))
                if array_name in variables and variables[array_name].is_array:
                    ast_node = self._find_ast_node(parse_result, 'ArrayAccess', line_num)
                    issues.append({
                        'line': line_num,
                        'end_line': line_num,
                        'type': 'array_out_of_bounds',
                        'severity': 'medium',
                        'message': f'检测到 {array_name}[{idx_var}{op}{offset}]，可能存在越界风险',
                        'description': {
                            **desc,
                            'technical_detail': f'{desc["technical_detail"]}\n\n具体问题：第 {line_num} 行的数组访问 {array_name}[{idx_var}{op}{offset}]，当 {idx_var} 处于边界值时，{op}{offset} 可能导致索引超出数组 {array_name} 的有效范围 [0, {variables[array_name].array_size-1}]。'
                        },
                        'ast_node': self._make_ast_ref(ast_node),
                        'suggestion': '请在访问前验证索引是否在有效范围内',
                        'fix_suggestion': {
                            'description': f'添加边界检查，确保索引 {idx_var}{op}{offset} 在数组有效范围内',
                            'code_before': f'{array_name}[{idx_var}{op}{offset}]',
                            'code_after': f'IF ({idx_var}{op}{offset}) >= 0 AND ({idx_var}{op}{offset}) <= {variables[array_name].array_size-1} THEN\n    {array_name}[{idx_var}{op}{offset}]\nEND_IF',
                            'automation_level': 'manual'
                        },
                        'confidence': 0.6,
                        'source': 'rule'
                    })

        return issues


class InfiniteLoopRule(Rule):
    def __init__(self):
        super().__init__(
            "infinite_loop",
            "检测可能的无限循环",
            "critical"
        )

    def check(self, code: str, parse_result: Dict[str, Any]) -> List[Dict[str, Any]]:
        issues = []
        loops = parse_result.get('loops', [])
        lines = code.split('\n')
        desc = self._get_vuln_description()

        for loop in loops:
            if loop.loop_type == 'WHILE' and not loop.has_exit:
                cond_upper = loop.condition.upper()
                if 'WHILE TRUE' in cond_upper or 'WHILE 1 = 1' in cond_upper:
                    ast_node = self._find_ast_node(parse_result, 'WhileLoop', loop.start_line)
                    issues.append({
                        'line': loop.start_line,
                        'end_line': loop.end_line,
                        'type': 'infinite_loop',
                        'severity': 'critical',
                        'message': '检测到 WHILE TRUE 循环且没有 EXIT 语句，可能导致无限循环',
                        'description': {
                            **desc,
                            'technical_detail': f'{desc["technical_detail"]}\n\n具体问题：第 {loop.start_line} 行的 WHILE TRUE 循环条件恒为真，且循环体中不存在 EXIT 语句，该循环将永远不会终止。PLC的看门狗定时器可能因扫描周期超时而触发控制器停机。'
                        },
                        'ast_node': self._make_ast_ref(ast_node),
                        'suggestion': '请添加 EXIT 条件或确保循环能够终止',
                        'fix_suggestion': {
                            'description': '为WHILE循环添加退出条件，或改用有界循环(FOR)',
                            'code_before': f'WHILE TRUE DO\n    (* 循环体 *)\nEND_WHILE;',
                            'code_after': f'WHILE condition DO\n    (* 循环体 *)\n    IF exit_condition THEN\n        EXIT;\n    END_IF;\nEND_WHILE;',
                            'automation_level': 'manual'
                        },
                        'confidence': 1.0,
                        'source': 'rule'
                    })

            if loop.loop_type == 'FOR' and loop.loop_variable:
                if (loop.for_step > 0 and loop.for_start > loop.for_end) or \
                   (loop.for_step < 0 and loop.for_start < loop.for_end):
                    ast_node = self._find_ast_node(parse_result, 'ForLoop', loop.start_line)
                    issues.append({
                        'line': loop.start_line,
                        'end_line': loop.end_line,
                        'type': 'infinite_loop',
                        'severity': 'high',
                        'message': f'FOR 循环起始值 {loop.for_start} 和结束值 {loop.for_end} 与步长 {loop.for_step} 不匹配',
                        'description': {
                            **desc,
                            'technical_detail': f'{desc["technical_detail"]}\n\n具体问题：第 {loop.start_line} 行的 FOR 循环，起始值为 {loop.for_start}，结束值为 {loop.for_end}，步长为 {loop.for_step}。由于步长方向与起止值关系矛盾，循环条件初始即不满足，该循环不会执行或行为异常。'
                        },
                        'ast_node': self._make_ast_ref(ast_node),
                        'suggestion': '请检查循环起始值、结束值和步长',
                        'fix_suggestion': {
                            'description': '修正循环参数，确保步长方向正确',
                            'code_before': f'FOR {loop.loop_variable} := {loop.for_start} TO {loop.for_end} DO',
                            'code_after': f'FOR {loop.loop_variable} := {loop.for_end} TO {loop.for_start} DO' if loop.for_start > loop.for_end else f'FOR {loop.loop_variable} := {loop.for_start} TO {loop.for_end} BY -1 DO',
                            'automation_level': 'semi_auto'
                        },
                        'confidence': 0.95,
                        'source': 'rule'
                    })

                modified_lines = []
                for body_line_num in range(loop.start_line + 1, loop.end_line):
                    if body_line_num <= len(lines):
                        body_line = lines[body_line_num - 1]
                        assign_pattern = re.compile(
                            r'(?:^|\s)' + re.escape(loop.loop_variable) + r'\s*:=',
                            re.IGNORECASE
                        )
                        if assign_pattern.search(body_line):
                            modified_lines.append((body_line_num, body_line.strip()))

                if modified_lines:
                    line_details = '、'.join([f'第 {ln} 行: {code.strip()}' for ln, code in modified_lines])
                    line_nums_str = '、'.join([str(ln) for ln, _ in modified_lines])
                    ast_node = self._find_ast_node(parse_result, 'ForLoop', loop.start_line)
                    issues.append({
                        'line': loop.start_line,
                        'end_line': loop.end_line,
                        'type': 'infinite_loop',
                        'severity': 'high',
                        'message': f'FOR 循环变量 {loop.loop_variable} 在循环体内被修改（第 {line_nums_str} 行），可能导致无限循环或意外行为',
                        'description': {
                            **desc,
                            'technical_detail': f'{desc["technical_detail"]}\n\n具体问题：第 {loop.start_line} 行的 FOR 循环，循环变量 {loop.loop_variable} 在循环体内被非法修改（{line_details}）。在IEC 61131-3中，FOR循环变量由循环机制自动管理，在循环体内修改循环变量属于未定义行为，可能导致跳过循环、无限循环或索引越界。'
                        },
                        'ast_node': self._make_ast_ref(ast_node),
                        'suggestion': f'避免在 FOR 循环体内修改循环变量 {loop.loop_variable}，使用 WHILE 循环替代或使用额外变量',
                        'fix_suggestion': {
                            'description': f'移除对循环变量 {loop.loop_variable} 的修改，或改用WHILE循环并显式管理循环变量',
                            'code_before': f'FOR {loop.loop_variable} := {loop.for_start} TO {loop.for_end} DO\n    {loop.loop_variable} := {loop.loop_variable} + 1;  (* 非法修改 *)\nEND_FOR;',
                            'code_after': f'FOR {loop.loop_variable} := {loop.for_start} TO {loop.for_end} DO\n    temp := {loop.loop_variable} + 1;  (* 使用临时变量 *)\nEND_FOR;',
                            'automation_level': 'manual'
                        },
                        'confidence': 0.9,
                        'source': 'rule'
                    })

        return issues


class UninitializedVariableRule(Rule):
    def __init__(self):
        super().__init__(
            "uninitialized_variable",
            "检测未初始化的变量",
            "medium"
        )

    def check(self, code: str, parse_result: Dict[str, Any]) -> List[Dict[str, Any]]:
        issues = []
        uninitialized_vars = parse_result.get('uninitialized_vars', [])
        desc = self._get_vuln_description()

        for var in uninitialized_vars:
            ast_node = self._find_ast_node(parse_result, 'VariableDecl', var.line_declared)
            issues.append({
                'line': var.line_declared,
                'end_line': var.line_declared,
                'type': 'uninitialized_variable',
                'severity': 'medium',
                'message': f'变量 {var.name} 未初始化且未被赋值',
                'description': {
                    **desc,
                    'technical_detail': f'{desc["technical_detail"]}\n\n具体问题：第 {var.line_declared} 行声明的变量 {var.name}（类型: {var.var_type}）没有初始值，且在代码中未发现对该变量的赋值操作。使用此变量时其值不确定。'
                },
                'ast_node': self._make_ast_ref(ast_node),
                'suggestion': f'请在声明时初始化 {var.name} 或在使用前赋值',
                'fix_suggestion': {
                    'description': f'为变量 {var.name} 添加初始值',
                    'code_before': f'{var.name} : {var.var_type};',
                    'code_after': f'{var.name} : {var.var_type} := 0;',
                    'automation_level': 'semi_auto'
                },
                'confidence': 0.9,
                'source': 'rule'
            })

        return issues


class DivisionByZeroRule(Rule):
    def __init__(self):
        super().__init__(
            "division_by_zero",
            "检测可能的除零操作",
            "high"
        )

    def check(self, code: str, parse_result: Dict[str, Any]) -> List[Dict[str, Any]]:
        issues = []
        lines = code.split('\n')
        desc = self._get_vuln_description()

        for line_num, line in enumerate(lines, 1):
            if '/' in line:
                matches = re.finditer(r'/\s*(\w+)', line)
                for match in matches:
                    divisor = match.group(1)
                    if divisor == '0' or divisor == '0.0':
                        ast_node = self._find_ast_node(parse_result, 'DivisionByZero', line_num) or self._find_ast_node(parse_result, 'Assignment', line_num)
                        issues.append({
                            'line': line_num,
                            'end_line': line_num,
                            'type': 'division_by_zero',
                            'severity': 'critical',
                            'message': '检测到除零操作',
                            'description': {
                                **desc,
                                'technical_detail': f'{desc["technical_detail"]}\n\n具体问题：第 {line_num} 行的除法运算中除数为 {divisor}，这将导致运行时异常。ST语言中除零是不被允许的操作。'
                            },
                            'ast_node': self._make_ast_ref(ast_node),
                            'suggestion': '请在除法运算前检查除数是否为零',
                            'fix_suggestion': {
                                'description': '在除法运算前添加除数非零检查',
                                'code_before': f'result := value / {divisor};',
                                'code_after': f'IF {divisor} <> 0 THEN\n    result := value / {divisor};\nELSE\n    result := 0;  (* 或其他安全默认值 *)\nEND_IF;',
                                'automation_level': 'manual'
                            },
                            'confidence': 1.0,
                            'source': 'rule'
                        })

            if '/' in line:
                var_matches = re.finditer(r'/\s*([A-Za-z_][A-Za-z0-9_]*)', line)
                for match in var_matches:
                    var_name = match.group(1)
                    if var_name.upper() not in ('TRUE', 'FALSE', 'MOD', 'AND', 'OR', 'NOT'):
                        ast_node = self._find_ast_node(parse_result, 'Assignment', line_num)
                        issues.append({
                            'line': line_num,
                            'end_line': line_num,
                            'type': 'division_by_zero',
                            'severity': 'low',
                            'message': f'使用变量 {var_name} 作为除数，可能存在除零风险',
                            'description': {
                                **desc,
                                'technical_detail': f'{desc["technical_detail"]}\n\n具体问题：第 {line_num} 行使用变量 {var_name} 作为除数。如果 {var_name} 的值为零，将触发除零异常。建议在使用前验证除数非零。'
                            },
                            'ast_node': self._make_ast_ref(ast_node),
                            'suggestion': f'请在除法运算前检查 {var_name} 是否为零',
                            'fix_suggestion': {
                                'description': f'添加 {var_name} 非零的守卫条件',
                                'code_before': f'result := value / {var_name};',
                                'code_after': f'IF {var_name} <> 0 THEN\n    result := value / {var_name};\nEND_IF;',
                                'automation_level': 'manual'
                            },
                            'confidence': 0.3,
                            'source': 'rule'
                        })

        return issues


class NullPointerDereferenceRule(Rule):
    def __init__(self):
        super().__init__(
            "null_pointer_dereference",
            "检测可能的空指针解引用",
            "high"
        )

    def check(self, code: str, parse_result: Dict[str, Any]) -> List[Dict[str, Any]]:
        issues = []
        lines = code.split('\n')
        desc = self._get_vuln_description()

        for line_num, line in enumerate(lines, 1):
            if '^' in line:
                ast_node = self._find_ast_node(parse_result, 'Assignment', line_num)
                issues.append({
                    'line': line_num,
                    'end_line': line_num,
                    'type': 'null_pointer_dereference',
                    'severity': 'medium',
                    'message': '检测到指针解引用操作',
                    'description': {
                        **desc,
                        'technical_detail': f'{desc["technical_detail"]}\n\n具体问题：第 {line_num} 行使用了 ^ 运算符对指针进行解引用。如果该指针为 NULL，将导致非法内存访问。'
                    },
                    'ast_node': self._make_ast_ref(ast_node),
                    'suggestion': '请在解引用前检查指针是否有效',
                    'fix_suggestion': {
                        'description': '在指针解引用前添加NULL检查',
                        'code_before': 'value := ptr^;',
                        'code_after': 'IF ptr <> NULL THEN\n    value := ptr^;\nEND_IF;',
                        'automation_level': 'manual'
                    },
                    'confidence': 0.5,
                    'source': 'rule'
                })

        return issues


class ResourceLeakRule(Rule):
    def __init__(self):
        super().__init__(
            "resource_leak",
            "检测可能的资源泄漏",
            "medium"
        )

    def check(self, code: str, parse_result: Dict[str, Any]) -> List[Dict[str, Any]]:
        issues = []
        code_upper = code.upper()
        desc = self._get_vuln_description()

        if 'FILE_OPEN' in code_upper and 'FILE_CLOSE' not in code_upper:
            issues.append({
                'line': 1,
                'end_line': len(code.split('\n')),
                'type': 'resource_leak',
                'severity': 'medium',
                'message': '检测到文件打开操作但未检测到文件关闭',
                'description': {
                    **desc,
                    'technical_detail': f'{desc["technical_detail"]}\n\n具体问题：代码中调用了 FILE_OPEN 打开文件，但未找到对应的 FILE_CLOSE 调用。文件句柄将不会被释放，可能导致后续文件操作失败。'
                },
                'ast_node': None,
                'suggestion': '请确保在使用完文件后调用 FILE_CLOSE',
                'fix_suggestion': {
                    'description': '在文件操作完成后添加FILE_CLOSE调用',
                    'code_before': 'file_handle := FILE_OPEN(...);\n(* 文件操作 *)',
                    'code_after': 'file_handle := FILE_OPEN(...);\n(* 文件操作 *)\nFILE_CLOSE(file_handle);',
                    'automation_level': 'manual'
                },
                'confidence': 0.7,
                'source': 'rule'
            })

        return issues


class RuleMatcher:
    def __init__(self):
        self.rules: List[Rule] = [
            ArrayOutOfBoundsRule(),
            InfiniteLoopRule(),
            UninitializedVariableRule(),
            DivisionByZeroRule(),
            NullPointerDereferenceRule(),
            ResourceLeakRule()
        ]

    def add_rule(self, rule: Rule):
        self.rules.append(rule)

    def match(self, code: str, parse_result: Dict[str, Any]) -> List[Dict[str, Any]]:
        all_issues = []

        uninitialized_vars = []
        variables = parse_result.get('variables', {})
        assignments = parse_result.get('assignments', set())
        for var in variables.values():
            if not var.is_initialized and var.name not in assignments:
                uninitialized_vars.append(var)
        parse_result['uninitialized_vars'] = uninitialized_vars

        for rule in self.rules:
            issues = rule.check(code, parse_result)
            all_issues.extend(issues)

        return all_issues

    def get_rule_names(self) -> List[str]:
        return [rule.name for rule in self.rules]
