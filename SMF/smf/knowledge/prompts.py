"""Prompt templates for protocol knowledge extraction.

Each prompt follows a five-part structure: role, goal, task instruction (with
chain-of-thought guidance), input and few-shot output.  The prompts are kept as
data so they can be audited and versioned independently of the code.
"""

from __future__ import annotations

from typing import Any


ROLE = "你是一名资深的物联网协议安全研究员，精通 MQTT v3.1.1 与 v5.0 规范。"

COMMON_RULES = """
必须遵守：
1. 只输出一个合法 JSON 对象，不要输出 Markdown 代码围栏或解释性文字。
2. 所有结论必须能追溯到 MQTT 规范原文，禁止臆造字段。
3. 字段名使用规范中的英文名称；未知信息使用 null，不要猜测。
4. 同时处理 v3.1.1 与 v5.0 的差异，并在 version 字段中注明。
""".strip()


TIMING_PROMPT = """
{role}

# 目标
识别 MQTT 控制报文之间的合法顺序、会话状态变化以及上下文相关的字段生效条件。

# 任务（请逐步推理）
1. 识别会话阶段：连接建立、订阅激活、消息发布、QoS 确认、断开连接。
2. 标注报文之间的时序依赖，例如 CONNECT 必须先于 PUBLISH。
3. 分析状态变化：哪些报文会改变 Broker 侧的会话状态。
4. 识别违规场景：跳过状态、顺序错乱、重复 CONNECT 等。
5. 将结论压缩为 JSON。

# 输入
协议版本：{version}
目标报文：{packet_type}
规范片段：
{excerpt}

# 输出格式（JSON）
{{
  "packet": "{packet_type}",
  "version": "{version}",
  "timing_constraints": [
    {{"before": "CONNECT", "after": "PUBLISH", "condition": "same session", "description": "..."}}
  ],
  "state_transitions": [
    {{"from": "DISCONNECTED", "packet": "CONNECT", "to": "CONNECTED"}}
  ],
  "violations": ["..."]
}}

# 示例（仅示意格式）
{{"packet": "PUBLISH", "version": "v5.0", "timing_constraints": [{{"before": "CONNECT", "after": "PUBLISH", "condition": "same session", "description": "客户端必须先完成连接"}}], "state_transitions": [{{"from": "CONNECTED", "packet": "PUBLISH", "to": "PUBLISHING"}}], "violations": ["未 CONNECT 直接 PUBLISH"]}}

{rules}
""".strip()


ENCODING_PROMPT = """
{role}

# 目标
抽取 MQTT 的基础数据类型、字节序、长度前缀与变长整数编码规则。

# 任务（请逐步推理）
1. 列出规范中的基础类型：Bit、Byte、Two Byte Integer、Four Byte Integer、
   Variable Byte Integer、UTF-8 String、Binary Data、UTF-8 String Pair。
2. 说明每种类型的字节序、长度前缀、取值范围与非法编码。
3. 解析 Remaining Length 的 7 位有效位 + 最高位延续位编码。
4. 说明长度字段如何影响后续字段偏移。

# 输入
协议版本：{version}
规范片段：
{excerpt}

# 输出格式（JSON）
{{
  "version": "{version}",
  "encoding_rules": [
    {{"type": "Variable Byte Integer", "rule": "每字节低7位有效，最高位为延续位，最多4字节", "range": [0, 268435455], "example": "0x7F -> 7F"}}
  ],
  "length_dependencies": ["..."]
}}

{rules}
""".strip()


STRUCTURE_PROMPT = """
{role}

# 目标
将指定 MQTT 控制报文解构为固定报头、可变报头、有效载荷三层，并给出字段顺序。

# 任务（请逐步推理）
1. 识别控制报文类型值、固定报头标志位。
2. 按规范顺序列出可变报头字段。
3. 按规范顺序列出有效载荷字段，区分必需与可选。
4. 标注每个字段的数据类型、固定值或取值范围、存在条件。
5. 输出与 MQTT 规范字段顺序一致的 JSON。

# 输入
协议版本：{version}
目标报文：{packet_type}
规范片段：
{excerpt}

# 输出格式（JSON）
{{
  "packetType": "{packet_type}",
  "version": "{version}",
  "controlPacketType": 0,
  "FixedHeader": {{"PacketType": {{"type": "Bit", "value": "0001"}}, "Flags": {{"type": "Bit", "value": "0000"}}, "RemainingLength": {{"type": "VariableByteInteger", "value": "Any"}}}},
  "VariableHeader": {{}},
  "Payload": {{}}
}}

{rules}
""".strip()


VALUE_PROMPT = """
{role}

# 目标
抽取字段值域约束、枚举集合、标志位语义与互斥关系。

# 任务（请逐步推理）
1. 识别每个数值字段的合法上下界。
2. 提取枚举值与保留值。
3. 解析标志位每个 bit 的含义及互斥/依赖关系。
4. 标注可能触发协议错误的非法取值。

# 输入
协议版本：{version}
目标报文：{packet_type}
规范片段：
{excerpt}

# 输出格式（JSON）
{{
  "packet": "{packet_type}",
  "version": "{version}",
  "fields": [
    {{"field": "QoS", "min": 0, "max": 2, "enum": [0, 1, 2], "invalid": [3], "notes": "..."}}
  ],
  "flag_dependencies": [
    {{"flag": "PasswordFlag", "depends_on": "Password", "rule": "..."}}
  ]
}}

{rules}
""".strip()


JSON_TEMPLATE_PROMPT = """
{role}

# 目标
把半结构化协议知识转换为可供程序实例化的 JSON 结构化表示。

# 任务
1. 严格遵循固定报头、可变报头、有效载荷三层嵌套。
2. 字段命名使用驼峰法（PacketType、ConnectFlags、RemainingLength）。
3. 每个字段必须包含 "type" 与 "value"；固定值直接填写，可变字段填 "Any"。
4. 对存在依赖约束的字段添加 "dependency"，值为依赖规则 ID。
5. 保持规范中的字段顺序。
6. 只输出 JSON，不要解释。

# 输入
协议版本：{version}
目标报文：{packet_type}
已抽取的半结构化知识：
{excerpt}

# 输出
必须包含键：packetType、version、controlPacketType、FixedHeader、VariableHeader、Payload。
{{
  "packetType": "{packet_type}",
  "version": "{version}",
  "controlPacketType": 1,
  "FixedHeader": {{
    "PacketType": {{"type": "Bit", "value": "0001", "dependency": "3"}},
    "Flags": {{"type": "Bit", "value": "0000", "dependency": "3"}},
    "RemainingLength": {{"type": "VariableByteInteger", "value": "Any"}}
  }},
  "VariableHeader": {{}},
  "Payload": {{}}
}}

{rules}
""".strip()


PROMPTS = {
    "timing": TIMING_PROMPT,
    "encoding": ENCODING_PROMPT,
    "structure": STRUCTURE_PROMPT,
    "value": VALUE_PROMPT,
    "json_template": JSON_TEMPLATE_PROMPT,
}


def build_prompt(
    kind: str,
    version: str,
    packet_type: str = "CONNECT",
    excerpt: str = "",
) -> str:
    if kind not in PROMPTS:
        raise KeyError(f"unknown prompt kind: {kind}")
    return PROMPTS[kind].format(
        role=ROLE,
        rules=COMMON_RULES,
        version=version,
        packet_type=packet_type,
        excerpt=excerpt or "（使用你掌握的 MQTT 规范知识）",
    )


def prompt_catalog() -> dict[str, dict[str, Any]]:
    return {
        "role": ROLE,
        "common_rules": COMMON_RULES,
        "kinds": {k: v[:200] + "..." for k, v in PROMPTS.items()},
    }
