# SMF 智能模糊测试报告

- 生成时间：2026-11-26T22:46:13
- 协议版本：v5.0
- 目标 Broker：127.0.0.1:54652 (pid=27160)
- 运行时长：29.305 s
- 完成轮次：30
- 停止原因：completed

## 1. 核心机制开关

| 参数 | 值 |
|---|---|
| explore_prob | 0.4 |
| high_threshold | 0.25 |
| age_threshold | 3 |
| max_high_queue | 64 |
| packet_mutation_prob | 0.5 |
| p1_boundary | 0.4 |
| p2_dependency | 0.35 |
| p3_properties | 0.25 |
| p4_transition | 0.5 |
| p5_violation | 0.5 |
| confirm_times | 3 |
| redis_url | None |

## 2. 种子与调度

- 初始语料：74 条；类型：AUTH, CONNECT, DISCONNECT, PINGREQ, PINGRESP, PUBACK, PUBCOMP, PUBLISH, PUBREC, PUBREL, SUBACK, SUBSCRIBE, UNSUBACK, UNSUBSCRIBE
- 探索/利用：16 / 14；高优先级队列：6 条；提升 19 次；老化淘汰 13 次
- 平均优先级分数：0.238242；最高：0.458333

## 3. 变异与场景分布

| 维度 | 计数 |
|---|---|
| P1_boundary | 8 |
| P2_dependency | 5 |
| P3_properties | 2 |
| P4_transition | 11 |
| P5_violation | 4 |
| scenario:publish | 11 |
| scenario:sequence | 15 |
| scenario:subscribe | 4 |

## 4. 反馈与自适应概率

- 平均资源得分：0.23289；最高：0.458333
- 包级算子概率：{'P1_boundary': 0.3806, 'P2_dependency': 0.4341, 'P3_properties': 0.1853}
- 序列级算子概率：{'P4_transition': 0.8308, 'P5_violation': 0.1692}
- 算子平均效率：{'P1_boundary': 0.2862, 'P2_dependency': 0.3467, 'P3_properties': 0.1, 'P4_transition': 0.2512, 'P5_violation': 0.0}

## 5. 异常事件

| 类型 | 数量 |
|---|---|
| connection_closed | 2 |
| resource | 4 |
| transport | 2 |

### 最近 10 条

- **connection_closed** iter=2 score=0.0 operator=P5_violation：broker closed the publisher connection
- **resource** iter=5 score=0.334375 operator=P1_boundary：mem +1572864B, fd +0, cpu 0.00%; promoted
- **transport** iter=9 score=0.0 operator=P5_violation：publisher send: [WinError 10053] 你的主机中的软件中止了一个已建立的连接。
- **connection_closed** iter=11 score=0.0 operator=P5_violation：broker closed the publisher connection
- **resource** iter=12 score=0.390625 operator=P4_transition：mem +811008B, fd +7, cpu 0.00%; promoted
- **resource** iter=17 score=0.407333 operator=P2_dependency：mem +811008B, fd +7, cpu 0.00%; promoted
- **transport** iter=24 score=0.0 operator=P5_violation：publisher send: [WinError 10053] 你的主机中的软件中止了一个已建立的连接。
- **resource** iter=25 score=0.458333 operator=P2_dependency：mem +819200B, fd +7, cpu 0.00%; promoted

## 6. 最高资源影响用例

| iter | score | scenario | operator | mem | fd | cpu | delivered | hex |
|---|---|---|---|---|---|---|---|---|
| 25 | 0.458333 | subscribe | P2_dependency | 800.0 KiB | 7 | 0.00% | 1 | 308d0300202f6f327234702f6233312f76386d2f643264777473393838352f5f |
| 17 | 0.407333 | subscribe | P2_dependency | 792.0 KiB | 7 | 0.00% | 1 | 829601fa5e152600056a67716a77000b6f786c37696c78686a6e3100526b7032 |
| 27 | 0.4 | subscribe | P1_boundary | 1.50 MiB | 0 | 0.00% | 1 | 308903001a7a372f7a2d6f6b2d2fe8aebee5a48731322f70646a33637a6c2fd6 |
| 28 | 0.4 | sequence | P4_transition | 1.50 MiB | 0 | 0.00% | 2 | 33a10100223939612fe8aebee5a48737362f656a2f7a7a315f7476652fe8aebe |
| 12 | 0.390625 | sequence | P4_transition | 792.0 KiB | 7 | 0.00% | 1 | 308903001c713875342f725f677773336c31682f71716471372d742f3178756d |
| 5 | 0.334375 | publish | P1_boundary | 1.50 MiB | 0 | 0.00% | 1 | 334d0005245359532fffff00cfe404343d9262ccf4422e6051a191b6980058b4 |
| 22 | 0.333854 | publish | P1_boundary | 1.50 MiB | 0 | 0.00% | 1 | 307d000879686f307736642f14010023000b030007677a6a766d6d690bffffff |
| 14 | 0.333333 | sequence | P4_transition | 1.50 MiB | 0 | 0.00% | 1 | c000 |
| 26 | 0.333333 | sequence | P4_transition | 1.50 MiB | 0 | 0.00% | 1 | 400459ac1000 |
| 6 | 0.321493 | sequence | P4_transition | 772.0 KiB | 0 | 3.99% | 1 | 824e47f1132600016b00026d6626000665766e3531390000002167322f414141 |

## 7. 复现信息

异常条目中的 `plan` 保存了同步主题、订阅过滤器、发布端/订阅端报文序列；`hex` 为执行报文的十六进制前缀。完整数据见同名 JSON 报告。

> 说明：本报告由 SMF 核心引擎生成，不包含 Web 控制台与 REST/WebSocket 服务。