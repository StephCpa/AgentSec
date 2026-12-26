# Crypto-R2.3：从公开提交到交付、退役和见证恢复

在一个全新的合成部署中，PGW2 现可用 ML-DSA-65 从提交走到接收端确认、退役和历史核对。风险最大的交接点是**接收端已经提交但发送端没有收到回复**。这时发送端保持原进度，只能用经验证的证据确认结果，不能以超时推断失败，也不能提前封存。

[可执行场景](../tests/test_pq_retention.py) · [见证测试](../tests/test_pq_witness.py) · [测量结果与源码摘要](crypto-r23-results.json) · [前置 PGW2](crypto-r2.zh-CN.md) · [R3.1 逻辑授权](crypto-r3-continuity.zh-CN.md)

## 1. 选定部署，固定协议

[实验组合](../outputs/agent-cryptography-design-20261025/prototype/pq_retention.py) 为发送端选择 `PQDeliveryGateway`，接收端选择 `PQRemoteRecipient`，见证两端分别为 `PQTLSWitnessClient` 和 `PQWitnessTLSService`。本地接收端 `PQRetentionRecipient` 只接收直接的 ReferenceWitness。三种账本均有单独的存储标记；管理员提供服务地址、密钥、证书、见证授权和路由。没有输入驱动的算法协商、自动降级或旧库转换。默认选择器保持 v1。

| 层次 | 固定契约 | 关键约束 |
|---|---|---|
| 公开 PGW2 | 请求 1–65,536 字节，响应 1–8,192 | 继承 R2 的签名原件、完整链或有序引用、实时授权和计费 |
| [交付 RDQ3](../outputs/agent-cryptography-design-20261025/prototype/pq_delivery_transport.py) | ASCII 标记 + 4 字节大端长度，单个签名对象 1–16,384 字节，双向同限 | 每连接一次交换；最小 TLS 1.3；双方校验证书，额外固定对端指纹及路由；旧 DLV1 服务拒接 RDQ3 接收端 |
| [见证 WRP2](../outputs/agent-cryptography-design-20261025/prototype/pq_witness.py) | ASCII 标记 + 两个 4 字节大端长度，元数据 1–8,192 字节，镜像 0–16 MiB | mTLS 认证请求者，以证书指纹和命名空间查权限；应用签名仅覆盖响应及其中的请求与镜像绑定 |

长度不含帧头，先判标记和长度再读正文。RDQ3 的未验字段只选择解析器；进入业务前校验封闭字段集、签名用途、上下文、角色、内外层签名、挑战和对应的请求摘要。路由含部署、发送和接收权威、租户、会话、纪元、参与方、证书指纹、双方公钥与 kid、窗口。两端不能共用权威标识或同一应用签名公钥。上下文、交付号、描述摘要、前缀和归档检查点绑定使用版本 3；业务载荷的 profile 为 `mixed-delivery-v3` 或 `mixed-retention-v3`。归档页使用 `mixed-retention-archive-v3`。

**签名配置和业务版本分开。** 仍用 [R2 的 COSE 签名编码](../outputs/agent-cryptography-design-20261025/prototype/pq_wire.py) 和既有[用途注册表](../outputs/agent-cryptography-design-20261025/prototype/crypto_profiles.py)。注册名中的 V1、V2 是逻辑用途名，不是允许旧帧或旧密钥的开关。签名输入绑定签名套件、用途、受保护头和载荷；路由与业务版本由载荷绑定。

| 场景 | 走通的签名用途 |
|---|---|
| R2 基础 5 项 | MixedGrant、MixedDelegation、MixedActionProof、AgentPublicRequestV1、AgentPublicResponseV1 |
| RDQ3 交付 4 项 | RetentionDeliveryEnvelopeV2、RetentionDeliveryTerminalV2、RetentionDeliveryAttemptV2、RetentionDeliveryReceiptV2 |
| RDQ3 查询与退役 5 项 | RetentionOfferV2、RetentionQueryV2、RetentionAttemptV2、RetentionFinalReceiptV2、RetentionCheckpointV2 |
| WRP2 见证 1 项 | WitnessResponse |

合计 **15/26** 个用途进入这条运行路径。其余 11 项为 Grant、Delegation、CountActionProof 及早期 Count/Mixed 的 8 个交付对象。它们不在本路径上。26/26 的跨语言验签仅针对固定载荷样例，两端都使用 OpenSSL 技术栈。

## 2. 提交、断连和恢复

1. PGW2 经 mTLS 提交计数（INLINE）和直方图（REF），使用同一条授权链。只按域顺序准备交付。发送端先保存签名信封或终止控制原件，再将原件和挑战封入外层尝试。重试复用保存的原件，不能假定重新签名会产生相同字节。
2. 第一项在时限内被接受。接收端先把规范事实和第一份签名证据写入见证保护的状态，随后签发回执。试验在发送回复前断连；接收端已有一条 ACCEPTED，发送端已确认序号仍为 0。重发和 FINAL 查询返回同一事实。回执签名可以变化；发送端核实对应的请求和事实后才推进确认，重复确认不形成第二个事件。
3. 第二项在期限后通过终止控制形成 CLOSED。两项已执行的费用都保留。发送端从已确认的连续事实计算前缀根，再保存并签发退役提议。接收端核验区间和根，在一次事务里删除活动记录、更新下界并保存提议，之后签发检查点。
4. 第二次注入断连发生在退役提交后。发送端的退役下界仍为 0，封存返回 CRYPTO_DRAIN_REQUIRED。重发退役尝试并验证响应后，下界才到 2。CHECKPOINT、RETIRED 查询与之相符。旧请求不能在下界内重新产生交付。
5. 双方各从自己的见证命名空间恢复到新文件。接收端没有活动事实，下界为 2；发送端镜像逐字节一致，域与全部祖先账户均为两笔已花、零预留。[归档验证器](../outputs/agent-cryptography-design-20261025/prototype/retention_archive.py) 从创世根核验两个分页，仅在完整前缀匹配独立提供的已认证检查点后返回指定事实。页本身无签名。历史检查点不能证明当前新鲜度。发送端完成封存后仍可核对旧请求与响应。

**见证自己的恢复。** [RPC 实现](../outputs/agent-cryptography-design-20261025/prototype/witness_transport.py) 只允许没有 heads 和 commits 的新状态库首次写入 WRP2 的配置、kid 和公钥。服务启动和授权操作都核对该记录；已有 WRP1 状态不被就地升级。成功与受支持的拒绝响应均绑定服务、方法、命名空间、挑战、请求摘要、请求者、状态、结果及正文长度和摘要。另一个场景在见证比较并更新（CAS）成功后丢失回包：本地旧副本必须恢复，恢复者可读镜像，不能写账。一个进程中的两个授权命名空间不构成两个独立故障域。

## 3. 线长、密文和接收窗口

下列是由实际编码器和临时密钥生成的一组大样例，单位为字节。样例含 64 桶直方图、每个标签 64 个 UTF-8 字节、宽标识、32 字节 kid、64 位最大序号。序号用于编码测试，没有实际运行如此多次交付。测值是可复现样例，不是每个合法输入的最大值。

| 对象 | 实测 | 限制与解释 |
|---|---:|---|
| 描述、信封、终止控制 | 5,253 / 9,222 / 8,748 | 后两种是首事件证据，分别受 10,240 限制 |
| 双层交付、终止尝试 | 12,721 / 12,247 | 均超过旧 8 KiB；外层上限 16,384 |
| 事实、交付回执 | 383 / 3,915 | 规范事实上限 512；接收端不保存整份回执 |
| FINAL 查询、响应 | 3,576 / 3,916 | 回复绑定查询和挑战 |
| 提议、退役尝试、检查点 | 3,553 / 7,040 / 3,610 | 提议上限 4,096；退役尝试包含已签提议 |
| 发送端交付确认，明文 / 密文 | 16,655 / 16,691 | 数据库合并保存请求与回复，大于单个网络帧 |
| 发送端退役确认，明文 / 密文 | 10,669 / 10,705 | 同样是组合字段 |

[接收端的准入检查](../outputs/agent-cryptography-design-20261025/prototype/retention_recipient.py) 在创建、打开和恢复之前，用真实 schema、路由和存储标记独立计算。事实、首事件证据、最后一份退役提议在生成和解析时分别检查长度，不能把超限字段写入合法状态。每个密文字段比明文多 36 字节，镜像用十六进制再扩大一倍。按三类限额填满元数据和一行记录，行长计入分隔逗号，则有：

```text
M = 18,835（元数据，含空的活动行列表）
L = 21,781（每行，含逗号）
B(W) = M + W × L
W ≤ floor((16,777,216 − M) / L) = 769
```

在该远程接收端样例中，B(769) = 16,768,424，余 8,792 字节；B(770) = 16,790,205，超过上限。用最大长度的合成密文字段驱动真实序列化器，得到 16,768,423 字节，差 1 是首行没有前导逗号。这个夹具不是 769 条有效签名事件。另测本地配置的精确容量边界及少一字节的恢复拒绝，超限不创建目标文件。

[R2 的预估](crypto-r2-capacity.zh-CN.md) 将三类字段都按 16 KiB 计算，保守窗口只有 254。这里的改进来自明确区分持久化字段和外层消息。769 是上述配置的**充分准入条件**，不是吞吐量，也不是整套系统的可用操作数。实际配置仍逐路由重算。发送端保留原件、确认和历史，须另做总量及排空余量控制。这个上界不含 SQLite 文件、日志、备份、运行内存、见证历史或 TLS 开销。

## 4. 复现与下一步

在仓库根目录使用与 [R2](crypto-r2.zh-CN.md) 相同的环境。第一次运行产生的 JSON 对应结果文件中的 rdq3；两个连续性脚本依次对应 continuity_model 和 continuity_cas。临时凭证不写入报告。最后一条命令要求新的输出目录。

```sh
python3 tests/test_pq_retention.py
python3 outputs/agent-cryptography-design-20261025/prototype/continuity_model.py
python3 outputs/agent-cryptography-design-20261025/prototype/continuity_store.py
python3 outputs/agent-cryptography-design-20261025/prototype/r2_interop.py
python3 -m unittest discover -s tests -p 'test_pq_*.py' -v
python3 -m unittest discover -s tests -p '*continuity*.py' -v
python3 scripts/verify.py --models --output /tmp/agentsec-r23-new
```

- 三个回环通道实测 TLS 1.3。只有本次新增的 RDQ3 适配器显式要求最低 1.3；证书、握手认证和协商组不能从应用签名或 TLS 版本推出。R2.4 应逐通道记录实际协商组、证书和握手证据，并检查策略不满足时能否阻止建立会话。
- [R3.1](crypto-r3-continuity.zh-CN.md) 验证固定授权映射及单一权威状态，不把两个真实网关的账本合并。未核准历史映射和全局唯一性前，不能给同一受保护人群并行建立可消费的新库。
- 本实验未证明外部业务副作用恰好一次、端到端流量隐私、独立容灾或整体容量充足。签名证明的是消息与密钥的关系；提交、授权和计费仍依赖受信控制器、事务和见证。
