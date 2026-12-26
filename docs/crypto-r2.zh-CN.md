# Crypto-R2：PGW2 的签名、授权与恢复

**结论。** 在独立合成域里，PGW2 能用 ML-DSA-65 处理完整委托和按摘要复用的委托，执行计数与直方图，并沿用原有的计量、见证恢复和封存流程。推荐首次提交 INLINE、已登记的长链后续使用 REF。8 张凭证的计数样例中，SUBMIT 从 38,766 缩到 7,711 字节；首次登记不可省略，且 REF 仍须重验全部签名。[容量推导和对照数据](crypto-r2-capacity.zh-CN.md)

**范围。** [R1](crypto-agility.zh-CN.md) 是默认行为。调用方必须显式导入 [pq_gateway.py](../outputs/agent-cryptography-design-20261025/prototype/pq_gateway.py)，为新部署选 `PQGatewayLedger`（参考见证）或 `TLSPQGatewayLedger`（强制 TLS 见证客户端），且传入 `crypto_profile='agentsec-mldsa65-v2'`。两个实验类有不同的存储标记，均拒绝默认配置，R1 选择器仍拒绝此 ID。进程、管理员、密钥登记、见证服务和数据库管理在信任边界内。原型不负责为同一人群跨库去重。

| 边界 | 已接入 | 没有由此证明的性质 |
|---|---|---|
| 字节互操作 | 26 个对象名、7 种角色，Python 和 Node 各自编码固定样例并交叉验签 | 26 种业务处理器均已切换、两套独立密码原语实现 |
| 业务路径 | MixedGrant、MixedDelegation、MixedActionProof、AgentPublicRequestV1、AgentPublicResponseV1 五个签名域；CHALLENGE、SUBMIT、POLL、CONTROL、FINAL 五种请求 | 其余 21 个对象的在线迁移，或历史数据可直接重签 |
| 传输与持久化 | 分离 PGW1/PGW2 帧，公开 mTLS 回环、TLS 见证恢复、原交付与退役确认、单向封存 | TLS 协商组、证书、见证响应及交付签名已经迁移；独立见证、容量或可用性保证 |
| 账本 | 每个操作共享原保护域和所有祖先上限；验证原件、精确重试及撤销 | 跨算法、跨部署、换密钥或换凭证后的累计费用连续；一般隐私证明 |

## 1. 版本和签名契约

1. 管理员选择实现、可信公钥和服务端口。PGW2 固定帧为四字节 ASCII `PGW2`、四字节大端无符号长度、一个完整签名对象。长度不含帧头，请求 1–65,536，响应 1–8,192。先查标记和长度再读取主体；一个连接处理一次交换。PGW1 请求与响应均保持 1–8,192。启动服务与打开每个工作连接时核对账本协议。帧标记不参与套件协商。
2. [pq_wire.py](../outputs/agent-cryptography-design-20261025/prototype/pq_wire.py) 使用 [RFC 9052 §4.4](https://www.rfc-editor.org/rfc/rfc9052.html#section-4.4) 和 [RFC 9964 §5、§8.1.1.2](https://www.rfc-editor.org/rfc/rfc9964.html) 的 COSE_Sign1 与 ML-DSA-65。对象是 tag 18 包裹的四元数组。受保护头精确等于 CBOR 编码的 `{1: -49, 4: kid}`，kid 为 1–32 字节；非保护头为空；载荷为受限规范 CBOR 的字节串；签名 3,309 字节。公钥 1,952 字节，由受信登记提供，不从报文导入。
3. 外部 AAD 是 `CBOR(["agent-action-system", 2, object_type, "ML-DSA-65-SHA256-CBOR-v2"])`。签名输入为 `CBOR(["Signature1", protected_bstr, external_aad_bstr, payload_bstr])`。标准库直接签名该输入，ML-DSA 的 context 取空字节串。套件名中的 SHA256 表示原有对象摘要绑定，不是对签名输入执行预哈希。角色由本地调用点和对象名限定；仍需核对登记角色、主体和权限。只解析不代表验签。
4. 请求与响应的外层 profile 都固定为 `agent-public-gateway-v2`。保留原业务对象名中的 V1、内层 `mixed-chain-v1`、`mixed-delegated-v1` 和挑战 audience `mixed-gateway-v1`，以复用原业务语义。密码版本由本地入口、存储标记、密钥、受保护算法和外部 AAD 共同固定。任何验签失败均不再尝试另一种算法。
5. [RFC 9964 图 7](https://www.rfc-editor.org/rfc/rfc9964.html#figure-7) 的[公开向量](../tests/vectors/rfc9964-figure7-public.json)独立核对 Sig_structure 与验签。RFC 样例的外部 AAD 为空，载荷也不是 AgentSec 授权；通用验证通过时，业务入口仍拒绝它。

## 2. 两种表示，一条授权路径

外层请求继续精确包含 profile、deployment、tenant、domain、kid、actor、request_id、issued_at、expires_at、method、payload。服务先校验部署、当前密钥、主体签名、证书指纹和登记关系，再检查请求 ID、时间窗和权利。客户端将响应绑定到签名方、部署、原请求全字节摘要、状态与业务字段。日志序号和操作序号是两个独立概念。

| SUBMIT 的 payload 精确字段 | 内容 | 来源 |
|---|---|---|
| action、proof、chain | 动作 ≤4,096，证明 ≤4,608，1–8 张各 ≤6,144 字节的完整签名凭证 | 首次使用必须带原件；同一凭证身份不得替换原件 |
| action、proof、chain_refs | 同样的动作和证明，1–8 个互异的 32 字节 SHA-256 摘要，按根至叶排列 | 只能引用本部署、同租户、同根下已成功登记的完整签名原件 |

两种字段集合互斥，均由外层签名覆盖。扣除动作、证明和各原件或摘要后，外层载荷剩余字节最多 2,048。禁止补全缺失项、外部 URL、递归引用、静默改变模式或重签凭证。在同一事务内按摘要查原件，重新计算摘要，随后进入与 INLINE 完全相同的登记逻辑。授权时检查主体与动作、签发者、父摘要、权限衰减、时间、祖先撤销、叶摘要、挑战、证明、共享预算、发布路由。签名凭证按原始字节摘要派生费用账户；引用不生成第二套账户。

- **已认证但不合规的新请求**：纯输入错误、缺引用或已知策略拒绝，回滚业务保存点，记录签名的通用 REJECTED。内部存储绑定错误、未知异常中止事务，不生成普通拒绝。外层无法认证、时间窗无效或请求 ID 冲突的返回不登记，序号为 0；传输层错误可直接断开。
- **重试**：客户端持久保存请求的原签名字节。已登记的同字节请求仍先通过实时身份认证，随后返回已存响应，不重跑授权、采样或扣账。同 ID 的不同原件不得代替旧请求。变更为 REF 需新请求 ID 和新证明；同一业务操作的合法重试复用原结果。相同明文重新签名不能当作精确重试。
- **历史**：保留有序原件、签名请求、证明和响应。审计对成功提交重建链并与操作链逐字节比对，后续撤销不抹除旧历史；拒绝日志不再尝试解析引用。见证确认后、本地提交前中断时，旧副本须先恢复。待发工作、投递或待确认退役会阻止封存。封存后历史核对只返回元数据，禁止重新签发和在线重试。

## 3. 验证和复现

在仓库根目录执行。使用支持 ML-DSA 的 cryptography 构建、Node 24（24.6 或以上）、OpenSSL 命令和回环端口。缺少算法支持直接报错。输出目录必须不存在。

```sh
python3 -m pip install -r outputs/agent-cryptography-design-20261025/prototype/requirements.txt
python3 outputs/agent-cryptography-design-20261025/prototype/r2_interop.py
python3 tests/test_crypto_r2.py
python3 -m unittest discover -s tests -v
python3 scripts/verify.py --models --output /tmp/agentsec-r2-new
```

[跨语言脚本](../outputs/agent-cryptography-design-20261025/prototype/r2_interop.py)在两个进程内各生成 7 组临时角色密钥，只交换公开 SPKI、用途与签名对象。Node 单独编码固定 CBOR 结构，逐字节检查外壳；每个来源对象用原公钥测试全部目标用途。每个方向 26 次通过、650 次用途错配拒绝。[记录](crypto-r2-interop.json)包括两个 OpenSSL 版本和关键源码摘要。两端共享 OpenSSL 技术来源，不能据此声称获得独立原语实现验证。

[业务回归](../tests/test_crypto_r2.py)包含标准向量、跨版本拒绝、存储故障、失效祖先、重复证明、跨表示预算、见证切断与恢复、旧交付及退役。直接运行同一脚本生成尺寸 JSON；单元测试由 discover 收集。[传输用例](../tests/test_pgw2_transport.py)覆盖 8 张凭证、PGW1 客户端误连、丢失回包和逐字节重试。[最大凭证用例](../tests/test_crypto_r2_max.py)验证 6,144 与 6,145 字节。已有模型仍描述原有状态机，没有将 REF 可观察性或新签名字节纳入形式化模型。

## 4. 后续准入条件

1. **R2 剩余工作**：扩展交付、回执、见证等其余对象之前，分别验证双层签名、接收端窗口、加密字段和整份 16 MiB 见证镜像的余量。为在途操作结算和封存留出空间。当前没有自动回收引用、总量准入证明、吞吐或流量隐私保证。REF 暴露长度差，还会改变查询时间和可观察的成功条件。
2. **R3 先行定义连续性**：为同一授权的多份签名原件建立受控映射，让等价凭证共用累计费用、撤销和未决操作；同时验证旧新入口并发、断电、回滚和历史核验。原始摘要仍标识证据，不能独自代表跨版本额度。R3 验收前不对同一人群建立平行的可消费新库。
3. **R4 再考虑迁移**：仅在状态映射、交付、证书与恢复均有实证后设计受见证的切换与只读历史路径。TLS 密钥协商、证书签名和应用层签名应各自记录实际协商或验证证据。此 PR 不执行旧库迁移。
