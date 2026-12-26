# Crypto-R1：密码依赖清单与迁移验收边界

**范围：基线依赖清单与后续迁移验收条件。** 本轮已实现的签名注册表、封存网关与专项测试见 [Crypto-R1 实现契约](crypto-agility.zh-CN.md)。本文的九个工作包不代表九项迁移已经完成。

**源码基线：** [StephCpa/AgentSec，提交 f051ae2d747c595515552d28b57ab150076129c1][C0]。本文的“当前实现”均指这一固定提交，不指未来的 `main`。名称 **Crypto-R1** 专用于本次密码依赖工作，不替换仓库既有阶段、审核发现或其他 R1 编号。

**目标：** 明确哪些密码能力已经被 AgentSec 直接使用，哪些身份和持久状态依赖这些能力，以及每一类迁移需要交付什么证据。

## 1. 结论与范围

AgentSec 的密码迁移应拆成九个可分别验收的边界：应用签名、可信登记、TLS、字段存储、摘要与绑定、DP 机制与账本、见证、恢复、容量。它们可以分别实现和测试，但投产前必须通过组合验收。例如，应用签名更换会改变凭证原始字节和摘要；证书更新会改变指纹；这些变化又影响累计上限账户、不可变路由上下文、恢复镜像和容量计算。

首要约束是**迁移前后的授权、预算和已完成状态连续**。更换算法、密钥、证书、`kid`、部署、epoch 或数据库，均不能自行赋予新的消费额度、清除撤销、重新产生已经启动任务的随机带，或将已经完成的公开响应改写为另一份响应。

仓库将当前系统定位为合成数据上的研究原型。完整应用观察视图的精化、一般自适应情形下的证明、物理时间和可用性、真实 Agent 隔离、独立不可回滚见证、跨部署人群血缘及总体资源基准，仍有未验收部分。密码迁移的验收不自动补齐这些保证。[源码说明][C1] [修复记录][C2]

本文采用两组路径缩写：

| 缩写 | 固定提交中的实际仓库路径 |
|---|---|
| `P/` | `outputs/agent-cryptography-design-20261025/prototype/` |
| `M/` | `outputs/agent-cryptography-design-20261025/` |

文末源码链接均固定到上述提交。标准和库文档的发布日期单独列出；后续发布的标准不能被当作该提交已经实现相关能力的证据。

## 2. 当前密码依赖总表

| 编号 | 当前直接依赖 | 主要路径与使用对象 | 迁移时必须保持的状态或语义 |
|---|---|---|---|
| **CR1-SIG** 应用签名 | Ed25519；COSE Sign1；算法标识 `-19`；受限确定性 CBOR；`Ed25519-SHA256-CBOR-v1` | `P/wire.py`；动作证明、Grant/Delegation、网关请求与响应、见证回复、交付与退役证据 | 对象类型与用途隔离、原始签名字节、算法/profile 绑定、请求及结果绑定、旧证据的解释规则 |
| **CR1-ID** 可信登记 | `tenant/kid` 密钥表、角色与有效期；完整凭证身份；证书指纹登记；不可变 route context | `P/signed_ledger.py`、`P/delegated_ledger.py`、`P/public_gateway.py`、`P/witness_transport.py`、`P/retention_wire.py` | 根权威、租户和角色绑定、完整范围的撤销、既有累计上限、路由和登记的连续性 |
| **CR1-TLS** 传输 | Python `ssl`；mTLS；CA 验证和证书指纹；源码最小版本 TLS 1.2 | `P/witness_transport.py:tls_context`；`P/delivery_transport.py`；`P/public_gateway_transport.py` | 对端身份、命名和证书约束、应用签名校验、失败和重试语义 |
| **CR1-STORE** 字段存储 | AES-256-GCM-SIV；HKDF-SHA-256；HMAC-SHA-256；外部配置的 32 字节主密钥与 16 字节 deployment | `P/encrypted_ledger.py:StateVault`、`P/encrypted_mixed_ledger.py`；加密私有快照、随机带、结果与作业状态 | 解密后的原值、AAD 对象身份、密钥检查、已持久化随机带、字段大小与恢复能力 |
| **CR1-HASH** 摘要与绑定 | 多处 SHA-256；内部结果绑定另用 HMAC-SHA-256；固定域标签 | `P/wire.py`、`P/delegated_ledger.py`、`P/histogram_ledger.py`、`P/witnessed_ledger.py`、`P/retention_wire.py` | 凭证父链和上限账户、动作/目录/请求绑定、见证镜像、路由和退役前缀的身份解释 |
| **CR1-DP** 机制与隐私账本 | 当前是候选固定费用的近似 DP profile；epsilon/delta 资源账户；持久化秘密随机带 | `P/dp_ledger.py`、`P/histogram_ledger.py`、`M/histogram_kernel.py`、`P/contribution_ingestion.py` | 同一保护人群的历史费用、已披露结果、固定机制参数、贡献规则和随机带；无退款边界 |
| **CR1-WIT** 见证 | 独立权威的线性化 CAS、完整规范镜像、SHA-256 镜像摘要、带挑战的签名 RPC 回复 | `P/witnessed_ledger.py`、`P/witness_transport.py`、`P/witnessed_mixed_ledger.py` | 权威 head 的单调性、已接受 CAS、命名空间、最新镜像可恢复性、角色与防回滚假设 |
| **CR1-REC** 恢复 | 内置可信 schema 的精确比对、原镜像恢复、外部密钥、权威 head 再校验 | `P/witnessed_ledger.py`、`P/recovery_contract.json`、`P/retention_recipient.py`、`P/retention_archive.py` | 费用与已完成输出、撤销、重放记录、序号与退役前缀；未知状态不推断退款 |
| **CR1-CAP** 容量 | 应用帧 8 KiB、受限 CBOR/链等边界、单镜像 16 MiB、接收方保守容量证书 | `P/wire.py`、`P/witness_transport.py`、`P/retention_wire.py`、`P/retention_recipient.py`、`P/retention_capacity_contract.json` | 新格式在所有层可编码和传输；接收方窗口边界、历史增长和恢复空间均可解释 |

这份表不是算法替换表。特别是可信登记、预算连续性、见证持久性和恢复正确性，不能由某个签名库的接口替换单独完成。

## 3. 贯穿全部迁移的状态约束

后续每个迁移工作包均应声明输入版本、输出版本和下列约束是否适用，并提供相应证据。

1. **授权连续性。** 保留租户、根、签发者、主体、角色、作用范围、期限和撤销含义。当前 `f051ae2` 的凭证身份是 `(tenant, root, kind, issuer_kid, credential_id)`，不能退回裸 ID。相同身份继续绑定唯一的原始签名字节。[凭证实现][C5]
2. **累计费用连续性。** 保留保护域账户和仍有效的全部祖先上限约束。由于当前上限账户由完整凭证字节摘要派生，重新签名即使保留同一策略文本，也可能形成另一账户名称。任何迁移工具必须显式处理旧、新身份间的累计费用映射与并行消费规则；“换了 `kid`”不是恢复额度的依据。[凭证实现][C5] [修复记录][C2]
3. **随机带连续性。** 已越过启动边界的任务使用原持久化随机带；恢复、改密钥、重签或重试均不能重新抽样。当前 L1 后不退款规则继续成立。[基础账本][C10] [DP 实现][C11]
4. **公开事实连续性。** 已完成请求的原响应、交付身份、确认事实、最终顺序和退役前缀有明确的保留或版本化验证规则。接收方 ACK 与发送方已持久确认是不同事实，迁移不能将前者直接当成后者。[修复记录][C2] [发送方状态][C15]
5. **权威连续性。** 迁移前后的见证 head、镜像摘要和命名空间有可信的对应关系；不因新数据库或新服务地址而遗忘已经接受的 CAS。[见证实现][C13]
6. **观察边界不扩大。** 新的拒绝、协商、错误、帧大小和恢复行为必须说明是否进入模型所覆盖的公开观察。逻辑固定槽的验证不能替代物理时间、网络时延或完整元数据隐私的证明。[修复记录][C2]

为降低第一版迁移契约的复杂度，可先限定为**暂停新准入、对权威状态取一致快照、完成有版本的状态转换、校验后切换**。如果需要旧、新版本同时写入，则必须另外设计并验收共同预算、共同撤销和共同见证的在线协调；本文没有提供该在线协议。

## 4. CR1-SIG：应用签名与线格式

### 4.1 当前事实

`P/wire.py` 固定使用 Ed25519，COSE Sign1 protected header 包含算法 `-19` 和 `kid`，签名长 64 字节，公钥使用当前 32 字节原始编码。外部 AAD 包含系统域、版本、对象类型和 suite；解析器只接受受限确定性 CBOR，并限制对象大小、嵌套和集合项数。该实现声明自身不是通用、经审计的 CBOR/COSE 解析器。[签名与编码实现][C3]

签名使用面超出动作证明：它还覆盖授权凭证、公开网关对象、见证回复、交付和退役对象。v2 交付包含内层交付证据与外层尝试对象，不能用“一份新签名能放进 8 KiB”代表整体消息满足上界。[v2 交付实现][C17]

### 4.2 独立迁移交付

交付一个明确版本的签名 profile 和受支持算法白名单，逐项定义算法标识、密钥编码、签名字节、AAD、对象类型、长度边界和规范编码。算法选择必须来自服务端可信策略和已登记身份，不能由请求任意决定。若保留旧 profile 验证，须明确哪些历史对象可验证、哪些对象仍可新签发以及何时停止新准入。

采用标准化新算法时调用受维护库，使用相应标准向量和互操作实现；不在本工作包内自制密码原语或组合签名规则。FIPS 204 可作为 ML-DSA 原语的规范依据，但原语标准本身并未替 AgentSec 定义 COSE profile、所有嵌套对象或状态迁移方式。[标准 S3](#14-标准与实现参考)

### 4.3 验收证据

至少包含全部实际签名对象的正反字节向量、第二种实现的交叉验证、旧/新 profile 明确接受集合、跨对象类型不可混用、未知标识及不合规编码的拒绝、最大委托链和嵌套交付的长度实测。现有 37 个公开响应向量可作为回归输入；仓库明确尚未通过独立 CDDL 引擎完成互操作验收，不得将它们写成该新验收已经通过。[修复记录][C2]

**联动：CR1-ID、CR1-HASH、CR1-REC、CR1-CAP。** 本工作包通过，只代表选定应用签名 profile 的实现和兼容性满足契约，不代表 TLS、数据库或预算迁移已经完成。

## 5. CR1-ID：登记、轮换与身份映射

### 5.1 当前事实

应用密钥按 `(tenant, kid)` 登记，绑定 actor、role、公钥和有效期；登记不可覆盖。同一公钥的别名不能改变 actor 或 role。根权威绑定也不可直接覆盖，当前不支持根权威在线轮换。[签名账本][C4] [凭证实现][C5]

凭证撤销必须带完整命名空间，允许对尚未出示的凭证预先登记撤销墓碑。新 `kid` 是新的签发身份，不是原身份就地换公钥。网关登记、见证客户端登记、发送/接收 route 中还分别包含证书指纹和权限。v2 route context 进一步绑定 deployment、双方 authority、epoch、密钥、证书、session 和窗口。[网关实现][C6] [见证传输][C7] [v2 线格式][C16]

### 5.2 独立迁移交付

交付经过可信管理面授权的身份映射格式和状态转换规则，明确是新增身份、替换密钥、更新证书还是迁移根权威。映射至少引用源版本、源身份、目标身份、范围、切换点及必须继承的撤销和累计费用。重新签发凭证时，列出受影响的父摘要、祖先账户和全部子链。

对任一过渡期，必须给出旧、新身份是否仍可发起新请求的确定规则，并证明迁移不能制造两个互不相知的累计上限。route context 的更新也需要受支持的新版本或显式状态迁移，不能改动不可变字段后将旧数据库视为同一上下文。

### 5.3 验收证据

覆盖相同凭证名称在不同根、类型、签发者下的隔离，完整范围的预撤销，旧、新身份过渡期的总费用，祖先限制继承，公钥别名角色约束，以及恢复后身份映射与撤销仍一致。对根权威和 route 的变化应单独提供切换测试；不能以普通叶子密钥新增测试代替。

当前旧裸 ID 数据库被 `CREDENTIAL_NAMESPACE_SCHEMA_MISMATCH` 拒绝，旧镜像也会被精确 schema 检查拒绝。这是已声明的兼容性边界，不是自动迁移已存在的证据。[修复记录][C2]

**联动：CR1-SIG、CR1-TLS、CR1-HASH、CR1-DP、CR1-WIT、CR1-REC。**

## 6. CR1-TLS：传输协商与证书

### 6.1 当前事实

共享 `tls_context` 使用 Python `ssl`，设置最小 TLS 1.2、要求对端证书、载入 CA 和本地证书。源码没有强制 TLS 1.3 混合协商组。应用层另外验证证书指纹、登记角色及签名消息；这些约束必须保留。[见证传输][C7] [交付传输][C8] [公开网关传输][C9]

`cryptography==49.0.0` 是仓库记录的验证依赖，不是生产部署的长期安全背书。Python `ssl` 使用的 OpenSSL、`cryptography` 包使用的密码库以及测试调用的 `openssl` CLI 可能来自不同构建；升级其中一个组件，不能据此宣称其他组件的能力已经改变。[源码依赖][C20] [Python 文档](https://docs.python.org/3/library/ssl.html) [cryptography 安装文档](https://cryptography.io/en/latest/installation/)

### 6.2 独立迁移交付

把以下三项配置和证据分开记录：TLS 密钥协商、TLS 证书与认证签名、AgentSec 应用对象签名。若目标是 TLS 1.3 的标准混合密钥协商，应绑定具体标准、目标库版本、provider 和允许的协商组，并通过真实端点记录实际协商结果；仅提供“库支持 ML-KEM”的输出不充分。

证书迁移另外列出 CA 链、用途、服务名称、证书指纹登记、有效期和切换方式。已有固定指纹和 immutable route 必须与新证书同步进入 CR1-ID 契约。验收环境必须覆盖真实服务名称；当前局部测试中使用的 `localhost` 不能直接代表部署命名方案。

### 6.3 验收证据

记录 Python 版本、`ssl.OPENSSL_VERSION`、应用密码库版本/构建、CLI 版本、provider 配置以及最终实际协商参数。用真实客户端与服务端验证双向证书校验、预期名称、已登记指纹和应用签名约束；对目标配置不支持的对端，验证明确的拒绝或已批准兼容策略。连接失败必须继续遵守账本既有的提交与重试语义。

OpenSSL 3.5 官方发布与配置文档可以证明其算法和协商能力；不能证明 AgentSec 的 Python 构建实际启用了该能力。RFC 10024 的混合密钥协商、RFC 9881 的 ML-DSA X.509 约定和 TLS 中使用 ML-DSA 的文档，也分别解决不同层次的问题。[标准 S4—S7](#14-标准与实现参考)

**联动：CR1-ID、CR1-SIG、CR1-CAP。** TLS 验收通过后，应用 Ed25519 对象仍须按 CR1-SIG 独立处理。

## 7. CR1-STORE：字段加密、密钥管理与再加密

### 7.1 当前事实

`StateVault` 接收外部配置的 32 字节主密钥和 16 字节 deployment；使用 HKDF-SHA-256 以不同 purpose 派生字段加密、结果绑定和数据库密钥检查所需的密钥。字段加密为 AES-256-GCM-SIV，封装含版本、12 字节 nonce 和认证 tag；当前附加长度为 36 字节，明文上限为 65,536 字节。AAD 绑定 deployment、版本、对象种类和服务验证过的对象身份。[存储实现][C12] [存储契约][C21]

当前为单个密钥版本的内存持有者，不提供 KMS/HSM 集成、在线密钥轮换、通用旧数据库迁移或进程内存擦除保证。混合计数/直方图账本复用 StateVault，并进一步绑定机制及公开形状身份。字段加密不隐藏整个数据库的公开元数据、访问模式和回滚；后者另依赖见证。[混合账本存储][C14] [存储契约][C21]

### 7.2 独立迁移交付

若引入密钥管理服务或新密钥版本，交付密钥引用与版本格式、读取旧数据的规则、写入版本选择、认证的再加密状态和恢复所需的密钥保留策略。新的 envelope、AAD 或 key-check 必须有显式版本，不得让同一字节按配置猜测属于哪种格式。

再加密的功能约束是保持明文状态：原随机带、原私有快照、原结果和原作业状态不变。内部结果绑定值若随密钥改变而重算，应列出全部消费者和版本解释；原有公开证据与重试响应仍须可按各自版本验证。重新运行 DP 任务来“重建密文”不属于允许的存储迁移。

### 7.3 验收证据

用多种对象身份验证跨租户、跨 operation、跨 kind 和错误 deployment 的解封装行为；验证旧、新密钥版本的精确选择；对迁移中断后重开、再次迁移及从权威镜像恢复进行状态相等检查。缺失必要密钥、版本未知或认证失败应停止迁移，不能生成空数据库替代原状态。

重新计算新 envelope 的最大长度、规范镜像大小和临时空间，并把新参数送入 CR1-CAP。当前 36 字节开销不能无条件沿用到新的封装格式。

**联动：CR1-DP、CR1-WIT、CR1-REC、CR1-CAP。**

## 8. CR1-HASH：摘要、承诺式绑定与身份派生

### 8.1 当前事实

SHA-256 在这里承担多种不同用途，包括动作/请求摘要、凭证父链接、凭证累计上限账户名、公开目录摘要、证书指纹、规范见证镜像摘要、路由上下文、派生交付 ID 与退役前缀。`StateVault` 的 `hmac-v1` 结果绑定则是 HMAC-SHA-256；它依赖服务端秘密，不能按公开签名方式验证。[签名编码][C3] [凭证][C5] [存储][C12] [见证][C13] [v2 线格式][C16]

当前证据格式对许多摘要字段固定为 32 字节。改变摘要算法或长度同时是 schema、签名载荷、数据库索引与恢复兼容性的变化；不能只替换一个 `sha256` 函数。

### 8.2 独立迁移交付与验收

为每个用途建立“输入字节、规范编码、域标签、算法标识、输出长度、持久化位置、下游消费者”的登记表。将普通摘要和带秘密的 HMAC 分开记录。对需要迁移的对象，选择保留旧标识并增加新版本引用，或使用有明确定义的映射；不得默默用新摘要替换原 ID。

验收应证明同一版本内编码确定、不同用途有正确域隔离、旧父链和历史事实仍可验证、新旧映射不会绕过原累计上限。尤其需要检查“相同策略、不同签名字节”与“相同逻辑记录、不同加密封装”各自是否应产生新摘要，以及其对账户、引用和见证的影响。

**联动：CR1-SIG、CR1-ID、CR1-STORE、CR1-WIT、CR1-REC。** 本工作包以功能正确性和互操作为验收对象；本文不对摘要算法的密码难度作判断。

## 9. CR1-DP：机制、秘密随机源与预算连续性

### 9.1 当前事实

当前 `P/dp_ledger.py` 的 profile 名为 `approx_dp_fixed_cost_v1_candidate`，采用固定 epsilon/delta 费用和候选有界几何计数机制；不是固定 alpha 的 RDP 账本。直方图使用其登记的候选机制、固定公开目录顺序和贡献约束。账本参数与机制由可信登记确定，不由普通请求自行提供。[DP 实现][C11] [直方图实现][C23]

计数任务在首次启动时持久化随机种子，机制读取其规定部分；恢复增加 generation 而不替换原随机带。直方图也有固定的随机带使用规则。操作费用、保护域、epsilon/delta 账户及委托链上限在状态中关联。`contribution_ingestion.py` 把身份解析、资格判断和跨部署人群血缘列为可信假设。[基础账本][C10] [贡献处理][C24]

### 9.2 独立迁移交付

密码库、签名或 TLS 迁移应保持机制参数、公开目录、贡献编译规则、既有费用和已披露事实不变。随机源实现变化须保留已启动任务的旧随机带；新任务的随机源契约单独记录。若同时更换 DP 机制、会计单位、邻接关系或人群范围，应作为新的机制与模型工作包，而不是把该变化藏进密码升级。

跨部署迁移必须解释同一保护人群的 lineage、源域与目标域的账户对应关系，以及迁移期间是否有两套服务可同时消费。复制到新部署不产生新隐私预算；恢复缺失部分状态也不能按“从未披露”处理。

### 9.3 验收证据

比较迁移前后的全部账户余额、HELD/SPENT/RETURNED 状态、原始随机带、已提交结果和公开响应；确认重试不重新抽样，L1 后不退款，所有祖先上限继续共同约束。对历史原始字节和迁移清单的检查必须在可信边界内进行，不能新增包含私有计数、随机带或私有快照摘要的公开诊断接口。

该工作包通过可以证明所测试状态转换保持既有机制和账本语义。它不能替代完整 DP 证明、随机源实现验证、真实隔离或完整公开观察模型的精化。物理时间与网络行为仍按仓库已声明边界处理。[修复记录][C2]

**联动：CR1-ID、CR1-STORE、CR1-HASH、CR1-WIT、CR1-REC。**

## 10. CR1-WIT：见证、独立性与权威状态

### 10.1 当前事实

`ReferenceWitness` 是独立 SQLite 参考权威，假设其 CAS 线性化、已确认 head 不回滚、不丢失且不伪造。RPC 签名、mTLS 和镜像摘要负责消息与内容绑定；它们不自行建立这些持久性和独立故障域假设。[见证实现][C13] [恢复契约][C22]

本地事务先向权威提交规范完整镜像，再持久化本地 anchor。若权威已经接受而本地提交失败，恢复以权威镜像为准。CAS 使用事务专属 token；同一 CAS 的精确重传有幂等语义，但另一业务事务不会仅因镜像相同而共享 token。[见证实现][C13]

### 10.2 独立迁移交付

更换见证服务器、签名密钥或存储实现时，交付一份权威转移契约，声明旧、新 namespace、最后接受的 sequence/digest、对应完整镜像、已接受请求的处理，以及切换期间的写入互斥或协调方式。应通过受信管理过程安装新信任关系，同时保留可验证的状态连续性。

若引入新的高效日志、增量镜像或外部见证服务，明确哪些接口仍保持相同 CAS 和恢复语义。日志性能改进不能默认改变“未知是否接受”的处理：未知状态不能被推断为未消费或可退款。

### 10.3 验收证据

以明确故障计划检查接受前失败、接受后回复丢失、接受后本地提交失败、精确重传、过时 base、服务重启、错误角色和恢复时 head 前进。应保留权威的实际持久化及故障域证据；进程内 mock 或本地签名成功不等于独立部署验收。

**联动：CR1-TLS、CR1-ID、CR1-HASH、CR1-REC、CR1-CAP。**

## 11. CR1-REC：恢复、旧状态和版本转换

### 11.1 当前事实

当前恢复验证权威镜像摘要、内置可信 schema 和数据，按受信表结构恢复，并再次检查权威 head；不会执行镜像携带的任意 SQL。schema 精确匹配，因此不同结构的旧数据库或旧镜像需要显式迁移，当前没有自动兼容通道。[见证实现][C13] [恢复契约][C22]

接收方采用不可变路由上下文，恢复需保留 floor/root/high、连续 live interval、最新退役事实与时钟。只读历史归档证明和当前可接受状态是不同用途：历史证明的存在不能让旧快照成为新的当前 head。[接收方实现][C18] [归档实现][C19]

### 11.2 独立迁移交付

交付版本化迁移清单、源状态审计器、显式转换器和目标状态审计器。清单应包含源码/格式版本、源与目标 schema、密钥和证书配置引用、源见证 anchor、目标权威安排、转换边界和输出清单。私有状态清单和明文比较必须受访问控制，不应混入公开报告。

必须保留或有无歧义映射的状态至少包括：保护域与所有费用账户，操作及 generation，原随机带和已提交结果，原始凭证及父链，完整撤销墓碑，已消费挑战/证明，请求幂等记录与原响应，调度和最终发布序号，交付及发送方持久确认，接收方 floor/root/high、退役 offer/checkpoint，以及权威见证的连续性证据。对旧裸 ID 撤销必须给出明确范围解释，不能默认丢弃。[修复记录][C2]

### 11.3 验收证据

在独立数据库副本上测试迁移中断与继续、再次执行、错误版本、错误密钥、过期源 anchor 和目标空间不足。比较源/目标逻辑事实；验证满足当前授权检查的精确重试仍返回契约要求的原响应，迁移不绕过新的撤销或期限检查，已消耗费用不复活，接收方已退役记录不重新进入可交付状态。恢复验收还需覆盖旧、新版本同时遗留备份时的确定选择规则。

**联动：全部其他边界。** 修改 schema、envelope、身份或摘要的工作包，只有提交此处需要的转换和恢复证据后，才能宣称支持已有部署迁移。若暂不提供迁移工具，应保持明确的旧格式拒绝，并把交付范围标为仅适用于新实例；同一保护人群不能因此领取新预算。

## 12. CR1-CAP：帧、镜像与持久容量

### 12.1 当前硬边界

| 层 | 当前边界 | 应核对的源码 |
|---|---|---|
| 受限 CBOR 对象 | `MAX_SIZE = 65536`，另有限制深度与项数 | `P/wire.py` |
| 委托链 | 1—8 项；总签名字节最多 65,536 | `P/delegated_ledger.py` |
| 公开网关、交付、v2 retention 应用帧 | 8,192 字节 | `P/public_gateway.py`、`P/delivery_transport.py`、`P/retention_wire.py` |
| 见证 RPC | metadata 最多 8,192；body 镜像最多 16,777,216 字节；另有帧头 | `P/witness_transport.py`、`P/witnessed_ledger.py` |
| StateVault 单字段 | 明文最多 65,536；当前密文额外 36 字节 | `P/encrypted_ledger.py` |
| 见证规范镜像 | `MAX_IMAGE = 16 * 1024 * 1024` | `P/witnessed_ledger.py` |

外层界限可能比内层更严格。签名、公钥、证书或算法标识变大时，需要测量完整真实对象，包括整条链、内外层签名、响应封装和编码膨胀；只测单一原语的输出长度不能完成容量验收。[签名编码][C3] [见证传输][C7] [v2 交付][C17]

### 12.2 接收方窗口的既有保证

当前 v2 接收方为单个不可变 route 计算保守规范镜像上界 `M + W × L`，在打开/创建数据库及调用权威之前检查不超过 `MAX_IMAGE`。其中 `M` 来自最大 metadata 行，`L` 来自最大 live 行加分隔符；当前实现按最大 8 KiB 应用帧和 36 字节加密开销计算，字节在规范 JSON 中以十六进制表示。[容量实现][C18] [容量契约][C25]

契约记录的最大宽度上下文为 `M = 19,355`、`L = 33,045`；`W = 507` 的保守界为 `16,773,170` 字节。它是本 profile 的充分准入条件，不是任意合法工作负载的精确最大窗口，也不是有效签名事件在最大窗口下的性能实测。任何格式、密钥长度、加密开销、上下文或镜像限制变化，都必须重新推导并测试该证书。

### 12.3 完整镜像与历史的实际增长

见证 `heads` 表只保存每个 namespace 的**最新完整镜像**；`commits` 保存每次 CAS 的 sequence、base digest、digest、token，**没有为每个历史提交保存一份完整 image 列**。因此不能把该实现描述为见证数据库永久保留所有完整历史镜像。[见证实现][C13]

不过，guarded transaction 的提交会重新构造并提交完整当前镜像。正常成功、处理过的业务拒绝以及完成了事务的 POLL/精确重试，都可能推进一次新的见证 CAS；它们不因“读操作”或“响应内容相同”而自动免除完整镜像成本。外层基础设施失败、事务回滚的情况要单独分析，不能声称每个到达网络接口的包都必然推进 head。[基础事务][C10] [网关处理][C6]

令第 `i` 次成功提交的规范镜像大小为 `S_i`，则完整镜像构造、摘要和传输的数据量至少随 `Σ S_i` 增长，行排序还增加相应处理成本；内存、SQLite 页和 WAL 的常数及峰值需实际测量。若业务日志每次增加固定大小、`S_i = Θ(i)`，则在达到硬容量限制之前，累计全镜像数据处理量为 `Θ(n²)`。这不意味着见证持久保存的完整镜像有 `Θ(n²)` 字节：按当前表结构，不计引擎页/WAL/备份等开销，当前镜像为 `O(S_n)`，固定大小提交元数据为 `O(n)`。

retention 删除的是接收方 live records，并更新 floor/root；这可以缩小其**后续当前规范镜像**。它不会同时清理发送方 archive/request map、网关请求历史、见证 commits，也不证明 SQLite 物理文件、WAL、备份或其他副本安全删除。现有容量契约明确排除这些总量，不能将接收方窗口有界推广为全系统容量有界。[接收方][C18] [容量契约][C25]

### 12.4 独立迁移交付与验收

交付新 profile 的全对象长度表、重新推导的接收方容量证书、最大合法对象的真实序列化向量，以及超过各边界时的确定拒绝。另列发送方、网关、见证历史、恢复暂存、进程内存、SQLite/WAL/备份的总量预算与保留策略。若需要性能结论，应按明确事务混合、并发度、日志长度和故障恢复场景取得基准；本文没有运行压力测试。

这些是已声明的工程与总体容量边界。本文不把它们重新编号为新漏洞，也不把容量模型推导当作吞吐或时延数据。

## 13. 最小可验收交付矩阵

下表是后续实现的验收定义，不表示下列迁移已经完成。

| 工作包 | 可以单独提交的成果 | 通过条件的最小证据 | 单独通过后仍不能宣称 |
|---|---|---|---|
| CR1-SIG | 版本化 profile、对象覆盖表、库适配与向量 | 实际对象的跨实现验证、明确接受集合、最大链/封装测试 | 已迁移登记、TLS 或旧数据 |
| CR1-ID | 可信身份映射与切换契约 | 撤销继承、祖先上限、旧新并行规则和恢复一致 | 根权威或全部路由在线迁移已被现有代码支持 |
| CR1-TLS | 明确运行时、协商和证书配置 | 真实协商记录、mTLS/名称/指纹检查、跨端点互操作 | 应用对象签名也已更换 |
| CR1-STORE | 密钥版本、envelope、再加密与密钥保留规则 | 明文状态保持、中断恢复、错键/错版本拒绝 | 已隐藏全部元数据或获得防回滚保证 |
| CR1-HASH | 按用途的摘要登记表与版本映射 | 原引用可解释、账户不重置、旧新格式一致 | 仅换摘要即可维持所有身份和证据 |
| CR1-DP | 机制/随机带/账本连续性清单 | 原随机带、结果、费用、lineage 与无退款规则保持 | 完整 DP 证明或真实隔离已完成 |
| CR1-WIT | 权威状态转移与 CAS 兼容契约 | 接受前后故障、重复、重启和实际独立持久化证据 | 仅凭签名即可获得独立不可回滚性 |
| CR1-REC | 显式版本转换与源/目标审计器 | 无费用复活、无重新抽样、撤销和幂等事实保持 | 所有旧版本自动兼容 |
| CR1-CAP | 帧/字段/镜像/总量预算与准入证书 | 真实最大对象、边界拒绝、恢复空间和所需基准 | 单接收方窗口等于全系统资源有界 |

**Crypto-R1 文档本身的完成条件**是上述清单与源码基线可追溯、实现事实与提议分离、各工作包边界和组合约束明确。实现阶段应使用新的证据目录，记录实际源码摘要、依赖与运行时，不能覆盖仓库历史报告，也不能用 v37/8a35b4b 的 manifest 验证修改后的源码。仓库的 `scripts/verify.py` 已提供隔离运行与新证据目录约定，可作为后续回归入口。[修复记录][C2] [验证脚本][C26]

## 14. 标准与实现参考

这些资料用于选择已有标准和安排迁移，不为 AgentSec 自动授予合规、实现正确性或部署保证。动态库文档需要在实施时固定版本及构建；标准勘误也需随具体实现记录。

| 编号 | 原始资料及日期 | 对 Crypto-R1 的用途与边界 |
|---|---|---|
| S1 | [NIST IR 8547，Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)，最终版 2026-10-27；此前草案为 2024-11-12 | 迁移规划与标准选择。其发布日期晚于本仓库命名中的 2026-10-25，不应混入历史实现事实；本文不据此给普通项目套用特定政府期限。 |
| S2 | [NIST CSWP 39upd1，Considerations for Achieving Crypto Agility](https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-crypto-agility/final)，原版 2025-12-19，更新版 2026-06-29 | 支持将迁移覆盖到协议、应用、软件、硬件及基础设施，并保持运行连续性；不是一个可直接导入的迁移协议。 |
| S3 | [FIPS 203 / ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)、[FIPS 204 / ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)，均发布于 2024-08-13 | 分别提供 KEM 和数字签名原语规范。页面另列勘误说明，实施时须记录采用版本；原语标准不等于应用授权、COSE 对象或数据库已兼容。 |
| S4 | [RFC 10024](https://www.rfc-editor.org/info/rfc10024/)，2026-08，Proposed Standard | TLS 1.3 的三种指定混合密钥协商机制；仅用于 CR1-TLS 的相应协商层。 |
| S5 | [RFC 9881](https://www.rfc-editor.org/info/rfc9881/)，2025-10，Proposed Standard | ML-DSA 在 X.509 证书、CRL 及相关密钥编码中的约定。证书生态、实际信任链与应用 pinning 仍需单独验收。 |
| S6 | [draft-ietf-tls-mldsa-06](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/)，修订日期 2026-09-11；本次查询页面为 RFC Editor Queue，拟定状态 Informational | TLS 1.3 使用 ML-DSA 的文档。在本文查询时仍显示为 Internet-Draft，不能写成已发布 RFC；实施时重新核实正式版本。 |
| S7 | [OpenSSL 3.5 发布公告](https://openssl-library.org/post/2025-04-08-openssl-35-final-release/)，2025-04-08；[3.5 SSL_CONF_cmd 配置文档](https://docs.openssl.org/3.5/man3/SSL_CONF_cmd/) | 原语、协商组与配置能力的官方资料。3.5 是功能参考版本，不是要求安装 3.5.0 的建议；部署应固定受维护版本和实际能力证据。 |
| S8 | [Python ssl 官方文档](https://docs.python.org/3/library/ssl.html)、[cryptography 官方安装文档](https://cryptography.io/en/latest/installation/)；动态文档 | 核对 Python TLS 与应用密码库的构建/链接边界。文档中较新版本支持的接口不能直接归因给当前仓库所用环境。 |
| S9 | [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html)，§5、§8 | 候选 ML-DSA-65 的长度和 COSE 编号，用于容量计算和版本保留，未启用。 |

现有代码自身还注明 RFC 8949（CBOR）、RFC 9052（COSE Sign1）和 RFC 9864（完全指定的算法标识），存储契约注明其算法与格式。后续 profile 应逐条引用所采用标准的具体版本、节和勘误，避免仅写“符合 COSE”或“支持后量子”而缺少可复现的接受集合。[签名与编码实现][C3] [存储契约][C21]

## 15. 固定源码索引

| 引用 | 固定提交中的路径 |
|---|---|
| C0 | [完整提交][C0] |
| C1 | [README.md][C1] |
| C2 | [docs/reviews/2026-10-25-resolution.md][C2] |
| C3 | [P/wire.py][C3] |
| C4 | [P/signed_ledger.py][C4] |
| C5 | [P/delegated_ledger.py][C5] |
| C6 | [P/public_gateway.py][C6] |
| C7 | [P/witness_transport.py][C7] |
| C8 | [P/delivery_transport.py][C8] |
| C9 | [P/public_gateway_transport.py][C9] |
| C10 | [P/ledger.py][C10] |
| C11 | [P/dp_ledger.py][C11] |
| C12 | [P/encrypted_ledger.py][C12] |
| C13 | [P/witnessed_ledger.py][C13] |
| C14 | [P/encrypted_mixed_ledger.py][C14] |
| C15 | [P/retention_sender.py][C15] |
| C16 | [P/retention_wire.py][C16] |
| C17 | [P/retention_delivery.py][C17] |
| C18 | [P/retention_recipient.py][C18] |
| C19 | [P/retention_archive.py][C19] |
| C20 | [P/requirements-crypto.txt][C20] |
| C21 | [P/storage_contract.json][C21] |
| C22 | [P/recovery_contract.json][C22] |
| C23 | [P/histogram_ledger.py][C23] |
| C24 | [P/contribution_ingestion.py][C24] |
| C25 | [P/retention_capacity_contract.json][C25] |
| C26 | [scripts/verify.py][C26] |

[C0]: https://github.com/StephCpa/AgentSec/commit/f051ae2d747c595515552d28b57ab150076129c1
[C1]: https://github.com/StephCpa/AgentSec/blob/f051ae2d747c595515552d28b57ab150076129c1/README.md
[C2]: https://github.com/StephCpa/AgentSec/blob/f051ae2d747c595515552d28b57ab150076129c1/docs/reviews/2026-10-25-resolution.md
[C3]: https://github.com/StephCpa/AgentSec/blob/f051ae2d747c595515552d28b57ab150076129c1/outputs/agent-cryptography-design-20261025/prototype/wire.py
[C4]: https://github.com/StephCpa/AgentSec/blob/f051ae2d747c595515552d28b57ab150076129c1/outputs/agent-cryptography-design-20261025/prototype/signed_ledger.py
[C5]: https://github.com/StephCpa/AgentSec/blob/f051ae2d747c595515552d28b57ab150076129c1/outputs/agent-cryptography-design-20261025/prototype/delegated_ledger.py
[C6]: https://github.com/StephCpa/AgentSec/blob/f051ae2d747c595515552d28b57ab150076129c1/outputs/agent-cryptography-design-20261025/prototype/public_gateway.py
[C7]: https://github.com/StephCpa/AgentSec/blob/f051ae2d747c595515552d28b57ab150076129c1/outputs/agent-cryptography-design-20261025/prototype/witness_transport.py
[C8]: https://github.com/StephCpa/AgentSec/blob/f051ae2d747c595515552d28b57ab150076129c1/outputs/agent-cryptography-design-20261025/prototype/delivery_transport.py
[C9]: https://github.com/StephCpa/AgentSec/blob/f051ae2d747c595515552d28b57ab150076129c1/outputs/agent-cryptography-design-20261025/prototype/public_gateway_transport.py
[C10]: https://github.com/StephCpa/AgentSec/blob/f051ae2d747c595515552d28b57ab150076129c1/outputs/agent-cryptography-design-20261025/prototype/ledger.py
[C11]: https://github.com/StephCpa/AgentSec/blob/f051ae2d747c595515552d28b57ab150076129c1/outputs/agent-cryptography-design-20261025/prototype/dp_ledger.py
[C12]: https://github.com/StephCpa/AgentSec/blob/f051ae2d747c595515552d28b57ab150076129c1/outputs/agent-cryptography-design-20261025/prototype/encrypted_ledger.py
[C13]: https://github.com/StephCpa/AgentSec/blob/f051ae2d747c595515552d28b57ab150076129c1/outputs/agent-cryptography-design-20261025/prototype/witnessed_ledger.py
[C14]: https://github.com/StephCpa/AgentSec/blob/f051ae2d747c595515552d28b57ab150076129c1/outputs/agent-cryptography-design-20261025/prototype/encrypted_mixed_ledger.py
[C15]: https://github.com/StephCpa/AgentSec/blob/f051ae2d747c595515552d28b57ab150076129c1/outputs/agent-cryptography-design-20261025/prototype/retention_sender.py
[C16]: https://github.com/StephCpa/AgentSec/blob/f051ae2d747c595515552d28b57ab150076129c1/outputs/agent-cryptography-design-20261025/prototype/retention_wire.py
[C17]: https://github.com/StephCpa/AgentSec/blob/f051ae2d747c595515552d28b57ab150076129c1/outputs/agent-cryptography-design-20261025/prototype/retention_delivery.py
[C18]: https://github.com/StephCpa/AgentSec/blob/f051ae2d747c595515552d28b57ab150076129c1/outputs/agent-cryptography-design-20261025/prototype/retention_recipient.py
[C19]: https://github.com/StephCpa/AgentSec/blob/f051ae2d747c595515552d28b57ab150076129c1/outputs/agent-cryptography-design-20261025/prototype/retention_archive.py
[C20]: https://github.com/StephCpa/AgentSec/blob/f051ae2d747c595515552d28b57ab150076129c1/outputs/agent-cryptography-design-20261025/prototype/requirements-crypto.txt
[C21]: https://github.com/StephCpa/AgentSec/blob/f051ae2d747c595515552d28b57ab150076129c1/outputs/agent-cryptography-design-20261025/prototype/storage_contract.json
[C22]: https://github.com/StephCpa/AgentSec/blob/f051ae2d747c595515552d28b57ab150076129c1/outputs/agent-cryptography-design-20261025/prototype/recovery_contract.json
[C23]: https://github.com/StephCpa/AgentSec/blob/f051ae2d747c595515552d28b57ab150076129c1/outputs/agent-cryptography-design-20261025/prototype/histogram_ledger.py
[C24]: https://github.com/StephCpa/AgentSec/blob/f051ae2d747c595515552d28b57ab150076129c1/outputs/agent-cryptography-design-20261025/prototype/contribution_ingestion.py
[C25]: https://github.com/StephCpa/AgentSec/blob/f051ae2d747c595515552d28b57ab150076129c1/outputs/agent-cryptography-design-20261025/prototype/retention_capacity_contract.json
[C26]: https://github.com/StephCpa/AgentSec/blob/f051ae2d747c595515552d28b57ab150076129c1/scripts/verify.py
