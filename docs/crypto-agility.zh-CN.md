# Crypto-R1：签名配置与可验证的单向封存

后续：[Crypto-R2 实验与复现](crypto-r2.zh-CN.md) 单独实现 PGW2。本页描述的 R1 选择器、字节和存储契约继续有效。

**决策：** 保持 v1 的签名字节、旧库和网络帧不变。为新建的实验部署增加显式配置与单向封存，验证“历史可核对”和“现在能执行”两种不同的权限。R1 仅实现这个边界；ML-DSA-65 属于禁用的候选项。此编号与轨迹验证研究的 R1 无关。

- [九类依赖、状态连续性和迁移验收条件](crypto-assumptions.zh-CN.md)固定在基线 [f051ae2](https://github.com/StephCpa/AgentSec/commit/f051ae2d747c595515552d28b57ab150076129c1)。
- [配置代码](../outputs/agent-cryptography-design-20261025/prototype/crypto_profiles.py)、[机器可读快照](../outputs/agent-cryptography-design-20261025/prototype/crypto_profiles.json)、[签名入口](../outputs/agent-cryptography-design-20261025/prototype/wire.py)、[可封存网关](../outputs/agent-cryptography-design-20261025/prototype/profiled_gateway.py)。
- [专项回归](../tests/test_crypto_profiles.py)、[长度实验](../tests/test_crypto_capacity.py)、[本地运行记录与变更源码摘要](crypto-r1-results.json)。

## 1. 由谁选择什么

| 层 | 决定者和可信输入 | R1 的接受集合 |
|---|---|---|
| 签名配置 | 部署者选用编译进代码的配置 ID；数据库记录与 vault 的部署 ID 同时匹配 | 仅 `agentsec-ed25519-v1`，不能接受候选、缺省、任意配置对象或未登记 ID |
| 对象用途 | 调用点固定的上下文和逻辑角色 | v1 的 26 个上下文与 7 类签名方；业务权限仍由登记、有效期、授权链、路由或证书决定 |
| 消息 | 可信代码选择的验签路径、已登记公钥、严格解析的受保护头 | 单次 v1 验证；不按报文试探其他配置，不在失败后降级 |
| 操作权限 | 同一见证命名空间内的当前权威镜像 | 新网关的 `ACTIVE` 可在线处理；`HISTORY_ONLY` 仅允许本地诊断、恢复和审计，拒绝业务事务与缓存重试 |
| 历史事实 | 通过审计的已封存镜像中同一行的原始请求和响应 | 仅返回摘要及锚点；无请求级历史模式开关，无新签名、授权或结果内容 |

配置 ID、业务对象的 `profile` 字段、密钥 ID、存储标识、retention 路由 epoch、见证序号和本地策略 epoch 各有语义，不能互相代用。原有 v1 对象没有新增签名字段；也不声称它们已签入 R1 的策略 epoch。策略绑定来自数据库和见证，而非持有一份 v1 签名。

### 1.1 签名与编码

| ID | COSE alg | 公钥 / 签名字节 | 接受规则 |
|---|---:|---:|---|
| `agentsec-ed25519-v1` | −19 | 32 / 64 | 使用已有 Ed25519 库；[RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html) |
| `agentsec-mldsa65-v2` | −49 | 1,952 / 3,309 | 只登记容量参数；配置加载、在线签名与验签均未开启；[RFC 9964 §5 表1、§8.1.1.2](https://www.rfc-editor.org/rfc/rfc9964.html) |

两个 ID 和 suite 名均为项目内标识。候选的 v2 名称只是预留值，不能据此编码、协商或创建新库。JSON 由代码导出，仅用于检查与互操作；不作为运行时配置输入。增加编号或翻转 JSON 中的布尔值不会安装新算法。

v1 固定为 COSE Sign1 的 tag 18，受保护头恰为 `{1: -19, 4: kid}`，未保护头为空，kid 为 1–32 字节。签名输入由受限确定性 CBOR 编码：

```text
external_aad = CBOR(["agent-action-system", 1, object_type, "Ed25519-SHA256-CBOR-v1"])
Sig_structure = CBOR(["Signature1", protected_bstr, external_aad, payload_bstr])
```

业务签名走 `sign_for_role`，会检查上下文、角色、kid 和载荷编码；`verify_for_role` 检查上下文与角色后验签。旧 `sign1` 仍是持有私钥的可信底层构造器，负例用它生成非法域和非规范载荷；不暴露给 Agent。所有 `verify_sign1` 调用均拒绝未登记的上下文，包括测试域 `Receipt`。`inspect_sign1` 仅供有界语法读取，不能把它的返回值当作验签结论。

### 1.2 对象用途和密钥归属

| 角色 | 上下文数 | 密钥来源与附加检查 |
|---|---:|---|
| root | 2 | Grant / MixedGrant；根权威固定的签发者，登记角色为 root |
| instance | 4 | 两类 Delegation、两类 ActionProof；核对上级主体或动作 actor、kid、挑战和有效性 |
| principal | 1 | 网关请求；主体登记、证书、域、权限。没有授权链根密钥的隐含权限 |
| gateway | 1 | 网关响应；固定的服务器公钥与 kid、请求摘要和部署 |
| witness | 1 | 见证响应；客户端指定的见证公钥、kid、请求绑定和挑战 |
| sender | 10 | count/mixed 交付及终止，retention 查询、提议、尝试和交付对象；固定路由的发送端 |
| receiver | 7 | 对应确认、最终事实、检查点及交付回执；固定路由的接收端 |

角色表示本次签名所使用的信任来源。字节串本身没有角色；本轮没有增加跨租户、跨密钥库的唯一性假设，也没有借逻辑角色给主体增加权限。离线轨迹适配器仍按其原有配置选择公钥和对象名，经公共验签入口检查上下文。

## 2. 封存协议

### 2.1 初始化与版本隔离

新实例选择 `ProfiledGatewayLedger`，连接 mTLS 见证时选择 `TLSProfiledGatewayLedger`。它们分别使用独立的 `witnessed-public-gateway-crypto-r1`、`mtls-public-gateway-crypto-r1` 标识。创建、重开与恢复都需要关键字参数 `crypto_profile=V1.profile_id`。新建时，单行 `crypto_policy` 在首次见证初始化前写入镜像。正常重开时，缺少表、结构或身份不符、未知状态均不能补默认值。恢复副本在取得有效锚点前不能执行业务。

| 当前状态 | 接受业务请求 | 已提交请求的精确重试 | 历史接口 | 合法管理动作 |
|---|---|---|---|---|
| epoch 1 / ACTIVE | 延用原权限和拒绝语义 | 重新认证后可返回原始响应 | 拒绝 | 满足静止条件后可封存 |
| epoch 2 / HISTORY_ONLY | 在业务处理前拒绝 | 拒绝，不能取回缓存响应 | 只核对已记账原件 | 从权威镜像恢复同一状态；无反向转换 |
| 镜像与见证不一致 | 拒绝 | 拒绝 | 拒绝 | 查明权威状态，按原命名空间恢复 |

旧 `PublicGatewayLedger` 的存储契约保持独立。旧库不能由新类直接打开，新库也不能以旧类打开。这个选择只适用于新的合成实验，**禁止用另建空库代替同一人群的迁移**。现存部署没有自动获得封存能力。

### 2.2 状态转换和并发顺序

`seal_for_history()` 是离线管理操作，不是新的公开方法。协调者先在外部暂停新准入并等待请求和网络传输结束。随后：

1. 开启独立的 SQLite 写事务，检查存储标识、配置与见证 head。运行完整审计后再观察时钟；时钟正常推进不会被当作镜像差异。
2. 检查未发布的作业、状态为 QUEUED/READY 的发件箱和目标超过已确认退役前缀的提议。任一存在则拒绝，原账本继续可用。接收端已经发 ACK 但发送端未完成持久确认，仍算未完成。
3. 观察时钟、写入唯一后继状态，利用原见证 CAS 按旧序号与摘要提交全部镜像，核对回执，更新本地锚点并提交。管理操作失败时不接管普通业务的拒绝记账路径。
4. 此后事务入口先验明锚点再核对模式，早于时钟写入、请求身份查找和业务响应签发。历史读取只做读事务，限定帧长，检查权威状态、完整审计和同一行逐字节匹配，返回前复核 head。

在见证保持线性一致、不可回滚、单一可信命名空间的假设下，同一旧 head 的两个不同后继不能都被接受。若在线请求先提交，封存必须基于新镜像重新检查；若封存先提交，已执行到提交点的另一副本发生 CAS 冲突，不能对外确认成功。测试使用独立副本控制这一先后顺序。封存不会收回已发出的字节，也不能保证此前已提交的网络响应不会延迟到达。普通服务在检测到已封存状态时抛出内部拒绝，原 TLS 服务可关闭连接；这不是对外错误观察等价性的证明。

| 中断点 | 必须遵守的恢复规则 |
|---|---|
| 见证接受前，本地事务失败 | 尚未发生权威转换；确认 head 后才能继续 |
| 请求发出但是否被接受未知 | 不根据异常判断结果，查询原见证，不新建命名空间 |
| 见证已经接受，本地提交前中断 | 旧副本因锚点过时被阻塞；恢复后是 HISTORY_ONLY |
| 见证不可用或本地状态不一致 | 历史核对也停止；本地副本无权自证最新 |

### 2.3 历史验证的精确含义

`historical_evidence(request_wire, response_wire)` 要求调用者已经持有两份原件。它返回的 `HistoricalEvidence` 包含 deployment、配置 ID、封存 epoch、见证序号、镜像摘要和请求/响应 SHA-256。仅表示该对字节存在于指定的、通过审计的权威快照中。一次有签名却未写入日志的拒绝（sequence 0）不能入选；已持久化的拒绝是历史发生过的拒绝，不能因此推导出成功。撤销密钥不抹去旧事实。

返回对象是进程内审计结果，不可独立转交验证，也不含可执行的业务载荷。历史读会用到原有信任材料和解密能力，且需扫描完整账本。参考实现不提供公开的历史查询服务、长期时间戳、销毁密钥后的验证或生产级密钥托管。封存约束的是该网关的业务事务，不能替代所有外部密钥持有者的停签、独立接收端的关闭或对见证协议本身的迁移。

## 3. R2 的第一个工程约束：帧预算

实验从真实挑战、动作、凭证链、证明、外层请求走到网关记账和审计。每种长度使用独立合成数据，采用 count 动作、短身份名、现有目录及固定策略。表中 v1 数值是完整的 Sign1 请求长度，不含 PGW1 的 8 字节传输头，**不是所有字段取最大长度的上界**。

| 凭证数 n | 签名数 n+2 | v1 实测字节 | 若每个签名位置单独使用 ML-DSA-65，仅签名字节 |
|---:|---:|---:|---:|
| 2 | 4 | 2,258 | 13,236 |
| 3 | 5 | 2,931 | 16,545 |
| 8 | 10 | 6,296 | 33,090 |

签名数包含 n 份凭证、1 份动作证明、1 份外层请求。最后一列仅为 `(n+2) × 3309`，未包含凭证内容、CBOR 头、密钥或其他协议字段；未进行 ML-DSA 实际签发。由此即可排除“保留所有内联位置和现有 8,192 字节外层限制，逐个换签”的方案。内层凭证链 65,536 字节限额不能扩大外层帧。

R2 先比较两种独立版本的传输合同：给完整对象设置重新推导的严格上限；或把经验证的凭证链作为不可变对象登记，按内容引用且每次重查祖先有效性和撤销。后一种方案需额外定义可用性、身份作用域、引用的观察泄漏、回收及恢复成本。在两种方案中都要同时重算接收端窗口、见证镜像、解密字段和历史留存的上限；不得直接全局调大常量或复用 v1 的容量证书。更换签名字节还会改变凭证摘要及其上限账户名称，R3 必须给出账户和撤销连续性规则，R4 才能执行旧库转换。

## 4. 复现与证据边界

从根目录安装仓库依赖，使用尚不存在的输出目录：

```sh
python -m unittest discover -s tests -p 'test_crypto_*.py' -v
python tests/test_crypto_capacity.py
python scripts/verify.py --models --output /tmp/agentsec-crypto-r1-new
```

本地使用 Python 3.12.16、cryptography 50.0.0。共享签名路径先通过原 30 个入口、原有审核回归和 7 个模型；新增独立网关和测试后，用相同源码摘要的共享路径再跑网关、签名账本和完整 unittest 发现（31 项，含新增 16 项）。详见 [分轮记录](crypto-r1-results.json)。这些不是生产安全证明，也不是 Python 3.9 固定依赖的本地通过声明。

补充检查将共享源码补丁应用到 [研究 PR #23 的 e586645](https://github.com/StephCpa/AgentSec/commit/e5866454dfc301e2f086e72417a0aa1fc4cbae9c)，运行其 Node 互操作、公开失败边界和统一生命周期三个模块。该分支的 Node 比较器另以相同载荷交叉核验 26 个签名、26 个同域验证和 650 个跨域拒绝。比较对象是原有 v1 字节与域隔离，未验证该分支的所有模型、Node 的域登记策略或完整授权语义。下列补充脚本只适用于有该分支 `wire_interop.py` 与 Node 实现的副本，在其 prototype 目录运行：

```python
from wire_interop import run, encode, KEY, PUB, KID, DER
from crypto_profiles import OBJECT_ROLES
from wire import sign_for_role
import json
cases = []
def add(op, identity, accepted, **parameters):
    cases.append(dict(group='r1',id=identity,expected=accepted, input=dict(op=op,**parameters)))
for domain, role in OBJECT_ROLES.items():
    payload = encode({'intent':'AgentSec / Crypto-R1', 'counter':2**53+1})
    raw = sign_for_role(payload, KID, KEY, domain, role=role)
    add('sign', 'sign:'+domain, True, payload=payload.hex(), kid=KID.hex(), private_der=DER.hex(),object_type=domain)
    for target in OBJECT_ROLES:
        add('verify',domain+':'+target,domain==target,object_type=target,raw=raw.hex(),public_key=PUB.hex())
result, rows = run(cases)
print(json.dumps(result, indent=2))
assert result['passed'] and result['cases']==702
```
