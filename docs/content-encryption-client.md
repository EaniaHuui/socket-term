# 终端内容加密（PSK）— 客户端实现说明

> 给 **macOS 客户端对话** 用：只覆盖「应用层终端加密」这一块，不涉及其它 UI 改造。  
> 对照实现：`web/index.html`、`center/internal/contentcrypto`、`center/internal/server/security.go`、`docs/content-encryption.md`。

---

## 1. 产品规则（必须遵守）

1. **默认关闭**。全新部署 / 第一次登录 **只需要用户名 + 密码**，不要强制填 PSK。
2. **管理员在登录后的「安全」入口里生成/轮换/关闭** PSK，不是写死在环境变量、也不是找开发者要密钥。
3. 生成后 **只展示一次** 明文 PSK，提示复制；之后接口 **再也不会返回明文 PSK**。
4. 开启后：`health` / `login` 返回 `content_encryption: "psk"`，登录页才显示 PSK 输入框；开终端时 WebSocket 帧必须加密。
5. PSK 与登录密码、`SOCKET_TERM_MASTER_KEY` 都不同：
   - 登录密码：账号认证
   - Master key：中心落库加密主机 SSH 凭据
   - **内容 PSK**：终端 WebSocket 载荷二次加密（防 TLS 被中间设备拆开后直接读终端内容）
6. **Center 进程仍会解密后再转 SSH**，不是对主机的端到端零知识。
7. 断线 **不要自动重连**（既有产品决定，与加密无关但客户端仍需遵守）。

---

## 2. 服务端状态从哪读

### `GET /api/v1/health`（可未登录）

```json
{
  "status": "ok",
  "content_encryption": "off"
}
```

或：

```json
{
  "status": "ok",
  "content_encryption": "psk"
}
```

### `POST /api/v1/auth/login` 成功响应额外字段

```json
{
  "token": "...",
  "user": { "id": 1, "username": "admin", "is_admin": true },
  "content_encryption": "off"
}
```

客户端应用：

- `content_encryption === "off"` → 不显示 PSK 框，终端发 **明文 JSON** 帧  
- `content_encryption === "psk"` → 必须已有 PSK（登录时输入或本地已存），终端发 **加密信封** 帧  

---

## 3. 管理 API（仅 admin）

鉴权：`Authorization: Bearer <token>`

| 方法 | 路径 | 说明 |
|------|------|------|
| `GET` | `/api/v1/security/content-encryption` | 当前是否开启；**不返回 PSK** |
| `POST` | `/api/v1/security/content-encryption/generate` | 生成或轮换；响应里 **一次性** 带 `psk` |
| `POST` | `/api/v1/security/content-encryption/disable` | 关闭加密 |

### GET 响应示例

```json
{
  "enabled": false,
  "content_encryption": "off"
}
```

### generate 响应示例（唯一能拿到明文 PSK 的接口）

```json
{
  "enabled": true,
  "content_encryption": "psk",
  "psk": "xxxxxxxx",
  "warning": "Copy this PSK now. It will not be shown again. ..."
}
```

### disable 响应示例

```json
{
  "enabled": false,
  "content_encryption": "off"
}
```

非 admin 调用 generate/disable → `403`。

---

## 4. 终端 WebSocket 协议

URL（与加密无关）：

```text
wss://<center>/api/v1/terminal?token=<token>&host_id=<id>
```

### 4.1 明文模式（`content_encryption=off`）

发送：

```json
{"type":"input","data":"..."}
{"type":"resize","rows":40,"cols":120}
```

接收：

```json
{"type":"output","data":"..."}
{"type":"error","message":"..."}
{"type":"exit"}
```

### 4.2 加密模式（`content_encryption=psk`）

**每一个** 文本帧都是信封（双向）：

```json
{"e":1,"n":"<base64 nonce>","c":"<base64 ciphertext>"}
```

- 算法：**AES-256-GCM**
- Nonce：12 字节随机，`n` 为 **标准 Base64**
- `c` 为 ciphertext+tag 的 **标准 Base64**
- 明文 = 上面 4.1 的 JSON 字符串（UTF-8）

**密钥派生（必须与服务端一致）：**

```text
key = SHA-256( "socket-term-content-v1" || 0x00 || psk_utf8 )
```

即：ASCII 标签 `socket-term-content-v1` + **一个 0 字节** + PSK 的 UTF-8 字节，再 SHA-256，得到 32 字节 AES key。

Go 参考：`center/internal/contentcrypto/box.go`  
Web 参考：`web/index.html` 里 `deriveContentKey` / `sealContentJSON` / `openContentJSON`。

服务器在 `psk` 模式下若收到明文帧 → 报错（`content decrypt` / plaintext not allowed）。

---

## 5. macOS 客户端 UI 建议（最小集）

### 5.1 登录

1. 打开登录页前（或提交前）请求 `GET /health`。  
2. 仅当 `content_encryption === "psk"` 时显示 **「内容 PSK」** 输入框。  
3. `off` 时 **不要** 显示 PSK，也 **不要** 要求用户找密钥。  
4. 登录成功后：
   - 若 `psk`：用输入的 PSK 派生 `contentKey`，校验非空；可把 PSK 放进 Keychain / session 存储（**不要**默认永久存明文到日志）。  
   - 若 `off`：`contentKey = nil`，终端走明文帧。

### 5.2 管理员「安全」页/弹窗（仅 `user.is_admin`）

- 状态：已关闭 / 已开启（可用 `GET .../content-encryption`）。  
- 按钮：
  - 关闭时：**生成并开启**
  - 开启时：**轮换 PSK**、**关闭加密**
- generate 成功：大号展示 `psk`，**复制**按钮，文案强调「只显示一次」。  
- **文案建议（详细但中性，避免点名「公司 HTTPS 解密」）：**

> 在常规 HTTPS 传输之外，为终端会话再加一层保护。适合希望终端内容尽量少被中间环节直接读到的场景。默认关闭，首次登录不需要额外密钥；开启后，打开终端需填写管理员生成的 PSK，请通过可信渠道分享给需要的同事，并妥善保存。

- 确认框示例：
  - 生成：`将生成新的内容 PSK，并立即生效。旧 PSK 将失效，所有客户端需使用新密钥。继续？`
  - 关闭：`关闭终端内容加密？之后终端将仅依赖 HTTPS 传输保护。`

### 5.3 终端会话

发送前：若当前为 psk 模式 → 先 `seal` 再 `ws.send`。  
接收时：若是 `{e:1,n,c}` → 解密再按 `type` 处理；解密失败给明确错误（密钥错误/未配置）。  
`psk` 模式但本地无 key → 禁止连接并提示去登录页填写 PSK。

---

## 6. 验收清单（加密专项）

| # | 场景 | 期望 |
|---|------|------|
| 1 | 新部署，加密 off | 登录无 PSK 框；可开终端 |
| 2 | admin 生成 PSK | 返回一次明文；health 变 `psk` |
| 3 | 重新打开登录页 | 出现 PSK 输入框 |
| 4 | 不填 PSK 登录后开终端 | 失败或无法解密/被拒 |
| 5 | 填正确 PSK | 终端正常；抓包（TLS 已拆时）应看不到明文 JSON 命令 |
| 6 | 轮换 PSK | 旧 PSK 失效 |
| 7 | 关闭加密 | 登录无 PSK 框；明文帧恢复 |
| 8 | 非 admin | 无安全入口；generate 403 |

---

## 7. 不要做的事

- 不要在登录接口里下发 PSK（会抵消「防中间读内容」的意义）。  
- 不要把真实 PSK 写进仓库、README、Issue。  
- 不要默认把 PSK 写进可同步的明文配置文件。  
- 不要承诺「中心服务器也看不到终端内容」。

---

## 8. 相关文件（服务端已实现）

| 文件 | 作用 |
|------|------|
| `center/internal/contentcrypto/box.go` | AES-GCM 信封 |
| `center/internal/server/security.go` | 管理 API + 从 DB 加载 |
| `center/internal/server/terminal_ws.go` | 终端帧加解密 |
| `center/internal/store/store.go` | `settings.content_psk_sealed` |
| `web/index.html` | 登录显隐 PSK、安全弹窗、Web Crypto |
| `docs/content-encryption.md` | 运维/协议总览 |

---

## 9. 给 macOS 对话的一句话任务

```text
按 docs/content-encryption-client.md 实现 macOS 客户端的内容加密：
默认关闭、登录页按 health 显隐 PSK、admin 安全页生成/轮换/关闭、
终端 WS 在 psk 模式下使用与 Go 一致的 AES-GCM 信封。
不要自动重连；不要提交真实密钥。
```
