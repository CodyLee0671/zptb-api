# zptb-api — ZPTB 共享后端

一个 Cloudflare Worker，给三个静态网站共用一个数据库：

| 网站 | 用途 |
| --- | --- |
| zptb-warehouse | 仓库盘点 + 查货 / 入库 |
| zptb-suit | 西装定制 |
| zptb-cai-gou | 采购 |

三个网站本身保持静态不变，只改 JS：登录后把数据同步到这里。
照片存在 R2，文字数据存在 D1。全部免费额度内，预期 $0/月。

## 架构

```
三个静态站 (workers.dev) ──fetch()──▶ zptb-api.1316668677.workers.dev
                                          │  D1 绑定 DB  → zptb-shared (APAC)
                                          └  R2 绑定 PHOTOS → zptbphotos (私有)
```

- **离线优先**：各站继续用本地 localStorage/IndexedDB 做本机数据源；
  有网时把改动 push 上来，再 pull 别人改动。没网也能照常填，联网后同步。
- **冲突**：最后写入获胜（last-write-wins），以服务端打的时间戳为准。
  就几个人、编辑基本是顺序发生的，字段级合并现在是过度设计。
- **删除**：用墓碑（`deleted=1`）而不是真删，删除才能同步到其他设备。
- **数据不按人隔离**：全厂共用一份数据。权限控制的是“谁能看/改哪个
  网站的功能”，不是“谁能看哪几行”。
- **照片私有**：R2 桶保持私有（Public Access Disabled），看照片必须登录
  且有对应网站的 view 权限，由 Worker 校验后返回。

## 部署步骤（给 Pax / 父 agent）

资源已存在（2026-12-03 已验证）：

- D1 数据库 `zptb-shared`，id `400fb696-67aa-479c-a3c8-be95b2411847`，主区 APAC
- R2 桶 `zptbphotos`（注意：没有横杠），Standard，私有

1. 建 GitHub 仓库 `CodyLee0671/zptb-api`，把本项目推上去
   （`wrangler.toml`、`schema.sql`、`src/index.js`、`README.md`）。
2. Cloudflare 后台 → Workers & Pages → Create → Connect to Git →
   选 `zptb-api` 仓库 → 部署。构建会自动读仓库里的 `wrangler.toml`
   （含 D1/R2 绑定）。不需要 build 命令。
3. 建表（只需一次）：
   ```bash
   npx wrangler d1 execute zptb-shared --remote --file=./schema.sql
   ```
4. 建第一个管理员账号（李雨洋本人），见下节。
5. 验证：`curl https://zptb-api.1316668677.workers.dev/api/health`
   应返回 `{"ok":true}`。

## 第一个管理员账号（李雨洋）怎么建

账号不在代码里、不在 git 里，只存在 D1 的 `users` 表。先算密码哈希
（和 Worker 里完全相同的参数：PBKDF2-SHA-256，100000 次，32 字节）：

```bash
node -e "const c=require('node:crypto');const s=c.randomBytes(16);const h=c.pbkdf2Sync(process.argv[1],s,100000,32,'sha256');console.log(JSON.stringify({salt:s.toString('base64'),hash:h.toString('base64')}))" '这里填她选的密码'
```

把输出的 `salt` 和 `hash` 填进下面这条 SQL，存为 `seed-admin.sql`
（用户名建议 `cody`，她也可以另选；`id` 用下面命令生成一个）：

```bash
node -e "console.log(require('node:crypto').randomUUID())"
```

```sql
INSERT INTO users (id, username, password_hash, salt, role, permissions, disabled, created_at)
VALUES ('<上面生成的UUID>', 'cody', '<hash>', '<salt>', 'admin',
  '{"warehouse":{"view":true,"edit":true,"check":true,"manage":true},"suit":{"view":true,"edit":true,"delete":true},"procurement":{"view":true,"edit":true},"admin":{"users":true}}',
  0, 1796256000000);
```

```bash
npx wrangler d1 execute zptb-shared --remote --file=./seed-admin.sql
```

之后所有账号都由李雨洋在工作台的“用户管理”里建，不再用 SQL。
密码最短 6 位。token 有效期 30 天。

## 角色和使用者

| 人 | 角色 | 说明 |
| --- | --- | --- |
| 李雨洋 | admin（唯一管理员） | 管账号、看所有数据 |
| 程序员 | staff | 三个网站都能用，看和改共享数据 |
| 老板（她爸爸） | staff | 同上 |
| 国内外文员 | staff | 同上（可能有好几个人，随时加） |
| 采购 | staff | 同上 |

角色在建号时选，之后可以改（见管理接口）。安全规则：
**不能停用或降级最后一个管理员**（至少留一个 admin），接口里有检查；
管理员也不能停用/降级自己。

## 权限模型（users.permissions，JSON）

```json
{
  "warehouse":   { "view": true, "edit": true, "check": false, "manage": false },
  "suit":        { "view": true, "edit": true, "delete": false },
  "procurement": { "view": true, "edit": true },
  "admin":       { "users": false }
}
```

含义：

| 权限 | 意思 |
| --- | --- |
| `view` | 能打开这个网站、看数据 |
| `edit` | 能新建和改数据 |
| `check` | 仓库的查货 / 一键入库 |
| `delete` | 西装的删单 / 删除全部订单 |
| `manage` | 进设置：改分类、导入、删数据 |
| `admin.users` | 管账号和权限（管理接口也要求 role=admin） |

默认值：

- **admin**：全部为 `true`。
- **staff**：`view` + `edit` 为 `true`，`check` / `delete` / `manage` /
  `admin.users` 为 `false`。李雨洋建号时可以逐项改。

**权限在服务端每个业务接口上都校验，没权限返回 403**——不能只靠
前端隐藏按钮。`GET /api/auth/me` 会返回当前用户的 permissions，
前端按它隐藏/禁用没权限的功能。

角色改了、权限改了、账号停用了，立即生效（每次请求都重读用户行，
已发出的 token 也一样）。停用账号会立刻删掉该用户全部会话。

## 登录流程（SSO，经工作台）

管理登录和管账号的界面放在 **ZPTB 工作台**（zptb-hub）里，
不放在三个网站里。三个网站本身没有登录页。

```
1. 打开某网站，本机 localStorage 没有 token
        → 跳回工作台登录页 ?next=<本站地址>
2. 工作台登录：POST /api/auth/login → token 存在工作台本机
   调 GET /api/auth/me 拿权限，只显示该用户有 view 权限的网站卡片
   （管理员多一个“用户管理”入口）
3. 有 ?next= 时，工作台调 POST /api/auth/code 拿一次性 code（5 分钟有效）
        → 跳回 next 地址，带上 ?code=...
4. 本站启动时看到 ?code=：POST /api/auth/exchange {code} 换正式 token
   存到本站 localStorage，再把 code 从地址栏去掉
   （history.replaceState，不刷新）
5. 之后本站每次调 API 都带 Authorization: Bearer <token>
```

三个网站要接的改动（前端后续任务，不在本项目里）：

- 启动时：无 token → 跳工作台登录 `?next=`；有 `?code=` → 调 exchange
  换 token；换失败 → 回工作台登录。
- 同步：打开应用时、每次保存后（防抖 ~2 秒）、网络恢复时、手动“同步”
  按钮（显示上次同步时间和待同步条数）。
  - Push：`POST /api/sync/push`，body 是本地 `updated_at > last_sync` 的行。
  - Pull：`GET /api/sync/pull?since=<last_sync>`，保存服务端返回的
    `server_time` 作为新的 `last_sync`。
  - 首次接入：把本机现有数据全量 push 一次（对服务端来说都是新行）。
- 照片：上传 `POST /api/photos`（带 `X-Photo-Site` 和 `X-Photo-Id`
  头，body 是图片原字节）；查看 `GET /api/photos/<key>?site=<站名>`。
  照片先压缩再传（沿用各站现有逻辑），离线时留在本机排队。
- 工作台：登录页、按 view 权限过滤卡片、管理员的“用户管理”入口
  （调 admin 接口：建号、改角色/权限/密码、停用/启用）。

## API 契约

基地址：`https://zptb-api.1316668677.workers.dev`

CORS：允许
`https://zptb-warehouse.1316668677.workers.dev`、
`https://zptb-suit.1316668677.workers.dev`、
`https://zptb-cai-gou.1316668677.workers.dev`、
`https://zptb-hub.1316668677.workers.dev`；
允许 `Authorization`、`Content-Type`、`X-Photo-Id`、`X-Photo-Site`；
处理 OPTIONS 预检。每个响应都带 CORS 头。

除 `/api/health` 和 `/api/auth/login`、`/api/auth/exchange` 外，
所有接口都要 `Authorization: Bearer <token>`，无效返回 401 JSON。
没权限返回 403 JSON。错误体一律 `{"error": "<code>"}`。

| 方法与路径 | 权限 | 请求 / 响应 |
| --- | --- | --- |
| `GET /api/health` | 无 | → `{ok:true}` |
| `POST /api/auth/login` | 无 | `{username,password}` → `{token, user:{id,username,role,permissions}}`；错了返回 401 `invalid_credentials`（不区分是账号错、停用还是密码错） |
| `POST /api/auth/logout` | 登录 | → `{ok:true}`，删掉本次会话 |
| `GET /api/auth/me` | 登录 | → `{user:{id,username,role,disabled,permissions,created_at}}` |
| `POST /api/auth/code` | 登录 | → `{code, expires_at}`；5 分钟有效，一次性，每人同时只留一个 |
| `POST /api/auth/exchange` | 无（凭 code） | `{code}` → `{token, user}`；code 用过/过期返回 401 |
| `POST /api/sync/push` | 按每条改动校验（见下） | `{changes:[{table,id,data,deleted}]}` → `{ok:true, server_time, applied}`；服务端统一打 `updated_at`；超过 50 条自动分块 |
| `GET /api/sync/pull?since=<ms>` | 按 view 权限过滤 | → `{rows:[{table,id,data,updated_at,deleted,updated_by}], server_time}`；含 `deleted=1` 的墓碑行，客户端据此删本地行 |
| `POST /api/photos` | 对应站的 edit | 请求头 `X-Photo-Site: warehouse\|suit\|procurement`、`X-Photo-Id: <客户端UUID>`，body 是图片字节 → `{key}`；key 形如 `photos/<photoId>/<时间戳>.jpg` |
| `GET /api/photos/<key>?site=<站名>` | 对应站的 view | → 图片字节（`image/jpeg`），没有返回 404 |
| `POST /api/admin/users` | admin + `admin.users` | `{username,password,role?,permissions?}` → `201 {user}`；用户名重复返回 400 `username_taken`；密码最短 6 位 |
| `GET /api/admin/users` | admin + `admin.users` | → `{users:[{id,username,role,disabled,permissions,created_at}]}`，绝不含密码哈希 |
| `PATCH /api/admin/users/:id` | admin + `admin.users` | `{role?,permissions?,disabled?,password?}` → `{user}`；改角色不给 permissions 时按新角色重置为默认值；最后一个管理员不能停用/降级，管理员不能停用/降级自己（400 `last_admin` / `cannot_change_self`）；停用会立刻删掉该用户全部会话 |

`sync/push` 的 `table` 只能是
`warehouse_sessions`、`warehouse_checks`、`suit_orders`、`purchase_orders`，
每条改动按表校验权限：

| 表 | 新建/改 | 删除（deleted=1） |
| --- | --- | --- |
| `warehouse_sessions`（一次盘点） | `warehouse.edit` | `warehouse.manage` |
| `warehouse_checks`（查货/入库记录） | `warehouse.check` | `warehouse.manage` |
| `suit_orders`（西装订单） | `suit.edit` | `suit.delete` |
| `purchase_orders`（采购单） | `procurement.edit` | `procurement.edit` |

其中一条没权限，整个 push 返回 403，客户端修正后重推。
`sync/pull` 只返回用户有 view 权限的表的数据。

## 文件

| 文件 | 说明 |
| --- | --- |
| `wrangler.toml` | Worker 名 `zptb-api`，D1 绑定 `DB`（zptb-shared）、R2 绑定 `PHOTOS`（zptbphotos） |
| `schema.sql` | 建表：`users`、`sessions`、`auth_codes` + 四个业务表 |
| `src/index.js` | 全部路由、鉴权、权限校验、同步、照片 |
| `README.md` | 本文件 |

## 注意事项

- 不要把任何密码、token、密钥写进 git。`wrangler.toml` 里没有任何秘密。
- D1 只能从 Worker 访问，没有公开连接串；厂里那套桌面系统以后要接，
  也只能调这个 Worker 的 API，不能直连数据库。
- D1 单次 batch 最多 50 条语句，push 超过 50 条时代码里已自动分块。
- 照片不要存 D1（单行上限 2MB，且会吃掉单库 500MB 上限）——只存 R2，
  D1 里不存照片内容。
- `workers.dev` 在中国大陆的访问本身不太稳定（不过李雨洋手机上现在
  能打开）。如果以后变卡/打不开，买个便宜域名挂到 Cloudflare DNS、
  绑定到四个 Worker 上走自定义域名；彻底解决要 China Network
  （Enterprise + ICP），超出本项目范围。
- D1 免费额度：每天读 500 万行、写 10 万行、存 5GB；R2 免费额度：
  每月 10GB 存储、100 万次写、1000 万次读。几个人用离上限还差两个
  数量级。定期跑 `wrangler d1 export` 备份，不要依赖 Time Travel。
