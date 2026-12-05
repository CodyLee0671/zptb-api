# zptb-api — ZPTB 共享后端（v12）

一个 Cloudflare Worker，给四个静态网站共用一个数据库：

| 网站 | 用途 |
| --- | --- |
| zptb-warehouse | 仓库盘点 + 查货 / 入库 |
| zptb-suit | 西装定制 |
| zptb-cai-gou | 采购 |
| zptb-orders | 大货订单（批量制作，与西装定制分开） |

四个网站本身保持静态不变，只改 JS：登录后把数据同步到这里。
照片存在 R2，文字数据存在 D1。全部免费额度内，预期 $0/月。

## v12 改了什么（大货订单删除审批，相对 v11）

大货订单的删除申请不再只有管理员能批：老板 / 文员主管
（文员A）/ 管理员任意一人（即有 `bulk.approve` 的人）都能批，
和状态审批、编辑审批共用同一权限。其它表（仓库 / 西装 /
采购 / 客户）的删除申请不变，仍只有管理员能批。无新表、
不用迁移，删除申请仍存 `delete_requests`。

- 提申请还是 `POST /api/delete-requests`
  `{table:'bulk_orders', row_id, reason?}`。通知除所有管理员外，
  也发给所有有 `bulk.approve` 的人（type `delete_request`，
  link `admin-delete-requests`，body 带订单号、申请人、原因）；
  管理员若也有 `bulk.approve` 只收一条，不重复。
- `GET /api/bulk/delete-requests`，要 `bulk.view`。审批人看全部
  pending 的大货删除申请；普通人看自己发起的（全部状态）。
  每行附 `order_no` 和 `order_summary`
  （`customer_name` / `company` / `phone` / `delivery_date` /
  `status` / `total` / `deposit` / `currency`，防御式读取，
  没有的为 `null`；订单已删后摘要只剩行 id 充当订单号）。
- `POST /api/bulk/delete-requests/:id/approve|reject`，要
  `bulk.approve`。只处理 `table_name='bulk_orders'` 的申请，
  其它表的申请在这里一律 404，批不了仓库/西装/采购的行。
  批准与管理员批准一致：目标行打墓碑（`data='{}'`、
  `deleted=1`，并发守卫原子），申请变 `approved`；驳回行不动。
  决定后通知申请人（type `delete_decision`，link `bulk`，
  body 带订单号）。返回 `{request}`（附 `order_no` +
  `order_summary`，批准时摘要取删除前的值）。已决定过返回
  400 `not_pending`。
- 管理员原路径 `GET /api/admin/delete-requests`、
  `POST /api/admin/delete-requests/:id/approve|reject` 不变，
  管理员照样能批大货订单的删除申请。审计 action 不变：
  `delete_request_create` / `delete_request_approve` /
  `delete_request_reject`。

## v11 改了什么（大货订单编辑审批，相对 v10）

查订单里编辑已有订单的数据（客户、款式、件数、单价、订金、
交货日期等全部可改）要走审批：普通文员提交修改，老板 / 文员
主管（文员A）/ 管理员任意一人批了才生效，没批之前订单还是
原来的。和状态审批共用 `bulk.approve` 权限。

- 新表 `bulk_edit_requests`（`migrate-v11.sql`；Worker 也会懒建
  表）：存申请时的 `old_data` 快照、拟改成的 `new_data` 全量、
  可选的 `changes_summary`（改了什么的一句话说明，≤2000 字）。
- `POST /api/bulk/:id/edit-request`，body
  `{new_data, changes_summary?}`，要 `bulk.edit`。`new_data` 必须
  是对象（≤5MB）；订单不存在/已删 404；同订单已有 pending
  编辑申请返回 409 `request_pending`。成功返回 `201 {request}`
  （`old_data`/`new_data` 以解析后对象返回，附 `order_no`），并给
  所有有 `bulk.approve` 的人 + 管理员发铃铛通知（type
  `order_edit_request`，link `bulk`，body 带订单号、申请人和
  changes_summary）。
- `GET /api/bulk/edit-requests`，要 `bulk.view`。审批人看全部
  pending（拿 `old_data`/`new_data` 做改前→改后对照）；普通人
  看自己发起的（全部状态）。每行附 `order_no`。
- `POST /api/bulk/edit-requests/:id/approve|reject`，要
  `bulk.approve`。approve 把 `new_data` 写回订单行，但
  `order_no`/`orderNo`、`status`、`taken_by`/`takenBy`、
  `created_at`/`createdAt` 强制保留订单当前值（编辑改不了单号、
  状态、接单人、创建时间；状态仍走状态审批）；订单已删返回
  404。并发守卫与状态审批相同，已决定过返回 400
  `not_pending`。决定后给发起人发通知（type
  `order_edit_decision`，link `bulk`）。
- 一键清空 scope `bulk`/`all` 一并清 `bulk_edit_requests` 及相关
  通知/审计；备份导出纳入新表。审计 action：
  `order_edit_request` / `order_edit_approve` /
  `order_edit_reject`。

## v10 改了什么（大货订单，相对 v9）

大货订单是批量制作订单（校服、军装、T恤、Polo 等），与西装定制
完全分开：新/老客户下单、一单多款、选布料辅料（显示仓库剩余 +
预留）、自带布料/辅料、码数件数、附件、订金/总价/尾款、交货
日期、订单状态待生产/生产中/已交货、普通文员改状态要上级审批、
查订单里上传纸样、用量后期在订单里填。订单数据的内部结构归前端
所有，服务端只认 `data.status`（状态审批）和订单号字段（通知文案，
容错取 `order_no`/`orderNo`/`no`/`number`/`code`，都没有就用行 id）。

### 新同步表

`bulk_orders`（大货订单）、`customers`（客户名单），结构与现有
业务表一致（`id, data, updated_at, deleted, updated_by`）：

- pull 要 `bulk.view`；push 新建行要 `bulk.create`，改已有行要
  `bulk.edit`；删除走现有删除申请管理员审批（申请要 `bulk.view`
  + `bulk.create`/`bulk.edit` 任一）。
- 一键清空新 scope `bulk`（含两表 + 状态申请 + 相关通知 + 附件
  文件），下发 `clear_epoch_bulk`，机制与现有 scope 一致；`all`
  也包含。备份/审计纳入新表。
- pull `warehouse_sessions` 放宽为 `warehouse.view` 或 `bulk.view`
  任一（订单站选布料辅料时只读显示剩余量）；push 仓库表权限不变。

### 权限组 `bulk`

子键 `view` / `create` / `edit` / `approve` / `export`。
`export` 是前端打印导出门控，服务端只存值不校验。

职责预设（老账号存的 JSON 里**完全没有 `bulk` 键**时按职责推导，
现有账号直接能用；存了 `bulk` 对象则缺子键按 `false`；管理员规则
不变，全 true 除非明确存 false）：

| duty | bulk 预设 |
| --- | --- |
| 文员 / 文员B / 采购 / 程序员 | `view` + `create` + `edit` + `export` |
| 文员A（总负责） | 上面四项 + `approve` |
| 老板 | 五项全 |
| 其他/自定义 | 全 false（管理员在工作台逐项勾） |

建/改账号接口接受 `bulk` 权限（与其它组同规则：只认布尔值、
未知键忽略；改账号未传的键保持现值）。

### 订单状态审批

订单 `data.status` ∈ `pending`（待生产）/ `producing`（生产中）/
`delivered`（已交货）。

- `POST /api/bulk/:id/status`，body `{status}`，要 `bulk.edit`。
  有 `bulk.approve` 的直接改，返回
  `{ok:true, applied:true, status, order_id}`；没有的建审批申请
  （表 `order_status_requests`），返回 `201 {ok:true, applied:false,
  request}`，并给所有有 `bulk.approve` 的人 + 管理员发铃铛通知
  （type `order_status_request`，link `bulk`，body 带订单号和目标
  状态）。同订单已有 pending 申请返回 409 `request_pending`；
  目标状态与当前相同直接返回 applied，不建申请；订单不存在/已删
  404；status 非法 400。
- `GET /api/bulk/status-requests`，要 `bulk.view`。审批人看全部
  pending；普通人看自己发起的（全部状态）。每行附 `order_no`。
- `POST /api/bulk/status-requests/:id/approve|reject`，要
  `bulk.approve`。approve 把状态写进订单行（订单已删返回 404）；
  并发守卫 `WHERE status='pending'`，已决定过返回 400
  `not_pending`。决定后给发起人发通知（type
  `order_status_decision`，link `bulk`）。
- **push 防绕过**：push 已有 `bulk_orders` 行时，若 `data.status`
  与服务器现值不同（包括删掉 status 字段）且用户无 `bulk.approve`，
  整批拒绝 403 带 detail。新建订单初始 `pending` 允许有
  `bulk.create` 的人；审批人 push 改状态放行。

### 通用文件上传（附件/纸样）

- `POST /api/files`，body `{name, content_type, data_base64}`，
  要 `bulk.create` 或 `bulk.edit`。上限 10MB；存 R2，key 形如
  `files/bulk/<uuid>/<原文件名>`；登记 `file_objects`
  （`site='bulk'`）。返回 `201 {key, name, content_type, size}`。
  危险类型拒绝 400：扩展名 `.html/.htm/.xhtml/.shtml/.js/.mjs/.cjs/
  .php/.phtml/.jsp/.asp/.aspx/.exe/.bat/.cmd/.sh/.bash/.zsh/.ps1/
  .vbs/.jar/.com/.msi/.dll/.svg`，或 content_type 为
  `text/html`、`application/xhtml+xml`、JavaScript 类、
  `application/x-msdownload`、`application/x-executable`、
  `application/x-sh`、`application/x-httpd-php`、`image/svg+xml`。
  base64 解码校验；body 带 `size` 时须与解码字节数一致。
- `GET /api/files/<key>`（key 逐段 `encodeURIComponent`），要
  `bulk.view`。返回文件字节 + 登记的 Content-Type +
  `Content-Disposition: attachment`（原文件名）+ `nosniff`。
  无登记记录返回 404。

### 订单配置（可添加码数/款式/颜色）

- `GET /api/bulk/config`，要 `bulk.view` → `{sizes, styles, colors}`。
  存 settings 键 `bulk_sizes`/`bulk_styles`/`bulk_colors`，没设过
  给默认值：sizes `XS,S,M,L,XL,2XL,3XL,4XL,5XL,6XL，均码`；
  styles `T恤,Polo,校服,军装，衬衫，裤子，裙子，外套`；
  colors 仓库现有 12 色（白色、黑色、红色、黄色、蓝色、绿色、
  灰色、藏青色、粉色、橙色、紫色、棕色）。
- `POST /api/bulk/config`，要 `bulk.edit`。body 可含任一/全部三键；
  每值须是非空字符串数组、每项 trim 后非空且 ≤40 字、总数 ≤100
  （自动去重保序）；至少传一键。返回更新后的全量配置。

### 迁移

`migrate-v10.sql` 建四张新表（`bulk_orders`、`customers`、
`order_status_requests`、`file_objects`）。Worker 也会懒建表，
先部署后迁移不断服务；权限推导和配置默认值都不需要迁移。
CORS 新增 `https://zptb-orders.1316668677.workers.dev`。

## v9 改了什么（审计修复，相对 v8）

- **采购单可见范围管到写入**：push 已有采购单也要能看见它，看不见的单
  不能覆盖、不能改 `visible_to`；`visible_to` 缺失/损坏/格式错误一律
  按仅管理员可见（不再默认全员），新建单必须带合法的 `visible_to` 数组。
  删除墓碑（`{}`）仍下发给有采购查看权的人，保证本地副本能被清掉。
- **低库存按累计规则算**：盘点基准（SET）+ 入库 − 出库，按真实时间
  （`at` 或 `date`+`time`）顺序回放，和仓储站货物查询一致；通知至少
  成功送达一人后才标记已通知（没收件人/唯一收件人是推送者/写入失败
  都不消耗，之后还会再试）；删除审批、清空后也会重新评估。
- **入库/出库权限按服务器原记录类型校验**：改记录类型要同时有新旧
  两种权限，改 `source`/`kind` 标签绕不过；新建 `stockin` 要求
  `warehouse.inbound`，`stockout` 要求 `warehouse.outbound`。
- **删除申请要业务权限**：对应表 view + edit/manage，采购单还要可见；
  每人最多 10 条 pending、每小时 20 条；别人已申请同一行不挡你申请
  （只挡自己的重复申请），恶意申请占不了位。
- **管理员细粒度权限生效**：`admin.users/permissions/approveDelete/clear`
  明确存为 `false` 就真的没这个权限（缺失仍默认允许，老管理员不被锁）；
  建/改账号要 `users`（改权限/角色还要 `permissions`），备份要
  `users`+`permissions`，审计日志要 `users`，低库存设置要 `permissions`，
  删除/修改审批要 `approveDelete`，清空要 `clear`。
- **新账号最小权限**：建号时权限存成完整对象，漏传的键一律 `false`
  （漏传 `outbound` 默认不能出库）；老账号存量 JSON 缺 `outbound`
  仍默认允许。改账号时未传的权限键保持原值，不会被顺手关掉。
- **乐观锁**：push 可带 `base_updated_at`（客户端所见版本），对不上
  返回 `409 conflict`（带 `server_updated_at`）；不带的老客户端行为
  不变。修改审批批准前复核当前值与 `old_values` 快照，不一致 `409`。
  批准/拒绝都用 `WHERE status='pending'` 并检查影响行数。
- **原子性**：push/清空/审批/设置尽量走 D1 batch；设置先全量校验再写
  （收件人无效时阈值不会先改）；清空失败返回 `clear_failed` + 范围、
  可安全重试；`clear_epoch` 写不进去不会报成功；`cleared` 只数本次
  新墓碑的行。
- **删除审批抹数据**：批准时和清空一样把 JSON 抹成 `{}`，并清理货号
  注册表、低库存 alert、采购单已入库标记等派生状态。
- **采购单已入库标记防预占**：`POST /api/po-stock-in` 要求采购单存在
  且当前用户可见；Excel 导入单（`xls-` 哈希 id）保留原路径。
- **上限与照片归属**：push 最多 500 条、单条 data ≤5MB、id ≤128 字符，
  已有行查询分片；pull 默认/最多 1000 行，`has_more` + 截断时
  `server_time` 为最后一条的时间，续拉不丢。照片 ≤10MB、查真实图片
  魔数（JPEG/PNG/WebP/GIF），key 带站点段并登记 `photo_objects`，
  下载按站点归属校验并返回正确 Content-Type。旧照片 key 无登记的
  仍可被任一站点查看者下载（兼容存量）。
- **登录与会话**：登录同一 IP+账号 15 分钟内失败 10 次锁定，code
  exchange 同一 IP 失败 20 次锁定（`429 too_many_attempts`）；新密码
  最短 8 位；PBKDF2 提高到 600,000 次（新哈希带迭代数前缀，旧哈希
  登录时自动升级）；改密码/改角色/禁用立即撤销全部 sessions 和
  一次性 code；code 兑换原子删除，只有一个请求能成功。
- **货号注册表**：注册插入与业务写入同批，失败在 push 响应的
  `warnings` 里回传（不再静默）；货号统一大写规范，修改申请 pending
  按规范化货号匹配。
- **备份**：导出带 `manifest.counts` 每表行数；必需表缺失或读失败
  直接报错，不再用空数组冒充成功；定时备份成功/失败都写审计；
  R2 备份保留 90 天，之后自动删。
- **轻微项**：账号列表只给采购建/改、仓储管理、管理员；低库存收件人
  列表只给管理员/仓储管理（普通查看者只拿阈值）；403 带 `detail`；
  用户名大小写不敏感防重名、登录也不分大小写；定时任务清理过期
  sessions/auth_codes/登录失败记录，已读通知保留 180 天、未读 365 天、
  审计日志保留 2 年。

迁移：跑一次 `migrate-v9.sql`（Worker 也会懒创建新表，先部署代码
后跑迁移也不会断登录/照片）。

## v2 改了什么（相对 v1）

- **职责字段**：`users` 表多了 `duty`（文员 / 采购 / 程序员 / 老板或自定义），
  建号时填，工作台按它预填权限（见“职责与权限预设”）。
- **权限细化**：原来笼统的 `edit`/`delete`/`manage` 拆细了。
  仓库分 `add`（新建盘点）/`edit`（改已有盘点）/`check`（查货）/
  `inbound`（国内货入库）/`export`/`manage`；西装和采购分
  `create`（新建）/`edit`（改已有）/`export`。`admin` 也拆成
  `users`/`permissions`/`approveDelete`/`clear` 四个键。
- **push 按“新行 / 旧行”区分权限**：新建一行和改已有一行要的权限
  不一样（见“权限模型”）；仓库查货还按记录的 `kind` 区分
  `check` 和 `inbound`。
- **采购单可见范围**：采购单的 `data.visible_to` 可以指定哪些人能
  看到这张单，默认所有人可见；pull 时按它过滤。
- **删除改走审批**：普通用户不能再经 `sync/push` 删行（推
  `deleted=1` 直接 403），要先提删除申请，管理员在工作台批准或驳回。
- **一键清空**：管理员可以按范围（全部 / 仓库 / 西装 / 采购）把业务
  数据全部打上删除墓碑，同步到各设备。
- **操作记录（audit log）**：每次 push、删除申请的创建/批准/驳回、
  清空、建号/改号都记一条，管理员可查。
- **备份**：每周日 02:00 UTC 自动把全库快照写进 R2，管理员也可以随时
  手动下载一份。
- **兼容**：v1 的数据、token、账号全部继续有效。线上 v1 库要先跑
  `migrate-v2.sql` 迁移，再部署 v2 代码（见下节）。

## v4 改了什么（相对 v3）

- **低库存提醒**：新表 `settings`（管理员在工作台设的低库存配置）
  和 `low_stock_alerts`（按编码、按“低库存事件”去重的状态）。
  - `GET /api/settings`（任何登录用户）：返回默认阈值和通知人。
  - `POST /api/settings`（仅管理员）：改默认阈值和通知人。
  - 每件货可以自己带一个低库存值：入库时（仓库站）和写采购单时
    （采购站）填，字段名 `low_stock_threshold`，存在那一行的
    `data` 里；没填的货用管理员设的默认值（默认 10）。
  - 仓库同步上传后，服务端算每种编码的最新数量；刚跌到阈值或
    以下时，给通知人各发一条铃铛通知（`low_stock`，点开跳到仓库
    货物查询）；同一编码在一次低库存事件里只通知一次，数量回升
    到阈值以上再跌下来才再通知。
  - 默认通知老板（duty `老板`）和采购（duty `采购`）；管理员可以
    在工作台改通知人。
- **兼容**：v3 的数据、token、账号全部继续有效。线上 v3 库要先跑
  `migrate-v4.sql` 迁移，再部署 v4 代码（见下节）。

## 从 v3 升级到 v4（迁移，只跑一次）

线上已经在跑 v3 的库（`zptb-shared`），跑迁移文件：

```bash
npx wrangler d1 execute zptb-shared --remote --file=./migrate-v4.sql
```

也可以用 Cloudflare D1 API 执行同一个文件的内容。迁移只做两件事：
新建 `settings` 表和 `low_stock_alerts` 表，不改已有数据、不删任何
东西。

**只跑一次**：建表都用 `IF NOT EXISTS`，重跑没事。跑之前先查表在
不在（`SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('settings', 'low_stock_alerts')`），两个都在就表示迁移已应用过。

顺序：**先跑迁移，再部署 v4 代码**。v4 的 `GET /api/settings` 要读
`settings` 表，表没建好之前查设置会返回 500（仓库站调不到就静默
用默认 10，不会报错；但低库存通知的判断也不会跑——判断本身是
尽力而为，失败不会让同步失败）。

## v5 改了什么（相对 v4）

- **采购单已入库标记**：新表 `po_stocked_in`，入库状态存在服务端，
  不再只靠各手机自己的 localStorage。
  - `POST /api/po-stock-in`（要 `warehouse.inbound` 权限）：入库时
    调一次，记下这张采购单已入库、什么时候、谁入的；同一张单第二
    次入库直接返回 409 `already_stocked_in`，并带上第一次入库的日
    期和查货人——换台手机也拦得住，数量不会再翻倍。
  - `GET /api/po-stock-in`（要 `warehouse.view` 权限）：列出所有已
    入库的采购单，客户端登录后刷新一次本地标记。
  - 两次调用都记进操作记录（`po_stock_in` / `po_stock_in_duplicate`）。
- **货号注册表**：新表 `codes`，服务端成了货号的权威。
  同步上传仓库盘点时，服务端按货品的“身份”（小分类 + 颜色 +
  码数 + 品名 + 归属；布料再加成分、克重、支数、密度、经纬、门幅）
  检查每一个带货号的货：
  - 货号没人用过 → 登记下来，原样保留。
  - 货号已登记且是同一种货 → 保留（同一种货沿用原号）。
  - 货号已登记但是另一种货 → 服务端自动改一个新号（同一系列
    下一个没用过的序号），存在库里的就是改完的号；push 的返回里
    用 `renamed_codes` 告诉客户端改了哪些（`[{old_code, new_code,
    item_key}]`），客户端要按这个更新本机数据并告诉用户。
  - push 永远不会因为撞号而失败——只改号，不报错。
  - 注册表第一次用时自动从已有盘点里补齐（v4 时期已上传的货号
    不用重新上传）。
- **兼容**：v4 的数据、token、账号全部继续有效。线上 v4 库要先跑
  `migrate-v5.sql` 迁移，再部署 v5 代码（见下节）。push 的返回多
  了一个 `renamed_codes` 字段（没改号时是空数组 `[]`），旧客户端
  忽略它就行。

## 从 v4 升级到 v5（迁移，只跑一次）

线上已经在跑 v4 的库（`zptb-shared`），跑迁移文件：

```bash
npx wrangler d1 execute zptb-shared --remote --file=./migrate-v5.sql
```

也可以用 Cloudflare D1 API 执行同一个文件的内容。迁移只做两件事：
新建 `po_stocked_in` 表和 `codes` 表及索引，不改已有数据、不删任何
东西。

**只跑一次**：建表/建索引都用 `IF NOT EXISTS`，重跑没事。跑之前先查表在
不在（`SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('po_stocked_in', 'codes')`），两个都在就表示迁移已应用过。

顺序：**先跑迁移，再部署 v5 代码**。v5 的 `POST /api/po-stock-in` 要写
`po_stocked_in` 表，表没建好之前调它会返回 500；push 里货号注册
是尽力而为的——表没建好时注册直接跳过，同步本身不受影响（和 v4
时一样）。

## v6 改了什么（相对 v5）

- **修改数据申请**：新表 `edit_requests`，仓库站货物查询里的“申请修
  改数据”走管理员审批，批了才生效，跟删除申请一个路子。
  - `POST /api/edit-requests`（要 `warehouse.edit` 权限）：申请改一
    件货的数量 / 颜色 / 码数 / 成分 / 备注，body
    `{code, session_id?, changes, reason?}`；`changes` 里只认这五个
    字段（`qty` / `quantity` 当数量、`remarks` 当备注），货号本身改
    不了。旧值由服务端按库里存的货照抄，不用客户端报。货不存在返
    回 404 `row_not_found`；同一货号已有待处理的申请返回 409
    `request_pending`。成功返回 201 `{request}`。客户端别名：仓库站
    发的是 `{item_id, row_id, changes}`——`item_id` 在 `code` 为空或
    缺失时当货号用（注意客户端的 `item_id` 是行 UUID，不是货号，所
    以 `code` 为空时实际会 404 `row_not_found`，属实报错；有货号的
    正常提交都带 `code`），`row_id` 在 `session_id` 缺失时当会话提示用。
  - `GET /api/edit-requests`（admin 或 `warehouse.manage` 权限）：
    列出申请，待处理的在前，再按创建时间倒序。
  - `POST /api/edit-requests/:id/approve`（仅管理员，要
    `admin.approveDelete` 权限）：把新值写进服务端存的那条盘点记
    录（永远改最新一次盘点里该货号的那条货；`session_id` 只是提示），
    申请变 `approved`；改了颜色/码数等身份字段时，货号注册表里的
    身份键跟着更新，免得下次同步把改过的货当成另一种货改号；数量
    变化会重新算一次低库存。申请不存在返回 404 `not_found`，已经
    决定过返回 400 `not_pending`，要改的货已经不在库里返回 404
    `row_not_found`。
  - `POST /api/edit-requests/:id/reject`（仅管理员，要
    `admin.approveDelete` 权限）：申请变 `rejected`，库里数据不动。
  - 通知和删除申请同一套：新申请通知所有管理员（`edit_request`），
    批准/驳回通知申请人（`edit_decision`）；创建、批准、驳回都记进
    操作记录；申请也进备份导出。
- **兼容**：v5 的数据、token、账号全部继续有效。线上 v5 库要先跑
  `migrate-v6.sql` 迁移，再部署 v6 代码（见下节）。

## 从 v5 升级到 v6（迁移，只跑一次）

线上已经在跑 v5 的库（`zptb-shared`），跑迁移文件：

```bash
python3 ~/workspace/custom-connectors/custom.cloudflare/bin/d1_query.py --file=./migrate-v6.sql
```

也可以用 Cloudflare D1 API 执行同一个文件的内容。迁移只做一件事：
新建 `edit_requests` 表及索引，不改已有数据、不删任何东西。

**只跑一次**：建表/建索引都用 `IF NOT EXISTS`，重跑没事。跑之前先查表在
不在（`SELECT name FROM sqlite_master WHERE type='table' AND name='edit_requests'`），已经在了就表示迁移已应用过。

顺序：**先跑迁移，再部署 v6 代码**。v6 的修改申请接口要写
`edit_requests` 表，表没建好之前调它会返回 500。

## v7 改了什么（相对 v6）

- **出库权限**：新权限键 `warehouse.outbound`（出库）。仓库站出库
  页产生的出库记录（`warehouse_sessions` 里 `source` 为 `stockout`
  的行）推送时，不分新旧，一律要 `warehouse.outbound` 权限，没有
  就整个 push 返回 403 `{error:'forbidden', detail:'missing permission
  warehouse.outbound'}`；其他盘点记录仍按原来的新行 `warehouse.add` /
  旧行 `warehouse.edit` 校验，不受影响。出入库记录查看跟着
  `warehouse.view`（pull 本来就按 `view` 过滤表），修改申请提交跟着
  `warehouse.edit`、审批只限管理员（都是 v6 已有的校验，不用改）。
- **默认不锁人**：staff 默认值里 `outbound` 是 `true`，所以 v6 之前
  建的账号（存的 permissions JSON 里没有这个键）解析出来仍是
  `outbound: true`，照常能出库；管理员在工作台把某人的出库关掉
  （存成 `false`）后才拦得住。admin 默认全部是 `true`。工作台职责
  预设（文员 / 采购 / 老板 / 程序员）不含出库，要出库的人由管理员
  在账号权限里单独勾上。
- **不用迁移**：权限存在 `users.permissions` JSON 里，没有新表、
  不改已有数据；直接部署 v7 代码即可，旧账号、旧 token、旧数据全部
  继续有效。

## v3 改了什么（相对 v2）

- **通知**：新表 `notifications`，工作台右上角小铃铛读它。三个触发点：
  - 有人提删除申请 → 所有管理员各收一条（`delete_request`，标题“有新的删除申请”，写明谁申请、删哪个表的东西、原因）。
  - 同步上传一张新采购单 → 按 `visible_to` 通知能看到这张单的人（上传者本人不通知；`["*"]` 就是所有未停用用户）；编辑已有的采购单不通知。
  - 管理员批准/驳回删除申请 → 通知当初申请人（`delete_decision`，标题“删除申请已通过”/“删除申请被驳回”）。
  - 新接口：`GET /api/notifications?limit=50&offset=0`（只返回自己的通知，带 `unread_count`）、`POST /api/notifications/read`（`{ids:[...]}` 或 `{all:true}`，只能标自己的为已读）。
  - 通知是尽力而为：写通知失败不会让本来成功的操作失败。
- **兼容**：v2 的数据、token、账号全部继续有效。线上 v2 库要先跑 `migrate-v3.sql` 迁移，再部署 v3 代码（见下节）。

## 从 v2 升级到 v3（迁移，只跑一次）

线上已经在跑 v2 的库（`zptb-shared`），跑迁移文件：

```bash
npx wrangler d1 execute zptb-shared --remote --file=./migrate-v3.sql
```

也可以用 Cloudflare D1 API 执行同一个文件的内容。迁移只做一件事：新建 `notifications` 表及索引，不改已有数据、不删任何东西。

**只跑一次**：建表/建索引都用 `IF NOT EXISTS`，重跑没事。跑之前先查表在不在（`SELECT name FROM sqlite_master WHERE type='table' AND name='notifications'`），已经在了就表示迁移已应用过。

顺序：**先跑迁移，再部署 v3 代码**。v3 的通知查询要读 `notifications` 表，表没建好之前查通知会返回 500（通知写入是尽力而为，不会让操作失败）。

## 从 v1 升级到 v2（迁移，只跑一次）

线上已经在跑 v1 的库（`zptb-shared`），不要重跑 `schema.sql`——它
建表用 `IF NOT EXISTS`，不会给已有的 `users` 表补 `duty` 列。
跑迁移文件：

```bash
npx wrangler d1 execute zptb-shared --remote --file=./migrate-v2.sql
```

也可以用 Cloudflare D1 API 执行同一个文件的内容。迁移只做三件事，
不改已有数据、不删任何东西：

1. `users` 表加 `duty` 列（`TEXT NOT NULL DEFAULT ''`）；
2. 新建 `delete_requests` 表及索引（删除申请流程用）；
3. 新建 `audit_log` 表及索引（操作记录用）。

**只跑一次**：`CREATE TABLE` / `CREATE INDEX` 都有 `IF NOT EXISTS`，
重跑没事；但 `ALTER TABLE` 在 SQLite/D1 里没有这种写法，重跑会在
ALTER 处失败，报错 `duplicate column name: duty`。看到这个报错就
表示迁移已经应用过了，不用处理。

顺序：**先跑迁移，再部署 v2 代码**。v2 建号要往 `users` 写 `duty` 列，
旧库没有这列会失败。

线上库已有管理员：用户名 `Cody`、角色 `admin`（2026-12-03 已建）。
她那行存的还是 v1 形状的 permissions JSON，**不用改**：`role=admin`
时服务端一律按全部权限处理（见“权限模型”），旧形状不影响管理员
的任何操作。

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
  但删除不再由用户直接推：普通用户提删除申请，管理员批准后服务端
  把行打上墓碑，下次 pull 同步到各设备；管理员也可以直接推
  `deleted=1`。一键清空同样是批量打墓碑（见“删除申请流程”和
  “一键清空”）。
- **数据不按人隔离**：全厂共用一份数据，只有一个例外——采购单的
  `visible_to` 可以指定哪些人能看到某一张单（见“采购单可见范围”）。
  权限控制的是“谁能看/改哪个网站的功能”，不是“谁能看哪几行”
  （采购单的可见范围除外）。
- **照片私有**：R2 桶保持私有（Public Access Disabled），看照片必须登录
  且有对应网站的 view 权限，由 Worker 校验后返回。

## 部署步骤（给 Pax / 父 agent）

资源已存在（2026-12-03 已验证）：

- D1 数据库 `zptb-shared`，id `400fb696-67aa-479c-a3c8-be95b2411847`，主区 APAC
- R2 桶 `zptbphotos`（注意：没有横杠），Standard，私有

1. 建 GitHub 仓库 `CodyLee0671/zptb-api`，把本项目推上去
   （`wrangler.toml`、`schema.sql`、`migrate-v2.sql`、`src/index.js`、`README.md`）。
2. Cloudflare 后台 → Workers & Pages → Create → Connect to Git →
   选 `zptb-api` 仓库 → 部署。构建会自动读仓库里的 `wrangler.toml`
   （含 D1/R2 绑定和每周备份的定时触发器）。不需要 build 命令。
3. 建表（全新装机只需一次；线上 v1 库改跑迁移，见上节）：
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
（用户名 `Cody`，和线上已建的管理员一致；`id` 用下面命令生成一个）：

```bash
node -e "console.log(require('node:crypto').randomUUID())"
```

```sql
INSERT INTO users (id, username, password_hash, salt, role, duty, permissions, disabled, created_at)
VALUES ('<上面生成的UUID>', 'Cody', '<hash>', '<salt>', 'admin', '',
  '{"warehouse":{"view":true,"add":true,"edit":true,"check":true,"inbound":true,"outbound":true,"export":true,"manage":true},"suit":{"view":true,"create":true,"edit":true,"export":true},"procurement":{"view":true,"create":true,"edit":true,"export":true},"admin":{"users":true,"permissions":true,"approveDelete":true,"clear":true}}',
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
| 程序员 | staff | 预设仅查看三个网站（可改） |
| 老板（她爸爸） | staff | 预设仅查看三个网站（可改） |
| 国内外文员 | staff | 预设：仓库、西装可看可改，采购仅看（可能有好几个人，随时加） |
| 采购 | staff | 预设：采购可看可改，仓库可看可查货（可能有好几个人，随时加） |

角色在建号时选，之后可以改（见管理接口）。每个 staff 的权限是
按账号单独设的：建号时按 `duty` 预设填好，管理员之后可以逐项改，
不是所有 staff 都一样。安全规则：
**不能停用或降级最后一个管理员**（至少留一个 admin），接口里有检查；
管理员也不能停用/降级自己。

## 权限模型（users.permissions，JSON）

```json
{
  "warehouse":   { "view": true, "add": true, "edit": true, "check": false, "inbound": false, "outbound": true, "export": true, "manage": false },
  "suit":        { "view": true, "create": true, "edit": true, "export": true },
  "procurement": { "view": true, "create": true, "edit": true, "export": true },
  "admin":       { "users": false, "permissions": false, "approveDelete": false, "clear": false }
}
```

上面是 **staff 默认值**。admin 的默认值是同一形状、全部为 `true`。

含义：

| 权限 | 意思 |
| --- | --- |
| `view` | 能打开这个网站、看数据（pull 只返回有 view 的表） |
| `add` | 仓库：新建一次盘点（`warehouse_sessions` 新行） |
| `edit` | 改已有的行（仓库盘点、西装订单、采购单的旧行） |
| `create` | 西装 / 采购：新建一行 |
| `check` | 仓库的查货记录（`warehouse_checks`，`kind` 不是 `domestic` 的行） |
| `inbound` | 仓库的国内货入库记录（`warehouse_checks` 里 `kind` 为 `domestic` 的行） |
| `export` | 导出（前端控制，服务端接口不校验——导出用的是已 pull 到本机的数据） |
| `manage` | 进设置：改分类、导入、删数据（前端控制，见下） |
| `admin.users` | 管账号（目前仅作记录，没有接口校验它；用户管理接口只要求角色是 admin） |
| `admin.permissions` | 管权限（同上，仅作记录） |
| `admin.approveDelete` | 批准 / 驳回删除申请（接口校验） |
| `admin.clear` | 一键清空（接口校验） |

**admin 一律全 true**：只要 `role=admin`，服务端就不看存着的
permissions JSON，直接按全部权限处理。所以 v1 形状的旧 JSON、
缺键的 JSON 都不影响管理员。非 admin 用户按存着的 JSON 解析，
缺的键按 staff 默认值补。

建号 / 改权限时，传来的 permissions 只覆盖形状里有的键、且只接受
布尔值，未知键和非布尔值忽略；不传 permissions 时按新角色的默认值
（改角色又不传 permissions 时，权限重置为新角色的默认值）。

**权限在服务端每个业务接口上都校验，没权限返回 403**——不能只靠
前端隐藏按钮。`export`、`manage`、`admin.users`、`admin.permissions`
这四个键例外：v2 没有任何接口校验它们，只由前端按权限隐藏/禁用
对应功能（导出、设置页、用户管理入口）。服务端真正校验的是
`view` / `add` / `edit` / `create` / `check` / `inbound` /
`outbound`，以及 `admin.approveDelete` 和 `admin.clear`。

角色改了、权限改了、账号停用了，立即生效（每次请求都重读用户行，
已发出的 token 也一样）。停用账号会立刻删掉该用户全部会话。

### sync/push 按行校验

`table` 只能是 `warehouse_sessions`、`warehouse_checks`、
`suit_orders`、`purchase_orders`。每条改动按表、按新旧、按记录种类
校验，新行指服务端还没有这个 id，旧行指服务端已有这个 id：

| 表 | 新行 | 旧行（改） |
| --- | --- | --- |
| `warehouse_sessions`（一次盘点） | `source` 为 `stockout` 的出库记录要 `warehouse.outbound`，否则 `warehouse.add` | 同左（新旧不分，都按 `source`） |
| `warehouse_checks`（查货 / 入库记录） | `kind` 为 `domestic` 要 `warehouse.inbound`，否则要 `warehouse.check` | 同左（新旧不分，都按 `kind`） |
| `suit_orders`（西装订单） | `suit.create` | `suit.edit` |
| `purchase_orders`（采购单） | `procurement.create` | `procurement.edit` |

其中一条没权限，整个 push 返回 403，客户端修正后重推。

**删除不走 push**：`deleted=1` 的改动，非 admin 一律 403，
删除只能走删除申请（见“删除申请流程”）；admin 推 `deleted=1`
仍可直接删除（一般也建议走审批流程，留记录）。

### 照片权限

- 上传 `POST /api/photos`：对应网站的 `add`/`create` 或 `edit`
  任一即可（能新建行的可以给新行贴照片，只能改旧行的可以给旧行贴照片）。
  仓库认 `warehouse.add` 或 `warehouse.edit`；西装认 `suit.create`
  或 `suit.edit`；采购认 `procurement.create` 或 `procurement.edit`。
- 查看 `GET /api/photos/<key>?site=<站名>`：对应网站的 `view`。

## 职责（duty）与权限预设

`duty` 是 `users` 表里的一个自由文本标签（最长 64 个字符），如
文员 / 采购 / 程序员 / 老板，也可以自定义；建号时填，之后可以改。
它本身不产生任何权限，**预设只在工作台前端起作用**：建号时选了
duty，前端按下面的预设把权限表单填好；API 只存 `duty` 和传来的
`permissions`，不会按 duty 推导权限。

注意：如果建号时没传 `permissions`，API 用的是角色默认值
（staff 默认，见上节），不是 duty 预设——前端要把预设值真正传给
`POST /api/admin/users` 才生效。预设只是建议值，管理员建号时可以
逐项改。

| duty | 预设（只列为 true 的键，其余均为 false） |
| --- | --- |
| 文员 | 仓库 `view`、`add`、`edit`、`export`；西装 `view`、`create`、`edit`、`export`；采购 `view` |
| 采购 | 采购 `view`、`create`、`edit`、`export`；仓库 `view`、`check`；西装不给 |
| 老板 | 三个网站都只有 `view` |
| 程序员 | 三个网站都只有 `view` |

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
  - Push：`POST /api/sync/push`，body 是本地 `updated_at > last_sync` 的行，
    按上节的规则校验权限；删行不要经 push 推，改提删除申请。
  - Pull：`GET /api/sync/pull?since=<last_sync>`，保存服务端返回的
    `server_time` 作为新的 `last_sync`。
  - 首次接入：把本机现有数据全量 push 一次（对服务端来说都是新行，
    要新建权限：仓库 `add`、西装 `create`、采购 `create`，查货要
    `check` / `inbound`；只有查看权限的账号推不上去）。
- 照片：上传 `POST /api/photos`（带 `X-Photo-Site` 和 `X-Photo-Id`
  头，body 是图片原字节，需要对应站的 `add`/`create` 或 `edit` 权限）；
  查看 `GET /api/photos/<key>?site=<站名>`（需要 `view`）。
  照片先压缩再传（沿用各站现有逻辑），离线时留在本机排队。
- 工作台：登录页、按 view 权限过滤卡片、管理员的“用户管理”入口
  （调 admin 接口：建号、改角色 / duty / 权限 / 密码、停用/启用，
  以及删除申请审批、操作记录、一键清空、备份下载）。

## 采购单可见范围（visible_to）

采购单存在 `purchase_orders` 的 `data` 里，`data.visible_to` 可以
指定这张单给谁看：

- `visible_to` 是用户 id 的数组，或 `["*"]` 表示所有人可见；
- 不填、或填的不是数组时，默认 `["*"]`（所有人可见）；
- 由上传这张单的人在同步时定（采购员在采购站同步时选这张单给谁看，
  默认全部人）。

pull 时过滤：采购单只有在 `visible_to` 包含 `"*"`、或包含请求者的
用户 id、或请求者是 admin 时才返回；返回的 `data` 原样不动，
`visible_to` 字段保留在里面。其他三张表没有这个过滤。

注意：服务端在 push 时不校验 `visible_to` 的内容——填错（比如
`[]`）的后果是除了 admin 谁也看不到这张单；上传前请前端校验。
可见范围只影响 pull，不影响这张单本身的存储和备份。

## 删除申请流程

用户不能直接删服务端的行，流程是“申请 → 批准/驳回”。
大货订单（`bulk_orders`）的删除申请老板 / 文员A / 管理员
任意一人可批（见 v12 章节）；其它表只有管理员能批：

1. 用户申请：`POST /api/delete-requests`，body
   `{table, row_id, reason?}`。任何登录用户都可以申请，不限于
   自己建的行。`table` 只能是四个业务表之一；`reason` 可不填，
   最长 500 字符；同一行同时只能有一个待处理的申请（重复申请返回
   400 `request_pending`）；行不存在、或已经被删除，返回 404
   `row_not_found`。成功返回 201 `{request}`。
2. 查看：管理员 `GET /api/admin/delete-requests`（全部表），
   待处理的排在前面，再按创建时间倒序；大货订单的申请审批人
   也可走 `GET /api/bulk/delete-requests`（只看大货，附订单号
   和订单摘要），普通人看自己发起的。
3. 批准：管理员 `POST /api/admin/delete-requests/:id/approve`；
   大货订单审批人也可走
   `POST /api/bulk/delete-requests/:id/approve`（要
   `bulk.approve`，其它表的申请在这里 404）。
   服务端把目标行打上 `deleted=1`（同时更新 `updated_at` /
   `updated_by`），下次 pull 各设备收到墓碑行、删掉本地行。
   申请状态变成 `approved`。批准时行已经被删了也不报错，
   照样批准（行保持 `deleted=1`）。
4. 驳回：管理员 `POST /api/admin/delete-requests/:id/reject`；
   大货订单审批人也可走
   `POST /api/bulk/delete-requests/:id/reject`。行不动，
   申请状态变成 `rejected`。

批准 / 驳回都要 `admin.approveDelete` 权限（admin 默认有）。
已经决定过的申请再批准/驳回返回 400 `not_pending`，申请不存在
返回 404 `not_found`。申请的创建、批准、驳回都会记进操作记录。

## 修改申请流程

文员在仓库站货物查询里改货的数据（数量 / 颜色 / 码数 / 成分 / 备注），
不能直接改，要走“申请 → 管理员批准/驳回”，跟删除申请一个路子：

1. 文员申请：`POST /api/edit-requests`，body
   `{code, session_id?, changes, reason?}`，要 `warehouse.edit` 权限。
   `code` 是要改的货的货号（货号本身改不了）；`changes` 里只认数量
   （`value` / `qty` / `quantity`）、`color`、`size`、`composition`、
   `remark` / `remarks` 这几个字段，其他字段传了返回 400
   `invalid_request`；数量必须是非负数；`reason` 可不填，最长 500
   字符；`session_id` 可不填，填了也只是提示——服务端永远改最新
   一次盘点里该货号的那条货。旧值由服务端按库里存的货照抄进申请。
   同一货号同时只能有一个待处理的申请（重复申请返回 409
   `request_pending`）；货不在库里返回 404 `row_not_found`。成功返
   回 201 `{request}`（`old_values` / `new_values` 是对象）。
2. 管理员查看：`GET /api/edit-requests`，admin 或有
   `warehouse.manage` 权限的人能看，待处理的排在前面，再按创建时
   间倒序。
3. 管理员批准：`POST /api/edit-requests/:id/approve`。服务端把新值
   写进那条盘点记录（同时更新 `updated_at` / `updated_by`），申请
   状态变成 `approved`；改了颜色/码数等身份字段时，货号注册表里
   的身份键跟着更新，免得下次同步把改过的货当成另一种货改号；数
   量变化会重新算一次低库存（跌到阈值以下按低库存设置通知）。
4. 管理员驳回：`POST /api/edit-requests/:id/reject`，库里数据不动，
   申请状态变成 `rejected`。

批准 / 驳回都要 `admin.approveDelete` 权限（admin 默认有）。
已经决定过的申请再批准/驳回返回 400 `not_pending`，申请不存在
返回 404 `not_found`，要改的货已经不在库里返回 404
`row_not_found`。申请的创建、批准、驳回都会记进操作记录。

## 一键清空

`POST /api/admin/clear`，body `{scope, confirm: true}`，需要
`admin.clear` 权限（admin 默认有）。

- `scope`：`all`（全部业务数据）| `warehouse`（盘点 + 查货）|
  `suit`（西装订单）| `procurement`（采购单）|
  `bulk`（大货订单 + 客户，v10）。
- `confirm` 必须传 `true`，否则返回 400 `confirm_required`；
  `scope` 非法返回 400 `invalid_request`。
- 执行效果：把范围内所有行的 `deleted` 置为 1（同时更新
  `updated_at` / `updated_by`），并把存的 JSON 内容抹成 `{}`——
  盘点表、入库/出库记录、查货记录、订单全在内。下次 pull 各设备
  收到墓碑行（只剩 id / 表名 / `deleted` / `updated_at`，足够删
  本地行），业务数据本身不再留在库里。返回
  `{ok:true, scope, cleared_at, cleared:{<表名>: <行数>}}`，
  `cleared` 里除了业务表，还报这次连带清掉的各表行数。
- **连带清掉相关记录**：范围内业务的删除申请、修改数据申请
  （仅仓储）、小铃铛通知、操作记录，以及派生状态（低库存提醒
  状态、货号注册表、采购单已入库标记，按范围）一并清掉，给一个
  干净的开始。采购和西装范围同理，只清各自相关的。
- **保留的**：账号（`users` / `sessions` / `auth_codes`）永远不
  动，账号类操作记录（建号 / 改号）和低库存设置（阈值 / 通知
  人，属管理员配置）也保留。本次清空本身会记一条操作记录
  （谁清的、清了多少）——破坏性操作必须留痕，这是清空后操作
  记录里唯一剩下的一条业务相关记录。
- **防复活**：已打墓碑的行，旧手机再把本地副本 push 上来会被
  服务端跳过（响应 `skipped_deleted` 列出），不会复活；同批的
  新数据照常同步。清空还会按范围记一个清空时间点，pull 响应
  带 `clear_epochs`，手机可据此删掉清空前没上传过的本地记录。
- R2 照片尽力清理：服务端从被清空的行里找出 `photos/` 开头的
  key 并删除，失败不影响清空结果（个别孤儿照片可能残留）。

## 操作记录（audit log，操作记录）

每次写操作都会记一条，存在 `audit_log` 表，管理员可查。
每条记录：`id`、`user_id`、`username`、`action`、`table_name`、
`row_id`、`detail`、`created_at`。

记什么：

| action | 什么时候记 | detail |
| --- | --- | --- |
| `push` | 每次 push 的每一条改动（各记一条） | `<表名>:<行id>` |
| `delete_request_create` | 用户提删除申请 | 申请 id |
| `delete_request_approve` | 批准删除申请（大货可为老板/文员A/管理员） | 申请 id |
| `delete_request_reject` | 驳回删除申请（大货可为老板/文员A/管理员） | 申请 id |
| `clear` | 一键清空 | `<scope>:<每张表的行数 JSON>` |
| `user_create` | 管理员建号 | 新用户名 |
| `user_patch` | 管理员改号（角色 / duty / 权限 / 密码 / 停用） | 用户名 |
| `settings_update` | 管理员改低库存设置（v4） | 改了哪几项，如 `low_stock_threshold=50, low_stock_recipients=[2]` |

不记的：登录/登出、pull、照片上传/下载、一次性 code 的签发/兑换、
备份下载。记日志是尽力而为：写日志失败不会让本来成功的操作失败。

查询：`GET /api/admin/audit-log?limit=100&offset=0`（admin 才能查），
最新在前。`limit` 默认 100，限制在 1–200 之间；`offset` 默认 0。
返回 `{entries: [...], total: <总条数>}`。

## 通知（工作台小铃铛）

工作台右上角的小铃铛读 `GET /api/notifications`，有未读时显示数字；点开列表，点一条按它的 `link` 跳到对应页面；已读的点一下、或点“全部已读”调 `POST /api/notifications/read`。

通知什么时候产生（都是服务端写，前端不用自己造）：

| type | 什么时候写 | 给谁 | link 跳到哪 |
| --- | --- | --- | --- |
| `delete_request` | 有人提删除申请 | 所有管理员；大货订单的申请另加所有有 `bulk.approve` 的人（老板/文员A，与管理员去重） | `admin-delete-requests`（删除申请审批页） |
| `edit_request`（v6） | 有人提修改数据申请 | 所有管理员 | `admin-edit-requests`（修改申请审批页） |
| `po_new` | 同步上传一张新采购单 | 按这张单的 `visible_to` 能看到它的人，上传者本人除外 | `warehouse-check-domestic`（查货-国内货物页） |
| `delete_decision` | 批准/驳回删除申请（大货可由老板/文员A/管理员批，其它表管理员批） | 当初申请人 | 仓库 `warehouse`、西装 `suit`、采购 `procurement`、大货 `bulk` |
| `edit_decision`（v6） | 管理员批准/驳回修改数据申请 | 当初申请人 | `warehouse`（仓库货物查询页） |
| `order_status_request`（v10） | 普通文员申请改大货订单状态 | 所有有 `bulk.approve` 的人 + 管理员 | `bulk`（大货订单页） |
| `order_status_decision`（v10） | 状态申请被批准/驳回 | 当初申请人 | `bulk`（大货订单页） |
| `order_edit_request`（v11） | 文员申请修改大货订单数据 | 所有有 `bulk.approve` 的人 + 管理员 | `bulk`（大货订单页） |
| `order_edit_decision`（v11） | 订单修改申请被批准/驳回 | 当初申请人 | `bulk`（大货订单页） |
| `low_stock`（v4） | 某编码的最新数量刚跌到阈值或以下 | 按低库存设置通知的人（默认老板 + 采购），上传者本人除外 | `warehouse-lookup`（仓库货物查询页） |

`body` 是中文一句话：删除申请写“谁申请删除什么、原因是什么”；修改申请写“谁申请修改哪个货号的数据、原因是什么”；新采购单写“采购日期、运输方式、预计到达时间、共几项、柜号（海运才有）”；审批结果写“你申请删除什么已通过/已被驳回”或“你申请修改货号什么的数据已通过/已被驳回”；低库存写“库存不足：编码（品名）仅剩 X 件，低于设定的 Y 件。”（品名、单位取自最新那次盘点里这一行的数据，没有就不写）。

注意：通知不进备份导出；删通知没有接口，旧通知留在表里（数据量很小）。

## 低库存提醒（v4）

### 管理员设置：`GET /api/settings` / `POST /api/settings`

```json
// GET /api/settings（任何登录用户）→
{
  "low_stock_threshold": 10,
  "low_stock_recipients": ["<老板的用户id>", "<采购的用户id>"],
  "low_stock_recipients_default": true
}
```

- `low_stock_threshold`：默认阈值，没填过就是 **10**。
- `low_stock_recipients`：通知人的用户 id 数组。没设过时返回默认值：
  所有**未停用**、duty 是 `老板` 或 `采购` 的账号（按用户名排序）。
  `low_stock_recipients_default` 为 `true` 表示当前用的是这个默认值。
- `POST /api/settings`（仅 admin）：body 里只传要改的键，没传的键不
  动；两个键都不传返回 400 `invalid_request`。
  - `low_stock_threshold`：非负整数，最大 1000000；数字或纯数字
    字符串都可以（`"25"` 会存成 25）；小数、负数、非数字返回 400
    `invalid_request`。
  - `low_stock_recipients`：用户 id 的数组；空数组 `[]` 表示谁也不
    通知；出现不存在的用户 id 返回 400 `invalid_request`（停用的
    账号可以填，但通知时会被跳过）。重复的 id 会去重，最多 100 个。
  - 成功返回改完之后的有效设置（和 GET 同样的形状）。改动会记进
    操作记录（action `settings_update`）。
- 改完设置**立即生效**：改阈值或改通知人之后，服务端马上重算一次；
  已经低于新阈值的货会立刻通知（这一次不排除任何人——管理员是在
  配通知，不是在传库存数据）。

### 每件货自己的阈值：字段名 `low_stock_threshold`

入库时（仓库站）和写采购单时（采购站）可以给一件货单独设一个值，
存在那一行的 `data` 里，和这一行一起同步上来：

| 存在哪 | 怎么放 | 认哪个编码 |
| --- | --- | --- |
| 仓库盘点 `warehouse_sessions` 的 `data.items[]` | 每项加 `low_stock_threshold`（数字） | `item.code` |
| 仓库查货/入库记录 `warehouse_checks` 的 `data.rows[]` | 每行加 `low_stock_threshold`（数字） | `row.newCode`，没有就用 `row.code` |
| 采购单 `purchase_orders` 的 `data.rows[]` | 每行加 `low_stock_threshold`（数字） | `row.code`（采购单上这行填的仓库编码） |

**注意——采购单上设的值什么时候生效**：采购单上的行通常还没有仓
库编码（编码是入库时才生成的），所以只写在采购单上的值，服务端
暂时对不上任何编码。**仓库站在“一键入库”把货入进来的时候，必须
把采购单那行上的 `low_stock_threshold` 抄到新入库的货上**（入库存
盘点项里，或入库记录行里，二选一，服务端两边都认）。抄过去之后，
这件货就按它自己的值判断。

没设过自己的值的货，用管理员设的默认阈值。

### 什么时候判断、什么时候通知

- **触发点**：一次同步上传（`POST /api/sync/push`）里有仓库盘点、
  查货/入库记录或采购单的改动时，服务端在写完数据后重算一次；管
  理员改设置（`POST /api/settings`）时也重算一次。
- **最新数量**：按仓库站货物查询的算法——盘点按盘点日期从新到旧，
  每种编码取第一次出现的数量；数量为空或不是数字的货不参与（和查
  询页上显示“—”的货一样，永远不算低库存）。
- **有效阈值**：这件货自己的值（上面三张表里最新设的那一个）优先，
  没有就用管理员的默认值。
- **去重（一次低库存事件只通知一次）**：服务端在 `low_stock_alerts`
  表里按编码记状态。数量刚跌到阈值或以下、且这次事件还没通知过，
  才发通知；之后数量一直低着，再上传也不重复发；数量回升到阈值以
  上，事件结束；再跌下来，重新通知一次。货从最新数据里消失（比如
  最新盘点里没它了），事件也算结束。
- **通知谁**：按设置里的通知人（默认老板 + 采购），只发给现在还存在
  且未停用的账号；**上传这次数据的那个人不通知**（自己传的数，不用
  铃铛再提醒自己一遍）。
- **通知内容**：`type` 是 `low_stock`，标题 `库存不足提醒`，`link`
  是 `warehouse-lookup`（工作台铃铛点开跳到仓库货物查询页——工作
  台要新加这个 link 的跳转，和已有的 `warehouse`、`warehouse-check-domestic`
  一样处理）。
- **尽力而为**：判断和写通知失败不会让同步或改设置失败。
- **一键清空**：清仓库范围（`warehouse` 或 `all`）时，`low_stock_alerts`
  里的状态一起清掉（数据都没了，事件自然结束）；清西装/采购范围时
  不动它。
- **一键清空（v5）**：清仓库范围（`warehouse` 或 `all`）时，货号注册
  表 `codes` 也一起清掉（仓库空了，货号可以重新发）；已入库标记
  `po_stocked_in` 在清仓库、清采购、`all` 时都清掉（货没了或单没了，
  标记也就没意义了）。只清西装范围时两个表都不动。

## 采购单已入库标记与货号注册表（v5）

### 为什么要有这两个东西

仓库站是多台手机在用。v4 之前有两个保证只靠各手机自己做：

1. **已入库标记只在手机本地**：A 手机把一张采购单入了库，B 手机
   不知道，还能再入一次，数量就翻倍了。
2. **货号只在上传前由本机比对**：两台手机同时传，或者那次拉取
   失败了还照常传，就可能同号不同货；查询按货号去重只取最新一
   条，另一件货就被盖住了。

v5 把这两道检查搬到服务端：入库状态和货号归属都以服务端的记录
为准，手机只负责传数据和按返回结果改本地。

### 已入库标记：`POST /api/po-stock-in` / `GET /api/po-stock-in`

```json
// POST /api/po-stock-in（要 warehouse.inbound 权限），body：
{ "po_id": "<采购单的服务端 id>", "session_id": "<入库记录 id，可不传>" }
// 第一次入库 → 200
{ "ok": true, "stocked_in_at": 1796367914000, "stocked_in_by": "ruku" }
// 同一张单第二次入库 → 409（第一次的日期和查货人原样返回）
{ "error": "already_stocked_in", "stocked_in_at": 1796367914000, "stocked_in_by": "ruku" }
```

- 客户端在“一键入库”成功后调一次 POST（不要只在本地写标记）。
  拿到 409 就告诉用户“这张单已经入过库了，什么时候、谁入的”，
  不要再入一遍。
- 客户端登录后（或打开国内货物页之前）调一次 GET，刷新本地的已
  入库标记，这样别的手机入过的单，本机也不会再入。
- `po_id` 必须用采购单的服务端 id。用 Excel 导进来的采购单在服务
  端没有这一行：客户端要先给它生成一个稳定的 id 并把它同步上去，
  再拿这个 id 调入库接口——否则服务端拦不住（服务端不校验这张单
  在不在，因为 Excel 导入的单可能还没同步上来）。
- 两次调用都记进操作记录（`po_stock_in` / `po_stock_in_duplicate`，
  尽力而为，记失败不影响接口本身）。

### 货号注册表：push 时自动检查、自动改号

客户端什么都不用多传：同步上传仓库盘点时，服务端自动检查每一
个带货号的货（`data.items[]` 里 `code` 不为空的项）：

| 情况 | 服务端怎么做 |
| --- | --- |
| 货号没人用过 | 登记下来，原样保留 |
| 货号已登记且是同一种货 | 保留（同一种货沿用原号） |
| 货号已登记但是另一种货 | 自动改一个新号（同一系列下一个没用过的序号），存在库里的就是改完的号；push 返回里用 `renamed_codes` 告诉客户端 |
| 货号是新的（没人登记过） | 直接登记，原样保留 |

- **同一种货的判断**：按货品的“身份”比对——成衣/辅料是小分类 +
  颜色 + 码数 + 品名 + 归属；布料再加成分、克重、支数、密度、
  经向、纬向、门幅。身份里的文字先去首尾空格、再转小写再比。
  小分类不用客户端那个每台手机都不一样的随机 id，而用货号本身
  的系列前缀（`FG-TS`、`FB-CO`……）来认——前缀和（大分类、
  小分类）是一一对应的，所以分法和客户端完全一致。
- **改号是稳定的**：同一件货反复上传（比如客户端没收到上一次
  的返回、以为没传上去又传了一遍），每次都会改到同一个新号，
  不会越改越多。
- **push 永远不会因为撞号而失败**：只改号，不报错。`renamed_codes`
  没改号时是空数组 `[]`。
- **客户端必须做的事**：push 返回里如果 `renamed_codes` 非空，按
  里面的 `old_code → new_code` 更新本机那件货的货号（包括盘点表、
  历史记录和计数器），并在同步完成的提示里告诉用户改了哪些号。
  不更新的话，下次上传还会再改一次（结果一样，不会出错，但用户
  会反复看到改号提示）。
- **注册表第一次用时自动补齐**：v4 时期已上传的货号不用重新上传，
  第一次 v5 同步时服务端自动从已有盘点里登记一遍（先上传的先得号）。
  货号一旦登记就不再释放——删了盘点也不会把号让出来重发（和客户
  端“删掉的序号永不重用”一致）。
- **注册表查不到也不要紧**：如果 v5 的表还没建好（迁移还没跑），
  注册检查直接跳过，同步按 v4 的样子照常进行。
- **备份和清空**：备份里含 `po_stocked_in` 和 `codes` 两张表（恢复
  后已入库状态和货号归属不丢）；一键清空时按上面“低库存提醒”一节
  末尾的规则一起清。

## 备份

两份备份，都是同一份导出内容（`{exported_at, tables}`）：

- **每周自动备份**：`wrangler.toml` 的 `[triggers]` 里配了
  `crons = ["0 2 * * 0"]`，每周日 02:00 UTC 自动跑，把全库快照写进
  R2（`zptbphotos` 桶，和照片同一个桶），路径是
  `backups/<YYYY-MM-DD>/tables.json`（日期是 UTC 日期）。
- **手动下载**：`GET /api/admin/backup`（admin 才能下），直接返回
  同样的 JSON。

导出内容：`users`（不含 `password_hash` / `salt`，含 `duty` 和
`permissions`）、四个业务表（全部行，包括 `deleted=1` 的墓碑行）、
`delete_requests`、`audit_log`、`settings`、`low_stock_alerts`（v4：
低库存设置和去重状态也备份，恢复后阈值/通知人不丢，已经通知过的
事件不会再通知一遍）、`po_stocked_in`、`codes`（v5：已入库状态和
货号归属也备份，恢复后不会让一张单重复入库、也不会把号重发给
别的货）。定时备份失败不会告警（静默跳过），
想确认有没有备上，去 R2 看当天 `backups/<日期>/tables.json`
在不在。

## API 契约

基地址：`https://zptb-api.1316668677.workers.dev`

CORS：允许
`https://zptb-warehouse.1316668677.workers.dev`、
`https://zptb-suit.1316668677.workers.dev`、
`https://zptb-cai-gou.1316668677.workers.dev`、
`https://zptb-orders.1316668677.workers.dev`、
`https://zptb-hub.1316668677.workers.dev`；
允许 `Authorization`、`Content-Type`、`X-Photo-Id`、`X-Photo-Site`；
处理 OPTIONS 预检。每个响应都带 CORS 头。

除 `/api/health` 和 `/api/auth/login`、`/api/auth/exchange` 外，
所有接口都要 `Authorization: Bearer <token>`，无效返回 401 JSON。
没权限返回 403 JSON。错误体一律 `{"error": "<code>"}`。

| 方法与路径 | 权限 | 请求 / 响应 |
| --- | --- | --- |
| `GET /api/health` | 无 | → `{ok:true}` |
| `POST /api/auth/login` | 无 | `{username,password}` → `{token, user:{id,username,role,duty,permissions}}`；错了返回 401 `invalid_credentials`（不区分是账号错、停用还是密码错） |
| `POST /api/auth/logout` | 登录 | → `{ok:true}`，删掉本次会话 |
| `GET /api/auth/me` | 登录 | → `{user:{id,username,role,duty,disabled,permissions,created_at}}` |
| `GET /api/users` | 登录 | → `{users:[{id,username,duty,role}]}`，只含未停用账号，按用户名排序；绝不含密码哈希和盐，供采购选采购单可见人、所有人看账号列表用 |
| `POST /api/auth/code` | 登录 | → `{code, expires_at}`；5 分钟有效，一次性，每人同时只留一个 |
| `POST /api/auth/exchange` | 无（凭 code） | `{code}` → `{token, user}`；code 用过/过期返回 401 |
| `POST /api/sync/push` | 按行校验（见“权限模型”一节） | `{changes:[{table,id,data,deleted}]}` → `{ok:true, server_time, applied, skipped_deleted, renamed_codes}`；服务端统一打 `updated_at`；超过 50 条自动分块；`deleted=1` 只有 admin 能推；已打墓碑的行被旧手机重推会被跳过并列进 `skipped_deleted:[{table,id}]`，不会复活；`renamed_codes` 是本次被服务端改号的货（`[{old_code, new_code, item_key}]`，没改号时是 `[]`，见“采购单已入库标记与货号注册表”） |
| `GET /api/sync/pull?since=<ms>` | 按 view 权限过滤各表，采购单再按 `visible_to` 过滤 | → `{rows:[{table,id,data,updated_at,deleted,updated_by}], server_time, clear_epochs}`；含 `deleted=1` 的墓碑行，客户端据此删本地行；`updated_at >= since`（边界行可能重复下发，按 id 合并即可）；`clear_epochs` 是各范围最近一次一键清空的时间点，客户端据此删清空前的本地记录 |
| `POST /api/photos` | 对应站的 `add`/`create` 或 `edit` 任一 | 请求头 `X-Photo-Site: warehouse\|suit\|procurement`、`X-Photo-Id: <客户端UUID>`，body 是图片字节 → `{key}`；key 形如 `photos/<photoId>/<时间戳>.jpg` |
| `GET /api/photos/<key>?site=<站名>` | 对应站的 `view` | → 图片字节（`image/jpeg`），没有返回 404 |
| `POST /api/delete-requests` | 登录（任何用户） | `{table, row_id, reason?}` → `201 {request}`；重复申请 400 `request_pending`，行不存在/已删 404 `row_not_found` |
| `GET /api/admin/delete-requests` | admin | → `{requests:[...]}`，待处理的在前，再按创建时间倒序 |
| `POST /api/admin/delete-requests/:id/approve` | admin + `admin.approveDelete` | → `{request}`；目标行打上 `deleted=1`，申请变 `approved`；已决定过返回 400 `not_pending` |
| `POST /api/admin/delete-requests/:id/reject` | admin + `admin.approveDelete` | → `{request}`；行不动，申请变 `rejected`；已决定过返回 400 `not_pending` |
| `GET /api/bulk/delete-requests` | `bulk.view` | → `{requests:[...]}`（只含大货订单删除申请，每行附 `order_no` + `order_summary`）；审批人看全部 pending，普通人看自己发起的（见 v12 章节） |
| `POST /api/bulk/delete-requests/:id/approve` | `bulk.approve` | → `{request}`（附 `order_no` + `order_summary`）；订单行打墓碑并抹掉内容，申请变 `approved`，通知发起人；非大货表的申请 404，已决定过 400 `not_pending` |
| `POST /api/bulk/delete-requests/:id/reject` | `bulk.approve` | → `{request}`（附 `order_no` + `order_summary`）；订单不动，申请变 `rejected`，通知发起人；非大货表的申请 404，已决定过 400 `not_pending` |
| `POST /api/edit-requests` | `warehouse.edit` | `{code, session_id?, changes, reason?}` → `201 {request}`；`changes` 只认数量/颜色/码数/成分/备注；重复申请 409 `request_pending`，货不存在 404 `row_not_found`。客户端别名：`item_id` 可代替 `code`（`code` 为空或缺失时取 `item_id`；`item_id` 是客户端内部行 UUID 时会 404 `row_not_found`，属实报错），`row_id` 可代替 `session_id`（只认字符串） |
| `GET /api/edit-requests` | admin 或 `warehouse.manage` | → `{requests:[...]}`，待处理的在前，再按创建时间倒序 |
| `POST /api/edit-requests/:id/approve` | admin + `admin.approveDelete` | → `{request}`；新值写进最新一次盘点里该货号的记录，申请变 `approved`；身份字段变了会同步更新货号注册表；已决定过返回 400 `not_pending`，货不在库里返回 404 `row_not_found` |
| `POST /api/edit-requests/:id/reject` | admin + `admin.approveDelete` | → `{request}`；库里数据不动，申请变 `rejected`；已决定过返回 400 `not_pending` |
| `POST /api/admin/users` | admin | `{username,password,role?,duty?,permissions?}` → `201 {user}`；用户名重复返回 400 `username_taken`；密码最短 6 位；`duty` 最长 64 字符；不传 `permissions` 时按角色默认值 |
| `GET /api/admin/users` | admin | → `{users:[{id,username,role,duty,disabled,permissions,created_at}]}`，绝不含密码哈希 |
| `PATCH /api/admin/users/:id` | admin | `{role?,duty?,permissions?,disabled?,password?}` → `{user}`；改角色不给 permissions 时按新角色重置为默认值；最后一个管理员不能停用/降级，管理员不能停用/降级自己（400 `last_admin` / `cannot_change_self`）；停用会立刻删掉该用户全部会话 |
| `GET /api/admin/audit-log?limit=100&offset=0` | admin | → `{entries:[...], total}`，最新在前；`limit` 限制在 1–200 |
| `POST /api/admin/clear` | admin + `admin.clear` | `{scope:'all'\|'warehouse'\|'suit'\|'procurement'\|'bulk', confirm:true}` → `{ok:true, scope, cleared_at, cleared:{<表名>:<行数>}}`；业务行打墓碑并抹掉 JSON 内容，相关申请 / 通知 / 操作记录 / 派生状态一并清（见“一键清空”）；缺 `confirm:true` 返回 400 `confirm_required` |
| `GET /api/admin/backup` | admin | → `{exported_at, tables:{users, warehouse_sessions, warehouse_checks, suit_orders, purchase_orders, delete_requests, edit_requests, audit_log, settings, low_stock_alerts, po_stocked_in, codes}}`；用户不含密码哈希和盐 |
| `GET /api/notifications?limit=50&offset=0` | 登录 | → `{notifications:[{id,type,title,body,link,created_at,read_at}], unread_count}`，最新在前；只返回自己的通知；`limit` 限制在 1–100 |
| `POST /api/notifications/read` | 登录 | `{ids:[...]}` 或 `{all:true}` → `{read: <标为已读的条数>}`；只能标自己的通知为已读，别人的 id 传了也标不上 |
| `GET /api/settings` | 登录 | → `{low_stock_threshold, low_stock_recipients, low_stock_recipients_default}`；没设过时阈值 10，通知人默认老板 + 采购（见“低库存提醒”） |
| `POST /api/settings` | admin | `{low_stock_threshold?, low_stock_recipients?}`（只传要改的键）→ 改完后的有效设置（和 GET 同形）；阈值须是非负整数（≤1000000），通知人须是已存在的用户 id；改完立即重算低库存 |
| `POST /api/po-stock-in` | `warehouse.inbound` | `{po_id, session_id?}` → `200 {ok:true, stocked_in_at, stocked_in_by}`；同一张单第二次入库返回 409 `{error:'already_stocked_in', stocked_in_at, stocked_in_by}`（第一次入库的日期和查货人）；采购单已被删除/清空返回 404 `row_not_found`；`po_id` 为空/不是字符串返回 400 `invalid_request` |
| `GET /api/po-stock-in` | `warehouse.view` | → `{stocked_in:[{po_id, stocked_in_at, stocked_in_by}]}`，按入库时间排序；供客户端登录后刷新本地已入库标记 |
| `POST /api/bulk/:id/status` | `bulk.edit` | `{status:'pending'\|'producing'\|'delivered'}` → 有 `bulk.approve` 直接改 `{ok:true, applied:true, status, order_id}`；没有的建申请 `201 {ok:true, applied:false, request}` 并通知审批人；同订单已有 pending 申请 409，订单不存在/已删 404，status 非法 400（见 v10 章节） |
| `GET /api/bulk/status-requests` | `bulk.view` | → `{requests:[...]}`（每行附 `order_no`）；审批人看全部 pending，普通人看自己发起的 |
| `POST /api/bulk/status-requests/:id/approve` | `bulk.approve` | → `{request}`；状态写进订单行，通知发起人；订单已删 404，已决定过 400 `not_pending` |
| `POST /api/bulk/status-requests/:id/reject` | `bulk.approve` | → `{request}`；订单不动，通知发起人；已决定过 400 `not_pending` |
| `POST /api/bulk/:id/edit-request` | `bulk.edit` | `{new_data, changes_summary?}` → `201 {request}`（含解析后的 `old_data`/`new_data` + `order_no`），通知审批人；同订单已有 pending 编辑申请 409，订单不存在/已删 404，`new_data` 非对象 400（见 v11 章节） |
| `GET /api/bulk/edit-requests` | `bulk.view` | → `{requests:[...]}`（每行附 `order_no`，`old_data`/`new_data` 为对象）；审批人看全部 pending，普通人看自己发起的 |
| `POST /api/bulk/edit-requests/:id/approve` | `bulk.approve` | → `{request}`；`new_data` 写进订单行（单号/状态/接单人/创建时间保留现值），通知发起人；订单已删 404，已决定过 400 `not_pending` |
| `POST /api/bulk/edit-requests/:id/reject` | `bulk.approve` | → `{request}`；订单不动，通知发起人；已决定过 400 `not_pending` |
| `POST /api/files` | `bulk.create` 或 `bulk.edit` | `{name, content_type, data_base64}` → `201 {key, name, content_type, size}`；上限 10MB，key `files/bulk/<uuid>/<原文件名>`；危险扩展名/content_type 400（见 v10 章节） |
| `GET /api/files/<key>` | `bulk.view` | → 文件字节 + 登记的 Content-Type + attachment 文件名 + nosniff；无登记 404 |
| `GET /api/bulk/config` | `bulk.view` | → `{sizes, styles, colors}`；没设过给默认值（见 v10 章节） |
| `POST /api/bulk/config` | `bulk.edit` | `{sizes?, styles?, colors?}` → 更新后的全量配置；每值非空字符串数组、每项 ≤40 字、总数 ≤100，否则 400 |

## 文件

| 文件 | 说明 |
| --- | --- |
| `wrangler.toml` | Worker 名 `zptb-api`，D1 绑定 `DB`（zptb-shared）、R2 绑定 `PHOTOS`（zptbphotos），`[triggers]` 每周日 02:00 UTC 自动备份 |
| `schema.sql` | v5 建表：`users`、`sessions`、`auth_codes` + 四个业务表 + `delete_requests` + `audit_log` + `notifications` + `settings` + `low_stock_alerts` + `po_stocked_in` + `codes`。只用于全新装机，不要对线上 v1 库重跑（见“从 v1 升级到 v2”） |
| `migrate-v2.sql` | v1 → v2 迁移：给 `users` 加 `duty` 列，新建 `delete_requests` 和 `audit_log`。只对线上 v1 库跑一次 |
| `migrate-v3.sql` | v2 → v3 迁移：新建 `notifications` 及索引。只对线上 v2 库跑一次 |
| `migrate-v4.sql` | v3 → v4 迁移：新建 `settings` 和 `low_stock_alerts`。只对线上 v3 库跑一次 |
| `migrate-v5.sql` | v4 → v5 迁移：新建 `po_stocked_in` 和 `codes` 及索引。只对线上 v4 库跑一次 |
| `test-v3.mjs` | v3 本地测试（通知）：`node test-v3.mjs`，不联网、不碰线上库 |
| `test-v4.mjs` | v4 本地测试（低库存设置 + 按件阈值 + 去重）：`node test-v4.mjs`，不联网、不碰线上库 |
| `migrate-v10.sql` | v9 → v10 迁移：新建 `bulk_orders`、`customers`、`order_status_requests`、`file_objects` 及索引。Worker 也会懒建表，迁移跑一次即可 |
| `test-v10.mjs` | v10 本地测试（大货订单权限/同步/状态审批/文件/配置/清空）：`node test-v10.mjs`，不联网、不碰线上库 |
| `migrate-v11.sql` | v10 → v11 迁移：新建 `bulk_edit_requests` 及索引。Worker 也会懒建表，迁移跑一次即可 |
| `test-v11.mjs` | v11 本地测试（大货订单编辑审批）：`node test-v11.mjs`，不联网、不碰线上库 |
| `test-v12.mjs` | v12 本地测试（大货订单删除审批）：`node test-v12.mjs`，不联网、不碰线上库 |
| `test-v5.mjs` | v5 本地测试（采购单已入库标记 + 货号注册表）：`node test-v5.mjs`，不联网、不碰线上库 |
| `src/index.js` | 全部路由、鉴权、权限校验、同步、照片、删除申请、清空、操作记录、备份、货号注册、入库标记 |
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
  数量级。备份现在由每周定时任务自动写 R2，管理员也可以随时手动下载
  （见“备份”），不用再定期跑 `wrangler d1 export`。
