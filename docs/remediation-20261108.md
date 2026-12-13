# Trojan 修复说明（2026-11-08）

本轮修改管理程序和 Web 控制台；Trojan-Go 核心、数据库 schema、订阅 token 格式及外部 HTTP JSON 约定保持原有语义。现有用户不需要更换密码或导入格式。

## 公网分享端口

默认仍使用配置中的 `local_port`，以兼容直接监听部署。存在端口映射时，为 Web 进程设置 `TROJAN_PUBLIC_PORT`（1..65535）。当前 VPS 的预期发布配置是 `TROJAN_PUBLIC_PORT=443`，内部监听仍是 `127.0.0.1:1443`。

此环境变量只改变分享端点，不修改代理监听、防火墙或 Nginx。CLI 导出客户端配置时也需要相同环境变量；不根据 HTTP Host 或转发头自动猜测。显式空值/非法值返回错误。

## 行为变化

- 用户输入使用 SQL 参数绑定。QR GET 入口兼容保留，前端改 POST；仅管理员可访问，两者共享校验、`--` 选项边界和3秒时限。
- 请求和 panic 日志仅记录方法、路由模板、状态与时延，不包含 URL query、请求体、鉴权头或 panic 值。既有二维码 no-store 保留，其他敏感响应也禁止缓存。历史日志不会被本补丁清除。
- 主监听失败返回非零退出；配置要求 h2→81 时，必要的 h2c 监听失败也属于启动失败。可选 h2c 失败仅降级告警。
- 控制/状态查询不再自动下载或替换 systemctl，不再隐式重试。控制操作失败经 Msg 返回；超时不表示 systemd 作业被撤销。
- 运行期启动/重启不再隐式开防火墙。显式安装和改端口仍是独立管理操作。
- 日志跟随连接在取消/EOF/失败后终止并回收子进程。WebSocket 写入串行且有写入时限。
- 刷新合并而非丢弃；切页/登出会取消旧刷新，页代次阻止 A→B→A 旧响应渲染。超时覆盖响应体读取。
- 配置错误由调用者处理。写入锁覆盖完整读改写过程，跨进程按实际目标路径加锁，原子替换保留未知字段、权限、所有者与符号链接目标。

## 验证边界

新增 Go 回归只用临时配置、离线 SQL 驱动、虚拟 JWT/用户及 helper 子进程；不需要生产数据库。

需要写入 manager 数据的 HTTP 权限回归要求显式 `TROJAN_TEST_ROOT`，其规范路径必须是任务专用绝对目录且 basename 以 `trojan-remediation-` 开头。`TROJAN_CONFIG_PATH`、`TROJAN_MANAGER_DB_PATH`、`TROJAN_OPS_DATA_DIR` 必须位于该根目录内。未配置时安全跳过，隔离验收时这些必要用例必须实际执行。

真实 MySQL portal E2E 仍由 `PORTAL_HTTP_E2E=1` 显式启用；本轮没有生产/隔离 MySQL，故不启用且不将 skip 计作通过。30天容量测试为独立 opt-in 压力测试，跳过项另行报告。

前端离线回归：`node --test tests/frontend-refresh.test.cjs`。

Go 验证须在有上述测试路径、受限命令 PATH、无生产数据、无外网的非 root 环境运行：`GOTOOLCHAIN=local go test -p 1 -parallel 2 -timeout 90s ./...`；并发相关包额外运行 `go test -race`。不要在生产 root 环境直接运行测试。

## 发布门槛与回滚

`x/net v0.60.0` 要求 Go 1.26.0。现有 Go 1.26.2 只用于隔离开发验证；不得将其构建产物作为安全发布产物。使用已经可用且受维护的 Go 补丁版本，并先运行 `scripts/check-release-toolchain.sh`。该脚本禁止自动下载工具链；`toolchain go1.26.10` 是声明，不是已经安装/验证的证明。

发布前另行确认：备份当前 `/usr/local/bin/trojan`、trojan-web unit/drop-in 与代码改动；在隔离/预发布验证新二进制、分享端口、h2c、HTTP/2、WebSocket、鉴权和必要测试。仅在用户批准后替换 Web 二进制、设置公网分享环境变量、重启 trojan-web；不修改 `/usr/bin/trojan/trojan`、1443监听或Nginx路由。

出现回归时恢复 Web 二进制和原 unit/drop-in，再按批准的流程恢复服务。没有数据库迁移或 token 迁移；配置写入策略本身不要求改变既有配置格式。本轮不执行发布或回滚。
