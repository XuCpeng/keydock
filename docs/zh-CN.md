# KeyDock 中文入门

KeyDock 用一个网页管理多台电脑和手机的 SSH 公钥。登录时仍用原来的 SSH 客户端。管理服务器只分发授权，不参与会话。适用于能自行维护 Linux、SSH 和备份的个人用户。

**三个独立角色**

- 签名机保存签名密钥，负责最后审批。建议使用日常可信的 Mac 或 Linux 电脑。
- 中心服务保存公钥草稿、已签发的清单和同步回执。管理令牌只能编辑草稿。
- 每个被管理的 Linux 账户对应一个目标。定时任务在本机验签，写入专用文件。

## 第一次试用

下载 [Release](https://github.com/XuCpeng/keydock/releases) 中匹配系统的压缩包并核对 SHA256SUMS。也可以在仓库根目录使用 Rust 1.89 或以上版本执行 `cargo build --release --locked`。以下假定 keydock 已在 PATH 内。

```sh
keydock init "$HOME/keydock-owner" http://127.0.0.1:8787
keydock serve "$HOME/keydock-owner/trust.json" ./keydock.db
```

访问 <http://127.0.0.1:8787>。在 Mac 上运行 `pbcopy < "$HOME/keydock-owner/admin.token"`，粘贴到登录页。不要粘贴 owner.json、SSH 私钥或其他账号的口令。试用地址仅限本机。正式部署应从一开始就使用最终 HTTPS 域名，并只将 trust.json 复制到服务器。

1. 添加目标账户，例如 ID 为 web-01，登录名为 deploy。每个主机和用户名组合单独注册。签发后 ID 和登录名固定。
2. 在电脑或手机的 SSH 客户端生成 Ed25519 密钥对。只复制单行公钥。添加设备、填写简单英文标识并勾选目标。修改只保存为草稿。
3. 在签名机上查看变更。用各设备自己的公钥指纹交叉核对每一项，尤其注意新增账户和移除项。

```sh
keydock status "$HOME/keydock-owner"
keydock review "$HOME/keydock-owner"
# 将 REVIEW_SHA256 换成上一步最后打印的完整十六进制摘要
keydock publish "$HOME/keydock-owner" REVIEW_SHA256
keydock export "$HOME/keydock-owner" web-01 ./node-web-01.json
```

4. 在本机先试一次专用文件同步，以下操作不会改动现有 SSH 授权。

```sh
mkdir -m 755 managed
keydock sync ./node-web-01.json ./managed/deploy --bootstrap
ssh-keygen -lf ./managed/deploy
keydock sync ./node-web-01.json ./managed/deploy
```

## 正式接入

请按 [部署与恢复手册](operations.md) 逐项执行。节点凭据文件须直接保密传输。先验证独立应急密钥，再配置 OpenSSH 同时读取原始授权文件和托管文件。只在首次写入使用 --bootstrap。定时任务的文件名、实例名和真实 Linux 登录名必须一致。不要将同步输出指向现有 authorized_keys。

收到回执后，另开一个不复用连接的 SSH 会话，分别测试新密钥和应急密钥，再考虑删除原有授权。建议先试一个非关键账户。不要在此之前注销旧客户端。

## 常见情况

- **撤销设备**　编辑授权或移除设备，再次核对并签发。如果任一账户变为空，确认应急入口后给 publish 加 --allow-clear。撤权须等节点同步，既有连接不会自动中断，其他文件中的同一公钥仍可能有效。
- **发布中断**　先执行 `keydock retry "$HOME/keydock-owner"`。遇到 409 则刷新并重新核对。请勿在多台机器同时使用同一份签名目录。
- **离线超过七天**　已生效的文件继续可用。旧版本首次应用会被拒绝，重新核对并签发更高版本即可。
- **备份**　每次发布后加密备份整个签名目录。密钥文件自身不加密。数据库和签名目录分开保管，恢复时核对版本，不能回滚签名计数。
- **算法范围**　首版仅接收普通 Ed25519 公钥。tools/ssh-capabilities.sh 检查本机 OpenSSH 支持哪些算法，不会改变系统配置，也不代表实际会话已经采用后量子算法。

[安全边界](../SECURITY.md) · [手机界面](mobile.png)

## 从 0.1.0 升级

暂停编辑和签发，先用 `keydock status` 核对签名机和服务端版本，再备份完整签名目录、trust.json 和 SQLite 数据库。签名文件、归档和节点凭据应由运行用户持有，权限设为 0600。托管目录不能允许组或其他用户写入。

先升级中心服务，再升级签名机和节点。首次启动会校验已有数据并迁移回执。协议仍为 v1，保留原有密钥和托管文件，无需再次执行 `--bootstrap`。旧版签名目录首次升级后，导出时需要联网核对版本，直到下一次成功重试或签发。旧的审阅摘要需要重新生成。

网页可预览授权增减和清空风险。最终以签名机审阅结果为准。签发中断后先重试，确认送达后再导出节点配置。详见[升级与回退](operations.md#upgrading-from-010)。
