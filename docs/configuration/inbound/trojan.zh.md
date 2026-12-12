### 结构

```json
{
  "type": "trojan",
  "tag": "trojan-in",

  ... // 监听字段

  "users": [
    {
      "name": "sekai",
      "password": "8JCsPssfgS8tiRwiMlhARg=="
    }
  ],
  "tls": {},
  "fallback": {
    "server": "127.0.0.1",
    "server_port": 8080
  },
  "fallback_for_alpn": {
    "http/1.1": {
      "server": "127.0.0.1",
      "server_port": 8081
    }
  },
  "multiplex": {},
  "transport": {}
}
```

### 监听字段

参阅 [监听字段](/zh/configuration/shared/listen/)。

### 字段

#### users

未配置 `http_auth` 时必填。

Trojan 用户。

#### tls

TLS 配置，参阅 [TLS](/zh/configuration/shared/tls/#入站)。

#### fallback

!!! failure ""

    没有证据表明 GFW 基于 HTTP 响应检测并阻止 Trojan 服务器，并且在服务器上打开标准 http/s 端口是一个更大的特征。

回退服务器配置。如果 `fallback` 和 `fallback_for_alpn` 为空，则禁用回退。

#### fallback_for_alpn

为 ALPN 指定回退服务器配置。

如果不为空，ALPN 不在此列表中的 TLS 回退请求将被拒绝。

#### multiplex

参阅 [多路复用](/zh/configuration/shared/multiplex#入站)。

#### transport

V2Ray 传输配置，参阅 [V2Ray 传输层](/zh/configuration/shared/v2ray-transport/)。
#### http_auth.github_actions

在现有 `http_auth` 对象中增加 GitHub Actions 专用鉴权配置：

```json
{
  "github_actions": {
    "token_env": "GITHUB_ACTIONS_PROXY_TOKEN",
    "allowed_destinations": [
      "dotai-backend.prod.api.dotai.internal:80"
    ]
  }
}
```

`token_env` 指定存放 token 的环境变量名。GitHub Actions 客户端使用相同的值作为 Trojan 密码。凭据没有自动过期时间，可更新两端的值并重启服务来轮换。

`allowed_destinations` 指定精确的主机和端口。此凭据仅允许访问所列目标的 TCP 连接。其他凭据继续走原有 HTTP 鉴权。环境变量或目标清单为空时，配置校验失败。
