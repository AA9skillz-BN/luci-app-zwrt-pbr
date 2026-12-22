# luci-app-zwrt-pbr

ZWRT 多出口策略路由与分流诊断中心（纯上游 `nftables fwmark + ip rule + dnsmasq nftset`，零常驻进程）。

## 核心特性
- **多出口自动发现**：自动识别 `wan`、`fm350`（5G）、`usbwan`（手机共享）及自定义出口并分配独立路由表（101–116）与 `fwmark`。
- **精细分流匹配**：支持按源 IP/CIDR/MAC、目标 IP/CIDR、TCP/UDP 端口及域名（经 `dnsmasq nftset`）路由，支持 `fallback`（离线回退）与 `strict`（离线阻断防泄漏）。
- **交互式 `trace` 诊断**：输入源 IP、目标 IP/域名、协议与端口，立即模拟命中规则、目标出口与离线回退决策。
- **TurboACC 流表自动联动**：策略变更后自动清理 `fw4` flowtable / 重载 TurboACC，防止旧加速流绕过新分流规则。
