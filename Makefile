# SPDX-License-Identifier: MIT
# luci-app-zwrt-pbr —— ZWRT 多出口策略路由与分流追踪诊断中心
#
# 纯上游 nftables fwmark + ip rule + dnsmasq nftset + TurboACC 流表联动，
# 零常驻进程（hotplug + procd 触发），支持按设备/IP/端口/域名指定出口与实时路由追踪测试。

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-zwrt-pbr
PKG_VERSION:=1.1.0
PKG_RELEASE:=1

PKG_LICENSE:=MIT
PKG_LICENSE_FILES:=LICENSE
PKG_MAINTAINER:=AA9skillz-BN

include $(INCLUDE_DIR)/package.mk

define Package/$(PKG_NAME)
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=ZWRT 多出口策略路由与诊断中心
  DEPENDS:=+luci-base +rpcd-mod-ucode +ip-full +nftables-json
  PKGARCH:=all
endef

define Package/$(PKG_NAME)/description
  ZWRT 多出口策略路由中心：自动发现有线 WAN、5G FM350、USB 手机共享等多出口，
  基于 nftables fwmark 与 ip rule 实现按设备/IP/端口/域名精细分流，内置路由 trace 诊断与 TurboACC 流表同步清理。
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Compile
endef

define Package/$(PKG_NAME)/conffiles
/etc/config/zwrt_pbr
endef

define Package/$(PKG_NAME)/install
	$(INSTALL_DIR) $(1)/www/luci-static/resources/view/zwrt-pbr
	$(INSTALL_DATA) ./htdocs/luci-static/resources/view/zwrt-pbr/overview.js \
		$(1)/www/luci-static/resources/view/zwrt-pbr/overview.js
	$(INSTALL_DATA) ./htdocs/luci-static/resources/view/zwrt-pbr/overview.css \
		$(1)/www/luci-static/resources/view/zwrt-pbr/overview.css

	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d
	$(INSTALL_DATA) ./root/usr/share/luci/menu.d/luci-app-zwrt-pbr.json \
		$(1)/usr/share/luci/menu.d/luci-app-zwrt-pbr.json

	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./root/usr/share/rpcd/acl.d/luci-app-zwrt-pbr.json \
		$(1)/usr/share/rpcd/acl.d/luci-app-zwrt-pbr.json

	$(INSTALL_DIR) $(1)/usr/share/rpcd/ucode
	$(INSTALL_DATA) ./root/usr/share/rpcd/ucode/zwrt-pbr.uc \
		$(1)/usr/share/rpcd/ucode/zwrt-pbr.uc

	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) ./root/usr/sbin/zwrt-pbr \
		$(1)/usr/sbin/zwrt-pbr

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./root/etc/init.d/zwrt-pbr \
		$(1)/etc/init.d/zwrt-pbr

	$(INSTALL_DIR) $(1)/etc/hotplug.d/iface
	$(INSTALL_DATA) ./root/etc/hotplug.d/iface/92-zwrt-pbr \
		$(1)/etc/hotplug.d/iface/92-zwrt-pbr

	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./root/etc/config/zwrt_pbr \
		$(1)/etc/config/zwrt_pbr

	$(INSTALL_DIR) $(1)/lib/upgrade/keep.d
	$(INSTALL_DATA) ./root/lib/upgrade/keep.d/luci-app-zwrt-pbr \
		$(1)/lib/upgrade/keep.d/luci-app-zwrt-pbr
endef

define Package/$(PKG_NAME)/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
/etc/init.d/zwrt-pbr enable >/dev/null 2>&1 || true
rm -f /tmp/luci-indexcache* 2>/dev/null
rm -rf /tmp/luci-modulecache/* 2>/dev/null
/etc/init.d/rpcd reload >/dev/null 2>&1 || true
exit 0
endef

define Package/$(PKG_NAME)/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
/usr/sbin/zwrt-pbr stop >/dev/null 2>&1 || true
/etc/init.d/zwrt-pbr disable >/dev/null 2>&1 || true
exit 0
endef

$(eval $(call BuildPackage,$(PKG_NAME)))
