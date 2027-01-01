include $(TOPDIR)/rules.mk

PKG_NAME:=minigate
PKG_VERSION:=2027.1.1
PKG_RELEASE:=
PKG_LICENSE:=MIT
PKG_MAINTAINER:=MiniGate

include $(INCLUDE_DIR)/package.mk

define Package/$(PKG_NAME)
	SECTION:=luci
	CATEGORY:=LuCI
	SUBMENU:=3. Applications
	TITLE:=LuCI - MiniGate (DDNS + ACME + Reverse Proxy + Login Guard)
	DEPENDS:=+luci-base +luci-compat +nginx-ssl +nginx-mod-stream +openssl-util +wget +curl +jsonfilter +nftables
	PROVIDES:=luci-app-minigate
	CONFLICTS:=luci-app-minigate
	VERSION:=$(if $(CONFIG_USE_APK),$(subst -,-r,$(PKG_VERSION)),$(PKG_VERSION))
	PKGARCH:=all
endef

define Package/$(PKG_NAME)/description
Lightweight gateway management for OpenWrt: Cloudflare DDNS, Let's Encrypt SSL certificates,
Nginx reverse proxy, and SSH/LuCI brute-force ban (Login Guard) with LuCI web interface.
endef

define Package/$(PKG_NAME)/conffiles
/etc/config/minigate
endef

define Build/Compile
endef

define Package/$(PKG_NAME)/install
	# LuCI files
	$(INSTALL_DIR) $(1)/usr/lib/lua/luci/controller
	$(INSTALL_DIR) $(1)/usr/lib/lua/luci/model/minigate
	$(INSTALL_DIR) $(1)/usr/lib/lua/luci/view/minigate
	$(CP) ./luasrc/controller/minigate.lua $(1)/usr/lib/lua/luci/controller/
	if [ -d ./luasrc/model/minigate ]; then $(CP) ./luasrc/model/minigate/. $(1)/usr/lib/lua/luci/model/minigate/ 2>/dev/null || true; fi
	if [ -d ./luasrc/view/minigate ]; then $(CP) ./luasrc/view/minigate/*.htm $(1)/usr/lib/lua/luci/view/minigate/ 2>/dev/null || true; fi

	# Static LuCI resources (pre-compress .gz for OpenWrt uhttpd zero-CPU gzip transfer)
	$(INSTALL_DIR) $(1)/www/luci-static/resources/minigate
	if [ -d ./root/www/luci-static/resources/minigate ]; then \
		$(CP) ./root/www/luci-static/resources/minigate/. $(1)/www/luci-static/resources/minigate/ 2>/dev/null || true; \
		if command -v gzip >/dev/null 2>&1; then \
			find "$(1)/www/luci-static/resources/minigate" -type f \( -name '*.css' -o -name '*.js' \) | while IFS= read -r f; do \
				if gzip -9 -c "$$f" > "$$f.gz"; then \
					chmod 644 "$$f.gz"; \
				else \
					rm -f "$$f.gz"; \
				fi; \
			done; \
		fi; \
	fi

	# Backend scripts
	$(INSTALL_DIR) $(1)/usr/lib/minigate
	$(INSTALL_BIN) ./root/usr/lib/minigate/*.sh $(1)/usr/lib/minigate/
	$(INSTALL_DIR) $(1)/usr/lib/minigate/providers
	if [ -d ./root/usr/lib/minigate/providers ]; then $(INSTALL_BIN) ./root/usr/lib/minigate/providers/*.sh $(1)/usr/lib/minigate/providers/ 2>/dev/null || true; fi
	$(INSTALL_DIR) $(1)/usr/lib/minigate/proxy
	if [ -d ./root/usr/lib/minigate/proxy ]; then $(INSTALL_BIN) ./root/usr/lib/minigate/proxy/*.sh $(1)/usr/lib/minigate/proxy/ 2>/dev/null || true; fi
	$(CP) ./root/usr/lib/minigate/geo $(1)/usr/lib/minigate/

	# Login guard nftables sets and rules, loaded by fw4 on every reload
	$(INSTALL_DIR) $(1)/usr/share/nftables.d/table-pre
	$(INSTALL_DIR) $(1)/usr/share/nftables.d/chain-pre/input
	$(INSTALL_DATA) ./root/usr/share/nftables.d/table-pre/20-minigate-login-guard.nft $(1)/usr/share/nftables.d/table-pre/
	$(INSTALL_DATA) ./root/usr/share/nftables.d/chain-pre/input/20-minigate-login-guard.nft $(1)/usr/share/nftables.d/chain-pre/input/
	$(INSTALL_DATA) ./root/usr/share/nftables.d/table-pre/30-minigate-ports.nft $(1)/usr/share/nftables.d/table-pre/
	$(INSTALL_DATA) ./root/usr/share/nftables.d/chain-pre/input/30-minigate-ports.nft $(1)/usr/share/nftables.d/chain-pre/input/

	# Sysupgrade keep list
	$(INSTALL_DIR) $(1)/lib/upgrade/keep.d
	$(INSTALL_DATA) ./root/lib/upgrade/keep.d/minigate $(1)/lib/upgrade/keep.d/

	# Config
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./root/etc/config/minigate $(1)/etc/config/

	# Init script
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./root/etc/init.d/minigate $(1)/etc/init.d/

	# Interface hotplug hook for DDNS
	if [ -f ./root/etc/hotplug.d/iface/99-minigate-ddns ]; then \
		$(INSTALL_DIR) $(1)/etc/hotplug.d/iface; \
		$(INSTALL_BIN) ./root/etc/hotplug.d/iface/99-minigate-ddns $(1)/etc/hotplug.d/iface/; \
	fi

	# Data directories
	$(INSTALL_DIR) $(1)/etc/minigate/acme
	$(INSTALL_DIR) $(1)/etc/minigate/certs
	$(INSTALL_DIR) $(1)/etc/minigate/nginx
	$(INSTALL_DIR) $(1)/etc/minigate/nginx/sites
	$(INSTALL_DIR) $(1)/etc/minigate/nginx/streams
	$(INSTALL_DIR) $(1)/etc/minigate/login-guard
	chmod 700 $(1)/etc/minigate $(1)/etc/minigate/certs $(1)/etc/minigate/acme

	# i18n / translations
	$(INSTALL_DIR) $(1)/usr/lib/lua/luci/i18n
	[ ! -f ./po/zh-cn/minigate.po ] || $(STAGING_DIR_HOSTPKG)/bin/po2lmo ./po/zh-cn/minigate.po $(1)/usr/lib/lua/luci/i18n/minigate.zh-cn.lmo
endef

define Package/$(PKG_NAME)/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	chmod +x /etc/init.d/minigate
	chmod +x /usr/lib/minigate/*.sh 2>/dev/null || true
	[ -d /usr/lib/minigate/providers ] && chmod +x /usr/lib/minigate/providers/*.sh 2>/dev/null || true
	[ -d /usr/lib/minigate/proxy ] && chmod +x /usr/lib/minigate/proxy/*.sh 2>/dev/null || true
	[ -f /etc/hotplug.d/iface/99-minigate-ddns ] && chmod +x /etc/hotplug.d/iface/99-minigate-ddns 2>/dev/null || true
	[ -f /etc/config/minigate ] && chmod 600 /etc/config/minigate
	for d in /etc/minigate /etc/minigate/certs /etc/minigate/acme; do
		[ -d "$$d" ] && chmod 700 "$$d"
	done
	[ -x /usr/lib/minigate/migrate.sh ] && /bin/sh /usr/lib/minigate/migrate.sh || true
	[ -d /etc/minigate/acme/data/dnsapi ] && [ -f /usr/lib/minigate/acme.sh ] && /bin/sh /usr/lib/minigate/acme.sh prune >/dev/null 2>&1 || true
	/etc/init.d/minigate enable
	echo "MiniGate installed. Configure at: LuCI → Services → MiniGate"
}
endef

define Package/$(PKG_NAME)/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	/etc/init.d/minigate stop
	/etc/init.d/minigate disable
}
endef

$(eval $(call BuildPackage,$(PKG_NAME)))
