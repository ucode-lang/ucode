#
# Copyright (C) 2020-2026 Jo-Philipp Wich <jo@mein.io>
#
# This is free software, licensed under the GNU General Public License v2.
# See /LICENSE for more information.
#

include $(TOPDIR)/rules.mk

PKG_NAME:=ucode
PKG_RELEASE:=1

# This Makefile lives inside the ucode source tree (openwrt/ucode) and builds
# the surrounding checkout in place, so no source tarball is required when
# ucode.git is used as package feed:
#
#   src-git  ucode https://github.com/jow-/ucode.git
#   src-link ucode /path/to/ucode.git/openwrt
#
PKG_SRCDIR:=$(CURDIR)/../..
PKG_VERSION:=$(if $(DUMP),x,$(shell \
	git -C $(PKG_SRCDIR) log -1 --date=format:"%Y.%m.%d" --format="%cd~%h" 2>/dev/null || \
	date -u -r $(PKG_SRCDIR)/CMakeLists.txt +%Y.%m.%d 2>/dev/null || \
	echo 0))

PKG_ABI_VERSION:=20230711
PKG_MAINTAINER:=Jo-Philipp Wich <jo@mein.io>
PKG_LICENSE:=ISC
PKG_LICENSE_FILES:=LICENSE

PKG_BUILD_DEPENDS:=libmd
HOST_BUILD_DEPENDS:=libjson-c/host

include $(INCLUDE_DIR)/package.mk
include $(INCLUDE_DIR)/host-build.mk
include $(INCLUDE_DIR)/cmake.mk

CMAKE_SOURCE_DIR = $(PKG_SRCDIR)
HOST_CMAKE_SOURCE_DIR = $(PKG_SRCDIR)

CMAKE_OPTIONS += \
	-DSOVERSION=$(PKG_ABI_VERSION)

CMAKE_HOST_OPTIONS += \
	-DSOVERSION=$(PKG_ABI_VERSION) \
	-DBUILD_OPTIMIZE_SIZE=OFF \
	-DCMAKE_SKIP_RPATH=FALSE \
	-DCMAKE_INSTALL_RPATH="${STAGING_DIR_HOSTPKG}/lib"

ifeq ($(HOST_OS),Darwin)
  CMAKE_HOST_OPTIONS += \
	-DCMAKE_MACOSX_RPATH=1
else
  CMAKE_HOST_OPTIONS += \
	-DUSE_RPATH="${STAGING_DIR_HOSTPKG}/lib"
endif

# the host variant only provides the language runtime plus the modules
# needed to precompile scripts and templates
CMAKE_HOST_OPTIONS += \
	-DFS_SUPPORT=ON \
	-DIO_SUPPORT=ON \
	-DMATH_SUPPORT=ON \
	-DSTRUCT_SUPPORT=ON \
	-DDEBUG_SUPPORT=ON \
	-DZLIB_SUPPORT=ON \
	-DCRYPTO_SUPPORT=OFF \
	-DDIGEST_SUPPORT=OFF \
	-DFFI_SUPPORT=OFF \
	-DLOG_SUPPORT=OFF \
	-DNL80211_SUPPORT=OFF \
	-DRESOLV_SUPPORT=OFF \
	-DNETADDR_SUPPORT=OFF \
	-DRTNL_SUPPORT=OFF \
	-DSERIAL_SUPPORT=OFF \
	-DSOCKET_SUPPORT=OFF \
	-DUBUS_SUPPORT=OFF \
	-DUCI_SUPPORT=OFF \
	-DULOOP_SUPPORT=OFF


define Package/ucode/default
  SUBMENU:=ucode
  SECTION:=lang
  CATEGORY:=Languages
  TITLE:=Tiny scripting and templating language
endef

define Package/ucode
  $(Package/ucode/default)
  DEPENDS:=+libucode
endef

define Package/ucode/description
 ucode is a tiny script interpreter featuring an ECMAScript oriented
 script language and Jinja-inspired templating.
endef


define Package/libucode
  $(Package/ucode/default)
  SUBMENU:=
  SECTION:=libs
  CATEGORY:=Libraries
  TITLE+= (library)
  ABI_VERSION:=$(PKG_ABI_VERSION)
  DEPENDS:=+libjson-c
endef

define Package/libucode/description
 The libucode package provides the shared runtime library for the ucode interpreter.
endef

# 1: name
# 2: cmake symbol
# 3: depends
# 4: description
#
# note: both the depends and the description arguments are comma sensitive,
# $(call) splits macro arguments on top level commas, so neither of them may
# contain commas.
define UcodeModule
  UCODE_MODULES += ucode-mod-$(strip $(1))
  CMAKE_OPTIONS += -D$(strip $(2))=$(if $(CONFIG_PACKAGE_ucode-mod-$(strip $(1))),ON,OFF)
  PKG_CONFIG_DEPENDS += CONFIG_PACKAGE_ucode-mod-$(strip $(1))

 define Package/ucode-mod-$(strip $(1))
  $(Package/ucode/default)
  TITLE+= ($(strip $(1)) module)
  DEPENDS:=+ucode $(3)
 endef

 define Package/ucode-mod-$(strip $(1))/description
 $(strip $(4))
 endef

 define Package/ucode-mod-$(strip $(1))/install
	$(INSTALL_DIR) $$(1)/usr/lib/ucode
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/usr/lib/ucode/$(strip $(1)).so $$(1)/usr/lib/ucode/
 endef
endef


define Build/InstallDev
	$(INSTALL_DIR) $(1)/usr/lib $(1)/usr/include/ucode
	$(CP) $(PKG_INSTALL_DIR)/usr/include/ucode/*.h $(1)/usr/include/ucode/
	$(CP) $(PKG_INSTALL_DIR)/usr/lib/libucode.so* $(1)/usr/lib/
endef


define Package/ucode/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(CP) $(PKG_INSTALL_DIR)/usr/bin/u* $(1)/usr/bin/
endef

define Package/libucode/install
	$(INSTALL_DIR) $(1)/usr/lib
	$(CP) $(PKG_INSTALL_DIR)/usr/lib/libucode.so.* $(1)/usr/lib/
endef


$(eval $(call UcodeModule, \
	crypto, CRYPTO_SUPPORT, +libopenssl, \
	The crypto module provides hashes and HMACs. It also offers symmetric \
	ciphers and asymmetric signatures along with key generation and X.509 \
	certificate handling. Furthermore it provides TLS sockets backed by OpenSSL.))

$(eval $(call UcodeModule, \
	debug, DEBUG_SUPPORT, +libubox +libucode, \
	The debug plugin module provides runtime debugging and introspection facilities.))

$(eval $(call UcodeModule, \
	digest, DIGEST_SUPPORT, , \
	The digest module allows ucode scripts to use libmd digests.))

$(eval $(call UcodeModule, \
	ffi, FFI_SUPPORT, +libffi, \
	The ffi module allows calling foreign C functions through dynamically \
	loaded shared libraries.))

$(eval $(call UcodeModule, \
	fs, FS_SUPPORT, , \
	The filesystem plugin module allows interaction with the local file system.))

$(eval $(call UcodeModule, \
	io, IO_SUPPORT, , \
	The io module provides access to low level file descriptor read and write \
	operations.))

$(eval $(call UcodeModule, \
	log, LOG_SUPPORT, +libubox, \
	The log plugin module provides access to the syslog and libubox ulog APIs.))

$(eval $(call UcodeModule, \
	math, MATH_SUPPORT, , \
	The math plugin provides access to various <math.h> procedures.))

$(eval $(call UcodeModule, \
	netaddr, NETADDR_SUPPORT, , \
	The netaddr module provides operations on IPv4 and IPv6 network addresses. \
	It also supports MAC addresses and address ranges.))

$(eval $(call UcodeModule, \
	nl80211, NL80211_SUPPORT, +libnl-tiny +libubox, \
	The nl80211 plugin provides access to the Linux wireless 802.11 netlink API.))

$(eval $(call UcodeModule, \
	resolv, RESOLV_SUPPORT, , \
	The resolv plugin implements simple DNS resolving.))

$(eval $(call UcodeModule, \
	rtnl, RTNL_SUPPORT, +libnl-tiny +libubox, \
	The rtnl plugin provides access to the Linux routing netlink API.))

$(eval $(call UcodeModule, \
	serial, SERIAL_SUPPORT, , \
	The serial module allows reading from and writing to serial ports.))

$(eval $(call UcodeModule, \
	socket, SOCKET_SUPPORT, , \
	The socket plugin provides access to IPv4 and IPv6 as well as Unix and \
	packet socket APIs.))

$(eval $(call UcodeModule, \
	struct, STRUCT_SUPPORT, , \
	The struct plugin implements Python 3 compatible struct.pack/unpack functionality.))

$(eval $(call UcodeModule, \
	ubus, UBUS_SUPPORT, +libubus +libblobmsg-json, \
	The ubus module allows ucode template scripts to enumerate and invoke ubus procedures.))

$(eval $(call UcodeModule, \
	uci, UCI_SUPPORT, +libuci, \
	The uci module allows templates to read and modify uci configuration.))

$(eval $(call UcodeModule, \
	uloop, ULOOP_SUPPORT, +libubox, \
	The uloop module allows ucode scripts to interact with OpenWrt uloop event loop implementation.))

$(eval $(call UcodeModule, \
	zlib, ZLIB_SUPPORT, +zlib, \
	The zlib plugin allows ucode template scripts to de/compress gzip and zlib \
	compressed data streams.))

$(eval $(call BuildPackage,libucode))
$(eval $(call BuildPackage,ucode))

$(foreach mod,$(UCODE_MODULES), \
	$(eval $(call BuildPackage,$(mod))))

$(eval $(call HostBuild))
