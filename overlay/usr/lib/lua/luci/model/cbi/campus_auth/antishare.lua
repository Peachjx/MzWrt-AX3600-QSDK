local m, s, o

m = Map("campus_auth", translate("反多设备检测"),
	translate("校园网常用 TTL、IPID、TCP MSS、UA、NTP 等指纹识别共享上网。以下选项用于统一/修正这些指纹，降低被检测概率。修改后会自动重载防火墙规则。"))

s = m:section(NamedSection, "antishare", "antishare", "")
s.addremove = false

o = s:option(Flag, "ttl_enabled", translate("修正 TTL"))
o = s:option(Value, "ttl_value", translate("TTL 值"))
o.default = "128"
o.datatype = "uinteger"
o:depends("ttl_enabled", "1")

o = s:option(Flag, "timestamp_enabled", translate("清除 TCP 时间戳"))

o = s:option(Flag, "disable_offload", translate("关闭硬件 NAT 卸载"),
	translate("硬件卸载可能绕过 TTL/MSS 修正规则，建议开启。"))

o = s:option(Flag, "ipid_enabled", translate("随机化 IPID"))

o = s:option(Flag, "mss_enabled", translate("修正 TCP MSS"))
o = s:option(Value, "mss_value", translate("MSS 值"))
o.default = "1412"
o.datatype = "uinteger"
o:depends("mss_enabled", "1")

o = s:option(Flag, "flash_enabled", translate("闪连检测规避"))

o = s:option(Flag, "ntp_enabled", translate("NTP 流量本地化"))

o = s:option(Flag, "ua_enabled", translate("统一 User-Agent"))
o = s:option(ListValue, "ua_mode", translate("UA 处理模式"))
o:value("redirect", "重定向改写")
o:value("proxy", "代理改写")
o:value("off", "关闭")
o:depends("ua_enabled", "1")
o = s:option(Value, "ua_string", translate("伪装 UA 字符串"))
o:depends("ua_enabled", "1")

o = s:option(Flag, "discovery_enabled", translate("发现协议过滤"))

o = s:option(Flag, "icmp_ttl_enabled", translate("修正 ICMP TTL"))

o = s:option(Flag, "dpi_desync", translate("DPI 乱序（实验性）"))

return m
