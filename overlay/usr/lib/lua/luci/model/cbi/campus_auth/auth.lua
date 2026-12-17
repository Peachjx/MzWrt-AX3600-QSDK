local m, s, o

m = Map("campus_auth", translate("网页认证"),
	translate("校园网 ePortal 网页认证设置。路由器代所有设备完成认证，支持锐捷等常见 Portal 协议，密码经 RSA 加密后保存。"))

s = m:section(NamedSection, "auth", "auth", "")
s.addremove = false

o = s:option(Flag, "enabled", translate("启用自动认证"))
o.rmempty = false

o = s:option(ListValue, "method", translate("认证协议"))
o:value("ruijie", "锐捷 (Ruijie ePortal)")
o:value("drcom", "Dr.COM")
o:value("normal", "普通 Portal")
o.rmempty = false

o = s:option(Value, "login_url", translate("认证接口地址"))
o.rmempty = false

o = s:option(Value, "username", translate("账号"))
o.rmempty = false

o = s:option(Value, "password_plain", translate("密码"),
	translate("明文密码仅用于调用加密程序，不会直接写入配置；实际保存的是加密后的密文。"))
o.password = true
o.rmempty = true

o = s:option(Flag, "force_relogin", translate("每次强制重新登录"))

o = s:option(Value, "probe_host", translate("联网探测地址"))
o.default = "114.114.114.114"

o = s:option(Value, "probe_interval", translate("探测间隔（秒）"))
o.default = "60"
o.datatype = "uinteger"

o = s:option(Value, "user_agent", translate("认证用 User-Agent"))

o = s:option(Value, "query_string", translate("认证 queryString"),
	translate("从 ePortal 抓包获得；若已配置则优先使用，无需每次解析 curl 输出。"))

o = s:option(Flag, "degraded", translate("降级模式（暂停自动认证）"),
	translate("开启后路由器不再自动认证，避免干扰下方设备手动登录。需要恢复自动认证时关闭此项。"))

return m
