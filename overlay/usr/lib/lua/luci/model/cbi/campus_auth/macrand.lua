local m, s, o

m = Map("campus_auth", translate("WAN MAC 随机化 / 掉线恢复"),
	translate("校园网可能按 WAN MAC 记录并临时封禁共享上网行为（访问任意网址被跳转到共享上网警告页）。" ..
		"当前策略：仅在检测到共享封禁时随机更换 WAN MAC 并重新认证；普通掉线只自动重新认证，不改 MAC。" ..
		"封禁换 MAC 会短暂中断父接口，脚本会自动对多拨出口重新认证。"))

s = m:section(TypedSection, "macrand", translate("WAN MAC 随机化"))
s.addremove = false
s.anonymous = true

o = s:option(Flag, "enabled", translate("启用 WAN MAC 随机化 (封禁时)"))
o.rmempty = false
o.description = translate("配合下方触发方式 onfail 使用：只有被封禁才换 MAC。普通掉线不会触发。")

o = s:option(ListValue, "mode", translate("触发方式"))
o:value("manual", "仅手动 (页面按钮)")
o:value("boot", "开机时随机化")
o:value("onfail", "被封禁时自动随机化 (推荐)")
o.rmempty = false
o.description = translate("onfail：每分钟探测发现被跳转至共享上网警告页时，自动更换 WAN MAC 并重试认证，带冷却避免 MAC 抖动。")

o = s:option(Flag, "persist", translate("稳定随机 MAC (推荐)"))
o.rmempty = false
o.description = translate("开启后开机复用上次随机 MAC，最像一台固定设备；关闭则每次开机都换（不推荐）。")

o = s:option(Value, "fixed_mac", translate("固定 MAC (留空则随机)"))
o.rmempty = true
o.datatype = "macaddr"
o.description = translate("如需绑定某个已注册的 MAC，在此填入 6 组十六进制。留空则由系统随机生成。")

o = s:option(Button, "_randomize", translate("立即随机化并重连"))
o.inputtitle = translate("随机化并重连")
o.inputstyle = "apply"
function o.write(self, section)
	os.execute("/usr/libexec/campus-auth/macrand.sh randomize >/dev/null 2>&1")
end

o = s:option(Button, "_restore", translate("恢复原始 WAN MAC"))
o.inputtitle = translate("恢复原始 MAC")
o.inputstyle = "reset"
function o.write(self, section)
	os.execute("/usr/libexec/campus-auth/macrand.sh restore >/dev/null 2>&1")
end

s = m:section(TypedSection, "recover", translate("掉线 / 封禁恢复策略"))
s.addremove = false
s.anonymous = true

o = s:option(Value, "offline_fails", translate("掉线确认次数"))
o.datatype = "range(1,10)"
o.default = "2"
o.rmempty = true
o.description = translate("连续这么多次探测都离线才提交一次重新认证，避免链路瞬时抖动引发登录风暴。")

o = s:option(Value, "max_fails", translate("连续登录失败上限"))
o.datatype = "range(1,10)"
o.default = "3"
o.rmempty = true
o.description = translate("达到上限后进入短暂退避，之后自动继续重试；不再永久停摆。")

o = s:option(Value, "retry_cooldown", translate("失败退避 (秒)"))
o.datatype = "min(60)"
o.default = "300"
o.rmempty = true

o = s:option(Value, "ban_cooldown", translate("封禁换 MAC 冷却 (秒)"))
o.datatype = "min(60)"
o.default = "600"
o.rmempty = true
o.description = translate("两次因封禁而更换 MAC 之间的最小间隔，防止 MAC flapping 触发更严封禁。")

o = s:option(Flag, "reauth_dials", translate("换 MAC 后重新认证所有多拨出口"))
o.rmempty = false
o.default = "1"
o.description = translate("父接口抖动可能影响 macvlan 出口，开启后自动对各出口逐一重新认证。")

o = s:option(Flag, "manual_pause", translate("暂停自动认证 (手动登录时使用)"))
o.rmempty = false
o.default = "0"

o = s:option(Value, "probe_url", translate("在线探测地址"))
o.default = "http://example.com"
o.rmempty = true
o.description = translate("monitor 判断在线 / 共享封禁所用的 HTTP 地址；需能被校园网门户重定向，一般保持默认。")

local st = m:section(SimpleSection, translate("运行状态"))
st.anonymous = true
local sv = st:option(DummyValue, "_mdstatus", translate("实时状态"))
sv.rawhtml = true
function sv.cfgvalue(self, section)
	local txt = luci.sys.exec("/usr/libexec/campus-auth/macrand.sh status 2>/dev/null") or ""
	txt = txt .. "\n----- 最近自动认证日志 -----\n"
	txt = txt .. (luci.sys.exec("tail -12 /tmp/log/campus-auth/auth.log 2>/dev/null") or "")
	txt = txt:gsub("&", "&amp;"):gsub("<", "&lt;"):gsub(">", "&gt;")
	return "<pre style='white-space:pre-wrap;font-size:12px;line-height:1.45;margin:0'>" .. txt .. "</pre>"
end

return m
