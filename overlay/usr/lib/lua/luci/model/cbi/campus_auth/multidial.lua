local sys = require "luci.sys"

local m = Map("campus_auth", translate("单线多拨 / 多线多播"),
	translate("在一根校园网网线上建立多个独立出口（各自 MAC、IP、认证会话），按实时流量把局域网设备分配到不同出口以叠加带宽。" ..
		"只运行一个 UA3F 与一套反检测实例：CA 证书、证书门户、TTL/IPID/MSS、信任列表等配置全部保持共用不变；" ..
		"每个出口由该实例下发各自统一但彼此不同的 User-Agent，配合不同的 DHCP 指纹，使校园网看到的是多台不同设备。" ..
		"所有 LAN 设备仍处于同一个局域网。"))

local dsp = require "luci.dispatcher"

-- ---------------------------------------------------------------------------
-- 明文密码 -> 锐捷公钥加密
-- ---------------------------------------------------------------------------
-- The ePortal web page encrypts the password exactly like this (AuthInterFace.js
-- + security.js): encodeURIComponent twice, reverse the resulting string, zero
-- pad it to the RSA chunk size and run it through raw RSA with the campus
-- public key.  /usr/libexec/campus-auth/rsa_encrypt.py reproduces that byte for
-- byte, so the router can log in with a plain password typed into this page.
-- The plaintext is only handed to the helper through a pipe, never through a
-- shell argument, and it is never written to the UCI config.
local function encrypt_campus_password(pw)
	if not pw or pw == "" then return nil end
	local tmp = "/tmp/.campus_pw." .. tostring(os.time())
	local f = io.open(tmp, "w")
	if not f then return nil end
	f:write(pw)
	f:close()
	local out = sys.exec("/usr/bin/python3 /usr/libexec/campus-auth/rsa_encrypt.py --stdin < " .. tmp .. " 2>/dev/null")
	os.remove(tmp)
	if not out then return nil end
	out = out:gsub("%s+$", "")
	if #out < 64 then return nil end
	return out
end

-- ---------------------------------------------------------------------------
-- LuCI 25.12 兼容性：匿名 SimpleSection 里的按钮
-- ---------------------------------------------------------------------------
-- The rewritten cbi.lua of the openwrt-25.12 branch has no AbstractSection.parse
-- any more, so every option of an anonymous SimpleSection is parsed with
-- section == nil and AbstractValue.parse() blows up in cbid() with
-- "attempt to concatenate local 'section' (a nil value)".  The template still
-- renders those buttons with the fixed section id "1", so feed the parser the
-- same id and the button keeps working.
local function button_parse(self, section, novld)
	local fvalue = self:formvalue("1")
	if fvalue ~= nil and fvalue ~= "" then
		self:write("1", fvalue)
	end
end

local dash = m:section(SimpleSection, translate("运行状态大屏"))
dash.anonymous = true
local dashlink = dash:option(DummyValue, "_dashboard_link")
dashlink.rawhtml = true
function dashlink.cfgvalue(self, section)
	return '<a class="cbi-button cbi-button-apply" href="' ..
		dsp.build_url("admin", "services", "campus_auth", "status") ..
		'">打开运行状态大屏</a> &nbsp; <span style="opacity:.75">' ..
		translate("图形化展示各出口详情、设备分配与实时流量，联动 Bandix / Network 插件；本设置页不做在线探测，打开速度不受影响。") ..
		'</span>'
end

-- Keep the account table inside the page.
--
-- The Argon theme sets `.th { white-space: nowrap }`, so every long option
-- description in the table's description row stays on a single line and drags
-- the whole table to ~3170px while the section itself is only ~1350px wide.
-- The action column (up/down/delete) ends up far outside the viewport.
--
-- Fix: force a fixed table layout that is exactly as wide as its section,
-- let the description cells wrap again and give every column an explicit
-- share of the width.
local dashcss = dash:option(DummyValue, "_dashboard_css")
dashcss.rawhtml = true
function dashcss.cfgvalue(self, section)
	return '<style>' ..
		'#cbi-campus_auth-mdacct table.cbi-section-table{table-layout:fixed;width:100%;max-width:100%}' ..
		'#cbi-campus_auth-mdacct table.cbi-section-table th,' ..
		'#cbi-campus_auth-mdacct table.cbi-section-table td{white-space:normal;word-break:break-word;overflow-wrap:anywhere}' ..
		'#cbi-campus_auth-mdacct tr.cbi-section-table-titles>th:nth-child(1){width:8%!important}' ..
		'#cbi-campus_auth-mdacct tr.cbi-section-table-titles>th:nth-child(2){width:16%!important}' ..
		'#cbi-campus_auth-mdacct tr.cbi-section-table-titles>th:nth-child(3){width:21%!important}' ..
		'#cbi-campus_auth-mdacct tr.cbi-section-table-titles>th:nth-child(4){width:21%!important}' ..
		'#cbi-campus_auth-mdacct tr.cbi-section-table-titles>th:nth-child(5){width:15%!important}' ..
		'#cbi-campus_auth-mdacct tr.cbi-section-table-titles>th:nth-child(6){width:19%!important}' ..
		'#cbi-campus_auth-mdacct td.cbi-value-field input,' ..
		'#cbi-campus_auth-mdacct td.cbi-value-field select,' ..
		'#cbi-campus_auth-mdacct td.cbi-value-field textarea{max-width:100%;box-sizing:border-box}' ..
		'#cbi-campus_auth-mdacct td.cbi-value-field .control-group{display:flex;width:100%;gap:.3rem;align-items:center}' ..
		'#cbi-campus_auth-mdacct td.cbi-value-field .control-group>input{flex:1 1 0;min-width:0;width:auto}' ..
		'#cbi-campus_auth-mdacct td.cbi-section-actions>div{display:flex;flex-wrap:wrap;justify-content:center;gap:.25rem;width:100%}' ..
		'#cbi-campus_auth-mdacct td.cbi-value-field input.cbi-input-text{width:100%}' ..
		'#cbi-campus_auth-mdacct td.cbi-section-actions .cbi-button{margin:0!important;padding:.3rem .4rem;font-size:.8rem}' ..
		'</style>'
end

local s = m:section(TypedSection, "multidial", translate("多拨参数"))
s.addremove = false
s.anonymous = true

local o
o = s:option(Flag, "enabled", translate("启用多拨"))
o.rmempty = false
o.description = translate("关闭后下次启动路由器或手动停止时会完整回收所有虚拟出口、路由表与 NAT 规则，并恢复 UA3F 原有重写配置。")

o = s:option(Value, "count", translate("拨号数量 (出口数)"))
o.datatype = "range(1,16)"
o.default = "5"
o.rmempty = false
o.description = translate("可自定义。每个出口占一个独立锐捷会话（本校园网每会话约 100M 下行 / 200M 上行）。建议 2~8，过多会增加内存与认证压力。")

o = s:option(ListValue, "mode", translate("拨号模式"))
o:value("single", translate("单线多拨 (一根网线 / 一个物理 WAN 上建多个 macvlan)"))
o:value("multi", translate("多线多播 (多个物理接口轮流建 macvlan)"))
o.default = "single"
o.rmempty = false

o = s:option(Value, "base_iface", translate("单线模式的父接口"))
o.default = "wan"
o.rmempty = true

o = s:option(Value, "base_ifaces", translate("多线模式的物理接口列表"))
o.placeholder = "wan wan2"
o.rmempty = true
o.description = translate("空格分隔；仅 mode=multi 生效。")

o = s:option(ListValue, "balance", translate("设备分配依据"))
o:value("traffic", translate("按实时流量（推荐，最大化带宽）"))
o:value("devices", translate("仅按设备数轮询（不自动迁移）"))
o.default = "traffic"
o.rmempty = false

o = s:option(Value, "rebalance_pct", translate("流量失衡触发阈值 (%)"))
o.datatype = "range(5,80)"
o.default = "35"
o.rmempty = true
o.description = translate("只有最忙出口比最闲出口高出该比例才触发一次批量重新分配。调高可减少重分配次数。")

o = s:option(Value, "rebalance_cooldown", translate("周期性均衡间隔 (秒)"))
o.datatype = "min(60)"
o.default = "900"
o.rmempty = true
o.description = translate("两次周期性批量均衡之间的最小间隔；出口故障/恢复属于事件驱动，不受此限制。")

o = s:option(Value, "ca_group", translate("已装 CA 证书设备优先出口编号"))
o.datatype = "range(1,16)"
o.default = "1"
o.rmempty = true
o.description = translate("读取 /etc/camitm_ok_ips 中的设备，新上线时优先分配到该出口。")

o = s:option(Flag, "ca_pin", translate("CA 设备固定在该出口（不参与流量迁移）"))
o.rmempty = false
o.default = "1"
o.description = translate("开启后，已装 CA 证书的设备会一直聚在指定出口，按流量均衡时不会被迁走（也会自动纠正历史上被迁走的设备）。" ..
	"关闭则 CA 设备只在首次上线时优先，之后完全按流量分配。")

o = s:option(Flag, "failover", translate("出口掉线时设备自动切换到可用出口"))
o.rmempty = false
o.default = "1"
o.description = translate("每 2 分钟探测各出口；掉线出口上的全部设备一次性批量迁移到其他在线出口（只改一次路由、只重载一次 UA3F），" ..
	"同时对该出口自动重新认证。出口恢复后再按流量批量重新分配。")

o = s:option(Value, "min_hold", translate("设备最短保持时间 (秒)"))
o.datatype = "min(60)"
o.default = "1800"
o.rmempty = true
o.description = translate("一台设备被迁移后至少保持这么久不再移动，是减少重分配次数最有效的参数。")

o = s:option(Value, "probe_url", translate("出口健康探测地址"))
o.default = "http://www.baidu.com/"
o.rmempty = true
o.description = translate("默认用百度而非 example.com：后者两个 A 记录中有一个会偶发只回半截响应，容易被误判成出口掉线。")

o = s:option(Value, "probe_fails", translate("出口掉线确认次数"))
o.datatype = "range(1,10)"
o.default = "2"
o.rmempty = true
o.description = translate("连续这么多次探测失败才把出口标记为 DOWN 并触发故障转移，避免单次 CDN 抖动引发整批设备迁移。")

o = s:option(Value, "batch_moves", translate("单次批量迁移设备数上限"))
o.datatype = "range(1,16)"
o.default = "3"
o.rmempty = true
o.description = translate("一次重新分配最多移动这么多台大流量设备，并按各出口负载依次分摊；一次只触发一次 UA3F 重载。")

o = s:option(Flag, "latency_detect", translate("自动识别游戏 / 远程桌面等延迟敏感设备"))
o.rmempty = false
o.default = "1"
o.description = translate("只识别真正的实时流量：游戏包（Xbox 3074/3659、Steam、高位游戏 UDP 且双向有包）、" ..
	"远程桌面（RDP 3389/VNC 5900/SSH 22）、串流（RTMP 1935/Teams-Zoom 3478-3481）。" ..
	"不会把普通手机/移动设备当成延迟敏感；识别后优先放到最空闲出口，不再被流量均衡迁走。")

o = s:option(Value, "latency_sticky_ttl", translate("识别结果保留时间（秒）"))
o.default = "43200"
o.rmempty = true
o.description = translate("默认 43200（12 小时）。设备停止游戏/远程桌面后，超过该时间会自动降级为普通设备；" ..
	"只要仍检测到实时流量就会自动续期。")

o = s:option(Flag, "lat_isolate", translate("延迟敏感设备隔离 (集中放置 + 大流量让路)"))
o.rmempty = false
o.default = "1"
o.description = translate("开启后：延迟敏感设备集中在少数出口（每出口最多“单口LAT上限”个），腾出的干净出口留给大流量普通设备；大流量普通设备不会被分配/迁移到有延迟敏感设备的出口。没有干净出口可用时，若已开启自动扩容则扩容出新的干净出口。")

o = s:option(Value, "lat_per_egress", translate("单个出口最多容纳的延迟敏感设备数"))
o.datatype = "min(1)"
o.default = "6"
o.rmempty = true
o.description = translate("延迟敏感设备会优先挤进同类出口直到达到该上限，而不是每台独占一个出口。默认 6。调小会更分散但占用更多出口。")

o = s:option(Value, "lat_reserve", translate("至少保留多少个无延迟敏感设备的干净出口"))
o.datatype = "min(0)"
o.default = "1"
o.rmempty = true
o.description = translate("始终预留这么多个干净出口给大流量普通设备。默认 1。归拢延迟敏感设备时不会吃掉这些干净口。")

o = s:option(Value, "lat_big_kb", translate("延迟敏感设备中的“大流量”判定线 (KB/s)"))
o.datatype = "min(10)"
o.default = "200"
o.rmempty = true
o.description = translate("延迟敏感设备若速率超过该值（远程桌面 / 游戏资源更新），归为“大流量延迟敏感”，与小流量游戏设备分开出口。默认 200 KB/s。")

o = s:option(Value, "conn_max", translate("单个出口连接数软上限"))
o.datatype = "min(100)"
o.default = "2000"
o.rmempty = true
o.description = translate("某出口连接数达到该值后，新设备不再分配到它；连接数来自 Bandix eBPF，不扫描 conntrack。默认 2000。")

o = s:option(Flag, "conn_guard", translate("按连接数避免单口过度集中"))
o.rmempty = false
o.default = "1"
o.description = translate("开启后：分配新设备会跳过连接数超上限的出口，并定期把设备/连接数从拥挤出口匀到空闲出口。")

o = s:option(Value, "lat_heavy_kb", translate("视为“大流量”的单设备速率下限 (KB/s)"))
o.datatype = "min(10)"
o.default = "200"
o.rmempty = true
o.description = translate("有延迟敏感设备的出口上，单个普通设备上下行任一方向超过该速率就会被迁到空闲出口。默认 200 KB/s。")

o = s:option(Value, "lat_evict_batch", translate("每次tick最多迁走的大流量设备数"))
o.datatype = "min(1)"
o.default = "2"
o.rmempty = true
o.description = translate("避免一次迁移过多设备导致波动。默认 2。")

o = s:option(Value, "lat_evict_pct", translate("延迟敏感出口的拥挤阈值 (占单出口满载 %)"))
o.datatype = "min(10)"
o.default = "60"
o.rmempty = true
o.description = translate("出口上所有非延迟敏感设备的上下行之和达到单出口满载的该百分比时触发迁移。默认 60%。没有空闲出口时，若已开启自动扩容则扩容并迁入新出口。")

o = s:option(Value, "latency_clients", translate("额外指定延迟敏感设备 IP"))
o.placeholder = "172.31.255.10 172.31.255.11"
o.rmempty = true
o.description = translate("空格分隔；这些设备强制走低负载出口，与自动识别结果合并。")

o = s:option(Flag, "ua_sync", translate("每个出口使用不同的 User-Agent"))
o.rmempty = false
o.default = "1"
o.description = translate("由唯一的 UA3F 实例以 SRC-IP 规则实现：同一出口内所有设备 UA 一致，不同出口之间 UA 不同（伪装成不同设备）。" ..
	"只改 ua3f.main.rewrite_mode / header_rewrite，不动 CA 与 MitM。")

o = s:option(Value, "ua_sync_cooldown", translate("UA 规则更新冷却 (秒)"))
o.datatype = "min(120)"
o.default = "900"
o.rmempty = true
o.description = translate("设备分组变化需要重载 UA3F 规则（约 1~2 秒），加冷却避免频繁重连。")

o = s:option(ListValue, "https_mode", translate("HTTPS 处理策略"))
o:value("proxy", translate("透传（推荐）：保留 CA / 证书门户 / 443 重定向，仅关闭 UA3F 的 TLS 中间人"))
o:value("passthrough", translate("完全旁路：HTTPS 不进入 UA3F，转发开销最低"))
o:value("mitm", translate("全量 TLS 中间人（不推荐：多拨下 LAN 侧 HTTPS 会卡死）"))
o.default = "proxy"
o.rmempty = false
o.description = translate("实测：开启 UA3F 全量 TLS 中间人时，多拨环境下 LAN 客户端 HTTPS 三次握手成功但零字节响应；" ..
	"关闭后同一条 443 重定向链透传即恢复正常。默认 proxy 只把 ua3f.main.mitm_enabled 置 0，" ..
	"CA 证书、证书门户、信任列表、443 规则全部保持原样，并在 LuCI 保存 / 防火墙重载把它改回 1 时自动纠正。")

o = s:option(Flag, "dhcp_identity", translate("每个出口使用不同 DHCP 设备指纹"))
o.rmempty = false
o.default = "1"
o.description = translate("为每个虚拟出口设置不同的 hostname / client-id / vendor-class，避免校园网从 DHCP 看出是同一台设备克隆。")

o = s:option(Value, "password_enc", translate("锐捷加密密码 (多拨认证用)"))
o.password = true
o.rmempty = true
o.description = translate("从浏览器登录抓包中提取的 256 位十六进制加密密码。每个出口用自己抓到的 queryString + 该密码独立认证。留空则用下一行的明文密码自动生成，或回落到 auth.password_enc。")

o = s:option(Value, "password", translate("明文密码 (多拨认证用)"))
o.password = true
o.rmempty = true
o.placeholder = "校园网登录密码"
o.description = translate("直接填写明文密码。保存时会自动用锐捷公钥加密成与网页登录一致的 256 位密文并写入上面的「锐捷加密密码」；明文不会保存到配置文件。")
function o.write(self, section, value)
	local enc = encrypt_campus_password(value)
	if enc then
		self.map:set(section, "password_enc", enc)
	end
	return true
end

o = s:option(Value, "clients", translate("额外固定分配的 LAN IP"))
o.placeholder = "172.31.255.10 172.31.255.11"
o.rmempty = true

-- ---------------------------------------------------------------------------
-- 自动拨号扩容
-- ---------------------------------------------------------------------------
local ms = m:section(TypedSection, "mdscale", translate("自动拨号扩容"))
ms.addremove = false
ms.anonymous = true

o = ms:option(Flag, "auto_scale", translate("启用自动拨号扩容"))
o.rmempty = false
o.default = "0"
o.description = translate("当任一出口的下行或上行接近单出口满载时，自动新增一个出口（独立 MAC / IP / 认证会话）来叠加带宽。") ..
	"每分钟检查一次；新出口建立后立即参与设备分配与流量均衡。" ..
	"同时启用下方「自动缩容等待时间」后，负载长时间回落后会自动把扩容出来的出口下线。"

o = ms:option(ListValue, "scale_trigger", translate("扩容触发方式"))
o:value("rate", translate("单出口满载速率：任一出口达到满载速率即扩容"))
o:value("total", translate("全部出口总负载：所有出口的总负载达到阈值即扩容"))
o:value("peak", translate("单出口负载：有出口达到阈值就加几个出口"))
o.default = "rate"
o.rmempty = false
o.description = translate("决定什么情况下增加出口：") ..
	"「单出口满载速率」= 任一出口的实际下行达到「单出口下行满载阈值」或上行达到「单出口上行满载阈值」时增加 1 个出口；" ..
	"「全部出口总负载」= 所有在线出口的总负载达到「负载阈值」时触发，引擎按聚合流量算出需要新增多少个出口，使总负载回落到阈值；" ..
	"「单出口负载」= 有几个出口的负载达到「负载阈值」就增加几个出口，让所有出口的负载都降到阈值以下。" ..
	"负载 = max(实际下行 ÷ 满载下行, 实际上行 ÷ 满载上行) × 100%，总负载 = 所有在线出口的平均负载。"

o = ms:option(Value, "scale_load_pct", translate("负载阈值 (%)"))
o.datatype = "range(10,100)"
o.default = "85"
o.rmempty = false
o.description = translate("单出口负载与总负载的触发阈值，默认 85%。仅对上面两种负载触发方式有效；「单出口满载速率」方式不使用该值。")

o = ms:option(Value, "scale_tol_lo", translate("瞬时负载误差下限 (%)"))
o.datatype = "range(0,50)"
o.default = "15"
o.rmempty = false
o.description = translate("扩容后的实际负载允许比阈值低这么多（默认 15）。")

o = ms:option(Value, "scale_tol_hi", translate("瞬时负载误差上限 (%)"))
o.datatype = "range(0,50)"
o.default = "5"
o.rmempty = false
o.description = translate("扩容后的实际负载允许比阈值高这么多（默认 5）。") ..
	"上下限合起来是「瞬时负载误差带」：扩容后的负载落在 阈值-下限 ~ 阈值+上限 之间即视为达标，" ..
	"用来避免因为采样抖动多建一个出口，或在刚好达标时反复扩容。"

o = ms:option(Flag, "scale_rebalance_first", translate("优先均分再扩容"))
o.rmempty = false
o.default = "1"
o.description = translate("触发扩容时先尝试用空闲出口重新分配流量：只要把当前流量摊到现有出口上不会超过负载阈值，" ..
	"就只做分配调整而不新增出口；只有均分之后仍然会超出阈值，才真正新增出口。")

o = ms:option(Value, "scale_down_mbps", translate("单出口下行满载阈值 (MB/s)"))
o.datatype = "range(1,1000)"
o.default = "12"
o.rmempty = false
o.description = translate("任一出口实时下行达到该值即触发扩容。本校园网单会话约 100M 下行 / 200M 上行，默认取 12 MB/s。")

o = ms:option(Value, "scale_up_mbps", translate("单出口上行满载阈值 (MB/s)"))
o.datatype = "range(1,1000)"
o.default = "22"
o.rmempty = false
o.description = translate("任一出口实时上行达到该值即触发扩容。默认取 22 MB/s。")

o = ms:option(Value, "scale_max", translate("自动扩容后的出口数上限"))
o.datatype = "range(1,16)"
o.default = "8"
o.rmempty = false
o.description = translate("扩容后最多保留多少个出口。实际可用上限还会与「各账号可认证数之和」和「物理网口容量」取较小值。")

o = ms:option(Value, "scale_cooldown", translate("两次扩容的最小间隔 (秒)"))
o.datatype = "min(60)"
o.default = "300"
o.rmempty = false
o.description = translate("避免连续触发导致出口数暴涨；扩容失败也会消耗一次冷却。")

o = ms:option(Value, "scale_shrink_hold", translate("自动缩容等待时间 (秒)"))
o.datatype = "min(60)"
o.default = "3600"
o.rmempty = false
o.description = translate("当「扩容触发条件」连续这么久都没有满足时，引擎把之前自动扩容出来的出口重新下线（默认 3600 秒 = 1 小时）。") ..
	"缩容前会先算出当前流量需要几个出口（含容量余量），缩容后出口数不会低于上面设定的出口数；" ..
	"下线前先把该出口上的设备迁移到其他出口，优先下线最空闲的出口，" ..
	"带延迟敏感设备或固定 CA 设备的出口尽量不动。填 0 以外的任何值都不影响手动扩容。"

o = ms:option(Value, "scale_shrink_headroom", translate("缩容后保留的容量余量 (%)"))
o.datatype = "range(0,100)"
o.default = "25"
o.rmempty = false
o.description = translate("缩容时要求剩余出口仍能承载当前流量、并额外留出这么多余量（默认 25%）。" ..
	"余量越大越保守（不容易刚缩完又要扩容），越小则能缩得更狠。")

o = ms:option(Value, "wan_limit", translate("单个物理网口的多拨上限"))
o.datatype = "range(1,16)"
o.default = "8"
o.rmempty = false
o.description = translate("一个物理网口最多承载多少个拨号认证。超过该数量后，按下方分配方式落到下一个网口。")

o = ms:option(ListValue, "wan_distribute", translate("多网口分配方式"))
o:value("sequential", translate("顺序：先把第一个网口用满，再到下一个网口"))
o:value("even", translate("平均：在所有已启用网口上均分"))
o.default = "sequential"
o.rmempty = false
o.description = translate("「顺序」= 顺序拨号认证；「平均」= 在已启用的物理网口上平均分配每个网口的多拨出口。") ..
	"仅在拨号模式为「多线多播」且配置了多个物理接口时才有区别。"

-- ---------------------------------------------------------------------------
-- 校园网账号（多账号多拨）
-- ---------------------------------------------------------------------------
local ac = m:section(TypedSection, "mdacct", translate("校园网账号（多账号多拨）"))
ac.addremove = true
ac.anonymous = true
ac.template = "cbi/tblsection"
ac.sortable = true

o = ac:option(Flag, "enabled", translate("启用"))
o.rmempty = false
o.default = "1"

o = ac:option(Value, "username", translate("校园网账号"))
o.rmempty = false
o.placeholder = "hyzy"

o = ac:option(Value, "password_enc", translate("该账号的锐捷加密密码"))
o.password = true
o.rmempty = true
o.description = translate("在该账号自己的浏览器登录抓包中提取的 256 位十六进制加密密码。留空则用下一行的明文密码自动生成。")

o = ac:option(Value, "password", translate("该账号的明文密码"))
o.password = true
o.rmempty = true
o.placeholder = "校园网登录密码"
o.description = translate("直接填写明文密码即可。保存时会用锐捷公钥按网页登录完全相同的方式加密成 256 位密文，写入上面的「锐捷加密密码」字段；明文本身不会保存到配置文件。留空表示沿用已有的加密密码。")
function o.write(self, section, value)
	local enc = encrypt_campus_password(value)
	if enc then
		self.map:set(section, "password_enc", enc)
	end
	return true
end

o = ac:option(Value, "max_dials", translate("该账号可并发认证数"))
o.datatype = "range(1,16)"
o.default = "1"
o.rmempty = false
o.description = translate("该账号最多允许多少个同时在线的认证会话。账号按顺序依次占用：第一个账号用满后由第二个账号接管。") ..
	"自动扩容后的出口总数不会超过所有账号该值之和；留空列表则回落到「校园网认证」页的全局账号。"

local btn = m:section(SimpleSection, translate("操作"))
btn.anonymous = true

local b1 = btn:option(Button, "_md_start", translate("保存并启动 / 重启多拨"))
b1.parse = button_parse
function b1.write(self, section)
	sys.call("/usr/libexec/campus-auth/multidial.sh restart >/tmp/multidial-ui.log 2>&1 &")
end

local b2 = btn:option(Button, "_md_stop", translate("停止多拨并完整回滚"))
b2.parse = button_parse
function b2.write(self, section)
	sys.call("/usr/libexec/campus-auth/multidial.sh stop >/tmp/multidial-ui.log 2>&1 &")
end

local b3 = btn:option(Button, "_md_balance", translate("立即按流量重新分配"))
b3.parse = button_parse
function b3.write(self, section)
	sys.call("/usr/libexec/campus-auth/multidial.sh balance >/tmp/multidial-ui.log 2>&1 &")
end

local b4 = btn:option(Button, "_md_scale", translate("立即尝试扩容一个出口"))
b4.parse = button_parse
function b4.write(self, section)
	sys.call("/usr/libexec/campus-auth/multidial.sh scale >/tmp/multidial-ui.log 2>&1 &")
end
b4.description = translate("按当前阈值与上限判断是否需要新增出口；未达阈值或已达上限时会跳过。执行结果见 /tmp/multidial-ui.log。")

return m
