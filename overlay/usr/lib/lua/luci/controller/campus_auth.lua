module("luci.controller.campus_auth", package.seeall)

function index()
	if not nixio.fs.access("/etc/config/campus_auth") then
		return
	end

	local page = entry({"admin", "services", "campus_auth"},
		alias("admin", "services", "campus_auth", "auth"),
		_("校园网认证 / 反检测"), 90)
	page.dependent = false
	page.i18n = "campus_auth"

	entry({"admin", "services", "campus_auth", "auth"},
		cbi("campus_auth/auth"), _("网页认证"), 1)
	entry({"admin", "services", "campus_auth", "antishare"},
		cbi("campus_auth/antishare"), _("反多设备检测"), 2)
	entry({"admin", "services", "campus_auth", "mitm"},
		cbi("campus_auth/mitm"), _("HTTPS 反检测 (MITM)"), 3)
	entry({"admin", "services", "campus_auth", "macrand"},
		cbi("campus_auth/macrand"), _("WAN MAC 随机化"), 4)
	entry({"admin", "services", "campus_auth", "status"},
		template("campus_auth/status"), _("运行状态"), 5)

	entry({"admin", "services", "campus_auth", "multidial"},
		cbi("campus_auth/multidial"), _("单线多拨 / 多线多播"), 6)
	entry({"admin", "services", "campus_auth", "multidial_config"},
		alias("admin", "services", "campus_auth", "multidial"), nil)

	-- Graphical dashboard: one template page + one read-only JSON endpoint.
	-- Legacy URL kept as a hidden alias to the new default page.
	entry({"admin", "services", "campus_auth", "dashboard"},
		alias("admin", "services", "campus_auth", "status"), nil)
	entry({"admin", "services", "campus_auth", "status_data"},
		call("campus_auth_status_data"), nil).leaf = true
	entry({"admin", "services", "campus_auth", "router_status"},
		call("campus_auth_router_status"), nil).leaf = true
	entry({"admin", "services", "campus_auth", "device_list"},
		call("campus_auth_device_list"), nil).leaf = true
	entry({"admin", "services", "campus_auth", "device_action"},
		call("campus_auth_device_action"), nil).leaf = true
	entry({"admin", "services", "campus_auth", "domain_config"},
		call("campus_auth_domain_config"), nil).leaf = true
	entry({"admin", "services", "campus_auth", "wifi_scan"},
		call("campus_auth_wifi_scan"), nil).leaf = true

	-- Action endpoints (must be registered so the buttons actually work).
	entry({"admin", "services", "campus_auth", "mitm_export_cert_p12"},
		call("mitm_export_cert_p12"), nil).leaf = true
	entry({"admin", "services", "campus_auth", "mitm_delete_cert"},
		call("mitm_delete_cert"), nil).leaf = true

	-- Public, UNAUTHENTICATED endpoints for the CA-download portal. Devices
	-- that have not installed the CA are transparently redirected here by
	-- cert_portal.sh; they must be reachable without a LuCI login.
	entry({"camitm", "landing"}, call("camitm_landing"), nil).leaf = true
	entry({"camitm", "ca_pem"}, call("camitm_ca_pem"), nil).leaf = true
	entry({"camitm", "ca_p12"}, call("camitm_ca_p12"), nil).leaf = true
	entry({"camitm", "mark"}, call("camitm_mark"), nil).leaf = true
end

function mitm_export_cert_p12()
	local http = require("luci.http")
	local uci = require("luci.model.uci").cursor()
	local sys = require("luci.sys")

	local p12_base64 = uci:get("ua3f", "main", "mitm_ca_p12_base64") or ""
	if p12_base64 == "" then
		http.status(404, "Not Found")
		http.prepare_content("text/plain")
		http.write("No CA certificate configured. Please generate one first on the HTTPS 反检测 page.")
		return
	end

	local dec = sys.exec("echo '" .. p12_base64:gsub("'", "'\\''") .. "' | base64 -d 2>/dev/null")
	if dec == "" then
		http.status(500, "Internal Server Error")
		http.prepare_content("text/plain")
		http.write("Failed to decode certificate")
		return
	end

	http.header("Content-Type", "application/x-pkcs12")
	http.header("Content-Disposition", 'attachment; filename="ua3f-ca.p12"')
	http.header("Content-Length", tostring(#dec))
	http.write(dec)
end

-- Delete the MitM CA. This is the ONLY supported way to remove the cert: it
-- tears down MITM (otherwise a missing cert would break all LAN HTTPS), syncs
-- the disabled state into UCI, and removes both the UCI value and the on-disk
-- backup. The cert is otherwise pinned (10-year validity, persisted + backed up)
-- and never auto-regenerated, so it cannot "expire" unexpectedly.
function mitm_delete_cert()
	local http = require("luci.http")
	local uci = require("luci.model.uci").cursor()
	local sys = require("luci.sys")

	-- 1) tear down MITM so LAN HTTPS is not broken by a missing cert
	sys.exec("/usr/libexec/campus-auth/mitm_setup.sh disable >/dev/null 2>&1")
	-- 2) reflect disabled state in the UI config (so the toggle shows off)
	uci:set("campus_auth", "mitm", "enabled", "0")
	uci:commit("campus_auth")
	-- 3) remove the CA cert (UCI value + persistent backup file)
	uci:delete("ua3f", "main", "mitm_ca_p12_base64")
	uci:delete("ua3f", "main", "mitm_ca_pub_p12_base64")
	uci:commit("ua3f")
	sys.exec("rm -f /etc/ua3f/mitm-ca.p12 /etc/ua3f/mitm-ca-pub.p12 2>/dev/null")
	-- 4) make sure ua3f is running without --mitm
	sys.exec("/etc/init.d/ua3f restart >/dev/null 2>&1")

	http.prepare_content("application/json")
	http.write('{"success":true}')
end

-- ===================== public CA portal endpoints =====================

local LANDING_HTML = [[
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>校园网 CA 证书安装</title>
<style>
 body{font-family:-apple-system,system-ui,"Segoe UI",sans-serif;margin:0;background:#0f172a;color:#e2e8f0;padding:22px}
 .card{max-width:540px;margin:0 auto;background:#1e293b;border-radius:16px;padding:24px;box-shadow:0 10px 30px rgba(0,0,0,.45)}
 h1{font-size:21px;margin:0 0 6px}
 p{line-height:1.65;color:#cbd5e1;margin:8px 0}
 .btns{display:flex;gap:12px;flex-wrap:wrap;margin:18px 0}
 a.btn{flex:1;min-width:150px;text-align:center;padding:15px 10px;border-radius:11px;font-weight:700;text-decoration:none;font-size:15px}
 .pem{background:#2563eb;color:#fff}.p12{background:#059669;color:#fff}
 .ok{background:#16a34a;color:#fff}.ghost{background:#334155;color:#e2e8f0;border:none}
 .hint{font-size:13px;color:#94a3b8;line-height:1.7}
 details{margin-top:14px;background:#0f172a;border-radius:10px;padding:8px 14px}
 summary{cursor:pointer;font-weight:600;color:#e2e8f0}
 code{background:#0f172a;padding:1px 6px;border-radius:4px;color:#fbbf24}
 #status{margin-top:16px;padding:11px;border-radius:9px;font-size:14px}
 .wait{background:#334155}.bad{background:#7f1d1d}.good{background:#14532d}
 #iam{width:100%;padding:13px;border-radius:11px;margin-top:10px;font-size:15px;font-weight:600;cursor:pointer}
</style>
</head>
<body>
<div class="card">
 <h1>校园网 CA 证书安装</h1>
 <p>本路由器已开启 HTTPS 反检测（MitM）。在您安装并信任本 CA 证书之前，无法访问加密网站。请选择对应系统的证书下载并安装：</p>
 <div class="btns">
  <a class="btn pem" data-cert="ca_pem" href="#">下载证书 (PEM)</a>
  <a class="btn p12" data-cert="ca_p12" href="#">下载证书 (.p12)</a>
 </div>
 <div id="status" class="wait">正在初始化…</div>
 <button id="iam" class="btn ghost">我已安装并信任证书</button>
 <details>
  <summary>各系统安装方法</summary>
  <p class="hint">
   <b>Windows</b>：双击 PEM（或改后缀 .crt）→ 安装证书 → 存储选「受信任的根证书颁发机构」→ 重启浏览器。<br/>
   <b>macOS</b>：双击 P12 → 钥匙串 → 显示简介 → 信任 → 使用此证书时：始终信任。<br/>
   <b>iOS / iPadOS</b>：用 Safari 下载 P12 → 设置 → 已下载描述文件 → 安装 → 关于本机 → 证书信任设置 → 完全信任。<br/>
   <b>Android</b>：设置 → 安全 → 加密与凭据 → 从存储安装 → 选 PEM。<br/>
   <b>鸿蒙 HarmonyOS</b>：设置 → 安全 → 更多安全设置 → 加密和凭据 → 从存储安装 → 选 PEM。<br/>
   <b>Linux</b>：复制 PEM 到 /usr/local/share/ca-certificates/ua3f.crt 后执行 update-ca-certificates。
  </p>
 </details>
 <p class="hint">提示：安装后点击下方按钮或刷新本页；检测到已信任后会自动放行您的网络。</p>
</div>
<script>
(function(){
 var statusEl=document.getElementById('status');
 // The landing page is reached via a transparent port-80 redirect, so the
 // browser's location.hostname is the original (intercepted) site, NOT the
 // router. We must address the router explicitly or every link would be
 // redirected back into this captive portal. CAMPORTAL RETURNs the router's
 // own LAN IPs, so requests to these hosts hit the MAIN uhttpd (LuCI) and
 // are served normally.
 var ROUTERS=["http://172.31.255.1","http://192.168.30.1"];
 var BASE=null;
 function apiPath(p){ return (BASE||ROUTERS[0])+'/cgi-bin/luci/camitm/'+p; }
 function pickBase(cb){
  (function tryi(i){
   if(i>=ROUTERS.length){ cb(null); return; }
   fetch(ROUTERS[i]+'/cgi-bin/luci/camitm/ca_pem',{cache:'no-store'})
    .then(function(r){ if(r.ok){ BASE=ROUTERS[i]; cb(BASE); } else tryi(i+1); })
    .catch(function(){ tryi(i+1); });
  })(0);
 }
 function setLinks(){
  if(!BASE){ return; }
  document.querySelectorAll('a.btn[data-cert]').forEach(function(a){
   a.href=apiPath(a.getAttribute('data-cert'));
  });
 }
 function markAndGo(){
  var url=apiPath('mark');
  var x=new XMLHttpRequest();
  x.open('GET',url,true);
  x.onload=function(){ window.location.href='http://www.baidu.com'; };
  x.onerror=function(){ window.location.href='http://www.baidu.com'; };
  x.send();
 }
 document.getElementById('iam').addEventListener('click',function(e){
  e.preventDefault();
  statusEl.className='wait'; statusEl.textContent='正在放行…';
  markAndGo();
 });
 function check(){
  var t=setTimeout(function(){
   statusEl.className='bad';
   statusEl.textContent='未检测到受信任的证书，请先下载并安装上方证书。';
  },5000);
  fetch('https://www.baidu.com/favicon.ico',{mode:'no-cors',cache:'no-store'})
   .then(function(){
    clearTimeout(t);
    statusEl.className='good';
    statusEl.textContent='已检测到证书受信任，正在放行您的网络…';
    markAndGo();
   })
   .catch(function(){
    clearTimeout(t);
    statusEl.className='bad';
    statusEl.textContent='未检测到受信任的证书，请先下载并安装上方证书。';
   });
 }
 pickBase(function(base){
  if(!base){
   statusEl.className='bad';
   statusEl.textContent='无法连接到路由器，请直接在浏览器打开 http://172.31.255.1 后进入「服务 → 校园网认证」下载证书。';
   return;
  }
  setLinks();
  check();
 });
})();
</script>
</body>
</html>
]]

function camitm_landing()
	local http = require("luci.http")
	http.prepare_content("text/html; charset=utf-8")
	http.write(LANDING_HTML)
end

function camitm_ca_p12()
	local http = require("luci.http")
	local uci = require("luci.model.uci").cursor()
	local sys = require("luci.sys")
	-- SECURITY: the PUBLIC portal must NEVER ship the CA private key. We serve a
	-- cert-only PKCS#12 (generated via `mitm_ca_pub_p12_base64`, derived from the
	-- full p12 with the key stripped). If that is missing for any reason we fall
	-- back to the PEM (also cert-only) rather than ever exposing the key.
	local pub_base64 = uci:get("ua3f", "main", "mitm_ca_pub_p12_base64") or ""
	if pub_base64 ~= "" then
		local dec = sys.exec("echo '" .. pub_base64:gsub("'", "'\\''") .. "' | base64 -d 2>/dev/null")
		if dec ~= "" then
			http.header("Content-Type", "application/x-pkcs12")
			http.header("Content-Disposition", 'attachment; filename="ua3f-ca.p12"')
			http.header("Content-Length", tostring(#dec))
			http.write(dec)
			return
		end
	end
	-- Fallback: cert-only PEM (no private key). Safe under all conditions.
	local full_base64 = uci:get("ua3f", "main", "mitm_ca_p12_base64") or ""
	if full_base64 == "" then
		http.status(404, "Not Found")
		http.prepare_content("text/plain")
		http.write("No CA certificate configured.")
		return
	end
	local pem = sys.exec("ua3f cert export --p12-base64 '" .. full_base64:gsub("'", "'\\''") .. "' 2>/dev/null")
	if pem == "" or not pem:match("BEGIN CERTIFICATE") then
		http.status(500, "Internal Server Error")
		http.prepare_content("text/plain")
		http.write("Failed to export certificate")
		return
	end
	http.header("Content-Type", "application/x-x509-ca-cert")
	http.header("Content-Disposition", 'attachment; filename="ua3f-ca.pem"')
	http.header("Content-Length", tostring(#pem))
	http.write(pem)
end

function camitm_ca_pem()
	local http = require("luci.http")
	local uci = require("luci.model.uci").cursor()
	local sys = require("luci.sys")
	local p12_base64 = uci:get("ua3f", "main", "mitm_ca_p12_base64") or ""
	if p12_base64 == "" then
		http.status(404, "Not Found")
		http.prepare_content("text/plain")
		http.write("No CA certificate configured.")
		return
	end
	-- Export the CA in PEM form from the stored PKCS#12.
	local pem = sys.exec("ua3f cert export --p12-base64 '" .. p12_base64:gsub("'", "'\\''") .. "' 2>/dev/null")
	if pem == "" or not pem:match("BEGIN CERTIFICATE") then
		http.status(500, "Internal Server Error")
		http.prepare_content("text/plain")
		http.write("Failed to export PEM")
		return
	end
	http.header("Content-Type", "application/x-x509-ca-cert")
	http.header("Content-Disposition", 'attachment; filename="ua3f-ca.pem"')
	http.header("Content-Length", tostring(#pem))
	http.write(pem)
end

function camitm_mark()
	local http = require("luci.http")
	local sys = require("luci.sys")
	-- Honor an explicit ?ip= override (manual exemption / testing); otherwise
	-- trust the request's source address (the device that clicked the button).
	local ip = http.formvalue("ip") or http.getenv("REMOTE_ADDR") or ""
	if ip ~= "" then
		sys.exec("/usr/libexec/campus-auth/cert_portal.sh mark " .. ip:gsub("[^0-9.]", "") .. " >/dev/null 2>&1")
	end
	http.prepare_content("application/json")
	http.write('{"ok":true,"ip":"' .. ip .. '"}')
end

-- ---------------------------------------------------------------------------
-- Zero-fork cache reader
--
-- The status page used to run the whole aggregation inside the CGI request:
-- every browser refresh started a Python interpreter which then spawned
-- ~40 child processes, costing ~1.7-2.0 s per request.  With the page set
-- to refresh every 0.5 s that pinned the router at ~96 % CPU, which made
-- the whole router (including the admin UI) slow to reach.
--
-- A resident collector daemon (multidial_api.py --mode daemon) now does the
-- sampling and writes the result to an atomically-replaced JSON file.  This
-- function just reads that file, which is a couple of milliseconds and
-- spawns nothing at all.
--
-- If the daemon is not running (or the cache is too old) we fall back to
-- the original on-demand aggregation, so the page still works.
-- ---------------------------------------------------------------------------

local CACHE_DIR = "/tmp/multidial"

-- Read a small plain-text file.  Used for the "stamp" files that carry the
-- unix time a cache was produced -- os.stat() is not available inside the
-- CGI's Lua sandbox, so the daemon writes the timestamp out explicitly.
local function read_stamp(name)
	local f = io.open(CACHE_DIR .. "/" .. name .. ".stamp", "r")
	if not f then return nil end
	local s = f:read("*l")
	f:close()
	if not s then return nil end
	return tonumber(s)
end

-- Read a cached payload.  `max_age` is the maximum age in seconds the
-- cache may have and still be considered usable; nil means "any age".
local function read_cache(name, max_age)
	local f = io.open(CACHE_DIR .. "/" .. name, "r")
	if not f then return nil end
	local data = f:read("*a")
	f:close()
	if not data or data == "" then return nil end
	if max_age then
		local ts = read_stamp(name)
		if not ts then return nil end
		local age = os.time() - ts
		if age < 0 or age > max_age then return nil end
	end
	return data
end

-- The daemon refreshes the dashboard payload every second and the two
-- heavier panels every ~10 s.  A cached payload older than that is stale
-- enough that re-aggregating on demand is the better answer.
local CACHE_MAX_AGE = 15
local CACHE_MAX_AGE_PANEL = 40

-- Last-resort cache read: ignore age entirely.  Serving a slightly stale
-- panel is far better than a synchronous Python aggregation inside the CGI
-- request, which under load stalls uhttpd and makes the whole page fail.
local function read_cache_any(name)
	local f = io.open(CACHE_DIR .. "/" .. name, "r")
	if not f then return nil end
	local data = f:read("*a")
	f:close()
	if not data or data == "" then return nil end
	return data
end

-- Request an immediate re-aggregation from the resident collector.
-- The daemon picks the request up on its next tick (within one second)
-- and refreshes the cache.  This keeps the "立即刷新" button from costing
-- a full aggregation inside the CGI request.
local function request_refresh()
	local f = io.open(CACHE_DIR .. "/api_daemon.kick", "w")
	if not f then return false end
	f:write("1\n")
	f:close()
	return true
end

-- Read-only aggregation for the dashboard. Runs as the LuCI user;
-- the Python provider only reads state files / ubus counters.
function campus_auth_status_data()
	local http = require("luci.http")
	local sys  = require("luci.sys")
	http.prepare_content("application/json; charset=utf-8")
	if http.header then http.header("Cache-Control", "no-store, no-cache, must-revalidate") end
	local fresh = http.formvalue("fresh")

	-- An explicit "立即刷新" asks the resident collector to re-aggregate.
	-- The collector refreshes within one second; serve whatever is in the
	-- cache right now, which is at most a second old.
	if fresh then
		request_refresh()
		local cached = read_cache("ui_cache.json", CACHE_MAX_AGE)
		if cached then
			http.write(cached)
			return
		end
	else
		local cached = read_cache("ui_cache.json", CACHE_MAX_AGE)
		if cached then
			http.write(cached)
			return
		end
	end

	local stale = read_cache_any("ui_cache.json")
	if stale then
		request_refresh()
		if http.header then http.header("X-Cache-Stale", "1") end
		http.write(stale)
		return
	end
	local iv = tonumber(http.formvalue("iv")) or 0
	local ivarg = iv > 0 and ("--iv " .. iv) or ""
	local out = sys.exec("/usr/bin/python3 /usr/libexec/campus-auth/multidial_api.py " .. (fresh and "--fresh" or "") .. " " .. ivarg .. " 2>/dev/null")
	if not out or out == "" then
		out = '{"ok":false,"error":"empty response from multidial_api.py"}'
	end
	http.write(out)
end

function campus_auth_router_status()
	local http = require("luci.http")
	local sys  = require("luci.sys")
	http.prepare_content("application/json; charset=utf-8")
	if http.header then http.header("Cache-Control", "no-store, no-cache, must-revalidate") end
	local fresh = http.formvalue("fresh")
	if fresh then
		request_refresh()
	end
	if not fresh then
		local cached = read_cache("ui_cache_router.json", CACHE_MAX_AGE_PANEL)
		if cached then
			http.write(cached)
			return
		end
	end
	local stale = read_cache_any("ui_cache_router.json")
	if stale then
		request_refresh()
		if http.header then http.header("X-Cache-Stale", "1") end
		http.write(stale)
		return
	end
	local iv = tonumber(http.formvalue("iv")) or 0
	local ivarg = iv > 0 and ("--iv " .. iv) or ""
	local out = sys.exec("/usr/bin/python3 /usr/libexec/campus-auth/multidial_api.py --mode router " .. (fresh and "--fresh" or "") .. " " .. ivarg .. " 2>/dev/null")
	if not out or out == "" then
		out = '{"ok":false,"error":"empty response from multidial_api.py (router)"}'
	end
	http.write(out)
end

function campus_auth_device_list()
	local http = require("luci.http")
	local sys  = require("luci.sys")
	http.prepare_content("application/json; charset=utf-8")
	if http.header then http.header("Cache-Control", "no-store, no-cache, must-revalidate") end
	local fresh = http.formvalue("fresh")
	if fresh then
		request_refresh()
	end
	if not fresh then
		local cached = read_cache("ui_cache_devices.json", CACHE_MAX_AGE_PANEL)
		if cached then
			http.write(cached)
			return
		end
	end
	local stale = read_cache_any("ui_cache_devices.json")
	if stale then
		request_refresh()
		if http.header then http.header("X-Cache-Stale", "1") end
		http.write(stale)
		return
	end
	local iv = tonumber(http.formvalue("iv")) or 0
	local ivarg = iv > 0 and ("--iv " .. iv) or ""
	local out = sys.exec("/usr/bin/python3 /usr/libexec/campus-auth/multidial_api.py --mode devices " .. (fresh and "--fresh" or "") .. " " .. ivarg .. " 2>/dev/null")
	if not out or out == "" then
		out = '{"ok":false,"error":"empty response from multidial_api.py (devices)"}'
	end
	http.write(out)
end

-- Domain rule CRUD for game / latency classification.  Operates ONLY on the
-- user-maintained *.user.txt lists; the auto-subscribed lists are untouched.
function campus_auth_domain_config()
	local http = require("luci.http")
	local sys  = require("luci.sys")
	http.prepare_content("application/json; charset=utf-8")
	if http.header then http.header("Cache-Control", "no-store, no-cache, must-revalidate") end
	local act  = (http.formvalue("act")  or ""):gsub("[^a-z]", "")
	local list = (http.formvalue("list") or ""):gsub("[^a-z_]", "")
	local dom  = (http.formvalue("domain") or ""):gsub("[^a-zA-Z0-9._-]", "")
	local out = sys.exec("/usr/bin/python3 /usr/libexec/campus-auth/domain_config.py --act " .. act .. " --list " .. list .. " --domain " .. dom .. " 2>/dev/null")
	if not out or out == "" then
		out = '{"ok":false,"error":"empty response from domain_config.py"}'
	end
	http.write(out)
end

function campus_auth_device_action()
	local http = require("luci.http")
	local sys  = require("luci.sys")
	http.prepare_content("application/json; charset=utf-8")
	if http.header then http.header("Cache-Control", "no-store, no-cache, must-revalidate") end
	-- Strict allow-lists: mac = hex+colon, iface = alnum/_- , act = lowercase a-z/_.
	local act   = (http.formvalue("act")   or ""):gsub("[^a-z_]", "")
	local mac   = (http.formvalue("mac")   or ""):gsub("[^0-9A-Fa-f:]", "")
	local iface = (http.formvalue("iface") or ""):gsub("[^0-9A-Za-z_-]", "")
	local out = sys.exec("/usr/bin/python3 /usr/libexec/campus-auth/multidial_api.py --mode action --act " .. act .. " --mac " .. mac .. " --iface " .. iface .. " 2>/dev/null")
	if not out or out == "" then
		out = '{"ok":false,"error":"empty response from multidial_api.py (action)"}'
	end
	http.write(out)
end

function campus_auth_wifi_scan()
	local http = require("luci.http")
	local sys  = require("luci.sys")
	http.prepare_content("application/json; charset=utf-8")
	if http.header then http.header("Cache-Control", "no-store, no-cache, must-revalidate") end
	-- On-demand nearby-AP scan; cached 15s on the API side via --iv 15000.
	local out = sys.exec("/usr/bin/python3 /usr/libexec/campus-auth/multidial_api.py --mode scan --iv 15000 2>/dev/null")
	if not out or out == "" then
		out = '{"ok":false,"error":"empty response from multidial_api.py (scan)"}'
	end
	http.write(out)
end
