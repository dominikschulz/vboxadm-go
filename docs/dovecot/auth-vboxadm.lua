-- docs/dovecot/auth-vboxadm.lua
-- Primary Dovecot Lua passdb script for vboxadm-go (Dovecot 2.3 & 2.4).
-- Uses Dovecot's built-in dovecot.http.client (zero external Lua SQL/JSON dependencies).
--
-- Features:
--   1. auth_password_verify: calls POST /internal/dovecot/auth on vboxadm's isolated
--      localhost-only server.auth_addr listener. Supports scoped Application Passwords (app_...),
--      enforces strict 2FA policy (rejects main password whenever TOTP or WebAuthn is active),
--      checks CIDR allowlists, updates last_used_at/last_used_ip, and transparently upgrades
--      legacy password hashes to Argon2id.
--   2. auth_passdb_lookup: calls POST /internal/dovecot/user-check when a configured Dovecot
--      Master User (e.g., companion webmail using auth_master_user_separator = *) authenticates
--      with pass = yes, verifying the target mailbox & domain are active without checking
--      a user password.

local http_client = nil

-- Configure via /etc/dovecot/auth-vboxadm.lua (restrict file permissions to 0600 dovecot:dovecot)
local VBOXADM_BASE_URL = "http://127.0.0.1:9091"
local VBOXADM_AUTH_TOKEN = "REPLACE_WITH_DOVECOT_AUTH_TOKEN"

local function json_escape(s)
  if s == nil then return "" end
  s = tostring(s)
  s = s:gsub('\\', '\\\\')
  s = s:gsub('"', '\\"')
  s = s:gsub('\n', '\\n')
  s = s:gsub('\r', '\\r')
  s = s:gsub('\t', '\\t')
  s = s:gsub('[%z\1-\31]', function(c)
    return string.format('\\u%04x', c:byte())
  end)
  return s
end

local function encode_flat_json(tbl)
  local parts = {}
  for k, v in pairs(tbl) do
    if v ~= nil then
      table.insert(parts, '"' .. json_escape(k) .. '":"' .. json_escape(v) .. '"')
    end
  end
  return "{" .. table.concat(parts, ",") .. "}"
end

local function extract_json_string(body, key)
  if not body then return nil end
  local pat = '"' .. key .. '"%s*:%s*"([^"]*)"'
  return body:match(pat)
end

local function extract_json_number(body, key)
  if not body then return nil end
  local pat = '"' .. key .. '"%s*:%s*(%d+)'
  return body:match(pat)
end

local function extract_json_bool(body, key)
  if not body then return false end
  local pat = '"' .. key .. '"%s*:%s*true'
  return body:match(pat) ~= nil
end

function script_init()
  http_client = dovecot.http.client {
    timeout = 5000,
    max_attempts = 2,
    user_agent = "dovecot-vboxadm-lua/1.0",
  }
  return 0
end

function script_deinit()
  http_client = nil
end

function auth_passdb_get_cache_key()
  -- Do not cache password verification results inside Dovecot so App Password revocations,
  -- 2FA activations, and CIDR rules take effect immediately.
  return nil
end

local function post_vboxadm(path, payload)
  local req = http_client:request {
    url = VBOXADM_BASE_URL .. path,
    method = "POST",
  }
  req:add_header("Authorization", "Bearer " .. VBOXADM_AUTH_TOKEN)
  req:add_header("Content-Type", "application/json")
  req:add_header("Accept", "application/json")
  req:set_payload(encode_flat_json(payload))
  local resp = req:submit()
  return resp:status(), resp:payload()
end

-- Called by Dovecot for standard IMAP/POP3/SMTP password authentication.
-- Note: When auth_password_verify is defined, Dovecot also invokes it after a
-- Master User passdb succeeds with pass=yes / result_success=continue (setting
-- request.skip_password_check = true). Delegate to auth_passdb_lookup so we
-- verify target user existence/active status without re-checking the password.
function auth_password_verify(request, password)
  if request.skip_password_check then
    return auth_passdb_lookup(request)
  end

  local status, body = post_vboxadm("/internal/dovecot/auth", {
    user = request.user,
    password = password,
    rip = request.remote_ip or "",
    service = request.service or "imap",
  })

  if status == 200 and extract_json_bool(body, "authenticated") then
    local fields = {}
    local user = extract_json_string(body, "user")
    local home = extract_json_string(body, "userdb_home")
    local uid = extract_json_number(body, "userdb_uid")
    local gid = extract_json_number(body, "userdb_gid")
    local quota = extract_json_string(body, "userdb_quota_rule")

    if user then fields["user"] = user end
    if home then fields["userdb_home"] = home end
    if uid then fields["userdb_uid"] = uid end
    if gid then fields["userdb_gid"] = gid end
    if quota then fields["userdb_quota_rule"] = quota end
    return dovecot.auth.PASSDB_RESULT_OK, fields
  elseif status == 404 then
    return dovecot.auth.PASSDB_RESULT_USER_UNKNOWN, ""
  elseif status == 401 then
    return dovecot.auth.PASSDB_RESULT_PASSWORD_MISMATCH, ""
  elseif status == 429 then
    local axis = extract_json_string(body, "blocked_by")
    local ltype = extract_json_string(body, "limit_type")
    local retry = extract_json_number(body, "retry_after_sec")
    local detail = "rate limited"
    if axis then
      detail = detail .. " (axis=" .. axis
      if ltype then detail = detail .. ", type=" .. ltype end
      if retry then detail = detail .. ", retry_after=" .. retry .. "s" end
      detail = detail .. ")"
    end
    return dovecot.auth.PASSDB_RESULT_INTERNAL_FAILURE, detail
  else
    return dovecot.auth.PASSDB_RESULT_INTERNAL_FAILURE, "vboxadm auth error"
  end
end

-- Called by Dovecot for passdb lookup without password verification
-- (e.g., Master User authentication with pass = yes from companion webmail).
function auth_passdb_lookup(request)
  local status, body = post_vboxadm("/internal/dovecot/user-check", {
    user = request.user,
    rip = request.remote_ip or "",
    service = request.service or "imap",
  })

  if status == 200 and extract_json_bool(body, "exists") and extract_json_bool(body, "active") then
    local fields = {
      nopassword = "y",
    }
    local user = extract_json_string(body, "user")
    local home = extract_json_string(body, "userdb_home")
    local uid = extract_json_number(body, "userdb_uid")
    local gid = extract_json_number(body, "userdb_gid")
    local quota = extract_json_string(body, "userdb_quota_rule")

    if user then fields["user"] = user end
    if home then fields["userdb_home"] = home end
    if uid then fields["userdb_uid"] = uid end
    if gid then fields["userdb_gid"] = gid end
    if quota then fields["userdb_quota_rule"] = quota end
    return dovecot.auth.PASSDB_RESULT_OK, fields
  elseif status == 404 then
    return dovecot.auth.PASSDB_RESULT_USER_UNKNOWN, ""
  else
    return dovecot.auth.PASSDB_RESULT_INTERNAL_FAILURE, "vboxadm user-check error"
  end
end
