-- Warden Lua SDK: a single file with no dependencies (Lua 5.3+).
--
--   local warden = require("warden")
--   local app = warden.new{ app_id = "YOUR_APP_ID", public_key = "YOUR_PUBLIC_KEY",
--                           version = "1.0", api_url = "https://wardenauth.dev/api/v1" }
--   app:init()
--   local user = app:license(key)
--
-- Every response is verified against your application's Ed25519 public key, and the nonce
-- and timestamp are checked, so a fake or tampered auth server is rejected. Failures raise
-- a table { message = ..., response = ... } (tostring() gives the message); use pcall.
--
-- HTTP goes through LuaSocket (+ LuaSec for https) when installed, otherwise the `curl`
-- command (built into Windows 10+, macOS and most Linux). Game engines and other hosts can
-- pass their own `http = function(url, body, headers) return status, headers, body end`.
-- SHA-2, Ed25519 (a port of TweetNaCl's verifier) and JSON are implemented below.

local M = { VERSION = "1.2.0" }
if _VERSION == "Lua 5.3" then math.randomseed(os.time(), math.floor(os.clock() * 1e6)) end -- 5.4 self-seeds
local MAX_CLOCK_SKEW = 300 -- seconds

-- --- errors ------------------------------------------------------------------------

local Error = {}
Error.__index = Error
Error.__tostring = function(e) return e.message end
M.Error = Error

local function fail(message, response)
  error(setmetatable({ message = message, response = response or {} }, Error), 0)
end

-- --- hex / bytes -------------------------------------------------------------------

local function to_hex(s)
  return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end

local function from_hex(h)
  if type(h) ~= "string" or #h % 2 ~= 0 or h:find("[^%x]") then return nil end
  return (h:gsub("%x%x", function(x) return string.char(tonumber(x, 16)) end))
end

-- --- SHA-512 / SHA-256 ---------------------------------------------------------------

local K512 = {
  0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
  0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
  0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
  0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
  0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
  0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
  0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
  0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
  0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
  0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
  0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
  0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
  0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
  0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
  0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
  0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
  0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
  0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
  0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
  0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
}
local H512 = {
  0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
  0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
}
local K256 = {
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}
local H256 = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 }

local function rotr64(x, n) return (x >> n) | (x << (64 - n)) end

function M.sha512(msg)
  local len = #msg
  msg = msg .. "\128" .. string.rep("\0", (111 - len) % 128) .. string.pack(">I8I8", 0, len * 8)
  local h = { table.unpack(H512) }
  local w = {}
  for chunk = 1, #msg, 128 do
    for i = 1, 16 do w[i] = string.unpack(">i8", msg, chunk + (i - 1) * 8) end
    for i = 17, 80 do
      local a, b = w[i - 15], w[i - 2]
      local s0 = rotr64(a, 1) ~ rotr64(a, 8) ~ (a >> 7)
      local s1 = rotr64(b, 19) ~ rotr64(b, 61) ~ (b >> 6)
      w[i] = w[i - 16] + s0 + w[i - 7] + s1
    end
    local a, b, c, d, e, f, g, hh = table.unpack(h)
    for i = 1, 80 do
      local S1 = rotr64(e, 14) ~ rotr64(e, 18) ~ rotr64(e, 41)
      local t1 = hh + S1 + ((e & f) ~ (~e & g)) + K512[i] + w[i]
      local S0 = rotr64(a, 28) ~ rotr64(a, 34) ~ rotr64(a, 39)
      local t2 = S0 + ((a & b) ~ (a & c) ~ (b & c))
      hh, g, f, e, d, c, b, a = g, f, e, d + t1, c, b, a, t1 + t2
    end
    h[1], h[2], h[3], h[4] = h[1] + a, h[2] + b, h[3] + c, h[4] + d
    h[5], h[6], h[7], h[8] = h[5] + e, h[6] + f, h[7] + g, h[8] + hh
  end
  return string.pack(">i8i8i8i8i8i8i8i8", table.unpack(h))
end

local function rotr32(x, n) return ((x >> n) | (x << (32 - n))) & 0xffffffff end

function M.sha256(msg)
  local len = #msg
  msg = msg .. "\128" .. string.rep("\0", (55 - len) % 64) .. string.pack(">I8", len * 8)
  local h = { table.unpack(H256) }
  local w = {}
  for chunk = 1, #msg, 64 do
    for i = 1, 16 do w[i] = string.unpack(">I4", msg, chunk + (i - 1) * 4) end
    for i = 17, 64 do
      local a, b = w[i - 15], w[i - 2]
      local s0 = rotr32(a, 7) ~ rotr32(a, 18) ~ (a >> 3)
      local s1 = rotr32(b, 17) ~ rotr32(b, 19) ~ (b >> 10)
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & 0xffffffff
    end
    local a, b, c, d, e, f, g, hh = table.unpack(h)
    for i = 1, 64 do
      local S1 = rotr32(e, 6) ~ rotr32(e, 11) ~ rotr32(e, 25)
      local t1 = (hh + S1 + ((e & f) ~ (~e & g & 0xffffffff)) + K256[i] + w[i]) & 0xffffffff
      local S0 = rotr32(a, 2) ~ rotr32(a, 13) ~ rotr32(a, 22)
      local t2 = (S0 + ((a & b) ~ (a & c) ~ (b & c))) & 0xffffffff
      hh, g, f, e, d, c, b, a = g, f, e, (d + t1) & 0xffffffff, c, b, a, (t1 + t2) & 0xffffffff
    end
    for i = 1, 8 do h[i] = (h[i] + ({ a, b, c, d, e, f, g, hh })[i]) & 0xffffffff end
  end
  return string.pack(">I4I4I4I4I4I4I4I4", table.unpack(h))
end

-- --- Ed25519 verification ----------------------------------------------------------
-- Field elements are 16 limbs of 16 bits (index 0..15) in Lua's 64-bit integers, as in TweetNaCl.

local function gf(v)
  local o = {}
  for i = 0, 15 do o[i] = 0 end
  if v then o[0] = v end
  return o
end

local function car(o)
  for i = 0, 15 do
    o[i] = o[i] + 65536
    local c = o[i] // 65536
    if i < 15 then o[i + 1] = o[i + 1] + c - 1 else o[0] = o[0] + 38 * (c - 1) end
    o[i] = o[i] - c * 65536
  end
end

local function A(a, b) local o = {} for i = 0, 15 do o[i] = a[i] + b[i] end return o end
local function Z(a, b) local o = {} for i = 0, 15 do o[i] = a[i] - b[i] end return o end

local function Mul(a, b)
  local t = {}
  for i = 0, 30 do t[i] = 0 end
  for i = 0, 15 do
    local ai = a[i]
    for j = 0, 15 do t[i + j] = t[i + j] + ai * b[j] end
  end
  for i = 0, 14 do t[i] = t[i] + 38 * t[i + 16] end
  local o = {}
  for i = 0, 15 do o[i] = t[i] end
  car(o)
  car(o)
  return o
end

local function Sq(a) return Mul(a, a) end

local function inv(i)
  local c = i
  for a = 253, 0, -1 do
    c = Sq(c)
    if a ~= 2 and a ~= 4 then c = Mul(c, i) end
  end
  return c
end

local function pow2523(i)
  local c = i
  for a = 250, 0, -1 do
    c = Sq(c)
    if a ~= 1 then c = Mul(c, i) end
  end
  return c
end

local function pack25519(n)
  local t = {}
  for i = 0, 15 do t[i] = n[i] end
  car(t)
  car(t)
  car(t)
  for _ = 1, 2 do
    local m = {}
    m[0] = t[0] - 0xffed
    for i = 1, 14 do
      m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1)
      m[i - 1] = m[i - 1] & 0xffff
    end
    m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1)
    local b = (m[15] >> 16) & 1
    m[14] = m[14] & 0xffff
    if b == 0 then t = m end
  end
  local out = {}
  for i = 0, 15 do out[#out + 1] = string.char(t[i] & 0xff, (t[i] >> 8) & 0xff) end
  return table.concat(out)
end

local function unpack25519(s)
  local o = {}
  for i = 0, 15 do o[i] = s:byte(2 * i + 1) + (s:byte(2 * i + 2) << 8) end
  o[15] = o[15] & 0x7fff
  return o
end

local function par(a) return pack25519(a):byte(1) & 1 end

local GF0, GF1 = gf(0), gf(1)
local D = Mul(Z(GF0, gf(121665)), inv(gf(121666)))
local D2 = A(D, D)
local TWO = gf(2)
local I = Mul(Sq(pow2523(TWO)), TWO) -- sqrt(-1) = 2^((p-1)/4)

-- Decompresses a point; returns nil if invalid. negate=true gives -P (used for -A in verify).
local function decode(s, negate)
  local y = unpack25519(s)
  local z = GF1
  local num = Sq(y)
  local den = Mul(num, D)
  num = Z(num, z)
  den = A(z, den)
  local den2 = Sq(den)
  local den4 = Sq(den2)
  local den6 = Mul(den4, den2)
  local t = Mul(Mul(den6, num), den)
  t = pow2523(t)
  t = Mul(Mul(Mul(t, num), den), den)
  local x = Mul(t, den)
  if pack25519(Mul(Sq(x), den)) ~= pack25519(num) then x = Mul(x, I) end
  if pack25519(Mul(Sq(x), den)) ~= pack25519(num) then return nil end
  local sign = s:byte(32) >> 7
  if (par(x) == sign) == (negate == true) then x = Z(GF0, x) end
  return { x, y, GF1, Mul(x, y) }
end

local function padd(p, q)
  local a = Mul(Z(p[2], p[1]), Z(q[2], q[1]))
  local b = Mul(A(p[1], p[2]), A(q[1], q[2]))
  local c = Mul(Mul(p[4], q[4]), D2)
  local d = Mul(p[3], q[3])
  d = A(d, d)
  local e, f, g, h = Z(b, a), Z(d, c), A(d, c), A(b, a)
  return { Mul(e, f), Mul(h, g), Mul(g, f), Mul(e, h) }
end

local function pack_point(p)
  local zi = inv(p[3])
  local tx, ty = Mul(p[1], zi), Mul(p[2], zi)
  local r = pack25519(ty)
  return r:sub(1, 31) .. string.char(r:byte(32) ~ (par(tx) << 7))
end

-- [s]P for a 32-byte little-endian scalar (public data, so no constant-time ladder needed).
local function scalarmult(p, s)
  local r = { gf(0), gf(1), gf(1), gf(0) }
  for i = 255, 0, -1 do
    r = padd(r, r)
    if (s:byte(i // 8 + 1) >> (i % 8)) & 1 == 1 then r = padd(r, p) end
  end
  return r
end

local BASE = decode(pack25519(Mul(gf(4), inv(gf(5)))), false) -- y = 4/5, x even

local L = { [0] = 0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10 }

-- A 64-byte little-endian number mod L (TweetNaCl's modL), as a 32-byte string.
local function reduce(h)
  local x = {}
  for i = 0, 63 do x[i] = h:byte(i + 1) end
  for i = 63, 32, -1 do
    local carry = 0
    local j = i - 32
    while j < i - 12 do
      x[j] = x[j] + carry - 16 * x[i] * L[j - (i - 32)]
      carry = (x[j] + 128) // 256
      x[j] = x[j] - carry * 256
      j = j + 1
    end
    x[j] = x[j] + carry
    x[i] = 0
  end
  local carry = 0
  for j = 0, 31 do
    x[j] = x[j] + carry - (x[31] // 16) * L[j]
    carry = x[j] // 256
    x[j] = x[j] & 255
  end
  for j = 0, 31 do x[j] = x[j] - carry * L[j] end
  local out = {}
  for i = 0, 31 do
    x[i + 1] = (x[i + 1] or 0) + (x[i] // 256)
    out[i + 1] = string.char(x[i] & 255)
  end
  return table.concat(out)
end

-- s < L, comparing 32-byte little-endian strings.
local function less_than_l(s)
  for i = 31, 0, -1 do
    local b = s:byte(i + 1)
    if b ~= L[i] then return b < L[i] end
  end
  return false
end

function M.ed25519_verify(sig, msg, pub)
  if #sig ~= 64 or #pub ~= 32 then return false end
  local negA = decode(pub, true)
  if not negA or not less_than_l(sig:sub(33)) then return false end
  local h = reduce(M.sha512(sig:sub(1, 32) .. pub .. msg))
  -- [s]B + [h](-A) must equal R.
  local p = padd(scalarmult(BASE, sig:sub(33)), scalarmult(negA, h))
  return pack_point(p) == sig:sub(1, 32)
end

-- --- JSON ----------------------------------------------------------------------------

local json = {}
M.json = json

local escapes = { ['"'] = '\\"', ["\\"] = "\\\\", ["\b"] = "\\b", ["\f"] = "\\f", ["\n"] = "\\n", ["\r"] = "\\r", ["\t"] = "\\t" }

function json.encode_object(t) -- flat object of string values, keys sorted for stable output
  local keys = {}
  for k in pairs(t) do keys[#keys + 1] = k end
  table.sort(keys)
  local parts = {}
  for _, k in ipairs(keys) do
    local function q(s)
      return '"' .. tostring(s):gsub('[%c"\\]', function(c) return escapes[c] or string.format("\\u%04x", c:byte()) end) .. '"'
    end
    parts[#parts + 1] = q(k) .. ":" .. q(t[k])
  end
  return "{" .. table.concat(parts, ",") .. "}"
end

json.null = setmetatable({}, { __tostring = function() return "null" end })

function json.decode(s)
  local pos = 1
  local function ws() pos = s:find("[^ \t\r\n]", pos) or #s + 1 end
  local value
  local function str()
    local out = {}
    pos = pos + 1
    while true do
      local c = s:sub(pos, pos)
      if c == "" then error("unterminated string") end
      if c == '"' then pos = pos + 1 return table.concat(out) end
      if c == "\\" then
        local e = s:sub(pos + 1, pos + 1)
        local map = { b = "\b", f = "\f", n = "\n", r = "\r", t = "\t", ['"'] = '"', ["\\"] = "\\", ["/"] = "/" }
        if map[e] then
          out[#out + 1] = map[e]
          pos = pos + 2
        elseif e == "u" then
          local cp = tonumber(s:sub(pos + 2, pos + 5), 16) or error("bad \\u escape")
          pos = pos + 6
          if cp >= 0xd800 and cp <= 0xdbff and s:sub(pos, pos + 1) == "\\u" then
            local lo = tonumber(s:sub(pos + 2, pos + 5), 16)
            if lo and lo >= 0xdc00 and lo <= 0xdfff then
              cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00)
              pos = pos + 6
            end
          end
          out[#out + 1] = utf8.char(cp)
        else
          error("bad escape")
        end
      else
        local j = s:find('["\\]', pos) or #s + 1
        out[#out + 1] = s:sub(pos, j - 1)
        pos = j
      end
    end
  end
  function value()
    ws()
    local c = s:sub(pos, pos)
    if c == "{" then
      local obj = {}
      pos = pos + 1
      ws()
      if s:sub(pos, pos) == "}" then pos = pos + 1 return obj end
      while true do
        ws()
        if s:sub(pos, pos) ~= '"' then error("expected key") end
        local k = str()
        ws()
        if s:sub(pos, pos) ~= ":" then error("expected ':'") end
        pos = pos + 1
        obj[k] = value()
        ws()
        local d = s:sub(pos, pos)
        pos = pos + 1
        if d == "}" then return obj end
        if d ~= "," then error("expected ',' or '}'") end
      end
    elseif c == "[" then
      local arr = {}
      pos = pos + 1
      ws()
      if s:sub(pos, pos) == "]" then pos = pos + 1 return arr end
      while true do
        arr[#arr + 1] = value()
        ws()
        local d = s:sub(pos, pos)
        pos = pos + 1
        if d == "]" then return arr end
        if d ~= "," then error("expected ',' or ']'") end
      end
    elseif c == '"' then
      return str()
    elseif s:sub(pos, pos + 3) == "true" then pos = pos + 4 return true
    elseif s:sub(pos, pos + 4) == "false" then pos = pos + 5 return false
    elseif s:sub(pos, pos + 3) == "null" then pos = pos + 4 return json.null
    else
      local num = s:match("^-?%d+%.?%d*[eE]?[-+]?%d*", pos)
      if not num or num == "" then error("unexpected character at " .. pos) end
      pos = pos + #num
      return math.tointeger(tonumber(num)) or tonumber(num)
    end
  end
  local ok, result = pcall(function()
    local v = value()
    ws()
    if pos <= #s then error("trailing characters") end
    return v
  end)
  if ok then return result end
  return nil, result
end

-- --- platform helpers ------------------------------------------------------------------

local is_windows = package.config:sub(1, 1) == "\\"

local function read_file(path, mode)
  local f = io.open(path, mode or "rb")
  if not f then return nil end
  local data = f:read("a")
  f:close()
  return data
end

local function run(cmd)
  local p = io.popen(cmd)
  if not p then return "" end
  local out = p:read("a") or ""
  p:close()
  return out
end

local function quote(s)
  if is_windows then return '"' .. tostring(s):gsub('"', '\\"') .. '"' end
  return "'" .. tostring(s):gsub("'", "'\\''") .. "'"
end

local function random_bytes(n)
  local f = io.open("/dev/urandom", "rb")
  if f then
    local b = f:read(n)
    f:close()
    if b and #b == n then return b end
  end
  -- Windows: Lua 5.4 seeds math.random randomly at startup; mix in the clock and a fresh
  -- table address too. Nonces only need to be unique, not secret.
  local seed = { os.time(), os.clock(), tostring({}) }
  for i = 1, 8 do seed[#seed + 1] = math.random(0, 0x7fffffff) end
  return M.sha512(table.concat(seed, "|")):sub(1, n)
end

local tmp_counter = 0
local function temp_path(tag)
  tmp_counter = tmp_counter + 1
  local dir = os.getenv("TMPDIR") or os.getenv("TEMP") or os.getenv("TMP") or "/tmp"
  return dir .. (is_windows and "\\" or "/") .. "warden-" .. to_hex(random_bytes(6)) .. "-" .. tmp_counter .. "-" .. tag
end

-- Default HTTP POST: LuaSocket/LuaSec if available, else the curl command.
local function default_http(url, body, headers)
  local ok_socket, http = pcall(require, "socket.http")
  if ok_socket then
    local transport = http
    if url:match("^https:") then
      local ok_ssl, https = pcall(require, "ssl.https")
      transport = ok_ssl and https or nil
    end
    if transport then
      local ltn12 = require("ltn12")
      local chunks = {}
      local h = { ["content-length"] = tostring(#body) }
      for k, v in pairs(headers) do h[k] = v end
      local _, code, res_headers = transport.request{ url = url, method = "POST", headers = h, source = ltn12.source.string(body), sink = ltn12.sink.table(chunks) }
      if type(code) ~= "number" then return nil, tostring(code) end
      return code, res_headers or {}, table.concat(chunks)
    end
  end

  local body_file, header_file, out_file = temp_path("req"), temp_path("hdr"), temp_path("res")
  local f = assert(io.open(body_file, "wb"))
  f:write(body)
  f:close()
  local parts = { "curl -s -S --max-time 15 -X POST --data-binary", quote("@" .. body_file), "-D", quote(header_file), "-o", quote(out_file), "-w", quote("%{http_code}") }
  for k, v in pairs(headers) do
    parts[#parts + 1] = "-H"
    parts[#parts + 1] = quote(k .. ": " .. v)
  end
  parts[#parts + 1] = quote(url)
  local status = tonumber(run(table.concat(parts, " ") .. (is_windows and " 2>NUL" or " 2>/dev/null")):match("%d+$") or "")
  local raw_headers, res_body = read_file(header_file, "r") or "", read_file(out_file) or ""
  os.remove(body_file)
  os.remove(header_file)
  os.remove(out_file)
  if not status or status == 0 then return nil, "no response (is curl installed?)" end
  local res_headers = {}
  for line in raw_headers:gmatch("[^\r\n]+") do
    local k, v = line:match("^([^:]+):%s*(.-)%s*$")
    if k then res_headers[k:lower()] = v end
  end
  return status, res_headers, res_body
end

-- --- client --------------------------------------------------------------------------

local Client = {}
Client.__index = Client
M.Client = Client

-- opts: app_id, public_key (hex), version ("1.0"), api_url, http (optional function).
function M.new(opts)
  local key = from_hex(opts.public_key)
  if not key or #key ~= 32 then fail("Invalid public key. Copy it from the Warden dashboard.") end
  return setmetatable({
    app_id = opts.app_id,
    version = opts.version or "1.0",
    api_url = (opts.api_url or "https://wardenauth.dev/api/v1"):gsub("/+$", ""),
    public_key = key,
    http = opts.http or default_http,
    hwid = M.hardware_id(),  -- may be overridden before init()
    headers = {},            -- extra HTTP headers sent with every request
    session_id = nil,
    user = nil,
    app_info = { num_users = 0, num_online_users = 0, num_keys = 0 },
  }, Client)
end

local function str(v) if type(v) == "string" then return v end return nil end
local function num(v) if type(v) == "number" then return math.tointeger(v) or math.floor(v) end return 0 end

function Client:_request(kind, params)
  local nonce = to_hex(random_bytes(16))
  local payload = { type = kind, app_id = self.app_id, nonce = nonce }
  if self.session_id and kind ~= "init" then payload.sessionid = self.session_id end
  for k, v in pairs(params or {}) do payload[k] = tostring(v) end

  local headers = { ["content-type"] = "application/json" }
  for k, v in pairs(self.headers) do headers[k] = v end
  local status, res_headers, raw = self.http(self.api_url, json.encode_object(payload), headers)
  if not status then fail("Could not reach the Warden server: " .. tostring(res_headers)) end
  local lower = {}
  for k, v in pairs(res_headers) do lower[k:lower()] = v end
  raw = raw or ""

  local signature, timestamp = lower["x-warden-signature"], lower["x-warden-timestamp"]
  if not signature or not timestamp then
    local data = json.decode(raw)
    fail(type(data) == "table" and str(data.message) or ("Unexpected response (HTTP " .. tostring(status) .. ")"))
  end

  local sig = from_hex(signature)
  if not sig or not M.ed25519_verify(sig, timestamp .. "." .. raw, self.public_key) then
    fail("Response signature is invalid. The server may be spoofed.")
  end
  if math.abs(os.time() - (tonumber(timestamp) or 0)) > MAX_CLOCK_SKEW then
    fail("Response timestamp is outside the allowed window. Check your system clock.")
  end

  local data = json.decode(raw)
  if type(data) ~= "table" then fail("Malformed response.") end
  if data.nonce ~= nonce then fail("Response nonce mismatch (possible replay).") end
  if data.success ~= true then fail(str(data.message) or "Request failed", data) end
  return data
end

function Client:_set_user(data)
  local info = type(data.info) == "table" and data.info or {}
  local subs = {}
  for _, s in ipairs(type(info.subscriptions) == "table" and info.subscriptions or {}) do
    subs[#subs + 1] = { name = str(s.subscription), level = num(s.level), expiry = num(s.expiry), time_left = num(s.timeleft) }
  end
  self.user = {
    username = str(info.username), ip = str(info.ip), hwid = str(info.hwid),
    create_date = num(info.createdate), last_login = type(info.lastlogin) == "number" and num(info.lastlogin) or nil,
    subscriptions = subs,
  }
  return self.user
end

local function app_info(d)
  d = type(d) == "table" and d or {}
  return { num_users = num(d.numUsers), num_online_users = num(d.numOnlineUsers), num_keys = num(d.numKeys), version = str(d.version) }
end

-- Starts a session. Must be called before anything else.
function Client:init(hash)
  local data = self:_request("init", { ver = self.version, hash = hash or M.file_hash(), hwid = self.hwid })
  self.session_id = str(data.sessionid)
  self.app_info = app_info(data.appinfo)
end

function Client:login(username, password)
  return self:_set_user(self:_request("login", { username = username, pass = password, hwid = self.hwid }))
end

-- Creates an account by redeeming a license key. email is optional.
function Client:register(username, password, key, email)
  return self:_set_user(self:_request("register", { username = username, pass = password, key = key, email = email, hwid = self.hwid }))
end

-- Logs in with just a license key.
function Client:license(key)
  return self:_set_user(self:_request("license", { key = key, hwid = self.hwid }))
end

function Client:upgrade(username, key)
  self:_request("upgrade", { username = username, key = key, hwid = self.hwid })
end

-- Whether the session is still authenticated.
function Client:check()
  return (pcall(self._request, self, "check"))
end

-- Whether this machine's IP or HWID is blacklisted.
function Client:check_blacklist()
  return (pcall(self._request, self, "checkblacklist", { hwid = self.hwid }))
end

-- Fetches a global variable.
function Client:var(name) return str(self:_request("var", { varid = name }).value) end

function Client:get_var(name) return str(self:_request("getvar", { var = name }).response) end

function Client:set_var(name, value) self:_request("setvar", { var = name, data = value }) end

local B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

local function base64_decode(s)
  local out, buf, bits = {}, 0, 0
  for c in s:gmatch("[%w%+/]") do
    buf = (buf << 6) | (B64:find(c, 1, true) - 1)
    bits = bits + 6
    if bits >= 8 then
      bits = bits - 8
      out[#out + 1] = string.char((buf >> bits) & 0xff)
    end
  end
  return table.concat(out)
end

-- A file's details without downloading it: name, size, sha256, version, and release and notes
-- (the dashboard release label and notes, or nil).
function Client:file_info(file_id)
  local d = self:_request("file", { fileid = file_id, meta = "1" })
  return { name = str(d.name), size = tonumber(d.size) or 0, sha256 = str(d.sha256), version = str(d.version), release = str(d.release), notes = str(d.notes) }
end

-- Downloads a file into memory (files over 10 MB come back as a signed URL: fetch data.url yourself).
function Client:file(file_id)
  local data = self:_request("file", { fileid = file_id })
  if str(data.contents) then return base64_decode(data.contents) end
  return nil, str(data.url)
end

function Client:webhook(web_id, params, body, content_type)
  return str(self:_request("webhook", { webid = web_id, params = params or "", body = body, conttype = content_type or "application/json" }).response)
end

function Client:log(message)
  self:_request("log", { message = message, pcuser = os.getenv("USERNAME") or os.getenv("USER") or "" })
end

function Client:ban(reason) self:_request("ban", { reason = reason or "" }) end

-- Report tampering your program detected. kind: "debugger", "tool", "hook" or "modified"; detail
-- names what was found (e.g. "x64dbg.exe"). Returns { action, message }: follow the action,
-- "continue", "refuse" (stop, and show message) or "banned", per the app's tamper setting.
function Client:tamper(kind, detail)
  local data = self:_request("tamper", { kind = kind, detail = detail or "", hwid = self.hwid })
  local action = str(data.action)
  if action == nil or action == "" then action = "continue" end
  return { action = action, message = str(data.message) or "" }
end

function Client:fetch_online()
  local names = {}
  for _, u in ipairs(self:_request("fetchonline").users or {}) do names[#names + 1] = str(u.credential) end
  return names
end

function Client:fetch_stats()
  self.app_info = app_info(self:_request("fetchstats").appinfo)
  return self.app_info
end

function Client:chat_get(channel)
  local out = {}
  for _, m in ipairs(self:_request("chatget", { channel = channel }).messages or {}) do
    out[#out + 1] = { author = str(m.author), message = str(m.message), timestamp = num(m.timestamp) }
  end
  return out
end

function Client:chat_send(channel, message) self:_request("chatsend", { channel = channel, message = message }) end

function Client:logout()
  self:_request("logout")
  self.session_id = nil
  self.user = nil
end

-- SHA-256 of the entry script, for the dashboard's hash check.
function M.file_hash()
  local script = arg and arg[0]
  local data = script and read_file(script)
  return data and to_hex(M.sha256(data)) or ""
end

-- A hashed, stable identifier for this machine.
function M.hardware_id()
  local raw = ""
  if is_windows then
    raw = run('reg query "HKLM\\SOFTWARE\\Microsoft\\Cryptography" /v MachineGuid 2>NUL'):match("MachineGuid%s+REG_SZ%s+(%S+)") or ""
  else
    local id = read_file("/etc/machine-id", "r") or read_file("/var/lib/dbus/machine-id", "r")
    if id then
      raw = id:gsub("%s+", "")
    else
      raw = run("ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null"):match('"IOPlatformUUID" = "([^"]+)"') or ""
    end
  end
  if raw == "" then raw = os.getenv("COMPUTERNAME") or os.getenv("HOSTNAME") or run("hostname"):gsub("%s+", "") end
  return to_hex(M.sha256("warden:" .. raw))
end

return M
