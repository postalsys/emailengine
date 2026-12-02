--[[
Script: ee-reserve-quota.lua
Purpose: Spends COUNT units of a window quota only when all of them fit, in one step

The check and the increment are one step, so parallel requests cannot all read the same count and
each go ahead, and a refusal changes nothing, so one oversized request does not use up the window
for the smaller ones after it.

KEYS:
  [1] the window counter

ARGV:
  [1] count - units to reserve
  [2] allowed - units the window admits, inclusive
  [3] ttl - seconds the counter lives

Returns:
  {1, count} when reserved, the count including the reservation
  {0, count} when refused, the count as it is
--]]

local current = tonumber(redis.call("GET", KEYS[1]) or "0")
local count = tonumber(ARGV[1])

if current + count > tonumber(ARGV[2]) then
    return {0, current}
end

local updated = redis.call("INCRBY", KEYS[1], count)
redis.call("EXPIRE", KEYS[1], ARGV[3])
return {1, updated}
