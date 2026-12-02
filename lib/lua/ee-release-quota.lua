--[[
Script: ee-release-quota.lua
Purpose: Gives back units reserved by ee-reserve-quota.lua for work that did not happen

A counter that already expired is not recreated as a negative number, and one back at zero is
deleted.

KEYS:
  [1] the window counter

ARGV:
  [1] count - units to give back

Returns:
  the count after the release, 0 when the counter is gone
--]]

if redis.call("EXISTS", KEYS[1]) == 0 then
    return 0
end

local updated = redis.call("DECRBY", KEYS[1], ARGV[1])
if updated <= 0 then
    redis.call("DEL", KEYS[1])
    return 0
end
return updated
