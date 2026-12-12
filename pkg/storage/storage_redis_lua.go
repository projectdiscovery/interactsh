package storage

import "github.com/redis/go-redis/v9"

// Consumers of a shared id are tracked in two sorted sets so that no script
// has to walk every consumer:
//   - lastseen:{<id>} scores each consumer by its last poll (unix millis);
//     idle consumers are the members below now - evictionTTL.
//   - offsets:{<id>} scores each consumer by the absolute index of the next
//     interaction it has not read. head:{<id>} holds the absolute index of
//     the first entry still in the data list, so trimming the list only moves
//     head and leaves every offset as it is.
//
// Hash tag {id} is embedded in every key by the Go layer, so all reads/writes
// land on the same Redis slot under Redis Cluster.

// consumerReadScript atomically:
//   - returns the unseen interaction slice for the given consumer
//   - advances the consumer's offset and last-seen timestamp
//   - evicts other consumers that have been idle for longer than evictionTTL
//   - enforces maxBuffer
//
// KEYS[1] = data:{<id>}        (LIST)
// KEYS[2] = lastseen:{<id>}    (ZSET)
// KEYS[3] = offsets:{<id>}     (ZSET)
// KEYS[4] = head:{<id>}        (STRING)
// ARGV[1] = consumerID
// ARGV[2] = nowUnixMilli       (int)
// ARGV[3] = evictionTTLMillis  (int; 0 means no idle eviction)
// ARGV[4] = maxBuffer          (int; 0 means unlimited)
//
// Returns: array of strings (the unseen interactions, may be empty).
var consumerReadScript = redis.NewScript(`
local data_key     = KEYS[1]
local lastseen_key = KEYS[2]
local offsets_key  = KEYS[3]
local head_key     = KEYS[4]
local consumer     = ARGV[1]
local now          = tonumber(ARGV[2])
local eviction_ttl = tonumber(ARGV[3])
local max_buffer   = tonumber(ARGV[4])

local head   = tonumber(redis.call("GET", head_key) or "0")
local total  = redis.call("LLEN", data_key)
local offset = tonumber(redis.call("ZSCORE", offsets_key, consumer) or head) - head
if offset < 0 then offset = 0 end
if offset > total then offset = total end

local unseen = redis.call("LRANGE", data_key, offset, -1)

redis.call("ZADD", offsets_key, head + total, consumer)
redis.call("ZADD", lastseen_key, now, consumer)

if eviction_ttl > 0 then
    local cutoff = "(" .. (now - eviction_ttl)
    for _, cid in ipairs(redis.call("ZRANGEBYSCORE", lastseen_key, "-inf", cutoff)) do
        redis.call("ZREM", offsets_key, cid)
    end
    redis.call("ZREMRANGEBYSCORE", lastseen_key, "-inf", cutoff)
end

if max_buffer > 0 and total > max_buffer then
    local trim = total - max_buffer
    redis.call("LTRIM", data_key, trim, -1)
    redis.call("INCRBY", head_key, trim)
end

return unseen
`)

// removeConsumerScript drops the given consumer, evicts other stale
// consumers, then compacts the data list to the minimum offset still in use.
// When no consumer is left the data list is deleted entirely.
//
// KEYS and ARGV are the same as for consumerReadScript.
//
// Returns: integer number of entries trimmed from the data list.
var removeConsumerScript = redis.NewScript(`
local data_key     = KEYS[1]
local lastseen_key = KEYS[2]
local offsets_key  = KEYS[3]
local head_key     = KEYS[4]
local consumer     = ARGV[1]
local now          = tonumber(ARGV[2])
local eviction_ttl = tonumber(ARGV[3])
local max_buffer   = tonumber(ARGV[4])

redis.call("ZREM", offsets_key, consumer)
redis.call("ZREM", lastseen_key, consumer)

if eviction_ttl > 0 then
    local cutoff = "(" .. (now - eviction_ttl)
    for _, cid in ipairs(redis.call("ZRANGEBYSCORE", lastseen_key, "-inf", cutoff)) do
        redis.call("ZREM", offsets_key, cid)
    end
    redis.call("ZREMRANGEBYSCORE", lastseen_key, "-inf", cutoff)
end

if redis.call("ZCARD", lastseen_key) == 0 then
    redis.call("DEL", data_key, offsets_key, head_key)
    return 0
end

local head    = tonumber(redis.call("GET", head_key) or "0")
local total   = redis.call("LLEN", data_key)
local lowest  = redis.call("ZRANGE", offsets_key, 0, 0, "WITHSCORES")
-- An empty offsets set (its key expired before lastseen) trims nothing.
local trimmed = tonumber(lowest[2] or head) - head
if trimmed < 0 then trimmed = 0 end
if trimmed > total then trimmed = total end

if max_buffer > 0 and total - trimmed > max_buffer then
    trimmed = total - max_buffer
end

if trimmed > 0 then
    redis.call("LTRIM", data_key, trimmed, -1)
    redis.call("INCRBY", head_key, trimmed)
end

return trimmed
`)
