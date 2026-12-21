-- Wireshark dissector for Airoha's RACE protocol.
--
-- Passive: it only parses captured bytes. Protocol layout from ERNW White
-- Paper 74 section 4 and the auracast-research/race-toolkit source; see
-- docs/SOURCES.md.
--
-- SPDX-License-Identifier: GPL-2.0-or-later

set_plugin_info({ version = "0.2.0", description = "Airoha RACE dissector", repository = "https://github.com/srioo10/race-dissector" })

local race = Proto("race", "Airoha RACE")
local race_heur = Proto("race_heur", "Airoha RACE heuristic over ATT values")

local MAX_LEN = 4096 -- shortcut: longer lengths are treated as noise, not reassembled; raise it if a real capture needs more
local BUILD_VERSION = 0x1E08

local heads = { [0x05] = "Normal", [0x15] = "FOTA" }
local types = {
    [0x5A] = "Command, expects response",
    [0x5B] = "Response",
    [0x5C] = "Command, no response",
    [0x5D] = "Indication",
}
local commands = {
    [0x0301] = "READ_SDK_VERSION",
    [0x0402] = "STORAGE_PAGE_PROGRAM",
    [0x0403] = "STORAGE_PAGE_READ",
    [0x0404] = "STORAGE_PARTITION_ERASE",
    [0x0CC0] = "GET_LINK_KEY",
    [0x0CD5] = "GET_BD_ADDRESS",
    [0x1680] = "READ_ADDRESS",
    [0x1681] = "WRITE_ADDRESS",
    [0x1C00] = "FOTA_PARTITION_INFO_QUERY",
    [0x1C01] = "FOTA_INTEGRITY_CHECK",
    [0x1C02] = "FOTA_COMMIT",
    [0x1C03] = "FOTA_STOP",
    [0x1C06] = "FOTA_WRITE_STATE",
    [0x1C08] = "FOTA_START",
    [0x1C0A] = "FOTA_START_TRANSACTION",
    [0x1E08] = "GET_BUILD_VERSION",
}

-- What someone gets out of the commands that matter in an attack. On devices with CVE-2025-20700 to 20702 anyone in range can send them.
local risks = {
    [0x0CC0] = "Reads Bluetooth link keys. With one, an attacker can pose as these headphones to the paired phone",
    [0x0403] = "Reads flash, where link keys and firmware are kept",
    [0x1680] = "Reads memory",
    [0x1681] = "Writes memory, which can change what the running firmware does",
    [0x0402] = "Writes flash, which can change the firmware for good",
    [0x0404] = "Erases flash",
    [0x1C08] = "Starts a firmware update",
    [0x1C02] = "Switches to the uploaded firmware",
}

local f = {
    head = ProtoField.uint8("race.head", "Head", base.HEX, heads),
    type = ProtoField.uint8("race.type", "Type", base.HEX, types),
    length = ProtoField.uint16("race.length", "Length", base.DEC, nil, nil, "Bytes after this field: command ID plus data"),
    cmd = ProtoField.uint16("race.cmd", "Command", base.HEX, commands),
    data = ProtoField.bytes("race.data", "Data"),
    risk = ProtoField.string("race.risk", "Risk"),
    status = ProtoField.uint8("race.status", "Status", base.HEX),
    soc = ProtoField.string("race.build.soc", "SoC name"),
    sdk = ProtoField.string("race.build.sdk", "SDK version"),
    date = ProtoField.string("race.build.date", "Build date"),
    fragment = ProtoField.bytes("race.fragment", "RACE fragment"),
    reassembled_in = ProtoField.framenum("race.reassembled_in", "Reassembled in"),
    junk = ProtoField.bytes("race.junk", "Not RACE"),
}
race.fields = f

local e = {
    risk = ProtoExpert.new("race.risk.asked", "Dangerous command", expert.group.SECURITY, expert.severity.WARN),
    answered = ProtoExpert.new("race.risk.answered", "The device answered a dangerous command", expert.group.SECURITY, expert.severity.ERROR),
    bad_length = ProtoExpert.new("race.bad_length", "Length below 2 (it must count the 2-byte command ID)",
        expert.group.MALFORMED, expert.severity.ERROR),
    too_long = ProtoExpert.new("race.too_long", "Length above the reassembly limit",
        expert.group.MALFORMED, expert.severity.WARN),
    short_reply = ProtoExpert.new("race.short_reply", "Build version reply shorter than 113 data bytes",
        expert.group.MALFORMED, expert.severity.WARN),
    junk = ProtoExpert.new("race.junk.expert", "Bytes that do not start a RACE packet",
        expert.group.MALFORMED, expert.severity.WARN),
    fragment = ProtoExpert.new("race.fragment.expert", "RACE packet continues in a later frame",
        expert.group.REASSEMBLE, expert.severity.CHAT),
}
race.experts = { e.risk, e.answered, e.bad_length, e.too_long, e.short_reply, e.junk, e.fragment }

local att_value = Field.new("btatt.value")
local att_handle = Field.new("btatt.handle")

-- First-pass state. pending: stream key -> {buf, need, frags}.
-- results: "frame/stream" -> list of entries. An entry is one of
--   {off, len, bad}            whole packet inside this frame's payload
--   {data, frames}             packet reassembled from several frames
--   {frag = true, have, need}  start or middle of a packet, maybe .reassembled_in
--   {off, junk = true}         trailing bytes that are not RACE
-- last: stream key -> highest frame fed. Feeding is allowed whenever a frame
-- moves a stream forward, because tshark -2 hands Lua no btatt.value on its
-- first pass, so the second pass has to do the work.
local pending, results, claimed, last = {}, {}, {}, {}

function race.init()
    pending, results, claimed, last = {}, {}, {}, {}
end

local function looks_like_race(s)
    return #s >= 4 and heads[s:byte(1)] ~= nil and types[s:byte(2)] ~= nil
end

local function le16(s, i)
    return s:byte(i) + s:byte(i + 1) * 256
end

-- Split one payload into RACE packets, carrying partial packets per stream.
local function feed(key, s, num)
    local out, base = {}, 0
    local p = pending[key]
    if p then
        local frag = { frag = true, need = p.need }
        p.buf = p.buf .. s
        frag.have = math.min(#p.buf, p.need)
        p.frags[#p.frags + 1] = frag
        p.frames[#p.frames + 1] = num
        if #p.buf < p.need then
            return { frag }
        end
        for _, x in ipairs(p.frags) do x.reassembled_in = num end
        out[1] = { data = p.buf:sub(1, p.need), frames = p.frames }
        base = #s - (#p.buf - p.need)
        pending[key] = nil
    end
    while base < #s do
        local rest = s:sub(base + 1)
        if not looks_like_race(rest) then
            out[#out + 1] = { off = base, junk = true }
            break
        end
        local len = le16(rest, 3)
        if len < 2 or len > MAX_LEN then
            out[#out + 1] = { off = base, len = #rest, bad = true }
            break
        end
        local need = 4 + len
        if need > #rest then
            local frag = { frag = true, have = #rest, need = need, off = base }
            pending[key] = { buf = rest, need = need, frags = { frag }, frames = { num } }
            out[#out + 1] = frag
            break
        end
        out[#out + 1] = { off = base, len = need }
        base = base + need
    end
    return out
end

-- The text up to the first null byte. TvbRange:stringz() would read on past the end of the field.
local function text(range)
    return range:string():match("^%Z*")
end

local function add_build_version(tree, tvb, pinfo)
    if tvb:len() > 6 then tree:add(f.status, tvb(6, 1)) end
    if tvb:len() < 6 + 113 then
        tree:add_proto_expert_info(e.short_reply)
        return
    end
    local d = tvb:range(6)
    local soc, sdk, date = d(1, 16), d(17, 48), d(65, 48)
    tree:add(f.soc, soc, text(soc))
    tree:add(f.sdk, sdk, text(sdk))
    tree:add(f.date, date, text(date))
    pinfo.cols.info:append(string.format(" [%s %s %s]", text(soc), text(sdk), text(date)))
end

-- tvb holds exactly one RACE packet (or a malformed tail).
local function add_packet(tvb, pinfo, root, bad)
    local tree = root:add(race, tvb())
    tree:add_le(f.head, tvb(0, 1))
    tree:add_le(f.type, tvb(1, 1))
    local len_item = tree:add_le(f.length, tvb(2, 2))
    if bad then
        len_item:add_proto_expert_info(tvb(2, 2):le_uint() < 2 and e.bad_length or e.too_long)
        if tvb:len() > 4 then tree:add(f.data, tvb(4)) end
        pinfo.cols.info:append(" [Malformed RACE]")
        return
    end
    local cmd, typ = tvb(4, 2):le_uint(), tvb(1, 1):uint()
    tree:add_le(f.cmd, tvb(4, 2))
    local name = commands[cmd] or string.format("0x%04x", cmd)
    tree:append_text(string.format(", %s, %s", name, types[typ]))
    pinfo.cols.info:append(string.format(" %s %s", name, typ == 0x5B and "reply" or types[typ]:lower()))
    if risks[cmd] then
        local reply = typ == 0x5B or typ == 0x5D
        local item = tree:add(f.risk, tvb(4, 2), risks[cmd]):set_generated()
        if reply then item:add_proto_expert_info(e.answered) else item:add_proto_expert_info(e.risk, risks[cmd]) end
        pinfo.cols.info:append(reply and " [DANGEROUS, answered]" or " [DANGEROUS]")
    end
    if tvb:len() > 6 then tree:add(f.data, tvb(6)) end
    if cmd == BUILD_VERSION and typ == 0x5B then
        add_build_version(tree, tvb, pinfo)
    end
end

-- Dissect one payload. Returns false when heuristic mode found nothing.
local function dissect_payload(tvb, pinfo, root, chan, heuristic)
    local key = tostring(pinfo.src) .. ">" .. tostring(pinfo.dst) .. ":" .. chan
    local id = pinfo.number .. "/" .. key
    local entries = results[id]
    if not entries then
        if pinfo.number <= (last[key] or 0) then return false end
        local s = tvb:raw()
        if heuristic and not pending[key] and not looks_like_race(s) then return false end
        last[key] = pinfo.number
        entries = feed(key, s, pinfo.number)
        results[id] = entries
    end
    if #entries == 0 then return false end
    pinfo.cols.protocol = "RACE"
    for _, x in ipairs(entries) do
        if x.data then
            local rtvb = ByteArray.new(x.data, true):tvb("Reassembled RACE")
            add_packet(rtvb, pinfo, root, false)
            local frames = {}
            for i, n in ipairs(x.frames) do frames[i] = tostring(n) end
            root:add(race, rtvb()):set_text("Reassembled from frames " .. table.concat(frames, ", "))
        elseif x.frag then
            local t = root:add(race, tvb(x.off or 0))
            t:set_text(string.format("RACE fragment, %d of %d bytes", x.have, x.need))
            t:add(f.fragment, tvb(x.off or 0))
            if x.reassembled_in then t:add(f.reassembled_in, x.reassembled_in) end
            t:add_proto_expert_info(e.fragment)
            pinfo.cols.info:append(" [RACE fragment]")
        elseif x.junk then
            root:add(f.junk, tvb(x.off)):add_proto_expert_info(e.junk)
        else
            add_packet(tvb(x.off, x.len):tvb(), pinfo, root, x.bad)
        end
    end
    return true
end

-- Explicit path: Decode As on btatt.handle or btrfcomm.dlci, or a known UUID.
function race.dissector(tvb, pinfo, tree)
    claimed[pinfo.number] = true
    -- The table key (ATT handle, RFCOMM DLCI or UUID) names the stream; field
    -- extractors are empty on a tshark -2 first pass, so they cannot.
    local chan = pinfo.match_string or tostring(pinfo.match_uint)
    dissect_payload(tvb, pinfo, tree, chan, false)
    return tvb:len()
end

-- Heuristic path: btatt has no heuristic table, so look at btatt.value after
-- the fact and decode values that have a RACE header shape.
function race_heur.dissector(_, pinfo, tree)
    if claimed[pinfo.number] then return end
    local h = att_handle()
    for _, v in ipairs({ att_value() }) do
        dissect_payload(v.range:tvb(), pinfo, tree, tostring(h and h.value), true)
    end
end
register_postdissector(race_heur)

local att_table = DissectorTable.get("btatt.handle")
att_table:add_for_decode_as(race)
DissectorTable.get("btrfcomm.dlci"):add_for_decode_as(race)

-- GATT characteristics and vendor RFCOMM service UUIDs, lowercase as
-- Wireshark prints them. Works when the capture holds GATT discovery or SDP.
local uuids = DissectorTable.get("bluetooth.uuid")
for _, u in ipairs({
    "43484152-2dab-3241-6972-6f6861424c45", -- Airoha GATT TX
    "43484152-2dab-3141-6972-6f6861424c45", -- Airoha GATT RX
    "bfd869fa-a3f2-4c2f-bcff-3eb1ec80cead", -- Sony GATT TX
    "2a6b6575-faf6-418c-923f-ccd63a56d955", -- Sony GATT RX
    "00000000-0000-0000-0099-aabbccddeeff", -- Airoha RFCOMM
    "8901dfa8-5c7e-4d8f-9f0c-c2b70683f5f0", -- Sony RFCOMM
    "2d064aa9-32b5-4970-865c-643742bd2862", -- Bose RFCOMM
    "7b46e8de-5a7e-4512-be0d-863aeaa3312b", -- Beyerdynamic RFCOMM
}) do
    uuids:add(u, race)
end
