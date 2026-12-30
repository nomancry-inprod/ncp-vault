mod vql

import types
import merkle
import crypto_vault
import engine

pub fn tok_at(s: str, idx: i64) -> str {
    let trimmed: str = str_trim(s)
    let n: i64 = str_len(trimmed)
    let mut cur: i64 = 0
    let mut pos: i64 = 0
    while pos < n {
        while pos < n && str_eq(str_slice(trimmed, pos, pos + 1), " ") { pos = pos + 1 }
        if pos >= n { return "" }
        let start: i64 = pos
        while pos < n && !str_eq(str_slice(trimmed, pos, pos + 1), " ") { pos = pos + 1 }
        if cur == idx { return str_slice(trimmed, start, pos) }
        cur = cur + 1
    }
    return ""
}

pub fn rest_after_tok(s: str, skip_count: i64) -> str {
    let trimmed: str = str_trim(s)
    let n: i64 = str_len(trimmed)
    let mut cur: i64 = 0
    let mut pos: i64 = 0
    while pos < n && cur < skip_count {
        while pos < n && str_eq(str_slice(trimmed, pos, pos + 1), " ") { pos = pos + 1 }
        while pos < n && !str_eq(str_slice(trimmed, pos, pos + 1), " ") { pos = pos + 1 }
        cur = cur + 1
    }
    while pos < n && str_eq(str_slice(trimmed, pos, pos + 1), " ") { pos = pos + 1 }
    if pos >= n { return "" }
    return str_slice(trimmed, pos, n)
}

pub fn veil_vql_is_read_only(query: str) -> bool {
    let op: str = tok_at(query, 0)
    return str_eq(op, "STATS") || str_eq(op, "VERIFY")
}

pub fn veil_exec_vql(v_in: VeilVault, query: str, master_key: secret[bytes[32]]) -> CmdResult
    uses [FS.Read, FS.Write, Clock]
{
    let op: str = tok_at(query, 0)
    if str_eq(op, "PUT") {
        let tenant: str = tok_at(query, 1)
        let name: str = tok_at(query, 2)
        let val: str = rest_after_tok(query, 3)
        if str_len(tenant) == 0 || str_len(name) == 0 {
            return CmdResult { vault: v_in, ok: false, status: 400, body_json: "{\"ok\":false,\"error\":\"usage: PUT <tenant> <name> <value>\"}" }
        }
        let pr: res[VeilVault, str] = veil_put_secret(v_in, tenant, name, val, master_key)
        match pr {
            Ok(nv) => return CmdResult { vault: nv, ok: true, status: 200, body_json: str_concat("{\"ok\":true,\"seq\":", str_concat(i64_to_str(nv.seq), "}")) },
            Err(e) => return CmdResult { vault: v_in, ok: false, status: 400, body_json: str_concat("{\"ok\":false,\"error\":", str_concat(json_quote(e), "}")) },
        }
    }
    if str_eq(op, "ROTATE") {
        let name: str = tok_at(query, 1)
        let rr: res[VeilVault, str] = veil_rotate_key(v_in, name)
        match rr {
            Ok(nv) => return CmdResult { vault: nv, ok: true, status: 200, body_json: str_concat("{\"ok\":true,\"key_version\":", str_concat(i64_to_str(nv.key_version), "}")) },
            Err(e) => return CmdResult { vault: v_in, ok: false, status: 400, body_json: str_concat("{\"ok\":false,\"error\":", str_concat(json_quote(e), "}")) },
        }
    }
    if str_eq(op, "LEASE") {
        let tenant: str = tok_at(query, 1)
        let name: str = tok_at(query, 2)
        let ttl: i64 = parse_i64(tok_at(query, 3))
        let lo: LeaseOutcome = veil_lease_open(v_in, tenant, name, ttl, master_key)
        if str_len(lo.err) > 0 {
            return CmdResult { vault: lo.vault, ok: false, status: 404, body_json: str_concat("{\"ok\":false,\"error\":", str_concat(json_quote(lo.err), "}")) }
        }
        let j: str = str_concat("{\"ok\":true,\"lease_id\":", str_concat(json_quote(lo.lease_id), str_concat(",\"value\":", str_concat(json_quote(lo.secret_value), "}"))))
        return CmdResult { vault: lo.vault, ok: true, status: 200, body_json: j }
    }
    if str_eq(op, "REVOKE") {
        let lid: str = tok_at(query, 1)
        let rr: res[VeilVault, str] = veil_lease_revoke_by_id(v_in, lid)
        match rr {
            Ok(nv) => return CmdResult { vault: nv, ok: true, status: 200, body_json: "{\"ok\":true,\"revoked\":true}" },
            Err(e) => return CmdResult { vault: v_in, ok: false, status: 404, body_json: str_concat("{\"ok\":false,\"error\":", str_concat(json_quote(e), "}")) },
        }
    }
    if str_eq(op, "TRANSIT") {
        let sub: str = tok_at(query, 1)
        let tenant: str = tok_at(query, 2)
        let key_name: str = tok_at(query, 3)
        let data: str = rest_after_tok(query, 4)
        if str_eq(sub, "ENC") {
            let to: TransitOutcome = veil_transit_enc(v_in, tenant, key_name, data, master_key)
            if str_len(to.err) > 0 { return CmdResult { vault: to.vault, ok: false, status: 400, body_json: str_concat("{\"ok\":false,\"error\":", str_concat(json_quote(to.err), "}")) } }
            return CmdResult { vault: to.vault, ok: true, status: 200, body_json: str_concat("{\"ok\":true,\"ciphertext\":", str_concat(json_quote(to.data), "}")) }
        }
        if str_eq(sub, "DEC") {
            let to: TransitOutcome = veil_transit_dec(v_in, tenant, key_name, data, master_key)
            if str_len(to.err) > 0 { return CmdResult { vault: to.vault, ok: false, status: 400, body_json: str_concat("{\"ok\":false,\"error\":", str_concat(json_quote(to.err), "}")) } }
            return CmdResult { vault: to.vault, ok: true, status: 200, body_json: str_concat("{\"ok\":true,\"plaintext\":", str_concat(json_quote(to.data), "}")) }
        }
    }
    if str_eq(op, "STATS") {
        let st: VaultStats = veil_stats(v_in)
        let j: str = str_concat("{\"ok\":true,\"seq\":", str_concat(i64_to_str(st.seq), str_concat(",\"secrets\":", str_concat(i64_to_str(st.secret_count), str_concat(",\"key_version\":", str_concat(i64_to_str(st.key_version), "}"))))))
        return CmdResult { vault: v_in, ok: true, status: 200, body_json: j }
    }
    if str_eq(op, "COMPACT") {
        let cr: res[VeilVault, str] = veil_compact(v_in)
        match cr {
            Ok(nv) => {
                let mut j: str = "{\"ok\":true,\"compacted_seq\":"
                j = str_concat(j, i64_to_str(nv.seq))
                j = str_concat(j, ",\"secrets\":")
                j = str_concat(j, i64_to_str(nv.secret_count))
                j = str_concat(j, ",\"active_leases\":")
                j = str_concat(j, i64_to_str(nv.active_leases))
                j = str_concat(j, ",\"merkle_root\":")
                j = str_concat(j, json_quote(nv.last_hash))
                j = str_concat(j, "}")
                return CmdResult { vault: nv, ok: true, status: 200, body_json: j }
            }
            Err(e) => return CmdResult { vault: v_in, ok: false, status: 500, body_json: str_concat("{\"ok\":false,\"error\":", str_concat(json_quote(e), "}")) },
        }
    }
    if str_eq(op, "VERIFY") {
        let vr: VerifyResult = veil_verify_on_disk(v_in)
        return CmdResult { vault: v_in, ok: vr.ok, status: 200, body_json: str_concat("{\"ok\":", str_concat(json_encode_bool(vr.ok), str_concat(",\"frames\":", str_concat(i64_to_str(vr.checked_frames), str_concat(",\"torn_tail\":", str_concat(json_encode_bool(vr.torn_tail), "}")))))) }
    }
    return CmdResult { vault: v_in, ok: false, status: 400, body_json: "{\"ok\":false,\"error\":\"unknown VeilQL command\"}" }
}
