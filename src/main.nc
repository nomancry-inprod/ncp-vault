mod main

import types
import merkle
import crypto_vault
import engine
import vql
import client
import server

pub fn print_usage() uses [IO] {
    print("Veil v0.2.0 — Zero-Trust Secrets & KMS Daemon (Pure NC)")
    print("Commands: init | exec --q <VeilQL> | stats | verify | metrics | serve --dir <path> [--port 7434] [--auth-token <tok>]")
}

pub fn main() -> i64
    uses [IO, FS.Read, FS.Write, Clock, CLI, Net.Listen]
{
    if args_len() < 2 { print_usage() return 0 }
    let cmd: str = args_get(1).unwrap_or("")
    let dir: str = cli_flag("--dir").unwrap_or("./veil_data")
    let pass: str = cli_flag("--master-pass").unwrap_or("veil-dev-passphrase")
    let auth: str = cli_flag("--auth-token").unwrap_or("")
    let port: i64 = parse_i64(cli_flag("--port").unwrap_or("7434"))
    let master_key: secret[bytes[32]] = veil_derive_key(secret(pass), 1, "veil-root")

    let opened: res[VeilVault, str] = veil_open(dir)
    match opened {
        Err(e) => { print(str_concat("error: ", e)) return 1 }
        Ok(v) => {
            if str_eq(cmd, "exec") {
                let q: str = cli_flag("--q").unwrap_or("STATS")
                let cr: CmdResult = veil_exec_vql(v, q, master_key)
                print(cr.body_json)
                if cr.ok { return 0 }
                return 1
            }
            if str_eq(cmd, "init") || str_eq(cmd, "stats") {
                let st: VaultStats = veil_stats(v)
                print(str_concat("{\"ok\":true,\"seq\":", str_concat(i64_to_str(st.seq), str_concat(",\"secrets\":", str_concat(i64_to_str(st.secret_count), str_concat(",\"key_version\":", str_concat(i64_to_str(st.key_version), "}")))))))
                return 0
            }
            if str_eq(cmd, "verify") {
                let vr: VerifyResult = veil_verify_on_disk(v)
                print(str_concat("{\"ok\":", str_concat(json_encode_bool(vr.ok), str_concat(",\"frames\":", str_concat(i64_to_str(vr.checked_frames), "}")))))
                if vr.ok { return 0 }
                return 1
            }
            if str_eq(cmd, "metrics") { print(veil_metrics_prom(v)) return 0 }
            if str_eq(cmd, "serve") {
                let sr: res[i64, str] = veil_serve(v, "127.0.0.1", port, 0, 5000, auth, master_key)
                match sr { Ok(_) => return 0, Err(e) => { print(e) return 1 }, }
            }
        }
    }
    print_usage()
    return 0
}

pub fn test_veil_linear_lease_and_aead_roundtrip() uses [FS.Read, FS.Write, Clock] {
    let dir: str = str_concat("/tmp/veil2_t1_", i64_to_str(clock_now_ns()))
    let k1: secret[bytes[32]] = veil_derive_key(secret("master-pass-1"), 1, "prod")
    let k2: secret[bytes[32]] = veil_derive_key(secret("wrong-pass"), 1, "prod")
    let mut v: VeilVault = veil_open(dir).unwrap_or(veil_empty(dir))
    v = veil_put_secret(v, "acme", "db_pass", "s3cr3t-pw", k1).unwrap_or(v)
    let lo: LeaseOutcome = veil_lease_open(v, "acme", "db_pass", 60000, k1)
    v = lo.vault
    assert(str_eq(lo.secret_value, "s3cr3t-pw"))
    let lease: SecretLease = veil_lease_begin(lo.lease_id)
    v = veil_lease_revoke(v, lease).unwrap_or(v)
    assert(v.active_leases == 0 && v.revoked_leases == 1)
    assert(str_len(veil_lease_open(v, "acme", "db_pass", 60000, k2).err) > 0)
    assert(veil_verify_on_disk(v).ok)
}

pub fn test_veil_key_rotation_and_transit() uses [FS.Read, FS.Write, Clock] {
    let dir: str = str_concat("/tmp/veil2_t2_", i64_to_str(clock_now_ns()))
    let k1: secret[bytes[32]] = veil_derive_key(secret("master-pass-2"), 1, "transit")
    let mut v: VeilVault = veil_open(dir).unwrap_or(veil_empty(dir))
    v = veil_rotate_key(v, "primary").unwrap_or(v)
    let enc: TransitOutcome = veil_transit_enc(v, "org", "payments", "card-4242", k1)
    v = enc.vault
    assert(str_starts_with(enc.data, "VENC1:2:"))
    let dec: TransitOutcome = veil_transit_dec(v, "org", "payments", enc.data, k1)
    assert(str_eq(dec.data, "card-4242"))
    assert(str_len(veil_transit_dec(v, "other_org", "payments", enc.data, k1).err) > 0)
}

pub fn test_veil_vql_and_sdk_service_rotation() uses [FS.Read, FS.Write, Clock] {
    let dir: str = str_concat("/tmp/veil2_t3_", i64_to_str(clock_now_ns()))
    let k1: secret[bytes[32]] = veil_derive_key(secret("master-pass-3"), 1, "vql")
    let mut v: VeilVault = veil_open(dir).unwrap_or(veil_empty(dir))
    let r1: CmdResult = veil_exec_vql(v, "PUT acme jwt_key super-jwt-secret", k1)
    v = r1.vault
    assert(r1.ok)
    let r2: CmdResult = veil_exec_vql(v, "LEASE acme jwt_key 30000", k1)
    v = r2.vault
    assert(str_contains(r2.body_json, "super-jwt-secret"))

    let c0: VeilClient = veil_client_open(dir, "prod").unwrap_or(VeilClient { tenant: "prod", vault: v })
    let c1: VeilClient = veil_client_rotate_service_token(c0, "strata", "tok_v2_999", k1).unwrap_or(c0)
    assert(c1.vault.key_version >= 2)
}

pub fn test_veil_wal_replication_and_tamper_reject() uses [FS.Read, FS.Write, Clock] {
    let ts: str = i64_to_str(clock_now_ns())
    let d1: str = str_concat("/tmp/veil2_rep1_", ts)
    let d2: str = str_concat("/tmp/veil2_rep2_", ts)
    let k1: secret[bytes[32]] = veil_derive_key(secret("rep-pass"), 1, "rep")
    let mut leader: VeilVault = veil_open(d1).unwrap_or(veil_empty(d1))
    leader = veil_put_secret(leader, "org", "k1", "val1", k1).unwrap_or(leader)
    let chunk: str = veil_replicate_from(leader, 0).unwrap_or("")
    let mut follower: VeilVault = veil_open(d2).unwrap_or(veil_empty(d2))
    follower = veil_apply_replication_chunk(follower, chunk).unwrap_or(follower)
    assert(follower.seq == 1)
    assert(ct_eq(leader.last_hash, follower.last_hash))
    assert(veil_apply_replication_chunk(follower, "2|1|PUT|org::k2|1|badprev|badhash|x\n").is_err())
}

pub fn test_veil_http_cmd_and_replicate_routes() uses [FS.Read, FS.Write, Clock] {
    let dir: str = str_concat("/tmp/veil2_t5_", i64_to_str(clock_now_ns()))
    let k1: secret[bytes[32]] = veil_derive_key(secret("http-pass"), 1, "http")
    let mut v: VeilVault = veil_open(dir).unwrap_or(veil_empty(dir))
    let r: HttpDispatchResult = veil_http_dispatch(v, "POST /v1/cmd HTTP/1.1\r\nAuthorization: Bearer tok\r\n\r\nPUT default api_k hello", "tok", k1)
    v = r.vault
    assert(str_contains(r.response, "200 OK"))
    let bad_rep: HttpDispatchResult = veil_http_dispatch(v, "POST /replicate HTTP/1.1\r\nAuthorization: Bearer tok\r\n\r\n99|1|PUT|x|1|bad|bad|y\n", "tok", k1)
    assert(str_contains(bad_rep.response, "409 Conflict"))
}
