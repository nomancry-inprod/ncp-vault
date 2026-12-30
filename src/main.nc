mod main

import types
import merkle
import crypto_vault
import engine
import vql
import client
import server
import lock

pub fn print_usage() uses [IO] {
    print("Veil v0.2.0 — Zero-Trust Secrets & KMS Daemon (Pure NC)")
    print("Commands: init | exec --q <VeilQL> | stats | verify | metrics | serve --dir <path> [--port 7434] [--auth-token <tok>]")
}

// Takes the writer lock, then opens the vault and drops any torn last line.
pub fn veil_open_writer(dir: str, wait_ms: i64, announce: bool) -> res[VeilVault, str]
    uses [IO, FS.Read, FS.Write, Clock, Crypto.Rng]
{
    let lock_path: str = veil_lock_acquire(dir, wait_ms)?
    match veil_open_and_repair(dir, announce) {
        Ok(opened) => {
            let mut v: VeilVault = opened
            v.lock_path = lock_path
            return Ok(v)
        }
        Err(e) => {
            veil_lock_release(lock_path)
            return Err(e)
        }
    }
}

// `exec` prints exactly one JSON document, so only the server announces a repair.
fn veil_open_and_repair(dir: str, announce: bool) -> res[VeilVault, str]
    uses [IO, FS.Read, FS.Write]
{
    let v: VeilVault = veil_open(dir)?
    if !v.torn_tail { return Ok(v) }
    if announce { print(str_concat("warning: repairing an incomplete last write in ", v.wal_path)) }
    return veil_repair(v)
}

pub fn main() -> i64
    uses [IO, FS.Read, FS.Write, Clock, CLI, Net.Listen, Crypto.Rng]
{
    if args_len() < 2 { print_usage() return 0 }
    let cmd: str = args_get(1).unwrap_or("")
    let dir: str = cli_flag("--dir").unwrap_or("./veil_data")
    let pass: str = cli_flag("--master-pass").unwrap_or("veil-dev-passphrase")
    let auth: str = cli_flag("--auth-token").unwrap_or("")
    let port_res: res[ListenPort, str] = parse_listen_port(cli_flag("--port").unwrap_or("7434"))
    let mut port: i64 = 7434
    match port_res {
        Ok(p) => { port = p.raw() }
        Err(e) => { print(str_concat("error: invalid --port: ", e)) return 1 }
    }
    let master_key: secret[bytes[32]] = veil_derive_key(secret(pass), 1, "veil-root")

    let q: str = cli_flag("--q").unwrap_or("STATS")
    let serving: bool = str_eq(cmd, "serve")
    let writes: bool = serving || (str_eq(cmd, "exec") && !veil_vql_is_read_only(q))
    // A server may have to outwait the lock of a crashed predecessor; a CLI call should fail fast.
    let mut wait_ms: i64 = 2000
    if serving { wait_ms = veil_lock_stale_ms() + 5000 }

    let mut opened: res[VeilVault, str] = Err("vault not opened")
    if writes { opened = veil_open_writer(dir, wait_ms, serving) } else { opened = veil_open(dir) }
    match opened {
        Err(e) => { print(str_concat("error: ", e)) return 1 }
        Ok(v) => {
            if str_eq(cmd, "exec") {
                let cr: CmdResult = veil_exec_vql(v, q, master_key)
                if writes { veil_lock_release(v.lock_path) }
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
                print(str_concat("{\"ok\":", str_concat(json_encode_bool(vr.ok), str_concat(",\"frames\":", str_concat(i64_to_str(vr.checked_frames), str_concat(",\"torn_tail\":", str_concat(json_encode_bool(vr.torn_tail), "}")))))))
                if vr.ok { return 0 }
                return 1
            }
            if str_eq(cmd, "metrics") { print(veil_metrics_prom(v)) return 0 }
            if str_eq(cmd, "serve") {
                let sr: res[i64, str] = veil_serve(v, "127.0.0.1", port, 0, 5000, auth, master_key)
                veil_lock_release(v.lock_path)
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
    let c1: VeilClient = veil_client_rotate_service_token(c0, "ncp-db", "tok_v2_999", k1).unwrap_or(c0)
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

fn file_text(path: str) -> str uses [FS.Read] {
    return fs_read(path).unwrap_or("")
}

pub fn test_veil_rejected_write_leaves_wal_untouched() uses [FS.Read, FS.Write, Clock] {
    let dir: str = str_concat("/tmp/veil2_t6_", i64_to_str(clock_now_ns()))
    let k1: secret[bytes[32]] = veil_derive_key(secret("p6"), 1, "t")
    let mut v: VeilVault = veil_open(dir).unwrap_or(veil_empty(dir))
    v = veil_put_secret(v, "acme", "ok", "v1", k1).unwrap_or(v)
    let before: str = file_text(v.wal_path)
    assert(veil_put_secret(v, "acme", "a|b", "v2", k1).is_err())
    assert(veil_put_secret(v, "acme", "a\nb", "v2", k1).is_err())
    assert(veil_put_secret(v, "ac|me", "a", "v2", k1).is_err())
    assert(veil_rotate_key(v, "a|b").is_err())
    assert(str_len(veil_transit_enc(v, "acme", "a|b", "x", k1).err) > 0)
    assert(str_eq(file_text(v.wal_path), before))
    v = veil_put_secret(v, "acme", "after", "v3", k1).unwrap_or(v)
    let re: VeilVault = veil_open(dir).unwrap_or(veil_empty(dir))
    assert(re.seq == 2 && re.secret_count == 2)
}

pub fn test_veil_torn_tail_recovers_but_corruption_does_not() uses [FS.Read, FS.Write, Clock] {
    let dir: str = str_concat("/tmp/veil2_t7_", i64_to_str(clock_now_ns()))
    let k1: secret[bytes[32]] = veil_derive_key(secret("p7"), 1, "t")
    let mut v: VeilVault = veil_open(dir).unwrap_or(veil_empty(dir))
    v = veil_put_secret(v, "acme", "one", "v1", k1).unwrap_or(v)
    let one: str = file_text(v.wal_path)
    v = veil_put_secret(v, "acme", "two", "v2", k1).unwrap_or(v)
    let both: str = file_text(v.wal_path)

    // Every possible cut inside the second frame must keep the first one.
    let mut cut: i64 = str_len(one) + 1
    while cut < str_len(both) - 1 {
        let _w: res[i64, str] = fs_write(v.wal_path, str_slice(both, 0, cut))
        let t: VeilVault = veil_open(dir).unwrap_or(veil_empty(dir))
        assert(t.torn_tail && t.seq == 1 && t.wal_valid_len == str_len(one))
        cut = cut + 7
    }
    let torn: VeilVault = veil_open(dir).unwrap_or(veil_empty(dir))
    assert(veil_put_secret(torn, "acme", "x", "y", k1).is_err())
    let fixed: VeilVault = veil_repair(torn).unwrap_or(torn)
    assert(!fixed.torn_tail && str_eq(file_text(v.wal_path), one))
    let next: VeilVault = veil_put_secret(fixed, "acme", "x", "y", k1).unwrap_or(fixed)
    assert(next.seq == 2 && veil_verify_on_disk(next).ok)

    // Only the final newline is missing: the frame is whole and must be kept.
    let _w1: res[i64, str] = fs_write(v.wal_path, str_slice(both, 0, str_len(both) - 1))
    let whole: VeilVault = veil_open(dir).unwrap_or(veil_empty(dir))
    assert(whole.torn_tail && whole.seq == 2)
    assert(veil_repair(whole).is_ok() && str_eq(file_text(v.wal_path), both))

    // A damaged frame that was fully written is tampering, not a torn write.
    let _w2: res[i64, str] = fs_write(v.wal_path, str_concat(str_slice(both, 0, str_len(both) - 2), "z\n"))
    assert(veil_open(dir).is_err())
}

pub fn test_veil_failed_append_and_partial_chunk_change_nothing() uses [FS.Read, FS.Write, Clock] {
    let ts: str = i64_to_str(clock_now_ns())
    let d1: str = str_concat("/tmp/veil2_t8a_", ts)
    let d2: str = str_concat("/tmp/veil2_t8b_", ts)
    let k1: secret[bytes[32]] = veil_derive_key(secret("p8"), 1, "t")
    let mut leader: VeilVault = veil_open(d1).unwrap_or(veil_empty(d1))
    leader = veil_put_secret(leader, "org", "a", "1", k1).unwrap_or(leader)
    let good: str = file_text(leader.wal_path)
    let follower: VeilVault = veil_open(d2).unwrap_or(veil_empty(d2))
    assert(veil_apply_replication_chunk(follower, str_concat(good, "2|1|PUT|x|1|bad|bad|y\n")).is_err())
    assert(!fs_exists(follower.wal_path))
    let synced: VeilVault = veil_apply_replication_chunk(follower, good).unwrap_or(follower)
    assert(synced.seq == 1 && synced.wal_valid_len == str_len(good))

    let mut fenced: VeilVault = synced
    fenced.lock_path = str_concat(d2, "/writer.gone.lock")
    assert(veil_put_secret(fenced, "org", "b", "2", k1).is_err())
    assert(str_eq(file_text(synced.wal_path), good))
}

pub fn test_veil_writer_lock_is_exclusive_and_expires() uses [FS.Read, FS.Write, Clock, Crypto.Rng] {
    let dir: str = str_concat("/tmp/veil2_t9_", i64_to_str(clock_now_ns()))
    let held: str = veil_lock_acquire(dir, 0).unwrap_or("")
    assert(str_len(held) > 0)
    assert(veil_lock_acquire(dir, 0).is_err())
    assert(fs_exists(held))
    veil_lock_release(held)
    let second: str = veil_lock_acquire(dir, 0).unwrap_or("")
    assert(str_len(second) > 0)

    let old: i64 = clock_now_ms() - veil_lock_stale_ms() - 1000
    let _w: res[i64, str] = fs_write_atomic(second, i64_to_str(old))
    let third: str = veil_lock_acquire(dir, 0).unwrap_or("")
    assert(str_len(third) > 0 && !fs_exists(second))
    assert(veil_lock_beat(second, clock_now_ms()).is_err())
    assert(veil_lock_beat(third, old).is_err())
    assert(veil_lock_beat(third, clock_now_ms()).is_ok())
}

pub fn test_veil_http_framing_waits_for_whole_body() {
    let head: str = "PUT /v1/secrets/s HTTP/1.1\r\ncontent-length: 12\r\n\r\n"
    assert(http_frame_request("PUT /v1/secr").status == 0)
    assert(http_frame_request(str_concat(head, "first-")).status == 0)
    let full: HttpFrame = http_frame_request(str_concat(head, "first-secondEXTRA"))
    assert(full.status == 200 && str_eq(http_extract_body(full.request), "first-second"))
    assert(http_frame_request("POST /v1/leases/s HTTP/1.1\r\n\r\n").status == 200)
    assert(http_frame_request("PUT /v1/secrets/s HTTP/1.1\r\n\r\n").status == 411)
    assert(http_frame_request("POST /v1/cmd HTTP/1.1\r\n\r\nSTATS").status == 411)
    assert(http_frame_request("PUT / HTTP/1.1\r\nContent-Length: 1x\r\n\r\na").status == 400)
    assert(http_frame_request("PUT / HTTP/1.1\r\nContent-Length: -1\r\n\r\na").status == 400)
    assert(http_frame_request("PUT / HTTP/1.1\r\nContent-Length: 65536\r\n\r\na").status == 413)
    assert(http_frame_request("PUT / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n").status == 501)
}

pub fn test_find_char_across_windows() {
    let mut pad: str = "a"
    while str_len(pad) < 1024 { pad = str_concat(pad, pad) }
    assert(find_char("", "|", 0) == -1)
    assert(find_char("|", "|", 0) == 0)
    assert(find_char("|a|", "|", 1) == 2)
    assert(find_char("|a", "|", 1) == -1)
    for at in [255, 256, 257, 511, 512, 1000] {
        let s: str = str_concat(str_slice(pad, 0, at), "|tail|")
        assert(find_char(s, "|", 0) == at)
        assert(find_char(s, "|", at) == at)
        assert(find_char(s, "|", at + 1) == at + 5)
    }
}

pub fn test_veil_validated_port_boundaries() {
    let fixed: ListenPort = ListenPort(7434)
    assert_eq(fixed.raw(), 7434)
    match parse_listen_port("0") {
        Ok(p) => assert_eq(p.raw(), 0),
        Err(_) => assert(false),
    }
    match parse_listen_port("65535") {
        Ok(p) => assert_eq(p.raw(), 65535),
        Err(_) => assert(false),
    }
    match parse_listen_port("-1") {
        Ok(_) => assert(false),
        Err(_) => assert(true),
    }
    match parse_listen_port("65536") {
        Ok(_) => assert(false),
        Err(_) => assert(true),
    }
    match parse_listen_port("+7434") {
        Ok(_) => assert(false),
        Err(_) => assert(true),
    }
    match parse_listen_port(" 7434") {
        Ok(_) => assert(false),
        Err(_) => assert(true),
    }
    match parse_listen_port("secret-bad-port-sentinel") {
        Ok(_) => assert(false),
        Err(msg) => assert(!str_contains(msg, "secret-bad-port-sentinel")),
    }
}

pub fn test_veil_compact_shrinks_wal_and_preserves_state()
    uses [FS.Read, FS.Write, Clock]
{
    let dir: str = str_concat("/tmp/veil_cmp_", i64_to_str(clock_now_ns()))
    let mk: secret[bytes[32]] = veil_derive_key(secret("veil-cmp-pass"), 1, "cmp")
    let mut v: VeilVault = veil_open(dir).unwrap_or(veil_empty(dir))
    v = veil_put_secret(v, "default", "db_pass", "v1-old", mk).unwrap_or(v)
    v = veil_put_secret(v, "default", "db_pass", "v2-old", mk).unwrap_or(v)
    v = veil_rotate_key(v, "primary").unwrap_or(v)
    v = veil_put_secret(v, "default", "db_pass", "v3-live", mk).unwrap_or(v)
    v = veil_put_secret(v, "default", "api_key", "key-live", mk).unwrap_or(v)
    let lo1: LeaseOutcome = veil_lease_open(v, "default", "db_pass", 60000, mk)
    v = lo1.vault
    v = veil_lease_revoke_by_id(v, lo1.lease_id).unwrap_or(v)
    let lo2: LeaseOutcome = veil_lease_open(v, "default", "api_key", 60000, mk)
    v = lo2.vault
    let tr: TransitOutcome = veil_transit_enc(v, "default", "t1", "ephemeral", mk)
    v = tr.vault
    let wal_before: str = fs_read(v.wal_path).unwrap_or("")

    // Negative: unauthorized POST /v1/compact and empty token must return 401 and leave WAL intact
    let u1: HttpDispatchResult = veil_http_dispatch(v, "POST /v1/compact HTTP/1.1\r\nAuthorization: Bearer wrong\r\n\r\n", "vtok", mk)
    assert(str_contains(u1.response, "401"))
    let u2: HttpDispatchResult = veil_http_dispatch(v, "POST /v1/compact HTTP/1.1\r\nAuthorization: Bearer vtok\r\n\r\n", "", mk)
    assert(str_contains(u2.response, "401"))
    assert(str_eq(fs_read(v.wal_path).unwrap_or(""), wal_before))

    // Positive: case-insensitive authorization header + compaction shrinks WAL
    let ok_r: HttpDispatchResult = veil_http_dispatch(v, "POST /v1/compact HTTP/1.1\r\nauthorization: Bearer vtok\r\n\r\n", "vtok", mk)
    assert(str_contains(ok_r.response, "200 OK"))
    assert(str_contains(ok_r.response, "\"compacted_seq\":4"))
    assert(str_contains(ok_r.response, "\"secrets\":2"))
    assert(str_contains(ok_r.response, "\"active_leases\":1"))
    v = ok_r.vault
    let wal_after: str = fs_read(v.wal_path).unwrap_or("")
    assert(str_len(wal_after) < str_len(wal_before))
    let vr: VerifyResult = veil_verify_on_disk(v)
    assert(vr.ok && !vr.torn_tail)

    // Reopen and verify all live state survived
    let mut reopened: VeilVault = veil_open(dir).unwrap_or(veil_empty(dir))
    assert(reopened.seq == 4)
    assert(reopened.key_version == 2)
    assert(reopened.secret_count == 2)
    assert(reopened.active_leases == 1)
    let chk: LeaseOutcome = veil_lease_open(reopened, "default", "db_pass", 60000, mk)
    assert(str_eq(chk.secret_value, "v3-live"))
    reopened = chk.vault
    assert(veil_lease_revoke_by_id(reopened, lo2.lease_id).is_ok())
}

pub fn test_veil_compact_rejects_torn_tail_and_uses_fake_clock()
    uses [FS.Read, FS.Write, Clock]
{
    let dir: str = str_concat("/tmp/veil_torn_cmp_", i64_to_str(clock_now_ns()))
    let mk: secret[bytes[32]] = veil_derive_key(secret("veil-torn-pass"), 1, "torn")
    let mut v: VeilVault = veil_open(dir).unwrap_or(veil_empty(dir))
    v = veil_put_secret(v, "default", "s1", "val1", mk).unwrap_or(v)
    let raw: str = fs_read(v.wal_path).unwrap_or("")
    assert(fs_write(v.wal_path, str_concat(raw, "2|0|PUT|broken")).is_ok())
    let torn_v: VeilVault = veil_open(dir).unwrap_or(veil_empty(dir))
    assert(torn_v.torn_tail)
    assert(veil_compact(torn_v).is_err())

    provide { FakeClock } {
        let now: i64 = clock_now_ms()
        assert_eq(now, 1700000000000)
    }
}
