mod server

import types
import merkle
import crypto_vault
import engine
import vql
import lock

pub struct HttpDispatchResult {
    vault: VeilVault,
    response: str,
}

pub fn http_extract_body(raw_req: str) -> str {
    let n: i64 = str_len(raw_req)
    let mut i: i64 = 0
    while i + 3 < n {
        if str_eq(str_slice(raw_req, i, i + 4), "\r\n\r\n") { return str_slice(raw_req, i + 4, n) }
        i = i + 1
    }
    return ""
}

pub fn http_resp(status: i64, content_type: str, body: str) -> str {
    let mut reason: str = http_status_reason(status)
    if status == 408 { reason = "Request Timeout" }
    if status == 409 { reason = "Conflict" }
    if status == 411 { reason = "Length Required" }
    if status == 413 { reason = "Content Too Large" }
    if status == 431 { reason = "Request Header Fields Too Large" }
    let mut r: str = "HTTP/1.1 "
    r = str_concat(r, i64_to_str(status))
    r = str_concat(r, " ")
    r = str_concat(r, reason)
    r = str_concat(r, "\r\nContent-Type: ")
    r = str_concat(r, content_type)
    r = str_concat(r, "\r\nContent-Length: ")
    r = str_concat(r, i64_to_str(str_len(body)))
    r = str_concat(r, "\r\nConnection: close\r\n\r\n")
    return str_concat(r, body)
}

pub fn http_json_resp(status: i64, body: str) -> str {
    return http_resp(status, "application/json", body)
}

pub fn http_parse_target(raw_req: str) -> str {
    let sp1: i64 = find_char(raw_req, " ", 0)
    if sp1 < 0 { return "" }
    let start: i64 = sp1 + 1
    let sp2: i64 = find_char(raw_req, " ", start)
    let eol: i64 = find_char(raw_req, "\r", start)
    let mut end: i64 = str_len(raw_req)
    if sp2 >= 0 && sp2 < end { end = sp2 }
    if eol >= 0 && eol < end { end = eol }
    return str_slice(raw_req, start, end)
}

pub fn strip_query(path: str) -> str {
    let q: i64 = find_char(path, "?", 0)
    if q < 0 { return path }
    return str_slice(path, 0, q)
}

pub fn extract_qparam(raw_path: str, key: str, fallback: str) -> str {
    let q: i64 = find_char(raw_path, "?", 0)
    if q < 0 { return fallback }
    let qs: str = str_slice(raw_path, q + 1, str_len(raw_path))
    let prefix: str = str_concat(key, "=")
    let mut pos: i64 = 0
    let total: i64 = str_len(qs)
    while pos < total {
        let amp: i64 = find_char(qs, "&", pos)
        let mut end: i64 = total
        if amp >= 0 { end = amp }
        let pair: str = str_slice(qs, pos, end)
        if str_starts_with(pair, prefix) { return str_slice(pair, str_len(prefix), str_len(pair)) }
        if amp < 0 { return fallback }
        pos = amp + 1
    }
    return fallback
}

pub fn http_extract_header(raw_req: str, header_name: str) -> str {
    let prefix: str = str_concat(header_name, ":")
    let plen: i64 = str_len(prefix)
    let n: i64 = str_len(raw_req)
    let mut pos: i64 = 0
    while pos < n {
        let eol: i64 = find_char(raw_req, "\n", pos)
        let mut end: i64 = n
        if eol >= 0 { end = eol }
        let line: str = str_trim(str_slice(raw_req, pos, end))
        if str_len(line) == 0 { return "" }
        if str_len(line) >= plen && str_eq(str_slice(line, 0, plen), prefix) {
            return str_trim(str_slice(line, plen, str_len(line)))
        }
        if eol < 0 { return "" }
        pos = eol + 1
    }
    return ""
}

pub fn http_verify_bearer(raw_req: str, expected_token: str) -> bool {
    if str_len(expected_token) == 0 { return false }
    let auth: str = http_extract_header(raw_req, "Authorization")
    if !str_starts_with(auth, "Bearer ") { return false }
    return ct_eq(str_slice(auth, 7, str_len(auth)), expected_token)
}

pub fn veil_http_dispatch(v_in: VeilVault, raw_req: str, auth_token: str, master_key: secret[bytes[32]]) -> HttpDispatchResult
    uses [FS.Read, FS.Write, Clock]
{
    let method: str = http_parse_method(raw_req)
    let raw_path: str = http_parse_target(raw_req)
    if str_contains(raw_path, "..") || str_contains(raw_path, "\\") {
        return HttpDispatchResult { vault: v_in, response: http_json_resp(400, "{\"ok\":false,\"error\":\"invalid path\"}") }
    }
    let path: str = strip_query(raw_path)
    let body: str = http_extract_body(raw_req)

    if str_eq(path, "/health") {
        return HttpDispatchResult { vault: v_in, response: http_json_resp(200, "{\"ok\":true,\"engine\":\"veil\",\"version\":\"0.2.0\"}") }
    }
    if !http_verify_bearer(raw_req, auth_token) {
        return HttpDispatchResult { vault: v_in, response: http_json_resp(401, "{\"ok\":false,\"error\":\"unauthorized\"}") }
    }
    if str_eq(path, "/metrics") {
        return HttpDispatchResult { vault: v_in, response: http_resp(200, "text/plain; version=0.0.4", veil_metrics_prom(v_in)) }
    }
    if str_eq(path, "/v1/cmd") && str_eq(method, "POST") {
        let cr: CmdResult = veil_exec_vql(v_in, body, master_key)
        return HttpDispatchResult { vault: cr.vault, response: http_json_resp(cr.status, cr.body_json) }
    }
    if str_eq(path, "/replicate") {
        if str_eq(method, "GET") {
            let since: i64 = parse_i64(extract_qparam(raw_path, "since", "0"))
            let ch: res[str, str] = veil_replicate_from(v_in, since)
            match ch {
                Ok(data) => return HttpDispatchResult { vault: v_in, response: http_resp(200, "text/plain", data) },
                Err(e) => return HttpDispatchResult { vault: v_in, response: http_json_resp(500, str_concat("{\"ok\":false,\"error\":", str_concat(json_quote(e), "}"))) },
            }
        }
        if str_eq(method, "POST") {
            let ap: res[VeilVault, str] = veil_apply_replication_chunk(v_in, body)
            match ap {
                Ok(nv) => return HttpDispatchResult { vault: nv, response: http_json_resp(200, str_concat("{\"ok\":true,\"seq\":", str_concat(i64_to_str(nv.seq), "}"))) },
                Err(e) => return HttpDispatchResult { vault: v_in, response: http_json_resp(409, str_concat("{\"ok\":false,\"error\":", str_concat(json_quote(e), "}"))) },
            }
        }
    }
    if str_eq(path, "/v1/verify") {
        let vr: VerifyResult = veil_verify_on_disk(v_in)
        let j: str = str_concat("{\"ok\":", str_concat(json_encode_bool(vr.ok), str_concat(",\"frames\":", str_concat(i64_to_str(vr.checked_frames), str_concat(",\"merkle_root\":", str_concat(json_quote(vr.merkle_root), str_concat(",\"torn_tail\":", str_concat(json_encode_bool(vr.torn_tail), "}"))))))))
        return HttpDispatchResult { vault: v_in, response: http_json_resp(200, j) }
    }
    if str_starts_with(path, "/v1/secrets/") && str_eq(method, "PUT") {
        let name: str = str_slice(path, 12, str_len(path))
        let pr: res[VeilVault, str] = veil_put_secret(v_in, "default", name, body, master_key)
        match pr {
            Ok(nv) => return HttpDispatchResult { vault: nv, response: http_json_resp(200, str_concat("{\"ok\":true,\"secret\":", str_concat(json_quote(name), "}"))) },
            Err(e) => return HttpDispatchResult { vault: v_in, response: http_json_resp(400, str_concat("{\"ok\":false,\"error\":", str_concat(json_quote(e), "}"))) },
        }
    }
    if str_starts_with(path, "/v1/leases/") && str_eq(method, "POST") {
        let rest: str = str_slice(path, 11, str_len(path))
        if str_starts_with(rest, "revoke/") {
            let lid: str = str_slice(rest, 7, str_len(rest))
            let rr: res[VeilVault, str] = veil_lease_revoke_by_id(v_in, lid)
            match rr {
                Ok(nv) => return HttpDispatchResult { vault: nv, response: http_json_resp(200, "{\"ok\":true,\"revoked\":true}") },
                Err(e) => return HttpDispatchResult { vault: v_in, response: http_json_resp(404, str_concat("{\"ok\":false,\"error\":", str_concat(json_quote(e), "}"))) },
            }
        }
        let lo: LeaseOutcome = veil_lease_open(v_in, "default", rest, 60000, master_key)
        if str_len(lo.err) > 0 {
            return HttpDispatchResult { vault: lo.vault, response: http_json_resp(404, str_concat("{\"ok\":false,\"error\":", str_concat(json_quote(lo.err), "}"))) }
        }
        let j: str = str_concat("{\"ok\":true,\"lease_id\":", str_concat(json_quote(lo.lease_id), str_concat(",\"value\":", str_concat(json_quote(lo.secret_value), "}"))))
        return HttpDispatchResult { vault: lo.vault, response: http_json_resp(200, j) }
    }
    if str_eq(path, "/v1/rotate") && str_eq(method, "POST") {
        let rr: res[VeilVault, str] = veil_rotate_key(v_in, "primary")
        match rr {
            Ok(nv) => return HttpDispatchResult { vault: nv, response: http_json_resp(200, str_concat("{\"ok\":true,\"key_version\":", str_concat(i64_to_str(nv.key_version), "}"))) },
            Err(e) => return HttpDispatchResult { vault: v_in, response: http_json_resp(400, str_concat("{\"ok\":false,\"error\":", str_concat(json_quote(e), "}"))) },
        }
    }
    return HttpDispatchResult { vault: v_in, response: http_json_resp(404, "{\"ok\":false,\"error\":\"route not found\"}") }
}

pub fn http_max_request_bytes() -> i64 { return 65536 }

pub struct HttpFrame {
    status: i64, // 0 = more bytes needed, 200 = complete, otherwise the error to send
    request: str,
    err: str,
}

fn http_frame_err(status: i64, err: str) -> HttpFrame {
    return HttpFrame { status: status, request: "", err: err }
}

// Returns -1 unless `s` is a plain decimal number that fits the request limit's range.
pub fn http_parse_content_length(s: str) -> i64 {
    let n: i64 = str_len(s)
    if n == 0 || n > 15 { return -1 }
    let mut i: i64 = 0
    while i < n {
        if !str_contains("0123456789", str_slice(s, i, i + 1)) { return -1 }
        i = i + 1
    }
    return parse_i64(s)
}

// Decides whether the bytes read so far are a whole request. A body is only passed on
// once all of its declared length has arrived, so a secret is never stored cut short.
pub fn http_frame_request(raw: str) -> HttpFrame {
    let max: i64 = http_max_request_bytes()
    let sep: vec[str] = str_split(raw, "\r\n\r\n")
    if sep.len() < 2 {
        if str_len(raw) >= max { return http_frame_err(431, "headers too large") }
        return http_frame_err(0, "")
    }
    let head_len: i64 = str_len(sep[0]) + 4
    let head: str = str_slice(raw, 0, head_len)
    if http_parse_header(head, "Transfer-Encoding").is_some() {
        return http_frame_err(501, "Transfer-Encoding is not supported")
    }
    let have: i64 = str_len(raw) - head_len
    let declared: opt[str] = http_parse_header(head, "Content-Length")
    if declared.is_none() {
        if have > 0 || str_eq(http_parse_method(raw), "PUT") { return http_frame_err(411, "Content-Length required") }
        return HttpFrame { status: 200, request: raw, err: "" }
    }
    let want: i64 = http_parse_content_length(declared.unwrap_or(""))
    if want < 0 { return http_frame_err(400, "invalid Content-Length") }
    if head_len + want > max { return http_frame_err(413, "request too large") }
    if have < want { return http_frame_err(0, "") }
    return HttpFrame { status: 200, request: str_slice(raw, 0, head_len + want), err: "" }
}

// `timeout_ms` bounds the whole request, not each read, so a trickling client cannot
// hold the single-threaded server.
fn http_read_request(fd: i64, timeout_ms: i64) -> HttpFrame
    uses [Clock, Net.Listen]
{
    let deadline: i64 = clock_now_ms() + timeout_ms
    let mut raw: str = ""
    while true {
        let left: i64 = deadline - clock_now_ms()
        if left <= 0 { return http_frame_err(408, "request timed out") }
        match tcp_read_timeout(fd, http_max_request_bytes(), left) {
            Err(_) => return http_frame_err(408, "request timed out"),
            Ok(chunk) => {
                // Framing and bearer auth below decide what is accepted from these bytes.
                let part: str = trust(chunk)
                if str_len(part) == 0 { return http_frame_err(400, "incomplete request") }
                raw = str_concat(raw, part)
            }
        }
        let f: HttpFrame = http_frame_request(raw)
        if f.status != 0 { return f }
    }
    return http_frame_err(408, "request timed out")
}

pub fn veil_serve(v_in: VeilVault, host: str, port: i64, max_reqs: i64, timeout_ms: i64, auth_token: str, master_key: secret[bytes[32]]) -> res[i64, str]
    uses [IO, FS.Read, FS.Write, Clock, Net.Listen]
{
    let mut v: VeilVault = v_in
    let listen_fd: i64 = tcp_listen_addr(host, port)
    if listen_fd < 0 { return Err("failed to bind TCP listener") }
    let bound: i64 = tcp_listen_port(listen_fd)
    signal_trap_int()
    print(str_concat(str_concat("Veil KMS v0.2.0 listening on http://", host), str_concat(":", i64_to_str(bound))))
    // Wake up at least once a second to keep the writer lock's heartbeat fresh.
    let mut accept_ms: i64 = timeout_ms
    if accept_ms > 1000 { accept_ms = 1000 }
    let locked: bool = str_len(v.lock_path) > 0
    let mut beat: i64 = clock_now_ms()
    let mut served: i64 = 0
    let mut running: bool = true
    while running {
        let cli_fd: i64 = tcp_accept_timeout(listen_fd, accept_ms)
        if cli_fd >= 0 {
            let _rc: i64 = http_set_sock_timeouts(cli_fd, timeout_ms, timeout_ms)
            let f: HttpFrame = http_read_request(cli_fd, timeout_ms)
            let mut response: str = ""
            if f.status == 200 {
                if locked {
                    match veil_lock_beat(v.lock_path, beat) {
                        Ok(b) => { beat = b }
                        Err(e) => {
                            tcp_close(cli_fd)
                            tcp_close(listen_fd)
                            return Err(e)
                        }
                    }
                }
                let disp: HttpDispatchResult = veil_http_dispatch(v, f.request, auth_token, master_key)
                v = disp.vault
                response = disp.response
                served = served + 1
            } else {
                response = http_json_resp(f.status, str_concat("{\"ok\":false,\"error\":", str_concat(json_quote(f.err), "}")))
            }
            let _wr: res[i64, str] = tcp_write_all_timeout(cli_fd, response, timeout_ms)
            tcp_close(cli_fd)
        }
        if locked {
            match veil_lock_beat(v.lock_path, beat) {
                Ok(b) => { beat = b }
                Err(e) => {
                    tcp_close(listen_fd)
                    return Err(e)
                }
            }
        }
        if signal_interrupted() { running = false }
        if max_reqs > 0 && served >= max_reqs { running = false }
    }
    tcp_close(listen_fd)
    return Ok(served)
}
