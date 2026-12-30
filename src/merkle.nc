mod merkle

// Pure cryptographic Merkle helpers & string utilities (uses []).

pub fn veil_zero_hash() -> str {
    return "0000000000000000000000000000000000000000000000000000000000000000"
}

pub fn veil_blake2b_hex(data: str) -> str {
    return crypto_bytes_to_hex(crypto_blake2b(data))
}

// Scans in short windows: slicing one character at a time out of a long string
// re-measures the whole string each time, which is quadratic on large secrets.
pub fn find_char(s: str, ch: str, start: i64) -> i64 {
    let n: i64 = str_len(s)
    let mut base: i64 = start
    while base < n {
        let window: str = str_slice(s, base, base + 256)
        if str_contains(window, ch) {
            return base + str_len(str_split(window, ch)[0])
        }
        base = base + 256
    }
    return -1
}

pub fn parse_i64(s: str) -> i64 {
    let trimmed: str = str_trim(s)
    let n: i64 = str_len(trimmed)
    if n == 0 { return 0 }
    let mut i: i64 = 0
    let mut neg: bool = false
    if str_eq(str_slice(trimmed, 0, 1), "-") {
        neg = true
        i = 1
    }
    let mut acc: i64 = 0
    while i < n {
        let ch: str = str_slice(trimmed, i, i + 1)
        let mut d: i64 = -1
        if str_eq(ch, "0") { d = 0 }
        if str_eq(ch, "1") { d = 1 }
        if str_eq(ch, "2") { d = 2 }
        if str_eq(ch, "3") { d = 3 }
        if str_eq(ch, "4") { d = 4 }
        if str_eq(ch, "5") { d = 5 }
        if str_eq(ch, "6") { d = 6 }
        if str_eq(ch, "7") { d = 7 }
        if str_eq(ch, "8") { d = 8 }
        if str_eq(ch, "9") { d = 9 }
        if d < 0 {
            if neg { return -acc }
            return acc
        }
        acc = acc * 10 + d
        i = i + 1
    }
    if neg { return -acc }
    return acc
}

pub fn veil_frame_hash(seq: i64, ts_ms: i64, op: str, name: str, ver: i64, payload: str, prev: str) -> str {
    let mut m: str = "VEIL1|"
    m = str_concat(m, i64_to_str(seq))
    m = str_concat(m, "|")
    m = str_concat(m, i64_to_str(ts_ms))
    m = str_concat(m, "|")
    m = str_concat(m, op)
    m = str_concat(m, "|")
    m = str_concat(m, name)
    m = str_concat(m, "|")
    m = str_concat(m, i64_to_str(ver))
    m = str_concat(m, "|")
    m = str_concat(m, payload)
    m = str_concat(m, "|")
    m = str_concat(m, prev)
    return veil_blake2b_hex(m)
}

pub fn veil_encode_wal_line(seq: i64, ts_ms: i64, op: str, name: str, ver: i64, payload: str, prev: str) -> str {
    let h: str = veil_frame_hash(seq, ts_ms, op, name, ver, payload, prev)
    let mut line: str = i64_to_str(seq)
    line = str_concat(line, "|")
    line = str_concat(line, i64_to_str(ts_ms))
    line = str_concat(line, "|")
    line = str_concat(line, op)
    line = str_concat(line, "|")
    line = str_concat(line, name)
    line = str_concat(line, "|")
    line = str_concat(line, i64_to_str(ver))
    line = str_concat(line, "|")
    line = str_concat(line, prev)
    line = str_concat(line, "|")
    line = str_concat(line, h)
    line = str_concat(line, "|")
    line = str_concat(line, payload)
    return str_concat(line, "\n")
}
