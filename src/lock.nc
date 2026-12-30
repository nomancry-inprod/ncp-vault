mod lock

import merkle

// Single-writer lock for a vault directory.
//
// NC has no exclusive-create or OS file lock, so each contender announces itself
// first (its own `writer.<random>.lock` file) and only then looks for others.
// Two contenders can both back off, but they cannot both win. The file holds the
// last heartbeat, so a lock left by a crashed process expires.

pub fn veil_lock_stale_ms() -> i64 { return 15000 }

pub fn veil_lock_expired(beat_ms: i64, now_ms: i64) -> bool {
    let age: i64 = now_ms - beat_ms
    return age > veil_lock_stale_ms() || age < -veil_lock_stale_ms()
}

pub fn veil_lock_try(dir: str) -> res[str, str]
    uses [FS.Read, FS.Write, Clock, Crypto.Rng]
{
    let _dir: i64 = fs_mkdir(dir)?
    let own: str = str_concat("writer.", str_concat(i64_to_str(u64_to_i64(csprng_u64())), ".lock"))
    let own_path: str = str_concat(dir, str_concat("/", own))
    let _own: i64 = fs_write_atomic(own_path, i64_to_str(clock_now_ms()))?
    match veil_lock_clear_others(dir, own) {
        Ok(_) => return Ok(own_path),
        Err(e) => {
            let _rm: res[i64, str] = fs_remove(own_path)
            return Err(e)
        }
    }
}

fn veil_lock_clear_others(dir: str, own: str) -> res[i64, str]
    uses [FS.Read, FS.Write, Clock]
{
    let names: str = fs_list_dir(dir)?
    for name in str_split(names, "\n") {
        if str_starts_with(name, "writer.") && str_ends_with(name, ".lock") && !str_eq(name, own) {
            let path: str = str_concat(dir, str_concat("/", name))
            match fs_read(path) {
                Ok(beat) => {
                    if !veil_lock_expired(parse_i64(beat), clock_now_ms()) {
                        return Err("vault is in use by another process")
                    }
                    let _rm: i64 = fs_remove(path)?
                }
                // Released between listing and reading; anything else is treated as held.
                Err(_) => { if fs_exists(path) { return Err("vault is in use by another process") } }
            }
        }
    }
    return Ok(0)
}

pub fn veil_lock_acquire(dir: str, wait_ms: i64) -> res[str, str]
    uses [FS.Read, FS.Write, Clock, Crypto.Rng]
{
    let deadline: i64 = clock_now_ms() + wait_ms
    while true {
        match veil_lock_try(dir) {
            Ok(path) => return Ok(path),
            Err(e) => { if clock_now_ms() >= deadline { return Err(e) } }
        }
        // Jitter keeps two waiters from announcing themselves in lockstep forever.
        sleep_ms(50 + u64_to_i64(csprng_u64() % 200))
    }
    return Err("vault is in use by another process")
}

// Returns the new heartbeat time. A holder that was paused past expiry must not
// refresh its lock: another process may already have taken over.
pub fn veil_lock_beat(path: str, last_beat_ms: i64) -> res[i64, str]
    uses [FS.Read, FS.Write, Clock]
{
    let now: i64 = clock_now_ms()
    if veil_lock_expired(last_beat_ms, now) || !fs_exists(path) { return Err("vault writer lock lost") }
    if now - last_beat_ms < 1000 { return Ok(last_beat_ms) }
    // A reader can briefly block the replace on Windows; the next beat retries.
    match fs_write_atomic(path, i64_to_str(now)) {
        Ok(_) => return Ok(now),
        Err(_) => return Ok(last_beat_ms),
    }
}

pub fn veil_lock_release(path: str) uses [FS.Write] {
    let _rm: res[i64, str] = fs_remove(path)
}
