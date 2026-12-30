mod client

import types
import merkle
import crypto_vault
import engine

// Typed embedded Veil SDK + ncp-db/Conduit/Aegis/Stash service token rotation bridge.
pub struct VeilClient {
    tenant: str,
    vault: VeilVault,
}

// Embedded use takes no writer lock. Hold one from `veil_lock_acquire` if another
// process can open the same directory.
pub fn veil_client_open(dir: str, tenant: str) -> res[VeilClient, str]
    uses [FS.Read, FS.Write]
{
    let vr: res[VeilVault, str] = veil_open(dir)
    match vr {
        Err(e) => return Err(e),
        Ok(v) => return Ok(VeilClient { tenant: tenant, vault: v }),
    }
}

pub fn veil_client_rotate_service_token(c_in: VeilClient, service_name: str, new_token: str, master_key: secret[bytes[32]]) -> res[VeilClient, str]
    uses [FS.Read, FS.Write, Clock]
{
    let r1: res[VeilVault, str] = veil_rotate_key(c_in.vault, service_name)
    match r1 {
        Err(e) => return Err(e),
        Ok(v1) => {
            let r2: res[VeilVault, str] = veil_put_secret(v1, c_in.tenant, str_concat(service_name, "_auth_token"), new_token, master_key)
            match r2 {
                Err(e) => return Err(e),
                Ok(v2) => return Ok(VeilClient { tenant: c_in.tenant, vault: v2 }),
            }
        }
    }
}
