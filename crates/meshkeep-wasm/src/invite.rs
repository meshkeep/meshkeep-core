//! The invite, the depot ID draw and the depot record (wire format sections
//! 8 and 9, depot ID).

use js_sys::Uint8Array;
use meshkeep_core::error::Error;
use meshkeep_core::invite::Invite as CoreInvite;
use meshkeep_core::keys::channel_hash;
use meshkeep_core::types::DepotId;
use wasm_bindgen::prelude::*;
use zeroize::Zeroize;

use crate::js_error;

/// Draws before giving up on a randomness source that keeps repeating
/// pinned IDs.
const MAX_DRAWS: usize = 16;

/// A parsed `MESHKEEP:` invite. Holds the channel secret, which no method
/// returns; free it when done and the secret is wiped.
#[wasm_bindgen]
pub struct Invite {
    inner: CoreInvite,
}

impl Drop for Invite {
    fn drop(&mut self) {
        self.inner.secret.0.zeroize();
    }
}

impl Invite {
    pub(crate) fn from_text(text: &str) -> Result<Invite, Error> {
        CoreInvite::from_text(text).map(|inner| Invite { inner })
    }

    #[cfg(test)]
    pub(crate) fn core(&self) -> &CoreInvite {
        &self.inner
    }

    pub(crate) fn with_depot_id(&self, d: &[u8]) -> Result<Invite, Error> {
        self.inner
            .with_depot(depot_id(d)?)
            .map(|inner| Invite { inner })
    }

    /// A depot ID not pinned in this invite, from `fill`.
    pub(crate) fn draw_with(
        &self,
        fill: &mut dyn FnMut(&mut [u8; 4]) -> Result<(), Error>,
    ) -> Result<DepotId, Error> {
        for _ in 0..MAX_DRAWS {
            let mut d = [0u8; 4];
            fill(&mut d)?;
            if !self.inner.depots.contains(&DepotId(d)) {
                return Ok(DepotId(d));
            }
        }
        Err(Error::Invalid("randomness repeats"))
    }

    pub(crate) fn record(&self, d: &[u8], area_paths: &[&[u8]]) -> Result<Vec<u8>, Error> {
        meshkeep_core::depot::depot_record(&self.inner.secret, depot_id(d)?, area_paths)
    }
}

pub(crate) fn depot_id(b: &[u8]) -> Result<DepotId, Error> {
    let a: [u8; 4] = b.try_into().map_err(|_| Error::BadLength)?;
    Ok(DepotId(a))
}

fn os_random(d: &mut [u8; 4]) -> Result<(), Error> {
    getrandom::getrandom(d).map_err(|_| Error::Invalid("no randomness source"))
}

#[wasm_bindgen]
impl Invite {
    /// Parses the text form. Surrounding whitespace and either case are fine.
    pub fn parse(mut text: String) -> Result<Invite, JsError> {
        let r = Invite::from_text(&text);
        text.zeroize();
        r.map_err(js_error)
    }

    /// The text form, `MESHKEEP:` and base32.
    #[wasm_bindgen(js_name = toText)]
    pub fn to_text(&self) -> js_sys::JsString {
        let mut text = self.inner.to_text();
        let js = js_sys::JsString::from(text.as_str());
        text.zeroize();
        js
    }

    #[wasm_bindgen(getter)]
    pub fn version(&self) -> u16 {
        self.inner.version
    }

    #[wasm_bindgen(getter, js_name = eventName)]
    pub fn event_name(&self) -> String {
        self.inner.event_name.as_str().into()
    }

    /// The region name, `#` and a slug, or empty.
    #[wasm_bindgen(getter)]
    pub fn region(&self) -> String {
        self.inner.region.as_str().into()
    }

    /// Unix seconds.
    #[wasm_bindgen(getter, js_name = validFrom)]
    pub fn valid_from(&self) -> u32 {
        self.inner.valid_from
    }

    /// Unix seconds, included.
    #[wasm_bindgen(getter, js_name = validUntil)]
    pub fn valid_until(&self) -> u32 {
        self.inner.valid_until
    }

    #[wasm_bindgen(js_name = isValidAt)]
    pub fn is_valid_at(&self, unix_s: u32) -> bool {
        self.inner.is_valid_at(unix_s)
    }

    /// The pinned depot IDs, 4 bytes each, in invite order.
    #[wasm_bindgen(getter, js_name = depotIds)]
    pub fn depot_ids(&self) -> Vec<Uint8Array> {
        self.inner
            .depots
            .iter()
            .map(|d| Uint8Array::from(&d.0[..]))
            .collect()
    }

    /// The depots' ESP-NOW channel, 1 to 13; 1 when the invite omits it.
    #[wasm_bindgen(getter, js_name = espnowChannel)]
    pub fn espnow_channel(&self) -> u8 {
        self.inner.espnow_channel.unwrap_or(1)
    }

    /// The channel hash `DEPOT_CHANNEL` reports, to find this channel's
    /// entries on a depot.
    #[wasm_bindgen(getter, js_name = channelHash)]
    pub fn channel_hash(&self) -> u8 {
        channel_hash(&self.inner.secret)
    }

    /// The reissue with depot `depotId` (4 bytes) pinned, one version higher.
    /// Throws when 8 depots are pinned or the ID is already pinned.
    #[wasm_bindgen(js_name = withDepot)]
    pub fn with_depot(&self, depot_id: &[u8]) -> Result<Invite, JsError> {
        self.with_depot_id(depot_id).map_err(js_error)
    }

    /// A new depot ID: 4 bytes from `crypto.getRandomValues`, drawn again
    /// while equal to one this invite pins.
    #[wasm_bindgen(js_name = drawDepotId)]
    pub fn draw_depot_id(&self) -> Result<Vec<u8>, JsError> {
        self.draw_with(&mut os_random)
            .map(|d| d.0.to_vec())
            .map_err(js_error)
    }

    /// The depot channel record for depot `depotId`, derived here from the
    /// secret. Each area path is `path_len || path`; at most 8.
    #[wasm_bindgen(js_name = depotRecord)]
    pub fn depot_record(
        &self,
        depot_id: &[u8],
        area_paths: Vec<Uint8Array>,
    ) -> Result<Uint8Array, JsError> {
        let paths: Vec<Vec<u8>> = area_paths.iter().map(Uint8Array::to_vec).collect();
        let refs: Vec<&[u8]> = paths.iter().map(Vec::as_slice).collect();
        let mut record = self.record(depot_id, &refs).map_err(js_error)?;
        let js = Uint8Array::from(&record[..]);
        record.zeroize();
        Ok(js)
    }
}
