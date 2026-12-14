//! `apple.tv.ir` pressed into a fake `ir_out` port. See `commands.toml`.

use driver_sdk::ir::Rig;
use serde_json::json;

fn rig() -> Rig {
    Rig::load(std::path::Path::new(env!("CARGO_MANIFEST_DIR")), "apple.tv.ir").unwrap()
}

#[test]
fn passes_the_pack_check() {
    let r = rig().check();
    assert!(r.errors.is_empty(), "{:#?}", r.errors);
    // The two documented gaps: no IR Home (it is a hold of Menu) and no Info.
    assert_eq!(r.notes.len(), 2, "{:#?}", r.notes);
}

/// An openHC controller's ports cannot hold a key, so nothing here may need one.
#[test]
fn works_on_a_port_that_cannot_hold() {
    let r = rig().on_port(json!({ "supports_repeat": false })).check();
    assert!(r.errors.is_empty(), "{:#?}", r.errors);
    assert!(rig().press("media_player", "hold", json!({ "what": "up" })).is_err(), "not offered");
}
