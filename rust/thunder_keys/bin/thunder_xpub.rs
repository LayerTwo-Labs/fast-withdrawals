//! Offline tool for the cold Thunder key.
//!
//!     thunder-xpub new                       new mnemonic and its xpub
//!     thunder-xpub [ADDRESSES] < mnemonic.txt  xpub of an existing mnemonic,
//!                                              and its first ADDRESSES addresses
//!     thunder-xpub migrate CUTOVER < mnemonic.txt
//!                                            xpub whose indexes below CUTOVER
//!                                            use legacy-scheme addresses

use std::io::{Read as _, Write as _};

use fastwithdraw_thunder_keys::{Scheme, Xpriv};
use rand::TryRng as _;
use zeroize::Zeroizing;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut out = std::io::stdout().lock();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["new"] => {
            let mut entropy = Zeroizing::new([0u8; 16]);
            rand::rngs::SysRng.try_fill_bytes(entropy.as_mut())?;
            let mnemonic = bip39::Mnemonic::from_entropy(entropy.as_ref())?;
            let words = Zeroizing::new(mnemonic.to_string());
            let xpub = Xpriv::from_mnemonic(Scheme::Current, &words)?
                .account()
                .xpub();
            writeln!(
                out,
                "Mnemonic: write it down and keep it offline. It controls every customer payment.\n\n  {}\n\nAccount xpub, for THUNDER_XPUB:\n\n  {xpub}\n\nIts first receive address, to check against Thunder's wallet:\n\n  {}",
                words.as_str(),
                xpub.address(1)?
            )?;
        }
        ["migrate", cutover] => {
            let cutover: u32 = cutover.parse()?;
            let mnemonic = read_mnemonic()?;
            let legacy = Xpriv::from_mnemonic(Scheme::Legacy, &mnemonic)?
                .account()
                .xpub();
            let current = Xpriv::from_mnemonic(Scheme::Current, &mnemonic)?
                .account()
                .xpub();
            let xpub = current.with_legacy(legacy, cutover)?;
            let last_legacy = cutover - 1;
            writeln!(
                out,
                "Legacy xpub; check that it is the THUNDER_XPUB in use now:\n\n  {legacy}\n\nNew THUNDER_XPUB, for both the api and the wallet:\n\n  {xpub}\n\nIndexes below {cutover} keep their addresses, eg. {last_legacy}: {}\nIndex {cutover} and up match Thunder 0.19's wallet, eg. {cutover}: {}",
                xpub.address(last_legacy)?,
                xpub.address(cutover)?
            )?;
        }
        [] | [_] => {
            let addresses: u32 = args.first().map(|n| n.parse()).transpose()?.unwrap_or(0);
            let mnemonic = read_mnemonic()?;
            let xpub = Xpriv::from_mnemonic(Scheme::Current, &mnemonic)?
                .account()
                .xpub();
            writeln!(out, "{xpub}")?;
            for index in 1..=addresses {
                writeln!(out, "{index} {}", xpub.address(index)?)?;
            }
        }
        _ => return Err("usage: thunder-xpub new | [ADDRESSES] | migrate CUTOVER".into()),
    }
    Ok(())
}

fn read_mnemonic() -> std::io::Result<Zeroizing<String>> {
    let mut mnemonic = Zeroizing::new(String::new());
    std::io::stdin().read_to_string(&mut mnemonic)?;
    Ok(Zeroizing::new(mnemonic.trim().to_owned()))
}
