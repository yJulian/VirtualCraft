//! `images`: the lists of downloadable images (see `vc_core::imagelist`).

use std::collections::HashMap;

use anyhow::{bail, Context, Result};
use clap::Subcommand;
use vc_core::catalog;
use vc_core::imagelist::{self, ImageLists, ListSetting};
use vc_core::units::format_size;
use vc_core::Library;

#[derive(Subcommand)]
pub enum ImagesCommand {
    /// Shows the image lists and what is in them
    Lists,
    /// Adds a list: an https:// address or the full path of a file. Whoever writes the list decides what is
    /// downloaded and which checksum counts
    Add { location: String },
    /// Removes a list you added (its downloaded ISOs stay)
    Remove {
        /// Number (see `images lists`) or location
        list: String,
    },
    /// Uses a list again
    Enable { list: String },
    /// Stops using a list without removing it
    Disable { list: String },
    /// Fetches all lists now (otherwise once a day when they are needed)
    Update,
    /// Checks a list, for those who write one: an https:// address or a file
    Check {
        location: String,
        /// Also ask the servers for every checksum and image
        #[arg(long)]
        online: bool,
    },
}

/// The image lists for a command that needs them; fetches what is due.
pub fn current(lib: &Library) -> ImageLists {
    let mut errors = HashMap::new();
    if imagelist::needs_refresh(lib.base_dir(), &lib.config) {
        errors = imagelist::refresh(lib.base_dir(), &lib.config, false);
        for (location, e) in &errors {
            eprintln!("Note: the image list {location} was not updated: {e}");
        }
    }
    imagelist::load(lib.base_dir(), &lib.config, &errors)
}

/// Turns the argument of a command into the index in `imagelist::sources`.
fn find(lib: &Library, list: &str) -> Result<usize> {
    let sources = imagelist::sources(&lib.config);
    let by_number = list.parse::<usize>().ok().filter(|n| (1..=sources.len()).contains(n)).map(|n| n - 1);
    by_number
        .or_else(|| sources.iter().position(|s| s.location == list))
        .with_context(|| format!("there is no list “{list}” – see `virtualcraft-cli images lists`"))
}

fn enable(lib: &mut Library, list: &str, on: bool) -> Result<()> {
    match find(lib, list)? {
        0 => lib.config.official_images_off = !on,
        n => lib.config.image_lists[n - 1].enabled = on,
    }
    lib.save()
}

fn show(lists: &ImageLists) {
    for (i, l) in lists.lists.iter().enumerate() {
        println!("{}  {}: {}", i + 1, l.name, l.status());
        println!("   {}", l.source.location);
        if let Some(e) = &l.error {
            println!("   Problem: {e}");
        }
        for s in &l.skipped {
            println!("   Left out: {s}");
        }
    }
}

pub fn run(lib: &mut Library, cmd: ImagesCommand) -> Result<()> {
    match cmd {
        ImagesCommand::Lists => show(&current(lib)),
        ImagesCommand::Add { location } => {
            let location = imagelist::check_location(&lib.config, &location)?;
            // A list that does not work now is most likely a wrong address.
            let list = imagelist::read(&location).and_then(|t| imagelist::parse(&t)).with_context(|| location.clone())?;
            lib.config.image_lists.push(ListSetting { location, enabled: true });
            lib.save()?;
            println!("“{}” added: {} ISO images, {} cloud images.", list.name, list.iso.len(), list.cloud.len());
        }
        ImagesCommand::Remove { list } => match find(lib, &list)? {
            0 => bail!("VirtualCraft's own list cannot be removed, only turned off: virtualcraft-cli images disable 1"),
            n => {
                let gone = lib.config.image_lists.remove(n - 1);
                lib.save()?;
                imagelist::forget(lib.base_dir(), &gone.location);
                println!("Removed: {}", gone.location);
            }
        },
        ImagesCommand::Enable { list } => enable(lib, &list, true)?,
        ImagesCommand::Disable { list } => enable(lib, &list, false)?,
        ImagesCommand::Update => {
            let errors = imagelist::refresh(lib.base_dir(), &lib.config, true);
            show(&imagelist::load(lib.base_dir(), &lib.config, &errors));
            if !errors.is_empty() {
                bail!("not all lists could be updated");
            }
        }
        ImagesCommand::Check { location, online } => {
            let list = imagelist::read(&location).and_then(|t| imagelist::parse(&t)).with_context(|| location.clone())?;
            println!("“{}”, as of {}: {} ISO images, {} cloud images", list.name, list.updated, list.iso.len(), list.cloud.len());
            let mut problems = list.skipped;
            if list.updated.is_empty() {
                problems.push("there is no date in “updated” (YYYY-MM-DD)".into());
            }
            for e in list.iso.iter().chain(&list.cloud).filter(|_| online) {
                match catalog::check_online(e) {
                    Ok((r, size)) => {
                        println!("ok  {:<20} {} {}", e.id, r.file, size.map(format_size).unwrap_or_default());
                        // Only shown before a download, so roughly will do.
                        if size.is_some_and(|s| s.abs_diff(e.size) > e.size / 4) {
                            println!("    its size in the list is {}", format_size(e.size));
                        }
                    }
                    Err(err) => problems.push(format!("“{}”: {err:#}", e.id)),
                }
            }
            for p in &problems {
                println!("Problem: {p}");
            }
            if !problems.is_empty() {
                bail!("{} problem(s) in the list", problems.len());
            }
            println!("No problems found.");
        }
    }
    Ok(())
}
