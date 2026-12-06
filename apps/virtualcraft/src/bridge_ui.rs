//! Host adapter picker for bridged networking (settings and wizard).

use eframe::egui::{self, Color32, RichText};
use std::sync::Mutex;
use vc_backends::{bridge_adapters, BridgeAdapter, NPCAP_URL};

type Adapters = Result<Vec<BridgeAdapter>, String>;

/// The adapter list is read once and again on "Refresh" (it is not cheap).
static CACHE: Mutex<Option<Adapters>> = Mutex::new(None);

const WARN: Color32 = Color32::from_rgb(0xE0, 0xA0, 0x30);

/// Combo box for the host adapter, with warnings for Wi-Fi and a hint when
/// Npcap is missing. `selected` holds the Npcap device name.
pub fn adapter_picker(ui: &mut egui::Ui, id: &str, selected: &mut Option<String>) {
    let mut guard = CACHE.lock().unwrap();
    let mut reset = false;
    match guard.get_or_insert_with(bridge_adapters) {
        Err(e) => {
            ui.vertical(|ui| {
                ui.label(RichText::new(e.as_str()).color(WARN));
                ui.horizontal(|ui| {
                    ui.hyperlink_to("Download Npcap", NPCAP_URL);
                    ui.label("(restart VirtualCraft after installing)");
                });
                reset = ui.button("Check again").clicked();
            });
        }
        Ok(adapters) => {
            let current = selected.as_ref().and_then(|n| adapters.iter().find(|a| &a.name == n));
            let text = match (selected.as_ref(), current) {
                (_, Some(a)) => adapter_label(a),
                (Some(n), None) => format!("{n} (not found)"),
                (None, None) => "Choose an adapter …".into(),
            };
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    egui::ComboBox::from_id_salt(id).width(380.0).selected_text(text).show_ui(ui, |ui| {
                        for a in adapters.iter() {
                            ui.selectable_value(selected, Some(a.name.clone()), adapter_label(a));
                        }
                    });
                    reset = ui.button("Refresh").clicked();
                });
                if current.is_some_and(|a| a.wireless) {
                    ui.label(
                        RichText::new(
                            "Wi-Fi adapter: MAC addresses are translated (IPv4 only, the guest gets its own DHCP lease). \
                             A wired adapter is more reliable.",
                        )
                        .color(WARN)
                        .small(),
                    );
                }
            });
        }
    }
    if reset {
        *guard = None;
    }
}

fn adapter_label(a: &BridgeAdapter) -> String {
    let mut s = a.description.clone();
    if let Some(ip) = a.ipv4 {
        s.push_str(&format!(" - {ip}"));
    }
    if a.wireless {
        s.push_str(" [Wi-Fi]");
    }
    s
}