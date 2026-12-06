//! "USB" menu of the display toolbar: host USB devices with a checkbox to
//! attach them to the running VM and a toggle that keeps them attached at
//! every start ("Always").

use std::collections::VecDeque;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

use eframe::egui::{self, RichText};
use vc_core::config::UsbFilter;
use vc_core::runtime::{self, UsbHostDevice, UsbList, USBDK_DOWNLOAD_URL};
use vc_core::VmBundle;

/// The device list is refreshed while the menu is open, at most this often.
const REFRESH: Duration = Duration::from_secs(2);

enum Msg {
    List(Result<UsbList, String>),
    Auto(Vec<UsbFilter>),
    Notice(String, bool),
}

pub struct UsbMenu {
    channel: (Sender<Msg>, Receiver<Msg>),
    list: UsbList,
    auto: Vec<UsbFilter>,
    loaded: Option<Instant>,
    loading: bool,
    notices: VecDeque<(String, bool)>,
}

impl UsbMenu {
    pub fn new(vm: &VmBundle) -> Self {
        UsbMenu {
            channel: mpsc::channel(),
            list: UsbList::default(),
            auto: vm.config.usb.clone(),
            loaded: None,
            loading: false,
            notices: VecDeque::new(),
        }
    }

    /// A message for the app's toast area (cleared by reading it).
    pub fn take_notice(&mut self) -> Option<(String, bool)> {
        self.notices.pop_front()
    }

    fn poll(&mut self) {
        while let Ok(m) = self.channel.1.try_recv() {
            match m {
                Msg::List(r) => {
                    self.loading = false;
                    self.loaded = Some(Instant::now());
                    self.list = r.unwrap_or_else(|e| UsbList { devices: Vec::new(), error: Some(e) });
                }
                Msg::Auto(a) => self.auto = a,
                Msg::Notice(t, e) => self.notices.push_back((t, e)),
            }
        }
    }

    fn refresh(&mut self, vm: &VmBundle, ctx: &egui::Context) {
        self.loading = true;
        let (vm, tx, ctx) = (vm.clone(), self.channel.0.clone(), ctx.clone());
        std::thread::spawn(move || {
            let _ = tx.send(Msg::List(runtime::usb_list(&vm).map_err(|e| format!("{e:#}"))));
            if let Ok(b) = VmBundle::open(&vm.root) {
                let _ = tx.send(Msg::Auto(b.config.usb));
            }
            ctx.request_repaint();
        });
    }

    fn attach(&mut self, vm: &VmBundle, ctx: &egui::Context, d: &UsbHostDevice, attach: bool) {
        let (vm, tx, ctx, d) = (vm.clone(), self.channel.0.clone(), ctx.clone(), d.clone());
        std::thread::spawn(move || {
            let r = if attach {
                runtime::usb_attach(&vm, d.vendor, d.product, d.serial.as_deref())
            } else {
                runtime::usb_detach(&vm, d.vendor, d.product, d.serial.as_deref())
            };
            let text = match &r {
                Ok(()) if attach => format!("{} passed to the VM", d.description),
                Ok(()) => format!("{} returned to the host", d.description),
                Err(e) => format!("USB: {e:#}"),
            };
            let _ = tx.send(Msg::Notice(text, r.is_err()));
            let _ = tx.send(Msg::List(runtime::usb_list(&vm).map_err(|e| format!("{e:#}"))));
            ctx.request_repaint();
        });
    }

    fn set_always(&mut self, vm: &VmBundle, d: &UsbHostDevice, on: bool) {
        let serial = d.serial.as_deref();
        match runtime::usb_set_auto_attach(vm, d.vendor, d.product, serial, on) {
            Ok(()) => {
                self.auto.retain(|f| !(f.vendor == d.vendor && f.product == d.product && f.serial.as_deref() == serial));
                if on {
                    self.auto.push(UsbFilter { vendor: d.vendor, product: d.product, serial: d.serial.clone(), auto_attach: true });
                }
            }
            Err(e) => self.notices.push_back((format!("USB: {e:#}"), true)),
        }
    }

    pub fn menu(&mut self, ui: &mut egui::Ui, vm: &VmBundle) {
        self.poll();
        let ctx = ui.ctx().clone();
        let open = ui
            .menu_button("USB", |ui| {
                if let Some(e) = self.list.error.clone() {
                    ui.set_max_width(360.0);
                    ui.label(RichText::new(e).color(egui::Color32::from_rgb(230, 160, 40)));
                    if self.list.devices.is_empty() && !self.loading {
                        ui.hyperlink_to("Download UsbDk", USBDK_DOWNLOAD_URL);
                    }
                } else if self.list.devices.is_empty() {
                    ui.label(RichText::new(if self.loading { "Looking for USB devices …" } else { "No USB devices found" }).weak());
                }
                let devices = self.list.devices.clone();
                for d in devices {
                    let always = self.auto.iter().any(|f| f.auto_attach && f.vendor == d.vendor && f.product == d.product && f.serial == d.serial);
                    ui.horizontal(|ui| {
                        let mut attached = d.attached;
                        let label = format!("{} ({})", d.description, d.id_label());
                        if ui.checkbox(&mut attached, label).on_hover_text("Pass the device to the VM (the host cannot use it meanwhile)").changed() {
                            self.attach(vm, &ctx, &d, attached);
                            if let Some(x) = self.list.devices.iter_mut().find(|x| x.vendor == d.vendor && x.product == d.product && x.serial == d.serial) {
                                x.attached = attached;
                            }
                        }
                        let mut always_on = always;
                        if ui.checkbox(&mut always_on, "Always").on_hover_text("Always attach to this VM (at start and whenever it is plugged in)").changed() {
                            self.set_always(vm, &d, always_on);
                        }
                    });
                }
                ui.separator();
                ui.label(RichText::new("USB 3 pass-through uses UsbDk; isochronous devices (cameras, audio) do not work.").weak().small());
            })
            .inner
            .is_some();
        if open && !self.loading && self.loaded.map_or(true, |t| t.elapsed() > REFRESH) {
            self.refresh(vm, &ctx);
        }
        if open {
            ui.ctx().request_repaint_after(REFRESH);
        }
    }
}
